//go:build openbsd

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	PlatformName         = "OpenBSD"
	DefaultDumpDatesPath = "/etc/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = "/usr/bin/openssl"
	DefaultLDLibraryPath = ""

	openbsdDumpBin    = "/sbin/dump"
	openbsdRestoreBin = "/sbin/restore"
	openbsdMountBin   = "/sbin/mount"

	// OpenBSD <sys/stat.h> chflags(2) lock bits.
	openbsdUFImmutable uint32 = 0x00000002
	openbsdUFAppend    uint32 = 0x00000004
	openbsdSFImmutable uint32 = 0x00020000
	openbsdSFAppend    uint32 = 0x00040000
	bsdLockFlagsMask   uint32 = openbsdUFImmutable | openbsdUFAppend | openbsdSFImmutable | openbsdSFAppend
)

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EFTYPE)
}

func statTimespecs(st *unix.Stat_t) (atim, mtim, ctim unix.Timespec) {
	return st.Atim, st.Mtim, st.Ctim
}

func statTimes(st *unix.Stat_t) (atime, mtime, ctime time.Time) {
	return time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec)),
		time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec)),
		time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
}

func mknodSpecial(path string, mode uint32, rdev uint64) error {
	return unix.Mknod(path, mode, int(rdev))
}

func clearPathLockFlags(p string) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return
	}
	if (uint32(st.Mode)&unix.S_IFMT) == unix.S_IFLNK || (st.Flags&bsdLockFlagsMask) == 0 {
		return
	}
	_ = unix.Chflags(p, int(st.Flags&^bsdLockFlagsMask))
}

func prepareOverwriteFlags(src, dst string, srcSt *unix.Stat_t) uint32 {
	var savedLockFlags uint32
	if srcSt != nil {
		savedLockFlags = srcSt.Flags & bsdLockFlagsMask
		if savedLockFlags != 0 && (uint32(srcSt.Mode)&unix.S_IFMT) != unix.S_IFLNK {
			_ = unix.Chflags(src, int(srcSt.Flags&^bsdLockFlagsMask))
		}
	}
	clearPathLockFlags(filepath.Dir(src))
	clearPathLockFlags(dst)
	clearPathLockFlags(filepath.Dir(dst))
	return savedLockFlags
}

func restoreCommittedFlags(dst string, srcSt *unix.Stat_t, savedLockFlags uint32) {
	if savedLockFlags == 0 || srcSt == nil {
		return
	}
	if (uint32(srcSt.Mode) & unix.S_IFMT) == unix.S_IFLNK {
		return
	}
	var cur unix.Stat_t
	if err := unix.Lstat(dst, &cur); err != nil {
		return
	}
	_ = unix.Chflags(dst, int(cur.Flags|savedLockFlags))
}

func removeStageDirAll(stageDir string) {
	if os.RemoveAll(stageDir) == nil {
		return
	}
	var walkClear func(p string)
	walkClear = func(p string) {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return
		}
		ftype := uint32(st.Mode) & unix.S_IFMT
		if ftype == unix.S_IFLNK {
			return
		}
		if (st.Flags & bsdLockFlagsMask) != 0 {
			_ = unix.Chflags(p, int(st.Flags&^bsdLockFlagsMask))
		}
		if ftype == unix.S_IFDIR {
			_ = os.Chmod(p, 0700)
			entries, err := os.ReadDir(p)
			if err != nil {
				return
			}
			for _, de := range entries {
				walkClear(filepath.Join(p, de.Name()))
			}
		}
	}
	walkClear(stageDir)
	_ = os.RemoveAll(stageDir)
}

func isProcessAliveKerr(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
		return false
	}
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return false
	}
	comm := strings.TrimSpace(string(out))
	return comm == "kerr" || filepath.Base(comm) == "kerr"
}

// ResolveSSLRuntime strictly enforces OpenBSD LibreSSL with the -chacha cipher flag.
func ResolveSSLRuntime(cfg *Config) (*SSLRuntime, error) {
	bin := DefaultOpenSSLBin
	if cfg != nil && strings.TrimSpace(cfg.OpenSSLBin) != "" {
		bin = strings.TrimSpace(cfg.OpenSSLBin)
	}
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("execute %s version: %w", bin, err)
	}
	ver := strings.TrimSpace(string(out))
	fields := strings.Fields(ver)
	if len(fields) == 0 || fields[0] != "LibreSSL" {
		return nil, fmt.Errorf("kerr: OpenBSD requires LibreSSL, got %q", ver)
	}
	return &SSLRuntime{
		Binary:        bin,
		Version:       ver,
		Provider:      "LibreSSL",
		CipherFlag:    "-chacha",
		LDLibraryPath: "",
	}, nil
}

// ListMounts parses OpenBSD `/sbin/mount -v` output including disklabel DUIDs (falling back to
// kernel `hw.disknames` when mounted by `/dev/<disk><part>`) and st_dev IDs.
func ListMounts() ([]MountInfo, error) {
	out, err := exec.Command(openbsdMountBin, "-v").Output()
	if err != nil {
		return nil, fmt.Errorf("execute %s -v: %w", openbsdMountBin, err)
	}
	hwDiskNames, sysErr := unix.Sysctl("hw.disknames")
	if sysErr != nil || strings.TrimSpace(hwDiskNames) == "" {
		if sOut, cErr := exec.Command("/sbin/sysctl", "-n", "hw.disknames").Output(); cErr == nil {
			hwDiskNames = strings.TrimSpace(string(sOut))
		}
	}

	var mounts []MountInfo
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		idxOn := strings.Index(line, " on ")
		if idxOn == -1 {
			continue
		}
		left := strings.TrimSpace(line[:idxOn])
		right := line[idxOn+4:]
		idxType := strings.LastIndex(right, " type ")
		if idxType == -1 {
			continue
		}
		mntPoint := filepath.Clean(strings.TrimSpace(right[:idxType]))
		rest := strings.TrimSpace(right[idxType+6:])

		fsType := rest
		opts := ""
		if idxParen := strings.Index(rest, " ("); idxParen != -1 && strings.HasSuffix(rest, ")") {
			fsType = strings.TrimSpace(rest[:idxParen])
			opts = rest[idxParen+2 : len(rest)-1]
		}

		dev := left
		duid := ""
		if idxParen := strings.Index(left, " ("); idxParen != -1 && strings.HasSuffix(left, ")") {
			dev = strings.TrimSpace(left[:idxParen])
			duid = strings.TrimSpace(left[idxParen+2 : len(left)-1])
		}
		if duid == "" {
			duid = ResolveOpenBSDDeviceDUID(dev, hwDiskNames)
		}

		info := MountInfo{
			MountPoint:      mntPoint,
			Device:          dev,
			CanonicalDevice: dev,
			RawDevice:       deriveRawDevice(dev),
			DUID:            duid,
			FSType:          fsType,
			Options:         opts,
		}
		var st unix.Stat_t
		if err := unix.Stat(mntPoint, &st); err == nil {
			info.DevID = uint64(st.Dev)
		}
		mounts = append(mounts, info)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return mounts, nil
}

// ValidateDumpMount confirms the target mountpoint is an OpenBSD FFS filesystem and base tools exist.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	if mnt.FSType != "ffs" {
		return fmt.Errorf("%s is %s (OpenBSD /sbin/dump requires ffs)", mnt.MountPoint, mnt.FSType)
	}
	for _, bin := range []string{openbsdDumpBin, openbsdRestoreBin} {
		if _, err := os.Stat(bin); err != nil {
			return fmt.Errorf("required base binary %s missing: %w", bin, err)
		}
	}
	return nil
}

// CheckLocalBaseline verifies that every link in a candidate shared snapshot chain exists in /etc/dumpdates
// and has not been overwritten by a newer entry at <= base.Level.
func CheckLocalBaseline(cfg *Config, mnt *MountInfo, chain []SnapshotRecord) (time.Time, int, bool) {
	if len(chain) == 0 {
		return time.Time{}, 0, false
	}
	dumpDatesPath := DefaultDumpDatesPath
	if cfg != nil {
		dumpDatesPath = cfg.EffectiveDumpDatesPath()
	}
	entries, err := ReadDumpDates(dumpDatesPath)
	if err != nil || len(entries) == 0 {
		return time.Time{}, 0, false
	}

	var baseEntry DumpDateEntry
	for i, link := range chain {
		matched, ok := FindMatchingDumpDate(entries, mnt, link.Meta.Level, link.Meta.Timestamp)
		if !ok {
			return time.Time{}, 0, false
		}
		if i == len(chain)-1 {
			baseEntry = matched
		}
	}

	baseLevel := chain[len(chain)-1].Meta.Level
	for _, e := range entries {
		if mnt.MatchesDumpIdent(e.Ident) && e.Level <= baseLevel && e.Time.After(baseEntry.Time.Add(2*time.Minute)) {
			return time.Time{}, 0, false
		}
	}
	return baseEntry.Time, 0, true
}

// ReconcileLocalBaseline prunes divergent /etc/dumpdates entries so /sbin/dump increments strictly from the shared chain.
func ReconcileLocalBaseline(cfg *Config, mnt *MountInfo, chain []SnapshotRecord, refTime time.Time, fullDump bool) error {
	dumpDatesPath := DefaultDumpDatesPath
	if cfg != nil {
		dumpDatesPath = cfg.EffectiveDumpDatesPath()
	}
	if fullDump || len(chain) == 0 {
		return PruneDumpDatesAfter(dumpDatesPath, mnt, -1, time.Time{})
	}
	return PruneDumpDatesAfter(dumpDatesPath, mnt, chain[len(chain)-1].Meta.Level, refTime)
}

// BuildDumpPipeline constructs the OpenBSD `/sbin/dump` and `/sbin/restore -t -v` commands.
func BuildDumpPipeline(ctx context.Context, _ *Config, mnt *MountInfo, _ ArchiveMeta, level int, _ time.Time, _ bool) (*DumpPipeline, error) {
	if err := ValidateDumpMount(mnt); err != nil {
		return nil, err
	}
	dumpCmd := exec.CommandContext(ctx, openbsdDumpBin, fmt.Sprintf("-%da", level), "-u", "-f", "-", mnt.MountPoint)
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocCmd := exec.CommandContext(ctx, openbsdRestoreBin, "-t", "-v", "-f", "-")
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      "openbsd-ffs-dump",
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseRestoreTVOutput,
		RecordDumpDates: false,
	}, nil
}

// BuildRestoreCmd constructs the OpenBSD `/sbin/restore` command inside stageDir for FFS dumps,
// or returns (nil, nil) on PAX/ustar streams so Engine extracts cross-OS PAX archives in-process.
func BuildRestoreCmd(ctx context.Context, magicHeader []byte, stageDir string, _ string, markedPaths []string, fullSnapshot bool) (*exec.Cmd, error) {
	if len(magicHeader) >= 8 && string(magicHeader[:8]) == "xFSdump0" {
		return nil, errors.New("archive is a Linux xfsdump stream; restore on a Linux host with xfsrestore")
	}
	if isPAXTarStream(magicHeader) {
		return nil, nil
	}
	if _, err := os.Stat(openbsdRestoreBin); err != nil {
		return nil, fmt.Errorf("missing %s: %w", openbsdRestoreBin, err)
	}

	// OpenBSD /sbin/restore -x performs literal lookupname() symbol-table matching on non-interactive CLI args.
	args := []string{"-x", "-y", "-f", "-"}
	if !fullSnapshot && len(markedPaths) > 0 {
		for _, p := range markedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
			if cleanRel != "" {
				args = append(args, "./"+cleanRel)
			}
		}
	}

	cmd := exec.CommandContext(ctx, openbsdRestoreBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit reports whether a non-zero restore subprocess exit is an expected missing-member notice.
func IsBenignRestoreExit(_ *exec.Cmd, _ error, _ string, _ []string, _ bool) bool {
	return false
}

// ProbeHostTools reports OpenBSD backup and cross-OS PAX binaries for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	for _, item := range [][2]string{
		{"ffs dump", openbsdDumpBin},
		{"ffs restore", openbsdRestoreBin},
	} {
		if _, err := os.Stat(item[1]); err != nil {
			lines = append(lines, fmt.Sprintf("%-11s: MISSING (%s)", item[0], item[1]))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: READY — %s", item[0], item[1]))
		}
	}
	lines = append(lines, fmt.Sprintf("%-11s: READY — builtin archive/tar (cross-OS PAX)", "pax engine"))
	return lines
}
