//go:build freebsd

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
	PlatformName         = "FreeBSD"
	DefaultDumpDatesPath = "/etc/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = "/usr/bin/openssl"
	DefaultLDLibraryPath = "/opt/kerr/lib"

	freebsdDumpBin    = "/sbin/dump"
	freebsdRestoreBin = "/sbin/restore"
	xfsDumpMagic      = "xFSdump0"

	// MNT_SUJ from FreeBSD sys/mount.h (journaled soft-updates; mksnap_ffs -L is unsupported when set).
	freebsdMNTSUJ uint64 = 0x0000000100000000

	// FreeBSD <sys/stat.h> chflags(2) lock bits (leaving ZFS UF_ARCHIVE / UF_SPARSE untouched).
	freebsdUFImmutable uint32 = 0x00000002
	freebsdUFAppend    uint32 = 0x00000004
	freebsdUFNounlink  uint32 = 0x00000010
	freebsdUFReadonly  uint32 = 0x00001000
	freebsdSFImmutable uint32 = 0x00020000
	freebsdSFAppend    uint32 = 0x00040000
	freebsdSFNounlink  uint32 = 0x00100000
	bsdLockFlagsMask   uint32 = freebsdUFImmutable | freebsdUFAppend | freebsdUFNounlink |
		freebsdUFReadonly | freebsdSFImmutable | freebsdSFAppend | freebsdSFNounlink
)

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.EMLINK) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EFTYPE)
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
	return unix.Mknod(path, mode, rdev)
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

func resolveSysBin(name string, extraDirs ...string) (string, error) {
	searchDirs := append([]string{}, extraDirs...)
	searchDirs = append(searchDirs, "/opt/kerr/bin", "/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin")
	for _, dir := range searchDirs {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
			return cand, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s binary not found in system paths", name)
}

func resolveBSDTarBin() (string, error) {
	var candidates []string
	for _, name := range []string{"bsdtar", "tar"} {
		if p, err := resolveSysBin(name); err == nil {
			candidates = append(candidates, p)
		}
	}
	seen := make(map[string]bool)
	var lastFound string
	for _, bin := range candidates {
		if bin == "" || seen[bin] {
			continue
		}
		seen[bin] = true
		lastFound = bin
		out, err := exec.Command(bin, "--version").CombinedOutput()
		if err == nil {
			s := string(out)
			if strings.Contains(s, "bsdtar") || strings.Contains(s, "libarchive") {
				return bin, nil
			}
		}
	}
	if lastFound != "" {
		return "", fmt.Errorf("%s is not libarchive bsdtar", lastFound)
	}
	return "", errors.New("bsdtar binary not found in system paths")
}

// ResolveSSLRuntime locates and validates base FreeBSD OpenSSL (/usr/bin/openssl, -chacha20)
// or an optional LibreSSL override (/opt/kerr/bin/openssl or config openssl_bin, -chacha).
func ResolveSSLRuntime(cfg *Config) (*SSLRuntime, error) {
	ldPath := ""
	if cfg != nil && strings.TrimSpace(cfg.LDLibraryPath) != "" {
		ldPath = strings.TrimSpace(cfg.LDLibraryPath)
	} else if st, err := os.Stat(DefaultLDLibraryPath); err == nil && st.IsDir() {
		ldPath = DefaultLDLibraryPath
	}

	var candidates []string
	if cfg != nil && strings.TrimSpace(cfg.OpenSSLBin) != "" {
		candidates = append(candidates, strings.TrimSpace(cfg.OpenSSLBin))
	} else {
		if st, err := os.Stat("/opt/kerr/bin/openssl"); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
			candidates = append(candidates, "/opt/kerr/bin/openssl")
		}
		candidates = append(candidates, DefaultOpenSSLBin, "/usr/local/bin/openssl")
		if p, err := exec.LookPath("openssl"); err == nil {
			candidates = append(candidates, p)
		}
	}

	var lastErr error
	seen := make(map[string]bool)
	for _, bin := range candidates {
		if bin == "" || seen[bin] {
			continue
		}
		seen[bin] = true

		binLD := ""
		if strings.HasPrefix(bin, "/opt/kerr/") || (cfg != nil && strings.TrimSpace(cfg.LDLibraryPath) != "") {
			binLD = ldPath
		}

		cmd := exec.Command(bin, "version")
		if binLD != "" {
			cmd.Env = applyLDLibraryPath(os.Environ(), binLD)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			lastErr = fmt.Errorf("execute %s version: %w", bin, err)
			continue
		}

		ver := strings.TrimSpace(string(out))
		fields := strings.Fields(ver)
		if len(fields) == 0 {
			lastErr = fmt.Errorf("empty version output from %s", bin)
			continue
		}

		var provider string
		var cipherChoices []string
		switch {
		case fields[0] == "LibreSSL":
			provider = "LibreSSL"
			cipherChoices = []string{"-chacha", "-chacha20"}
		case strings.HasPrefix(fields[0], "OpenSSL"):
			provider = "OpenSSL"
			cipherChoices = []string{"-chacha20", "-chacha"}
		default:
			lastErr = fmt.Errorf("unsupported SSL implementation %q at %s", ver, bin)
			continue
		}

		selectedCipher := ""
		for _, flagName := range cipherChoices {
			if probeCipherSupport(bin, binLD, flagName) {
				selectedCipher = flagName
				break
			}
		}
		if selectedCipher == "" {
			lastErr = fmt.Errorf("%s (%s) does not support ChaCha20 stream encryption with PBKDF2", bin, ver)
			continue
		}

		return &SSLRuntime{
			Binary:        bin,
			Version:       ver,
			Provider:      provider,
			CipherFlag:    selectedCipher,
			LDLibraryPath: binLD,
		}, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("neither OpenSSL nor LibreSSL binary found")
}

func cCharsToString[T ~int8 | ~uint8](buf []T) string {
	out := make([]byte, 0, len(buf))
	for _, c := range buf {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

func loadFreeBSDFstabMap() map[string]string {
	specByMount := make(map[string]string)
	raw, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return specByMount
	}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] != "none" {
			mnt := filepath.Clean(unescapeMountOctal(fields[1]))
			spec := unescapeMountOctal(fields[0])
			specByMount[mnt] = spec
		}
	}
	return specByMount
}

func unescapeMountOctal(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func hasMountOption(opts, target string) bool {
	for _, part := range strings.Split(opts, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

// ListMounts queries FreeBSD's kernel mount table via getfsstat(2) without spawning child processes,
// preserving exact ZFS dataset names (including spaces) and cross-referencing /etc/fstab specs.
func ListMounts() ([]MountInfo, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat count: %w", err)
	}
	if n <= 0 {
		return nil, nil
	}
	buf := make([]unix.Statfs_t, n+16)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat read: %w", err)
	}

	fstabMap := loadFreeBSDFstabMap()
	mounts := make([]MountInfo, 0, n)

	for i := 0; i < n; i++ {
		stfs := &buf[i]
		fsType := strings.TrimSpace(cCharsToString(stfs.Fstypename[:]))
		dev := strings.TrimSpace(cCharsToString(stfs.Mntfromname[:]))
		mntPoint := filepath.Clean(strings.TrimSpace(cCharsToString(stfs.Mntonname[:])))
		if fsType == "" || mntPoint == "" {
			continue
		}

		canonDev := dev
		if strings.HasPrefix(dev, "/dev/") {
			if resolved, rErr := filepath.EvalSymlinks(dev); rErr == nil && resolved != "" {
				canonDev = resolved
			}
		}

		var optParts []string
		flags := uint64(stfs.Flags)
		if (flags & uint64(unix.MNT_RDONLY)) != 0 {
			optParts = append(optParts, "ro")
		} else {
			optParts = append(optParts, "rw")
		}
		if (flags & uint64(unix.MNT_LOCAL)) != 0 {
			optParts = append(optParts, "local")
		}
		if (flags & uint64(unix.MNT_SOFTDEP)) != 0 {
			optParts = append(optParts, "softdep")
		}
		if (flags & freebsdMNTSUJ) != 0 {
			optParts = append(optParts, "suj")
		}

		duid := ""
		if spec := fstabMap[mntPoint]; spec != "" && spec != dev && spec != canonDev {
			duid = spec
		} else if fsType == "ufs" && (stfs.Fsid.Val[0] != 0 || stfs.Fsid.Val[1] != 0) {
			ufsidDev := fmt.Sprintf("/dev/ufsid/%08x%08x", uint32(stfs.Fsid.Val[0]), uint32(stfs.Fsid.Val[1]))
			if _, sErr := os.Stat(ufsidDev); sErr == nil {
				duid = ufsidDev
			}
		}

		info := MountInfo{
			MountPoint:      mntPoint,
			Device:          dev,
			CanonicalDevice: canonDev,
			RawDevice:       deriveRawDevice(canonDev),
			DUID:            duid,
			FSType:          fsType,
			Options:         strings.Join(optParts, ","),
		}
		var st unix.Stat_t
		if err := unix.Stat(mntPoint, &st); err == nil {
			info.DevID = uint64(st.Dev)
		}
		mounts = append(mounts, info)
	}
	return mounts, nil
}

// ValidateDumpMount verifies the FreeBSD mountpoint is UFS2 (`ufs`) or an OpenZFS dataset root (`zfs`)
// and confirms base-system runtime utilities exist.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	switch mnt.FSType {
	case "nullfs":
		return fmt.Errorf("nullfs mount %s (source %s) is a directory bind mount, not a filesystem root", mnt.MountPoint, mnt.Device)

	case "ufs":
		for _, bin := range []string{freebsdDumpBin, freebsdRestoreBin} {
			if _, err := os.Stat(bin); err != nil {
				return fmt.Errorf("required base binary %s missing: %w", bin, err)
			}
		}
		return nil

	case "zfs":
		dataset := strings.TrimSpace(mnt.Device)
		if dataset == "" || strings.HasPrefix(dataset, "/") {
			return fmt.Errorf("zfs mount %s has invalid dataset identifier %q", mnt.MountPoint, mnt.Device)
		}
		if strings.Contains(dataset, "@") {
			return fmt.Errorf("zfs mount %s (%s) is a read-only snapshot mount, not a live dataset", mnt.MountPoint, dataset)
		}
		if _, err := resolveSysBin("zfs"); err != nil {
			return fmt.Errorf("zfs filesystem %s requires base /sbin/zfs: %w", mnt.MountPoint, err)
		}
		if _, err := resolveBSDTarBin(); err != nil {
			return fmt.Errorf("zfs filesystem %s requires base bsdtar: %w", mnt.MountPoint, err)
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (FreeBSD kerr supports ufs via /sbin/dump and zfs via zfs snapshot + bsdtar)", mnt.MountPoint, mnt.FSType)
	}
}

// CheckLocalBaseline verifies whether a shared multi-target snapshot chain matches FreeBSD /etc/dumpdates.
func CheckLocalBaseline(cfg *Config, mnt *MountInfo, chain []SnapshotRecord) (time.Time, int, bool) {
	if mnt == nil || len(chain) == 0 {
		return time.Time{}, 0, false
	}
	dumpDatesPath := DefaultDumpDatesPath
	if cfg != nil {
		dumpDatesPath = cfg.EffectiveDumpDatesPath()
	}
	entries, _ := ReadDumpDates(dumpDatesPath)
	baseSnap := chain[len(chain)-1]

	switch mnt.FSType {
	case "ufs":
		if len(entries) == 0 {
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
		for _, e := range entries {
			if mnt.MatchesDumpIdent(e.Ident) && e.Level <= baseSnap.Meta.Level && e.Time.After(baseEntry.Time.Add(2*time.Minute)) {
				return time.Time{}, 0, false
			}
		}
		return baseEntry.Time, 0, true

	case "zfs":
		if matched, ok := FindMatchingDumpDate(entries, mnt, baseSnap.Meta.Level, baseSnap.Meta.Timestamp); ok {
			return matched.Time, 0, true
		}
		return baseSnap.Meta.Timestamp, 0, true

	default:
		return time.Time{}, 0, false
	}
}

// ReconcileLocalBaseline aligns /etc/dumpdates with the resolved shared baseline chain before dumping.
func ReconcileLocalBaseline(cfg *Config, mnt *MountInfo, chain []SnapshotRecord, refTime time.Time, fullDump bool) error {
	dumpDatesPath := DefaultDumpDatesPath
	if cfg != nil {
		dumpDatesPath = cfg.EffectiveDumpDatesPath()
	}
	if fullDump || len(chain) == 0 {
		return PruneDumpDatesAfter(dumpDatesPath, mnt, -1, time.Time{})
	}
	baseLevel := chain[len(chain)-1].Meta.Level
	if err := PruneDumpDatesAfter(dumpDatesPath, mnt, baseLevel, refTime); err != nil {
		return err
	}
	if mnt != nil && mnt.FSType == "zfs" {
		entries, _ := ReadDumpDates(dumpDatesPath)
		for _, link := range chain {
			if _, ok := FindMatchingDumpDate(entries, mnt, link.Meta.Level, link.Meta.Timestamp); !ok {
				_ = UpdateDumpDate(dumpDatesPath, mnt, link.Meta.Level, link.Meta.Timestamp)
			}
		}
	}
	return nil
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

// BuildDumpPipeline constructs a FreeBSD UFS2 `/sbin/dump` + `/sbin/restore -t -v` pipeline
// or an atomic OpenZFS `zfs snapshot` + base `bsdtar` (`pax`) pipeline.
func BuildDumpPipeline(ctx context.Context, cfg *Config, mnt *MountInfo, _ ArchiveMeta, level int, refTime time.Time, fullDump bool) (*DumpPipeline, error) {
	if err := ValidateDumpMount(mnt); err != nil {
		return nil, err
	}
	dumpDatesFile := DefaultDumpDatesPath
	dbDir := DefaultDBDir
	if cfg != nil {
		dumpDatesFile = cfg.EffectiveDumpDatesPath()
		dbDir = cfg.EffectiveDBDir()
	}
	if err := os.MkdirAll(filepath.Dir(dumpDatesFile), 0755); err == nil {
		if f, oErr := os.OpenFile(dumpDatesFile, os.O_CREATE|os.O_RDWR, 0664); oErr == nil {
			_ = f.Close()
		}
	}

	if mnt.FSType == "ufs" {
		args := []string{fmt.Sprintf("-%d", level), "-a"}
		isRW := !hasMountOption(mnt.Options, "ro")
		isSUJ := hasMountOption(mnt.Options, "suj")
		if isRW && !isSUJ {
			args = append(args, "-L")
		} else if isRW && isSUJ {
			Logf(cfg, "notice: ufs mount %s uses journaled soft-updates (SU+J); running live dump without -L snapshot (disable SU+J via 'tunefs -j disable' for mksnap_ffs snapshots)", mnt.MountPoint)
		}

		// Pass the GEOM device path (e.g. /dev/vtbd0p2) rather than mnt.MountPoint: FreeBSD's /sbin/dump
		// only resolves mountpoints listed in /etc/fstab (via getfsfile), whereas passing the device path
		// queries the live kernel mount table (getmntinfo/getmntpt) for both fstab and dynamic mounts.
		dumpTarget := strings.TrimSpace(mnt.CanonicalDevice)
		if dumpTarget == "" {
			dumpTarget = strings.TrimSpace(mnt.Device)
		}
		if dumpTarget == "" {
			dumpTarget = mnt.MountPoint
		}
		args = append(args, "-u", "-D", dumpDatesFile, "-f", "-", dumpTarget)

		dumpCmd := exec.CommandContext(ctx, freebsdDumpBin, args...)
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, freebsdRestoreBin, "-t", "-v", "-f", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "freebsd-ufs-dump",
			DumpCmd:         dumpCmd,
			TocCmd:          tocCmd,
			ParseTOC:        parseRestoreTVOutput,
			RecordDumpDates: false,
		}, nil
	}

	zfsBin, err := resolveSysBin("zfs")
	if err != nil {
		return nil, err
	}
	tarBin, err := resolveBSDTarBin()
	if err != nil {
		return nil, err
	}
	return buildZFSTarDumpPipeline(ctx, cfg, mnt, zfsBin, tarBin, TarBSD, "freebsd-zfs-tar", level, refTime, fullDump, dbDir)
}

// BuildRestoreCmd auto-detects POSIX `pax`/`ustar` tar streams (`bsdtar`) vs. UFS2 `dump` streams (`/sbin/restore`).
func BuildRestoreCmd(ctx context.Context, magicHeader []byte, stageDir string, mountPoint string, markedPaths []string, fullSnapshot bool) (*exec.Cmd, error) {
	if len(magicHeader) >= len(xfsDumpMagic) && string(magicHeader[:len(xfsDumpMagic)]) == xfsDumpMagic {
		return nil, errors.New("archive is a Linux xfsdump stream; restore on a Linux host with xfsrestore")
	}

	isTar := isTarStream(magicHeader)
	if !isTar && len(magicHeader) == 0 {
		if mnt, err := ResolveMount(mountPoint); err == nil && mnt.FSType == "zfs" {
			isTar = true
		}
	}

	if isTar {
		tarBin, err := resolveBSDTarBin()
		if err != nil {
			return nil, fmt.Errorf("archive is a POSIX tar stream: %w", err)
		}
		args := buildTarRestoreArgs(TarBSD, stageDir, markedPaths, fullSnapshot)
		cmd := exec.CommandContext(ctx, tarBin, args...)
		cmd.Dir = stageDir
		cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
		return cmd, nil
	}

	if _, err := os.Stat(freebsdRestoreBin); err != nil {
		return nil, fmt.Errorf("archive is a UFS/BSD dump stream: %w", err)
	}
	// FreeBSD /sbin/restore -x performs literal lookupname() symbol-table matching on non-interactive CLI args.
	args := []string{"-x", "-y", "-f", "-"}
	if !fullSnapshot && len(markedPaths) > 0 {
		for _, p := range markedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
			if cleanRel != "" {
				args = append(args, "./"+cleanRel)
			}
		}
	}
	cmd := exec.CommandContext(ctx, freebsdRestoreBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit allows selective chain restores on bsdtar archives where a marked file
// existed in an earlier level and is absent (`Not found in archive`, exit code 1) in a later incremental level.
func IsBenignRestoreExit(cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	return isBenignTarRestoreExit(TarBSD, cmd, waitErr, stderr, markedPaths, fullSnapshot)
}

// ProbeHostTools reports availability of FreeBSD UFS2 and OpenZFS base-system tools for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	for _, item := range [][2]string{
		{"ufs dump", freebsdDumpBin},
		{"ufs restore", freebsdRestoreBin},
	} {
		if _, err := os.Stat(item[1]); err != nil {
			lines = append(lines, fmt.Sprintf("%-11s: MISSING (%s)", item[0], item[1]))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: READY — %s", item[0], item[1]))
		}
	}
	if zfsPath, err := resolveSysBin("zfs"); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s", "zfs", zfsPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (zfs)", "zfs"))
	}
	if tarPath, err := resolveBSDTarBin(); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (bsdtar)", "bsdtar", tarPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%v)", "bsdtar", err))
	}
	return lines
}
