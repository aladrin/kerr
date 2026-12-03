//go:build netbsd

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
	PlatformName         = "NetBSD"
	DefaultDumpDatesPath = "/etc/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = "/usr/bin/openssl"
	DefaultLDLibraryPath = "/opt/kerr/lib"

	netbsdDumpBin    = "/sbin/dump"
	netbsdRestoreBin = "/sbin/restore"
	netbsdMountBin   = "/sbin/mount"
	netbsdUmountBin  = "/sbin/umount"
	xfsDumpMagic     = "xFSdump0"

	// NetBSD <sys/stat.h> chflags(2) lock bits.
	netbsdUFImmutable uint32 = 0x00000002
	netbsdUFAppend    uint32 = 0x00000004
	netbsdSFImmutable uint32 = 0x00020000
	netbsdSFAppend    uint32 = 0x00040000
	bsdLockFlagsMask  uint32 = netbsdUFImmutable | netbsdUFAppend | netbsdSFImmutable | netbsdSFAppend
)

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.EFTYPE) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK)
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

func resolveSysBin(name string, extraDirs ...string) (string, error) {
	searchDirs := append([]string{}, extraDirs...)
	searchDirs = append(searchDirs, "/opt/kerr/bin", "/sbin", "/bin", "/usr/sbin", "/usr/bin", "/usr/pkg/sbin", "/usr/pkg/bin", "/usr/local/sbin", "/usr/local/bin")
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
	return "", errors.New("bsdtar (/bin/tar) binary not found in system paths")
}

// ResolveSSLRuntime locates and validates base NetBSD OpenSSL (/usr/bin/openssl, -chacha20)
// or an optional LibreSSL/pkgsrc override (/opt/kerr/bin/openssl, /usr/pkg/bin/openssl).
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
		candidates = append(candidates, DefaultOpenSSLBin, "/usr/pkg/bin/openssl", "/usr/local/bin/openssl")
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

func unescapeNetBSDFstabOctal(s string) string {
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

func loadNetBSDFstabMap() map[string]string {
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
			mnt := filepath.Clean(unescapeNetBSDFstabOctal(fields[1]))
			spec := unescapeNetBSDFstabOctal(fields[0])
			specByMount[mnt] = spec
		}
	}
	return specByMount
}

func hasNetBSDMountOpt(opts, target string) bool {
	for _, part := range strings.Split(opts, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

func hasNetBSDFSSDevice() bool {
	matches, err := filepath.Glob("/dev/fss[0-9]*")
	return err == nil && len(matches) > 0
}

// ListMounts parses NetBSD `/sbin/mount` output (`<dev> on /<mnt> type <fstype> (<opts>)`)
// and cross-references `/etc/fstab` `NAME=` wedge specs.
func ListMounts() ([]MountInfo, error) {
	out, err := exec.Command(netbsdMountBin).Output()
	if err != nil {
		return nil, fmt.Errorf("execute %s: %w", netbsdMountBin, err)
	}
	fstabMap := loadNetBSDFstabMap()
	var mounts []MountInfo

	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		idxType := strings.LastIndex(line, " type ")
		if idxType == -1 {
			continue
		}
		left := line[:idxType]
		right := strings.TrimSpace(line[idxType+6:])

		idxOn := strings.Index(left, " on /")
		if idxOn == -1 {
			continue
		}
		dev := strings.TrimSpace(left[:idxOn])
		mntPoint := filepath.Clean(strings.TrimSpace(left[idxOn+4:]))

		fsType := right
		rawOpts := ""
		if idxParen := strings.Index(right, " ("); idxParen != -1 && strings.HasSuffix(right, ")") {
			fsType = strings.TrimSpace(right[:idxParen])
			rawOpts = right[idxParen+2 : len(right)-1]
		}

		var optList []string
		isRO := false
		for _, o := range strings.Split(rawOpts, ",") {
			tok := strings.TrimSpace(o)
			if tok == "" {
				continue
			}
			if tok == "read-only" || tok == "ro" {
				isRO = true
			}
			optList = append(optList, tok)
		}
		if isRO && !hasNetBSDMountOpt(strings.Join(optList, ","), "ro") {
			optList = append([]string{"ro"}, optList...)
		} else if !isRO {
			optList = append([]string{"rw"}, optList...)
		}

		canonDev := dev
		if strings.HasPrefix(dev, "/dev/") {
			if resolved, rErr := filepath.EvalSymlinks(dev); rErr == nil && resolved != "" {
				canonDev = resolved
			}
		}

		duid := ""
		if spec := fstabMap[mntPoint]; spec != "" && spec != dev && spec != canonDev {
			duid = spec
		}

		info := MountInfo{
			MountPoint:      mntPoint,
			Device:          dev,
			CanonicalDevice: canonDev,
			RawDevice:       deriveRawDevice(canonDev),
			DUID:            duid,
			FSType:          fsType,
			Options:         strings.Join(optList, ","),
		}
		var st unix.Stat_t
		if err := unix.Stat(mntPoint, &st); err == nil {
			info.DevID = uint64(st.Dev)
		}
		mounts = append(mounts, info)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return mounts, nil
}

// ValidateDumpMount verifies the NetBSD mountpoint is `ffs` (FFSv1/FFSv2) or a live `zfs` dataset root.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	switch mnt.FSType {
	case "null":
		return fmt.Errorf("null mount %s (source %s) is a directory loopback mount, not a filesystem root", mnt.MountPoint, mnt.Device)

	case "ffs":
		for _, bin := range []string{netbsdDumpBin, netbsdRestoreBin} {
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
		if strings.Contains(dataset, "@") || strings.Contains(dataset, "/kerr_clone_kerr_") {
			return fmt.Errorf("zfs mount %s (%s) is a read-only snapshot/clone mount, not a live dataset", mnt.MountPoint, dataset)
		}
		if _, err := resolveSysBin("zfs"); err != nil {
			return fmt.Errorf("zfs filesystem %s requires base /sbin/zfs: %w", mnt.MountPoint, err)
		}
		if _, err := resolveBSDTarBin(); err != nil {
			return fmt.Errorf("zfs filesystem %s requires base /bin/tar (bsdtar): %w", mnt.MountPoint, err)
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (NetBSD kerr supports ffs via /sbin/dump and zfs via zfs snapshot + bsdtar)", mnt.MountPoint, mnt.FSType)
	}
}

// CheckLocalBaseline verifies whether a shared multi-target snapshot chain matches NetBSD /etc/dumpdates.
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
	case "ffs":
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

// BuildDumpPipeline constructs a NetBSD FFSv2 `/sbin/dump -X` + `/sbin/restore -t -v` pipeline
// or a NetBSD ZFS snapshot + ephemeral readonly clone + base `/bin/tar` (`bsdtar` `pax`) pipeline.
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

	if mnt.FSType == "ffs" {
		if filepath.Clean(dumpDatesFile) != DefaultDumpDatesPath {
			return nil, fmt.Errorf("NetBSD /sbin/dump always uses %s (custom dumpdates_file %q is unsupported on ffs)", DefaultDumpDatesPath, dumpDatesFile)
		}
		args := []string{fmt.Sprintf("-%d", level), "-a"}
		isRO := hasNetBSDMountOpt(mnt.Options, "ro")
		if !isRO {
			if hasNetBSDFSSDevice() {
				args = append(args, "-X")
			} else {
				Logf(cfg, "notice: no /dev/fss* snapshot devices present for %s; running live ffs dump without -X", mnt.MountPoint)
			}
		}
		dumpTarget := strings.TrimSpace(mnt.CanonicalDevice)
		if dumpTarget == "" {
			dumpTarget = strings.TrimSpace(mnt.Device)
		}
		if dumpTarget == "" {
			dumpTarget = mnt.MountPoint
		}
		args = append(args, "-u", "-f", "-", dumpTarget)

		dumpCmd := exec.CommandContext(ctx, netbsdDumpBin, args...)
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, netbsdRestoreBin, "-t", "-v", "-f", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "netbsd-ffs-dump",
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
	umountBin, _ := resolveSysBin("umount")
	if umountBin == "" {
		umountBin = netbsdUmountBin
	}
	return buildNetBSDZFSCloneTarDumpPipeline(ctx, cfg, mnt, zfsBin, umountBin, tarBin, "netbsd-zfs-tar", level, refTime, fullDump, dbDir)
}

// BuildRestoreCmd auto-detects POSIX `pax`/`ustar` tar streams (`bsdtar`) vs. FFS `dump` streams (`/sbin/restore`).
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

	if _, err := os.Stat(netbsdRestoreBin); err != nil {
		return nil, fmt.Errorf("archive is an FFS/BSD dump stream: %w", err)
	}
	// NetBSD /sbin/restore -x performs literal symbol-table matching on non-interactive CLI args.
	args := []string{"-x", "-y", "-f", "-"}
	if !fullSnapshot && len(markedPaths) > 0 {
		for _, p := range markedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
			if cleanRel != "" {
				args = append(args, "./"+cleanRel)
			}
		}
	}
	cmd := exec.CommandContext(ctx, netbsdRestoreBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit allows selective chain restores on bsdtar archives where a marked file
// existed in an earlier level and is absent (`Not found in archive`, exit code 1) in a later incremental level.
func IsBenignRestoreExit(cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	return isBenignTarRestoreExit(TarBSD, cmd, waitErr, stderr, markedPaths, fullSnapshot)
}

// ProbeHostTools reports availability of NetBSD FFSv2 and ZFS base-system tools for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	for _, item := range [][2]string{
		{"ffs dump", netbsdDumpBin},
		{"ffs restore", netbsdRestoreBin},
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
