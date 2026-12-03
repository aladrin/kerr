//go:build dragonfly

package main

import (
	"bufio"
	"bytes"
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
	PlatformName         = "DragonFly"
	DefaultDumpDatesPath = "/etc/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = "/usr/bin/openssl"
	DefaultLDLibraryPath = "/opt/kerr/lib"

	dflyHammer2Bin   = "/sbin/hammer2"
	dflyMountH2Bin   = "/sbin/mount_hammer2"
	dflyUmountBin    = "/sbin/umount"
	dflyDumpBin      = "/sbin/dump"
	dflyRestoreBin   = "/sbin/restore"
	xfsDumpMagic     = "xFSdump0"
	dflyMaxTapeBlock = "1048576000" // 1 TiB in 1 KiB blocks so DragonFly dump(8) never prompts for volume 2

	// DragonFly BSD <sys/stat.h> chflags(2) lock bits.
	dflyUFImmutable  uint32 = 0x00000002
	dflyUFAppend     uint32 = 0x00000004
	dflyUFNounlink   uint32 = 0x00000010
	dflySFImmutable  uint32 = 0x00020000
	dflySFAppend     uint32 = 0x00040000
	dflySFNounlink   uint32 = 0x00100000
	bsdLockFlagsMask uint32 = dflyUFImmutable | dflyUFAppend | dflyUFNounlink |
		dflySFImmutable | dflySFAppend | dflySFNounlink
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

// ResolveSSLRuntime locates and validates base DragonFly LibreSSL (/usr/bin/openssl, -chacha)
// or an optional OpenSSL/LibreSSL override (/opt/kerr/bin/openssl, /usr/local/bin/openssl).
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
	return nil, errors.New("neither LibreSSL nor OpenSSL binary found")
}

func dflyCBytesToString(buf []byte) string {
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i])
		}
	}
	return string(buf)
}

func unescapeDFlyFstabOctal(s string) string {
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

func loadDFlyFstabMap() map[string]string {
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
			mnt := filepath.Clean(unescapeDFlyFstabOctal(fields[1]))
			spec := unescapeDFlyFstabOctal(fields[0])
			specByMount[mnt] = spec
		}
	}
	return specByMount
}

func normalizeDFlyDevice(dev, fsType string) string {
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return ""
	}
	if fsType == "hammer2" {
		basePart := dev
		pfsSuffix := ""
		if at := strings.IndexByte(dev, '@'); at >= 0 {
			basePart = dev[:at]
			pfsSuffix = dev[at:]
		}
		if basePart != "" && !strings.HasPrefix(basePart, "/") {
			cand := "/dev/" + basePart
			if _, err := os.Stat(cand); err == nil {
				basePart = cand
			}
		}
		if strings.HasPrefix(basePart, "/dev/") {
			if resolved, rErr := filepath.EvalSymlinks(basePart); rErr == nil && resolved != "" {
				basePart = resolved
			}
		}
		return basePart + pfsSuffix
	}

	if !strings.HasPrefix(dev, "/") {
		cand := "/dev/" + dev
		if _, err := os.Stat(cand); err == nil {
			dev = cand
		}
	}
	if strings.HasPrefix(dev, "/dev/") {
		if resolved, rErr := filepath.EvalSymlinks(dev); rErr == nil && resolved != "" {
			return resolved
		}
	}
	return dev
}

func hasDFlyMountOpt(opts, target string) bool {
	for _, part := range strings.Split(opts, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

func isHAMMER2SnapshotPFS(mountPoint, pfsLabel string) bool {
	if pfsLabel == "" {
		return false
	}
	if _, ok := parseKerrSnapPID(pfsLabel, "kerr_"); ok {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dflyHammer2Bin, "-s", mountPoint, "pfs-list").Output()
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[0] == "SNAPSHOT" && fields[len(fields)-1] == pfsLabel {
			return true
		}
	}
	return false
}

// ListMounts queries DragonFly BSD's kernel mount table via getfsstat(2) and cross-references /etc/fstab.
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

	fstabMap := loadDFlyFstabMap()
	mounts := make([]MountInfo, 0, n)

	for i := 0; i < n; i++ {
		stfs := &buf[i]
		fsType := strings.TrimSpace(dflyCBytesToString(stfs.Fstypename[:]))
		dev := strings.TrimSpace(dflyCBytesToString(stfs.Mntfromname[:]))
		mntPoint := filepath.Clean(strings.TrimSpace(dflyCBytesToString(stfs.Mntonname[:])))
		if fsType == "" || mntPoint == "" {
			continue
		}

		canonDev := normalizeDFlyDevice(dev, fsType)

		var optParts []string
		flags := uint64(uint32(stfs.Flags))
		if (flags & uint64(unix.MNT_RDONLY)) != 0 {
			optParts = append(optParts, "ro")
		} else {
			optParts = append(optParts, "rw")
		}
		if (flags & uint64(unix.MNT_LOCAL)) != 0 {
			optParts = append(optParts, "local")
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

// ValidateDumpMount verifies the DragonFly BSD mountpoint is a live `hammer2` PFS or `ufs` partition.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	switch mnt.FSType {
	case "null":
		return fmt.Errorf("null mount %s (source %s) is a directory bind mount, not a filesystem root", mnt.MountPoint, mnt.Device)

	case "hammer2":
		pfsLabel := ""
		if at := strings.IndexByte(mnt.Device, '@'); at >= 0 {
			pfsLabel = mnt.Device[at+1:]
		}
		if hasDFlyMountOpt(mnt.Options, "ro") && isHAMMER2SnapshotPFS(mnt.MountPoint, pfsLabel) {
			return fmt.Errorf("hammer2 mount %s (%s) is a read-only snapshot PFS mount, not a live filesystem", mnt.MountPoint, mnt.Device)
		}
		for _, bin := range []string{dflyHammer2Bin, dflyMountH2Bin, dflyUmountBin} {
			if _, err := os.Stat(bin); err != nil {
				return fmt.Errorf("required base binary %s missing: %w", bin, err)
			}
		}
		if _, err := resolveBSDTarBin(); err != nil {
			return fmt.Errorf("hammer2 filesystem %s requires base bsdtar: %w", mnt.MountPoint, err)
		}
		return nil

	case "ufs":
		for _, bin := range []string{dflyDumpBin, dflyRestoreBin} {
			if _, err := os.Stat(bin); err != nil {
				return fmt.Errorf("required base binary %s missing: %w", bin, err)
			}
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (DragonFly kerr supports hammer2 via hammer2 snapshot + bsdtar and ufs via /sbin/dump)", mnt.MountPoint, mnt.FSType)
	}
}

// CheckLocalBaseline verifies whether a shared multi-target snapshot chain matches DragonFly /etc/dumpdates.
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

	case "hammer2":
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
	if mnt != nil && mnt.FSType == "hammer2" {
		entries, _ := ReadDumpDates(dumpDatesPath)
		for _, link := range chain {
			if _, ok := FindMatchingDumpDate(entries, mnt, link.Meta.Level, link.Meta.Timestamp); !ok {
				_ = UpdateDumpDate(dumpDatesPath, mnt, link.Meta.Level, link.Meta.Timestamp)
			}
		}
	}
	return nil
}

// BuildDumpPipeline constructs an atomic DragonFly HAMMER2 PFS snapshot + base `bsdtar` pipeline
// or a DragonFly UFS1 `/sbin/dump` + `/sbin/restore -t -v` pipeline.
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
		dumpTarget := strings.TrimSpace(mnt.CanonicalDevice)
		if dumpTarget == "" {
			dumpTarget = strings.TrimSpace(mnt.Device)
		}
		if dumpTarget == "" {
			dumpTarget = mnt.MountPoint
		}
		args := []string{
			fmt.Sprintf("-%d", level),
			"-B", dflyMaxTapeBlock,
			"-u",
			"-D", dumpDatesFile,
			"-f", "-",
			dumpTarget,
		}
		dumpCmd := exec.CommandContext(ctx, dflyDumpBin, args...)
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, dflyRestoreBin, "-t", "-v", "-f", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "dragonfly-ufs-dump",
			DumpCmd:         dumpCmd,
			TocCmd:          tocCmd,
			ParseTOC:        parseRestoreTVOutput,
			RecordDumpDates: false,
		}, nil
	}

	tarBin, err := resolveBSDTarBin()
	if err != nil {
		return nil, err
	}
	return buildHAMMER2TarDumpPipeline(
		ctx,
		cfg,
		mnt,
		dflyHammer2Bin,
		dflyMountH2Bin,
		dflyUmountBin,
		tarBin,
		"dragonfly-hammer2-tar",
		level,
		refTime,
		fullDump,
		dbDir,
	)
}

// BuildRestoreCmd auto-detects POSIX `pax`/`ustar` tar streams (`bsdtar`) vs. UFS `dump` streams (`/sbin/restore`).
func BuildRestoreCmd(ctx context.Context, magicHeader []byte, stageDir string, mountPoint string, markedPaths []string, fullSnapshot bool) (*exec.Cmd, error) {
	if len(magicHeader) >= len(xfsDumpMagic) && string(magicHeader[:len(xfsDumpMagic)]) == xfsDumpMagic {
		return nil, errors.New("archive is a Linux xfsdump stream; restore on a Linux host with xfsrestore")
	}

	isTar := isTarStream(magicHeader)
	if !isTar && len(magicHeader) == 0 {
		if mnt, err := ResolveMount(mountPoint); err == nil && mnt.FSType == "hammer2" {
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

	if _, err := os.Stat(dflyRestoreBin); err != nil {
		return nil, fmt.Errorf("archive is a UFS/BSD dump stream: %w", err)
	}
	// DragonFly /sbin/restore -x performs literal lookupname() symbol-table matching on non-interactive CLI args.
	args := []string{"-x", "-y", "-f", "-"}
	if !fullSnapshot && len(markedPaths) > 0 {
		for _, p := range markedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
			if cleanRel != "" {
				args = append(args, "./"+cleanRel)
			}
		}
	}
	cmd := exec.CommandContext(ctx, dflyRestoreBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit allows selective chain restores on bsdtar archives where a marked file
// existed in an earlier level and is absent (`Not found in archive`, exit code 1) in a later incremental level.
func IsBenignRestoreExit(cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	return isBenignTarRestoreExit(TarBSD, cmd, waitErr, stderr, markedPaths, fullSnapshot)
}

// ProbeHostTools reports availability of DragonFly HAMMER2 and UFS base-system tools for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	if _, err := os.Stat(dflyHammer2Bin); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s", "hammer2", dflyHammer2Bin))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: MISSING (%s)", "hammer2", dflyHammer2Bin))
	}
	if tarPath, err := resolveBSDTarBin(); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (bsdtar)", "bsdtar", tarPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%v)", "bsdtar", err))
	}
	for _, item := range [][2]string{
		{"ufs dump", dflyDumpBin},
		{"ufs restore", dflyRestoreBin},
	} {
		if _, err := os.Stat(item[1]); err != nil {
			lines = append(lines, fmt.Sprintf("%-11s: MISSING (%s)", item[0], item[1]))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: READY — %s", item[0], item[1]))
		}
	}
	return lines
}
