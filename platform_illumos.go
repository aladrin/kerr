//go:build illumos

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	PlatformName         = "illumos"
	DefaultDumpDatesPath = "/etc/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = ""
	DefaultLDLibraryPath = "/opt/kerr/lib"

	illumosMntTabPath = "/etc/mnttab"
	xfsDumpMagic      = "xFSdump0"
)

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TCGETS)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TCSETS, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK)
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

func prepareOverwriteFlags(_, _ string, _ *unix.Stat_t) uint32 {
	return 0
}

func restoreCommittedFlags(_ string, _ *unix.Stat_t, _ uint32) {}

func removeStageDirAll(stageDir string) {
	if os.RemoveAll(stageDir) == nil {
		return
	}
	var walkChmod func(p string)
	walkChmod = func(p string) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() {
			return
		}
		_ = os.Chmod(p, 0700)
		entries, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, de := range entries {
			if de.IsDir() {
				walkChmod(filepath.Join(p, de.Name()))
			}
		}
	}
	walkChmod(stageDir)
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
	searchDirs = append(searchDirs,
		"/opt/kerr/bin",
		"/sbin",
		"/bin",
		"/usr/sbin",
		"/usr/bin",
		"/usr/gnu/bin",
		"/opt/ooce/bin",
		"/opt/local/sbin",
		"/opt/local/bin",
		"/usr/local/sbin",
		"/usr/local/bin",
	)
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

// resolveIllumosTar prefers libarchive `bsdtar` (which preserves ZFS NFSv4 ACLs, xattrs, and sparse files
// natively on illumos) and falls back to GNU `gtar` when `bsdtar` is not installed.
func resolveIllumosTar() (string, TarDialect, error) {
	var bsdCands []string
	for _, name := range []string{"bsdtar"} {
		if p, err := resolveSysBin(name); err == nil {
			bsdCands = append(bsdCands, p)
		}
	}
	seen := make(map[string]bool)
	for _, bin := range bsdCands {
		if bin == "" || seen[bin] {
			continue
		}
		seen[bin] = true
		out, err := exec.Command(bin, "--version").CombinedOutput()
		if err == nil {
			s := string(out)
			if strings.Contains(s, "bsdtar") || strings.Contains(s, "libarchive") {
				return bin, TarBSD, nil
			}
		}
	}

	var gnuCands []string
	for _, cand := range []string{"/usr/gnu/bin/tar", "/bin/gtar", "/usr/bin/gtar", "/opt/ooce/bin/gtar", "/opt/local/bin/gtar"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
			gnuCands = append(gnuCands, cand)
		}
	}
	if p, err := resolveSysBin("gtar"); err == nil {
		gnuCands = append(gnuCands, p)
	}
	for _, bin := range gnuCands {
		if bin == "" || seen[bin] {
			continue
		}
		seen[bin] = true
		out, err := exec.Command(bin, "--version").CombinedOutput()
		if err == nil && strings.Contains(string(out), "GNU tar") {
			return bin, TarGNU, nil
		}
	}
	return "", TarBSD, errors.New("neither libarchive bsdtar nor GNU gtar found in system paths")
}

// ResolveSSLRuntime auto-discovers OpenSSL 3.x / 1.1+ or LibreSSL across OpenIndiana (`/usr/openssl/3/bin/openssl`),
// OmniOS (`/usr/bin/openssl`, `/opt/ooce/bin/openssl`), SmartOS (`/opt/local/bin/openssl`), and `/opt/kerr/bin/openssl`,
// automatically skipping legacy Solaris/OI `/usr/bin/openssl` 1.0.2 when it lacks ChaCha20 + PBKDF2.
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
		if matches, gErr := filepath.Glob("/usr/openssl/*/bin/openssl"); gErr == nil && len(matches) > 0 {
			sort.Sort(sort.Reverse(sort.StringSlice(matches)))
			candidates = append(candidates, matches...)
		}
		candidates = append(candidates,
			"/opt/ooce/bin/openssl",
			"/opt/local/bin/openssl",
			"/usr/local/bin/openssl",
			"/usr/bin/openssl",
		)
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
	return nil, errors.New("neither OpenSSL 1.1+/3.x nor LibreSSL binary found")
}

func unescapeMntTabOctal(s string) string {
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

// ListMounts parses illumos `/etc/mnttab` (`special\tmount_point\tfstype\tmntopts\ttime`) in pure Go,
// preserving ZFS dataset names containing spaces.
func ListMounts() ([]MountInfo, error) {
	raw, err := os.ReadFile(illumosMntTabPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", illumosMntTabPath, err)
	}
	var mounts []MountInfo
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 4 {
			continue
		}
		dev := unescapeMntTabOctal(fields[0])
		mntPoint := filepath.Clean(unescapeMntTabOctal(fields[1]))
		fsType := strings.TrimSpace(fields[2])
		opts := strings.TrimSpace(fields[3])
		if fsType == "" || mntPoint == "" {
			continue
		}

		canonDev := dev
		if strings.HasPrefix(dev, "/dev/") {
			if resolved, rErr := filepath.EvalSymlinks(dev); rErr == nil && resolved != "" {
				canonDev = resolved
			}
		}

		info := MountInfo{
			MountPoint:      mntPoint,
			Device:          dev,
			CanonicalDevice: canonDev,
			RawDevice:       deriveRawDevice(canonDev),
			FSType:          fsType,
			Options:         opts,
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

// ValidateDumpMount verifies the illumos mountpoint is a live OpenZFS (`zfs`) dataset root.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	switch mnt.FSType {
	case "lofs":
		return fmt.Errorf("lofs mount %s (source %s) is a loopback directory mount, not a filesystem root", mnt.MountPoint, mnt.Device)

	case "zfs":
		dataset := strings.TrimSpace(mnt.Device)
		if dataset == "" || strings.HasPrefix(dataset, "/") {
			return fmt.Errorf("zfs mount %s has invalid dataset identifier %q", mnt.MountPoint, mnt.Device)
		}
		if strings.Contains(dataset, "@") {
			return fmt.Errorf("zfs mount %s (%s) is a read-only snapshot mount, not a live dataset", mnt.MountPoint, dataset)
		}
		if _, err := resolveSysBin("zfs"); err != nil {
			return fmt.Errorf("zfs filesystem %s requires /sbin/zfs: %w", mnt.MountPoint, err)
		}
		if _, _, err := resolveIllumosTar(); err != nil {
			return fmt.Errorf("zfs filesystem %s requires bsdtar or GNU gtar: %w", mnt.MountPoint, err)
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (illumos kerr supports zfs datasets via zfs snapshot + bsdtar/gtar)", mnt.MountPoint, mnt.FSType)
	}
}

// CheckLocalBaseline verifies whether a shared multi-target ZFS snapshot chain aligns with /etc/dumpdates.
func CheckLocalBaseline(cfg *Config, mnt *MountInfo, chain []SnapshotRecord) (time.Time, int, bool) {
	if mnt == nil || len(chain) == 0 || mnt.FSType != "zfs" {
		return time.Time{}, 0, false
	}
	dumpDatesPath := DefaultDumpDatesPath
	if cfg != nil {
		dumpDatesPath = cfg.EffectiveDumpDatesPath()
	}
	entries, _ := ReadDumpDates(dumpDatesPath)
	baseSnap := chain[len(chain)-1]
	if matched, ok := FindMatchingDumpDate(entries, mnt, baseSnap.Meta.Level, baseSnap.Meta.Timestamp); ok {
		return matched.Time, 0, true
	}
	return baseSnap.Meta.Timestamp, 0, true
}

// ReconcileLocalBaseline aligns /etc/dumpdates with the resolved shared ZFS baseline chain before dumping.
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

// BuildDumpPipeline constructs an atomic illumos OpenZFS `zfs snapshot` (`.zfs/snapshot`) + `bsdtar`/`gtar` pipeline.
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

	zfsBin, err := resolveSysBin("zfs")
	if err != nil {
		return nil, err
	}
	tarBin, dialect, err := resolveIllumosTar()
	if err != nil {
		return nil, err
	}
	return buildZFSTarDumpPipeline(ctx, cfg, mnt, zfsBin, tarBin, dialect, "illumos-zfs-tar", level, refTime, fullDump, dbDir)
}

// BuildRestoreCmd extracts POSIX `pax`/`ustar` tar streams on illumos via `bsdtar` (preserving NFSv4 ACLs) or `gtar`.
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
	if !isTar {
		return nil, errors.New("archive is a BSD/Linux dump stream; illumos kerr restores ZFS POSIX pax/tar archives")
	}

	tarBin, dialect, err := resolveIllumosTar()
	if err != nil {
		return nil, fmt.Errorf("archive is a POSIX tar stream: %w", err)
	}
	args := buildTarRestoreArgs(dialect, stageDir, markedPaths, fullSnapshot)
	cmd := exec.CommandContext(ctx, tarBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit allows selective chain restores where a marked file existed in an earlier level
// and is absent in a later incremental archive (`bsdtar` exit 1 or `gtar` exit 2).
func IsBenignRestoreExit(cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	if cmd != nil && filepath.Base(cmd.Path) == "bsdtar" {
		return isBenignTarRestoreExit(TarBSD, cmd, waitErr, stderr, markedPaths, fullSnapshot)
	}
	return isBenignTarRestoreExit(TarGNU, cmd, waitErr, stderr, markedPaths, fullSnapshot)
}

// ProbeHostTools reports availability of illumos OpenZFS and `bsdtar`/`gtar` tools for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	if zfsPath, err := resolveSysBin("zfs"); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s", "zfs", zfsPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: MISSING (zfs)", "zfs"))
	}
	if tarPath, dialect, err := resolveIllumosTar(); err == nil {
		kind := "bsdtar"
		if dialect == TarGNU {
			kind = "gtar"
		}
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (%s)", "tar", tarPath, kind))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: MISSING (%v)", "tar", err))
	}
	return lines
}
