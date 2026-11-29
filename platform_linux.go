//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	PlatformName         = "Linux"
	DefaultDumpDatesPath = "/var/lib/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006 -0700"
	DefaultOpenSSLBin    = ""
	DefaultLDLibraryPath = "/opt/kerr/lib"

	xfsDumpMagic       = "xFSdump0"
	btrfsSubvolRootIno = 256
)

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TCGETS)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TCSETS, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.ELOOP)
}

func resolveSysBin(name string, extraDirs ...string) (string, error) {
	searchDirs := append([]string{}, extraDirs...)
	searchDirs = append(searchDirs, "/opt/kerr/bin", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/sbin", "/usr/bin", "/bin")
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

// resolveGNUTarBin locates a GNU tar binary required for pax/xattr/ACL/literal-TOC snapshot streams.
func resolveGNUTarBin() (string, error) {
	var candidates []string
	for _, name := range []string{"gtar", "tar"} {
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
		if err == nil && strings.Contains(string(out), "GNU tar") {
			return bin, nil
		}
	}
	if lastFound != "" {
		return "", fmt.Errorf("%s is not GNU tar (install GNU tar package)", lastFound)
	}
	return "", errors.New("tar binary not found in system paths")
}

// ResolveSSLRuntime locates and validates either LibreSSL or OpenSSL on Linux,
// selecting the matching ChaCha20 CLI cipher flag (-chacha for LibreSSL, -chacha20 for OpenSSL).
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
		for _, c := range []string{"/opt/kerr/bin/openssl", "/usr/local/bin/openssl"} {
			if st, err := os.Stat(c); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
				candidates = append(candidates, c)
			}
		}
		if p, err := exec.LookPath("openssl"); err == nil {
			candidates = append(candidates, p)
		}
		candidates = append(candidates, "/usr/bin/openssl", "/bin/openssl")
	}

	var lastErr error
	seen := make(map[string]bool)
	for _, bin := range candidates {
		if bin == "" || seen[bin] {
			continue
		}
		seen[bin] = true

		cmd := exec.Command(bin, "version")
		if ldPath != "" {
			cmd.Env = applyLDLibraryPath(os.Environ(), ldPath)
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
			if probeCipherSupport(bin, ldPath, flagName) {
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
			LDLibraryPath: ldPath,
		}, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("neither OpenSSL nor LibreSSL binary found")
}

func probeCipherSupport(bin, ldPath, cipherFlag string) bool {
	cmd := exec.Command(bin, "enc", cipherFlag, "-pbkdf2", "-iter", "1000", "-salt", "-e", "-pass", "pass:kerrprobe")
	if ldPath != "" {
		cmd.Env = applyLDLibraryPath(os.Environ(), ldPath)
	}
	cmd.Stdin = bytes.NewReader([]byte("probe"))
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run() == nil
}

func unescapeMountField(s string) string {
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

func loadLinuxUUIDMap() map[string]string {
	uuidByCanon := make(map[string]string)
	entries, err := os.ReadDir("/dev/disk/by-uuid")
	if err != nil {
		return uuidByCanon
	}
	for _, de := range entries {
		full := filepath.Join("/dev/disk/by-uuid", de.Name())
		if canon, err := filepath.EvalSymlinks(full); err == nil && canon != "" {
			uuidByCanon[canon] = de.Name()
		}
	}
	return uuidByCanon
}

// ListMounts parses Linux `/proc/self/mountinfo` and resolves LVM/mapper/UUID symlinks and ZFS datasets.
func ListMounts() ([]MountInfo, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read /proc/self/mountinfo: %w", err)
	}
	uuidMap := loadLinuxUUIDMap()
	var mounts []MountInfo

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		sepIdx := strings.Index(line, " - ")
		if sepIdx <= 0 {
			continue
		}
		leftFields := strings.Fields(line[:sepIdx])
		rightFields := strings.Fields(line[sepIdx+3:])
		if len(leftFields) < 6 || len(rightFields) < 2 {
			continue
		}

		subvolRoot := filepath.Clean(unescapeMountField(leftFields[3]))
		mntPoint := filepath.Clean(unescapeMountField(leftFields[4]))
		mntOpts := leftFields[5]
		fsType := unescapeMountField(rightFields[0])
		dev := unescapeMountField(rightFields[1])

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
			DUID:            uuidMap[canonDev],
			FSType:          fsType,
			SubvolRoot:      subvolRoot,
			Options:         mntOpts,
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

func isExtDumpFS(fsType string) bool {
	switch fsType {
	case "ext2", "ext3", "ext4":
		return true
	default:
		return false
	}
}

func isSnapshotTarFS(fsType string) bool {
	switch fsType {
	case "btrfs", "zfs":
		return true
	default:
		return false
	}
}

// ValidateDumpMount verifies the Linux mountpoint uses ext2/ext3/ext4, xfs, btrfs (subvolume root),
// or zfs (dataset root) and that the required native runtime tools are installed.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	switch {
	case isExtDumpFS(mnt.FSType):
		if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
			return fmt.Errorf("%s mount %s is a directory bind mount (root=%s of %s), not a filesystem root", mnt.FSType, mnt.MountPoint, mnt.SubvolRoot, mnt.Device)
		}
		if _, err := resolveSysBin("dump"); err != nil {
			return fmt.Errorf("ext filesystem %s requires dump(8): %w", mnt.MountPoint, err)
		}
		if _, err := resolveSysBin("restore"); err != nil {
			return fmt.Errorf("ext filesystem %s requires restore(8): %w", mnt.MountPoint, err)
		}
		return nil

	case mnt.FSType == "xfs":
		if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
			return fmt.Errorf("xfs mount %s is a directory bind mount (root=%s of %s), not a filesystem root", mnt.MountPoint, mnt.SubvolRoot, mnt.Device)
		}
		if _, err := resolveSysBin("xfsdump"); err != nil {
			return fmt.Errorf("xfs filesystem %s requires xfsdump(8): %w", mnt.MountPoint, err)
		}
		if _, err := resolveSysBin("xfsrestore"); err != nil {
			return fmt.Errorf("xfs filesystem %s requires xfsrestore(8): %w", mnt.MountPoint, err)
		}
		return nil

	case mnt.FSType == "btrfs":
		var st unix.Stat_t
		if err := unix.Stat(mnt.MountPoint, &st); err != nil {
			return fmt.Errorf("stat btrfs mount %s: %w", mnt.MountPoint, err)
		}
		if st.Ino != btrfsSubvolRootIno {
			return fmt.Errorf("btrfs mount %s is a directory bind mount (ino=%d), not a btrfs subvolume root", mnt.MountPoint, st.Ino)
		}
		if _, err := resolveSysBin("btrfs"); err != nil {
			return fmt.Errorf("btrfs filesystem %s requires btrfs-progs (btrfs): %w", mnt.MountPoint, err)
		}
		if _, err := resolveGNUTarBin(); err != nil {
			return fmt.Errorf("btrfs filesystem %s requires GNU tar: %w", mnt.MountPoint, err)
		}
		return nil

	case mnt.FSType == "zfs":
		dataset := strings.TrimSpace(mnt.Device)
		if dataset == "" || strings.HasPrefix(dataset, "/") {
			return fmt.Errorf("zfs mount %s has invalid dataset identifier %q", mnt.MountPoint, mnt.Device)
		}
		if strings.Contains(dataset, "@") {
			return fmt.Errorf("zfs mount %s (%s) is a read-only snapshot mount, not a live dataset", mnt.MountPoint, dataset)
		}
		if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
			return fmt.Errorf("zfs mount %s is a directory bind mount (root=%s of %s), not a dataset root", mnt.MountPoint, mnt.SubvolRoot, dataset)
		}
		if _, err := resolveSysBin("zfs"); err != nil {
			return fmt.Errorf("zfs filesystem %s requires zfsutils-linux (zfs): %w", mnt.MountPoint, err)
		}
		if _, err := resolveGNUTarBin(); err != nil {
			return fmt.Errorf("zfs filesystem %s requires GNU tar: %w", mnt.MountPoint, err)
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (Linux kerr supports ext2/ext3/ext4 via dump, xfs via xfsdump, btrfs via btrfs snapshot + GNU tar, and zfs via zfs snapshot + GNU tar)", mnt.MountPoint, mnt.FSType)
	}
}

type xfsInvSession struct {
	mount     string
	device    string
	label     string
	level     int
	isSubtree bool
}

type xfsInvFS struct {
	fsID     string
	sessions []xfsInvSession
}

func stripHostPrefixPath(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, ':'); idx > 0 && idx+1 < len(s) && s[idx+1] == '/' {
		return filepath.Clean(s[idx+1:])
	}
	return filepath.Clean(s)
}

func parseXfsDumpInventory() ([]xfsInvFS, error) {
	xfsDumpBin, err := resolveSysBin("xfsdump")
	if err != nil {
		return nil, err
	}
	invCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(invCtx, xfsDumpBin, "-I").Output()
	if err != nil {
		return nil, err
	}

	var filesystems []xfsInvFS
	var curFS *xfsInvFS
	var curSess *xfsInvSession

	flushSess := func() {
		if curFS != nil && curSess != nil {
			curFS.sessions = append(curFS.sessions, *curSess)
			curSess = nil
		}
	}
	flushFS := func() {
		flushSess()
		if curFS != nil {
			filesystems = append(filesystems, *curFS)
			curFS = nil
		}
	}

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "file system ") && strings.HasSuffix(line, ":"):
			flushFS()
			curFS = &xfsInvFS{}

		case strings.HasPrefix(line, "session ") && strings.HasSuffix(line, ":") && !strings.HasPrefix(line, "session label:") && !strings.HasPrefix(line, "session id:"):
			flushSess()
			if curFS == nil {
				curFS = &xfsInvFS{}
			}
			curSess = &xfsInvSession{level: -1}

		case strings.HasPrefix(line, "fs id:") && curFS != nil && curSess == nil:
			curFS.fsID = strings.TrimSpace(strings.TrimPrefix(line, "fs id:"))

		case strings.HasPrefix(line, "mount point:") && curSess != nil:
			curSess.mount = stripHostPrefixPath(strings.TrimPrefix(line, "mount point:"))

		case strings.HasPrefix(line, "device:") && curSess != nil:
			curSess.device = stripHostPrefixPath(strings.TrimPrefix(line, "device:"))

		case strings.HasPrefix(line, "session label:") && curSess != nil:
			lbl := strings.TrimSpace(strings.TrimPrefix(line, "session label:"))
			curSess.label = strings.Trim(lbl, "\"")

		case strings.HasPrefix(line, "level:") && curSess != nil:
			lvlStr := strings.TrimSpace(strings.TrimPrefix(line, "level:"))
			if v, pErr := strconv.Atoi(lvlStr); pErr == nil {
				curSess.level = v
			}

		case strings.HasPrefix(line, "subtree:") && curSess != nil:
			subVal := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "subtree:")))
			curSess.isSubtree = (subVal == "YES")
		}
	}
	flushFS()
	return filesystems, sc.Err()
}

func matchXfsInventoryFS(fs xfsInvFS, mnt *MountInfo, chainRootLabel string) bool {
	if mnt.DUID != "" && fs.fsID != "" && strings.EqualFold(fs.fsID, mnt.DUID) {
		return true
	}
	for _, s := range fs.sessions {
		if chainRootLabel != "" && s.label == chainRootLabel {
			return true
		}
		if s.mount == mnt.MountPoint || mnt.MatchesDumpIdent(s.device) {
			return true
		}
	}
	return false
}

// CheckLocalBaseline verifies whether a shared multi-target snapshot chain is valid against local Linux driver state.
// Returns (refTime, localLevelCap, ok). When localLevelCap > 0, effectiveLevel must be clamped to <= localLevelCap
// so drivers such as xfsdump ignore orphaned local-only incremental sessions without failing.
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

	switch {
	case isExtDumpFS(mnt.FSType):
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

	case isSnapshotTarFS(mnt.FSType):
		if matched, ok := FindMatchingDumpDate(entries, mnt, baseSnap.Meta.Level, baseSnap.Meta.Timestamp); ok {
			return matched.Time, 0, true
		}
		return baseSnap.Meta.Timestamp, 0, true

	case mnt.FSType == "xfs":
		invList, err := parseXfsDumpInventory()
		if err != nil || len(invList) == 0 {
			return time.Time{}, 0, false
		}
		var sessions []xfsInvSession
		for _, fs := range invList {
			if matchXfsInventoryFS(fs, mnt, chain[0].Meta.BaseName) {
				sessions = append(sessions, fs.sessions...)
			}
		}
		if len(sessions) == 0 {
			return time.Time{}, 0, false
		}

		lastIdx := -1
		for _, link := range chain {
			foundIdx := -1
			for j := lastIdx + 1; j < len(sessions); j++ {
				if !sessions[j].isSubtree && sessions[j].label == link.Meta.BaseName && sessions[j].level == link.Meta.Level {
					foundIdx = j
					break
				}
			}
			if foundIdx == -1 {
				return time.Time{}, 0, false
			}
			lastIdx = foundIdx
		}

		localCap := 0
		for j := lastIdx + 1; j < len(sessions); j++ {
			if sessions[j].isSubtree || sessions[j].level < 0 {
				continue
			}
			if sessions[j].level <= baseSnap.Meta.Level {
				return time.Time{}, 0, false
			}
			if localCap == 0 || sessions[j].level < localCap {
				localCap = sessions[j].level
			}
		}

		refTime := baseSnap.Meta.Timestamp
		if matched, ok := FindMatchingDumpDate(entries, mnt, baseSnap.Meta.Level, baseSnap.Meta.Timestamp); ok {
			refTime = matched.Time
		}
		return refTime, localCap, true

	default:
		return time.Time{}, 0, false
	}
}

// ReconcileLocalBaseline aligns /var/lib/dumpdates with the resolved multi-target baseline chain prior to dumping.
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
	if mnt != nil && isSnapshotTarFS(mnt.FSType) {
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
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(comm)) == "kerr"
}

func parseKerrSnapPID(name, prefix string) (int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return 0, false
	}
	rem := strings.TrimPrefix(name, prefix)
	sep := strings.IndexByte(rem, '_')
	if sep <= 0 || sep == len(rem)-1 {
		return 0, false
	}
	pid, err := strconv.Atoi(rem[:sep])
	if err != nil || pid <= 0 {
		return 0, false
	}
	if _, err := strconv.ParseInt(rem[sep+1:], 10, 64); err != nil {
		return 0, false
	}
	return pid, true
}

func deleteBtrfsSnapshot(btrfsBin, snapDir string) error {
	if _, err := os.Lstat(snapDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(delCtx, btrfsBin, "subvolume", "delete", snapDir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("btrfs subvolume delete %s: %w (%s)", snapDir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sweepStaleBtrfsSnapshots(cfg *Config, btrfsBin, mountPoint string) {
	entries, err := os.ReadDir(mountPoint)
	if err != nil {
		return
	}
	for _, de := range entries {
		name := de.Name()
		if !strings.HasPrefix(name, ".kerr_btrfs_snap_") {
			continue
		}
		if pid, ok := parseKerrSnapPID(name, ".kerr_btrfs_snap_"); ok && isProcessAliveKerr(pid) {
			continue
		}
		full := filepath.Join(mountPoint, name)
		if dErr := deleteBtrfsSnapshot(btrfsBin, full); dErr != nil {
			Logf(cfg, "warning: failed to clean stale btrfs snapshot %s: %v", full, dErr)
		} else {
			Logf(cfg, "cleaned stale btrfs snapshot %s", full)
		}
	}
}

func destroyZFSSnapshot(zfsBin, snapFull string) error {
	var lastOut string
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*150) * time.Millisecond)
		}
		delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := exec.CommandContext(delCtx, zfsBin, "destroy", snapFull).CombinedOutput()
		cancel()
		if err == nil {
			return nil
		}
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "does not exist") || strings.Contains(msg, "could not find") {
			return nil
		}
		lastErr = err
		lastOut = msg
		if !strings.Contains(strings.ToLower(msg), "busy") {
			break
		}
	}
	if strings.Contains(strings.ToLower(lastOut), "busy") {
		defCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defOut, defErr := exec.CommandContext(defCtx, zfsBin, "destroy", "-d", snapFull).CombinedOutput()
		cancel()
		if defErr == nil {
			return nil
		}
		lastErr = defErr
		lastOut = strings.TrimSpace(string(defOut))
	}
	return fmt.Errorf("zfs destroy %s: %w (%s)", snapFull, lastErr, lastOut)
}

func sweepStaleZFSSnapshots(cfg *Config, zfsBin, dataset string) {
	listCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(listCtx, zfsBin, "list", "-H", "-o", "name", "-t", "snapshot", "-d", "1", dataset).Output()
	if err != nil {
		return
	}
	prefix := dataset + "@"
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		snapFull := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(snapFull, prefix) {
			continue
		}
		shortName := strings.TrimPrefix(snapFull, prefix)
		pid, ok := parseKerrSnapPID(shortName, "kerr_")
		if !ok || isProcessAliveKerr(pid) {
			continue
		}
		if dErr := destroyZFSSnapshot(zfsBin, snapFull); dErr != nil {
			Logf(cfg, "warning: failed to clean stale zfs snapshot %s: %v", snapFull, dErr)
		} else {
			Logf(cfg, "cleaned stale zfs snapshot %s", snapFull)
		}
	}
}

func buildSnapshotIncrementalList(snapDir string, since time.Time, dbDir string) (string, error) {
	var rootStat unix.Stat_t
	// Traverse trailing "/." so OpenZFS `.zfs/snapshot/<name>` automounts cross into the mounted snapshot st_dev.
	snapRootDot := strings.TrimRight(snapDir, "/") + "/."
	if err := unix.Stat(snapRootDot, &rootStat); err != nil {
		return "", fmt.Errorf("stat snapshot root %s: %w", snapDir, err)
	}
	snapDevID := uint64(rootStat.Dev)

	if err := os.MkdirAll(dbDir, 0700); err != nil {
		return "", fmt.Errorf("mkdir db dir %s: %w", dbDir, err)
	}
	tmpFile, err := os.CreateTemp(dbDir, ".snap_inc_*.list")
	if err != nil {
		return "", fmt.Errorf("create incremental file list: %w", err)
	}
	listPath := tmpFile.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmpFile.Close()
			_ = os.Remove(listPath)
		}
	}()
	if err := tmpFile.Chmod(0600); err != nil {
		return "", fmt.Errorf("chmod incremental file list: %w", err)
	}

	bw := bufio.NewWriterSize(tmpFile, 128*1024)
	writeEntry := func(rel string) error {
		if _, err := bw.WriteString("./"); err != nil {
			return err
		}
		if _, err := bw.WriteString(rel); err != nil {
			return err
		}
		return bw.WriteByte(0)
	}

	var walkDir func(absDir, relDir string) error
	walkDir = func(absDir, relDir string) error {
		f, err := os.Open(absDir)
		if err != nil {
			if os.IsPermission(err) || os.IsNotExist(err) {
				return nil
			}
			return err
		}
		names, readErr := f.Readdirnames(-1)
		_ = f.Close()
		if readErr != nil {
			return nil
		}
		sort.Strings(names)

		for _, name := range names {
			if name == ".zfs" ||
				strings.HasPrefix(name, ".kerr_stage_") ||
				strings.HasPrefix(name, ".kerr_btrfs_snap_") ||
				strings.HasPrefix(name, "xfsrestorehousekeeping") {
				continue
			}
			fullPath := filepath.Join(absDir, name)
			var st unix.Stat_t
			if err := unix.Lstat(fullPath, &st); err != nil {
				continue
			}
			if uint64(st.Dev) != snapDevID {
				continue
			}
			ftype := uint32(st.Mode) & unix.S_IFMT
			if ftype == unix.S_IFSOCK {
				continue
			}

			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}

			mtime := time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
			ctime := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
			if inodeModifiedSince(mtime, ctime, since) {
				if err := writeEntry(relPath); err != nil {
					return err
				}
			}

			if ftype == unix.S_IFDIR {
				if err := walkDir(fullPath, relPath); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walkDir(snapDir, ""); err != nil {
		return "", err
	}
	if err := bw.Flush(); err != nil {
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}
	ok = true
	return listPath, nil
}

func buildGNUTarDumpArgs(incListPath string, fullDump bool, level int) []string {
	if fullDump || level == 0 {
		return []string{
			"--format=pax",
			"--numeric-owner",
			"--xattrs",
			"--xattrs-include=*",
			"--acls",
			"--sparse",
			"--one-file-system",
			"--warning=no-file-ignored",
			"--exclude=./.zfs",
			"--exclude=./.kerr_stage_*",
			"--exclude=./.kerr_btrfs_snap_*",
			"--exclude=./xfsrestorehousekeeping*",
			"-cf", "-",
			".",
		}
	}
	return []string{
		"--format=pax",
		"--numeric-owner",
		"--xattrs",
		"--xattrs-include=*",
		"--acls",
		"--sparse",
		"--no-recursion",
		"--warning=no-file-ignored",
		"--null",
		"-T", incListPath,
		"-cf", "-",
	}
}

// BuildDumpPipeline constructs an ext2/3/4 `dump`/`restore` pipeline, an XFS `xfsdump`/`xfsrestore` pipeline,
// or an atomic read-only `btrfs` / `zfs` snapshot + GNU `tar` (`pax`) pipeline using the verified baseline.
func BuildDumpPipeline(ctx context.Context, cfg *Config, mnt *MountInfo, meta ArchiveMeta, level int, refTime time.Time, fullDump bool) (*DumpPipeline, error) {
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

	if isExtDumpFS(mnt.FSType) {
		dumpBin, err := resolveSysBin("dump")
		if err != nil {
			return nil, err
		}
		restoreBin, err := resolveSysBin("restore")
		if err != nil {
			return nil, err
		}

		dumpCmd := exec.CommandContext(
			ctx,
			dumpBin,
			fmt.Sprintf("-%da", level),
			"-u",
			"-D", dumpDatesFile,
			"-f", "-",
			mnt.MountPoint,
		)
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, restoreBin, "-t", "-v", "-f", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "linux-ext-dump",
			DumpCmd:         dumpCmd,
			TocCmd:          tocCmd,
			ParseTOC:        parseRestoreTVOutput,
			RecordDumpDates: false,
		}, nil
	}

	if mnt.FSType == "btrfs" {
		btrfsBin, err := resolveSysBin("btrfs")
		if err != nil {
			return nil, err
		}
		tarBin, err := resolveGNUTarBin()
		if err != nil {
			return nil, err
		}

		sweepStaleBtrfsSnapshots(cfg, btrfsBin, mnt.MountPoint)

		snapName := fmt.Sprintf(".kerr_btrfs_snap_%d_%d", os.Getpid(), time.Now().UnixNano())
		snapDir := filepath.Join(mnt.MountPoint, snapName)
		snapOut, err := exec.CommandContext(ctx, btrfsBin, "subvolume", "snapshot", "-r", mnt.MountPoint, snapDir).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("btrfs snapshot -r %s -> %s: %w (%s)", mnt.MountPoint, snapDir, err, strings.TrimSpace(string(snapOut)))
		}

		var incListPath string
		cleanupFn := func() error {
			if incListPath != "" {
				_ = os.Remove(incListPath)
			}
			return deleteBtrfsSnapshot(btrfsBin, snapDir)
		}

		if !fullDump && level > 0 {
			incListPath, err = buildSnapshotIncrementalList(snapDir, refTime, dbDir)
			if err != nil {
				_ = cleanupFn()
				return nil, err
			}
		}

		tarArgs := buildGNUTarDumpArgs(incListPath, fullDump, level)
		dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
		dumpCmd.Dir = snapDir
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, tarBin, "--quoting-style=literal", "-tf", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "linux-btrfs-tar",
			DumpCmd:         dumpCmd,
			TocCmd:          tocCmd,
			ParseTOC:        parseTarTOCOutput,
			CatalogRoot:     snapDir,
			RecordDumpDates: true,
			Cleanup:         cleanupFn,
		}, nil
	}

	if mnt.FSType == "zfs" {
		zfsBin, err := resolveSysBin("zfs")
		if err != nil {
			return nil, err
		}
		tarBin, err := resolveGNUTarBin()
		if err != nil {
			return nil, err
		}

		dataset := strings.TrimSpace(mnt.Device)
		sweepStaleZFSSnapshots(cfg, zfsBin, dataset)

		snapShort := fmt.Sprintf("kerr_%d_%d", os.Getpid(), time.Now().UnixNano())
		snapFull := dataset + "@" + snapShort
		snapOut, err := exec.CommandContext(ctx, zfsBin, "snapshot", snapFull).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("zfs snapshot %s: %w (%s)", snapFull, err, strings.TrimSpace(string(snapOut)))
		}

		snapDir := filepath.Join(mnt.MountPoint, ".zfs", "snapshot", snapShort)
		snapRootDot := strings.TrimRight(snapDir, "/") + "/."
		if st, sErr := os.Stat(snapRootDot); sErr != nil || !st.IsDir() {
			_ = destroyZFSSnapshot(zfsBin, snapFull)
			if sErr != nil {
				return nil, fmt.Errorf("access zfs snapshot %s at %s (ensure ZFS .zfs automount is available): %w", snapFull, snapDir, sErr)
			}
			return nil, fmt.Errorf("zfs snapshot path %s is not a directory", snapDir)
		}

		var incListPath string
		cleanupFn := func() error {
			if incListPath != "" {
				_ = os.Remove(incListPath)
			}
			return destroyZFSSnapshot(zfsBin, snapFull)
		}

		if !fullDump && level > 0 {
			incListPath, err = buildSnapshotIncrementalList(snapDir, refTime, dbDir)
			if err != nil {
				_ = cleanupFn()
				return nil, err
			}
		}

		tarArgs := buildGNUTarDumpArgs(incListPath, fullDump, level)
		dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
		dumpCmd.Dir = snapDir
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocCmd := exec.CommandContext(ctx, tarBin, "--quoting-style=literal", "-tf", "-")
		tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		return &DumpPipeline{
			DriverName:      "linux-zfs-tar",
			DumpCmd:         dumpCmd,
			TocCmd:          tocCmd,
			ParseTOC:        parseTarTOCOutput,
			CatalogRoot:     snapDir,
			RecordDumpDates: true,
			Cleanup:         cleanupFn,
		}, nil
	}

	// XFS pipeline via xfsdump / xfsrestore
	xfsDumpBin, err := resolveSysBin("xfsdump")
	if err != nil {
		return nil, err
	}
	xfsRestoreBin, err := resolveSysBin("xfsrestore")
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll("/var/lib/xfsdump/inventory", 0755)

	sessionLabel := meta.BaseName
	if len(sessionLabel) > 250 {
		sessionLabel = sessionLabel[:250]
	}
	mediaLabel := fmt.Sprintf("kerr_L%d", level)

	// xfsdump(8): lone "-" must follow all options and immediately precede the mountpoint (no -f flag).
	dumpCmd := exec.CommandContext(
		ctx,
		xfsDumpBin,
		"-F",
		"-v", "silent",
		"-l", strconv.Itoa(level),
		"-L", sessionLabel,
		"-M", mediaLabel,
		"-",
		mnt.MountPoint,
	)
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	// xfsrestore(8): -F inhibits prompts, -J prevents TOC reader from mutating inventory, -t lists paths from stdin "-".
	tocCmd := exec.CommandContext(
		ctx,
		xfsRestoreBin,
		"-F",
		"-J",
		"-v", "silent",
		"-t",
		"-",
	)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      "linux-xfsdump",
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseXfsRestoreTOCOutput,
		RecordDumpDates: true,
	}, nil
}

func parseTarTOCOutput(r io.Reader, catalogRoot string, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
	var entries []CatalogEntry
	seen := make(map[string]struct{})
	br := bufio.NewReaderSize(r, 128*1024)

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			if clean != "" {
				fallbackType := "leaf"
				if strings.HasSuffix(clean, "/") {
					fallbackType = "dir"
				}
				rel := strings.TrimPrefix(clean, "./")
				rel = strings.TrimLeft(rel, "/")
				rel = strings.TrimRight(rel, "/")
				if rel != "" && rel != "." &&
					rel != ".zfs" &&
					!strings.HasPrefix(rel, ".zfs/") &&
					!strings.HasPrefix(rel, ".kerr_stage_") &&
					!strings.HasPrefix(rel, ".kerr_btrfs_snap_") &&
					!strings.HasPrefix(rel, "xfsrestorehousekeeping") {
					if _, dup := seen[rel]; !dup {
						seen[rel] = struct{}{}
						ent := parseStatToCatalogEntry(catalogRoot, rel, fallbackType, 0)
						entries = append(entries, ent)
						if countAtomic != nil {
							countAtomic.Add(1)
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return entries, err
		}
	}
	return entries, nil
}

func parseXfsRestoreTOCOutput(r io.Reader, mountPoint string, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
	var entries []CatalogEntry
	seen := make(map[string]struct{})
	br := bufio.NewReaderSize(r, 128*1024)

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			trimmed := strings.TrimSpace(clean)
			if trimmed != "" &&
				!strings.HasPrefix(trimmed, "xfsrestore:") &&
				!strings.HasPrefix(trimmed, "xfsdump:") {

				rawPath := clean
				var fallbackIno uint64

				// Handle optional leading inode number column if emitted by older/verbose xfsrestore builds.
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					if parsedIno, pErr := strconv.ParseUint(fields[0], 10, 64); pErr == nil {
						idx := strings.Index(clean, fields[0])
						afterIno := strings.TrimLeft(clean[idx+len(fields[0]):], " \t")
						if afterIno != "" {
							if _, fullErr := os.Lstat(filepath.Join(mountPoint, clean)); fullErr != nil {
								if _, strippedErr := os.Lstat(filepath.Join(mountPoint, afterIno)); strippedErr == nil {
									fallbackIno = parsedIno
									rawPath = afterIno
								}
							}
						}
					}
				}

				rel := strings.TrimPrefix(rawPath, "./")
				rel = strings.TrimLeft(rel, "/")
				rel = strings.TrimRight(rel, "/")
				if rel != "" && rel != "." &&
					rel != ".zfs" &&
					!strings.HasPrefix(rel, ".zfs/") &&
					!strings.HasPrefix(rel, ".kerr_stage_") &&
					!strings.HasPrefix(rel, ".kerr_btrfs_snap_") &&
					!strings.HasPrefix(rel, "xfsrestorehousekeeping") {
					if _, dup := seen[rel]; !dup {
						seen[rel] = struct{}{}
						ent := parseStatToCatalogEntry(mountPoint, rel, "", fallbackIno)
						entries = append(entries, ent)
						if countAtomic != nil {
							countAtomic.Add(1)
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return entries, err
		}
	}
	return entries, nil
}

func isTarStream(magicHeader []byte) bool {
	if len(magicHeader) >= 262 && string(magicHeader[257:262]) == "ustar" {
		return true
	}
	if len(magicHeader) >= 512 {
		for i := 0; i < 512; i++ {
			if magicHeader[i] != 0 {
				return false
			}
		}
		return true
	}
	return false
}

// BuildRestoreCmd auto-detects XFS (`xFSdump0`), btrfs/zfs POSIX `tar` (`ustar`), or BSD/ext2-4 `dump` streams
// from the decompressed header and constructs the non-interactive extraction command targeting stageDir.
func BuildRestoreCmd(ctx context.Context, magicHeader []byte, stageDir string, mountPoint string, markedPaths []string, fullSnapshot bool) (*exec.Cmd, error) {
	isXFS := len(magicHeader) >= len(xfsDumpMagic) && string(magicHeader[:len(xfsDumpMagic)]) == xfsDumpMagic
	isTar := !isXFS && isTarStream(magicHeader)

	if !isXFS && !isTar && len(magicHeader) == 0 {
		if mnt, err := ResolveMount(mountPoint); err == nil {
			switch {
			case mnt.FSType == "xfs":
				isXFS = true
			case isSnapshotTarFS(mnt.FSType):
				isTar = true
			}
		}
	}

	if isXFS {
		xfsRestoreBin, err := resolveSysBin("xfsrestore")
		if err != nil {
			return nil, fmt.Errorf("archive is an xfsdump stream: %w", err)
		}
		args := []string{"-F", "-J", "-v", "silent"}
		if !fullSnapshot && len(markedPaths) > 0 {
			for _, p := range markedPaths {
				cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
				if cleanRel != "" {
					args = append(args, "-s", cleanRel)
				}
			}
		}
		// xfsrestore(8): lone "-" reads standard input and must immediately precede destination directory.
		args = append(args, "-", stageDir)
		cmd := exec.CommandContext(ctx, xfsRestoreBin, args...)
		cmd.Dir = stageDir
		cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
		return cmd, nil
	}

	if isTar {
		tarBin, err := resolveGNUTarBin()
		if err != nil {
			return nil, fmt.Errorf("archive is a POSIX tar stream: %w", err)
		}
		args := []string{
			"--numeric-owner",
			"--xattrs",
			"--xattrs-include=*",
			"--acls",
			"--delay-directory-restore",
			"--no-wildcards",
			"--no-unquote",
			"--same-permissions",
			"-xf", "-",
			"-C", stageDir,
		}
		if !fullSnapshot && len(markedPaths) > 0 {
			args = append(args, "--")
			for _, p := range markedPaths {
				cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
				if cleanRel != "" {
					args = append(args, "./"+cleanRel)
				}
			}
		}
		cmd := exec.CommandContext(ctx, tarBin, args...)
		cmd.Dir = stageDir
		cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
		return cmd, nil
	}

	restoreBin, err := resolveSysBin("restore")
	if err != nil {
		return nil, fmt.Errorf("archive is an ext/BSD dump stream: %w", err)
	}
	args := []string{"-x", "-y", "-f", "-"}
	if !fullSnapshot && len(markedPaths) > 0 {
		for _, p := range markedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
			if cleanRel != "" {
				args = append(args, "./"+cleanRel)
			}
		}
	}
	cmd := exec.CommandContext(ctx, restoreBin, args...)
	cmd.Dir = stageDir
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd, nil
}

// IsBenignRestoreExit allows selective chain restores on GNU tar archives where a marked file
// existed in an earlier level and is absent (`Not found in archive`, exit code 2) in a later incremental level.
func IsBenignRestoreExit(cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	if cmd == nil || waitErr == nil || fullSnapshot || len(markedPaths) == 0 {
		return false
	}
	base := filepath.Base(cmd.Path)
	if base != "tar" && base != "gtar" {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) || exitErr.ExitCode() != 2 {
		return false
	}

	sawNotFound := false
	for _, rawLine := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		switch {
		case strings.HasSuffix(line, ": Not found in archive"):
			sawNotFound = true
		case strings.Contains(line, "Exiting with failure status due to previous errors"):
		case strings.Contains(line, "time stamp ") && strings.HasSuffix(line, " in the future"):
		default:
			return false
		}
	}
	return sawNotFound
}

// ProbeHostTools reports availability of ext2/3/4, XFS, Btrfs, and OpenZFS runtime tools for `kerr -S`.
func ProbeHostTools() []string {
	var lines []string
	for _, item := range [][2]string{
		{"ext dump", "dump"},
		{"ext restore", "restore"},
		{"xfsdump", "xfsdump"},
		{"xfsrestore", "xfsrestore"},
		{"btrfs", "btrfs"},
		{"zfs", "zfs"},
	} {
		if path, err := resolveSysBin(item[1]); err == nil {
			lines = append(lines, fmt.Sprintf("%-11s: READY — %s", item[0], path))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%s)", item[0], item[1]))
		}
	}
	if tarPath, err := resolveGNUTarBin(); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (GNU tar)", "gnu tar", tarPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%v)", "gnu tar", err))
	}
	return lines
}
