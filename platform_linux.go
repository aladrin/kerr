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
	"sync"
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
	cephRctimeSkewPad  = 2 * time.Second
)

func init() {
	platformFlushMountForScan = flushLinuxMountForScan
	platformSubtreeUnchangedSince = isLinuxSubtreeUnchangedSince
}

var (
	kernelVerOnce  sync.Once
	kernelMajorVer int
	kernelMinorVer int
)

func parseLinuxKernelMajorMinor(release string) (int, int, bool) {
	s := strings.TrimSpace(release)
	if s == "" {
		return 0, 0, false
	}
	parts := strings.SplitN(s, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj <= 0 {
		return 0, 0, false
	}
	minPart := parts[1]
	digits := 0
	for digits < len(minPart) && minPart[digits] >= '0' && minPart[digits] <= '9' {
		digits++
	}
	if digits == 0 {
		return 0, 0, false
	}
	minV, err := strconv.Atoi(minPart[:digits])
	if err != nil || minV < 0 {
		return 0, 0, false
	}
	return maj, minV, true
}

func linuxKernelAtLeast(wantMajor, wantMinor int) bool {
	kernelVerOnce.Do(func() {
		var uts unix.Utsname
		if err := unix.Uname(&uts); err == nil {
			rel := unix.ByteSliceToString(uts.Release[:])
			if maj, minV, ok := parseLinuxKernelMajorMinor(rel); ok {
				kernelMajorVer = maj
				kernelMinorVer = minV
			}
		}
	})
	if kernelMajorVer != wantMajor {
		return kernelMajorVer > wantMajor
	}
	return kernelMinorVer >= wantMinor
}

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TCGETS)
}

func setTermios(fd int, term *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TCSETS, term)
}

func isSymlinkOpenErr(err error) bool {
	return errors.Is(err, unix.ELOOP)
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
	_ = os.RemoveAll(stageDir)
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

func resolveNILFS2Bins() (mkcpBin, lscpBin, chcpBin, mountBin, umountBin string, err error) {
	mkcpBin, err = resolveSysBin("mkcp")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("nilfs-tools / nilfs-utils required: %w", err)
	}
	lscpBin, err = resolveSysBin("lscp")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("nilfs-tools / nilfs-utils required: %w", err)
	}
	chcpBin, err = resolveSysBin("chcp")
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("nilfs-tools / nilfs-utils required: %w", err)
	}
	mountBin, err = resolveSysBin("mount")
	if err != nil {
		return "", "", "", "", "", err
	}
	umountBin, err = resolveSysBin("umount")
	if err != nil {
		return "", "", "", "", "", err
	}
	return mkcpBin, lscpBin, chcpBin, mountBin, umountBin, nil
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

// mergeLinuxMountOptions combines per-mount VFS options (leftFields[5]) and per-superblock options
// (rightFields[2], such as nilfs2 `cp=<cno>` or ceph `snapdirname=<dir>`), preserving effective `ro` state.
func mergeLinuxMountOptions(vfsOpts, sbOpts string) string {
	var tokens []string
	hasRO := false
	for _, src := range []string{vfsOpts, sbOpts} {
		for _, raw := range strings.Split(src, ",") {
			tok := strings.TrimSpace(raw)
			if tok == "" {
				continue
			}
			if tok == "ro" {
				hasRO = true
			}
			tokens = append(tokens, tok)
		}
	}
	seen := make(map[string]bool, len(tokens))
	out := make([]string, 0, len(tokens))
	if hasRO {
		seen["ro"] = true
		out = append(out, "ro")
	}
	for _, tok := range tokens {
		if hasRO && tok == "rw" {
			continue
		}
		if !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return strings.Join(out, ",")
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

// ListMounts parses Linux `/proc/self/mountinfo` and resolves LVM/mapper/UUID symlinks, ZFS datasets, and superblock options.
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
		vfsOpts := unescapeMountField(leftFields[5])
		fsType := unescapeMountField(rightFields[0])
		dev := unescapeMountField(rightFields[1])
		sbOpts := ""
		if len(rightFields) >= 3 {
			sbOpts = unescapeMountField(rightFields[2])
		}
		mntOpts := mergeLinuxMountOptions(vfsOpts, sbOpts)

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

func isCephFS(fsType string) bool {
	return fsType == "ceph" || fsType == "fuse.ceph-fuse"
}

func isNILFS2FS(fsType string) bool {
	return fsType == "nilfs2"
}

func isSnapshotTarFS(fsType string) bool {
	switch fsType {
	case "btrfs", "zfs", "nilfs2", "ceph", "fuse.ceph-fuse":
		return true
	default:
		return false
	}
}

func isVfatPAXFS(fsType string) bool {
	return fsType == "vfat"
}

func isStageDirFAT(stageDir string) bool {
	var stfs unix.Statfs_t
	if err := unix.Statfs(stageDir, &stfs); err != nil {
		return false
	}
	return int64(stfs.Type) == int64(unix.MSDOS_SUPER_MAGIC)
}

// cephDeviceMountPath extracts the remote CephFS subtree path from a kernel ceph device string
// (`mon1:6789,mon2:6789:/sub/path` or `client@fsid.fsname=/sub/path`).
func cephDeviceMountPath(dev string) string {
	s := strings.TrimSpace(dev)
	if s == "" {
		return ""
	}
	if eq := strings.LastIndexByte(s, '='); eq >= 0 && eq+1 < len(s) && s[eq+1] == '/' {
		return filepath.Clean(s[eq+1:])
	}
	if idx := strings.LastIndex(s, ":/"); idx >= 0 {
		return filepath.Clean(s[idx+1:])
	}
	return ""
}

func pathContainsSnapComponent(p, snapDirName string) bool {
	clean := strings.Trim(filepath.Clean(strings.TrimSpace(p)), "/")
	if clean == "" || clean == "." {
		return false
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".snap" || (snapDirName != "" && seg == snapDirName) {
			return true
		}
	}
	return false
}

func flushLinuxMountForScan(mnt *MountInfo) {
	if mnt == nil || !isCephFS(mnt.FSType) {
		return
	}
	if f, err := os.Open(mnt.MountPoint); err == nil {
		_ = unix.Syncfs(int(f.Fd()))
		_ = f.Close()
	}
}

func parseCephRctime(raw string) (time.Time, bool) {
	s := strings.Trim(raw, " \t\r\n\x00")
	if s == "" {
		return time.Time{}, false
	}
	secPart, fracPart, hasDot := strings.Cut(s, ".")
	sec, err := strconv.ParseInt(secPart, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	var nsec int64
	if hasDot && fracPart != "" {
		if len(fracPart) > 9 {
			return time.Time{}, false
		}
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] < '0' || fracPart[i] > '9' {
				return time.Time{}, false
			}
		}
		padded := fracPart + strings.Repeat("0", 9-len(fracPart))
		v, pErr := strconv.ParseInt(padded, 10, 64)
		if pErr != nil || v < 0 {
			return time.Time{}, false
		}
		nsec = v
	}
	return time.Unix(sec, nsec), true
}

func readCephDirRctime(dirPath string) (time.Time, bool) {
	var buf [64]byte
	n, err := unix.Getxattr(dirPath, "ceph.dir.rctime", buf[:])
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return parseCephRctime(string(buf[:n]))
}

func isLinuxSubtreeUnchangedSince(fsType, dirPath string, since time.Time) bool {
	if since.IsZero() || !isCephFS(fsType) {
		return false
	}
	// Kernel ceph acquired VXATTR_FLAG_RSTAT (forcing fresh MDS rstat getattr on getxattr) in Linux 6.1+.
	if fsType == "ceph" && !linuxKernelAtLeast(6, 2) {
		return false
	}
	rctime, ok := readCephDirRctime(dirPath)
	if !ok {
		return false
	}
	return rctime.Add(cephRctimeSkewPad).Before(since)
}

// ValidateDumpMount verifies the Linux mountpoint uses ext2/ext3/ext4, xfs, btrfs (subvolume root),
// zfs (dataset root), nilfs2 (live filesystem root), ceph / fuse.ceph-fuse (CephFS root or subtree mount),
// or vfat (filesystem root) and that the required runtime tools are installed.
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

	case isNILFS2FS(mnt.FSType):
		if cpVal, hasCP := mnt.MountOptionValue("cp"); hasCP {
			return fmt.Errorf("nilfs2 mount %s (cp=%s) is a read-only snapshot mount, not a live filesystem", mnt.MountPoint, cpVal)
		}
		if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
			return fmt.Errorf("nilfs2 mount %s is a directory bind mount (root=%s of %s), not a filesystem root", mnt.MountPoint, mnt.SubvolRoot, mnt.Device)
		}
		if mnt.HasMountOption("ro") {
			return fmt.Errorf("nilfs2 mount %s is mounted read-only (mkcp -s snapshot promotion requires a read-write mount)", mnt.MountPoint)
		}
		if _, _, _, _, _, err := resolveNILFS2Bins(); err != nil {
			return fmt.Errorf("nilfs2 filesystem %s: %w", mnt.MountPoint, err)
		}
		if _, err := resolveGNUTarBin(); err != nil {
			return fmt.Errorf("nilfs2 filesystem %s requires GNU tar: %w", mnt.MountPoint, err)
		}
		return nil

	case isCephFS(mnt.FSType):
		snapDirName := mnt.CephSnapDirName()
		devPath := cephDeviceMountPath(mnt.Device)
		if pathContainsSnapComponent(devPath, snapDirName) ||
			pathContainsSnapComponent(mnt.SubvolRoot, snapDirName) ||
			pathContainsSnapComponent(mnt.MountPoint, snapDirName) {
			return fmt.Errorf("cephfs mount %s (%s) is a read-only snapshot mount, not a live CephFS tree", mnt.MountPoint, mnt.Device)
		}
		if mnt.FSType == "ceph" {
			if devPath == "" {
				return fmt.Errorf("cephfs mount %s has invalid device specification %q", mnt.MountPoint, mnt.Device)
			}
			if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" && mnt.SubvolRoot != devPath {
				return fmt.Errorf("cephfs mount %s is a directory bind mount (root=%s of %s), not a CephFS mount root", mnt.MountPoint, mnt.SubvolRoot, mnt.Device)
			}
		} else {
			if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
				return fmt.Errorf("ceph-fuse mount %s is a directory bind mount (root=%s), not a CephFS mount root", mnt.MountPoint, mnt.SubvolRoot)
			}
		}
		if mnt.HasMountOption("ro") {
			return fmt.Errorf("cephfs mount %s is mounted read-only (creating %s snapshots requires a read-write mount)", mnt.MountPoint, snapDirName)
		}
		if _, err := resolveGNUTarBin(); err != nil {
			return fmt.Errorf("cephfs filesystem %s requires GNU tar: %w", mnt.MountPoint, err)
		}
		return nil

	case isVfatPAXFS(mnt.FSType):
		if mnt.SubvolRoot != "" && mnt.SubvolRoot != "/" {
			return fmt.Errorf("vfat mount %s is a directory bind mount (root=%s of %s), not a filesystem root", mnt.MountPoint, mnt.SubvolRoot, mnt.Device)
		}
		return nil

	default:
		return fmt.Errorf("%s is %s (Linux kerr supports ext2/ext3/ext4 via dump, xfs via xfsdump, btrfs/zfs/nilfs2/cephfs via snapshot + GNU tar, and vfat via builtin PAX)", mnt.MountPoint, mnt.FSType)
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

	case isSnapshotTarFS(mnt.FSType), isVfatPAXFS(mnt.FSType):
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
	if mnt != nil && (isSnapshotTarFS(mnt.FSType) || isVfatPAXFS(mnt.FSType)) {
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

// ============================================================================
// NILFS2 CONTINUOUS-SNAPSHOT CHECKPOINT DRIVER (`linux-nilfs2-tar`)
// ============================================================================

func parseNILFS2SnapshotCNOs(out []byte) []uint64 {
	var cnos []uint64
	seen := make(map[uint64]bool)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		cno, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil || cno == 0 {
			continue
		}
		isSnap := fields[3] == "ss"
		if !isSnap {
			for _, f := range fields[1:] {
				if f == "ss" {
					isSnap = true
					break
				}
			}
		}
		if isSnap && !seen[cno] {
			seen[cno] = true
			cnos = append(cnos, cno)
		}
	}
	sort.Slice(cnos, func(i, j int) bool { return cnos[i] < cnos[j] })
	return cnos
}

func listNILFS2Snapshots(ctx context.Context, lscpBin, dev string) ([]uint64, error) {
	lCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(lCtx, lscpBin, "-s", dev).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("lscp -s %s: %w (%s)", dev, err, strings.TrimSpace(string(out)))
	}
	return parseNILFS2SnapshotCNOs(out), nil
}

func parseNILFS2LeaseName(name string) (pid int, snapShort string, cno uint64, ok bool) {
	if !strings.HasPrefix(name, "nilfs2_") || !strings.HasSuffix(name, ".lease") {
		return 0, "", 0, false
	}
	core := strings.TrimSuffix(strings.TrimPrefix(name, "nilfs2_"), ".lease")
	parts := strings.Split(core, "_")
	if len(parts) != 3 {
		return 0, "", 0, false
	}
	pVal, err := strconv.Atoi(parts[0])
	if err != nil || pVal <= 0 {
		return 0, "", 0, false
	}
	if _, err := strconv.ParseInt(parts[1], 10, 64); err != nil {
		return 0, "", 0, false
	}
	cVal, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || cVal == 0 {
		return 0, "", 0, false
	}
	return pVal, "kerr_" + parts[0] + "_" + parts[1], cVal, true
}

func countWritableNILFS2Mounts() int {
	mounts, err := ListMounts()
	if err != nil {
		return 0
	}
	seenDevs := make(map[string]bool)
	for _, m := range mounts {
		if m.FSType != "nilfs2" || m.HasMountOption("ro") {
			continue
		}
		if _, hasCP := m.MountOptionValue("cp"); hasCP {
			continue
		}
		d := m.CanonicalDevice
		if d == "" {
			d = m.Device
		}
		if d != "" {
			seenDevs[d] = true
		}
	}
	return len(seenDevs)
}

func syncNILFS2Checkpoint(mkcpBin, dev string) {
	if mkcpBin == "" {
		return
	}
	sCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_, err := exec.CommandContext(sCtx, mkcpBin, dev).CombinedOutput()
	cancel()
	if err != nil && countWritableNILFS2Mounts() == 1 {
		fCtx, fCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_, _ = exec.CommandContext(fCtx, mkcpBin).CombinedOutput()
		fCancel()
	}
}

func demoteNILFS2Snapshot(mkcpBin, chcpBin, dev string, cno uint64) error {
	if chcpBin == "" || cno == 0 {
		return nil
	}
	cnoStr := strconv.FormatUint(cno, 10)
	var lastErr error
	var lastMsg string

	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			// Linux fs/nilfs2/super.c (nilfs_checkpoint_is_mounted) rejects ss->cp demotion with EBUSY
			// while cno >= nilfs_last_cno(nilfs). Promoting cno via `mkcp -s` dirties cpfile without
			// constructing segment cno+1 until segctord's 5s timer fires; running plain `mkcp` issues
			// NILFS_IOCTL_SYNC to flush segment cno+1 and advance ns_last_cno past cno immediately.
			syncNILFS2Checkpoint(mkcpBin, dev)
			if attempt > 1 {
				time.Sleep(time.Duration((attempt-1)*150) * time.Millisecond)
			}
		}

		dCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(dCtx, chcpBin, "cp", dev, cnoStr).CombinedOutput()
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		lastMsg = strings.TrimSpace(string(out))
		low := strings.ToLower(lastMsg)
		if !strings.Contains(low, "cannot open") &&
			(strings.Contains(low, "no checkpoint") ||
				strings.Contains(low, "nonexistent") ||
				strings.Contains(low, "no such") ||
				strings.Contains(low, "not found")) {
			return nil
		}

		// Work around nilfs-utils 2.2.12–2.2.14 chcp explicit-device argument regression when unambiguous.
		if countWritableNILFS2Mounts() == 1 {
			fCtx, fCancel := context.WithTimeout(context.Background(), 15*time.Second)
			fOut, fErr := exec.CommandContext(fCtx, chcpBin, "cp", cnoStr).CombinedOutput()
			fCancel()
			if fErr == nil {
				return nil
			}
			fMsg := strings.TrimSpace(string(fOut))
			if fMsg != "" {
				lastMsg = fMsg
				low = strings.ToLower(lastMsg)
			}
		}

		if !strings.Contains(low, "busy") {
			break
		}
	}
	return fmt.Errorf("chcp cp %s %d: %w (%s)", dev, cno, lastErr, lastMsg)
}

func destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, dev string, cno uint64, snapDir, leasePath string) error {
	uErr := unmountEphemeralSnapDir(umountBin, snapDir)
	if snapDir != "" {
		_ = os.Remove(snapDir)
	}
	cErr := demoteNILFS2Snapshot(mkcpBin, chcpBin, dev, cno)
	if uErr == nil && cErr == nil && leasePath != "" {
		_ = os.Remove(leasePath)
	}
	if uErr != nil {
		return uErr
	}
	return cErr
}

func sweepStaleNILFS2Snapshots(cfg *Config, mkcpBin, chcpBin, umountBin, dev, dbDir string) {
	snapsBase := filepath.Clean(filepath.Join(dbDir, ".kerr_snaps"))
	if mounts, err := ListMounts(); err == nil {
		prefix := snapsBase + "/"
		for _, m := range mounts {
			if m.FSType != "nilfs2" || !strings.HasPrefix(m.MountPoint, prefix) {
				continue
			}
			shortName := filepath.Base(m.MountPoint)
			pid, ok := parseKerrSnapPID(shortName, "kerr_")
			if !ok || isProcessAliveKerr(pid) {
				continue
			}
			if uErr := unmountEphemeralSnapDir(umountBin, m.MountPoint); uErr == nil {
				_ = os.Remove(m.MountPoint)
				Logf(cfg, "unmounted stale nilfs2 snapshot mount %s", m.MountPoint)
			}
		}
	}

	entries, err := os.ReadDir(snapsBase)
	if err == nil {
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			pid, snapShort, cno, ok := parseNILFS2LeaseName(de.Name())
			if !ok || isProcessAliveKerr(pid) {
				continue
			}
			leasePath := filepath.Join(snapsBase, de.Name())
			leaseDev := dev
			if raw, rErr := os.ReadFile(leasePath); rErr == nil {
				first := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
				if first != "" {
					leaseDev = first
				}
			}
			if leaseDev != dev {
				continue
			}
			snapDir := filepath.Join(snapsBase, snapShort)
			if dErr := destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, leaseDev, cno, snapDir, leasePath); dErr != nil {
				Logf(cfg, "warning: failed to clean stale nilfs2 snapshot cp=%d on %s: %v", cno, leaseDev, dErr)
			} else {
				Logf(cfg, "cleaned stale nilfs2 snapshot cp=%d on %s", cno, leaseDev)
			}
		}
	}

	sweepStaleSnapMountDirs(snapsBase)
}

func buildNILFS2TarDumpPipeline(
	ctx context.Context,
	cfg *Config,
	mnt *MountInfo,
	level int,
	refTime time.Time,
	fullDump bool,
	dbDir string,
) (*DumpPipeline, error) {
	mkcpBin, lscpBin, chcpBin, mountBin, umountBin, err := resolveNILFS2Bins()
	if err != nil {
		return nil, err
	}
	tarBin, err := resolveGNUTarBin()
	if err != nil {
		return nil, err
	}

	dev := strings.TrimSpace(mnt.CanonicalDevice)
	if dev == "" {
		dev = strings.TrimSpace(mnt.Device)
	}
	if dev == "" {
		return nil, fmt.Errorf("nilfs2 mount %s has empty block device", mnt.MountPoint)
	}

	sweepStaleNILFS2Snapshots(cfg, mkcpBin, chcpBin, umountBin, dev, dbDir)

	snapsBase := filepath.Join(dbDir, ".kerr_snaps")
	if err := os.MkdirAll(snapsBase, 0700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", snapsBase, err)
	}

	beforeList, err := listNILFS2Snapshots(ctx, lscpBin, dev)
	if err != nil {
		return nil, err
	}
	beforeSet := make(map[uint64]bool, len(beforeList))
	for _, c := range beforeList {
		beforeSet[c] = true
	}

	mkOut, err := exec.CommandContext(ctx, mkcpBin, "-s", dev).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("mkcp -s %s: %w (%s)", dev, err, strings.TrimSpace(string(mkOut)))
	}

	afterList, err := listNILFS2Snapshots(ctx, lscpBin, dev)
	if err != nil {
		return nil, err
	}
	var snapCNO uint64
	for i := len(afterList) - 1; i >= 0; i-- {
		if !beforeSet[afterList[i]] {
			snapCNO = afterList[i]
			break
		}
	}
	if snapCNO == 0 {
		return nil, fmt.Errorf("mkcp -s %s succeeded but no new snapshot CNO appeared in lscp -s", dev)
	}

	pid := os.Getpid()
	nonce := time.Now().UnixNano()
	snapShort := fmt.Sprintf("kerr_%d_%d", pid, nonce)
	snapDir := filepath.Join(snapsBase, snapShort)
	leasePath := filepath.Join(snapsBase, fmt.Sprintf("nilfs2_%d_%d_%d.lease", pid, nonce, snapCNO))
	_ = writeAtomic0600(leasePath, []byte(fmt.Sprintf("%s\n%d\n", dev, snapCNO)))

	if err := os.MkdirAll(snapDir, 0700); err != nil {
		_ = destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, dev, snapCNO, snapDir, leasePath)
		return nil, fmt.Errorf("mkdir %s: %w", snapDir, err)
	}

	mOut, mErr := exec.CommandContext(ctx, mountBin, "-t", "nilfs2", "-r", "-o", fmt.Sprintf("cp=%d", snapCNO), dev, snapDir).CombinedOutput()
	if mErr != nil {
		_ = destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, dev, snapCNO, snapDir, leasePath)
		return nil, fmt.Errorf("mount -t nilfs2 -r -o cp=%d %s -> %s: %w (%s)", snapCNO, dev, snapDir, mErr, strings.TrimSpace(string(mOut)))
	}
	if st, sErr := os.Stat(snapDir); sErr != nil || !st.IsDir() {
		_ = destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, dev, snapCNO, snapDir, leasePath)
		if sErr != nil {
			return nil, fmt.Errorf("stat nilfs2 snapshot mount %s: %w", snapDir, sErr)
		}
		return nil, fmt.Errorf("nilfs2 snapshot path %s is not a directory", snapDir)
	}

	var incListPath string
	cleanupFn := func() error {
		if incListPath != "" {
			_ = os.Remove(incListPath)
		}
		return destroyNILFS2Snapshot(mkcpBin, chcpBin, umountBin, dev, snapCNO, snapDir, leasePath)
	}

	if !fullDump && level > 0 {
		incListPath, err = buildSnapshotIncrementalList(snapDir, refTime, dbDir)
		if err != nil {
			_ = cleanupFn()
			return nil, err
		}
	}

	tarArgs := buildTarDumpArgs(TarGNU, incListPath, fullDump, level)
	dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
	dumpCmd.Dir = snapDir
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocArgs := buildTarTOCArgs(TarGNU)
	tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      "linux-nilfs2-tar",
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseTarTOCOutput,
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanupFn,
	}, nil
}

// ============================================================================
// CEPHFS VFS `.snap` + `ceph.dir.rctime` DRIVER (`linux-cephfs-tar`)
// ============================================================================

func destroyCephSnapshot(snapDir string) error {
	if snapDir == "" {
		return nil
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*120) * time.Millisecond)
		}
		err := unix.Rmdir(snapDir)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		lastErr = err
		if !errors.Is(err, unix.EBUSY) {
			break
		}
	}
	return fmt.Errorf("rmdir cephfs snapshot %s: %w", snapDir, lastErr)
}

func sweepStaleCephSnapshots(cfg *Config, mountPoint, snapDirName string) {
	snapRoot := filepath.Join(mountPoint, snapDirName)
	entries, err := os.ReadDir(snapRoot)
	if err != nil {
		return
	}
	for _, de := range entries {
		name := de.Name()
		// Inherited Ceph ancestor snapshots begin with '_' (`_<name>_<ino>`); parseKerrSnapPID
		// strictly matches direct `kerr_<pid>_<ns>` snapshots created at this mount root.
		pid, ok := parseKerrSnapPID(name, "kerr_")
		if !ok || isProcessAliveKerr(pid) {
			continue
		}
		full := filepath.Join(snapRoot, name)
		if dErr := destroyCephSnapshot(full); dErr != nil {
			Logf(cfg, "warning: failed to clean stale cephfs snapshot %s: %v", full, dErr)
		} else {
			Logf(cfg, "cleaned stale cephfs snapshot %s", full)
		}
	}
}

func buildCephFSIncrementalList(fsType, snapDir string, since time.Time, dbDir, snapDirName string) (string, error) {
	var rootStat unix.Stat_t
	snapRootDot := strings.TrimRight(snapDir, "/") + "/."
	if err := unix.Stat(snapRootDot, &rootStat); err != nil {
		return "", fmt.Errorf("stat cephfs snapshot root %s: %w", snapDir, err)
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
	wroteCount := 0
	writeEntry := func(rel string) error {
		if _, err := bw.WriteString("./"); err != nil {
			return err
		}
		if _, err := bw.WriteString(rel); err != nil {
			return err
		}
		if err := bw.WriteByte(0); err != nil {
			return err
		}
		wroteCount++
		return nil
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
				name == ".snap" ||
				(snapDirName != "" && name == snapDirName) ||
				name == ".kerr_snaps" ||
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

			_, mtime, ctime := statTimes(&st)
			entryChanged := inodeModifiedSince(mtime, ctime, since)
			if entryChanged {
				if err := writeEntry(relPath); err != nil {
					return err
				}
			}

			if ftype == unix.S_IFDIR {
				if !entryChanged && !since.IsZero() && isLinuxSubtreeUnchangedSince(fsType, fullPath, since) {
					continue
				}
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
	if wroteCount == 0 {
		if _, err := bw.WriteString("."); err != nil {
			return "", err
		}
		if err := bw.WriteByte(0); err != nil {
			return "", err
		}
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

func buildCephFSTarDumpPipeline(
	ctx context.Context,
	cfg *Config,
	mnt *MountInfo,
	level int,
	refTime time.Time,
	fullDump bool,
	dbDir string,
) (*DumpPipeline, error) {
	tarBin, err := resolveGNUTarBin()
	if err != nil {
		return nil, err
	}

	snapDirName := mnt.CephSnapDirName()
	flushLinuxMountForScan(mnt)
	sweepStaleCephSnapshots(cfg, mnt.MountPoint, snapDirName)

	snapShort := fmt.Sprintf("kerr_%d_%d", os.Getpid(), time.Now().UnixNano())
	snapDir := filepath.Join(mnt.MountPoint, snapDirName, snapShort)
	if err := os.Mkdir(snapDir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir cephfs snapshot %s (ensure MDS allow_new_snaps is enabled on the CephFS volume): %w", snapDir, err)
	}
	if st, sErr := os.Stat(snapDir); sErr != nil || !st.IsDir() {
		_ = destroyCephSnapshot(snapDir)
		if sErr != nil {
			return nil, fmt.Errorf("access cephfs snapshot %s: %w", snapDir, sErr)
		}
		return nil, fmt.Errorf("cephfs snapshot %s is not a directory", snapDir)
	}

	var incListPath string
	cleanupFn := func() error {
		if incListPath != "" {
			_ = os.Remove(incListPath)
		}
		return destroyCephSnapshot(snapDir)
	}

	if !fullDump && level > 0 {
		incListPath, err = buildCephFSIncrementalList(mnt.FSType, snapDir, refTime, dbDir, snapDirName)
		if err != nil {
			_ = cleanupFn()
			return nil, err
		}
	}

	tarArgs := buildTarDumpArgsWithExcludes(TarGNU, incListPath, fullDump, level, snapDirName)
	dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
	dumpCmd.Dir = snapDir
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocArgs := buildTarTOCArgs(TarGNU)
	tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	parseFn := func(r io.Reader, catalogRoot string, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
		return parseTarTOCOutputWithSkip(r, catalogRoot, countAtomic, snapDirName)
	}

	return &DumpPipeline{
		DriverName:      "linux-cephfs-tar",
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseFn,
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanupFn,
	}, nil
}

// BuildDumpPipeline constructs an ext2/3/4 `dump`/`restore` pipeline, an XFS `xfsdump`/`xfsrestore` pipeline,
// a `vfat` in-process PAX pipeline, or an atomic read-only `btrfs` / `zfs` / `nilfs2` / `cephfs` snapshot + GNU `tar` (`pax`) pipeline.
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

	if isVfatPAXFS(mnt.FSType) {
		return &DumpPipeline{
			DriverName: "linux-vfat-pax",
			StreamDump: func(streamCtx context.Context, w io.Writer, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
				entries, sErr := StreamPAXSnapshot(streamCtx, mnt.MountPoint, fullDump, level, refTime, w, countAtomic)
				if sErr != nil {
					return nil, sErr
				}
				// FAT32 on-disk write timestamps use 2-second granularity (floored to even seconds).
				// If dumpStartTime landed on an odd second, wait out that second so any subsequent
				// post-dump file write lands on an even second strictly after dumpStartTime.
				if meta.Timestamp.Unix()%2 != 0 {
					nextEven := time.Unix(meta.Timestamp.Unix()+1, 20*int64(time.Millisecond))
					if rem := time.Until(nextEven); rem > 0 {
						timer := time.NewTimer(rem)
						select {
						case <-streamCtx.Done():
							timer.Stop()
							return nil, streamCtx.Err()
						case <-timer.C:
						}
					}
				}
				return entries, nil
			},
			CatalogRoot:     mnt.MountPoint,
			RecordDumpDates: true,
		}, nil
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

		tarArgs := buildTarDumpArgs(TarGNU, incListPath, fullDump, level)
		dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
		dumpCmd.Dir = snapDir
		dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

		tocArgs := buildTarTOCArgs(TarGNU)
		tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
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
		return buildZFSTarDumpPipeline(ctx, cfg, mnt, zfsBin, tarBin, TarGNU, "linux-zfs-tar", level, refTime, fullDump, dbDir)
	}

	if isNILFS2FS(mnt.FSType) {
		return buildNILFS2TarDumpPipeline(ctx, cfg, mnt, level, refTime, fullDump, dbDir)
	}

	if isCephFS(mnt.FSType) {
		return buildCephFSTarDumpPipeline(ctx, cfg, mnt, level, refTime, fullDump, dbDir)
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

func stageDirSupportsXattrs(stageDir string) bool {
	_, err := unix.Llistxattr(stageDir, nil)
	if err != nil && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP)) {
		return false
	}
	return true
}

func stripGNUTarXattrACLArgs(args []string) []string {
	out := make([]string, 0, len(args))
	afterDoubleDash := false
	for _, a := range args {
		if a == "--" {
			afterDoubleDash = true
			out = append(out, a)
			continue
		}
		if !afterDoubleDash &&
			(a == "--xattrs" ||
				a == "--acls" ||
				strings.HasPrefix(a, "--xattrs-include=") ||
				strings.HasPrefix(a, "--xattrs-exclude=")) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// BuildRestoreCmd auto-detects XFS (`xFSdump0`), btrfs/zfs/nilfs2/cephfs/vfat POSIX `tar` (`ustar`), or BSD/ext2-4 `dump` streams
// from the decompressed header and constructs the non-interactive extraction command targeting stageDir
// (returning nil, nil when staging onto a FAT32/vfat filesystem so Engine extracts PAX streams in-process).
func BuildRestoreCmd(ctx context.Context, magicHeader []byte, stageDir string, mountPoint string, markedPaths []string, fullSnapshot bool) (*exec.Cmd, error) {
	isXFS := len(magicHeader) >= len(xfsDumpMagic) && string(magicHeader[:len(xfsDumpMagic)]) == xfsDumpMagic
	isTar := !isXFS && isTarStream(magicHeader)

	if !isXFS && !isTar && len(magicHeader) == 0 {
		if mnt, err := ResolveMount(mountPoint); err == nil {
			switch {
			case mnt.FSType == "xfs":
				isXFS = true
			case isSnapshotTarFS(mnt.FSType), isVfatPAXFS(mnt.FSType):
				isTar = true
			}
		}
	}

	if isXFS {
		xfsRestoreBin, err := resolveSysBin("xfsrestore")
		if err != nil {
			return nil, fmt.Errorf("archive is an xfsdump stream: %w", err)
		}
		// Omit -v silent so xfsrestore runs at default verbose level (logging session status and any
		// ERROR: diagnostics into Engine's bounded stdout buffer without per-file trace output).
		args := []string{"-F", "-J"}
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
		if isStageDirFAT(stageDir) {
			return nil, nil
		}
		tarBin, err := resolveGNUTarBin()
		if err != nil {
			if isPAXTarStream(magicHeader) {
				return nil, nil
			}
			return nil, fmt.Errorf("archive is a POSIX tar stream: %w", err)
		}
		args := buildTarRestoreArgs(TarGNU, stageDir, markedPaths, fullSnapshot)
		if !stageDirSupportsXattrs(stageDir) {
			args = stripGNUTarXattrACLArgs(args)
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
	return isBenignTarRestoreExit(TarGNU, cmd, waitErr, stderr, markedPaths, fullSnapshot)
}

// ProbeHostTools reports availability of ext2/3/4, XFS, Btrfs, OpenZFS, NILFS2, CephFS, and builtin PAX runtime tools for `kerr -S`.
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
	if mkcpPath, _, _, _, _, err := resolveNILFS2Bins(); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (mkcp/lscp/chcp)", "nilfs2", mkcpPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (nilfs-tools: mkcp/lscp/chcp)", "nilfs2"))
	}
	if tarPath, err := resolveGNUTarBin(); err == nil {
		if cfPath, cfErr := resolveSysBin("ceph-fuse"); cfErr == nil {
			lines = append(lines, fmt.Sprintf("%-11s: READY — VFS .snap + %s (& %s)", "cephfs", tarPath, cfPath))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: READY — VFS .snap + %s (zero client pkgs)", "cephfs", tarPath))
		}
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (GNU tar)", "gnu tar", tarPath))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%v)", "cephfs", err))
		lines = append(lines, fmt.Sprintf("%-11s: NOT INSTALLED (%v)", "gnu tar", err))
	}
	lines = append(lines, fmt.Sprintf("%-11s: READY — builtin archive/tar (vfat & cross-OS PAX)", "pax engine"))
	return lines
}
