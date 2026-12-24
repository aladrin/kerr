//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	DefaultConfigDir  = "/etc/kerr.d"
	DefaultConfigFile = "/etc/kerr.d/config.json"
	DefaultDBDir      = "/var/db/kerr"
	DefaultLockFile   = "/var/run/kerr.lock"
	DefaultLogFile    = "/var/log/kerr"

	recommendedPeerUser = "_kerr"
)

// Optional platform-specific filesystem scan hooks (wired by platform_linux.go for CephFS syncfs + ceph.dir.rctime pruning).
var (
	platformFlushMountForScan     func(mnt *MountInfo)
	platformSubtreeUnchangedSince func(fsType, dirPath string, since time.Time) bool
)

// FileLock wraps an exclusive kernel flock(2) handle.
type FileLock struct {
	file   *os.File
	path   string
	waited time.Duration
}

// Waited returns the wall-clock time spent waiting on lock contention before acquisition.
func (l *FileLock) Waited() time.Duration {
	if l == nil {
		return 0
	}
	return l.waited
}

func readLockHolderPID(f *os.File) string {
	if f == nil {
		return ""
	}
	_, _ = f.Seek(0, io.SeekStart)
	var buf [64]byte
	n, _ := f.Read(buf[:])
	holder := strings.TrimSpace(string(buf[:n]))
	if idx := strings.IndexAny(holder, " \t\r\n"); idx > 0 {
		holder = holder[:idx]
	}
	return holder
}

func lockFileMatchesDisk(lockPath string, fd int) bool {
	var stPath, stFD unix.Stat_t
	if err := unix.Stat(lockPath, &stPath); err != nil {
		return false
	}
	if err := unix.Fstat(fd, &stFD); err != nil {
		return false
	}
	return stPath.Dev == stFD.Dev && stPath.Ino == stFD.Ino
}

// AcquireLock acquires a non-blocking exclusive kernel flock(2) on lockPath.
func AcquireLock(lockPath string) (*FileLock, error) {
	return AcquireLockWait(context.Background(), lockPath, 0, nil)
}

// AcquireLockWait acquires an exclusive kernel flock(2) on lockPath, failing immediately when maxWait <= 0
// or polling up to maxWait (honoring ctx cancellation) when maxWait > 0.
func AcquireLockWait(ctx context.Context, lockPath string, maxWait time.Duration, onWait func(holderPID string)) (*FileLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(lockPath) == "" {
		lockPath = DefaultLockFile
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0755); err != nil {
		return nil, fmt.Errorf("mkdir lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open lockfile %s: %w", lockPath, err)
	}

	start := time.Now()
	var deadline time.Time
	if maxWait > 0 {
		deadline = start.Add(maxWait)
	}
	notifiedWait := false
	pollDelay := 200 * time.Millisecond

	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			if !lockFileMatchesDisk(lockPath, int(f.Fd())) {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
				f, err = os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
				if err != nil {
					return nil, fmt.Errorf("reopen lockfile %s: %w", lockPath, err)
				}
				continue
			}
			_ = f.Truncate(0)
			_, _ = f.Seek(0, io.SeekStart)
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Sync()
			var waited time.Duration
			if notifiedWait {
				waited = time.Since(start)
			}
			return &FileLock{file: f, path: lockPath, waited: waited}, nil
		}

		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("flock %s: %w", lockPath, err)
		}

		holder := readLockHolderPID(f)
		if maxWait <= 0 {
			_ = f.Close()
			return nil, &AlreadyRunningError{
				LockPath:  lockPath,
				HolderPID: holder,
			}
		}

		now := time.Now()
		if !now.Before(deadline) {
			_ = f.Close()
			waited := now.Sub(start)
			if waited < maxWait {
				waited = maxWait
			}
			return nil, &AlreadyRunningError{
				LockPath:  lockPath,
				HolderPID: holder,
				Waited:    waited,
			}
		}

		if cErr := ctx.Err(); cErr != nil {
			_ = f.Close()
			return nil, cErr
		}

		if !notifiedWait {
			notifiedWait = true
			if onWait != nil {
				onWait(holder)
			}
		}

		sleepDur := pollDelay
		if rem := time.Until(deadline); rem < sleepDur {
			sleepDur = rem
		}
		if sleepDur <= 0 {
			continue
		}

		timer := time.NewTimer(sleepDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if pollDelay < time.Second {
			pollDelay = min(time.Second, pollDelay*2)
		}
	}
}

// Release unlocks and closes the underlying lockfile descriptor.
func (l *FileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

func isPrivilegedRuntime() bool {
	return os.Geteuid() == 0
}

// hasLocalConfigAccess reports whether the current process is root or owns cfg.EffectiveConfigDir()
// (allowing non-root unit tests and `-f /tmp/...` smoke tests to manage keys/escrow while keeping `_kerr`
// locked out of root-owned `/etc/kerr.d`).
func hasLocalConfigAccess(cfg *Config) bool {
	if isPrivilegedRuntime() {
		return true
	}
	if cfg == nil {
		return false
	}
	euid := uint32(os.Geteuid())
	cur := filepath.Clean(cfg.EffectiveConfigDir())
	for {
		var st unix.Stat_t
		if err := unix.Stat(cur, &st); err == nil {
			return st.Uid == euid
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func lookupRecommendedPeerUser() (uid, gid int, ok bool) {
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return 0, 0, false
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 || parts[0] != recommendedPeerUser {
			continue
		}
		u, uErr := strconv.Atoi(parts[2])
		g, gErr := strconv.Atoi(parts[3])
		if uErr == nil && gErr == nil && u > 0 && g >= 0 {
			return u, g, true
		}
	}
	return 0, 0, false
}

// ensurePeersStoragePerms ensures `/var/db/kerr/peers` is 0700 and accessible to `_kerr` when that account exists,
// setting `/var/db/kerr` to 0711 (traverse-only) while keeping `jobs/` and `<client>/` 0700 root-only.
func ensurePeersStoragePerms(cfg *Config) error {
	peersDir := cfg.PeersDir()
	if err := os.MkdirAll(peersDir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", peersDir, err)
	}
	if !isPrivilegedRuntime() {
		return nil
	}
	uid, gid, hasPeerUser := lookupRecommendedPeerUser()
	if !hasPeerUser {
		_ = os.Chmod(peersDir, 0700)
		return nil
	}
	_ = os.Chmod(cfg.EffectiveDBDir(), 0711)
	_ = os.Chown(peersDir, uid, gid)
	_ = os.Chmod(peersDir, 0700)

	entries, err := os.ReadDir(peersDir)
	if err == nil {
		for _, de := range entries {
			if de.IsDir() {
				continue
			}
			full := filepath.Join(peersDir, de.Name())
			_ = os.Lchown(full, uid, gid)
			_ = os.Chmod(full, 0600)
		}
	}
	return nil
}

func fixPeerArtifactOwner(path string) {
	if !isPrivilegedRuntime() {
		_ = os.Chmod(path, 0600)
		return
	}
	if uid, gid, ok := lookupRecommendedPeerUser(); ok {
		_ = os.Lchown(path, uid, gid)
	}
	_ = os.Chmod(path, 0600)
}

func buildPrivHelperCmds(ctx context.Context, selfBin, configPath string) ([]*exec.Cmd, error) {
	if strings.TrimSpace(selfBin) == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve kerr executable: %w", err)
		}
		selfBin = exe
	}

	var kerrArgs []string
	cleanCfg := strings.TrimSpace(configPath)
	if cleanCfg != "" && filepath.Clean(cleanCfg) != DefaultConfigFile {
		kerrArgs = append(kerrArgs, "-f", cleanCfg)
	}
	kerrArgs = append(kerrArgs, "--peer-priv")

	type escalator struct {
		paths []string
		flags []string
	}
	candidates := []escalator{
		{paths: []string{"/usr/bin/doas", "/usr/local/bin/doas"}, flags: []string{"-n"}},
		{paths: []string{"/usr/bin/sudo", "/usr/local/bin/sudo", "/usr/pkg/bin/sudo", "/opt/ooce/bin/sudo", "/opt/local/bin/sudo"}, flags: []string{"-n"}},
		{paths: []string{"/usr/bin/pfexec"}, flags: nil},
	}

	seen := make(map[string]bool)
	var cmds []*exec.Cmd
	for _, cand := range candidates {
		for _, p := range cand.paths {
			st, err := os.Stat(p)
			if err != nil || st.IsDir() || (st.Mode()&0111) == 0 {
				continue
			}
			canon := p
			if resolved, rErr := filepath.EvalSymlinks(p); rErr == nil && resolved != "" {
				canon = resolved
			}
			if seen[canon] {
				continue
			}
			seen[canon] = true
			args := append([]string(nil), cand.flags...)
			args = append(args, selfBin)
			args = append(args, kerrArgs...)
			cmd := exec.CommandContext(ctx, p, args...)
			cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
			cmds = append(cmds, cmd)
		}
	}
	if len(cmds) == 0 {
		return nil, errors.New("no non-interactive privilege escalator (doas, sudo, or pfexec) found for kerr --peer-priv")
	}
	return cmds, nil
}

func ignoreHangupSignal() {
	signal.Ignore(unix.SIGHUP)
}

// spawnDetachedJobWorker launches `kerr --run-job <id>` in a new session with `/dev/null` stdio
// so closing an inbound SSH `--peer-stdio` pipe never interrupts or hangs an active restore.
func spawnDetachedJobWorker(selfBin, configPath, jobID string) (int, error) {
	if strings.TrimSpace(selfBin) == "" {
		exe, err := os.Executable()
		if err != nil {
			return 0, fmt.Errorf("resolve kerr executable: %w", err)
		}
		selfBin = exe
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	var args []string
	cleanCfg := strings.TrimSpace(configPath)
	if cleanCfg != "" && filepath.Clean(cleanCfg) != DefaultConfigFile {
		args = append(args, "-f", cleanCfg)
	}
	args = append(args, "--run-job", jobID)

	cmd := exec.Command(selfBin, args...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("spawn background restore worker: %w", err)
	}
	pid := cmd.Process.Pid
	go func() {
		_ = cmd.Wait()
	}()
	return pid, nil
}

func terminateWorkerProcessGroup(pid int) error {
	if pid <= 0 || !isProcessAliveKerr(pid) {
		return nil
	}
	if err := unix.Kill(-pid, unix.SIGTERM); err != nil {
		_ = unix.Kill(pid, unix.SIGTERM)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessAliveKerr(pid) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	if isProcessAliveKerr(pid) {
		if err := unix.Kill(-pid, unix.SIGKILL); err != nil {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
	return nil
}

// ScanMountChanges walks mnt.MountPoint without crossing filesystem/subvolume/dataset boundaries (-xdev),
// checking both mtime and ctime against since to match dump(8)/xfsdump(8) incremental semantics
// (and pruning untouched CephFS subtrees via ceph.dir.rctime when available).
func ScanMountChanges(mnt *MountInfo, since time.Time, fullDump bool) (bool, int64, error) {
	if platformFlushMountForScan != nil {
		platformFlushMountForScan(mnt)
	}
	var rootStat unix.Stat_t
	if err := unix.Lstat(mnt.MountPoint, &rootStat); err != nil {
		return false, 0, fmt.Errorf("lstat %s: %w", mnt.MountPoint, err)
	}
	devID := uint64(rootStat.Dev)
	changed := fullDump
	var totalBytes int64

	cephSnapDir := ""
	if mnt.FSType == "ceph" || mnt.FSType == "fuse.ceph-fuse" {
		cephSnapDir = mnt.CephSnapDirName()
	}

	var walkDir func(dir string) error
	walkDir = func(dir string) error {
		f, err := os.Open(dir)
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

		for _, name := range names {
			if name == ".zfs" ||
				name == ".kerr_snaps" ||
				(cephSnapDir != "" && name == cephSnapDir) ||
				(name == ".snap" && dir == mnt.MountPoint && (mnt.FSType == "ufs" || mnt.FSType == "ffs")) ||
				strings.HasPrefix(name, ".kerr_stage_") ||
				strings.HasPrefix(name, ".kerr_btrfs_snap_") ||
				strings.HasPrefix(name, "xfsrestorehousekeeping") {
				continue
			}
			fullPath := filepath.Join(dir, name)
			var st unix.Stat_t
			if err := unix.Lstat(fullPath, &st); err != nil {
				continue
			}
			if uint64(st.Dev) != devID {
				continue
			}
			ftype := uint32(st.Mode) & unix.S_IFMT
			if ftype == unix.S_IFSOCK {
				continue
			}

			_, mtime, ctime := statTimes(&st)
			entryChanged := fullDump || inodeModifiedSince(mtime, ctime, since)
			if entryChanged {
				changed = true
				if ftype == unix.S_IFREG {
					totalBytes += int64(st.Size)
				}
			}
			if ftype == unix.S_IFDIR {
				if !fullDump && !entryChanged && !since.IsZero() &&
					platformSubtreeUnchangedSince != nil &&
					platformSubtreeUnchangedSince(mnt.FSType, fullPath, since) {
					continue
				}
				if err := walkDir(fullPath); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walkDir(mnt.MountPoint); err != nil {
		return false, 0, err
	}
	return changed, totalBytes, nil
}

func readRestrictedKeyFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if isSymlinkOpenErr(err) {
			return nil, fmt.Errorf("refusing symlink keyfile %s", path)
		}
		return nil, fmt.Errorf("open keyfile %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat keyfile %s: %w", path, err)
	}
	mode := uint32(st.Mode)
	if (mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, fmt.Errorf("keyfile %s is not a regular file", path)
	}
	if (mode & 0077) != 0 {
		return nil, fmt.Errorf("keyfile %s has insecure permissions %#o (require chmod 0400)", path, mode&0777)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return nil, fmt.Errorf("read keyfile %s: %w", path, err)
	}
	return raw, nil
}

func createRestrictedKeyFile(path string, hexBuf []byte) (bool, error) {
	fd, openErr := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0400)
	if openErr != nil {
		if errors.Is(openErr, unix.EEXIST) {
			return false, nil
		}
		if isSymlinkOpenErr(openErr) {
			return false, fmt.Errorf("refusing symlink keyfile %s", path)
		}
		return false, fmt.Errorf("atomic create keyfile %s: %w", path, openErr)
	}

	f := os.NewFile(uintptr(fd), path)
	writeOK := false
	defer func() {
		if !writeOK {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()

	if _, err := f.Write(hexBuf); err != nil {
		return false, fmt.Errorf("write keyfile %s: %w", path, err)
	}
	if err := unix.Fsync(fd); err != nil {
		return false, fmt.Errorf("fsync keyfile %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close keyfile %s: %w", path, err)
	}
	writeOK = true
	return true, nil
}

func startSSLSubprocess(
	ctx context.Context,
	rt *SSLRuntime,
	modeFlag string,
	encSecret []byte,
	stdin io.Reader,
) (*exec.Cmd, io.ReadCloser, *bytes.Buffer, error) {
	passR, passW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create fd:3 pipe: %w", err)
	}

	cmd := exec.CommandContext(
		ctx,
		rt.Binary,
		"enc",
		rt.CipherFlag,
		"-pbkdf2",
		"-iter", PBKDF2Iterations,
		"-salt",
		modeFlag,
		"-pass", "fd:3",
	)
	if rt.LDLibraryPath != "" {
		cmd.Env = applyLDLibraryPath(os.Environ(), rt.LDLibraryPath)
	}
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	cmd.Stdin = stdin
	cmd.ExtraFiles = []*os.File{passR}

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = passR.Close()
		_ = passW.Close()
		return nil, nil, nil, fmt.Errorf("attach %s stdout: %w", rt.Provider, err)
	}

	if err := cmd.Start(); err != nil {
		_ = passR.Close()
		_ = passW.Close()
		_ = stdout.Close()
		return nil, nil, nil, fmt.Errorf("start %s (%s): %w", rt.Provider, modeFlag, err)
	}
	_ = passR.Close()

	passLine := make([]byte, len(encSecret)+1)
	copy(passLine, encSecret)
	passLine[len(encSecret)] = '\n'
	_, writeErr := passW.Write(passLine)
	clear(passLine)
	closeErr := passW.Close()
	if writeErr != nil || closeErr != nil {
		_ = stdout.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, nil, nil, fmt.Errorf("write secret to fd:3: %v / %v", writeErr, closeErr)
	}

	return cmd, stdout, &stderr, nil
}

func resolvePlatformSSHBinary() (string, error) {
	for _, cand := range []string{"/usr/bin/ssh", "/usr/local/bin/ssh", "/bin/ssh"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
			return cand, nil
		}
	}
	if p, err := exec.LookPath("ssh"); err == nil {
		return p, nil
	}
	return "", errors.New("ssh binary not found in system paths")
}

type openSSHFeatureSet struct {
	preferredKexArg   string
	topPQKex          string
	hasMLDSA44Ed25519 bool
}

var sshFeatureCache sync.Map

func probeOpenSSHFeatures(sshBin string) openSSHFeatureSet {
	cleanBin := strings.TrimSpace(sshBin)
	if cleanBin == "" {
		return openSSHFeatureSet{}
	}
	if cached, ok := sshFeatureCache.Load(cleanBin); ok {
		return cached.(openSSHFeatureSet)
	}

	var feat openSSHFeatureSet
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if kexOut, err := exec.CommandContext(ctx, cleanBin, "-Q", "kex").Output(); err == nil && len(kexOut) > 0 {
		supported := make(map[string]bool)
		sc := bufio.NewScanner(bytes.NewReader(kexOut))
		for sc.Scan() {
			tok := strings.TrimSpace(sc.Text())
			if tok != "" {
				supported[tok] = true
			}
		}
		pqOrder := []string{
			"mlkem768x25519-sha256",
			"sntrup761x25519-sha512",
			"sntrup761x25519-sha512@openssh.com",
		}
		ecOrder := []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256",
			"ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521",
			"diffie-hellman-group14-sha256",
		}
		var ordered []string
		hasPQ, hasEC := false, false
		for _, alg := range pqOrder {
			if supported[alg] {
				if feat.topPQKex == "" {
					feat.topPQKex = alg
				}
				ordered = append(ordered, alg)
				hasPQ = true
			}
		}
		for _, alg := range ecOrder {
			if supported[alg] {
				ordered = append(ordered, alg)
				hasEC = true
			}
		}
		if hasPQ && hasEC {
			feat.preferredKexArg = strings.Join(ordered, ",")
		}
	}

	keyOut, keyErr := exec.CommandContext(ctx, cleanBin, "-Q", "key").Output()
	if keyErr != nil || len(keyOut) == 0 {
		keyOut, keyErr = exec.CommandContext(ctx, cleanBin, "-Q", "PubkeyAcceptedAlgorithms").Output()
	}
	if keyErr == nil && len(keyOut) > 0 {
		sc := bufio.NewScanner(bytes.NewReader(keyOut))
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "ssh-mldsa44-ed25519" {
				feat.hasMLDSA44Ed25519 = true
				break
			}
		}
	}

	sshFeatureCache.Store(cleanBin, feat)
	return feat
}

func localSSHSupportsPQHybridKey() bool {
	sshBin, err := resolvePlatformSSHBinary()
	if err != nil {
		return false
	}
	return probeOpenSSHFeatures(sshBin).hasMLDSA44Ed25519
}

func localSSHPreferredKexSummary() string {
	sshBin, err := resolvePlatformSSHBinary()
	if err != nil {
		return "ssh-missing"
	}
	feat := probeOpenSSHFeatures(sshBin)
	if feat.topPQKex != "" {
		return feat.topPQKex + " (+curve25519-sha256 fallback)"
	}
	return "os-default (curve25519-sha256)"
}

func resolvePeerSSHIdentityArgs(sshBin, sshKey string) []string {
	cleanKey := strings.TrimSpace(sshKey)
	if cleanKey == "" {
		return nil
	}
	feat := probeOpenSSHFeatures(sshBin)
	base := filepath.Base(cleanKey)
	dir := filepath.Dir(cleanKey)

	switch base {
	case "id_mldsa44_ed25519_peer":
		ecFallback := filepath.Join(dir, "id_ed25519_peer")
		_, hasEC := os.Stat(ecFallback)
		if feat.hasMLDSA44Ed25519 {
			out := []string{"-i", cleanKey}
			if hasEC == nil {
				out = append(out, "-i", ecFallback)
			}
			return out
		}
		if hasEC == nil {
			return []string{"-i", ecFallback}
		}
		return []string{"-i", cleanKey}

	case "id_ed25519_peer":
		pqSibling := filepath.Join(dir, "id_mldsa44_ed25519_peer")
		if feat.hasMLDSA44Ed25519 {
			if st, err := os.Stat(pqSibling); err == nil && !st.IsDir() {
				return []string{"-i", pqSibling, "-i", cleanKey}
			}
		}
		return []string{"-i", cleanKey}

	default:
		return []string{"-i", cleanKey}
	}
}

func buildPlatformSSHCmd(ctx context.Context, sshBin, host string, port int, user, sshKey, remoteCmd string) *exec.Cmd {
	return buildPlatformPeerSSHCmd(ctx, sshBin, host, port, user, sshKey, "", remoteCmd)
}

func buildPlatformPeerSSHCmd(ctx context.Context, sshBin, host string, port int, user, sshKey, knownHostsPath, remoteCmd string) *exec.Cmd {
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	}
	if feat := probeOpenSSHFeatures(sshBin); feat.preferredKexArg != "" {
		args = append(args, "-o", "KexAlgorithms="+feat.preferredKexArg)
	}
	if kh := strings.TrimSpace(knownHostsPath); kh != "" && !strings.ContainsAny(kh, " \t\r\n\"'") {
		if st, err := os.Stat(kh); err == nil && !st.IsDir() {
			args = append(args, "-o", fmt.Sprintf("UserKnownHostsFile=%s ~/.ssh/known_hosts", kh))
		}
	}
	if port > 0 && port != 22 {
		args = append(args, "-p", strconv.Itoa(port))
	}
	args = append(args, resolvePeerSSHIdentityArgs(sshBin, sshKey)...)
	dest := host
	if user != "" {
		dest = user + "@" + host
	}
	args = append(args, "--", dest, remoteCmd)
	cmd := exec.CommandContext(ctx, sshBin, args...)
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	return cmd
}

func resolveSSHKeyscanBin() (string, error) {
	for _, cand := range []string{"/usr/bin/ssh-keyscan", "/usr/local/bin/ssh-keyscan", "/bin/ssh-keyscan"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
			return cand, nil
		}
	}
	if p, err := exec.LookPath("ssh-keyscan"); err == nil {
		return p, nil
	}
	return "", errors.New("ssh-keyscan binary not found")
}

func probeSSHHostKeyPlatform(ctx context.Context, host string, port int) (string, string, error) {
	host = strings.TrimSpace(host)
	if err := validateSafeSSHToken("host", host); err != nil || host == "" {
		return "", "", fmt.Errorf("invalid SSH host %q", host)
	}
	scanBin, err := resolveSSHKeyscanBin()
	if err != nil {
		return "", "", err
	}
	keyTypes := "ed25519,ecdsa,rsa"
	if localSSHSupportsPQHybridKey() {
		keyTypes = "ssh-mldsa44-ed25519,ed25519,ecdsa,rsa"
	}
	args := []string{"-T", "10", "-t", keyTypes}
	if port > 0 && port != 22 {
		args = append(args, "-p", strconv.Itoa(port))
	}
	args = append(args, "--", host)

	out, err := exec.CommandContext(ctx, scanBin, args...).Output()
	if err != nil && len(out) == 0 && keyTypes != "ed25519,ecdsa,rsa" {
		fallbackArgs := []string{"-T", "10", "-t", "ed25519,ecdsa,rsa"}
		if port > 0 && port != 22 {
			fallbackArgs = append(fallbackArgs, "-p", strconv.Itoa(port))
		}
		fallbackArgs = append(fallbackArgs, "--", host)
		out, err = exec.CommandContext(ctx, scanBin, fallbackArgs...).Output()
	}
	if err != nil && len(out) == 0 {
		return "", "", fmt.Errorf("ssh-keyscan %s: %w", host, err)
	}

	type parsedKey struct {
		prio int
		kt   string
		b64  string
	}
	var best parsedKey
	best.prio = 99

	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		kt := fields[1]
		prio := 50
		switch {
		case kt == "ssh-mldsa44-ed25519":
			prio = 0
		case kt == "ssh-ed25519":
			prio = 1
		case strings.HasPrefix(kt, "ecdsa-sha2-"):
			prio = 2
		case kt == "ssh-rsa":
			prio = 3
		}
		if prio < best.prio {
			best = parsedKey{prio: prio, kt: kt, b64: fields[2]}
		}
	}
	if best.b64 == "" {
		return "", "", fmt.Errorf("no SSH host key returned by %s:%d", host, max(22, port))
	}
	blob, err := base64.StdEncoding.DecodeString(best.b64)
	if err != nil {
		return "", "", fmt.Errorf("decode SSH host key from %s: %w", host, err)
	}
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) + " (" + best.kt + ")"

	hostSpec := host
	if port > 0 && port != 22 {
		hostSpec = fmt.Sprintf("[%s]:%d", host, port)
	}
	knownLine := fmt.Sprintf("%s %s %s", hostSpec, best.kt, best.b64)
	return fp, knownLine, nil
}

func parseStatToCatalogEntry(mntPath, relPath, fallbackType string, fallbackIno uint64) CatalogEntry {
	fullPath := filepath.Join(mntPath, relPath)
	var st unix.Stat_t
	if err := unix.Lstat(fullPath, &st); err != nil {
		t := "-"
		mode := uint32(0600)
		if fallbackType == "dir" {
			t = "d"
			mode = 0700
		}
		return CatalogEntry{
			Inode: fallbackIno,
			Type:  t,
			Mode:  mode,
			Path:  relPath,
		}
	}

	rawMode := uint32(st.Mode)
	var fType string
	switch rawMode & unix.S_IFMT {
	case unix.S_IFDIR:
		fType = "d"
	case unix.S_IFLNK:
		fType = "l"
	case unix.S_IFCHR:
		fType = "c"
	case unix.S_IFBLK:
		fType = "b"
	case unix.S_IFIFO:
		fType = "p"
	case unix.S_IFSOCK:
		fType = "s"
	default:
		fType = "-"
	}

	var linkTarget string
	if fType == "l" {
		if target, err := os.Readlink(fullPath); err == nil {
			linkTarget = target
		}
	}

	_, mtime, _ := statTimes(&st)
	return CatalogEntry{
		Inode:      uint64(st.Ino),
		Type:       fType,
		Mode:       rawMode & 07777,
		UID:        uint32(st.Uid),
		GID:        uint32(st.Gid),
		Size:       int64(st.Size),
		Mtime:      mtime.Unix(),
		LinkTarget: linkTarget,
		Path:       relPath,
	}
}

func applyStatMetadataOpts(dst string, st *unix.Stat_t, sandboxSafe bool) {
	if st == nil {
		return
	}
	rawMode := uint32(st.Mode)
	_ = os.Lchown(dst, int(st.Uid), int(st.Gid))
	if (rawMode & unix.S_IFMT) != unix.S_IFLNK {
		permMask := uint32(07777)
		if sandboxSafe {
			permMask = 01777
		}
		_ = os.Chmod(dst, os.FileMode(rawMode&permMask))
	}
	atim, mtim, _ := statTimespecs(st)
	ts := []unix.Timespec{atim, mtim}
	_ = unix.UtimesNanoAt(unix.AT_FDCWD, dst, ts, unix.AT_SYMLINK_NOFOLLOW)
}

func applyStatMetadata(dst string, st *unix.Stat_t) {
	applyStatMetadataOpts(dst, st, false)
}

func copySingleFileCrossFSOpts(src, dst string, st *unix.Stat_t, sandboxSafe bool) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	rawMode := uint32(st.Mode)
	switch rawMode & unix.S_IFMT {
	case unix.S_IFLNK:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		_ = os.Remove(dst)
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		applyStatMetadataOpts(dst, st, sandboxSafe)
		return nil

	case unix.S_IFIFO:
		_ = os.Remove(dst)
		permMask := uint32(07777)
		if sandboxSafe {
			permMask = 0777
		}
		if err := unix.Mkfifo(dst, rawMode&permMask); err != nil {
			return err
		}
		applyStatMetadataOpts(dst, st, sandboxSafe)
		return nil

	case unix.S_IFCHR, unix.S_IFBLK:
		if sandboxSafe {
			return nil
		}
		_ = os.Remove(dst)
		if err := mknodSpecial(dst, rawMode, uint64(st.Rdev)); err != nil {
			return err
		}
		applyStatMetadataOpts(dst, st, false)
		return nil

	case unix.S_IFREG:
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()

		tmpDst := fmt.Sprintf("%s.kerr_tmp_%d", dst, os.Getpid())
		out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(rawMode&0777))
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			_ = os.Remove(tmpDst)
			return err
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			_ = os.Remove(tmpDst)
			return err
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(tmpDst)
			return err
		}
		applyStatMetadataOpts(tmpDst, st, sandboxSafe)
		if err := os.Rename(tmpDst, dst); err != nil {
			_ = os.Remove(tmpDst)
			return err
		}
		return nil

	default:
		return nil
	}
}

// commitNode merges/moves a verified staged entry (file, symlink, or directory tree) onto dst,
// preserving untouched sibling files inside existing target directories during incremental restores.
func commitNode(src, dst string, count *int) error {
	return commitNodeOpts(src, dst, false, count)
}

func commitNodeOpts(src, dst string, sandboxSafe bool, count *int) error {
	var st unix.Stat_t
	if err := unix.Lstat(src, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("lstat staged path %s: %w", src, err)
	}

	rawMode := uint32(st.Mode)
	ftype := rawMode & unix.S_IFMT
	if ftype != unix.S_IFDIR {
		if sandboxSafe && (ftype == unix.S_IFCHR || ftype == unix.S_IFBLK) {
			_ = os.Remove(src)
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			return err
		}
		savedFlags := prepareOverwriteFlags(src, dst, &st)
		if dstInfo, err := os.Lstat(dst); err == nil && dstInfo.IsDir() {
			if rmErr := os.Remove(dst); rmErr != nil {
				return fmt.Errorf("cannot overwrite non-empty directory %s with non-directory: %w", dst, rmErr)
			}
		}
		if err := os.Rename(src, dst); err != nil {
			if errors.Is(err, unix.EXDEV) {
				if cErr := copySingleFileCrossFSOpts(src, dst, &st, sandboxSafe); cErr != nil {
					return cErr
				}
				_ = os.Remove(src)
			} else {
				return fmt.Errorf("commit %s -> %s: %w", src, dst, err)
			}
		} else if sandboxSafe && ftype != unix.S_IFLNK && (rawMode&06000) != 0 {
			_ = os.Chmod(dst, os.FileMode(rawMode&01777))
		}
		if !sandboxSafe {
			restoreCommittedFlags(dst, &st, savedFlags)
		}
		if count != nil {
			*count++
		}
		return nil
	}

	savedFlags := prepareOverwriteFlags(src, dst, &st)
	if dstInfo, err := os.Lstat(dst); err == nil && !dstInfo.IsDir() {
		if rmErr := os.Remove(dst); rmErr != nil {
			return fmt.Errorf("replace file %s with directory: %w", dst, rmErr)
		}
	}
	if err := os.MkdirAll(dst, os.FileMode(rawMode&0777)); err != nil {
		return fmt.Errorf("mkdir %s: %w", dst, err)
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("readdir staged %s: %w", src, err)
	}
	for _, de := range entries {
		name := de.Name()
		if name == "restoresymtable" ||
			name == ".zfs" ||
			name == ".snap" ||
			name == ".kerr_snaps" ||
			strings.HasPrefix(name, "xfsrestorehousekeeping") ||
			strings.HasPrefix(name, ".kerr_btrfs_snap_") {
			continue
		}
		if err := commitNodeOpts(filepath.Join(src, name), filepath.Join(dst, name), sandboxSafe, count); err != nil {
			return err
		}
	}
	applyStatMetadataOpts(dst, &st, sandboxSafe)
	if !sandboxSafe {
		restoreCommittedFlags(dst, &st, savedFlags)
	}
	return nil
}

func isBrokenPipeErr(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, unix.EPIPE)
}

func inspectPAXRootDev(snapDir string) (uint64, error) {
	var rootStat unix.Stat_t
	snapRootDot := strings.TrimRight(snapDir, "/") + "/."
	if err := unix.Stat(snapRootDot, &rootStat); err != nil {
		return 0, fmt.Errorf("stat snapshot root %s: %w", snapDir, err)
	}
	return uint64(rootStat.Dev), nil
}

func inspectPAXNode(fullPath string, rootDev uint64) (paxNodeMeta, bool, bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(fullPath, &st); err != nil {
		return paxNodeMeta{}, false, true, err
	}
	if uint64(st.Dev) != rootDev {
		return paxNodeMeta{}, false, true, nil
	}

	rawMode := uint32(st.Mode)
	var fType string
	switch rawMode & unix.S_IFMT {
	case unix.S_IFDIR:
		fType = "d"
	case unix.S_IFREG:
		fType = "-"
	case unix.S_IFLNK:
		fType = "l"
	case unix.S_IFIFO:
		fType = "p"
	default:
		return paxNodeMeta{}, true, true, nil
	}

	var linkTarget string
	if fType == "l" {
		if t, err := os.Readlink(fullPath); err == nil {
			linkTarget = t
		}
	}

	atime, mtime, ctime := statTimes(&st)
	return paxNodeMeta{
		Inode:      uint64(st.Ino),
		Type:       fType,
		PermMode:   rawMode & 07777,
		UID:        uint32(st.Uid),
		GID:        uint32(st.Gid),
		Size:       int64(st.Size),
		Atime:      atime,
		Mtime:      mtime,
		Ctime:      ctime,
		LinkTarget: linkTarget,
		DevID:      uint64(st.Dev),
	}, true, false, nil
}

func applyExtractedPAXMeta(targetPath string, hdr *tar.Header) error {
	if hdr == nil {
		return nil
	}
	_ = os.Lchown(targetPath, hdr.Uid, hdr.Gid)
	if hdr.Typeflag != tar.TypeSymlink {
		mode := os.FileMode(hdr.Mode & 0777)
		if hdr.Mode&04000 != 0 {
			mode |= os.ModeSetuid
		}
		if hdr.Mode&02000 != 0 {
			mode |= os.ModeSetgid
		}
		if hdr.Mode&01000 != 0 {
			mode |= os.ModeSticky
		}
		_ = os.Chmod(targetPath, mode)
	}
	atime := hdr.AccessTime
	if atime.IsZero() {
		atime = hdr.ModTime
	}
	if !hdr.ModTime.IsZero() {
		ts := []unix.Timespec{
			{Sec: atime.Unix(), Nsec: int64(atime.Nanosecond())},
			{Sec: hdr.ModTime.Unix(), Nsec: int64(hdr.ModTime.Nanosecond())},
		}
		_ = unix.UtimesNanoAt(unix.AT_FDCWD, targetPath, ts, unix.AT_SYMLINK_NOFOLLOW)
	}
	return nil
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := getTermios(int(f.Fd()))
	return err == nil
}

func isANSITerminal(f *os.File) bool {
	return isTerminal(f)
}

func queryFDCols(f *os.File) int {
	if f != nil {
		if ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 {
			return int(ws.Col)
		}
	}
	return 0
}

func shutdownSignals() []os.Signal {
	return []os.Signal{unix.SIGINT, unix.SIGTERM}
}

type rawTTYSession struct {
	File    *os.File
	Out     *os.File
	FD      int
	Restore func()
}

func enterRawFD(fd int) (func(), error) {
	orig, err := getTermios(fd)
	if err != nil {
		return nil, fmt.Errorf("termios get: %w", err)
	}
	raw := *orig
	raw.Iflag &^= unix.BRKINT | unix.ICRNL | unix.INPCK | unix.ISTRIP | unix.IXON
	raw.Lflag &^= unix.ECHO | unix.ICANON | unix.IEXTEN | unix.ISIG
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := setTermios(fd, &raw); err != nil {
		return nil, fmt.Errorf("termios set: %w", err)
	}
	return func() {
		_ = setTermios(fd, orig)
	}, nil
}

func openTTYSession(exitAltScreen bool) (*rawTTYSession, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err == nil {
		fd := int(tty.Fd())
		restoreTerm, tErr := enterRawFD(fd)
		if tErr != nil {
			_ = tty.Close()
			return nil, tErr
		}
		var restoreOnce sync.Once
		return &rawTTYSession{
			File: tty,
			Out:  tty,
			FD:   fd,
			Restore: func() {
				restoreOnce.Do(func() {
					restoreTerm()
					if exitAltScreen {
						_, _ = tty.WriteString(ansiAltExit)
					}
					_ = tty.Close()
				})
			},
		}, nil
	}
	if exitAltScreen {
		return nil, fmt.Errorf("open /dev/tty: %w", err)
	}

	// Fallback for detached PTY sessions (e.g. non-CTTY PTY slave or container exec)
	// where os.Stdin is a terminal but /dev/tty returns ENXIO.
	if os.Stdin == nil {
		return nil, fmt.Errorf("open /dev/tty: %w", err)
	}
	inFD := int(os.Stdin.Fd())
	restoreTerm, tErr := enterRawFD(inFD)
	if tErr != nil {
		return nil, fmt.Errorf("open /dev/tty (%v) and stdin termios (%w)", err, tErr)
	}
	outFile := os.Stderr
	if outFile == nil || !isTerminal(outFile) {
		if os.Stdout != nil && isTerminal(os.Stdout) {
			outFile = os.Stdout
		} else if outFile == nil {
			outFile = os.Stdin
		}
	}
	var restoreOnce sync.Once
	return &rawTTYSession{
		File: os.Stdin,
		Out:  outFile,
		FD:   inFD,
		Restore: func() {
			restoreOnce.Do(func() {
				restoreTerm()
			})
		},
	}, nil
}

func openRawTTYSession() (*rawTTYSession, error) {
	return openTTYSession(true)
}

func openPromptTTYSession() (*rawTTYSession, error) {
	return openTTYSession(false)
}

func queryWinsize(fd int) (int, int) {
	ws, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
	if err != nil || ws.Col == 0 || ws.Row == 0 {
		return 100, 32
	}
	c, r := int(ws.Col), int(ws.Row)
	if c < 20 {
		c = 20
	}
	if r < 10 {
		r = 10
	}
	return c, r
}

func notifyTUISignals(sigCh chan<- os.Signal) {
	signal.Notify(sigCh, unix.SIGWINCH, unix.SIGINT, unix.SIGTERM)
}

func isWinchSignal(sig os.Signal) bool {
	return sig == unix.SIGWINCH
}
