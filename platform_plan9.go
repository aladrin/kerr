//go:build plan9

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	PlatformName         = "Plan9"
	DefaultConfigDir     = "/cfg/kerr"
	DefaultConfigFile    = "/cfg/kerr/config.json"
	DefaultDBDir         = "/cfg/kerr/db"
	DefaultLockFile      = "/cfg/kerr/kerr.lock"
	DefaultLogFile       = "/sys/log/kerr"
	DefaultDumpDatesPath = "/cfg/kerr/dumpdates"
	DumpDatesWriteLayout = "Mon Jan _2 15:04:05 2006"
	DefaultOpenSSLBin    = ""
	DefaultLDLibraryPath = ""

	plan9SSHBin = "/bin/ssh"
)

var plan9TempSeq atomic.Uint64

func nextPlan9Seq() uint64 {
	return plan9TempSeq.Add(1)
}

func isPrivilegedRuntime() bool {
	return true
}

func hasLocalConfigAccess(_ *Config) bool {
	return true
}

func ensurePeersStoragePerms(cfg *Config) error {
	return os.MkdirAll(cfg.PeersDir(), 0700)
}

func fixPeerArtifactOwner(path string) {
	_ = chmodPlan9(path, 0600)
}

func buildPrivHelperCmds(_ context.Context, _, _ string) ([]*exec.Cmd, error) {
	return nil, errors.New("external privilege escalation is unused on Plan 9")
}

func ignoreHangupSignal() {
	signal.Ignore(syscall.Note("hangup"))
}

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
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("spawn Plan 9 restore worker: %w", err)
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
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/notepg", pid), []byte("kill"), 0)
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/ctl", pid), []byte("kill"), 0)
	return nil
}

func plan9DevID(d *syscall.Dir) uint64 {
	if d == nil {
		return 0
	}
	return (uint64(d.Type) << 32) | uint64(d.Dev)
}

func statPlan9Dir(path string) (*syscall.Dir, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if d, ok := fi.Sys().(*syscall.Dir); ok && d != nil {
		cp := *d
		return &cp, nil
	}
	var buf [syscall.STATMAX]byte
	n, sErr := syscall.Stat(path, buf[:])
	if sErr != nil {
		return nil, sErr
	}
	return syscall.UnmarshalDir(buf[:n])
}

func wstatPlan9Dir(path string, d *syscall.Dir) error {
	var small [1024]byte
	if n, err := d.Marshal(small[:]); err == nil {
		return syscall.Wstat(path, small[:n])
	}
	var full [syscall.STATMAX]byte
	n, err := d.Marshal(full[:])
	if err != nil {
		return err
	}
	return syscall.Wstat(path, full[:n])
}

func chmodPlan9(path string, mode uint32) error {
	var d syscall.Dir
	d.Null()
	d.Mode = mode
	return wstatPlan9Dir(path, &d)
}

func ensurePlan9Writable(path string) {
	d, err := statPlan9Dir(path)
	if err != nil {
		return
	}
	if (d.Mode & syscall.DMDIR) != 0 {
		want := (d.Mode &^ (syscall.DMAPPEND | syscall.DMEXCL)) | 0700
		if want != d.Mode {
			_ = chmodPlan9(path, want)
		}
		return
	}
	want := (d.Mode &^ (syscall.DMAPPEND | syscall.DMEXCL)) | 0600
	if want != d.Mode {
		_ = chmodPlan9(path, want)
	}
}

func applyPlan9DirMetaOpts(path string, src *syscall.Dir, sandboxSafe bool) {
	if src == nil {
		return
	}
	if src.Gid != "" {
		var gd syscall.Dir
		gd.Null()
		gd.Gid = src.Gid
		_ = wstatPlan9Dir(path, &gd)
	}
	var d syscall.Dir
	d.Null()
	d.Mode = src.Mode
	if sandboxSafe {
		d.Mode &^= syscall.DMAPPEND | syscall.DMEXCL
	}
	d.Mtime = src.Mtime
	d.Atime = src.Atime
	_ = wstatPlan9Dir(path, &d)
}

func applyPlan9DirMeta(path string, src *syscall.Dir) {
	applyPlan9DirMetaOpts(path, src, false)
}

// FileLock wraps a Plan 9 DMEXCL exclusive-open lockfile handle.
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

func isPlan9LockBusyErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "lock") || strings.Contains(low, "exclusive") || strings.Contains(low, "in use")
}

// AcquireLock acquires a non-blocking Plan 9 DMEXCL exclusive lock on lockPath.
// When the holding process exits or crashes, the kernel clunks the fid and releases the lock automatically.
func AcquireLock(lockPath string) (*FileLock, error) {
	return AcquireLockWait(context.Background(), lockPath, 0, nil)
}

// AcquireLockWait acquires a Plan 9 DMEXCL exclusive lock on lockPath, failing immediately when maxWait <= 0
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

	start := time.Now()
	var deadline time.Time
	if maxWait > 0 {
		deadline = start.Add(maxWait)
	}
	notifiedWait := false
	pollDelay := 200 * time.Millisecond

	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, os.ModeExclusive|0600)
		if err != nil {
			if d, sErr := statPlan9Dir(lockPath); sErr == nil {
				if (d.Mode & syscall.DMEXCL) == 0 {
					_ = chmodPlan9(lockPath, (d.Mode&0777)|syscall.DMEXCL|0600)
				}
			}
			f, err = os.OpenFile(lockPath, os.O_RDWR, os.ModeExclusive|0600)
		}
		if err == nil {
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

		if !isPlan9LockBusyErr(err) {
			return nil, fmt.Errorf("open DMEXCL lockfile %s: %w", lockPath, err)
		}

		if maxWait <= 0 {
			return nil, &AlreadyRunningError{
				LockPath: lockPath,
			}
		}

		now := time.Now()
		if !now.Before(deadline) {
			waited := now.Sub(start)
			if waited < maxWait {
				waited = maxWait
			}
			return nil, &AlreadyRunningError{
				LockPath: lockPath,
				Waited:   waited,
			}
		}

		if cErr := ctx.Err(); cErr != nil {
			return nil, cErr
		}

		if !notifiedWait {
			notifiedWait = true
			if onWait != nil {
				onWait("")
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
			return nil, ctx.Err()
		case <-timer.C:
		}
		if pollDelay < time.Second {
			pollDelay = min(time.Second, pollDelay*2)
		}
	}
}

// Release closes the DMEXCL lockfile handle so the 9P server immediately releases exclusive ownership.
func (l *FileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// ScanMountChanges walks mnt.MountPoint without crossing Plan 9 mount boundaries,
// checking syscall.Dir.Mtime against since for incremental dumps.
func ScanMountChanges(mnt *MountInfo, since time.Time, fullDump bool) (bool, int64, error) {
	rootDir, err := statPlan9Dir(mnt.MountPoint)
	if err != nil {
		return false, 0, fmt.Errorf("stat %s: %w", mnt.MountPoint, err)
	}
	devID := plan9DevID(rootDir)
	changed := fullDump
	var totalBytes int64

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
			if isExcludedSnapshotEntry(name) {
				continue
			}
			fullPath := filepath.Join(dir, name)
			d, err := statPlan9Dir(fullPath)
			if err != nil {
				continue
			}
			if plan9DevID(d) != devID {
				continue
			}
			if (d.Mode & syscall.DMAUTH) != 0 {
				continue
			}

			mtime := time.Unix(int64(d.Mtime), 0)
			if fullDump || inodeModifiedSince(mtime, mtime, since) {
				changed = true
				if (d.Mode & syscall.DMDIR) == 0 {
					totalBytes += d.Length
				}
			}
			if (d.Mode & syscall.DMDIR) != 0 {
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
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("open keyfile %s: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat keyfile %s: %w", path, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("keyfile %s is not a regular file", path)
	}
	perm := uint32(fi.Mode().Perm())
	if (perm & 0077) != 0 {
		return nil, fmt.Errorf("keyfile %s has insecure permissions %#o (require chmod 0400)", path, perm)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return nil, fmt.Errorf("read keyfile %s: %w", path, err)
	}
	return raw, nil
}

func createRestrictedKeyFile(path string, hexBuf []byte) (bool, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("atomic create keyfile %s: %w", path, err)
	}

	writeOK := false
	defer func() {
		if !writeOK {
			_ = f.Close()
			ensurePlan9Writable(path)
			_ = os.Remove(path)
		}
	}()

	if _, err := f.Write(hexBuf); err != nil {
		return false, fmt.Errorf("write keyfile %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return false, fmt.Errorf("sync keyfile %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close keyfile %s: %w", path, err)
	}
	_ = chmodPlan9(path, 0400)
	writeOK = true
	return true, nil
}

func startSSLSubprocess(
	_ context.Context,
	_ *SSLRuntime,
	_ string,
	_ []byte,
	_ io.Reader,
) (*exec.Cmd, io.ReadCloser, *bytes.Buffer, error) {
	return nil, nil, nil, errors.New("external OpenSSL subprocess is unused on Plan 9 (using pure-Go ChaCha20)")
}

// ResolveSSLRuntime returns the built-in OpenSSL-wire-compatible GoChaCha20 runtime on Plan 9.
func ResolveSSLRuntime(_ *Config) (*SSLRuntime, error) {
	return &SSLRuntime{
		Binary:     "builtin",
		Version:    "GoChaCha20 (stdlib PBKDF2-SHA256 + EVP_chacha20)",
		Provider:   BuiltinCryptoProvider,
		CipherFlag: "-chacha20",
	}, nil
}

func resolvePlatformSSHBinary() (string, error) {
	if st, err := os.Stat(plan9SSHBin); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
		return plan9SSHBin, nil
	}
	if p, err := exec.LookPath("ssh"); err == nil {
		return p, nil
	}
	return "", errors.New("Plan 9 /bin/ssh binary not found")
}

func localSSHSupportsPQHybridKey() bool {
	return false
}

func localSSHPreferredKexSummary() string {
	return "plan9-native-ssh (app-layer MLKEM768-X25519)"
}

// buildPlatformSSHCmd invokes native 9front /bin/ssh (-R -T 0 [-u user] [-t thumbfile] tcp!host!port cmd).
// Client key authentication uses Plan 9 factotum(4); optional sshKey maps to -t thumbfile (default ~/lib/sshthumbs).
func buildPlatformSSHCmd(ctx context.Context, sshBin, host string, port int, user, sshKey, remoteCmd string) *exec.Cmd {
	return buildPlatformPeerSSHCmd(ctx, sshBin, host, port, user, sshKey, "", remoteCmd)
}

func buildPlatformPeerSSHCmd(ctx context.Context, sshBin, host string, port int, user, sshKey, knownHostsPath, remoteCmd string) *exec.Cmd {
	if port <= 0 {
		port = 22
	}
	dialAddr := host
	if !strings.HasPrefix(dialAddr, "tcp!") {
		dialAddr = fmt.Sprintf("tcp!%s!%d", host, port)
	}
	args := []string{"-R", "-T", "0"}
	if user != "" {
		args = append(args, "-u", user)
	}
	thumb := strings.TrimSpace(sshKey)
	if thumb == "" && strings.TrimSpace(knownHostsPath) != "" {
		if st, err := os.Stat(knownHostsPath); err == nil && !st.IsDir() {
			thumb = knownHostsPath
		}
	}
	if thumb != "" {
		args = append(args, "-t", thumb)
	}
	args = append(args, dialAddr, remoteCmd)
	return exec.CommandContext(ctx, sshBin, args...)
}

func probeSSHHostKeyPlatform(ctx context.Context, host string, port int) (string, string, error) {
	sshBin, err := resolvePlatformSSHBinary()
	if err != nil {
		return "", "", err
	}
	if port <= 0 {
		port = 22
	}
	dialAddr := host
	if !strings.HasPrefix(dialAddr, "tcp!") {
		dialAddr = fmt.Sprintf("tcp!%s!%d", host, port)
	}
	cmd := exec.CommandContext(ctx, sshBin, "-R", "-T", "0", dialAddr, "true")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return "verified via Plan 9 sshthumbs", "", nil
	}
	msg := strings.TrimSpace(string(out))
	for _, line := range strings.Split(msg, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ssh ") {
			return trimmed, trimmed, nil
		}
	}
	if msg != "" {
		return "", "", fmt.Errorf("Plan 9 ssh probe %s: %s", dialAddr, msg)
	}
	return "", "", fmt.Errorf("Plan 9 ssh probe %s: %w", dialAddr, err)
}

func parseStatToCatalogEntry(mntPath, relPath, fallbackType string, fallbackIno uint64) CatalogEntry {
	fullPath := filepath.Join(mntPath, relPath)
	d, err := statPlan9Dir(fullPath)
	if err != nil {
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
	fType := "-"
	if (d.Mode & syscall.DMDIR) != 0 {
		fType = "d"
	}
	return CatalogEntry{
		Inode: d.Qid.Path,
		Type:  fType,
		Mode:  d.Mode & 0777,
		Size:  d.Length,
		Mtime: int64(d.Mtime),
		Path:  relPath,
	}
}

func mkdirAllPlan9Writable(dir string) error {
	clean := filepath.Clean(dir)
	if st, err := os.Stat(clean); err == nil && st.IsDir() {
		ensurePlan9Writable(clean)
		return nil
	}
	parent := filepath.Dir(clean)
	if parent != clean {
		if st, err := os.Stat(parent); err == nil && st.IsDir() {
			ensurePlan9Writable(parent)
		}
	}
	return os.MkdirAll(clean, 0755)
}

func commitSinglePlan9FileOpts(src, dst string, srcDir *syscall.Dir, sandboxSafe bool) error {
	ensurePlan9Writable(src)
	parentDir := filepath.Dir(dst)
	origParent, origParentErr := statPlan9Dir(parentDir)
	if err := mkdirAllPlan9Writable(parentDir); err != nil {
		return err
	}
	if origParentErr == nil && (origParent.Mode&0200) == 0 {
		defer applyPlan9DirMetaOpts(parentDir, origParent, sandboxSafe)
	}

	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open staged file %s: %w", src, err)
	}
	defer in.Close()

	tmpDst := filepath.Join(parentDir, fmt.Sprintf(".kerr.%d.%x", os.Getpid(), nextPlan9Seq()))
	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create temp commit file %s: %w", tmpDst, err)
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

	if dstInfo, lErr := os.Stat(dst); lErr == nil {
		ensurePlan9Writable(dst)
		if dstInfo.IsDir() {
			if rmErr := os.Remove(dst); rmErr != nil {
				_ = os.Remove(tmpDst)
				return fmt.Errorf("cannot overwrite non-empty directory %s with file: %w", dst, rmErr)
			}
		} else if rmErr := os.Remove(dst); rmErr != nil {
			_ = os.Remove(tmpDst)
			return fmt.Errorf("remove existing target %s before overwrite: %w", dst, rmErr)
		}
	}

	if err := os.Rename(tmpDst, dst); err != nil {
		_ = os.Remove(tmpDst)
		return fmt.Errorf("commit rename %s -> %s: %w", tmpDst, dst, err)
	}
	applyPlan9DirMetaOpts(dst, srcDir, sandboxSafe)
	return nil
}

// commitNode merges verified staged files and directories onto dst on Plan 9,
// clearing 0400/0500/DMAPPEND/DMEXCL before overwrite and restoring exact syscall.Dir metadata via Wstat.
func commitNode(src, dst string, count *int) error {
	return commitNodeOpts(src, dst, false, count)
}

func commitNodeOpts(src, dst string, sandboxSafe bool, count *int) error {
	srcDir, err := statPlan9Dir(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat staged path %s: %w", src, err)
	}

	if (srcDir.Mode & syscall.DMDIR) == 0 {
		if err := commitSinglePlan9FileOpts(src, dst, srcDir, sandboxSafe); err != nil {
			return err
		}
		ensurePlan9Writable(filepath.Dir(src))
		ensurePlan9Writable(src)
		_ = os.Remove(src)
		if count != nil {
			*count++
		}
		return nil
	}

	isStageRoot := strings.HasPrefix(filepath.Base(src), ".kerr_stage_")
	ensurePlan9Writable(src)

	if dstInfo, lErr := os.Stat(dst); lErr == nil {
		if !dstInfo.IsDir() {
			ensurePlan9Writable(filepath.Dir(dst))
			ensurePlan9Writable(dst)
			if rmErr := os.Remove(dst); rmErr != nil {
				return fmt.Errorf("replace file %s with directory: %w", dst, rmErr)
			}
			if mkErr := mkdirAllPlan9Writable(dst); mkErr != nil {
				return fmt.Errorf("mkdir %s: %w", dst, mkErr)
			}
		} else if !isStageRoot {
			ensurePlan9Writable(dst)
		}
	} else {
		if mkErr := mkdirAllPlan9Writable(dst); mkErr != nil {
			return fmt.Errorf("mkdir %s: %w", dst, mkErr)
		}
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("readdir staged %s: %w", src, err)
	}
	for _, de := range entries {
		name := de.Name()
		if isExcludedSnapshotEntry(name) {
			continue
		}
		if err := commitNodeOpts(filepath.Join(src, name), filepath.Join(dst, name), sandboxSafe, count); err != nil {
			return err
		}
	}

	if !isStageRoot {
		applyPlan9DirMetaOpts(dst, srcDir, sandboxSafe)
	}
	return nil
}

func removeStageDirAll(stageDir string) {
	if os.RemoveAll(stageDir) == nil {
		return
	}
	var walkClear func(p string)
	walkClear = func(p string) {
		d, err := statPlan9Dir(p)
		if err != nil {
			return
		}
		ensurePlan9Writable(p)
		if (d.Mode & syscall.DMDIR) != 0 {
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

func isBrokenPipeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "closed pipe")
}

func inspectPAXRootDev(snapDir string) (uint64, error) {
	d, err := statPlan9Dir(snapDir)
	if err != nil {
		return 0, fmt.Errorf("stat snapshot root %s: %w", snapDir, err)
	}
	return plan9DevID(d), nil
}

func inspectPAXNode(fullPath string, rootDev uint64) (paxNodeMeta, bool, bool, error) {
	d, err := statPlan9Dir(fullPath)
	if err != nil {
		return paxNodeMeta{}, false, true, err
	}
	devID := plan9DevID(d)
	if devID != rootDev {
		return paxNodeMeta{}, false, true, nil
	}
	if (d.Mode & syscall.DMAUTH) != 0 {
		return paxNodeMeta{}, true, true, nil
	}

	fType := "-"
	if (d.Mode & syscall.DMDIR) != 0 {
		fType = "d"
	}
	mtime := time.Unix(int64(d.Mtime), 0)
	atime := time.Unix(int64(d.Atime), 0)

	return paxNodeMeta{
		Inode:     d.Qid.Path,
		Type:      fType,
		PermMode:  d.Mode & 0777,
		Plan9Mode: d.Mode,
		Uname:     d.Uid,
		Gname:     d.Gid,
		Muid:      d.Muid,
		Size:      d.Length,
		Atime:     atime,
		Mtime:     mtime,
		Ctime:     mtime,
		DevID:     devID,
	}, true, false, nil
}

func applyExtractedPAXMeta(targetPath string, hdr *tar.Header) error {
	if hdr == nil {
		return nil
	}
	if gid := strings.TrimSpace(hdr.PAXRecords[paxKeyPlan9GID]); gid != "" {
		var gd syscall.Dir
		gd.Null()
		gd.Gid = gid
		_ = wstatPlan9Dir(targetPath, &gd)
	} else if strings.TrimSpace(hdr.Gname) != "" {
		var gd syscall.Dir
		gd.Null()
		gd.Gid = strings.TrimSpace(hdr.Gname)
		_ = wstatPlan9Dir(targetPath, &gd)
	}

	var mode uint32
	if rawMode, ok := hdr.PAXRecords[paxKeyPlan9Mode]; ok {
		if parsed, err := strconv.ParseUint(strings.TrimSpace(rawMode), 10, 32); err == nil {
			mode = uint32(parsed)
		}
	}
	if mode == 0 {
		mode = uint32(hdr.Mode & 0777)
		if hdr.Typeflag == tar.TypeDir {
			mode |= syscall.DMDIR
		}
	} else if hdr.Typeflag == tar.TypeDir {
		mode |= syscall.DMDIR
	}

	var d syscall.Dir
	d.Null()
	d.Mode = mode
	if !hdr.ModTime.IsZero() {
		d.Mtime = uint32(hdr.ModTime.Unix())
	}
	if !hdr.AccessTime.IsZero() {
		d.Atime = uint32(hdr.AccessTime.Unix())
	} else if !hdr.ModTime.IsZero() {
		d.Atime = uint32(hdr.ModTime.Unix())
	}
	return wstatPlan9Dir(targetPath, &d)
}

func isProcessAliveKerr(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return false
	}
	name := fields[0]
	state := fields[2]
	if state == "Broken" || state == "Moribund" {
		return false
	}
	return name == "kerr" || strings.HasSuffix(name, "/kerr")
}

// ============================================================================
// 9FRONT GEFS SNAPSHOT & NAMESPACE DRIVER
// ============================================================================

func makePlan9TempMountDir(prefix string) (string, error) {
	bases := []string{os.TempDir(), "/tmp", DefaultConfigDir}
	for _, base := range bases {
		base = strings.TrimSpace(base)
		if base == "" {
			continue
		}
		_ = os.MkdirAll(base, 0700)
		cand := filepath.Join(base, fmt.Sprintf("%s_%d_%x", prefix, os.Getpid(), nextPlan9Seq()))
		if err := os.Mkdir(cand, 0700); err == nil {
			return cand, nil
		}
	}
	return "", fmt.Errorf("unable to create temporary Plan 9 mount directory (%s)", prefix)
}

// mountPlan9Srv opens srvPath O_RDWR and mounts aname onto targetDir.
// On Plan 9, kernel sysmount closes fd automatically upon success, and leaves fd open on error.
func mountPlan9Srv(srvPath, targetDir, aname string) error {
	fd, err := syscall.Open(srvPath, syscall.O_RDWR)
	if err != nil {
		return fmt.Errorf("open %s: %w", srvPath, err)
	}
	if err := syscall.Mount(fd, -1, targetDir, syscall.MREPL, aname); err != nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("mount %s (%s) on %s: %w", srvPath, aname, targetDir, err)
	}
	return nil
}

func tokenizePlan9NSLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	hasTok := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote {
			if ch == '\'' {
				if i+1 < len(line) && line[i+1] == '\'' {
					cur.WriteByte('\'')
					i++
				} else {
					inQuote = false
				}
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '\'' {
			inQuote = true
			hasTok = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if hasTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		hasTok = true
	}
	if hasTok {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func normalizeSrvPath(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(s, "#s/"):
		return "/srv/" + strings.TrimPrefix(s, "#s/"), true
	case strings.HasPrefix(s, "/srv/"):
		return filepath.Clean(s), true
	default:
		return "", false
	}
}

func isSkippedSrvDaemon(srvPath string) bool {
	base := filepath.Base(srvPath)
	switch base {
	case "cs", "dns", "factotum", "plumb", "rio", "cons", "boot.cmd", "slashn", "slashmnt", "mntexport":
		return true
	}
	return strings.HasPrefix(base, "rio.") || strings.HasSuffix(base, ".cmd")
}

func probeSrvIsGEFS(srvPath string) bool {
	if isSkippedSrvDaemon(srvPath) {
		return false
	}
	if _, err := os.Stat(srvPath); err != nil {
		return false
	}
	probeDir, err := makePlan9TempMountDir(".kerr_adm_probe")
	if err != nil {
		return false
	}
	defer os.Remove(probeDir)

	if err := mountPlan9Srv(srvPath, probeDir, "adm"); err != nil {
		return false
	}
	raw, rErr := os.ReadFile(filepath.Join(probeDir, "status"))
	_ = syscall.Unmount("", probeDir)
	return rErr == nil && strings.HasPrefix(string(raw), "gefs ")
}

type plan9NSMount struct {
	srvPath string
	branch  string
	options string
}

// ListMounts parses /proc/<pid>/ns (including local.rc '#|/data' -> /srv/boot root mounts)
// and verifies mounted 9front GEFS instances via adm/status.
func ListMounts() ([]MountInfo, error) {
	nsRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/ns", os.Getpid()))
	if err != nil {
		return nil, fmt.Errorf("read Plan 9 namespace: %w", err)
	}

	byMount := make(map[string]plan9NSMount)
	var order []string
	recordMount := func(mp string, m plan9NSMount) {
		cleanMP := filepath.Clean(mp)
		base := filepath.Base(cleanMP)
		if strings.HasPrefix(base, ".kerr_adm_") || strings.HasPrefix(base, ".kerr_snap_") {
			return
		}
		if _, seen := byMount[cleanMP]; !seen {
			order = append(order, cleanMP)
		}
		byMount[cleanMP] = m
	}

	sawPipeBootRoot := false
	sc := bufio.NewScanner(strings.NewReader(string(nsRaw)))
	for sc.Scan() {
		toks := tokenizePlan9NSLine(sc.Text())
		if len(toks) == 0 {
			continue
		}
		cmd := toks[0]
		idx := 1
		var flags []string
		for idx < len(toks) && strings.HasPrefix(toks[idx], "-") && len(toks[idx]) > 1 {
			flags = append(flags, toks[idx])
			idx++
		}
		pos := toks[idx:]

		switch cmd {
		case "mount":
			if len(pos) < 2 {
				continue
			}
			spec := ""
			if len(pos) >= 3 {
				spec = strings.TrimSpace(pos[2])
			}
			if spec == "adm" || strings.HasPrefix(spec, "%") {
				continue
			}
			if spec == "" {
				spec = "main"
			}
			if srvPath, ok := normalizeSrvPath(pos[0]); ok {
				recordMount(pos[1], plan9NSMount{
					srvPath: srvPath,
					branch:  spec,
					options: strings.Join(flags, ","),
				})
				continue
			}
			if strings.HasPrefix(pos[0], "#|") && filepath.Clean(pos[1]) == "/" {
				sawPipeBootRoot = true
				recordMount("/", plan9NSMount{
					srvPath: "/srv/boot",
					branch:  spec,
					options: strings.Join(flags, ","),
				})
			}

		case "bind":
			if len(pos) < 2 {
				continue
			}
			oldMP := filepath.Clean(pos[0])
			newMP := filepath.Clean(pos[1])
			if existing, ok := byMount[oldMP]; ok {
				recordMount(newMP, plan9NSMount{
					srvPath: existing.srvPath,
					branch:  existing.branch,
					options: strings.Join(flags, ","),
				})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if _, hasRoot := byMount["/"]; !hasRoot && sawPipeBootRoot {
		recordMount("/", plan9NSMount{srvPath: "/srv/boot", branch: "main"})
	}

	gefsCache := make(map[string]bool)
	var mounts []MountInfo
	for _, mp := range order {
		nsm := byMount[mp]
		if isSkippedSrvDaemon(nsm.srvPath) {
			continue
		}
		d, sErr := statPlan9Dir(mp)
		if sErr != nil || (d.Mode&syscall.DMDIR) == 0 {
			continue
		}

		isGEFS, checked := gefsCache[nsm.srvPath]
		if !checked {
			isGEFS = probeSrvIsGEFS(nsm.srvPath)
			gefsCache[nsm.srvPath] = isGEFS
		}

		fsType := "9p"
		if isGEFS {
			fsType = "gefs"
		} else if nsm.srvPath == "/srv/boot" {
			if _, hjErr := os.Stat("/srv/hjfs.cmd"); hjErr == nil {
				fsType = "hjfs"
			} else {
				fsType = "bootfs"
			}
		} else if strings.Contains(filepath.Base(nsm.srvPath), "ramfs") {
			fsType = "ramfs"
		}

		canon := nsm.srvPath
		if nsm.branch != "" && nsm.branch != "main" {
			canon = nsm.srvPath + "@" + nsm.branch
		}

		mounts = append(mounts, MountInfo{
			MountPoint:      mp,
			Device:          nsm.srvPath,
			CanonicalDevice: canon,
			FSType:          fsType,
			SubvolRoot:      nsm.branch,
			Options:         nsm.options,
			DevID:           plan9DevID(d),
		})
	}
	return mounts, nil
}

// ValidateDumpMount verifies mnt is a mounted mutable 9front GEFS branch.
func ValidateDumpMount(mnt *MountInfo) error {
	if mnt == nil {
		return errors.New("nil mount info")
	}
	if mnt.FSType != "gefs" {
		return fmt.Errorf("%s is %s (Plan 9 kerr dump requires 9front gefs)", mnt.MountPoint, mnt.FSType)
	}
	if mnt.SubvolRoot == "adm" || strings.HasPrefix(mnt.SubvolRoot, "%") {
		return fmt.Errorf("%s is not a mutable GEFS branch (%q)", mnt.MountPoint, mnt.SubvolRoot)
	}
	if _, err := os.Stat(mnt.Device); err != nil {
		return fmt.Errorf("GEFS service pipe %s unavailable: %w", mnt.Device, err)
	}
	return nil
}

// CheckLocalBaseline verifies that every link in a candidate shared snapshot chain exists in dumpdates.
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

// ReconcileLocalBaseline prunes divergent dumpdates entries so GEFS increments match the shared chain.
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

func writeGEFSCtl(admDir, command string) error {
	ctlPath := filepath.Join(admDir, "ctl")
	f, err := os.OpenFile(ctlPath, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open GEFS ctl (%s): %w", ctlPath, err)
	}
	payload := []byte(command + "\n")
	_, wErr := f.WriteAt(payload, 0)
	cErr := f.Close()
	if wErr != nil {
		return fmt.Errorf("GEFS ctl %q: %w", command, wErr)
	}
	if cErr != nil {
		return fmt.Errorf("close GEFS ctl after %q: %w", command, cErr)
	}
	return nil
}

func readGEFSSnaps(admDir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(admDir, "status"))
	if err != nil {
		return nil, fmt.Errorf("read GEFS status: %w", err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "gefs ") {
		return nil, fmt.Errorf("unexpected GEFS status header %q", strings.SplitN(text, "\n", 2)[0])
	}
	var snaps []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		toks := tokenizePlan9NSLine(sc.Text())
		if len(toks) >= 2 && toks[0] == "snap" {
			snaps = append(snaps, toks[1])
		}
	}
	return snaps, sc.Err()
}

func sweepStaleGEFSSnapshots(cfg *Config, admDir, srvPath string) {
	snaps, err := readGEFSSnaps(admDir)
	if err != nil {
		return
	}
	for _, tag := range snaps {
		if !strings.HasPrefix(tag, "kerr_") {
			continue
		}
		parts := strings.Split(tag, "_")
		if len(parts) < 3 {
			continue
		}
		pid, pErr := strconv.Atoi(parts[1])
		if pErr != nil || isProcessAliveKerr(pid) {
			continue
		}
		if dErr := deleteGEFSSnapshotWithRetry(admDir, tag); dErr == nil {
			Logf(cfg, "reaped dead-PID GEFS snapshot %s on %s", tag, srvPath)
		}
	}
}

func deleteGEFSSnapshotWithRetry(admDir, snapTag string) error {
	var lastErr error
	for attempt := 0; attempt < 100; attempt++ {
		err := writeGEFSCtl(admDir, "delsnap "+snapTag)
		if err == nil {
			_ = writeGEFSCtl(admDir, "sync")
			return nil
		}
		lastErr = err
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "does not exist") || strings.Contains(low, "not exist") || strings.Contains(low, "no such") {
			return nil
		}
		if !strings.Contains(low, "currently mounted") && !strings.Contains(low, "in use") && !strings.Contains(low, "busy") {
			return err
		}
		if attempt < 4 {
			time.Sleep(25 * time.Millisecond)
		} else {
			time.Sleep(50 * time.Millisecond)
		}
	}
	return lastErr
}

// BuildDumpPipeline creates a read-only 9front GEFS snapshot (%kerr_<pid>_<ns>) and streams PAX tar in-process.
func BuildDumpPipeline(
	_ context.Context,
	cfg *Config,
	mnt *MountInfo,
	_ ArchiveMeta,
	level int,
	refTime time.Time,
	fullDump bool,
) (*DumpPipeline, error) {
	if err := ValidateDumpMount(mnt); err != nil {
		return nil, err
	}

	admDir, err := makePlan9TempMountDir(".kerr_adm")
	if err != nil {
		return nil, err
	}
	if err := mountPlan9Srv(mnt.Device, admDir, "adm"); err != nil {
		_ = os.Remove(admDir)
		return nil, err
	}

	cleanupAdm := func() {
		_ = syscall.Unmount("", admDir)
		_ = os.Remove(admDir)
	}

	if _, err := readGEFSSnaps(admDir); err != nil {
		cleanupAdm()
		return nil, err
	}

	sweepStaleGEFSSnapshots(cfg, admDir, mnt.Device)

	branch := strings.TrimSpace(mnt.SubvolRoot)
	if branch == "" {
		branch = "main"
	}
	snapTag := fmt.Sprintf("kerr_%d_%d", os.Getpid(), time.Now().UnixNano())

	if err := writeGEFSCtl(admDir, "sync"); err != nil {
		cleanupAdm()
		return nil, err
	}
	if err := writeGEFSCtl(admDir, fmt.Sprintf("snap %s %s", branch, snapTag)); err != nil {
		cleanupAdm()
		return nil, err
	}

	snapDir, err := makePlan9TempMountDir(".kerr_snap")
	if err != nil {
		_ = deleteGEFSSnapshotWithRetry(admDir, snapTag)
		cleanupAdm()
		return nil, err
	}

	var mountErr error
	for i := 0; i < 20; i++ {
		mountErr = mountPlan9Srv(mnt.Device, snapDir, "%"+snapTag)
		if mountErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if mountErr != nil {
		_ = os.Remove(snapDir)
		_ = deleteGEFSSnapshotWithRetry(admDir, snapTag)
		cleanupAdm()
		return nil, mountErr
	}

	cleanup := func() error {
		uErr := syscall.Unmount("", snapDir)
		_ = os.Remove(snapDir)
		dErr := deleteGEFSSnapshotWithRetry(admDir, snapTag)
		cleanupAdm()
		if dErr != nil {
			return dErr
		}
		return uErr
	}

	return &DumpPipeline{
		DriverName: "plan9-gefs-pax",
		StreamDump: func(streamCtx context.Context, w io.Writer, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
			return StreamPAXSnapshot(streamCtx, snapDir, fullDump, level, refTime, w, countAtomic)
		},
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanup,
	}, nil
}

// BuildRestoreCmd validates the archive header and returns (nil, nil) so Engine extracts PAX tar in-process.
func BuildRestoreCmd(_ context.Context, magicHeader []byte, _ string, _ string, _ []string, _ bool) (*exec.Cmd, error) {
	if len(magicHeader) >= 8 && string(magicHeader[:8]) == "xFSdump0" {
		return nil, errors.New("archive is a Linux xfsdump stream; restore on a Linux host with xfsrestore")
	}
	if !isPAXTarStream(magicHeader) {
		return nil, errors.New("archive is a native BSD/Linux dump stream; Plan 9 restores POSIX/PAX tar snapshots")
	}
	return nil, nil
}

// IsBenignRestoreExit is unused for Plan 9 in-process PAX tar restores.
func IsBenignRestoreExit(_ *exec.Cmd, _ error, _ string, _ []string, _ bool) bool {
	return false
}

// ProbeHostTools reports Plan 9 GEFS mounts and native /bin/ssh status for `kerr -S`.
func ProbeHostTools() []string {
	lines := []string{
		fmt.Sprintf("%-11s: READY — builtin archive/tar (PAX + Plan 9 Dir/Wstat)", "pax engine"),
	}
	mounts, err := ListMounts()
	if err != nil {
		lines = append(lines, fmt.Sprintf("%-11s: WARN — %v", "gefs mounts", err))
	} else {
		var gefsList []string
		for _, m := range mounts {
			if m.FSType == "gefs" {
				gefsList = append(gefsList, fmt.Sprintf("%s (%s)", m.MountPoint, m.CanonicalDevice))
			}
		}
		sort.Strings(gefsList)
		if len(gefsList) == 0 {
			lines = append(lines, fmt.Sprintf("%-11s: NONE — no mounted 9front gefs filesystems detected", "gefs mounts"))
		} else {
			lines = append(lines, fmt.Sprintf("%-11s: READY — %s", "gefs mounts", strings.Join(gefsList, ", ")))
		}
	}
	if sshBin, err := resolvePlatformSSHBinary(); err == nil {
		lines = append(lines, fmt.Sprintf("%-11s: READY — %s (Plan 9 native SSH)", "ssh client", sshBin))
	} else {
		lines = append(lines, fmt.Sprintf("%-11s: MISSING (/bin/ssh)", "ssh client"))
	}
	return lines
}

// ============================================================================
// PLAN 9 CONSOLE (/dev/cons + /dev/consctl) & NOTES
// ============================================================================

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Name() == "cons"
}

func isANSITerminal(f *os.File) bool {
	if !isTerminal(f) {
		return false
	}
	term := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if term == "" || term == "dumb" || term == "plan9" || term == "rio" || term == "9term" {
		return false
	}
	return true
}

func queryFDCols(_ *os.File) int {
	if envCols := strings.TrimSpace(os.Getenv("COLUMNS")); envCols != "" {
		if n, err := strconv.Atoi(envCols); err == nil && n >= 20 {
			return n
		}
	}
	return 80
}

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.Note("hangup"), syscall.Note("kill")}
}

type rawTTYSession struct {
	File    *os.File
	Out     *os.File
	FD      int
	Restore func()
}

func openTTYSession(exitAltScreen bool) (*rawTTYSession, error) {
	cons, err := os.OpenFile("/dev/cons", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/cons: %w", err)
	}
	consctl, err := os.OpenFile("/dev/consctl", os.O_WRONLY, 0)
	if err != nil {
		_ = cons.Close()
		return nil, fmt.Errorf("open /dev/consctl: %w", err)
	}
	if _, err := consctl.Write([]byte("rawon")); err != nil {
		_ = consctl.Close()
		_ = cons.Close()
		return nil, fmt.Errorf("enable /dev/consctl rawon: %w", err)
	}
	var restoreOnce sync.Once
	return &rawTTYSession{
		File: cons,
		Out:  cons,
		FD:   int(cons.Fd()),
		Restore: func() {
			restoreOnce.Do(func() {
				_, _ = consctl.Write([]byte("rawoff"))
				_ = consctl.Close()
				if exitAltScreen {
					_, _ = cons.WriteString(ansiAltExit + "\033[0m\033[2J\033[H")
				}
				_ = cons.Close()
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

func queryWinsize(_ int) (int, int) {
	cols, rows := 80, 24
	if envCols := strings.TrimSpace(os.Getenv("COLUMNS")); envCols != "" {
		if n, err := strconv.Atoi(envCols); err == nil && n >= 20 {
			cols = n
		}
	}
	if envLines := strings.TrimSpace(os.Getenv("LINES")); envLines != "" {
		if n, err := strconv.Atoi(envLines); err == nil && n >= 10 {
			rows = n
		}
	}
	return cols, rows
}

func notifyTUISignals(sigCh chan<- os.Signal) {
	signal.Notify(sigCh, os.Interrupt, syscall.Note("hangup"), syscall.Note("kill"))
}

func isWinchSignal(_ os.Signal) bool {
	return false
}
