//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLockHelperProcess(t *testing.T) {
	if os.Getenv("KERR_TEST_LOCK_HELPER") != "1" {
		return
	}
	lockPath := os.Getenv("KERR_TEST_LOCK_PATH")
	lock, err := AcquireLock(lockPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "helper AcquireLock failed: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("LOCKED %d\n", os.Getpid())
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = lock.Release()
	os.Exit(0)
}

func startChildLockHolder(t *testing.T, lockPath string) (childPID int, release func()) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmd := exec.Command(exe, "-test.run=^TestLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		"KERR_TEST_LOCK_HELPER=1",
		"KERR_TEST_LOCK_PATH="+lockPath,
	)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start lock helper: %v", err)
	}

	readyCh := make(chan int, 1)
	errCh := make(chan error, 1)
	go func() {
		var line [64]byte
		n, rErr := stdoutPipe.Read(line[:])
		txt := strings.TrimSpace(string(line[:n]))
		if strings.HasPrefix(txt, "LOCKED ") {
			pid, pErr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(txt, "LOCKED ")))
			if pErr == nil && pid > 0 {
				readyCh <- pid
				return
			}
		}
		if rErr != nil {
			errCh <- fmt.Errorf("helper read (%v): %s", rErr, strings.TrimSpace(stderrBuf.String()))
			return
		}
		errCh <- fmt.Errorf("unexpected helper output %q (%s)", txt, strings.TrimSpace(stderrBuf.String()))
	}()

	select {
	case childPID = <-readyCh:
	case hErr := <-errCh:
		_ = stdinPipe.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("lock helper failed: %v", hErr)
	case <-time.After(5 * time.Second):
		_ = stdinPipe.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("timed out waiting for lock helper (%s)", strings.TrimSpace(stderrBuf.String()))
	}

	released := false
	release = func() {
		if released {
			return
		}
		released = true
		_ = stdinPipe.Close()
		_ = cmd.Wait()
	}
	t.Cleanup(release)
	return childPID, release
}

func newLockTestEngine(t *testing.T) (*Engine, *Config) {
	t.Helper()
	tmp := t.TempDir()
	storeRoot := filepath.Join(tmp, "backup")
	if err := os.MkdirAll(storeRoot, 0700); err != nil {
		t.Fatalf("mkdir storeRoot: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Client = "nettle"
	cfg.ConfigDir = filepath.Join(tmp, "etc")
	cfg.DBDir = filepath.Join(tmp, "db")
	cfg.LockFile = filepath.Join(tmp, "kerr.lock")
	cfg.LogFile = filepath.Join(tmp, "kerr.log")
	cfg.Targets = []TargetConfig{
		{Type: TargetTypeLocal, Path: storeRoot, RequireMount: false},
	}
	cfg.Normalize()
	if err := EnsureDirs(cfg); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	cfgPath := filepath.Join(cfg.ConfigDir, "config.json")
	eng := NewEngine(cfg, cfgPath)
	t.Cleanup(eng.Close)
	return eng, cfg
}

func TestPeriodicJobsSilentNoOpUnderLockAndReentrantWhenFree(t *testing.T) {
	ctx := context.Background()
	eng, cfg := newLockTestEngine(t)

	childPID, releaseChild := startChildLockHolder(t, cfg.EffectiveLockFile())
	if childPID <= 0 {
		t.Fatalf("invalid childPID %d", childPID)
	}

	// 1. While another kerr process holds kerr.lock, `kerr -J` (RunPeriodicJobs) must return nil
	//    immediately without touching targets or writing .gc_last.
	start := time.Now()
	if err := eng.RunPeriodicJobs(ctx); err != nil {
		t.Fatalf("RunPeriodicJobs under contention returned error %v, want nil (silent exit 0)", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("RunPeriodicJobs should return immediately on EWOULDBLOCK, took %s", elapsed)
	}
	if _, err := os.Stat(cfg.PruneStampFile()); !os.IsNotExist(err) {
		t.Fatalf("expected .gc_last to remain absent while locked, stat err=%v", err)
	}

	// 2. Once kerr.lock is released, RunPeriodicJobs must hold kerr.lock at top level and
	//    re-entrantly execute maybeSweepStaleOrphans without self-EWOULDBLOCK.
	releaseChild()
	if err := eng.RunPeriodicJobs(ctx); err != nil {
		t.Fatalf("RunPeriodicJobs when unlocked failed: %v", err)
	}
	if _, err := os.Stat(cfg.PruneStampFile()); err != nil {
		t.Fatalf("expected RunPeriodicJobs orphan sweep to write %s: %v", cfg.PruneStampFile(), err)
	}
}

func TestRunDumpBoundedWaitHandoffAndTimeout(t *testing.T) {
	ctx := context.Background()
	eng, cfg := newLockTestEngine(t)

	// 1. Transient contention (-J finishes while -m is waiting): RunDump must wait, acquire the lock,
	//    audit-log the wait + acquisition, and proceed past lock acquisition.
	cfgWait := cfg.Clone()
	cfgWait.LockWaitSeconds = IntPtr(5)
	eng.ApplyRuntimeConfig(cfgWait)

	_, releaseChild := startChildLockHolder(t, cfg.EffectiveLockFile())
	go func() {
		time.Sleep(350 * time.Millisecond)
		releaseChild()
	}()

	_, _, err := eng.RunDump(ctx, "/definitely_not_mounted_kerr_lock_test", 0, nil)
	if err == nil {
		t.Fatalf("expected unmounted path error after lock acquisition")
	}
	if IsAlreadyRunningErr(err) {
		t.Fatalf("expected RunDump to wait for transient lock release, got lock error: %v", err)
	}
	if !strings.Contains(err.Error(), "not mounted") {
		t.Fatalf("expected RunDump to reach ResolveMount after lock handoff, got: %v", err)
	}

	logRaw, rErr := os.ReadFile(cfg.EffectiveLogFile())
	if rErr != nil {
		t.Fatalf("read audit log %s: %v", cfg.EffectiveLogFile(), rErr)
	}
	logStr := string(logRaw)
	if !strings.Contains(logStr, "dump waiting up to") || !strings.Contains(logStr, "dump acquired kerr lock after waiting") {
		t.Fatalf("expected wait and acquire notices in %s, got:\n%s", cfg.EffectiveLogFile(), logStr)
	}

	// 2. Persistent contention exceeding bounded wait: RunDump must fail fast on timeout with holder PID.
	cfgShort := cfg.Clone()
	cfgShort.LockWaitSeconds = IntPtr(1)
	eng.ApplyRuntimeConfig(cfgShort)

	stuckPID, releaseStuck := startChildLockHolder(t, cfg.EffectiveLockFile())
	defer releaseStuck()

	tStart := time.Now()
	_, _, err = eng.RunDump(ctx, "/definitely_not_mounted_kerr_lock_test", 0, nil)
	elapsed := time.Since(tStart)
	if err == nil || !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("expected AlreadyRunningError timeout, got: %v", err)
	}
	var busyErr *AlreadyRunningError
	if !errors.As(err, &busyErr) || busyErr.Waited < 900*time.Millisecond {
		t.Fatalf("expected AlreadyRunningError with Waited >= 900ms, got %+v", busyErr)
	}
	if elapsed < 900*time.Millisecond || elapsed > 4*time.Second {
		t.Fatalf("expected ~1s bounded wait before timeout, took %s", elapsed)
	}
	wantPIDSub := fmt.Sprintf("pid %d", stuckPID)
	if !strings.Contains(err.Error(), "timed out after") || !strings.Contains(err.Error(), wantPIDSub) {
		t.Fatalf("expected timeout error mentioning %q, got %q", wantPIDSub, err.Error())
	}
}

func TestOperatorModesImmediateFailFastAndDetachedWorkerTUIExemption(t *testing.T) {
	ctx := context.Background()
	eng, cfg := newLockTestEngine(t)

	childPID, releaseChild := startChildLockHolder(t, cfg.EffectiveLockFile())
	wantMsg := fmt.Sprintf("already running (pid %d)", childPID)

	// 1. Interactive TUI probe, -P prune, -D delete, and -r local restore must all fail fast immediately
	//    without duplicate "kerr: " prefixes inside Error().
	checkImmediate := func(label string, fn func() error) {
		t.Helper()
		t0 := time.Now()
		err := fn()
		if dt := time.Since(t0); dt > 500*time.Millisecond {
			t.Fatalf("%s blocked for %s instead of failing fast", label, dt)
		}
		if err == nil || !errors.Is(err, ErrAlreadyRunning) {
			t.Fatalf("%s error = %v, want AlreadyRunningError", label, err)
		}
		if strings.HasPrefix(err.Error(), "kerr:") {
			t.Fatalf("%s error %q should not embed duplicate 'kerr:' prefix", label, err.Error())
		}
		if err.Error() != wantMsg {
			t.Fatalf("%s error = %q, want %q", label, err.Error(), wantMsg)
		}
	}

	checkImmediate("ProbeInteractiveLock", func() error {
		return eng.ProbeInteractiveLock(ctx)
	})
	checkImmediate("PruneTargetOrphans(-P)", func() error {
		_, err := eng.PruneTargetOrphans(ctx, 0, "nettle", time.Hour)
		return err
	})
	checkImmediate("runDelete(-D)", func() error {
		return runDelete(ctx, eng, 0, "2026-12-08_02:00:00_nettle__0.zst.dat")
	})
	checkImmediate("RunCLIRestore(-r)", func() error {
		return eng.RunCLIRestore(
			ctx,
			0,
			"2026-12-08_02:00:00_nettle__0.zst.dat",
			filepath.Dir(cfg.EffectiveLockFile()),
			"",
			filepath.Join(filepath.Dir(cfg.EffectiveLockFile()), "out"),
			nil,
			false,
			nil,
		)
	})

	releaseChild()

	// 2. Detached background `--run-job` worker exemption for TUI View 3 monitoring/cancellation:
	//    Hold kerr.lock via a separate open file descriptor bearing os.Getpid().
	extLock, err := AcquireLock(cfg.EffectiveLockFile())
	if err != nil {
		t.Fatalf("AcquireLock: %v", err)
	}
	defer func() { _ = extLock.Release() }()

	if err := eng.ProbeInteractiveLock(ctx); !IsAlreadyRunningErr(err) {
		t.Fatalf("expected non-detached lock holder to block TUI startup, got: %v", err)
	}

	jobRec := RestoreJob{
		ID:             "job_20261216_020000_detach",
		CreatedAt:      time.Now(),
		UpdatedAt:      time.Now(),
		Client:         "nettle",
		DetachedWorker: true,
		WorkerPID:      os.Getpid(),
		Status:         JobDownloading,
	}
	rawJob, err := json.Marshal(jobRec)
	if err != nil {
		t.Fatalf("marshal jobRec: %v", err)
	}
	jobFile := filepath.Join(cfg.JobsDir(), jobRec.ID+".json")
	if err := os.WriteFile(jobFile, rawJob, 0600); err != nil {
		t.Fatalf("write jobFile: %v", err)
	}

	if err := eng.ProbeInteractiveLock(ctx); err != nil {
		t.Fatalf("expected active detached restore worker to permit TUI launch for View 3 monitoring, got: %v", err)
	}

	jobRec.Status = JobCompleted
	rawDone, _ := json.Marshal(jobRec)
	if err := os.WriteFile(jobFile, rawDone, 0600); err != nil {
		t.Fatalf("update jobFile: %v", err)
	}
	if err := eng.ProbeInteractiveLock(ctx); !IsAlreadyRunningErr(err) {
		t.Fatalf("expected completed job record not to exempt active lock holder, got: %v", err)
	}
}
