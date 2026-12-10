//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos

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

// TarDialect selects between GNU tar (Linux / illumos gtar) and libarchive bsdtar (FreeBSD / NetBSD / DragonFly / illumos).
type TarDialect int

const (
	TarGNU TarDialect = iota
	TarBSD
)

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

func sweepStaleSnapMountDirs(snapsBase string) {
	entries, err := os.ReadDir(snapsBase)
	if err != nil {
		return
	}
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		pid, ok := parseKerrSnapPID(de.Name(), "kerr_")
		if !ok || isProcessAliveKerr(pid) {
			continue
		}
		_ = os.Remove(filepath.Join(snapsBase, de.Name()))
	}
}

func unmountEphemeralSnapDir(umountBin, snapDir string) error {
	if umountBin == "" || snapDir == "" {
		return nil
	}
	if _, err := os.Lstat(snapDir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var lastErr error
	var lastMsg string
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			if _, err := os.Lstat(snapDir); errors.Is(err, os.ErrNotExist) {
				return nil
			}
			time.Sleep(time.Duration(attempt*150) * time.Millisecond)
		}
		uCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		out, err := exec.CommandContext(uCtx, umountBin, snapDir).CombinedOutput()
		cancel()
		if err == nil {
			return nil
		}
		msg := strings.TrimSpace(string(out))
		low := strings.ToLower(msg)
		if strings.Contains(low, "not currently mounted") ||
			strings.Contains(low, "not mounted") ||
			strings.Contains(low, "no mount point specified") ||
			strings.Contains(low, "invalid argument") ||
			strings.Contains(low, "no such file") {
			return nil
		}
		lastErr = err
		lastMsg = msg
	}
	fCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	fOut, fErr := exec.CommandContext(fCtx, umountBin, "-f", snapDir).CombinedOutput()
	cancel()
	if fErr == nil {
		return nil
	}
	fMsg := strings.TrimSpace(string(fOut))
	low := strings.ToLower(fMsg)
	if strings.Contains(low, "not currently mounted") ||
		strings.Contains(low, "not mounted") ||
		strings.Contains(low, "no mount point specified") ||
		strings.Contains(low, "invalid argument") ||
		strings.Contains(low, "no such file") {
		return nil
	}
	if lastMsg != "" {
		return fmt.Errorf("umount %s: %w (%s)", snapDir, lastErr, lastMsg)
	}
	return fmt.Errorf("umount -f %s: %w (%s)", snapDir, fErr, fMsg)
}

func destroyNetBSDZFSCloneAndSnap(zfsBin, umountBin, cloneDS, snapDir, snapFull string) error {
	var cloneErr error
	if cloneDS != "" {
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt*150) * time.Millisecond)
			}
			delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			out, err := exec.CommandContext(delCtx, zfsBin, "destroy", "-f", cloneDS).CombinedOutput()
			cancel()
			if err == nil {
				cloneErr = nil
				break
			}
			msg := strings.TrimSpace(string(out))
			if strings.Contains(msg, "does not exist") || strings.Contains(msg, "could not find") {
				cloneErr = nil
				break
			}
			cloneErr = fmt.Errorf("zfs destroy -f %s: %w (%s)", cloneDS, err, msg)
			_ = unmountEphemeralSnapDir(umountBin, snapDir)
		}
	}
	if snapDir != "" {
		_ = os.Remove(snapDir)
	}
	snapErr := destroyZFSSnapshot(zfsBin, snapFull)
	if cloneErr != nil {
		return cloneErr
	}
	return snapErr
}

func sweepStaleNetBSDZFSClonesAndSnapshots(cfg *Config, zfsBin, umountBin, dataset, dbDir string) {
	pool := dataset
	if idx := strings.IndexByte(dataset, '/'); idx > 0 {
		pool = dataset[:idx]
	}
	snapsBase := filepath.Join(dbDir, ".kerr_snaps")

	listCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := exec.CommandContext(listCtx, zfsBin, "list", "-H", "-o", "name", "-t", "filesystem", "-d", "1", pool).Output()
	cancel()
	if err == nil {
		clonePrefix := pool + "/kerr_clone_"
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			dsName := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(dsName, clonePrefix) {
				continue
			}
			shortName := strings.TrimPrefix(dsName, clonePrefix)
			pid, ok := parseKerrSnapPID(shortName, "kerr_")
			if !ok || isProcessAliveKerr(pid) {
				continue
			}
			snapDir := filepath.Join(snapsBase, shortName)
			delCtx, dCancel := context.WithTimeout(context.Background(), 20*time.Second)
			dOut, dErr := exec.CommandContext(delCtx, zfsBin, "destroy", "-f", dsName).CombinedOutput()
			dCancel()
			if dErr != nil {
				_ = unmountEphemeralSnapDir(umountBin, snapDir)
				delCtx2, dCancel2 := context.WithTimeout(context.Background(), 20*time.Second)
				dOut, dErr = exec.CommandContext(delCtx2, zfsBin, "destroy", "-f", dsName).CombinedOutput()
				dCancel2()
			}
			_ = os.Remove(snapDir)
			if dErr != nil {
				Logf(cfg, "warning: failed to clean stale zfs clone %s: %v (%s)", dsName, dErr, strings.TrimSpace(string(dOut)))
			} else {
				Logf(cfg, "cleaned stale zfs clone %s", dsName)
			}
		}
	}

	sweepStaleZFSSnapshots(cfg, zfsBin, dataset)
	sweepStaleSnapMountDirs(snapsBase)
}

func hammer2SnapshotMountSpecs(deviceSpec, snapShort string) []string {
	spec := strings.TrimSpace(deviceSpec)
	baseSpec := spec
	if at := strings.IndexByte(spec, '@'); at >= 0 {
		baseSpec = spec[:at]
	}
	var cands []string
	if baseSpec != "" {
		if !strings.HasPrefix(baseSpec, "/") {
			devPath := "/dev/" + baseSpec
			if _, err := os.Stat(devPath); err == nil {
				cands = append(cands, devPath+"@"+snapShort)
			}
		}
		cands = append(cands, baseSpec+"@"+snapShort)
	}
	cands = append(cands, "@"+snapShort)

	seen := make(map[string]bool, len(cands))
	out := make([]string, 0, len(cands))
	for _, c := range cands {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func destroyHAMMER2Snapshot(hammer2Bin, umountBin, mountPoint, snapShort, snapDir string) error {
	uErr := unmountEphemeralSnapDir(umountBin, snapDir)
	if snapDir != "" {
		_ = os.Remove(snapDir)
	}
	delCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	out, err := exec.CommandContext(delCtx, hammer2Bin, "-s", mountPoint, "pfs-delete", snapShort).CombinedOutput()
	cancel()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		low := strings.ToLower(msg)
		if !strings.Contains(low, "not found") && !strings.Contains(low, "no such") {
			return fmt.Errorf("hammer2 pfs-delete %s: %w (%s)", snapShort, err, msg)
		}
	}
	return uErr
}

func sweepStaleHAMMER2Snapshots(cfg *Config, hammer2Bin, umountBin, mountPoint, dbDir string) {
	snapsBase := filepath.Clean(filepath.Join(dbDir, ".kerr_snaps"))
	if mounts, err := ListMounts(); err == nil {
		prefix := snapsBase + "/"
		for _, m := range mounts {
			if !strings.HasPrefix(m.MountPoint, prefix) {
				continue
			}
			shortName := filepath.Base(m.MountPoint)
			pid, ok := parseKerrSnapPID(shortName, "kerr_")
			if !ok || isProcessAliveKerr(pid) {
				continue
			}
			if uErr := unmountEphemeralSnapDir(umountBin, m.MountPoint); uErr == nil {
				_ = os.Remove(m.MountPoint)
				Logf(cfg, "unmounted stale hammer2 snapshot mount %s", m.MountPoint)
			}
		}
	}

	listCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := exec.CommandContext(listCtx, hammer2Bin, "-s", mountPoint, "pfs-list").Output()
	cancel()
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 || fields[0] != "SNAPSHOT" {
				continue
			}
			label := fields[len(fields)-1]
			pid, ok := parseKerrSnapPID(label, "kerr_")
			if !ok || isProcessAliveKerr(pid) {
				continue
			}
			delCtx, dCancel := context.WithTimeout(context.Background(), 20*time.Second)
			dOut, dErr := exec.CommandContext(delCtx, hammer2Bin, "-s", mountPoint, "pfs-delete", label).CombinedOutput()
			dCancel()
			if dErr != nil {
				Logf(cfg, "warning: failed to delete stale hammer2 snapshot %s: %v (%s)", label, dErr, strings.TrimSpace(string(dOut)))
			} else {
				Logf(cfg, "cleaned stale hammer2 snapshot %s", label)
			}
		}
	}

	sweepStaleSnapMountDirs(snapsBase)
}

func buildSnapshotIncrementalList(snapDir string, since time.Time, dbDir string) (string, error) {
	return buildSnapshotIncrementalListWithSkip(snapDir, since, dbDir, "")
}

func buildSnapshotIncrementalListWithSkip(snapDir string, since time.Time, dbDir string, extraSkipName string) (string, error) {
	var rootStat unix.Stat_t
	// Traverse trailing "/." so OpenZFS `.zfs/snapshot/<name>` automounts cross into the mounted snapshot st_dev.
	snapRootDot := strings.TrimRight(snapDir, "/") + "/."
	if err := unix.Stat(snapRootDot, &rootStat); err != nil {
		return "", fmt.Errorf("stat snapshot root %s: %w", snapDir, err)
	}
	snapDevID := uint64(rootStat.Dev)
	extraSkipName = strings.Trim(strings.TrimSpace(extraSkipName), "/")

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
				name == ".kerr_snaps" ||
				(extraSkipName != "" && name == extraSkipName) ||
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
	// Ensure non-empty file list if a transient file vanished just before snapshot creation,
	// avoiding bsdtar's "no files or directories specified" error while -n/--no-recursion prevents recursion.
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

func buildTarDumpArgs(dialect TarDialect, incListPath string, fullDump bool, level int) []string {
	return buildTarDumpArgsWithExcludes(dialect, incListPath, fullDump, level)
}

func buildTarDumpArgsWithExcludes(dialect TarDialect, incListPath string, fullDump bool, level int, extraExcludes ...string) []string {
	if dialect == TarBSD {
		if fullDump || level == 0 {
			args := []string{
				"--format", "pax",
				"--numeric-owner",
				"--acls",
				"--xattrs",
				"--fflags",
				"--one-file-system",
				"--exclude", "./.zfs",
				"--exclude", "./.snap",
				"--exclude", ".kerr_snaps",
				"--exclude", "./.kerr_stage_*",
				"--exclude", "./.kerr_btrfs_snap_*",
				"--exclude", "./xfsrestorehousekeeping*",
			}
			for _, ex := range extraExcludes {
				ex = strings.Trim(strings.TrimSpace(ex), "/")
				if ex != "" {
					args = append(args, "--exclude", "./"+ex, "--exclude", ex)
				}
			}
			args = append(args, "-cf", "-", ".")
			return args
		}
		return []string{
			"--format", "pax",
			"--numeric-owner",
			"--acls",
			"--xattrs",
			"--fflags",
			"-n",
			"--null",
			"-T", incListPath,
			"-cf", "-",
		}
	}

	if fullDump || level == 0 {
		args := []string{
			"--format=pax",
			"--numeric-owner",
			"--xattrs",
			"--xattrs-include=*",
			"--xattrs-exclude=ceph.*",
			"--acls",
			"--sparse",
			"--one-file-system",
			"--warning=no-file-ignored",
			"--exclude=./.zfs",
			"--exclude=./.snap",
			"--exclude=.snap",
			"--exclude=.kerr_snaps",
			"--exclude=./.kerr_stage_*",
			"--exclude=./.kerr_btrfs_snap_*",
			"--exclude=./xfsrestorehousekeeping*",
		}
		for _, ex := range extraExcludes {
			ex = strings.Trim(strings.TrimSpace(ex), "/")
			if ex != "" && ex != ".snap" {
				args = append(args, "--exclude=./"+ex, "--exclude="+ex)
			}
		}
		args = append(args, "-cf", "-", ".")
		return args
	}
	return []string{
		"--format=pax",
		"--numeric-owner",
		"--xattrs",
		"--xattrs-include=*",
		"--xattrs-exclude=ceph.*",
		"--acls",
		"--sparse",
		"--no-recursion",
		"--warning=no-file-ignored",
		"--null",
		"-T", incListPath,
		"-cf", "-",
	}
}

func buildTarTOCArgs(dialect TarDialect) []string {
	if dialect == TarBSD {
		return []string{"-tf", "-"}
	}
	return []string{"--quoting-style=literal", "-tf", "-"}
}

func buildTarRestoreArgs(dialect TarDialect, stageDir string, markedPaths []string, fullSnapshot bool) []string {
	if dialect == TarBSD {
		args := []string{
			"--numeric-owner",
			"--same-owner",
			"-p",
			"--acls",
			"--xattrs",
			"--fflags",
			"-S",
			"-xf", "-",
			"-C", stageDir,
		}
		if !fullSnapshot && len(markedPaths) > 0 {
			args = append(args, "--")
			for _, p := range markedPaths {
				cleanRel := strings.Trim(strings.TrimPrefix(p, "./"), "/")
				if cleanRel != "" {
					args = append(args, escapeRestoreGlob(cleanRel))
				}
			}
		}
		return args
	}

	args := []string{
		"--numeric-owner",
		"--xattrs",
		"--xattrs-include=*",
		"--xattrs-exclude=ceph.*",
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
	return args
}

func buildZFSTarDumpPipeline(
	ctx context.Context,
	cfg *Config,
	mnt *MountInfo,
	zfsBin string,
	tarBin string,
	dialect TarDialect,
	driverName string,
	level int,
	refTime time.Time,
	fullDump bool,
	dbDir string,
) (*DumpPipeline, error) {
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

	tarArgs := buildTarDumpArgs(dialect, incListPath, fullDump, level)
	dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
	dumpCmd.Dir = snapDir
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocArgs := buildTarTOCArgs(dialect)
	tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      driverName,
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseTarTOCOutput,
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanupFn,
	}, nil
}

// buildNetBSDZFSCloneTarDumpPipeline snapshots a NetBSD ZFS dataset and mounts an ephemeral
// `readonly=on` clone under `<dbDir>/.kerr_snaps/`, avoiding NetBSD `zfs_ctldir` `.zfs/snapshot` unmount bugs.
func buildNetBSDZFSCloneTarDumpPipeline(
	ctx context.Context,
	cfg *Config,
	mnt *MountInfo,
	zfsBin string,
	umountBin string,
	tarBin string,
	driverName string,
	level int,
	refTime time.Time,
	fullDump bool,
	dbDir string,
) (*DumpPipeline, error) {
	dataset := strings.TrimSpace(mnt.Device)
	pool := dataset
	if idx := strings.IndexByte(dataset, '/'); idx > 0 {
		pool = dataset[:idx]
	}

	sweepStaleNetBSDZFSClonesAndSnapshots(cfg, zfsBin, umountBin, dataset, dbDir)

	snapsBase := filepath.Join(dbDir, ".kerr_snaps")
	if err := os.MkdirAll(snapsBase, 0700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", snapsBase, err)
	}

	snapShort := fmt.Sprintf("kerr_%d_%d", os.Getpid(), time.Now().UnixNano())
	snapFull := dataset + "@" + snapShort
	cloneDS := pool + "/kerr_clone_" + snapShort
	snapDir := filepath.Join(snapsBase, snapShort)

	snapOut, err := exec.CommandContext(ctx, zfsBin, "snapshot", snapFull).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("zfs snapshot %s: %w (%s)", snapFull, err, strings.TrimSpace(string(snapOut)))
	}

	cloneOut, cErr := exec.CommandContext(ctx, zfsBin, "clone", "-o", "readonly=on", "-o", "mountpoint="+snapDir, snapFull, cloneDS).CombinedOutput()
	if cErr != nil {
		_ = destroyZFSSnapshot(zfsBin, snapFull)
		return nil, fmt.Errorf("zfs clone %s -> %s: %w (%s)", snapFull, cloneDS, cErr, strings.TrimSpace(string(cloneOut)))
	}

	if st, sErr := os.Stat(snapDir); sErr != nil || !st.IsDir() {
		_ = destroyNetBSDZFSCloneAndSnap(zfsBin, umountBin, cloneDS, snapDir, snapFull)
		if sErr != nil {
			return nil, fmt.Errorf("stat zfs clone mount %s: %w", snapDir, sErr)
		}
		return nil, fmt.Errorf("zfs clone mount %s is not a directory", snapDir)
	}

	var incListPath string
	cleanupFn := func() error {
		if incListPath != "" {
			_ = os.Remove(incListPath)
		}
		return destroyNetBSDZFSCloneAndSnap(zfsBin, umountBin, cloneDS, snapDir, snapFull)
	}

	if !fullDump && level > 0 {
		incListPath, err = buildSnapshotIncrementalList(snapDir, refTime, dbDir)
		if err != nil {
			_ = cleanupFn()
			return nil, err
		}
	}

	tarArgs := buildTarDumpArgs(TarBSD, incListPath, fullDump, level)
	dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
	dumpCmd.Dir = snapDir
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocArgs := buildTarTOCArgs(TarBSD)
	tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      driverName,
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseTarTOCOutput,
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanupFn,
	}, nil
}

// buildHAMMER2TarDumpPipeline creates an atomic DragonFly BSD `hammer2 snapshot`, mounts the snapshot PFS
// read-only under `<dbDir>/.kerr_snaps/`, streams via base `bsdtar`, and unmounts + deletes the PFS on cleanup.
func buildHAMMER2TarDumpPipeline(
	ctx context.Context,
	cfg *Config,
	mnt *MountInfo,
	hammer2Bin string,
	mountH2Bin string,
	umountBin string,
	tarBin string,
	driverName string,
	level int,
	refTime time.Time,
	fullDump bool,
	dbDir string,
) (*DumpPipeline, error) {
	sweepStaleHAMMER2Snapshots(cfg, hammer2Bin, umountBin, mnt.MountPoint, dbDir)

	snapsBase := filepath.Join(dbDir, ".kerr_snaps")
	if err := os.MkdirAll(snapsBase, 0700); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", snapsBase, err)
	}

	snapShort := fmt.Sprintf("kerr_%d_%d", os.Getpid(), time.Now().UnixNano())
	snapOut, err := exec.CommandContext(ctx, hammer2Bin, "snapshot", mnt.MountPoint, snapShort).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("hammer2 snapshot %s %s: %w (%s)", mnt.MountPoint, snapShort, err, strings.TrimSpace(string(snapOut)))
	}

	snapDir := filepath.Join(snapsBase, snapShort)
	if err := os.MkdirAll(snapDir, 0700); err != nil {
		_ = destroyHAMMER2Snapshot(hammer2Bin, umountBin, mnt.MountPoint, snapShort, snapDir)
		return nil, fmt.Errorf("mkdir %s: %w", snapDir, err)
	}

	mounted := false
	var lastMountErr error
	var lastMountOut string
	for _, spec := range hammer2SnapshotMountSpecs(mnt.Device, snapShort) {
		mOut, mErr := exec.CommandContext(ctx, mountH2Bin, "-o", "ro", spec, snapDir).CombinedOutput()
		if mErr == nil {
			mounted = true
			break
		}
		lastMountErr = mErr
		lastMountOut = strings.TrimSpace(string(mOut))
	}
	if !mounted {
		_ = destroyHAMMER2Snapshot(hammer2Bin, umountBin, mnt.MountPoint, snapShort, snapDir)
		return nil, fmt.Errorf("mount_hammer2 -o ro %s -> %s: %w (%s)", snapShort, snapDir, lastMountErr, lastMountOut)
	}

	var incListPath string
	cleanupFn := func() error {
		if incListPath != "" {
			_ = os.Remove(incListPath)
		}
		return destroyHAMMER2Snapshot(hammer2Bin, umountBin, mnt.MountPoint, snapShort, snapDir)
	}

	if !fullDump && level > 0 {
		incListPath, err = buildSnapshotIncrementalList(snapDir, refTime, dbDir)
		if err != nil {
			_ = cleanupFn()
			return nil, err
		}
	}

	tarArgs := buildTarDumpArgs(TarBSD, incListPath, fullDump, level)
	dumpCmd := exec.CommandContext(ctx, tarBin, tarArgs...)
	dumpCmd.Dir = snapDir
	dumpCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	tocArgs := buildTarTOCArgs(TarBSD)
	tocCmd := exec.CommandContext(ctx, tarBin, tocArgs...)
	tocCmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}

	return &DumpPipeline{
		DriverName:      driverName,
		DumpCmd:         dumpCmd,
		TocCmd:          tocCmd,
		ParseTOC:        parseTarTOCOutput,
		CatalogRoot:     snapDir,
		RecordDumpDates: true,
		Cleanup:         cleanupFn,
	}, nil
}

func parseTarTOCOutput(r io.Reader, catalogRoot string, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
	return parseTarTOCOutputWithSkip(r, catalogRoot, countAtomic, "")
}

func parseTarTOCOutputWithSkip(r io.Reader, catalogRoot string, countAtomic *atomic.Int64, extraSkipName string) ([]CatalogEntry, error) {
	extraSkipName = strings.Trim(strings.TrimSpace(extraSkipName), "/")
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
				skipCustom := extraSkipName != "" &&
					(rel == extraSkipName ||
						strings.HasPrefix(rel, extraSkipName+"/") ||
						strings.HasSuffix(rel, "/"+extraSkipName) ||
						strings.Contains(rel, "/"+extraSkipName+"/"))
				if !skipCustom && rel != "" && rel != "." &&
					rel != ".zfs" &&
					!strings.HasPrefix(rel, ".zfs/") &&
					rel != ".snap" &&
					!strings.HasPrefix(rel, ".snap/") &&
					!strings.HasSuffix(rel, "/.snap") &&
					!strings.Contains(rel, "/.snap/") &&
					rel != ".kerr_snaps" &&
					!strings.HasPrefix(rel, ".kerr_snaps/") &&
					!strings.Contains(rel, "/.kerr_snaps/") &&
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

func isBenignTarRestoreExit(dialect TarDialect, cmd *exec.Cmd, waitErr error, stderr string, markedPaths []string, fullSnapshot bool) bool {
	if cmd == nil || waitErr == nil || fullSnapshot || len(markedPaths) == 0 {
		return false
	}
	base := filepath.Base(cmd.Path)
	if base != "tar" && base != "gtar" && base != "bsdtar" {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return false
	}

	if dialect == TarBSD {
		if exitErr.ExitCode() != 1 {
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
			case strings.Contains(line, "Error exit delayed from previous errors"):
			default:
				return false
			}
		}
		return sawNotFound
	}

	if exitErr.ExitCode() != 2 {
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
