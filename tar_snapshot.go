//go:build openbsd || linux || freebsd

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

// TarDialect selects between GNU tar (Linux / illumos gtar) and libarchive bsdtar (FreeBSD / BSD / macOS).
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
	if dialect == TarBSD {
		if fullDump || level == 0 {
			return []string{
				"--format", "pax",
				"--numeric-owner",
				"--acls",
				"--xattrs",
				"--fflags",
				"--one-file-system",
				"--exclude", "./.zfs",
				"--exclude", "./.snap",
				"--exclude", "./.kerr_stage_*",
				"--exclude", "./.kerr_btrfs_snap_*",
				"--exclude", "./xfsrestorehousekeeping*",
				"-cf", "-",
				".",
			}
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
			"--exclude=./.snap",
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
					rel != ".snap" &&
					!strings.HasPrefix(rel, ".snap/") &&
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
