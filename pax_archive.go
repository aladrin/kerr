//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	paxKeyInode     = "KERR.ino"
	paxKeyPlan9Mode = "KERR.plan9.mode"
	paxKeyPlan9UID  = "KERR.plan9.uid"
	paxKeyPlan9GID  = "KERR.plan9.gid"
	paxKeyPlan9MUID = "KERR.plan9.muid"
)

type paxNodeMeta struct {
	Inode      uint64
	Type       string // "d", "-", "l", "p"
	PermMode   uint32 // POSIX 07777 or Plan 9 0777 bits
	Plan9Mode  uint32 // Raw Plan 9 syscall.Dir.Mode (0 on POSIX)
	UID        uint32
	GID        uint32
	Uname      string
	Gname      string
	Muid       string
	Size       int64
	Atime      time.Time
	Mtime      time.Time
	Ctime      time.Time
	LinkTarget string
	DevID      uint64
}

func isPAXTarStream(magicHeader []byte) bool {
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

func isExcludedSnapshotEntry(name string) bool {
	return name == ".zfs" ||
		name == ".snap" ||
		name == ".kerr_snaps" ||
		strings.HasPrefix(name, ".kerr_stage_") ||
		strings.HasPrefix(name, ".kerr_adm_") ||
		strings.HasPrefix(name, ".kerr_btrfs_snap_") ||
		strings.HasPrefix(name, "xfsrestorehousekeeping")
}

// StreamPAXSnapshot walks an immutable snapshot directory in deterministic sorted order,
// streaming a standard PAX tar archive while simultaneously building the authenticated CatalogEntry slice.
func StreamPAXSnapshot(
	ctx context.Context,
	snapDir string,
	fullDump bool,
	level int,
	since time.Time,
	out io.Writer,
	countAtomic *atomic.Int64,
) ([]CatalogEntry, error) {
	rootDev, err := inspectPAXRootDev(snapDir)
	if err != nil {
		return nil, err
	}

	tw := tar.NewWriter(out)
	var entries []CatalogEntry
	var zeroBuf [4096]byte

	writeZeroPad := func(rem int64) error {
		for rem > 0 {
			step := int64(len(zeroBuf))
			if rem < step {
				step = rem
			}
			if _, wErr := tw.Write(zeroBuf[:step]); wErr != nil {
				return wErr
			}
			rem -= step
		}
		return nil
	}

	var walkDir func(absDir, relDir string) error
	walkDir = func(absDir, relDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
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
			if err := ctx.Err(); err != nil {
				return err
			}
			if isExcludedSnapshotEntry(name) {
				continue
			}

			fullPath := filepath.Join(absDir, name)
			meta, sameFS, skip, err := inspectPAXNode(fullPath, rootDev)
			if err != nil || !sameFS || skip {
				continue
			}

			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}

			include := fullDump || level <= 0 || inodeModifiedSince(meta.Mtime, meta.Ctime, since)
			if include {
				recs := map[string]string{
					paxKeyInode: strconv.FormatUint(meta.Inode, 10),
				}
				if meta.Plan9Mode != 0 {
					recs[paxKeyPlan9Mode] = strconv.FormatUint(uint64(meta.Plan9Mode), 10)
				}
				if meta.Uname != "" {
					recs[paxKeyPlan9UID] = meta.Uname
				}
				if meta.Gname != "" {
					recs[paxKeyPlan9GID] = meta.Gname
				}
				if meta.Muid != "" {
					recs[paxKeyPlan9MUID] = meta.Muid
				}

				hdr := &tar.Header{
					Format:     tar.FormatPAX,
					Name:       "./" + relPath,
					Mode:       int64(meta.PermMode),
					Uid:        int(meta.UID),
					Gid:        int(meta.GID),
					Uname:      meta.Uname,
					Gname:      meta.Gname,
					ModTime:    meta.Mtime,
					PAXRecords: recs,
				}
				if !meta.Atime.IsZero() {
					hdr.AccessTime = meta.Atime
				}

				switch meta.Type {
				case "d":
					hdr.Typeflag = tar.TypeDir
					hdr.Name = "./" + relPath + "/"
					hdr.Size = 0
					if err := tw.WriteHeader(hdr); err != nil {
						return fmt.Errorf("write PAX dir header %s: %w", relPath, err)
					}

				case "l":
					hdr.Typeflag = tar.TypeSymlink
					hdr.Linkname = meta.LinkTarget
					hdr.Size = 0
					if err := tw.WriteHeader(hdr); err != nil {
						return fmt.Errorf("write PAX symlink header %s: %w", relPath, err)
					}

				case "p":
					hdr.Typeflag = tar.TypeFifo
					hdr.Size = 0
					if err := tw.WriteHeader(hdr); err != nil {
						return fmt.Errorf("write PAX fifo header %s: %w", relPath, err)
					}

				default:
					rf, openErr := os.Open(fullPath)
					if openErr != nil {
						if os.IsPermission(openErr) || os.IsNotExist(openErr) {
							goto descendCheck
						}
						return fmt.Errorf("open snapshot file %s: %w", fullPath, openErr)
					}
					if fi, sErr := rf.Stat(); sErr == nil {
						meta.Size = fi.Size()
					}
					hdr.Typeflag = tar.TypeReg
					hdr.Size = meta.Size
					if err := tw.WriteHeader(hdr); err != nil {
						_ = rf.Close()
						return fmt.Errorf("write PAX file header %s: %w", relPath, err)
					}
					nCopied, copyErr := io.Copy(tw, io.LimitReader(rf, hdr.Size))
					_ = rf.Close()
					if copyErr != nil {
						return fmt.Errorf("stream snapshot file %s: %w", relPath, copyErr)
					}
					if nCopied < hdr.Size {
						if padErr := writeZeroPad(hdr.Size - nCopied); padErr != nil {
							return fmt.Errorf("pad snapshot file %s: %w", relPath, padErr)
						}
					}
				}

				entries = append(entries, CatalogEntry{
					Inode:      meta.Inode,
					Type:       meta.Type,
					Mode:       meta.PermMode,
					UID:        meta.UID,
					GID:        meta.GID,
					Size:       meta.Size,
					Mtime:      meta.Mtime.Unix(),
					LinkTarget: meta.LinkTarget,
					Path:       relPath,
				})
				if countAtomic != nil {
					countAtomic.Add(1)
				}
			}

		descendCheck:
			if meta.Type == "d" {
				if err := walkDir(fullPath, relPath); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walkDir(snapDir, ""); err != nil {
		_ = tw.Close()
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("finalize PAX archive stream: %w", err)
	}
	return entries, nil
}

func cleanArchiveRelPath(rawName string) (string, bool, error) {
	if strings.ContainsRune(rawName, 0) {
		return "", false, errors.New("NUL byte in tar member path")
	}
	s := strings.TrimSpace(rawName)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimLeft(s, "/")
	s = strings.TrimRight(s, "/")
	if s == "" || s == "." {
		return "", true, nil
	}
	parts := strings.Split(s, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", false, fmt.Errorf("unsafe parent traversal in tar member %q", rawName)
		}
		if isExcludedSnapshotEntry(p) {
			return "", true, nil
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", true, nil
	}
	return strings.Join(cleanParts, "/"), false, nil
}

func joinContainedStagePath(cleanStageDir, relSlash string) (string, error) {
	joined := filepath.Join(cleanStageDir, filepath.FromSlash(relSlash))
	prefix := cleanStageDir + string(os.PathSeparator)
	if !strings.HasPrefix(joined, prefix) {
		return "", fmt.Errorf("tar member %q escapes staging root", relSlash)
	}
	return joined, nil
}

func cloneTarHeaderMeta(h *tar.Header) *tar.Header {
	cp := *h
	if len(h.PAXRecords) > 0 {
		cp.PAXRecords = make(map[string]string, len(h.PAXRecords))
		for k, v := range h.PAXRecords {
			cp.PAXRecords[k] = v
		}
	}
	return &cp
}

func copyStagedHardlinkFallback(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// ExtractPAXToStage extracts a full or path-filtered PAX/ustar tar stream into stageDir
// without external binaries, applying directory permissions and mtimes bottom-up after extraction.
func ExtractPAXToStage(
	ctx context.Context,
	r io.Reader,
	stageDir string,
	markedPaths []string,
	fullSnapshot bool,
) error {
	cleanStage := filepath.Clean(stageDir)
	var cleanMarks []string
	if !fullSnapshot {
		for _, m := range markedPaths {
			cm := strings.Trim(strings.TrimPrefix(strings.TrimSpace(m), "./"), "/")
			if cm != "" && cm != "." {
				cleanMarks = append(cleanMarks, cm)
			}
		}
	}

	shouldExtract := func(rel string, isDir bool) bool {
		if fullSnapshot || len(cleanMarks) == 0 {
			return true
		}
		for _, m := range cleanMarks {
			if rel == m || strings.HasPrefix(rel, m+"/") {
				return true
			}
			if isDir && strings.HasPrefix(m, rel+"/") {
				return true
			}
		}
		return false
	}

	type deferredDir struct {
		path string
		hdr  *tar.Header
	}
	var dirs []deferredDir

	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read PAX archive header: %w", err)
		}

		switch hdr.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		}

		rel, skipRoot, err := cleanArchiveRelPath(hdr.Name)
		if err != nil {
			return err
		}
		if skipRoot {
			continue
		}

		isDir := hdr.Typeflag == tar.TypeDir
		if !shouldExtract(rel, isDir) {
			continue
		}

		dstPath, err := joinContainedStagePath(cleanStage, rel)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if fi, lErr := os.Lstat(dstPath); lErr == nil && !fi.IsDir() {
				_ = os.Remove(dstPath)
			}
			if err := os.MkdirAll(dstPath, 0700); err != nil {
				return fmt.Errorf("mkdir staged dir %s: %w", rel, err)
			}
			dirs = append(dirs, deferredDir{
				path: dstPath,
				hdr:  cloneTarHeaderMeta(hdr),
			})

		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
				return fmt.Errorf("mkdir staged parent for %s: %w", rel, err)
			}
			_ = os.Remove(dstPath)
			out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
			if err != nil {
				return fmt.Errorf("create staged file %s: %w", rel, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				_ = os.Remove(dstPath)
				return fmt.Errorf("extract staged file %s: %w", rel, err)
			}
			if err := out.Sync(); err != nil {
				_ = out.Close()
				_ = os.Remove(dstPath)
				return fmt.Errorf("sync staged file %s: %w", rel, err)
			}
			if err := out.Close(); err != nil {
				return fmt.Errorf("close staged file %s: %w", rel, err)
			}
			if err := applyExtractedPAXMeta(dstPath, hdr); err != nil {
				return err
			}

		case tar.TypeSymlink:
			if strings.ContainsRune(hdr.Linkname, 0) {
				return fmt.Errorf("NUL byte in symlink target for %s", rel)
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
				return fmt.Errorf("mkdir staged parent for symlink %s: %w", rel, err)
			}
			_ = os.Remove(dstPath)
			if err := os.Symlink(hdr.Linkname, dstPath); err == nil {
				_ = applyExtractedPAXMeta(dstPath, hdr)
			}

		case tar.TypeLink:
			linkRel, skipLink, lErr := cleanArchiveRelPath(hdr.Linkname)
			if lErr != nil {
				return lErr
			}
			if skipLink {
				continue
			}
			linkSrc, cErr := joinContainedStagePath(cleanStage, linkRel)
			if cErr != nil {
				return cErr
			}
			if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
				return err
			}
			_ = os.Remove(dstPath)
			if err := os.Link(linkSrc, dstPath); err != nil {
				if fErr := copyStagedHardlinkFallback(linkSrc, dstPath); fErr != nil {
					return fmt.Errorf("restore hardlink %s -> %s: %w", rel, linkRel, fErr)
				}
				_ = applyExtractedPAXMeta(dstPath, hdr)
			}
		}
	}

	sort.Slice(dirs, func(i, j int) bool {
		return len(dirs[i].path) > len(dirs[j].path)
	})
	for _, d := range dirs {
		if err := applyExtractedPAXMeta(d.path, d.hdr); err != nil {
			return err
		}
	}
	return nil
}
