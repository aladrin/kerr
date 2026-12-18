//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	catalogIdxMagic       = "KERRIDX1"
	catalogIdxHeaderBytes = 64
	catalogIdxTargetBlock = 16 * 1024
	maxBrowserFilterHits  = 2000

	idxFlagSyntheticDir uint8 = 1 << 0
	idxFlagHasChildren  uint8 = 1 << 1
)

// CatalogEntry represents a single filesystem entry recorded inside a snapshot catalog.
type CatalogEntry struct {
	Inode      uint64 `json:"ino"`
	Type       string `json:"type"` // "d", "-", "l", "c", "b", "p", "s"
	Mode       uint32 `json:"mode"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	Size       int64  `json:"size"`
	Mtime      int64  `json:"mtime"`
	LinkTarget string `json:"link,omitempty"`
	Path       string `json:"path"` // Relative to mount root without leading "./" or "/"
}

// ModeString renders a 10-character Unix permission string (e.g. drwxr-xr-x).
func (e CatalogEntry) ModeString() string {
	var buf [10]byte
	switch e.Type {
	case "d":
		buf[0] = 'd'
	case "l":
		buf[0] = 'l'
	case "c":
		buf[0] = 'c'
	case "b":
		buf[0] = 'b'
	case "p":
		buf[0] = 'p'
	case "s":
		buf[0] = 's'
	default:
		buf[0] = '-'
	}
	const rwx = "rwxrwxrwx"
	for i := 0; i < 9; i++ {
		if e.Mode&(1<<uint(8-i)) != 0 {
			buf[i+1] = rwx[i]
		} else {
			buf[i+1] = '-'
		}
	}
	if e.Mode&04000 != 0 {
		if buf[3] == 'x' {
			buf[3] = 's'
		} else {
			buf[3] = 'S'
		}
	}
	if e.Mode&02000 != 0 {
		if buf[6] == 'x' {
			buf[6] = 's'
		} else {
			buf[6] = 'S'
		}
	}
	if e.Mode&01000 != 0 {
		if buf[9] == 'x' {
			buf[9] = 't'
		} else {
			buf[9] = 'T'
		}
	}
	return string(buf[:])
}

func cleanCatalogRelPath(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.Trim(s, "/")
	if s == "." {
		return ""
	}
	return s
}

func splitParentAndName(relPath string) (string, string) {
	if idx := strings.LastIndexByte(relPath, '/'); idx >= 0 {
		return relPath[:idx], relPath[idx+1:]
	}
	return "", relPath
}

func joinParentAndName(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

func compareParentName(p1, n1, p2, n2 string) int {
	if p1 < p2 {
		return -1
	}
	if p1 > p2 {
		return 1
	}
	if n1 < n2 {
		return -1
	}
	if n1 > n2 {
		return 1
	}
	return 0
}

// CatalogNode is an expandable directory or file node inside a single-snapshot hierarchy.
type CatalogNode struct {
	Name         string
	RelPath      string
	Entry        CatalogEntry
	IsDir        bool
	Expanded     bool
	Marked       bool
	PartialMark  bool
	Level        int
	Parent       *CatalogNode
	Children     []*CatalogNode
	childIndex   map[string]*CatalogNode
	SubtreeSize  int64
	SubtreeCount int
}

// CatalogTree indexes a single snapshot's catalog entries into an in-memory hierarchy.
type CatalogTree struct {
	MountPoint string
	Root       *CatalogNode
	ByPath     map[string]*CatalogNode
	TotalFiles int
	TotalBytes int64
}

// BuildCatalogTree constructs a sorted directory tree from flat CatalogEntry records.
func BuildCatalogTree(mountPoint string, entries []CatalogEntry) *CatalogTree {
	cleanMount := filepath.Clean(mountPoint)
	if cleanMount == "" || cleanMount == "." {
		cleanMount = "/"
	}
	root := &CatalogNode{
		Name:       cleanMount,
		RelPath:    "",
		IsDir:      true,
		Expanded:   true,
		Level:      0,
		Entry:      CatalogEntry{Type: "d", Mode: 0755},
		childIndex: make(map[string]*CatalogNode),
	}
	tree := &CatalogTree{
		MountPoint: cleanMount,
		Root:       root,
		ByPath:     map[string]*CatalogNode{"": root},
	}

	for _, ent := range entries {
		rel := cleanCatalogRelPath(ent.Path)
		if rel == "" {
			continue
		}
		parts := strings.Split(rel, "/")
		cur := root
		var built string
		for i, part := range parts {
			if part == "" {
				continue
			}
			if built == "" {
				built = part
			} else {
				built = built + "/" + part
			}
			isLast := (i == len(parts)-1)
			child, exists := cur.childIndex[part]
			if !exists {
				isDir := !isLast || ent.Type == "d"
				child = &CatalogNode{
					Name:       part,
					RelPath:    built,
					IsDir:      isDir,
					Expanded:   cur.Level < 1,
					Level:      cur.Level + 1,
					Parent:     cur,
					childIndex: make(map[string]*CatalogNode),
					Entry: CatalogEntry{
						Type: "d",
						Mode: 0755,
						Path: built,
					},
				}
				cur.childIndex[part] = child
				cur.Children = append(cur.Children, child)
				tree.ByPath[built] = child
			}
			if isLast {
				child.Entry = ent
				if ent.Type == "d" {
					child.IsDir = true
				}
			} else {
				child.IsDir = true
			}
			cur = child
		}
	}

	var finalize func(n *CatalogNode) (int64, int)
	finalize = func(n *CatalogNode) (int64, int) {
		n.childIndex = nil
		if len(n.Children) > 0 {
			n.IsDir = true
			sort.Slice(n.Children, func(i, j int) bool {
				if n.Children[i].IsDir != n.Children[j].IsDir {
					return n.Children[i].IsDir
				}
				return strings.ToLower(n.Children[i].Name) < strings.ToLower(n.Children[j].Name)
			})
		}
		var sumBytes int64
		var count int
		if !n.IsDir {
			sumBytes = n.Entry.Size
			count = 1
		}
		for _, ch := range n.Children {
			cb, cc := finalize(ch)
			sumBytes += cb
			count += cc
		}
		n.SubtreeSize = sumBytes
		n.SubtreeCount = count
		return sumBytes, count
	}

	totalBytes, totalFiles := finalize(root)
	tree.TotalBytes = totalBytes
	tree.TotalFiles = totalFiles
	return tree
}

// ToggleMark flips the mark state of node (and its subtree if a directory).
func (t *CatalogTree) ToggleMark(node *CatalogNode) {
	if node == nil {
		return
	}
	t.SetMark(node, !node.Marked)
}

// SetMark marks or unmarks node (recursively across descendants) and updates ancestor partial indicators.
func (t *CatalogTree) SetMark(node *CatalogNode, mark bool) {
	if node == nil {
		return
	}
	var applyDown func(n *CatalogNode)
	applyDown = func(n *CatalogNode) {
		n.Marked = mark
		n.PartialMark = false
		for _, ch := range n.Children {
			applyDown(ch)
		}
	}
	applyDown(node)

	for p := node.Parent; p != nil; p = p.Parent {
		allMarked := len(p.Children) > 0
		anyMarked := false
		for _, ch := range p.Children {
			if ch.Marked {
				anyMarked = true
			} else {
				allMarked = false
				if ch.PartialMark {
					anyMarked = true
				}
			}
		}
		p.Marked = allMarked
		p.PartialMark = !allMarked && anyMarked
	}
}

// ClearMarks clears every mark in the catalog tree.
func (t *CatalogTree) ClearMarks() {
	if t == nil || t.Root == nil {
		return
	}
	t.SetMark(t.Root, false)
}

// MarkedSummary returns the count and aggregate byte size of marked leaf items (or empty directories).
func (t *CatalogTree) MarkedSummary() (int, int64) {
	if t == nil || t.Root == nil {
		return 0, 0
	}
	var count int
	var bytesSum int64
	var walk func(n *CatalogNode)
	walk = func(n *CatalogNode) {
		if n != t.Root && n.Marked && len(n.Children) == 0 {
			count++
			if !n.IsDir {
				bytesSum += n.Entry.Size
			}
			return
		}
		for _, ch := range n.Children {
			walk(ch)
		}
	}
	walk(t.Root)
	return count, bytesSum
}

// EffectiveRestorePaths collapses fully-marked subtrees into minimal relative paths for selective extraction.
func (t *CatalogTree) EffectiveRestorePaths() (paths []string, fullRestore bool) {
	if t == nil || t.Root == nil {
		return nil, false
	}
	if t.Root.Marked {
		return nil, true
	}
	var collect func(n *CatalogNode)
	collect = func(n *CatalogNode) {
		if n != t.Root && n.Marked {
			paths = append(paths, n.RelPath)
			return
		}
		for _, ch := range n.Children {
			if ch.Marked || ch.PartialMark {
				collect(ch)
			}
		}
	}
	collect(t.Root)
	return paths, false
}

// ExpandAncestors expands every parent directory above node so node is visible in the flattened view.
func (t *CatalogTree) ExpandAncestors(node *CatalogNode) {
	if node == nil {
		return
	}
	for p := node.Parent; p != nil; p = p.Parent {
		p.Expanded = true
	}
}

func compileCatalogFilter(filter string) (*regexp.Regexp, string) {
	trimmed := strings.TrimSpace(filter)
	if trimmed == "" {
		return nil, ""
	}
	if rx, err := regexp.Compile("(?i)" + trimmed); err == nil {
		return rx, ""
	}
	return nil, strings.ToUpper(trimmed)
}

func matchCompiledCatalogFilter(relPath, name string, rx *regexp.Regexp, upperSub string) bool {
	if rx != nil {
		return rx.MatchString(relPath) || rx.MatchString(name)
	}
	if upperSub == "" {
		return true
	}
	return strings.Contains(strings.ToUpper(relPath), upperSub) || strings.Contains(strings.ToUpper(name), upperSub)
}

func matchCatalogFilter(relPath, name, filter string) bool {
	if filter == "" {
		return true
	}
	rx, up := compileCatalogFilter(filter)
	return matchCompiledCatalogFilter(relPath, name, rx, up)
}

// Flatten produces the visible linear slice of CatalogNodes honoring directory expansion or active filter.
func (t *CatalogTree) Flatten(filter string) []*CatalogNode {
	if t == nil || t.Root == nil {
		return nil
	}
	var out []*CatalogNode
	if strings.TrimSpace(filter) == "" {
		var walk func(n *CatalogNode)
		walk = func(n *CatalogNode) {
			out = append(out, n)
			if n.Expanded {
				for _, ch := range n.Children {
					walk(ch)
				}
			}
		}
		walk(t.Root)
		return out
	}

	rx, up := compileCatalogFilter(filter)
	var walkFiltered func(n *CatalogNode)
	walkFiltered = func(n *CatalogNode) {
		if n != t.Root && matchCompiledCatalogFilter(n.RelPath, n.Name, rx, up) {
			out = append(out, n)
		}
		for _, ch := range n.Children {
			walkFiltered(ch)
		}
	}
	walkFiltered(t.Root)
	return out
}

// NormalizeRestorePaths validates, canonicalizes, deduplicates, and collapses redundant child paths
// for CLI selective restores (-p / --path), failing fast on mount-root or parent-traversal inputs.
func NormalizeRestorePaths(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	cleaned := make([]string, 0, len(raw))
	for _, item := range raw {
		if strings.ContainsAny(item, "\x00\r\n") {
			return nil, fmt.Errorf("invalid control character in selective restore path %q", item)
		}
		s := strings.TrimSpace(item)
		for strings.HasPrefix(s, "./") {
			s = strings.TrimPrefix(s, "./")
		}
		s = strings.Trim(s, "/")
		if s == "" || s == "." {
			return nil, fmt.Errorf("selective restore path %q cannot refer to mount root (omit -p for full restore)", item)
		}
		parts := strings.Split(s, "/")
		cleanParts := make([]string, 0, len(parts))
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				return nil, fmt.Errorf("disallowed parent traversal in selective restore path %q", item)
			}
			cleanParts = append(cleanParts, part)
		}
		if len(cleanParts) == 0 {
			return nil, fmt.Errorf("selective restore path %q is empty", item)
		}
		cleaned = append(cleaned, strings.Join(cleanParts, "/"))
	}

	var out []string
	for _, rel := range cleaned {
		covered := false
		for _, existing := range out {
			if existing == rel || strings.HasPrefix(rel, existing+"/") {
				covered = true
				break
			}
		}
		if covered {
			continue
		}

		replaced := false
		next := make([]string, 0, len(out)+1)
		for _, existing := range out {
			if strings.HasPrefix(existing, rel+"/") {
				if !replaced {
					next = append(next, rel)
					replaced = true
				}
				continue
			}
			next = append(next, existing)
		}
		if !replaced {
			next = append(next, rel)
		}
		out = next
	}
	return out, nil
}

// SnapshotChainForTarget computes the chronological dump level chain (L0 -> ... -> target) for a snapshot.
func SnapshotChainForTarget(allMountSnapshots []SnapshotRecord, target SnapshotRecord) []SnapshotRecord {
	var candidates []SnapshotRecord
	for _, s := range allMountSnapshots {
		if s.Meta.MountSlug == target.Meta.MountSlug && !s.Meta.Timestamp.After(target.Meta.Timestamp) {
			candidates = append(candidates, s)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].Meta.Timestamp.Equal(candidates[j].Meta.Timestamp) {
			return candidates[i].Meta.Timestamp.Before(candidates[j].Meta.Timestamp)
		}
		return candidates[i].Meta.Level < candidates[j].Meta.Level
	})

	var revChain []SnapshotRecord
	needMaxLevel := target.Meta.Level + 1
	for i := len(candidates) - 1; i >= 0; i-- {
		c := candidates[i]
		if c.Meta.BaseName == target.Meta.BaseName {
			revChain = append(revChain, c)
			needMaxLevel = c.Meta.Level
			if needMaxLevel == 0 {
				break
			}
			continue
		}
		if c.Meta.Level < needMaxLevel {
			revChain = append(revChain, c)
			needMaxLevel = c.Meta.Level
			if needMaxLevel == 0 {
				break
			}
		}
	}

	for l, r := 0, len(revChain)-1; l < r; l, r = l+1, r-1 {
		revChain[l], revChain[r] = revChain[r], revChain[l]
	}
	return revChain
}

// PriorEpochChainsForTarget identifies prior L0 dump epochs strictly older than liveChain[0]
// (when liveChain begins with an L0 full baseline), returning each prior epoch's terminal
// L0..Lm chain (newest prior epoch first) paired with the subsequent L0 snapshot that superseded it.
func PriorEpochChainsForTarget(allMountSnapshots []SnapshotRecord, liveChain []SnapshotRecord) ([][]SnapshotRecord, []SnapshotRecord) {
	if len(liveChain) == 0 || liveChain[0].Meta.Level != 0 {
		return nil, nil
	}
	curL0 := liveChain[0]
	var older []SnapshotRecord
	for _, s := range allMountSnapshots {
		if s.Meta.MountSlug == curL0.Meta.MountSlug && s.Meta.Timestamp.Before(curL0.Meta.Timestamp) {
			older = append(older, s)
		}
	}
	if len(older) == 0 {
		return nil, nil
	}
	sort.Slice(older, func(i, j int) bool {
		if !older[i].Meta.Timestamp.Equal(older[j].Meta.Timestamp) {
			return older[i].Meta.Timestamp.Before(older[j].Meta.Timestamp)
		}
		return older[i].Meta.Level < older[j].Meta.Level
	})

	var l0Idxs []int
	for i, s := range older {
		if s.Meta.Level == 0 {
			l0Idxs = append(l0Idxs, i)
		}
	}
	if len(l0Idxs) == 0 {
		return nil, nil
	}

	var chains [][]SnapshotRecord
	var deletedBy []SnapshotRecord
	for eIdx := len(l0Idxs) - 1; eIdx >= 0; eIdx-- {
		start := l0Idxs[eIdx]
		end := len(older)
		supersededBy := curL0
		if eIdx+1 < len(l0Idxs) {
			end = l0Idxs[eIdx+1]
			supersededBy = older[end]
		}
		epochSlice := older[start:end]
		terminal := epochSlice[len(epochSlice)-1]
		chain := SnapshotChainForTarget(epochSlice, terminal)
		if len(chain) > 0 {
			chains = append(chains, chain)
			deletedBy = append(deletedBy, supersededBy)
		}
	}
	return chains, deletedBy
}

// parseRestoreTVLine parses BSD `/sbin/restore -t -v` and Linux e2fsprogs `restore -t -v` lines
// without clobbering spaces or tabs embedded inside filenames.
func parseRestoreTVLine(clean string) (recType string, ino uint64, rawPath string) {
	var rest string
	switch {
	case strings.HasPrefix(clean, "dir") && len(clean) > 3 && (clean[3] == ' ' || clean[3] == '\t'):
		recType = "dir"
		rest = clean[3:]
	case strings.HasPrefix(clean, "leaf") && len(clean) > 4 && (clean[4] == ' ' || clean[4] == '\t'):
		recType = "leaf"
		rest = clean[4:]
	case strings.HasPrefix(clean, "./"):
		return "leaf", 0, clean
	default:
		return "", 0, ""
	}

	rest = strings.TrimLeft(rest, " \t")
	digits := 0
	for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
		digits++
	}
	if digits == 0 {
		return "", 0, ""
	}
	parsedIno, err := strconv.ParseUint(rest[:digits], 10, 64)
	if err != nil {
		return "", 0, ""
	}
	afterIno := rest[digits:]
	if strings.HasPrefix(afterIno, "\t") {
		rawPath = afterIno[1:]
	} else if len(afterIno) > 0 && afterIno[0] == ' ' {
		rawPath = strings.TrimLeft(afterIno, " ")
	} else {
		return "", 0, ""
	}
	return recType, parsedIno, rawPath
}

func parseRestoreTVOutput(r io.Reader, mountPoint string, countAtomic *atomic.Int64) ([]CatalogEntry, error) {
	var entries []CatalogEntry
	seen := make(map[string]struct{})
	br := bufio.NewReaderSize(r, 128*1024)

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			recType, ino, rawPath := parseRestoreTVLine(clean)

			if rawPath != "" && rawPath != "." {
				rel := strings.TrimPrefix(rawPath, "./")
				rel = strings.TrimLeft(rel, "/")
				rel = strings.TrimRight(rel, "/")
				if rel != "" && rel != "." &&
					rel != ".zfs" &&
					!strings.HasPrefix(rel, ".zfs/") &&
					rel != ".snap" &&
					!strings.HasPrefix(rel, ".snap/") &&
					rel != ".kerr_snaps" &&
					!strings.HasPrefix(rel, ".kerr_snaps/") &&
					!strings.Contains(rel, "/.kerr_snaps/") &&
					!strings.HasPrefix(rel, ".kerr_stage_") &&
					!strings.HasPrefix(rel, ".kerr_btrfs_snap_") {
					if _, dup := seen[rel]; !dup {
						seen[rel] = struct{}{}
						ent := parseStatToCatalogEntry(mountPoint, rel, recType, ino)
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

func encodeCatalogZstd(entries []CatalogEntry) ([]byte, error) {
	var rawJSONL bytes.Buffer
	enc := json.NewEncoder(&rawJSONL)
	enc.SetEscapeHTML(false)
	for _, ent := range entries {
		if err := enc.Encode(ent); err != nil {
			return nil, fmt.Errorf("encode catalog entry %q: %w", ent.Path, err)
		}
	}
	if rawJSONL.Len() == 0 {
		rawJSONL.WriteByte('\n')
	}

	var compressed bytes.Buffer
	zw, err := zstd.NewWriter(&compressed, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	if err != nil {
		return nil, fmt.Errorf("create zstd catalog encoder: %w", err)
	}
	if _, err := zw.Write(rawJSONL.Bytes()); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("compress catalog: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finalize compressed catalog: %w", err)
	}
	return compressed.Bytes(), nil
}

func decodeCatalogZstd(compressed []byte) ([]CatalogEntry, error) {
	if len(compressed) == 0 {
		return nil, nil
	}
	zr, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("open zstd catalog reader: %w", err)
	}
	defer zr.Close()

	var entries []CatalogEntry
	br := bufio.NewReaderSize(zr, 128*1024)
	for {
		line, readErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var ent CatalogEntry
			if err := json.Unmarshal(trimmed, &ent); err != nil {
				return nil, fmt.Errorf("parse catalog JSONL record: %w", err)
			}
			entries = append(entries, ent)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read decompressed catalog: %w", readErr)
		}
	}
	return entries, nil
}

func countEntriesInZstd(compressed []byte) (int, error) {
	if len(compressed) == 0 {
		return 0, nil
	}
	zr, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return 0, err
	}
	defer zr.Close()

	count := 0
	br := bufio.NewReaderSize(zr, 64*1024)
	for {
		line, readErr := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			count++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return count, readErr
		}
	}
	return count, nil
}

func cleanMarkRelSlice(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := cleanCatalogRelPath(item)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// matchMarkedPathsInZstdCatalog streams a zstd-compressed JSONL catalog in O(1) memory,
// returning which cleanMarks match at least one catalog entry (`p == m` or `p` under `m/`).
func matchMarkedPathsInZstdCatalog(compressed []byte, cleanMarks []string) ([]bool, error) {
	matched := make([]bool, len(cleanMarks))
	if len(compressed) == 0 || len(cleanMarks) == 0 {
		return matched, nil
	}
	zr, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("open zstd catalog reader: %w", err)
	}
	defer zr.Close()

	remaining := len(cleanMarks)
	br := bufio.NewReaderSize(zr, 64*1024)
	var rec struct {
		Path string `json:"path"`
	}
	for remaining > 0 {
		line, readErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			rec.Path = ""
			if uErr := json.Unmarshal(trimmed, &rec); uErr != nil {
				return nil, fmt.Errorf("parse catalog JSONL record: %w", uErr)
			}
			p := cleanCatalogRelPath(rec.Path)
			if p != "" {
				for i, m := range cleanMarks {
					if !matched[i] && (p == m || strings.HasPrefix(p, m+"/")) {
						matched[i] = true
						remaining--
					}
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read decompressed catalog: %w", readErr)
		}
	}
	return matched, nil
}

func matchMarkedPathsInEntries(entries []CatalogEntry, cleanMarks []string) []bool {
	matched := make([]bool, len(cleanMarks))
	remaining := len(cleanMarks)
	for _, ent := range entries {
		if remaining == 0 {
			break
		}
		p := cleanCatalogRelPath(ent.Path)
		if p == "" {
			continue
		}
		for i, m := range cleanMarks {
			if !matched[i] && (p == m || strings.HasPrefix(p, m+"/")) {
				matched[i] = true
				remaining--
			}
		}
	}
	return matched
}

func effectiveArchiveCatalogKeys(originClient string, arch ArchiveMeta) (listKey, listHMAC string) {
	listKey = strings.TrimSpace(arch.ListKey)
	listHMAC = strings.TrimSpace(arch.ListHMAC)
	base := strings.TrimSpace(arch.BaseName)
	client := strings.TrimSpace(arch.Client)
	if client == "" {
		client = strings.TrimSpace(originClient)
	}
	if listKey == "" && base != "" && client != "" {
		listKey = client + "/" + base + "_list.zst.dat"
	}
	if listHMAC == "" && base != "" && client != "" {
		listHMAC = client + "/" + base + "_list.hmac"
	}
	return listKey, listHMAC
}

func isCatalogNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"nosuchkey",
		"not found",
		"no such file",
		"does not exist",
		"status 404",
		"http 404",
		"550 ",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// filterArchiveMarkedPaths intersects cleanMarks with arch's authenticated catalog in bounded memory.
func (e *Engine) filterArchiveMarkedPaths(
	ctx context.Context,
	store TargetStore,
	sslRT *SSLRuntime,
	km *KeyMaterial,
	originClient string,
	arch ArchiveMeta,
	markedPaths []string,
) (present []string, catalogVerified bool, err error) {
	cleanMarks := cleanMarkRelSlice(markedPaths)
	if len(cleanMarks) == 0 {
		return nil, false, nil
	}

	collectMatched := func(mask []bool) []string {
		out := make([]string, 0, len(cleanMarks))
		for i, ok := range mask {
			if ok {
				out = append(out, cleanMarks[i])
			}
		}
		return out
	}

	if idx, ok := e.cachedCatalogIndex(arch.BaseName); ok && idx != nil {
		mask := make([]bool, len(cleanMarks))
		idxOK := true
		for i, m := range cleanMarks {
			has, hErr := idx.HasPathOrDescendant(m)
			if hErr != nil {
				idxOK = false
				break
			}
			mask[i] = has
		}
		if idxOK {
			return collectMatched(mask), true, nil
		}
	}

	cfg := e.ConfigSnapshot()
	cleanOrigin := strings.TrimSpace(originClient)
	if cleanOrigin == "" {
		cleanOrigin = strings.TrimSpace(arch.Client)
	}
	if cleanOrigin == "" {
		cleanOrigin = cfg.EffectiveClient()
	}

	var localCachePath string
	if strings.TrimSpace(arch.BaseName) != "" && cleanOrigin != "" {
		localCachePath = filepath.Join(cfg.CatalogCacheDir(cleanOrigin), arch.BaseName+"_list.zst")
		if rawLocal, rErr := os.ReadFile(localCachePath); rErr == nil && len(rawLocal) > 0 {
			if mask, mErr := matchMarkedPathsInZstdCatalog(rawLocal, cleanMarks); mErr == nil {
				return collectMatched(mask), true, nil
			}
		}
	}

	listKey, listHMAC := effectiveArchiveCatalogKeys(cleanOrigin, arch)
	if store == nil || km == nil || listKey == "" || listHMAC == "" {
		return cleanMarks, false, nil
	}

	cipherCat, gErr := store.GetBytes(ctx, listKey, MaxCatalogBytes)
	if gErr != nil {
		if isCatalogNotFoundErr(gErr) {
			return cleanMarks, false, nil
		}
		return nil, false, fmt.Errorf("fetch catalog (%s) from target %d: %w", listKey, store.Slot(), gErr)
	}
	hmacRec, hErr := store.GetBytes(ctx, listHMAC, 4096)
	if hErr != nil {
		return nil, false, fmt.Errorf("fetch catalog HMAC (%s) from target %d: %w", listHMAC, store.Slot(), hErr)
	}
	if sslRT == nil {
		sslRT = BuiltinSSLRuntime()
	}
	compressedCat, vErr := VerifyAndDecryptZstdBytes(ctx, sslRT, km, listKey, cipherCat, hmacRec)
	if vErr != nil {
		return nil, false, vErr
	}
	mask, dErr := matchMarkedPathsInZstdCatalog(compressedCat, cleanMarks)
	if dErr != nil {
		return nil, false, dErr
	}
	if localCachePath != "" && hasLocalConfigAccess(cfg) {
		_ = writeAtomic0600(localCachePath, compressedCat)
	}
	return collectMatched(mask), true, nil
}

// ============================================================================
// LOW-RAM PAGED BINARY CATALOG INDEX (`KERRIDX1`)
// ============================================================================

type idxBlockMeta struct {
	fileOff   uint64
	byteLen   uint32
	parentOff uint32
	parentLen uint16
	nameOff   uint32
	nameLen   uint16
}

type indexedEntry struct {
	Parent       string
	Name         string
	Entry        CatalogEntry
	Flags        uint8
	SubtreeSize  int64
	SubtreeCount uint32
}

func (ie indexedEntry) IsDir() bool {
	return ie.Entry.Type == "d" || (ie.Flags&idxFlagHasChildren) != 0
}

func (ie indexedEntry) IsSynthetic() bool {
	return (ie.Flags & idxFlagSyntheticDir) != 0
}

// CatalogIndex holds a tiny (~40-270 KiB) pointer-free sparse block directory in RAM
// while serving O(log N) path lookups and contiguous single-directory listings via pread.
type CatalogIndex struct {
	idxPath         string
	tempFile        bool
	sourceZstSize   uint64
	sourceZstHash   uint64
	entryCount      uint64
	realEntryCount  uint64
	rootSubtreeSize int64
	rootSubtreeCnt  uint32
	blocks          []idxBlockMeta
	keyArena        []byte
}

// rawIdxBuildRec is a 64-byte pointer-free (`noscan`) build record used during one-time .zst -> .idx indexing.
type rawIdxBuildRec struct {
	pathOff    uint32
	pathLen    uint16
	splitPos   uint16
	linkOff    uint32
	linkLen    uint16
	typ        byte
	flags      uint8
	pad        uint32
	ino        uint64
	size       int64
	mtime      int64
	subtreeSz  int64
	mode       uint32
	uid        uint32
	gid        uint32
	subtreeCnt uint32
}

func hashZstdSampleBytes(b []byte) uint64 {
	h := fnv.New64a()
	const sample = 4096
	if len(b) <= sample*2 {
		_, _ = h.Write(b)
	} else {
		_, _ = h.Write(b[:sample])
		_, _ = h.Write(b[len(b)-sample:])
	}
	return h.Sum64()
}

func hashZstdSampleFile(path string) (uint64, uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	sz := st.Size()
	if sz < 0 {
		sz = 0
	}
	h := fnv.New64a()
	const sample = 4096
	if sz <= sample*2 {
		buf := make([]byte, sz)
		if _, err := io.ReadFull(f, buf); err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return 0, 0, err
		}
		_, _ = h.Write(buf)
	} else {
		head := make([]byte, sample)
		if _, err := io.ReadFull(io.NewSectionReader(f, 0, sample), head); err != nil {
			return 0, 0, err
		}
		tail := make([]byte, sample)
		if _, err := io.ReadFull(io.NewSectionReader(f, sz-sample, sample), tail); err != nil {
			return 0, 0, err
		}
		_, _ = h.Write(head)
		_, _ = h.Write(tail)
	}
	return uint64(sz), h.Sum64(), nil
}

func charFromEntryType(t string) byte {
	if len(t) > 0 {
		switch t[0] {
		case 'd', '-', 'l', 'c', 'b', 'p', 's':
			return t[0]
		}
	}
	return '-'
}

func stringFromTypeByte(b byte) string {
	switch b {
	case 'd':
		return "d"
	case 'l':
		return "l"
	case 'c':
		return "c"
	case 'b':
		return "b"
	case 'p':
		return "p"
	case 's':
		return "s"
	default:
		return "-"
	}
}

func buildCatalogIndexFromZstdReader(
	zstReader io.Reader,
	srcSize uint64,
	srcHash uint64,
	idxPath string,
	tempFile bool,
) (*CatalogIndex, error) {
	zr, err := zstd.NewReader(zstReader, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("open zstd catalog stream: %w", err)
	}
	defer zr.Close()

	var recs []rawIdxBuildRec
	var arena []byte
	br := bufio.NewReaderSize(zr, 128*1024)
	var realCount uint64

	for {
		line, readErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var ent CatalogEntry
			if uErr := json.Unmarshal(trimmed, &ent); uErr != nil {
				return nil, fmt.Errorf("parse catalog JSONL record: %w", uErr)
			}
			rel := cleanCatalogRelPath(ent.Path)
			if rel != "" {
				if len(rel) > 65530 || len(ent.LinkTarget) > 65530 {
					return nil, fmt.Errorf("catalog entry path/link exceeds 65530 bytes (%q)", rel[:64])
				}
				if uint64(len(arena))+uint64(len(rel))+uint64(len(ent.LinkTarget)) > 0xFFFFFF00 {
					return nil, errors.New("catalog string arena exceeds 4 GiB limit")
				}
				pOff := uint32(len(arena))
				arena = append(arena, rel...)
				var lOff uint32
				var lLen uint16
				if ent.LinkTarget != "" {
					lOff = uint32(len(arena))
					lLen = uint16(len(ent.LinkTarget))
					arena = append(arena, ent.LinkTarget...)
				}
				typ := charFromEntryType(ent.Type)
				var subSz int64
				var subCnt uint32
				if typ != 'd' {
					subSz = ent.Size
					subCnt = 1
				}
				recs = append(recs, rawIdxBuildRec{
					pathOff:    pOff,
					pathLen:    uint16(len(rel)),
					splitPos:   0xFFFF,
					linkOff:    lOff,
					linkLen:    lLen,
					typ:        typ,
					ino:        ent.Inode,
					size:       ent.Size,
					mtime:      ent.Mtime,
					subtreeSz:  subSz,
					mode:       ent.Mode,
					uid:        ent.UID,
					gid:        ent.GID,
					subtreeCnt: subCnt,
				})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read decompressed catalog: %w", readErr)
		}
	}

	recPath := func(r rawIdxBuildRec) []byte {
		return arena[r.pathOff : r.pathOff+uint32(r.pathLen)]
	}

	// Step A: Sort by full relPath and deduplicate real records (keeping last occurrence).
	if len(recs) > 1 {
		sort.SliceStable(recs, func(i, j int) bool {
			return bytes.Compare(recPath(recs[i]), recPath(recs[j])) < 0
		})
		w := 0
		for i := 0; i < len(recs); i++ {
			if w > 0 && bytes.Equal(recPath(recs[w-1]), recPath(recs[i])) {
				recs[w-1] = recs[i]
				continue
			}
			recs[w] = recs[i]
			w++
		}
		recs = recs[:w]
	}
	realCount = uint64(len(recs))

	// Step B: Synthesize missing ancestor directory records reusing sub-slices of arena (0 extra arena bytes).
	origLen := len(recs)
	var prevPath []byte
	for i := 0; i < origLen; i++ {
		p := recPath(recs[i])
		sub := p
		for {
			slash := bytes.LastIndexByte(sub, '/')
			if slash <= 0 {
				break
			}
			anc := p[:slash]
			if len(prevPath) >= len(anc) && bytes.Equal(prevPath[:len(anc)], anc) &&
				(len(prevPath) == len(anc) || prevPath[len(anc)] == '/') {
				break
			}
			recs = append(recs, rawIdxBuildRec{
				pathOff:  recs[i].pathOff,
				pathLen:  uint16(slash),
				splitPos: 0xFFFF,
				typ:      'd',
				flags:    idxFlagSyntheticDir,
				mode:     0755,
			})
			sub = anc
		}
		prevPath = p
	}

	// Step C: Deduplicate synthetic ancestors against real directory records (real beats synthetic).
	if len(recs) > origLen {
		sort.Slice(recs, func(i, j int) bool {
			cmp := bytes.Compare(recPath(recs[i]), recPath(recs[j]))
			if cmp != 0 {
				return cmp < 0
			}
			return (recs[i].flags & idxFlagSyntheticDir) < (recs[j].flags & idxFlagSyntheticDir)
		})
		w := 0
		for i := 0; i < len(recs); i++ {
			if w > 0 && bytes.Equal(recPath(recs[w-1]), recPath(recs[i])) {
				continue
			}
			recs[w] = recs[i]
			w++
		}
		recs = recs[:w]
	}

	// Step D: Compute splitPos and sort into canonical (ParentDir ASC, Name ASC) index order.
	for i := range recs {
		p := recPath(recs[i])
		if slash := bytes.LastIndexByte(p, '/'); slash >= 0 {
			recs[i].splitPos = uint16(slash)
		} else {
			recs[i].splitPos = 0xFFFF
		}
	}

	recParent := func(r rawIdxBuildRec) []byte {
		if r.splitPos == 0xFFFF {
			return nil
		}
		return arena[r.pathOff : r.pathOff+uint32(r.splitPos)]
	}
	recName := func(r rawIdxBuildRec) []byte {
		if r.splitPos == 0xFFFF {
			return arena[r.pathOff : r.pathOff+uint32(r.pathLen)]
		}
		return arena[r.pathOff+uint32(r.splitPos)+1 : r.pathOff+uint32(r.pathLen)]
	}
	cmpRecKey := func(a, b rawIdxBuildRec) int {
		if c := bytes.Compare(recParent(a), recParent(b)); c != 0 {
			return c
		}
		return bytes.Compare(recName(a), recName(b))
	}

	sort.Slice(recs, func(i, j int) bool {
		return cmpRecKey(recs[i], recs[j]) < 0
	})

	// Step E: Bottom-up contiguous-run SubtreeSize & SubtreeCount propagation.
	type parentRun struct {
		start int
		end   int
		depth int
	}
	var runs []parentRun
	maxDepth := 0
	for i := 0; i < len(recs); {
		p := recParent(recs[i])
		j := i + 1
		for j < len(recs) && bytes.Equal(recParent(recs[j]), p) {
			j++
		}
		d := 0
		if len(p) > 0 {
			d = 1 + bytes.Count(p, []byte{'/'})
		}
		if d > maxDepth {
			maxDepth = d
		}
		runs = append(runs, parentRun{start: i, end: j, depth: d})
		i = j
	}

	byDepth := make([][]parentRun, maxDepth+1)
	for _, r := range runs {
		byDepth[r.depth] = append(byDepth[r.depth], r)
	}

	findRecByPath := func(target []byte) int {
		var tParent, tName []byte
		if slash := bytes.LastIndexByte(target, '/'); slash >= 0 {
			tParent = target[:slash]
			tName = target[slash+1:]
		} else {
			tName = target
		}
		idx := sort.Search(len(recs), func(i int) bool {
			if c := bytes.Compare(recParent(recs[i]), tParent); c != 0 {
				return c >= 0
			}
			return bytes.Compare(recName(recs[i]), tName) >= 0
		})
		if idx < len(recs) && bytes.Equal(recParent(recs[idx]), tParent) && bytes.Equal(recName(recs[idx]), tName) {
			return idx
		}
		return -1
	}

	var rootSubtreeSz int64
	var rootSubtreeCnt uint32
	for d := maxDepth; d >= 0; d-- {
		for _, run := range byDepth[d] {
			var sumSz int64
			var sumCnt uint32
			for k := run.start; k < run.end; k++ {
				if recs[k].typ == 'd' || (recs[k].flags&idxFlagHasChildren) != 0 {
					sumSz += recs[k].subtreeSz
					sumCnt += recs[k].subtreeCnt
				} else {
					sumSz += recs[k].size
					sumCnt++
				}
			}
			if d == 0 {
				rootSubtreeSz = sumSz
				rootSubtreeCnt = sumCnt
				continue
			}
			pBytes := recParent(recs[run.start])
			if pIdx := findRecByPath(pBytes); pIdx >= 0 {
				recs[pIdx].flags |= idxFlagHasChildren
				recs[pIdx].subtreeSz = sumSz
				recs[pIdx].subtreeCnt = sumCnt
			}
		}
	}

	// Step F: Write atomic 0600 KERRIDX1 file and retain only the tiny sparse block table in RAM.
	dir := filepath.Dir(idxPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp.kerridx.*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	okWrite := false
	defer func() {
		if !okWrite {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return nil, err
	}

	bw := bufio.NewWriterSize(tmp, 128*1024)
	var hdrPlaceholder [catalogIdxHeaderBytes]byte
	if _, err := bw.Write(hdrPlaceholder[:]); err != nil {
		return nil, err
	}

	var blocks []idxBlockMeta
	var keyArena []byte
	var blockBuf bytes.Buffer
	var recHdr [52]byte
	curOffset := uint64(catalogIdxHeaderBytes)
	blockHasFirst := false
	var curMeta idxBlockMeta

	flushBlock := func() error {
		if blockBuf.Len() == 0 {
			return nil
		}
		curMeta.fileOff = curOffset
		curMeta.byteLen = uint32(blockBuf.Len())
		if _, wErr := bw.Write(blockBuf.Bytes()); wErr != nil {
			return wErr
		}
		curOffset += uint64(blockBuf.Len())
		blocks = append(blocks, curMeta)
		blockBuf.Reset()
		blockHasFirst = false
		return nil
	}

	for i := range recs {
		r := recs[i]
		pBytes := recParent(r)
		nBytes := recName(r)
		var lBytes []byte
		if r.linkLen > 0 {
			lBytes = arena[r.linkOff : r.linkOff+uint32(r.linkLen)]
		}
		recSize := 52 + len(pBytes) + len(nBytes) + len(lBytes)
		if blockBuf.Len() > 0 && blockBuf.Len()+recSize > catalogIdxTargetBlock {
			if err := flushBlock(); err != nil {
				return nil, err
			}
		}
		if !blockHasFirst {
			pOff := uint32(len(keyArena))
			keyArena = append(keyArena, pBytes...)
			nOff := uint32(len(keyArena))
			keyArena = append(keyArena, nBytes...)
			curMeta = idxBlockMeta{
				parentOff: pOff,
				parentLen: uint16(len(pBytes)),
				nameOff:   nOff,
				nameLen:   uint16(len(nBytes)),
			}
			blockHasFirst = true
		}

		binary.LittleEndian.PutUint16(recHdr[0:2], uint16(len(pBytes)))
		binary.LittleEndian.PutUint16(recHdr[2:4], uint16(len(nBytes)))
		binary.LittleEndian.PutUint16(recHdr[4:6], uint16(len(lBytes)))
		recHdr[6] = r.typ
		recHdr[7] = r.flags
		binary.LittleEndian.PutUint64(recHdr[8:16], r.ino)
		binary.LittleEndian.PutUint32(recHdr[16:20], r.mode)
		binary.LittleEndian.PutUint32(recHdr[20:24], r.uid)
		binary.LittleEndian.PutUint32(recHdr[24:28], r.gid)
		binary.LittleEndian.PutUint64(recHdr[28:36], uint64(r.size))
		binary.LittleEndian.PutUint64(recHdr[36:44], uint64(r.mtime))
		binary.LittleEndian.PutUint64(recHdr[44:52], uint64(r.subtreeSz))
		var cntBuf [4]byte
		binary.LittleEndian.PutUint32(cntBuf[:], r.subtreeCnt)

		_, _ = blockBuf.Write(recHdr[:])
		_, _ = blockBuf.Write(cntBuf[:])
		_, _ = blockBuf.Write(pBytes)
		_, _ = blockBuf.Write(nBytes)
		_, _ = blockBuf.Write(lBytes)
	}
	if err := flushBlock(); err != nil {
		return nil, err
	}

	blockTableOff := curOffset
	var tblEntryHdr [16]byte
	for _, bm := range blocks {
		pKey := keyArena[bm.parentOff : bm.parentOff+uint32(bm.parentLen)]
		nKey := keyArena[bm.nameOff : bm.nameOff+uint32(bm.nameLen)]
		binary.LittleEndian.PutUint64(tblEntryHdr[0:8], bm.fileOff)
		binary.LittleEndian.PutUint32(tblEntryHdr[8:12], bm.byteLen)
		binary.LittleEndian.PutUint16(tblEntryHdr[12:14], bm.parentLen)
		binary.LittleEndian.PutUint16(tblEntryHdr[14:16], bm.nameLen)
		if _, err := bw.Write(tblEntryHdr[:]); err != nil {
			return nil, err
		}
		if _, err := bw.Write(pKey); err != nil {
			return nil, err
		}
		if _, err := bw.Write(nKey); err != nil {
			return nil, err
		}
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}

	var hdr [catalogIdxHeaderBytes]byte
	copy(hdr[0:8], catalogIdxMagic)
	binary.LittleEndian.PutUint64(hdr[8:16], srcSize)
	binary.LittleEndian.PutUint64(hdr[16:24], srcHash)
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(len(recs)))
	binary.LittleEndian.PutUint64(hdr[32:40], realCount)
	binary.LittleEndian.PutUint64(hdr[40:48], uint64(rootSubtreeSz))
	binary.LittleEndian.PutUint64(hdr[48:56], blockTableOff)
	binary.LittleEndian.PutUint32(hdr[56:60], uint32(len(blocks)))
	binary.LittleEndian.PutUint32(hdr[60:64], rootSubtreeCnt)

	if _, err := tmp.WriteAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := renameOverwriting(tmpName, idxPath); err != nil {
		return nil, err
	}
	okWrite = true

	return &CatalogIndex{
		idxPath:         idxPath,
		tempFile:        tempFile,
		sourceZstSize:   srcSize,
		sourceZstHash:   srcHash,
		entryCount:      uint64(len(recs)),
		realEntryCount:  realCount,
		rootSubtreeSize: rootSubtreeSz,
		rootSubtreeCnt:  rootSubtreeCnt,
		blocks:          blocks,
		keyArena:        keyArena,
	}, nil
}

// BuildCatalogIndexFile builds a KERRIDX1 binary index from zstBytes or an on-disk zstPath.
func BuildCatalogIndexFile(zstBytes []byte, zstPath string, idxPath string, tempFile bool) (*CatalogIndex, error) {
	if len(zstBytes) > 0 {
		return buildCatalogIndexFromZstdReader(
			bytes.NewReader(zstBytes),
			uint64(len(zstBytes)),
			hashZstdSampleBytes(zstBytes),
			idxPath,
			tempFile,
		)
	}
	sz, h, err := hashZstdSampleFile(zstPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(zstPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return buildCatalogIndexFromZstdReader(f, sz, h, idxPath, tempFile)
}

// OpenCatalogIndexFile loads a KERRIDX1 sparse block table into RAM, validating it against zstPath when provided.
func OpenCatalogIndexFile(idxPath string, zstPath string) (*CatalogIndex, error) {
	f, err := os.Open(idxPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < catalogIdxHeaderBytes {
		return nil, errors.New("truncated catalog index header")
	}

	var hdr [catalogIdxHeaderBytes]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, err
	}
	if string(hdr[0:8]) != catalogIdxMagic {
		return nil, errors.New("invalid catalog index magic")
	}

	srcSize := binary.LittleEndian.Uint64(hdr[8:16])
	srcHash := binary.LittleEndian.Uint64(hdr[16:24])
	entryCnt := binary.LittleEndian.Uint64(hdr[24:32])
	realCnt := binary.LittleEndian.Uint64(hdr[32:40])
	rootSubSz := int64(binary.LittleEndian.Uint64(hdr[40:48]))
	tblOff := binary.LittleEndian.Uint64(hdr[48:56])
	blkCnt := binary.LittleEndian.Uint32(hdr[56:60])
	rootSubCnt := binary.LittleEndian.Uint32(hdr[60:64])

	if zstPath != "" {
		diskSz, diskHash, hErr := hashZstdSampleFile(zstPath)
		if hErr != nil || diskSz != srcSize || diskHash != srcHash {
			return nil, errors.New("catalog index out of sync with .zst source")
		}
	}
	if tblOff < catalogIdxHeaderBytes || tblOff > uint64(st.Size()) {
		return nil, errors.New("corrupt catalog index block table offset")
	}

	tblBytes := int64(st.Size()) - int64(tblOff)
	rawTbl := make([]byte, tblBytes)
	if tblBytes > 0 {
		if _, err := io.ReadFull(io.NewSectionReader(f, int64(tblOff), tblBytes), rawTbl); err != nil {
			return nil, err
		}
	}

	blocks := make([]idxBlockMeta, 0, blkCnt)
	var keyArena []byte
	pos := 0
	for b := uint32(0); b < blkCnt; b++ {
		if pos+16 > len(rawTbl) {
			return nil, errors.New("truncated catalog index block entry")
		}
		bOff := binary.LittleEndian.Uint64(rawTbl[pos : pos+8])
		bLen := binary.LittleEndian.Uint32(rawTbl[pos+8 : pos+12])
		pLen := binary.LittleEndian.Uint16(rawTbl[pos+12 : pos+14])
		nLen := binary.LittleEndian.Uint16(rawTbl[pos+14 : pos+16])
		pos += 16
		if pos+int(pLen)+int(nLen) > len(rawTbl) || bOff+uint64(bLen) > tblOff {
			return nil, errors.New("corrupt catalog index block bounds")
		}
		pArenaOff := uint32(len(keyArena))
		keyArena = append(keyArena, rawTbl[pos:pos+int(pLen)]...)
		pos += int(pLen)
		nArenaOff := uint32(len(keyArena))
		keyArena = append(keyArena, rawTbl[pos:pos+int(nLen)]...)
		pos += int(nLen)

		blocks = append(blocks, idxBlockMeta{
			fileOff:   bOff,
			byteLen:   bLen,
			parentOff: pArenaOff,
			parentLen: pLen,
			nameOff:   nArenaOff,
			nameLen:   nLen,
		})
	}

	return &CatalogIndex{
		idxPath:         idxPath,
		sourceZstSize:   srcSize,
		sourceZstHash:   srcHash,
		entryCount:      entryCnt,
		realEntryCount:  realCnt,
		rootSubtreeSize: rootSubSz,
		rootSubtreeCnt:  rootSubCnt,
		blocks:          blocks,
		keyArena:        keyArena,
	}, nil
}

// Close releases temporary index artifacts when CatalogCacheDir was read-only.
func (idx *CatalogIndex) Close() error {
	if idx == nil || !idx.tempFile || idx.idxPath == "" {
		return nil
	}
	err := os.Remove(idx.idxPath)
	idx.idxPath = ""
	return err
}

// EntryCount returns the count of real (non-synthetic) catalog entries in the archive.
func (idx *CatalogIndex) EntryCount() int {
	if idx == nil {
		return 0
	}
	return int(idx.realEntryCount)
}

// RootStats returns the precomputed aggregate file byte size and leaf item count for the archive.
func (idx *CatalogIndex) RootStats() (int64, uint32) {
	if idx == nil {
		return 0, 0
	}
	return idx.rootSubtreeSize, idx.rootSubtreeCnt
}

func (idx *CatalogIndex) compareBlockFirstKey(blockIdx int, parent, name string) int {
	bm := idx.blocks[blockIdx]
	bp := string(idx.keyArena[bm.parentOff : bm.parentOff+uint32(bm.parentLen)])
	bn := string(idx.keyArena[bm.nameOff : bm.nameOff+uint32(bm.nameLen)])
	return compareParentName(bp, bn, parent, name)
}

func decodeIdxRecordAt(buf []byte, pos int) (indexedEntry, int, error) {
	if pos+56 > len(buf) {
		return indexedEntry{}, 0, errors.New("truncated catalog index record header")
	}
	pLen := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
	nLen := int(binary.LittleEndian.Uint16(buf[pos+2 : pos+4]))
	lLen := int(binary.LittleEndian.Uint16(buf[pos+4 : pos+6]))
	typ := buf[pos+6]
	flags := buf[pos+7]
	ino := binary.LittleEndian.Uint64(buf[pos+8 : pos+16])
	mode := binary.LittleEndian.Uint32(buf[pos+16 : pos+20])
	uid := binary.LittleEndian.Uint32(buf[pos+20 : pos+24])
	gid := binary.LittleEndian.Uint32(buf[pos+24 : pos+28])
	size := int64(binary.LittleEndian.Uint64(buf[pos+28 : pos+36]))
	mtime := int64(binary.LittleEndian.Uint64(buf[pos+36 : pos+44]))
	subSz := int64(binary.LittleEndian.Uint64(buf[pos+44 : pos+52]))
	subCnt := binary.LittleEndian.Uint32(buf[pos+52 : pos+56])
	pos += 56

	if pos+pLen+nLen+lLen > len(buf) {
		return indexedEntry{}, 0, errors.New("truncated catalog index record payload")
	}
	parent := string(buf[pos : pos+pLen])
	pos += pLen
	name := string(buf[pos : pos+nLen])
	pos += nLen
	var link string
	if lLen > 0 {
		link = string(buf[pos : pos+lLen])
		pos += lLen
	}

	rel := joinParentAndName(parent, name)
	return indexedEntry{
		Parent: parent,
		Name:   name,
		Entry: CatalogEntry{
			Inode:      ino,
			Type:       stringFromTypeByte(typ),
			Mode:       mode,
			UID:        uid,
			GID:        gid,
			Size:       size,
			Mtime:      mtime,
			LinkTarget: link,
			Path:       rel,
		},
		Flags:        flags,
		SubtreeSize:  subSz,
		SubtreeCount: subCnt,
	}, pos, nil
}

func (idx *CatalogIndex) readBlockBytes(f *os.File, blockIdx int) ([]byte, error) {
	bm := idx.blocks[blockIdx]
	buf := make([]byte, bm.byteLen)
	if _, err := f.ReadAt(buf, int64(bm.fileOff)); err != nil {
		return nil, err
	}
	return buf, nil
}

// LookupPath performs an O(log B) single-block pread lookup for relPath.
func (idx *CatalogIndex) LookupPath(relPath string) (indexedEntry, bool, error) {
	if idx == nil || len(idx.blocks) == 0 {
		return indexedEntry{}, false, nil
	}
	rel := cleanCatalogRelPath(relPath)
	if rel == "" {
		return indexedEntry{}, false, nil
	}
	parent, name := splitParentAndName(rel)
	bIdx := sort.Search(len(idx.blocks), func(i int) bool {
		return idx.compareBlockFirstKey(i, parent, name) > 0
	}) - 1
	if bIdx < 0 {
		return indexedEntry{}, false, nil
	}

	f, err := os.Open(idx.idxPath)
	if err != nil {
		return indexedEntry{}, false, err
	}
	defer f.Close()

	buf, err := idx.readBlockBytes(f, bIdx)
	if err != nil {
		return indexedEntry{}, false, err
	}
	for pos := 0; pos < len(buf); {
		rec, nextPos, dErr := decodeIdxRecordAt(buf, pos)
		if dErr != nil {
			return indexedEntry{}, false, dErr
		}
		pos = nextPos
		cmp := compareParentName(rec.Parent, rec.Name, parent, name)
		if cmp == 0 {
			return rec, true, nil
		}
		if cmp > 0 {
			break
		}
	}
	return indexedEntry{}, false, nil
}

// ListDir reads the contiguous run of direct children under parentRelPath ("" = mount root).
func (idx *CatalogIndex) ListDir(parentRelPath string) ([]indexedEntry, error) {
	if idx == nil || len(idx.blocks) == 0 {
		return nil, nil
	}
	parent := cleanCatalogRelPath(parentRelPath)
	firstAfter := sort.Search(len(idx.blocks), func(i int) bool {
		return idx.compareBlockFirstKey(i, parent, "") >= 0
	})
	startBlock := max(0, firstAfter-1)

	f, err := os.Open(idx.idxPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []indexedEntry
	for b := startBlock; b < len(idx.blocks); b++ {
		bm := idx.blocks[b]
		bp := string(idx.keyArena[bm.parentOff : bm.parentOff+uint32(bm.parentLen)])
		if b > startBlock && bp > parent {
			break
		}
		buf, rErr := idx.readBlockBytes(f, b)
		if rErr != nil {
			return nil, rErr
		}
		for pos := 0; pos < len(buf); {
			rec, nextPos, dErr := decodeIdxRecordAt(buf, pos)
			if dErr != nil {
				return nil, dErr
			}
			pos = nextPos
			if rec.Parent < parent {
				continue
			}
			if rec.Parent > parent {
				return out, nil
			}
			out = append(out, rec)
		}
	}
	return out, nil
}

// HasPathOrDescendant reports in O(log B) whether relPath or any descendant under relPath/ exists in idx.
func (idx *CatalogIndex) HasPathOrDescendant(relPath string) (bool, error) {
	if idx == nil || len(idx.blocks) == 0 {
		return false, nil
	}
	rel := cleanCatalogRelPath(relPath)
	if rel == "" {
		return idx.entryCount > 0, nil
	}
	if _, ok, err := idx.LookupPath(rel); err != nil || ok {
		return ok, err
	}
	children, err := idx.ListDir(rel)
	return len(children) > 0, err
}

// ScanEntries streams every indexed record sequentially in bounded 64 KiB block memory until fn returns false.
func (idx *CatalogIndex) ScanEntries(includeSynthetic bool, fn func(rec indexedEntry) bool) error {
	if idx == nil || len(idx.blocks) == 0 {
		return nil
	}
	f, err := os.Open(idx.idxPath)
	if err != nil {
		return err
	}
	defer f.Close()

	for b := range idx.blocks {
		buf, rErr := idx.readBlockBytes(f, b)
		if rErr != nil {
			return rErr
		}
		for pos := 0; pos < len(buf); {
			rec, nextPos, dErr := decodeIdxRecordAt(buf, pos)
			if dErr != nil {
				return dErr
			}
			pos = nextPos
			if !includeSynthetic && rec.IsSynthetic() {
				continue
			}
			if !fn(rec) {
				return nil
			}
		}
	}
	return nil
}

// ReadAllEntries materializes all real CatalogEntry items from idx (used only for legacy slice callers).
func (idx *CatalogIndex) ReadAllEntries() ([]CatalogEntry, error) {
	if idx == nil {
		return nil, nil
	}
	out := make([]CatalogEntry, 0, idx.realEntryCount)
	err := idx.ScanEntries(false, func(rec indexedEntry) bool {
		out = append(out, rec.Entry)
		return true
	})
	return out, err
}

// ============================================================================
// ENGINE CATALOG CACHE, CHAIN MERGER, LAZY BROWSER TREE & RESTORE PLANNER
// ============================================================================

func (e *Engine) cachedCatalogIndex(baseName string) (*CatalogIndex, bool) {
	clean := strings.TrimSpace(baseName)
	if clean == "" {
		return nil, false
	}
	e.catMu.RLock()
	idx, ok := e.catalogIdx[clean]
	e.catMu.RUnlock()
	return idx, ok && idx != nil
}

func (e *Engine) storeCatalogIndex(baseName string, idx *CatalogIndex) {
	clean := strings.TrimSpace(baseName)
	if clean == "" || idx == nil {
		return
	}
	e.catMu.Lock()
	if prev, ok := e.catalogIdx[clean]; ok && prev != nil && prev != idx {
		_ = prev.Close()
	}
	e.catalogIdx[clean] = idx
	e.catMu.Unlock()
}

// CloseCatalogIndexes cleans up any temporary catalog index files and clears in-RAM sparse headers.
func (e *Engine) CloseCatalogIndexes() {
	e.catMu.Lock()
	for k, idx := range e.catalogIdx {
		if idx != nil {
			_ = idx.Close()
		}
		delete(e.catalogIdx, k)
	}
	e.catMu.Unlock()
}

// HasCachedCatalog reports whether a snapshot's catalog is already indexed in RAM or cached (.idx / .zst) on local disk.
func (e *Engine) HasCachedCatalog(client, baseName string) bool {
	if _, ok := e.cachedCatalogIndex(baseName); ok {
		return true
	}
	cleanBase := strings.TrimSpace(baseName)
	if cleanBase == "" {
		return false
	}
	cfg := e.ConfigSnapshot()
	dir := cfg.CatalogCacheDir(client)
	if st, err := os.Stat(filepath.Join(dir, cleanBase+"_list.idx")); err == nil && st.Size() >= catalogIdxHeaderBytes {
		return true
	}
	if st, err := os.Stat(filepath.Join(dir, cleanBase+"_list.zst")); err == nil && st.Size() > 0 {
		return true
	}
	return false
}

// HasLocalCatalogZstd reports whether the verified compressed catalog (.zst) already exists on local disk.
func (e *Engine) HasLocalCatalogZstd(client, baseName string) bool {
	cleanBase := strings.TrimSpace(baseName)
	if cleanBase == "" {
		return false
	}
	cfg := e.ConfigSnapshot()
	st, err := os.Stat(filepath.Join(cfg.CatalogCacheDir(client), cleanBase+"_list.zst"))
	return err == nil && st.Size() > 0
}

// HasIndexedCatalog reports whether a valid KERRIDX1 (.idx) sparse index is already open or ready on disk.
func (e *Engine) HasIndexedCatalog(meta ArchiveMeta) bool {
	_, ok := e.tryOpenLocalCatalogIndex(meta)
	return ok
}

// IndexCatalogZstdBytes writes/updates the local .zst + .idx cache (or falls back to a 0600 temp .idx)
// and registers the lightweight sparse block index on Engine.
func (e *Engine) IndexCatalogZstdBytes(meta ArchiveMeta, compressed []byte) (*CatalogIndex, error) {
	cfg := e.ConfigSnapshot()
	client := strings.TrimSpace(meta.Client)
	if client == "" {
		client = cfg.EffectiveClient()
	}
	base := strings.TrimSpace(meta.BaseName)

	if base != "" && hasLocalConfigAccess(cfg) {
		cacheDir := cfg.CatalogCacheDir(client)
		zstPath := filepath.Join(cacheDir, base+"_list.zst")
		idxPath := filepath.Join(cacheDir, base+"_list.idx")
		diskSz, diskHash, hErr := hashZstdSampleFile(zstPath)
		if hErr != nil || diskSz != uint64(len(compressed)) || diskHash != hashZstdSampleBytes(compressed) {
			_ = writeAtomic0600(zstPath, compressed)
		}
		if idx, oErr := OpenCatalogIndexFile(idxPath, zstPath); oErr == nil {
			e.storeCatalogIndex(base, idx)
			return idx, nil
		}
		if idx, bErr := BuildCatalogIndexFile(compressed, zstPath, idxPath, false); bErr == nil {
			e.storeCatalogIndex(base, idx)
			return idx, nil
		}
	}

	tmpF, err := os.CreateTemp("", "kerr-catidx-*.idx")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpF.Name()
	_ = tmpF.Close()
	idx, err := BuildCatalogIndexFile(compressed, "", tmpPath, true)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if base != "" {
		e.storeCatalogIndex(base, idx)
	}
	return idx, nil
}

// CacheCatalogEntries encodes entries into a compact on-disk/temp KERRIDX1 index without holding slice/map copies in RAM.
func (e *Engine) CacheCatalogEntries(baseName string, entries []CatalogEntry) {
	compressed, err := encodeCatalogZstd(entries)
	if err != nil {
		return
	}
	_, _ = e.IndexCatalogZstdBytes(ArchiveMeta{BaseName: baseName}, compressed)
}

// CachedCatalogEntries returns entries if baseName's catalog index is already open in this Engine session.
func (e *Engine) CachedCatalogEntries(baseName string) ([]CatalogEntry, bool) {
	idx, ok := e.cachedCatalogIndex(baseName)
	if !ok {
		return nil, false
	}
	entries, err := idx.ReadAllEntries()
	if err != nil {
		return nil, false
	}
	return entries, true
}

// LoadCatalogZstd fetches and HMAC-verifies the raw zstd-compressed catalog bytes for meta,
// reading from local 0600 cache when available or persisting to local cache upon download.
func (e *Engine) LoadCatalogZstd(ctx context.Context, meta ArchiveMeta, preferredSlot int) ([]byte, string, error) {
	cfg := e.ConfigSnapshot()
	client := strings.TrimSpace(meta.Client)
	if client == "" {
		client = cfg.EffectiveClient()
	}
	localCachePath := filepath.Join(cfg.CatalogCacheDir(client), meta.BaseName+"_list.zst")
	if rawLocal, err := os.ReadFile(localCachePath); err == nil && len(rawLocal) > 0 {
		return rawLocal, localCachePath, nil
	}

	sslRT, err := ResolveSSLRuntime(cfg)
	if err != nil {
		sslRT = BuiltinSSLRuntime()
	}
	km, err := e.EnsureKeyForClient(client, false)
	if err != nil {
		return nil, "", fmt.Errorf("load key for client %s: %w", client, err)
	}
	defer km.Wipe()

	stores, err := e.StoresForOrigin(ctx, client, 0, nil)
	if err != nil {
		return nil, "", err
	}
	if len(stores) == 0 {
		return nil, "", errors.New("no target stores available to load catalog")
	}

	listKey, listHMAC := effectiveArchiveCatalogKeys(client, meta)
	fetchFromStore := func(store TargetStore) ([]byte, bool, error) {
		cipherCat, gErr := store.GetBytes(ctx, listKey, MaxCatalogBytes)
		if gErr != nil {
			return nil, false, gErr
		}
		hmacRec, hErr := store.GetBytes(ctx, listHMAC, 4096)
		if hErr != nil {
			return nil, false, fmt.Errorf("fetch catalog HMAC (%s) from target %d: %w", listHMAC, store.Slot(), hErr)
		}
		compressedCat, vErr := VerifyAndDecryptZstdBytes(ctx, sslRT, km, listKey, cipherCat, hmacRec)
		if vErr != nil {
			return nil, true, vErr
		}
		if _, cErr := countEntriesInZstd(compressedCat); cErr != nil {
			return nil, true, fmt.Errorf("validate compressed catalog stream: %w", cErr)
		}
		if hasLocalConfigAccess(cfg) {
			_ = writeAtomic0600(localCachePath, compressedCat)
		}
		return compressedCat, false, nil
	}

	if len(stores) == 1 {
		raw, _, fErr := fetchFromStore(stores[0])
		return raw, localCachePath, fErr
	}

	var lastErr error
	remaining := stores
	if preferredSlot > 0 {
		var rest []TargetStore
		var prefStore TargetStore
		for _, st := range stores {
			if st.Slot() == preferredSlot && prefStore == nil {
				prefStore = st
			} else {
				rest = append(rest, st)
			}
		}
		if prefStore != nil {
			raw, fatal, fErr := fetchFromStore(prefStore)
			if fErr == nil || fatal {
				return raw, localCachePath, fErr
			}
			lastErr = fErr
			remaining = rest
		}
	}

	for _, r := range RankStoresByReadiness(ctx, remaining, client, 0) {
		if r.Rank == TargetRankUnreachable {
			if lastErr == nil && r.Err != nil {
				lastErr = r.Err
			}
			continue
		}
		raw, fatal, fErr := fetchFromStore(r.Store)
		if fErr == nil || fatal {
			return raw, localCachePath, fErr
		}
		lastErr = fErr
	}

	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", errors.New("no reachable target stores available to load catalog")
}

// EnsureCatalogIndex opens or builds the sparse KERRIDX1 binary index for meta without retaining entry slices in RAM.
func (e *Engine) EnsureCatalogIndex(ctx context.Context, meta ArchiveMeta, preferredSlot int) (*CatalogIndex, error) {
	if idx, ok := e.tryOpenLocalCatalogIndex(meta); ok {
		return idx, nil
	}

	cfg := e.ConfigSnapshot()
	client := strings.TrimSpace(meta.Client)
	if client == "" {
		client = cfg.EffectiveClient()
	}
	cacheDir := cfg.CatalogCacheDir(client)
	zstPath := filepath.Join(cacheDir, meta.BaseName+"_list.zst")
	idxPath := filepath.Join(cacheDir, meta.BaseName+"_list.idx")

	if st, err := os.Stat(zstPath); err == nil && st.Size() > 0 {
		if hasLocalConfigAccess(cfg) {
			if idx, bErr := BuildCatalogIndexFile(nil, zstPath, idxPath, false); bErr == nil {
				e.storeCatalogIndex(meta.BaseName, idx)
				return idx, nil
			}
		}
	}

	compressed, _, err := e.LoadCatalogZstd(ctx, meta, preferredSlot)
	if err != nil {
		return nil, err
	}
	return e.IndexCatalogZstdBytes(meta, compressed)
}

// tryOpenLocalCatalogIndex opens an already-built KERRIDX1 (.idx) sparse header in <1ms without
// performing network I/O or blocking the TUI thread on a .zst -> .idx build.
func (e *Engine) tryOpenLocalCatalogIndex(meta ArchiveMeta) (*CatalogIndex, bool) {
	if idx, ok := e.cachedCatalogIndex(meta.BaseName); ok {
		return idx, true
	}
	if strings.TrimSpace(meta.BaseName) == "" {
		return nil, false
	}
	cfg := e.ConfigSnapshot()
	client := strings.TrimSpace(meta.Client)
	if client == "" {
		client = cfg.EffectiveClient()
	}
	cacheDir := cfg.CatalogCacheDir(client)
	zstPath := filepath.Join(cacheDir, meta.BaseName+"_list.zst")
	idxPath := filepath.Join(cacheDir, meta.BaseName+"_list.idx")

	if st, err := os.Stat(idxPath); err == nil && st.Size() >= catalogIdxHeaderBytes {
		validateZst := ""
		if zSt, zErr := os.Stat(zstPath); zErr == nil && zSt.Size() > 0 {
			validateZst = zstPath
		}
		if idx, oErr := OpenCatalogIndexFile(idxPath, validateZst); oErr == nil {
			e.storeCatalogIndex(meta.BaseName, idx)
			return idx, true
		}
	}
	return nil, false
}

// LoadCatalog decodes and returns a snapshot's CatalogEntry slice without retaining duplicate maps in RAM.
func (e *Engine) LoadCatalog(ctx context.Context, meta ArchiveMeta, preferredSlot int) ([]CatalogEntry, error) {
	if idx, ok := e.cachedCatalogIndex(meta.BaseName); ok {
		return idx.ReadAllEntries()
	}
	compressed, _, err := e.LoadCatalogZstd(ctx, meta, preferredSlot)
	if err != nil {
		return nil, err
	}
	if _, idxErr := e.IndexCatalogZstdBytes(meta, compressed); idxErr != nil {
		return decodeCatalogZstd(compressed)
	}
	if idx, ok := e.cachedCatalogIndex(meta.BaseName); ok {
		return idx.ReadAllEntries()
	}
	return decodeCatalogZstd(compressed)
}

// FileVersionState classifies a relative path's lifecycle state at a specific capture date.
type FileVersionState int

const (
	VersionUnknown FileVersionState = iota
	VersionAbsent
	VersionInherited
	VersionBaseline
	VersionCreated
	VersionModified
	VersionDeleted
)

// FileVersionInfo summarizes a relative path's effective state across a mountpoint's dump timeline.
type FileVersionInfo struct {
	Snapshot      SnapshotRecord
	Entry         CatalogEntry
	Present       bool
	CatalogLoaded bool
	State         FileVersionState
	Inherited     bool
	DirectEvent   bool
	FirstDeleted  bool
	SourceArchive ArchiveMeta
	SubtreeSize   int64
}

func sameCatalogEntryMeta(a, b CatalogEntry) bool {
	return a.Type == b.Type &&
		a.Mode == b.Mode &&
		a.UID == b.UID &&
		a.GID == b.GID &&
		a.Size == b.Size &&
		a.Mtime == b.Mtime &&
		a.LinkTarget == b.LinkTarget
}

// FileHistory resolves per-snapshot version state for relPath across mountSnapshots using chain-aware
// O(log B) CatalogIndex lookups over already-indexed catalogs (zero network I/O and zero UI blocking).
func (e *Engine) FileHistory(mountSnapshots []SnapshotRecord, relPath string) []FileVersionInfo {
	rel := cleanCatalogRelPath(relPath)
	idxByBase := make(map[string]*CatalogIndex, len(mountSnapshots))
	for _, sn := range mountSnapshots {
		if idx, ok := e.tryOpenLocalCatalogIndex(sn.Meta); ok {
			idxByBase[sn.Meta.BaseName] = idx
		}
	}

	out := make([]FileVersionInfo, len(mountSnapshots))
	if rel == "" {
		for i, sn := range mountSnapshots {
			idx, ok := idxByBase[sn.Meta.BaseName]
			if !ok {
				out[i] = FileVersionInfo{Snapshot: sn, CatalogLoaded: false, State: VersionUnknown}
				continue
			}
			archSz, _ := idx.RootStats()
			st := VersionModified
			if sn.Meta.Level == 0 {
				st = VersionBaseline
			}
			out[i] = FileVersionInfo{
				Snapshot:      sn,
				Entry:         CatalogEntry{Type: "d", Mode: 0755, Size: archSz, Mtime: sn.Meta.Timestamp.Unix()},
				Present:       true,
				CatalogLoaded: true,
				State:         st,
				DirectEvent:   true,
				SourceArchive: sn.Meta,
				SubtreeSize:   archSz,
			}
		}
		return out
	}

	chainStartsWithL0 := make([]bool, len(mountSnapshots))
	for i, sn := range mountSnapshots {
		chain := SnapshotChainForTarget(mountSnapshots, sn)
		if len(chain) == 0 {
			chain = []SnapshotRecord{sn}
		}
		chainStartsWithL0[i] = (chain[0].Meta.Level == 0)

		var winningRec indexedEntry
		var winningSnap SnapshotRecord
		foundInChain := false
		directRealCapture := false
		allChainLoaded := true

		for _, cs := range chain {
			cIdx, cOK := idxByBase[cs.Meta.BaseName]
			if !cOK {
				allChainLoaded = false
				continue
			}
			rec, present, lErr := cIdx.LookupPath(rel)
			if lErr != nil || !present {
				continue
			}
			if !foundInChain || !rec.IsSynthetic() || winningRec.IsSynthetic() {
				ent := rec.Entry
				if rec.IsSynthetic() && foundInChain && !winningRec.IsSynthetic() {
					ent = winningRec.Entry
				}
				subSz := rec.SubtreeSize
				if foundInChain && winningRec.SubtreeSize > subSz {
					subSz = winningRec.SubtreeSize
				}
				winningRec = rec
				winningRec.Entry = ent
				winningRec.SubtreeSize = subSz
				winningSnap = cs
				foundInChain = true
			} else if rec.IsSynthetic() && foundInChain {
				if rec.SubtreeSize > winningRec.SubtreeSize {
					winningRec.SubtreeSize = rec.SubtreeSize
				}
			}
			if cs.Meta.BaseName == sn.Meta.BaseName && !rec.IsSynthetic() {
				directRealCapture = true
			}
		}

		if !foundInChain {
			if !allChainLoaded {
				out[i] = FileVersionInfo{Snapshot: sn, CatalogLoaded: false, State: VersionUnknown}
			} else {
				out[i] = FileVersionInfo{Snapshot: sn, CatalogLoaded: true, Present: false, State: VersionAbsent}
			}
			continue
		}

		st := VersionInherited
		if directRealCapture {
			st = VersionModified
		}
		ent := winningRec.Entry
		if winningRec.IsDir() {
			ent.Type = "d"
		}
		out[i] = FileVersionInfo{
			Snapshot:      sn,
			Entry:         ent,
			Present:       true,
			CatalogLoaded: true,
			State:         st,
			Inherited:     !directRealCapture,
			DirectEvent:   directRealCapture,
			SourceArchive: winningSnap.Meta,
			SubtreeSize:   winningRec.SubtreeSize,
		}
	}

	// Walk oldest -> newest to classify BASELINE L0 vs ADDED vs MODIFIED vs DELETED accurately.
	seenEver := false
	currentlyAlive := false
	seenVerifiedAbsent := false
	var lastAliveEntry CatalogEntry
	hasLastAlive := false

	for i := len(out) - 1; i >= 0; i-- {
		if !out[i].CatalogLoaded {
			continue
		}
		if out[i].Present {
			if !out[i].Inherited {
				if !currentlyAlive {
					if seenVerifiedAbsent {
						out[i].State = VersionCreated
					} else if out[i].Snapshot.Meta.Level == 0 {
						out[i].State = VersionBaseline
					} else {
						out[i].State = VersionModified
					}
				} else if out[i].Snapshot.Meta.Level == 0 && hasLastAlive && sameCatalogEntryMeta(out[i].Entry, lastAliveEntry) {
					out[i].State = VersionBaseline
				} else {
					out[i].State = VersionModified
				}
			}
			seenEver = true
			currentlyAlive = true
			lastAliveEntry = out[i].Entry
			hasLastAlive = true
		} else {
			if chainStartsWithL0[i] {
				seenVerifiedAbsent = true
			}
			if seenEver {
				out[i].State = VersionDeleted
				if currentlyAlive {
					out[i].FirstDeleted = true
					out[i].DirectEvent = true
					currentlyAlive = false
				}
			} else {
				out[i].State = VersionAbsent
			}
		}
	}
	return out
}

const DefaultUnifiedCaptureWindow = 2 * time.Hour

// BrowserNode represents a single lazily-materialized row inside the Unified Point-in-Time Snapshot Browser.
type BrowserNode struct {
	Name           string
	RelPath        string
	MountPoint     string
	IsMountRoot    bool
	Entry          CatalogEntry
	IsDir          bool
	Expanded       bool
	ChildrenLoaded bool
	Marked         bool
	PartialMark    bool
	Deleted        bool
	Synthetic      bool
	SourceSnap     SnapshotRecord
	DeletedBySnap  *SnapshotRecord
	Level          int
	Parent         *BrowserNode
	Children       []*BrowserNode
	SubtreeSize    int64
	SubtreeCount   uint32
}

// SourceBadge returns a compact provenance label ("L0", "+L1", "DEL") for View 1 rows.
func (n *BrowserNode) SourceBadge() string {
	if n == nil {
		return ""
	}
	if n.Deleted {
		return "DEL"
	}
	if n.RelPath == "" {
		return fmt.Sprintf("L%d", n.SourceSnap.Meta.Level)
	}
	if n.SourceSnap.Meta.Level == 0 {
		return "L0"
	}
	return fmt.Sprintf("+L%d", n.SourceSnap.Meta.Level)
}

func canonicalMountPoint(mp string) string {
	s := strings.TrimSpace(mp)
	if s == "" || s == "." {
		return "/"
	}
	clean := filepath.ToSlash(filepath.Clean(s))
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	if clean != "/" {
		clean = strings.TrimRight(clean, "/")
	}
	if clean == "" {
		return "/"
	}
	return clean
}

func mountPointToVFSPrefix(mp string) string {
	clean := canonicalMountPoint(mp)
	if clean == "/" {
		return ""
	}
	return strings.TrimPrefix(clean, "/")
}

func vfsMountDepth(mp string) int {
	pfx := mountPointToVFSPrefix(mp)
	if pfx == "" {
		return 0
	}
	return 1 + strings.Count(pfx, "/")
}

func vfsPathHasPrefix(vfsPath, prefix string) bool {
	if prefix == "" {
		return true
	}
	return vfsPath == prefix || strings.HasPrefix(vfsPath, prefix+"/")
}

func trimVFSPrefix(vfsPath, prefix string) (string, bool) {
	clean := cleanCatalogRelPath(vfsPath)
	if prefix == "" {
		return clean, true
	}
	if clean == prefix {
		return "", true
	}
	if strings.HasPrefix(clean, prefix+"/") {
		return clean[len(prefix)+1:], true
	}
	return "", false
}

func joinVFSPrefix(prefix, mountRel string) string {
	cleanRel := cleanCatalogRelPath(mountRel)
	if prefix == "" {
		return cleanRel
	}
	if cleanRel == "" {
		return prefix
	}
	return prefix + "/" + cleanRel
}

func snapshotMountKey(sn SnapshotRecord) string {
	if strings.TrimSpace(sn.Meta.MountGuess) != "" {
		return canonicalMountPoint(sn.Meta.MountGuess)
	}
	if strings.TrimSpace(sn.Meta.MountSlug) != "" {
		if sn.Meta.MountSlug == "_" {
			return "/"
		}
		return canonicalMountPoint(strings.ReplaceAll(sn.Meta.MountSlug, "_", "/"))
	}
	return "/"
}

// PointInTimeMountSet holds the open CatalogIndex handles for one mounted filesystem's L0..Lk chain
// (plus optional prior L0 epoch chains) grafted at VFSPrefix inside a Unified Host VFS.
type PointInTimeMountSet struct {
	MountPoint     string
	VFSPrefix      string
	Target         SnapshotRecord
	LiveChain      []SnapshotRecord
	LiveIndexes    []*CatalogIndex
	PriorChains    [][]SnapshotRecord
	PriorIndexes   [][]*CatalogIndex
	PriorDeletedBy []SnapshotRecord
}

// UnifiedCapturePoint represents a coalesced host-wide capture cutoff across staggered mount dumps.
type UnifiedCapturePoint struct {
	Cutoff        time.Time
	EarliestBatch time.Time
	Primary       SnapshotRecord
	BatchSnaps    []SnapshotRecord
	ActiveTargets []SnapshotRecord
}

// BuildUnifiedCapturePoints coalesces staggered non-repeating mount dumps within window (default 2h)
// into unified host capture dates (newest-first), while keeping repeated dumps of the same mount separate
// and carrying unchanged mounts forward at their latest <= Cutoff snapshot in ActiveTargets.
func BuildUnifiedCapturePoints(allSnapshots []SnapshotRecord, window time.Duration) []UnifiedCapturePoint {
	if len(allSnapshots) == 0 {
		return nil
	}
	if window <= 0 {
		window = DefaultUnifiedCaptureWindow
	}

	sorted := append([]SnapshotRecord(nil), allSnapshots...)
	sort.Slice(sorted, func(i, j int) bool {
		ti, tj := sorted[i].Meta.Timestamp, sorted[j].Meta.Timestamp
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		mi, mj := snapshotMountKey(sorted[i]), snapshotMountKey(sorted[j])
		di, dj := vfsMountDepth(mi), vfsMountDepth(mj)
		if di != dj {
			return di < dj
		}
		if mi != mj {
			return mi < mj
		}
		if sorted[i].Meta.Level != sorted[j].Meta.Level {
			return sorted[i].Meta.Level > sorted[j].Meta.Level
		}
		return sorted[i].Meta.BaseName > sorted[j].Meta.BaseName
	})

	var points []UnifiedCapturePoint
	for i := 0; i < len(sorted); {
		lead := sorted[i]
		cutoff := lead.Meta.Timestamp
		earliest := cutoff
		batch := []SnapshotRecord{lead}
		seenMounts := map[string]bool{snapshotMountKey(lead): true}

		j := i + 1
		for j < len(sorted) {
			cand := sorted[j]
			mKey := snapshotMountKey(cand)
			if seenMounts[mKey] {
				break
			}
			if cutoff.Sub(cand.Meta.Timestamp) > window {
				break
			}
			seenMounts[mKey] = true
			batch = append(batch, cand)
			if cand.Meta.Timestamp.Before(earliest) {
				earliest = cand.Meta.Timestamp
			}
			j++
		}
		i = j

		// Resolve every mount active at <= cutoff (picking each mount's newest snapshot <= cutoff).
		activeByMount := make(map[string]SnapshotRecord)
		for _, cand := range sorted {
			if cand.Meta.Timestamp.After(cutoff) {
				continue
			}
			mKey := snapshotMountKey(cand)
			if existing, ok := activeByMount[mKey]; !ok {
				activeByMount[mKey] = cand
			} else if !existing.HasAuthenticatedCatalog() && cand.HasAuthenticatedCatalog() &&
				existing.Meta.Timestamp.Equal(cand.Meta.Timestamp) {
				activeByMount[mKey] = cand
			}
		}

		active := make([]SnapshotRecord, 0, len(activeByMount))
		for _, rec := range activeByMount {
			active = append(active, rec)
		}
		sort.Slice(active, func(a, b int) bool {
			ma, mb := snapshotMountKey(active[a]), snapshotMountKey(active[b])
			da, db := vfsMountDepth(ma), vfsMountDepth(mb)
			if da != db {
				return da < db
			}
			return ma < mb
		})

		points = append(points, UnifiedCapturePoint{
			Cutoff:        cutoff,
			EarliestBatch: earliest,
			Primary:       lead,
			BatchSnaps:    batch,
			ActiveTargets: active,
		})
	}
	return points
}

// PointInTimeSnapshotSet bundles the open CatalogIndex handles for either a single mountpoint's L0..Lk chain
// or a multi-mount Unified Host VFS grafting all active mounts into "/".
type PointInTimeSnapshotSet struct {
	MountPoint     string
	UnifiedVFS     bool
	Target         SnapshotRecord
	LiveChain      []SnapshotRecord
	LiveIndexes    []*CatalogIndex
	PriorChains    [][]SnapshotRecord
	PriorIndexes   [][]*CatalogIndex
	PriorDeletedBy []SnapshotRecord
	Mounts         []PointInTimeMountSet
}

func (s *PointInTimeSnapshotSet) effectiveMounts() []PointInTimeMountSet {
	if s == nil {
		return nil
	}
	if len(s.Mounts) == 0 {
		mp := canonicalMountPoint(s.MountPoint)
		if strings.TrimSpace(s.MountPoint) == "" && strings.TrimSpace(s.Target.Meta.MountGuess) != "" {
			mp = canonicalMountPoint(s.Target.Meta.MountGuess)
		}
		pfx := ""
		if s.UnifiedVFS {
			pfx = mountPointToVFSPrefix(mp)
		}
		liveChain := s.LiveChain
		if len(liveChain) == 0 && s.Target.Meta.BaseName != "" {
			liveChain = []SnapshotRecord{s.Target}
		}
		return []PointInTimeMountSet{{
			MountPoint:     mp,
			VFSPrefix:      pfx,
			Target:         s.Target,
			LiveChain:      liveChain,
			LiveIndexes:    s.LiveIndexes,
			PriorChains:    s.PriorChains,
			PriorIndexes:   s.PriorIndexes,
			PriorDeletedBy: s.PriorDeletedBy,
		}}
	}

	multi := s.UnifiedVFS || len(s.Mounts) > 1
	out := make([]PointInTimeMountSet, len(s.Mounts))
	for i, m := range s.Mounts {
		cp := m
		mp := strings.TrimSpace(cp.MountPoint)
		if mp == "" && strings.TrimSpace(cp.VFSPrefix) != "" {
			mp = "/" + cleanCatalogRelPath(cp.VFSPrefix)
		}
		if mp == "" && strings.TrimSpace(cp.Target.Meta.MountGuess) != "" {
			mp = cp.Target.Meta.MountGuess
		}
		cp.MountPoint = canonicalMountPoint(mp)
		if multi {
			cp.VFSPrefix = mountPointToVFSPrefix(cp.MountPoint)
		} else {
			cp.VFSPrefix = cleanCatalogRelPath(cp.VFSPrefix)
		}
		if len(cp.LiveChain) == 0 && cp.Target.Meta.BaseName != "" {
			cp.LiveChain = []SnapshotRecord{cp.Target}
		}
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := vfsMountDepth(out[i].MountPoint), vfsMountDepth(out[j].MountPoint)
		if di != dj {
			return di < dj
		}
		return out[i].MountPoint < out[j].MountPoint
	})
	return out
}

// IsMultiMount reports whether this snapshot set operates in Unified Host VFS mode or spans >1 mount.
func (s *PointInTimeSnapshotSet) IsMultiMount() bool {
	return s != nil && (s.UnifiedVFS || len(s.Mounts) > 1)
}

// MountSets returns the normalized, depth-sorted mount sets active in this snapshot set.
func (s *PointInTimeSnapshotSet) MountSets() []PointInTimeMountSet {
	return s.effectiveMounts()
}

// ActiveMountCount returns the count of active mounts grafted into this snapshot set.
func (s *PointInTimeSnapshotSet) ActiveMountCount() int {
	return len(s.effectiveMounts())
}

// AllLiveSnapshots returns all deduplicated live-chain SnapshotRecords across active mounts.
func (s *PointInTimeSnapshotSet) AllLiveSnapshots() []SnapshotRecord {
	mounts := s.effectiveMounts()
	seen := make(map[string]bool)
	var out []SnapshotRecord
	for _, m := range mounts {
		chain := m.LiveChain
		if len(chain) == 0 && m.Target.Meta.BaseName != "" {
			chain = []SnapshotRecord{m.Target}
		}
		for _, sn := range chain {
			if sn.Meta.BaseName == "" || seen[sn.Meta.BaseName] {
				continue
			}
			seen[sn.Meta.BaseName] = true
			out = append(out, sn)
		}
	}
	return out
}

// ResolveVFSPath maps a browser VFS relative path onto its longest-prefix owning mount and mount-relative path.
func (s *PointInTimeSnapshotSet) ResolveVFSPath(vfsRelPath string) (PointInTimeMountSet, string, bool) {
	mounts := s.effectiveMounts()
	if len(mounts) == 0 {
		return PointInTimeMountSet{}, "", false
	}
	clean := cleanCatalogRelPath(vfsRelPath)
	bestIdx := -1
	bestLen := -1
	for i, m := range mounts {
		if vfsPathHasPrefix(clean, m.VFSPrefix) {
			l := len(m.VFSPrefix)
			if l > bestLen {
				bestLen = l
				bestIdx = i
			}
		}
	}
	if bestIdx < 0 {
		return PointInTimeMountSet{}, "", false
	}
	chosen := mounts[bestIdx]
	rel, _ := trimVFSPrefix(clean, chosen.VFSPrefix)
	return chosen, rel, true
}

type rollupDelta struct {
	size  int64
	count int64
}

type mountRuntimeState struct {
	PointInTimeMountSet
	baseIdxPos     int
	baseIdx        *CatalogIndex
	baseRootSz     int64
	baseRootCnt    int64
	shadowRootsRel []string
	dirDeltas      map[string]rollupDelta
	shadowDeltas   map[string]rollupDelta
	ownRootDelta   rollupDelta
	ownShadowRoot  rollupDelta
	ownTotalSz     int64
	ownTotalCnt    int64
}

func (m *mountRuntimeState) isShadowedMountRel(mountRel string) bool {
	clean := cleanCatalogRelPath(mountRel)
	if clean == "" {
		return false
	}
	for _, sr := range m.shadowRootsRel {
		if clean == sr || strings.HasPrefix(clean, sr+"/") {
			return true
		}
	}
	return false
}

func (m *mountRuntimeState) ownDirStats(mountDirRel string, baseSz int64, baseCnt int64, haveBase bool) (int64, int64) {
	clean := cleanCatalogRelPath(mountDirRel)
	if clean == "" {
		return max(0, m.ownTotalSz), max(0, m.ownTotalCnt)
	}
	if !haveBase && m.baseIdx != nil {
		if rec, ok, err := m.baseIdx.LookupPath(clean); err == nil && ok {
			if rec.IsDir() {
				baseSz = rec.SubtreeSize
				baseCnt = int64(rec.SubtreeCount)
			} else {
				baseSz = rec.Entry.Size
				baseCnt = 1
			}
		}
	}
	dd := m.dirDeltas[clean]
	sd := m.shadowDeltas[clean]
	sz := max(0, baseSz+dd.size-sd.size)
	cnt := max(0, baseCnt+dd.count-sd.count)
	return sz, cnt
}

// UnifiedBrowserTree lazily synthesizes directories on demand across single-mount or multi-mount PointInTimeSnapshotSets.
type UnifiedBrowserTree struct {
	Set             *PointInTimeSnapshotSet
	ShowDeleted     bool
	Root            *BrowserNode
	mounts          []mountRuntimeState
	lastFilter      string
	lastFilterValid bool
	filteredNodes   []*BrowserNode
}

func addAncestorDelta(dst map[string]rollupDelta, relPath string, dSz, dCnt int64) {
	cur := cleanCatalogRelPath(relPath)
	for {
		slash := strings.LastIndexByte(cur, '/')
		if slash <= 0 {
			break
		}
		anc := cur[:slash]
		prev := dst[anc]
		prev.size += dSz
		prev.count += dCnt
		dst[anc] = prev
		cur = anc
	}
}

func addSelfAndAncestorDelta(dst map[string]rollupDelta, relPath string, dSz, dCnt int64) {
	clean := cleanCatalogRelPath(relPath)
	if clean == "" {
		return
	}
	prev := dst[clean]
	prev.size += dSz
	prev.count += dCnt
	dst[clean] = prev
	addAncestorDelta(dst, clean, dSz, dCnt)
}

func (t *UnifiedBrowserTree) initMountRuntime() {
	norm := t.Set.effectiveMounts()
	t.mounts = make([]mountRuntimeState, len(norm))
	for i, m := range norm {
		st := mountRuntimeState{
			PointInTimeMountSet: m,
			baseIdxPos:          -1,
			dirDeltas:           make(map[string]rollupDelta),
			shadowDeltas:        make(map[string]rollupDelta),
		}
		for idxPos, cIdx := range m.LiveIndexes {
			if cIdx != nil {
				st.baseIdxPos = idxPos
				st.baseIdx = cIdx
				sz, cnt := cIdx.RootStats()
				st.baseRootSz = sz
				st.baseRootCnt = int64(cnt)
				break
			}
		}
		t.mounts[i] = st
	}

	// 1. Identify minimal shadowed child-mount roots inside each ancestor mount and compute L0 shadow subtractions.
	for i := range t.mounts {
		m := &t.mounts[i]
		var rawShadow []string
		for j := range t.mounts {
			if i == j {
				continue
			}
			cm := &t.mounts[j]
			if cm.VFSPrefix != "" && vfsPathHasPrefix(cm.VFSPrefix, m.VFSPrefix) && cm.VFSPrefix != m.VFSPrefix {
				if relInM, ok := trimVFSPrefix(cm.VFSPrefix, m.VFSPrefix); ok && relInM != "" {
					rawShadow = append(rawShadow, relInM)
				}
			}
		}
		sort.Strings(rawShadow)
		var minimal []string
		for _, cand := range rawShadow {
			covered := false
			for _, ex := range minimal {
				if cand == ex || strings.HasPrefix(cand, ex+"/") {
					covered = true
					break
				}
			}
			if !covered {
				minimal = append(minimal, cand)
			}
		}
		m.shadowRootsRel = minimal

		if m.baseIdx != nil {
			for _, sRel := range minimal {
				if rec, ok, err := m.baseIdx.LookupPath(sRel); err == nil && ok {
					sSz := rec.Entry.Size
					sCnt := int64(1)
					if rec.IsDir() {
						sSz = rec.SubtreeSize
						sCnt = int64(rec.SubtreeCount)
					}
					m.ownShadowRoot.size += sSz
					m.ownShadowRoot.count += sCnt
					addSelfAndAncestorDelta(m.shadowDeltas, sRel, sSz, sCnt)
				}
			}
		}

		// 2. Scan only incremental layers (baseIdxPos+1 .. end) to compute exact net file/size deltas without scanning L0.
		if m.baseIdxPos >= 0 && m.baseIdxPos+1 < len(m.LiveIndexes) {
			incWinners := make(map[string]indexedEntry)
			for k := m.baseIdxPos + 1; k < len(m.LiveIndexes); k++ {
				cIdx := m.LiveIndexes[k]
				if cIdx == nil {
					continue
				}
				_ = cIdx.ScanEntries(false, func(rec indexedEntry) bool {
					if m.isShadowedMountRel(rec.Entry.Path) {
						return true
					}
					incWinners[rec.Entry.Path] = rec
					return true
				})
			}
			for relPath, winRec := range incWinners {
				var prevSz, prevCnt int64
				if m.baseIdx != nil {
					if bRec, ok, err := m.baseIdx.LookupPath(relPath); err == nil && ok && !bRec.IsDir() {
						prevSz = bRec.Entry.Size
						prevCnt = 1
					}
				}
				var newSz, newCnt int64
				if !winRec.IsDir() {
					newSz = winRec.Entry.Size
					newCnt = 1
				}
				dSz := newSz - prevSz
				dCnt := newCnt - prevCnt
				if dSz != 0 || dCnt != 0 {
					m.ownRootDelta.size += dSz
					m.ownRootDelta.count += dCnt
					addAncestorDelta(m.dirDeltas, relPath, dSz, dCnt)
				}
			}
		}

		m.ownTotalSz = max(0, m.baseRootSz+m.ownRootDelta.size-m.ownShadowRoot.size)
		m.ownTotalCnt = max(0, m.baseRootCnt+m.ownRootDelta.count-m.ownShadowRoot.count)
	}
}

func (t *UnifiedBrowserTree) owningMountIdx(vfsRel string) int {
	clean := cleanCatalogRelPath(vfsRel)
	bestIdx := -1
	bestLen := -1
	for i := range t.mounts {
		pfx := t.mounts[i].VFSPrefix
		if vfsPathHasPrefix(clean, pfx) {
			if len(pfx) > bestLen {
				bestLen = len(pfx)
				bestIdx = i
			}
		}
	}
	return bestIdx
}

func (t *UnifiedBrowserTree) vfsSubtreeStats(vfsDirRel string) (int64, uint32) {
	clean := cleanCatalogRelPath(vfsDirRel)
	var totalSz int64
	var totalCnt int64

	ownerIdx := t.owningMountIdx(clean)
	if ownerIdx >= 0 {
		m := &t.mounts[ownerIdx]
		if mntRel, ok := trimVFSPrefix(clean, m.VFSPrefix); ok {
			sz, cnt := m.ownDirStats(mntRel, 0, 0, false)
			totalSz += sz
			totalCnt += cnt
		}
	}
	for i := range t.mounts {
		if i == ownerIdx {
			continue
		}
		cm := &t.mounts[i]
		if clean == "" || (cm.VFSPrefix != clean && strings.HasPrefix(cm.VFSPrefix, clean+"/")) {
			totalSz += cm.ownTotalSz
			totalCnt += cm.ownTotalCnt
		}
	}
	if totalCnt < 0 {
		totalCnt = 0
	}
	return totalSz, uint32(totalCnt)
}

func (t *UnifiedBrowserTree) liveChildDirStats(ownerIdx int, mountChildRel string, baseSz int64, baseCnt int64, haveBase bool, childVFS string) (int64, uint32) {
	var totalSz int64
	var totalCnt int64
	if ownerIdx >= 0 {
		sz, cnt := t.mounts[ownerIdx].ownDirStats(mountChildRel, baseSz, baseCnt, haveBase)
		totalSz += sz
		totalCnt += cnt
	}
	for i := range t.mounts {
		if i == ownerIdx {
			continue
		}
		cm := &t.mounts[i]
		if cm.VFSPrefix != "" && (cm.VFSPrefix == childVFS || strings.HasPrefix(cm.VFSPrefix, childVFS+"/")) {
			totalSz += cm.ownTotalSz
			totalCnt += cm.ownTotalCnt
		}
	}
	if totalCnt < 0 {
		totalCnt = 0
	}
	return totalSz, uint32(totalCnt)
}

// NewUnifiedBrowserTree creates a unified point-in-time browser tree and loads only the top-level root listing.
func NewUnifiedBrowserTree(set *PointInTimeSnapshotSet, showDeleted bool) (*UnifiedBrowserTree, error) {
	if set == nil {
		return nil, errors.New("nil point-in-time snapshot set")
	}
	cleanMount := canonicalMountPoint(set.MountPoint)
	if set.IsMultiMount() {
		cleanMount = "/"
	}

	t := &UnifiedBrowserTree{
		Set:         set,
		ShowDeleted: showDeleted,
	}
	t.initMountRuntime()

	rootSz, rootCnt := t.vfsSubtreeStats("")
	rootSnap := set.Target
	if rootSnap.Meta.BaseName == "" && len(t.mounts) > 0 {
		rootSnap = t.mounts[0].Target
	}
	if ownerIdx := t.owningMountIdx(""); ownerIdx >= 0 && !set.IsMultiMount() && t.mounts[ownerIdx].Target.Meta.BaseName != "" {
		rootSnap = t.mounts[ownerIdx].Target
	}

	root := &BrowserNode{
		Name:         cleanMount,
		RelPath:      "",
		MountPoint:   cleanMount,
		IsMountRoot:  true,
		Entry:        CatalogEntry{Type: "d", Mode: 0755, Size: rootSz, Mtime: rootSnap.Meta.Timestamp.Unix()},
		IsDir:        true,
		Expanded:     true,
		SourceSnap:   rootSnap,
		Level:        0,
		SubtreeSize:  rootSz,
		SubtreeCount: rootCnt,
	}
	t.Root = root
	if err := t.EnsureChildrenLoaded(root); err != nil {
		return nil, err
	}
	return t, nil
}

type mergedChildState struct {
	rec           indexedEntry
	sourceSnap    SnapshotRecord
	mountPoint    string
	isMountRoot   bool
	deleted       bool
	deletedBySnap *SnapshotRecord
	haveBaseStats bool
	baseSubSz     int64
	baseSubCnt    int64
}

func mergeIndexedChild(cur *mergedChildState, rec indexedEntry, snap SnapshotRecord, deleted bool, delBy *SnapshotRecord) mergedChildState {
	if cur == nil {
		return mergedChildState{
			rec:           rec,
			sourceSnap:    snap,
			deleted:       deleted,
			deletedBySnap: delBy,
		}
	}
	out := *cur
	if rec.SubtreeSize > out.rec.SubtreeSize {
		out.rec.SubtreeSize = rec.SubtreeSize
	}
	if rec.SubtreeCount > out.rec.SubtreeCount {
		out.rec.SubtreeCount = rec.SubtreeCount
	}
	// A synthetic ancestor placeholder in an incremental dump must not overwrite real L0 directory metadata.
	if rec.IsSynthetic() && !out.rec.IsSynthetic() && out.rec.IsDir() {
		out.rec.Flags |= (rec.Flags & idxFlagHasChildren)
		return out
	}
	prevSubSz := out.rec.SubtreeSize
	prevSubCnt := out.rec.SubtreeCount
	out.rec = rec
	if prevSubSz > out.rec.SubtreeSize && out.rec.IsDir() {
		out.rec.SubtreeSize = prevSubSz
	}
	if prevSubCnt > out.rec.SubtreeCount && out.rec.IsDir() {
		out.rec.SubtreeCount = prevSubCnt
	}
	out.sourceSnap = snap
	out.deleted = deleted
	out.deletedBySnap = delBy
	return out
}

func (t *UnifiedBrowserTree) mergeDirChildren(vfsParentRel string, parentNode *BrowserNode) ([]*BrowserNode, error) {
	cleanVFS := cleanCatalogRelPath(vfsParentRel)
	byName := make(map[string]mergedChildState)
	mountStubMeta := make(map[string]CatalogEntry)

	ownerIdx := t.owningMountIdx(cleanVFS)
	var ownerMountRel string
	if ownerIdx >= 0 {
		m := &t.mounts[ownerIdx]
		ownerMountRel, _ = trimVFSPrefix(cleanVFS, m.VFSPrefix)

		if !parentNode.Deleted {
			for i, snap := range m.LiveChain {
				if i >= len(m.LiveIndexes) || m.LiveIndexes[i] == nil {
					continue
				}
				items, err := m.LiveIndexes[i].ListDir(ownerMountRel)
				if err != nil {
					return nil, err
				}
				for _, rec := range items {
					childVFS := joinParentAndName(cleanVFS, rec.Name)
					if t.owningMountIdx(childVFS) != ownerIdx {
						if rec.IsDir() && !rec.IsSynthetic() {
							mountStubMeta[rec.Name] = rec.Entry
						}
						continue
					}
					var next mergedChildState
					if existing, ok := byName[rec.Name]; ok {
						next = mergeIndexedChild(&existing, rec, snap, false, nil)
					} else {
						next = mergeIndexedChild(nil, rec, snap, false, nil)
					}
					next.mountPoint = m.MountPoint
					if i == m.baseIdxPos {
						next.haveBaseStats = true
						next.baseSubSz = rec.SubtreeSize
						next.baseSubCnt = int64(rec.SubtreeCount)
					}
					byName[rec.Name] = next
				}
			}
		}

		if t.ShowDeleted || parentNode.Deleted {
			for eIdx, pChain := range m.PriorChains {
				if eIdx >= len(m.PriorIndexes) {
					continue
				}
				var delByPtr *SnapshotRecord
				if eIdx < len(m.PriorDeletedBy) {
					cp := m.PriorDeletedBy[eIdx]
					delByPtr = &cp
				}
				var epochMap map[string]mergedChildState
				for sIdx, snap := range pChain {
					if sIdx >= len(m.PriorIndexes[eIdx]) || m.PriorIndexes[eIdx][sIdx] == nil {
						continue
					}
					items, err := m.PriorIndexes[eIdx][sIdx].ListDir(ownerMountRel)
					if err != nil {
						return nil, err
					}
					if len(items) == 0 {
						continue
					}
					if epochMap == nil {
						epochMap = make(map[string]mergedChildState, len(items))
					}
					for _, rec := range items {
						childVFS := joinParentAndName(cleanVFS, rec.Name)
						if t.owningMountIdx(childVFS) != ownerIdx {
							continue
						}
						var next mergedChildState
						if existing, ok := epochMap[rec.Name]; ok {
							next = mergeIndexedChild(&existing, rec, snap, true, delByPtr)
						} else {
							next = mergeIndexedChild(nil, rec, snap, true, delByPtr)
						}
						next.mountPoint = m.MountPoint
						epochMap[rec.Name] = next
					}
				}
				for name, st := range epochMap {
					// Only fill paths absent from the live chain and any newer prior epoch.
					if _, existsNewer := byName[name]; !existsNewer {
						byName[name] = st
					}
				}
			}
		}
	}

	// Graft direct child mountpoints and synthesize any missing intermediate ancestor directories leading to deeper mounts.
	if !parentNode.Deleted {
		for i := range t.mounts {
			if i == ownerIdx {
				continue
			}
			cm := &t.mounts[i]
			if cm.VFSPrefix == "" {
				continue
			}
			var rem string
			if cleanVFS == "" {
				rem = cm.VFSPrefix
			} else if strings.HasPrefix(cm.VFSPrefix, cleanVFS+"/") {
				rem = cm.VFSPrefix[len(cleanVFS)+1:]
			} else {
				continue
			}
			if rem == "" {
				continue
			}

			firstSeg := rem
			directMount := true
			if slash := strings.IndexByte(rem, '/'); slash >= 0 {
				firstSeg = rem[:slash]
				directMount = false
			}
			childVFS := joinParentAndName(cleanVFS, firstSeg)

			if directMount {
				ent := CatalogEntry{
					Type:  "d",
					Mode:  0755,
					Size:  cm.ownTotalSz,
					Mtime: cm.Target.Meta.Timestamp.Unix(),
					Path:  childVFS,
				}
				if stub, ok := mountStubMeta[firstSeg]; ok {
					if stub.Mode != 0 {
						ent.Mode = stub.Mode
					}
					ent.UID = stub.UID
					ent.GID = stub.GID
					if ent.Mtime == 0 {
						ent.Mtime = stub.Mtime
					}
				}
				subSz, subCnt := t.vfsSubtreeStats(childVFS)
				byName[firstSeg] = mergedChildState{
					rec: indexedEntry{
						Parent:       cleanVFS,
						Name:         firstSeg,
						Entry:        ent,
						Flags:        idxFlagHasChildren,
						SubtreeSize:  subSz,
						SubtreeCount: subCnt,
					},
					sourceSnap:  cm.Target,
					mountPoint:  cm.MountPoint,
					isMountRoot: true,
					deleted:     false,
				}
				continue
			}

			if existing, ok := byName[firstSeg]; ok && !existing.deleted {
				existing.rec.Flags |= idxFlagHasChildren
				if existing.rec.Entry.Type == "" {
					existing.rec.Entry.Type = "d"
				}
				byName[firstSeg] = existing
				continue
			}

			subSz, subCnt := t.vfsSubtreeStats(childVFS)
			mpLabel := "/"
			if ownerIdx >= 0 {
				mpLabel = t.mounts[ownerIdx].MountPoint
			}
			byName[firstSeg] = mergedChildState{
				rec: indexedEntry{
					Parent: cleanVFS,
					Name:   firstSeg,
					Entry: CatalogEntry{
						Type:  "d",
						Mode:  0755,
						Mtime: cm.Target.Meta.Timestamp.Unix(),
						Path:  childVFS,
					},
					Flags:        idxFlagSyntheticDir | idxFlagHasChildren,
					SubtreeSize:  subSz,
					SubtreeCount: subCnt,
				},
				sourceSnap: cm.Target,
				mountPoint: mpLabel,
				deleted:    false,
			}
		}
	}

	children := make([]*BrowserNode, 0, len(byName))
	inheritMark := parentNode.Marked
	for _, st := range byName {
		isDir := st.rec.IsDir() || st.isMountRoot
		ent := st.rec.Entry
		childVFS := joinParentAndName(cleanVFS, st.rec.Name)
		ent.Path = childVFS
		if isDir {
			ent.Type = "d"
		}

		subSz := st.rec.SubtreeSize
		subCnt := st.rec.SubtreeCount
		if isDir && !st.deleted {
			if st.isMountRoot {
				subSz, subCnt = t.vfsSubtreeStats(childVFS)
			} else {
				mountChildRel := joinParentAndName(ownerMountRel, st.rec.Name)
				subSz, subCnt = t.liveChildDirStats(ownerIdx, mountChildRel, st.baseSubSz, st.baseSubCnt, st.haveBaseStats, childVFS)
			}
		}

		childMarked := false
		if inheritMark && (parentNode.Deleted || !st.deleted) {
			childMarked = true
		}
		children = append(children, &BrowserNode{
			Name:          st.rec.Name,
			RelPath:       childVFS,
			MountPoint:    st.mountPoint,
			IsMountRoot:   st.isMountRoot,
			Entry:         ent,
			IsDir:         isDir,
			Marked:        childMarked,
			Deleted:       st.deleted,
			Synthetic:     st.rec.IsSynthetic(),
			SourceSnap:    st.sourceSnap,
			DeletedBySnap: st.deletedBySnap,
			Level:         parentNode.Level + 1,
			Parent:        parentNode,
			SubtreeSize:   subSz,
			SubtreeCount:  subCnt,
		})
	}

	sort.Slice(children, func(i, j int) bool {
		if children[i].IsDir != children[j].IsDir {
			return children[i].IsDir
		}
		li, lj := strings.ToLower(children[i].Name), strings.ToLower(children[j].Name)
		if li != lj {
			return li < lj
		}
		return children[i].Name < children[j].Name
	})
	return children, nil
}

// EnsureChildrenLoaded lazily reads and merges direct children of directory node n on first expansion.
func (t *UnifiedBrowserTree) EnsureChildrenLoaded(n *BrowserNode) error {
	if t == nil || n == nil || !n.IsDir || n.ChildrenLoaded {
		return nil
	}
	children, err := t.mergeDirChildren(n.RelPath, n)
	if err != nil {
		return err
	}
	n.Children = children
	n.ChildrenLoaded = true
	return nil
}

// ToggleExpand expands or collapses directory node n, lazily loading its children on first expansion.
func (t *UnifiedBrowserTree) ToggleExpand(n *BrowserNode) error {
	if t == nil || n == nil || !n.IsDir || n == t.Root {
		return nil
	}
	if !n.Expanded {
		if err := t.EnsureChildrenLoaded(n); err != nil {
			return err
		}
		if len(n.Children) == 0 {
			return nil
		}
		n.Expanded = true
	} else {
		n.Expanded = false
	}
	return nil
}

// LocatePath walks from Root down relPath, lazily loading only the directories along that single path.
func (t *UnifiedBrowserTree) LocatePath(relPath string) (*BrowserNode, error) {
	if t == nil || t.Root == nil {
		return nil, nil
	}
	clean := cleanCatalogRelPath(relPath)
	if clean == "" {
		return t.Root, nil
	}
	parts := strings.Split(clean, "/")
	cur := t.Root
	for _, part := range parts {
		if part == "" {
			continue
		}
		if !cur.IsDir {
			return cur, nil
		}
		if err := t.EnsureChildrenLoaded(cur); err != nil {
			return cur, err
		}
		var found *BrowserNode
		for _, ch := range cur.Children {
			if ch.Name == part {
				found = ch
				break
			}
		}
		if found == nil {
			return cur, nil
		}
		cur = found
	}
	return cur, nil
}

// ExpandPath locates relPath (or its nearest existing ancestor) and expands all ancestor directories above it.
func (t *UnifiedBrowserTree) ExpandPath(relPath string) (*BrowserNode, error) {
	node, err := t.LocatePath(relPath)
	if node != nil {
		t.ExpandAncestors(node)
	}
	return node, err
}

// ExpandAncestors marks every parent directory above node as Expanded.
func (t *UnifiedBrowserTree) ExpandAncestors(node *BrowserNode) {
	if node == nil {
		return
	}
	for p := node.Parent; p != nil; p = p.Parent {
		p.Expanded = true
	}
}

// ToggleMark flips the mark state of node (and its subtree if a directory).
func (t *UnifiedBrowserTree) ToggleMark(node *BrowserNode) {
	if t == nil || node == nil {
		return
	}
	t.SetMark(node, !node.Marked)
}

// SetMark marks or unmarks node across loaded descendants and updates ancestor partial indicators.
// Marking a live directory deliberately leaves historical [DEL] entries unmarked unless marked directly.
func (t *UnifiedBrowserTree) SetMark(node *BrowserNode, mark bool) {
	if t == nil || node == nil {
		return
	}
	if node != t.Root && node.Parent == nil && node.RelPath != "" {
		cleanRel := cleanCatalogRelPath(node.RelPath)
		if located, err := t.LocatePath(cleanRel); err == nil && located != nil && located.RelPath == cleanRel {
			node = located
		}
	}
	includeDeleted := node.Deleted
	var applyDown func(n *BrowserNode)
	applyDown = func(n *BrowserNode) {
		if mark && !includeDeleted && n.Deleted {
			return
		}
		n.Marked = mark
		n.PartialMark = false
		if n.ChildrenLoaded {
			for _, ch := range n.Children {
				applyDown(ch)
			}
		}
	}
	applyDown(node)

	for p := node.Parent; p != nil; p = p.Parent {
		eligibleCnt := 0
		allMarked := true
		anyMarked := false
		for _, ch := range p.Children {
			if !p.Deleted && ch.Deleted {
				if ch.Marked || ch.PartialMark {
					anyMarked = true
					allMarked = false
				}
				continue
			}
			eligibleCnt++
			if ch.Marked {
				anyMarked = true
			} else {
				allMarked = false
				if ch.PartialMark {
					anyMarked = true
				}
			}
		}
		if eligibleCnt == 0 {
			allMarked = false
		}
		keepDirMark := p.Marked && allMarked
		p.Marked = keepDirMark
		p.PartialMark = !keepDirMark && anyMarked
	}
	t.syncFilteredMarks()
}

// ClearMarks clears all restore marks in the unified browser tree.
func (t *UnifiedBrowserTree) ClearMarks() {
	if t == nil || t.Root == nil {
		return
	}
	var clearAll func(n *BrowserNode)
	clearAll = func(n *BrowserNode) {
		n.Marked = false
		n.PartialMark = false
		for _, ch := range n.Children {
			clearAll(ch)
		}
	}
	clearAll(t.Root)
	t.syncFilteredMarks()
}

func (t *UnifiedBrowserTree) isPathMarkedOpts(relPath string, targetDeleted bool) (marked bool, partial bool) {
	if t == nil || t.Root == nil {
		return false, false
	}
	clean := cleanCatalogRelPath(relPath)
	if clean == "" {
		return t.Root.Marked, t.Root.PartialMark
	}
	if t.Root.Marked && !targetDeleted {
		return true, false
	}
	parts := strings.Split(clean, "/")
	cur := t.Root
	for _, part := range parts {
		if !cur.ChildrenLoaded {
			if targetDeleted && !cur.Deleted {
				return false, false
			}
			return cur.Marked, false
		}
		var next *BrowserNode
		for _, ch := range cur.Children {
			if ch.Name == part {
				next = ch
				break
			}
		}
		if next == nil {
			return false, false
		}
		if next.Marked && !next.ChildrenLoaded {
			if targetDeleted && !next.Deleted {
				return false, false
			}
			return true, false
		}
		cur = next
	}
	return cur.Marked, cur.PartialMark
}

// IsPathMarked queries the effective mark state of relPath without materializing unexpanded directories.
func (t *UnifiedBrowserTree) IsPathMarked(relPath string) (marked bool, partial bool) {
	return t.isPathMarkedOpts(relPath, false)
}

// MarkedSummary returns the item count and aggregate byte size of all marked paths (including collapsed marked dirs).
func (t *UnifiedBrowserTree) MarkedSummary() (int, int64) {
	if t == nil || t.Root == nil {
		return 0, 0
	}
	if t.Root.Marked {
		cnt := int(t.Root.SubtreeCount)
		if cnt <= 0 {
			cnt = 1
		}
		return cnt, t.Root.SubtreeSize
	}
	var count int
	var bytesSum int64
	var walk func(n *BrowserNode)
	walk = func(n *BrowserNode) {
		if n != t.Root && n.Marked {
			if !n.IsDir {
				count++
				bytesSum += n.Entry.Size
			} else {
				c := int(n.SubtreeCount)
				if c <= 0 {
					c = 1
				}
				count += c
				bytesSum += n.SubtreeSize
			}
			return
		}
		if n == t.Root || n.PartialMark {
			for _, ch := range n.Children {
				if ch.Marked || ch.PartialMark {
					walk(ch)
				}
			}
		}
	}
	walk(t.Root)
	return count, bytesSum
}

// EffectiveMarkedNodes returns the minimal set of marked BrowserNode roots (or fullRestore=true if Root is marked).
func (t *UnifiedBrowserTree) EffectiveMarkedNodes() (nodes []*BrowserNode, fullRestore bool) {
	if t == nil || t.Root == nil {
		return nil, false
	}
	if t.Root.Marked {
		return nil, true
	}
	var collect func(n *BrowserNode)
	collect = func(n *BrowserNode) {
		if n != t.Root && n.Marked {
			nodes = append(nodes, n)
			return
		}
		for _, ch := range n.Children {
			if ch.Marked || ch.PartialMark {
				collect(ch)
			}
		}
	}
	collect(t.Root)
	return nodes, false
}

// EffectiveMarkedPaths returns the minimal relative path strings marked in the browser.
func (t *UnifiedBrowserTree) EffectiveMarkedPaths() (paths []string, fullRestore bool) {
	nodes, full := t.EffectiveMarkedNodes()
	if full {
		return nil, true
	}
	paths = make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.RelPath != "" {
			paths = append(paths, n.RelPath)
		}
	}
	return paths, false
}

// CaptureUIState records expanded directory paths and minimal mark roots for preservation across date switches.
func (t *UnifiedBrowserTree) CaptureUIState() (expanded []string, marks []string, fullMarked bool) {
	if t == nil || t.Root == nil {
		return nil, nil, false
	}
	var walkExp func(n *BrowserNode)
	walkExp = func(n *BrowserNode) {
		if n != t.Root && n.IsDir && n.Expanded {
			expanded = append(expanded, n.RelPath)
		}
		if n.Expanded && n.ChildrenLoaded {
			for _, ch := range n.Children {
				walkExp(ch)
			}
		}
	}
	walkExp(t.Root)
	marks, fullMarked = t.EffectiveMarkedPaths()
	return expanded, marks, fullMarked
}

// RestoreUIState re-applies expanded directories and marks onto a newly-switched date's UnifiedBrowserTree.
func (t *UnifiedBrowserTree) RestoreUIState(expanded []string, marks []string, fullMarked bool) {
	if t == nil || t.Root == nil {
		return
	}
	for _, rel := range expanded {
		if node, err := t.LocatePath(rel); err == nil && node != nil && node.RelPath == rel && node.IsDir {
			if t.EnsureChildrenLoaded(node) == nil && len(node.Children) > 0 {
				node.Expanded = true
			}
		}
	}
	if fullMarked {
		t.SetMark(t.Root, true)
		return
	}
	for _, rel := range marks {
		if node, err := t.LocatePath(rel); err == nil && node != nil && node.RelPath == rel {
			t.SetMark(node, true)
		}
	}
}

// InvalidateFilter clears any cached streaming filter hits.
func (t *UnifiedBrowserTree) InvalidateFilter() {
	if t == nil {
		return
	}
	t.lastFilterValid = false
	t.filteredNodes = nil
}

func (t *UnifiedBrowserTree) syncFilteredMarks() {
	if t == nil || !t.lastFilterValid {
		return
	}
	for _, fn := range t.filteredNodes {
		fn.Marked, fn.PartialMark = t.isPathMarkedOpts(fn.RelPath, fn.Deleted)
	}
}

func (t *UnifiedBrowserTree) buildFilteredNodes(filter string) []*BrowserNode {
	rx, up := compileCatalogFilter(filter)
	byPath := make(map[string]mergedChildState)

	for mIdx := range t.mounts {
		m := &t.mounts[mIdx]
		for i, snap := range m.LiveChain {
			if i >= len(m.LiveIndexes) || m.LiveIndexes[i] == nil {
				continue
			}
			_ = m.LiveIndexes[i].ScanEntries(false, func(rec indexedEntry) bool {
				vfsPath := joinVFSPrefix(m.VFSPrefix, rec.Entry.Path)
				if t.owningMountIdx(vfsPath) != mIdx {
					return true
				}
				if !matchCompiledCatalogFilter(vfsPath, rec.Name, rx, up) &&
					(vfsPath == rec.Entry.Path || !matchCompiledCatalogFilter(rec.Entry.Path, rec.Name, rx, up)) {
					return true
				}
				recVFS := rec
				recVFS.Entry.Path = vfsPath
				if existing, ok := byPath[vfsPath]; ok {
					next := mergeIndexedChild(&existing, recVFS, snap, false, nil)
					next.mountPoint = m.MountPoint
					if i == m.baseIdxPos {
						next.haveBaseStats = true
						next.baseSubSz = rec.SubtreeSize
						next.baseSubCnt = int64(rec.SubtreeCount)
					}
					byPath[vfsPath] = next
					return true
				}
				if len(byPath) >= maxBrowserFilterHits {
					return true
				}
				next := mergeIndexedChild(nil, recVFS, snap, false, nil)
				next.mountPoint = m.MountPoint
				if i == m.baseIdxPos {
					next.haveBaseStats = true
					next.baseSubSz = rec.SubtreeSize
					next.baseSubCnt = int64(rec.SubtreeCount)
				}
				byPath[vfsPath] = next
				return true
			})
		}

		if t.ShowDeleted {
			for eIdx, pChain := range m.PriorChains {
				if eIdx >= len(m.PriorIndexes) {
					continue
				}
				var delByPtr *SnapshotRecord
				if eIdx < len(m.PriorDeletedBy) {
					cp := m.PriorDeletedBy[eIdx]
					delByPtr = &cp
				}
				epochHits := make(map[string]mergedChildState)
				for sIdx, snap := range pChain {
					if sIdx >= len(m.PriorIndexes[eIdx]) || m.PriorIndexes[eIdx][sIdx] == nil {
						continue
					}
					_ = m.PriorIndexes[eIdx][sIdx].ScanEntries(false, func(rec indexedEntry) bool {
						vfsPath := joinVFSPrefix(m.VFSPrefix, rec.Entry.Path)
						if t.owningMountIdx(vfsPath) != mIdx {
							return true
						}
						if !matchCompiledCatalogFilter(vfsPath, rec.Name, rx, up) &&
							(vfsPath == rec.Entry.Path || !matchCompiledCatalogFilter(rec.Entry.Path, rec.Name, rx, up)) {
							return true
						}
						if _, liveExists := byPath[vfsPath]; liveExists {
							return true
						}
						recVFS := rec
						recVFS.Entry.Path = vfsPath
						if existing, ok := epochHits[vfsPath]; ok {
							next := mergeIndexedChild(&existing, recVFS, snap, true, delByPtr)
							next.mountPoint = m.MountPoint
							epochHits[vfsPath] = next
						} else if len(byPath)+len(epochHits) < maxBrowserFilterHits {
							next := mergeIndexedChild(nil, recVFS, snap, true, delByPtr)
							next.mountPoint = m.MountPoint
							epochHits[vfsPath] = next
						}
						return true
					})
				}
				for vfsRel, st := range epochHits {
					if _, exists := byPath[vfsRel]; !exists {
						byPath[vfsRel] = st
					}
				}
			}
		}
	}

	out := make([]*BrowserNode, 0, len(byPath))
	for _, st := range byPath {
		isDir := st.rec.IsDir()
		ent := st.rec.Entry
		if isDir {
			ent.Type = "d"
		}
		subSz := st.rec.SubtreeSize
		subCnt := st.rec.SubtreeCount
		if isDir && !st.deleted {
			ownerIdx := t.owningMountIdx(ent.Path)
			if ownerIdx >= 0 {
				mntRel, _ := trimVFSPrefix(ent.Path, t.mounts[ownerIdx].VFSPrefix)
				subSz, subCnt = t.liveChildDirStats(ownerIdx, mntRel, st.baseSubSz, st.baseSubCnt, st.haveBaseStats, ent.Path)
			}
		}
		mk, pm := t.isPathMarkedOpts(ent.Path, st.deleted)
		lvl := 1 + strings.Count(ent.Path, "/")
		out = append(out, &BrowserNode{
			Name:          st.rec.Name,
			RelPath:       ent.Path,
			MountPoint:    st.mountPoint,
			Entry:         ent,
			IsDir:         isDir,
			Marked:        mk,
			PartialMark:   pm,
			Deleted:       st.deleted,
			Synthetic:     st.rec.IsSynthetic(),
			SourceSnap:    st.sourceSnap,
			DeletedBySnap: st.deletedBySnap,
			Level:         lvl,
			SubtreeSize:   subSz,
			SubtreeCount:  subCnt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RelPath < out[j].RelPath
	})
	return out
}

// Flatten produces the visible slice of BrowserNodes for expanded directories or active streaming filter.
func (t *UnifiedBrowserTree) Flatten(filter string) []*BrowserNode {
	if t == nil || t.Root == nil {
		return nil
	}
	trimmed := strings.TrimSpace(filter)
	if trimmed == "" {
		t.InvalidateFilter()
		var out []*BrowserNode
		var walk func(n *BrowserNode)
		walk = func(n *BrowserNode) {
			out = append(out, n)
			if n.Expanded && n.ChildrenLoaded {
				for _, ch := range n.Children {
					walk(ch)
				}
			}
		}
		walk(t.Root)
		return out
	}

	if !t.lastFilterValid || t.lastFilter != trimmed {
		t.filteredNodes = t.buildFilteredNodes(trimmed)
		t.lastFilter = trimmed
		t.lastFilterValid = true
	}
	return t.filteredNodes
}

// PlannedRestoreStep pairs a single chronologically-ordered mount archive with its mount-relative selective paths.
type PlannedRestoreStep struct {
	MountPoint   string
	VFSPrefix    string
	Snapshot     SnapshotRecord
	MarkedPaths  []string
	FullSnapshot bool
}

func sortPlannedRestoreSteps(steps []PlannedRestoreStep) {
	sort.Slice(steps, func(i, j int) bool {
		di, dj := vfsMountDepth(steps[i].MountPoint), vfsMountDepth(steps[j].MountPoint)
		if di != dj {
			return di < dj
		}
		if steps[i].MountPoint != steps[j].MountPoint {
			return steps[i].MountPoint < steps[j].MountPoint
		}
		ti, tj := steps[i].Snapshot.Meta.Timestamp, steps[j].Snapshot.Meta.Timestamp
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if steps[i].Snapshot.Meta.Level != steps[j].Snapshot.Meta.Level {
			return steps[i].Snapshot.Meta.Level < steps[j].Snapshot.Meta.Level
		}
		return steps[i].Snapshot.Meta.BaseName < steps[j].Snapshot.Meta.BaseName
	})
}

// ResolveUnifiedRestorePlan maps UI selections in the UnifiedBrowserTree to the minimal mount-depth-ordered,
// chronological archive sequence required to restore those exact file/directory versions at target date T:
//   - Non-directory leaf files dispatch ONLY their single winning SourceSnap archive on their owning mount.
//   - Directories dispatch only the L0..Lk chain archives on their owning mount whose verified CatalogIndex matches,
//     plus FullSnapshot chains on any nested child mounts covered beneath a marked directory.
//   - rawSingleArchive ('X') forces extraction strictly from each selected mount's active target archive.
func ResolveUnifiedRestorePlan(
	tree *UnifiedBrowserTree,
	fallbackNode *BrowserNode,
	rawSingleArchive bool,
) (steps []PlannedRestoreStep, allPaths []string, fullRestore bool, err error) {
	if tree == nil || tree.Set == nil {
		return nil, nil, false, errors.New("no snapshot catalog loaded")
	}
	if len(tree.mounts) == 0 {
		tree.initMountRuntime()
	}
	if len(tree.mounts) == 0 {
		return nil, nil, false, errors.New("no snapshot mount loaded")
	}

	nodes, fullSnap := tree.EffectiveMarkedNodes()
	if !fullSnap && len(nodes) == 0 && fallbackNode != nil {
		if fallbackNode == tree.Root {
			fullSnap = true
		} else if fallbackNode.RelPath != "" {
			if located, lErr := tree.LocatePath(fallbackNode.RelPath); lErr == nil && located != nil && located.RelPath == fallbackNode.RelPath {
				nodes = []*BrowserNode{located}
			} else {
				nodes = []*BrowserNode{fallbackNode}
			}
		}
	}

	if !fullSnap && len(nodes) == 0 {
		return nil, nil, false, errors.New("select or mark at least one path to restore")
	}

	if fullSnap {
		var out []PlannedRestoreStep
		for i := range tree.mounts {
			m := &tree.mounts[i]
			if rawSingleArchive {
				out = append(out, PlannedRestoreStep{
					MountPoint:   m.MountPoint,
					VFSPrefix:    m.VFSPrefix,
					Snapshot:     m.Target,
					FullSnapshot: true,
				})
				continue
			}
			chain := m.LiveChain
			if len(chain) == 0 {
				chain = []SnapshotRecord{m.Target}
			}
			for _, sn := range chain {
				out = append(out, PlannedRestoreStep{
					MountPoint:   m.MountPoint,
					VFSPrefix:    m.VFSPrefix,
					Snapshot:     sn,
					FullSnapshot: true,
				})
			}
		}
		sortPlannedRestoreSteps(out)
		return out, nil, true, nil
	}

	byBase := make(map[string]*PlannedRestoreStep)
	addFullMount := func(m *mountRuntimeState) {
		if rawSingleArchive {
			st, ok := byBase[m.Target.Meta.BaseName]
			if !ok {
				st = &PlannedRestoreStep{
					MountPoint: m.MountPoint,
					VFSPrefix:  m.VFSPrefix,
					Snapshot:   m.Target,
				}
				byBase[m.Target.Meta.BaseName] = st
			}
			st.FullSnapshot = true
			st.MarkedPaths = nil
			return
		}
		chain := m.LiveChain
		if len(chain) == 0 {
			chain = []SnapshotRecord{m.Target}
		}
		for _, sn := range chain {
			st, ok := byBase[sn.Meta.BaseName]
			if !ok {
				st = &PlannedRestoreStep{
					MountPoint: m.MountPoint,
					VFSPrefix:  m.VFSPrefix,
					Snapshot:   sn,
				}
				byBase[sn.Meta.BaseName] = st
			}
			st.FullSnapshot = true
			st.MarkedPaths = nil
		}
	}
	addArchivePath := func(m *mountRuntimeState, sn SnapshotRecord, mountRel string) {
		st, ok := byBase[sn.Meta.BaseName]
		if !ok {
			st = &PlannedRestoreStep{
				MountPoint: m.MountPoint,
				VFSPrefix:  m.VFSPrefix,
				Snapshot:   sn,
			}
			byBase[sn.Meta.BaseName] = st
		}
		if st.FullSnapshot {
			return
		}
		st.MarkedPaths = append(st.MarkedPaths, mountRel)
	}

	rawTopPaths := make([]string, 0, len(nodes))
	for _, n := range nodes {
		vfsRel := cleanCatalogRelPath(n.RelPath)
		if vfsRel == "" {
			continue
		}
		rawTopPaths = append(rawTopPaths, vfsRel)

		coveredChildMount := false
		if n.IsDir && !n.Deleted {
			for i := range tree.mounts {
				cm := &tree.mounts[i]
				if cm.VFSPrefix != "" && (cm.VFSPrefix == vfsRel || strings.HasPrefix(cm.VFSPrefix, vfsRel+"/")) {
					addFullMount(cm)
					coveredChildMount = true
				}
			}
		}

		ownerIdx := tree.owningMountIdx(vfsRel)
		if ownerIdx < 0 {
			continue
		}
		m := &tree.mounts[ownerIdx]
		mntRel, ok := trimVFSPrefix(vfsRel, m.VFSPrefix)
		if !ok || mntRel == "" {
			if !coveredChildMount {
				addFullMount(m)
			}
			continue
		}

		if rawSingleArchive {
			if n.Deleted {
				return nil, nil, false, fmt.Errorf("path %q is deleted at %s (press 'x' to recover from %s)",
					n.RelPath, m.Target.Meta.BaseName, n.SourceSnap.Meta.BaseName)
			}
			addArchivePath(m, m.Target, mntRel)
			continue
		}

		if !n.IsDir {
			src := n.SourceSnap
			if src.Meta.BaseName == "" {
				src = m.Target
			}
			addArchivePath(m, src, mntRel)
			continue
		}

		// Directory subtree on mount m: resolve across m's epoch L0..Lk chain up to SourceSnap/Target.
		var chainSnaps []SnapshotRecord
		var chainIdxs []*CatalogIndex
		maxTS := m.Target.Meta.Timestamp

		if !n.Deleted {
			chainSnaps = m.LiveChain
			chainIdxs = m.LiveIndexes
		} else {
			maxTS = n.SourceSnap.Meta.Timestamp
			for eIdx, pChain := range m.PriorChains {
				for _, ps := range pChain {
					if ps.Meta.BaseName == n.SourceSnap.Meta.BaseName {
						chainSnaps = pChain
						if eIdx < len(m.PriorIndexes) {
							chainIdxs = m.PriorIndexes[eIdx]
						}
						break
					}
				}
				if len(chainSnaps) > 0 {
					break
				}
			}
			if len(chainSnaps) == 0 && n.SourceSnap.Meta.BaseName != "" {
				chainSnaps = []SnapshotRecord{n.SourceSnap}
			}
		}

		matchedAny := false
		for i, sn := range chainSnaps {
			if sn.Meta.Timestamp.After(maxTS) {
				continue
			}
			if i < len(chainIdxs) && chainIdxs[i] != nil {
				has, hErr := chainIdxs[i].HasPathOrDescendant(mntRel)
				if hErr == nil && !has {
					continue
				}
			}
			addArchivePath(m, sn, mntRel)
			matchedAny = true
		}
		if !matchedAny && !coveredChildMount && n.SourceSnap.Meta.BaseName != "" &&
			(m.Target.Meta.MountSlug == "" || n.SourceSnap.Meta.MountSlug == m.Target.Meta.MountSlug) {
			addArchivePath(m, n.SourceSnap, mntRel)
		}
	}

	normAll, err := NormalizeRestorePaths(rawTopPaths)
	if err != nil {
		return nil, nil, false, err
	}

	steps = make([]PlannedRestoreStep, 0, len(byBase))
	for _, st := range byBase {
		if st.FullSnapshot {
			st.MarkedPaths = nil
			steps = append(steps, *st)
			continue
		}
		normStep, sErr := NormalizeRestorePaths(st.MarkedPaths)
		if sErr != nil {
			return nil, nil, false, sErr
		}
		if len(normStep) == 0 {
			continue
		}
		st.MarkedPaths = normStep
		steps = append(steps, *st)
	}

	sortPlannedRestoreSteps(steps)
	if len(steps) == 0 {
		return nil, nil, false, errors.New("no matching archive found for selected paths")
	}
	return steps, normAll, false, nil
}
