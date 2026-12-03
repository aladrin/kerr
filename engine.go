//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

const (
	RestoreModeOverwrite = "OVERWRITE"
	RestoreModeNewPath   = "NEW_PATH"

	JobQueued      = "QUEUED"
	JobThawing     = "THAWING"
	JobDownloading = "DOWNLOADING"
	JobVerifying   = "VERIFYING"
	JobCommitting  = "COMMITTING"
	JobCompleted   = "COMPLETED"
	JobFailed      = "FAILED"

	MaxCatalogBytes = 256 * 1024 * 1024

	DefaultAutoPruneInterval = 24 * time.Hour
	DefaultAutoPruneMinAge   = 24 * time.Hour
	DefaultManualPruneMinAge = 1 * time.Hour
)

// TargetOrphanResult summarizes incomplete multipart uploads or stranded temp files pruned on a target slot.
type TargetOrphanResult struct {
	Slot       int
	Driver     string
	DisplayURI string
	Reaped     []IncompleteUpload
}

// DumpPipeline encapsulates OS- and filesystem-specific dump, TOC, and snapshot cleanup hooks.
type DumpPipeline struct {
	DriverName      string
	DumpCmd         *exec.Cmd
	TocCmd          *exec.Cmd
	ParseTOC        func(r io.Reader, mountPoint string, countAtomic *atomic.Int64) ([]CatalogEntry, error)
	CatalogRoot     string
	RecordDumpDates bool
	Cleanup         func() error
}

// FormatBytes formats a byte count into human-readable IEC units.
func FormatBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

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
	if e.Mode&unix.S_ISUID != 0 {
		if buf[3] == 'x' {
			buf[3] = 's'
		} else {
			buf[3] = 'S'
		}
	}
	if e.Mode&unix.S_ISGID != 0 {
		if buf[6] == 'x' {
			buf[6] = 's'
		} else {
			buf[6] = 'S'
		}
	}
	if e.Mode&unix.S_ISVTX != 0 {
		if buf[9] == 'x' {
			buf[9] = 't'
		} else {
			buf[9] = 'T'
		}
	}
	return string(buf[:])
}

// CatalogNode is an expandable directory or file node inside a snapshot's interactive browse tree.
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

// CatalogTree indexes a snapshot's catalog entries into an interactive hierarchy.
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
		rel := strings.Trim(strings.TrimPrefix(ent.Path, "./"), "/")
		if rel == "" || rel == "." {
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
// Returns an empty slice paired with fullRestore=true if the root node itself is fully marked.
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

func matchCatalogFilter(relPath, name, filter string) bool {
	if filter == "" {
		return true
	}
	if rx, err := regexp.Compile("(?i)" + filter); err == nil {
		return rx.MatchString(relPath) || rx.MatchString(name)
	}
	up := strings.ToUpper(filter)
	return strings.Contains(strings.ToUpper(relPath), up) || strings.Contains(strings.ToUpper(name), up)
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

	var walkFiltered func(n *CatalogNode)
	walkFiltered = func(n *CatalogNode) {
		if n != t.Root && matchCatalogFilter(n.RelPath, n.Name, filter) {
			out = append(out, n)
		}
		for _, ch := range n.Children {
			walkFiltered(ch)
		}
	}
	walkFiltered(t.Root)
	return out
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
		return candidates[i].Meta.Timestamp.Before(candidates[j].Meta.Timestamp)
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

// FileVersionInfo summarizes whether a specific relative path appears in a snapshot's catalog.
type FileVersionInfo struct {
	Snapshot      SnapshotRecord
	Entry         CatalogEntry
	Present       bool
	CatalogLoaded bool
}

// DumpProgress reports live throughput and byte counts during a filesystem dump.
type DumpProgress struct {
	Phase        string
	RawBytes     int64
	EstRawBytes  int64
	CipherBytes  int64
	SpeedBPS     float64
	CatalogCount int
}

// RestoreJob tracks persistent and live progress for local, SSH, FTPS/FTP, or S3 Glacier restore operations.
type RestoreJob struct {
	ID            string      `json:"id"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	Client        string      `json:"client"`
	TargetSlot    int         `json:"target_slot,omitempty"` // 0 = auto fastest READY target; 1..2 = explicit target slot
	SourceURI     string      `json:"source_uri,omitempty"`
	Archive       ArchiveMeta `json:"archive"`
	MountPoint    string      `json:"mount_point"`
	Tier          string      `json:"tier"`
	Mode          string      `json:"mode"`        // OVERWRITE | NEW_PATH
	TargetDest    string      `json:"target_dest"` // Destination file/dir/suffix when Mode == NEW_PATH
	MarkedPaths   []string    `json:"marked_paths"`
	FullSnapshot  bool        `json:"full_snapshot"`
	Status        string      `json:"status"`
	TotalBytes    int64       `json:"total_bytes"`
	DoneBytes     int64       `json:"done_bytes"`
	SpeedBPS      float64     `json:"speed_bps"`
	Message       string      `json:"message"`
	Error         string      `json:"error,omitempty"`
	RestoredCount int         `json:"restored_count"`
}

func (j *RestoreJob) Clone() RestoreJob {
	cp := *j
	if len(j.MarkedPaths) > 0 {
		cp.MarkedPaths = append([]string(nil), j.MarkedPaths...)
	}
	return cp
}

func (j RestoreJob) IsTerminal() bool {
	return j.Status == JobCompleted || j.Status == JobFailed
}

// Engine coordinates configuration, SSL cryptography, multi-target stores, catalogs, dumps, and staged restores.
type Engine struct {
	cfgMu      sync.RWMutex
	cfg        *Config
	configPath string

	catMu        sync.RWMutex
	catalogCache map[string]map[string]CatalogEntry // baseName -> relPath -> entry
	catalogOrder map[string][]CatalogEntry          // baseName -> ordered slice

	jobMu      sync.Mutex
	jobs       map[string]*RestoreJob
	runningIDs map[string]bool
	execMu     sync.Mutex // Serializes local staging/extraction executions
}

// NewEngine initializes the core Kerr engine.
func NewEngine(cfg *Config, configPath string) *Engine {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	cfg.Normalize()
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigFile
	}
	return &Engine{
		cfg:          cfg.Clone(),
		configPath:   configPath,
		catalogCache: make(map[string]map[string]CatalogEntry),
		catalogOrder: make(map[string][]CatalogEntry),
		jobs:         make(map[string]*RestoreJob),
		runningIDs:   make(map[string]bool),
	}
}

// ConfigSnapshot returns a safe copy of the active Config.
func (e *Engine) ConfigSnapshot() *Config {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.cfg.Clone()
}

// ConfigPath returns the active configuration file path.
func (e *Engine) ConfigPath() string {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.configPath
}

// ApplyRuntimeConfig updates the in-memory configuration without writing to disk.
func (e *Engine) ApplyRuntimeConfig(newCfg *Config) {
	if newCfg == nil {
		return
	}
	cp := newCfg.Clone()
	cp.Normalize()
	e.cfgMu.Lock()
	e.cfg = cp
	e.cfgMu.Unlock()
}

// UpdateAndSaveConfig validates, saves to disk (0600), and activates newCfg.
func (e *Engine) UpdateAndSaveConfig(newCfg *Config) error {
	if newCfg == nil {
		return errors.New("nil config")
	}
	cp := newCfg.Clone()
	cp.Normalize()
	path := e.ConfigPath()
	if err := SaveConfig(path, cp); err != nil {
		return err
	}
	if err := EnsureDirs(cp); err != nil {
		return err
	}
	e.cfgMu.Lock()
	e.cfg = cp
	e.cfgMu.Unlock()
	return nil
}

// NewStores builds all active TargetStores (1 or 2) from the current engine configuration.
func (e *Engine) NewStores(ctx context.Context) ([]TargetStore, error) {
	return NewTargetStores(ctx, e.ConfigSnapshot())
}

// SelectStores returns all active stores when targetSlot == 0, or the single requested slot (1 or 2).
func (e *Engine) SelectStores(ctx context.Context, targetSlot int) ([]TargetStore, error) {
	stores, err := e.NewStores(ctx)
	if err != nil {
		return nil, err
	}
	if targetSlot == 0 {
		return stores, nil
	}
	for _, st := range stores {
		if st.Slot() == targetSlot {
			return []TargetStore{st}, nil
		}
	}
	return nil, fmt.Errorf("target slot %d is not enabled (configured active targets: %d)", targetSlot, len(stores))
}

func sortStoresByPriority(stores []TargetStore, preferredSlot int) []TargetStore {
	ordered := append([]TargetStore(nil), stores...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if preferredSlot > 0 {
			pi := ordered[i].Slot() == preferredSlot
			pj := ordered[j].Slot() == preferredSlot
			if pi != pj {
				return pi
			}
		}
		if ordered[i].Priority() != ordered[j].Priority() {
			return ordered[i].Priority() < ordered[j].Priority()
		}
		return ordered[i].Slot() < ordered[j].Slot()
	})
	return ordered
}

// ResolveSSL resolves and validates the active OS SSL runtime (LibreSSL or OpenSSL).
func (e *Engine) ResolveSSL() (*SSLRuntime, error) {
	return ResolveSSLRuntime(e.ConfigSnapshot())
}

// EnsureKeyForClient loads or atomically creates the 0400 master keyfile for client.
func (e *Engine) EnsureKeyForClient(client string, createIfMissing bool) (*KeyMaterial, error) {
	cfg := e.ConfigSnapshot()
	keyPath := cfg.EffectiveKeyPath()
	if strings.TrimSpace(client) != "" && client != cfg.EffectiveClient() && strings.TrimSpace(cfg.KeyPath) == "" {
		keyPath = filepath.Join(cfg.EffectiveConfigDir(), strings.TrimSpace(client)+".key")
	}
	if createIfMissing {
		return LoadOrCreateKey(keyPath)
	}
	return LoadKey(keyPath)
}

type byteCounterWriter struct {
	w io.Writer
	n atomic.Int64
}

func (b *byteCounterWriter) Write(p []byte) (int, error) {
	n, err := b.w.Write(p)
	if n > 0 {
		b.n.Add(int64(n))
	}
	return n, err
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

// parseRestoreTVLine parses BSD `/sbin/restore -t -v` (`"dir     673920\t./account"`)
// and Linux e2fsprogs `restore -t -v` (`"dir \t    673920\t./account"`) lines without clobbering
// spaces or tabs embedded inside filenames.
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
	zr, err := zstd.NewReader(bytes.NewReader(compressed))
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

func writeAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp.kerr.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func formatTargetsLabel(stores []TargetStore) string {
	parts := make([]string, 0, len(stores))
	for _, st := range stores {
		parts = append(parts, strings.ToUpper(st.Driver()))
	}
	return strings.Join(parts, "+")
}

func sameSnapshotChain(a, b []SnapshotRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Meta.BaseName != b[i].Meta.BaseName || a[i].Meta.Level != b[i].Meta.Level {
			return false
		}
	}
	return true
}

type baselineResolution struct {
	effectiveLevel int
	fullDump       bool
	refTime        time.Time
	chain          []SnapshotRecord
	note           string
}

// resolveCommonTargetBaseline silently enforces cross-target incremental consistency across all active targets:
//  1. Explicit full (-d 0) -> new L0 on all targets.
//  2. Incremental (-d 1..9) -> newest matching incremental (< requestedLevel) complete on all targets with an
//     unbroken shared chain back to L0 and valid local driver state.
//  3. Fallback -> newest matching full (L0) complete on all targets with valid local driver state.
//  4. Remediation -> promote to new full (L0) when no shared baseline exists across all targets.
func resolveCommonTargetBaseline(
	ctx context.Context,
	cfg *Config,
	stores []TargetStore,
	client string,
	mnt *MountInfo,
	requestedLevel int,
) baselineResolution {
	if requestedLevel <= 0 {
		return baselineResolution{
			effectiveLevel: 0,
			fullDump:       true,
			note:           "explicit-L0",
		}
	}

	knownMounts, _ := ListMounts()
	mountSlug := strings.ReplaceAll(filepath.Clean(mnt.MountPoint), "/", "_")

	perTargetSnaps := make([][]SnapshotRecord, len(stores))
	perTargetByBase := make([]map[string]SnapshotRecord, len(stores))

	for i, st := range stores {
		snaps, err := st.ListSnapshots(ctx, client, knownMounts, false)
		if err != nil {
			Logf(cfg, "notice: target %d (%s) snapshot listing unavailable (%v); promoting mount=%s L%d->L0",
				st.Slot(), st.DisplayURI(client), err, mnt.MountPoint, requestedLevel)
			return baselineResolution{
				effectiveLevel: 0,
				fullDump:       true,
				note:           fmt.Sprintf("promoted-L%d->L0(target-%d-inventory-reset)", requestedLevel, st.Slot()),
			}
		}

		idxMap := make(map[string]SnapshotRecord)
		var mSnaps []SnapshotRecord
		for _, rec := range snaps {
			if rec.Meta.MountSlug == mountSlug && rec.IsComplete() && rec.HasAuthenticatedCatalog() {
				mSnaps = append(mSnaps, rec)
				idxMap[rec.Meta.BaseName] = rec
			}
		}
		if len(mSnaps) == 0 {
			return baselineResolution{
				effectiveLevel: 0,
				fullDump:       true,
				note:           fmt.Sprintf("promoted-L%d->L0(target-%d-missing-baseline)", requestedLevel, st.Slot()),
			}
		}
		perTargetSnaps[i] = mSnaps
		perTargetByBase[i] = idxMap
	}

	var commonSnaps []SnapshotRecord
	for _, rec := range perTargetSnaps[0] {
		shared := true
		for i := 1; i < len(stores); i++ {
			peer, ok := perTargetByBase[i][rec.Meta.BaseName]
			if !ok || peer.Meta.Level != rec.Meta.Level {
				shared = false
				break
			}
		}
		if shared {
			commonSnaps = append(commonSnaps, rec)
		}
	}

	if len(commonSnaps) == 0 {
		return baselineResolution{
			effectiveLevel: 0,
			fullDump:       true,
			note:           fmt.Sprintf("promoted-L%d->L0(no-matching-snapshots)", requestedLevel),
		}
	}

	sort.Slice(commonSnaps, func(i, j int) bool {
		if !commonSnaps[i].Meta.Timestamp.Equal(commonSnaps[j].Meta.Timestamp) {
			return commonSnaps[i].Meta.Timestamp.After(commonSnaps[j].Meta.Timestamp)
		}
		return commonSnaps[i].Meta.Level > commonSnaps[j].Meta.Level
	})

	tryCandidate := func(cand SnapshotRecord) (baselineResolution, bool) {
		chain := SnapshotChainForTarget(commonSnaps, cand)
		if len(chain) == 0 || chain[0].Meta.Level != 0 || chain[len(chain)-1].Meta.BaseName != cand.Meta.BaseName {
			return baselineResolution{}, false
		}

		// Verify every target resolves the exact same unbroken L0..cand chain and has no newer unshared L0.
		for i := range stores {
			tChain := SnapshotChainForTarget(perTargetSnaps[i], cand)
			if !sameSnapshotChain(chain, tChain) {
				return baselineResolution{}, false
			}
			for _, s := range perTargetSnaps[i] {
				if s.Meta.Level == 0 && s.Meta.Timestamp.After(cand.Meta.Timestamp) {
					return baselineResolution{}, false
				}
			}
		}

		refTime, localCap, ok := CheckLocalBaseline(cfg, mnt, chain)
		if !ok {
			return baselineResolution{}, false
		}

		effLevel := requestedLevel
		baseLevel := cand.Meta.Level
		if localCap > baseLevel && localCap < effLevel {
			effLevel = localCap
		}
		// If any target holds an unshared intermediate incremental newer than cand at < effLevel,
		// clamp effLevel down so the new shared dump cleanly supersedes that orphaned branch on all targets.
		for i := range stores {
			for _, s := range perTargetSnaps[i] {
				if s.Meta.BaseName != cand.Meta.BaseName &&
					s.Meta.Timestamp.After(cand.Meta.Timestamp) &&
					s.Meta.Level > baseLevel &&
					s.Meta.Level < effLevel {
					effLevel = s.Meta.Level
				}
			}
		}

		note := fmt.Sprintf("anchor=%s(L%d)", cand.Meta.BaseName, cand.Meta.Level)
		if effLevel != requestedLevel {
			note = fmt.Sprintf("remediated-L%d->L%d(%s)", requestedLevel, effLevel, note)
		}
		return baselineResolution{
			effectiveLevel: effLevel,
			fullDump:       false,
			refTime:        refTime,
			chain:          chain,
			note:           note,
		}, true
	}

	// Step 1: Newest matching incremental (1 <= level < requestedLevel) valid across all targets + local driver.
	for _, cand := range commonSnaps {
		if cand.Meta.Level >= 1 && cand.Meta.Level < requestedLevel {
			if res, ok := tryCandidate(cand); ok {
				return res
			}
		}
	}

	// Step 2: Newest matching full (L0) valid across all targets + local driver.
	for _, cand := range commonSnaps {
		if cand.Meta.Level == 0 {
			if res, ok := tryCandidate(cand); ok {
				return res
			}
		}
	}

	// Step 3: No shared baseline valid across all targets + local state -> silently promote to new full (L0).
	return baselineResolution{
		effectiveLevel: 0,
		fullDump:       true,
		note:           fmt.Sprintf("promoted-L%d->L0(baseline-exhausted)", requestedLevel),
	}
}

// alignDumpSecondBoundary advances past the next whole-second wall-clock tick (+20ms coarse-clock guard)
// before taking a snapshot or launching dump(8), ensuring pre-existing sub-second mtimes are strictly < dumpStartTime
// while post-snapshot writes in the new second are >= dumpStartTime.
func alignDumpSecondBoundary(ctx context.Context) (time.Time, error) {
	now := time.Now()
	nextSecUnix := now.Unix() + 1
	dumpStart := time.Unix(nextSecUnix, 0).In(now.Location())
	wakeAt := time.Unix(nextSecUnix, 20*int64(time.Millisecond))

	for {
		rem := time.Until(wakeAt)
		if rem <= 0 {
			return dumpStart, nil
		}
		timer := time.NewTimer(rem)
		select {
		case <-ctx.Done():
			timer.Stop()
			return time.Time{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// RunDump executes a full or incremental filesystem dump, resolves a shared baseline across all configured targets,
// compresses via zstd, encrypts via ChaCha20+PBKDF2, signs with domain-bound HMAC-SHA256, and streams concurrently
// to 1 or 2 targets (S3, Local/NFS/CIFS, SSH, FTPS/FTP).
func (e *Engine) RunDump(ctx context.Context, mountPoint string, level int, onProgress func(DumpProgress)) (*ArchiveMeta, bool, error) {
	if level < 0 || level > 9 {
		return nil, false, fmt.Errorf("invalid dump level %d (must be 0..9)", level)
	}
	cfg := e.ConfigSnapshot()
	if err := cfg.ValidateTargets(); err != nil {
		return nil, false, err
	}
	if err := EnsureDirs(cfg); err != nil {
		return nil, false, err
	}
	sslRT, err := ResolveSSLRuntime(cfg)
	if err != nil {
		return nil, false, err
	}

	lock, err := AcquireLock(cfg.EffectiveLockFile())
	if err != nil {
		return nil, false, err
	}
	defer lock.Release()

	mnt, err := ResolveMount(mountPoint)
	if err != nil {
		return nil, false, err
	}
	if err := ValidateDumpMount(mnt); err != nil {
		return nil, false, err
	}

	km, err := e.EnsureKeyForClient(cfg.EffectiveClient(), true)
	if err != nil {
		return nil, false, err
	}
	defer km.Wipe()

	stores, err := NewTargetStores(ctx, cfg)
	if err != nil {
		return nil, false, err
	}

	client := cfg.EffectiveClient()
	// Preflight all configured targets before resolving shared baselines or starting dump subprocesses.
	for _, st := range stores {
		if onProgress != nil {
			onProgress(DumpProgress{Phase: fmt.Sprintf("Checking target %d (%s)", st.Slot(), st.Driver())})
		}
		if tErr := st.TestConnection(ctx, client); tErr != nil {
			return nil, true, fmt.Errorf("target %d (%s) preflight failed: %w", st.Slot(), st.DisplayURI(client), tErr)
		}
	}

	if onProgress != nil && level > 0 {
		onProgress(DumpProgress{Phase: "Syncing baseline across target(s)"})
	}
	base := resolveCommonTargetBaseline(ctx, cfg, stores, client, mnt, level)
	effectiveLevel := base.effectiveLevel
	fullDump := base.fullDump
	refTime := base.refTime

	if onProgress != nil {
		onProgress(DumpProgress{Phase: "Scanning inodes"})
	}
	changed, estBytes, err := ScanMountChanges(mnt, refTime, fullDump)
	if err != nil {
		return nil, false, err
	}
	if !fullDump && !changed {
		_ = ReconcileLocalBaseline(cfg, mnt, base.chain, refTime, false)
		Logf(cfg, "dump skipped (no changes): mount=%s fs=%s req_level=%d level=%d since=%s sync=%s",
			mnt.MountPoint, mnt.FSType, level, effectiveLevel, refTime.Format(time.RFC3339), base.note)
		return nil, false, nil
	}

	dumpStartTime, err := alignDumpSecondBoundary(ctx)
	if err != nil {
		return nil, false, err
	}

	dumpDatesPath := cfg.EffectiveDumpDatesPath()
	origDumpDates, origDumpDatesErr := os.ReadFile(dumpDatesPath)
	restoreOrigDumpDates := func() {
		if origDumpDatesErr == nil {
			_ = os.WriteFile(dumpDatesPath, origDumpDates, 0664)
		} else if errors.Is(origDumpDatesErr, os.ErrNotExist) {
			_ = os.Remove(dumpDatesPath)
		}
	}

	if rErr := ReconcileLocalBaseline(cfg, mnt, base.chain, refTime, fullDump); rErr != nil {
		Logf(cfg, "warning: local baseline reconcile (%s) failed: %v", dumpDatesPath, rErr)
	}

	meta := FormatArchiveBase(dumpStartTime, client, mnt.MountPoint, effectiveLevel)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pipe, err := BuildDumpPipeline(runCtx, cfg, mnt, meta, effectiveLevel, refTime, fullDump)
	if err != nil {
		restoreOrigDumpDates()
		return nil, true, err
	}

	var cleanupOnce sync.Once
	cleanupPipe := func() {
		if pipe != nil && pipe.Cleanup != nil {
			cleanupOnce.Do(func() {
				if cErr := pipe.Cleanup(); cErr != nil {
					Logf(cfg, "warning: pipeline cleanup (%s) failed: %v", pipe.DriverName, cErr)
				}
			})
		}
	}
	defer cleanupPipe()

	catalogRoot := mnt.MountPoint
	if strings.TrimSpace(pipe.CatalogRoot) != "" {
		catalogRoot = pipe.CatalogRoot
	}

	targetsLabel := formatTargetsLabel(stores)
	Logf(cfg, "starting dump (%s): archive=%s mount=%s req_level=%d level=%d sync=%s targets=%s ssl=%q est_bytes=%d",
		pipe.DriverName, meta.BaseName, mnt.MountPoint, level, effectiveLevel, base.note, targetsLabel, sslRT.Summary(), estBytes)

	var dumpStderr bytes.Buffer
	pipe.DumpCmd.Stderr = &dumpStderr
	dumpStdout, err := pipe.DumpCmd.StdoutPipe()
	if err != nil {
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("attach dump stdout: %w", err)
	}

	catPipeR, catPipeW, err := os.Pipe()
	if err != nil {
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("create TOC pipe: %w", err)
	}
	pipe.TocCmd.Stdin = catPipeR
	var tocStderr bytes.Buffer
	pipe.TocCmd.Stderr = &tocStderr
	tocStdout, err := pipe.TocCmd.StdoutPipe()
	if err != nil {
		_ = catPipeR.Close()
		_ = catPipeW.Close()
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("attach TOC stdout: %w", err)
	}

	encPlainR, encPlainW := io.Pipe()
	encStream, err := NewEncryptStream(runCtx, sslRT, km, meta.DataKey, encPlainR)
	if err != nil {
		_ = catPipeR.Close()
		_ = catPipeW.Close()
		_ = encPlainR.Close()
		_ = encPlainW.Close()
		restoreOrigDumpDates()
		return nil, true, err
	}
	defer encStream.Close()

	if err := pipe.DumpCmd.Start(); err != nil {
		_ = catPipeR.Close()
		_ = catPipeW.Close()
		_ = encPlainR.Close()
		_ = encPlainW.Close()
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("start %s (%s): %w", pipe.DriverName, pipe.DumpCmd.Path, err)
	}
	if err := pipe.TocCmd.Start(); err != nil {
		_ = catPipeR.Close()
		_ = catPipeW.Close()
		_ = encPlainR.Close()
		_ = encPlainW.Close()
		if pipe.DumpCmd.Process != nil {
			_ = pipe.DumpCmd.Process.Kill()
		}
		_ = pipe.DumpCmd.Wait()
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("start TOC reader (%s): %w", pipe.TocCmd.Path, err)
	}
	// Hand sole ownership of the read descriptor to TocCmd; os/exec spawns zero stdin-copier goroutine.
	_ = catPipeR.Close()

	var catalogCount atomic.Int64
	var rawDumpBytes atomic.Int64
	var uploadFailed atomic.Bool
	var upstreamFailed atomic.Bool

	type catResult struct {
		entries []CatalogEntry
		err     error
	}
	catCh := make(chan catResult, 1)
	go func() {
		entries, parseErr := pipe.ParseTOC(tocStdout, catalogRoot, &catalogCount)
		_, _ = io.Copy(io.Discard, tocStdout)
		waitErr := pipe.TocCmd.Wait()
		if parseErr == nil && waitErr != nil {
			parseErr = fmt.Errorf("TOC reader (%s) failed: %w (%s)",
				pipe.DriverName, waitErr, strings.TrimSpace(tocStderr.String()))
		}
		catCh <- catResult{entries: entries, err: parseErr}
	}()

	var (
		cachedCatRes catResult
		waitCatOnce  sync.Once
	)
	waitCat := func() catResult {
		waitCatOnce.Do(func() {
			cachedCatRes = <-catCh
		})
		return cachedCatRes
	}

	markUpstreamFailure := func(err error) {
		if !uploadFailed.Load() {
			upstreamFailed.Store(true)
		}
		_ = encPlainW.CloseWithError(err)
	}

	pumpErrCh := make(chan error, 1)
	go func() {
		zw, zErr := zstd.NewWriter(encPlainW, zstd.WithWindowSize(8<<20), zstd.WithEncoderLevel(zstd.SpeedDefault))
		if zErr != nil {
			_ = catPipeW.Close()
			markUpstreamFailure(zErr)
			if pipe.DumpCmd.Process != nil {
				_ = pipe.DumpCmd.Process.Kill()
			}
			_ = pipe.DumpCmd.Wait()
			pumpErrCh <- zErr
			return
		}
		countedZstd := &byteCounterWriter{w: zw}
		buf := make([]byte, 64*1024)
		catOpen := true
		var pumpErr error

		for {
			n, rErr := dumpStdout.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				rawDumpBytes.Add(int64(n))
				if catOpen {
					if _, cwErr := catPipeW.Write(chunk); cwErr != nil {
						catOpen = false
						_ = catPipeW.Close()
					}
				}
				if _, zwErr := countedZstd.Write(chunk); zwErr != nil {
					pumpErr = fmt.Errorf("compress dump stream: %w", zwErr)
					break
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				pumpErr = fmt.Errorf("read dump stream: %w", rErr)
				break
			}
		}

		if catOpen {
			_ = catPipeW.Close()
		}
		if pumpErr != nil {
			_ = zw.Close()
			markUpstreamFailure(pumpErr)
			if pipe.DumpCmd.Process != nil {
				_ = pipe.DumpCmd.Process.Kill()
			}
			_ = pipe.DumpCmd.Wait()
			pumpErrCh <- pumpErr
			return
		}

		if closeErr := zw.Close(); closeErr != nil {
			fErr := fmt.Errorf("finalize zstd stream: %w", closeErr)
			markUpstreamFailure(fErr)
			_ = pipe.DumpCmd.Wait()
			pumpErrCh <- fErr
			return
		}
		if dumpWaitErr := pipe.DumpCmd.Wait(); dumpWaitErr != nil {
			wErr := fmt.Errorf("%s failed: %w (%s)", pipe.DriverName, dumpWaitErr, strings.TrimSpace(dumpStderr.String()))
			markUpstreamFailure(wErr)
			pumpErrCh <- wErr
			return
		}
		if cr := waitCat(); cr.err != nil {
			markUpstreamFailure(cr.err)
			pumpErrCh <- cr.err
			return
		}
		_ = encPlainW.Close()
		pumpErrCh <- nil
	}()

	stopProg := make(chan struct{})
	var progWG sync.WaitGroup
	if onProgress != nil {
		progWG.Add(1)
		go func() {
			defer progWG.Done()
			start := time.Now()
			tk := time.NewTicker(250 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopProg:
					return
				case <-tk.C:
					raw := rawDumpBytes.Load()
					elapsed := time.Since(start).Seconds()
					var bps float64
					if elapsed > 0 {
						bps = float64(raw) / elapsed
					}
					onProgress(DumpProgress{
						Phase:        fmt.Sprintf("Streaming %s (L%d) -> zstd -> %s -> %s", pipe.DriverName, effectiveLevel, sslRT.Provider, targetsLabel),
						RawBytes:     raw,
						EstRawBytes:  estBytes,
						CipherBytes:  encStream.CiphertextBytes(),
						SpeedBPS:     bps,
						CatalogCount: int(catalogCount.Load()),
					})
				}
			}
		}()
	}

	rollbackRemoteBundle := func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		for _, st := range stores {
			_ = st.DeleteSnapshot(cleanCtx, meta)
		}
	}

	uploadErr := UploadArchiveFanOut(runCtx, stores, meta.DataKey, encStream)
	close(stopProg)
	progWG.Wait()

	if uploadErr != nil {
		uploadFailed.Store(true)
		cancel()
		_ = encPlainR.CloseWithError(uploadErr)
		_ = encStream.Close()
		pumpErr := <-pumpErrCh
		_ = waitCat()
		cleanupPipe()
		restoreOrigDumpDates()
		if upstreamFailed.Load() && pumpErr != nil {
			return nil, true, pumpErr
		}
		return nil, true, uploadErr
	}

	if pumpErr := <-pumpErrCh; pumpErr != nil {
		cancel()
		_ = waitCat()
		cleanupPipe()
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, pumpErr
	}

	catRes := waitCat()
	cleanupPipe()
	if catRes.err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, catRes.err
	}

	// Upload domain-bound HMAC-SHA256 for the archive across all active targets.
	_, dataHMACRec, err := encStream.SumHMAC()
	if err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, err
	}
	if err := PutMetadataFanOut(ctx, stores, meta.DataHMAC, dataHMACRec); err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, err
	}

	// Compress, cache locally (0600), encrypt, sign, and upload catalog to all active targets.
	if onProgress != nil {
		onProgress(DumpProgress{
			Phase:        fmt.Sprintf("Uploading authenticated catalog (%s)", targetsLabel),
			RawBytes:     rawDumpBytes.Load(),
			EstRawBytes:  estBytes,
			CipherBytes:  encStream.CiphertextBytes(),
			CatalogCount: len(catRes.entries),
		})
	}

	compressedCat, err := encodeCatalogZstd(catRes.entries)
	if err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, err
	}
	localCachePath := filepath.Join(cfg.CatalogCacheDir(client), meta.BaseName+"_list.zst")
	if err := writeAtomic0600(localCachePath, compressedCat); err != nil {
		Logf(cfg, "warning: local catalog cache write failed (%s): %v", localCachePath, err)
	}

	cipherCat, listHMACRec, err := EncryptAndSignBytes(ctx, sslRT, km, meta.ListKey, compressedCat)
	if err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, fmt.Errorf("encrypt catalog: %w", err)
	}
	if err := PutMetadataFanOut(ctx, stores, meta.ListKey, cipherCat); err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, err
	}
	if err := PutMetadataFanOut(ctx, stores, meta.ListHMAC, listHMACRec); err != nil {
		rollbackRemoteBundle()
		restoreOrigDumpDates()
		return nil, true, err
	}

	if pipe.RecordDumpDates {
		if uErr := UpdateDumpDate(dumpDatesPath, mnt, effectiveLevel, dumpStartTime); uErr != nil {
			Logf(cfg, "warning: dumpdates update (%s) failed: %v", dumpDatesPath, uErr)
		}
	}

	e.cacheCatalogInMemory(meta.BaseName, catRes.entries)
	Logf(cfg, "dump complete (%s): archive=%s req_level=%d level=%d sync=%s targets=%s raw_bytes=%d cipher_bytes=%d entries=%d",
		pipe.DriverName, meta.BaseName, level, effectiveLevel, base.note, targetsLabel, rawDumpBytes.Load(), encStream.CiphertextBytes(), len(catRes.entries))
	return &meta, true, nil
}

func (e *Engine) cacheCatalogInMemory(baseName string, entries []CatalogEntry) {
	byPath := make(map[string]CatalogEntry, len(entries))
	for _, ent := range entries {
		byPath[ent.Path] = ent
	}
	e.catMu.Lock()
	e.catalogCache[baseName] = byPath
	e.catalogOrder[baseName] = entries
	e.catMu.Unlock()
}

// CachedCatalogEntries returns an already-loaded snapshot catalog from memory without network or disk I/O.
func (e *Engine) CachedCatalogEntries(baseName string) ([]CatalogEntry, bool) {
	e.catMu.RLock()
	defer e.catMu.RUnlock()
	entries, ok := e.catalogOrder[baseName]
	return entries, ok
}

// LoadCatalog loads a snapshot's file catalog from memory, local 0600 cache, or the highest-priority target store
// (verifying domain-bound HMAC-SHA256 before caching).
func (e *Engine) LoadCatalog(ctx context.Context, meta ArchiveMeta, preferredSlot int) ([]CatalogEntry, error) {
	if entries, ok := e.CachedCatalogEntries(meta.BaseName); ok {
		return entries, nil
	}

	cfg := e.ConfigSnapshot()
	localCachePath := filepath.Join(cfg.CatalogCacheDir(meta.Client), meta.BaseName+"_list.zst")
	if rawLocal, err := os.ReadFile(localCachePath); err == nil && len(rawLocal) > 0 {
		if entries, decErr := decodeCatalogZstd(rawLocal); decErr == nil {
			e.cacheCatalogInMemory(meta.BaseName, entries)
			return entries, nil
		}
	}

	sslRT, err := ResolveSSLRuntime(cfg)
	if err != nil {
		return nil, err
	}
	km, err := e.EnsureKeyForClient(meta.Client, false)
	if err != nil {
		return nil, fmt.Errorf("load key for client %s: %w", meta.Client, err)
	}
	defer km.Wipe()

	stores, err := NewTargetStores(ctx, cfg)
	if err != nil {
		return nil, err
	}
	ordered := sortStoresByPriority(stores, preferredSlot)

	var lastErr error
	for _, store := range ordered {
		cipherCat, gErr := store.GetBytes(ctx, meta.ListKey, MaxCatalogBytes)
		if gErr != nil {
			lastErr = gErr
			continue
		}
		hmacRec, hErr := store.GetBytes(ctx, meta.ListHMAC, 4096)
		if hErr != nil {
			lastErr = fmt.Errorf("fetch catalog HMAC (%s) from target %d: %w", meta.ListHMAC, store.Slot(), hErr)
			continue
		}
		compressedCat, vErr := VerifyAndDecryptBytes(ctx, sslRT, km, meta.ListKey, cipherCat, hmacRec)
		if vErr != nil {
			return nil, vErr
		}
		entries, dErr := decodeCatalogZstd(compressedCat)
		if dErr != nil {
			return nil, dErr
		}
		_ = writeAtomic0600(localCachePath, compressedCat)
		e.cacheCatalogInMemory(meta.BaseName, entries)
		return entries, nil
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no target stores available to load catalog")
}

// FileHistory inspects cached catalogs across snapshots of the same mountpoint to show version history for relPath.
func (e *Engine) FileHistory(mountSnapshots []SnapshotRecord, relPath string) []FileVersionInfo {
	relPath = strings.Trim(strings.TrimPrefix(relPath, "./"), "/")
	e.catMu.RLock()
	defer e.catMu.RUnlock()

	out := make([]FileVersionInfo, 0, len(mountSnapshots))
	for _, snap := range mountSnapshots {
		byPath, loaded := e.catalogCache[snap.Meta.BaseName]
		if !loaded {
			out = append(out, FileVersionInfo{Snapshot: snap, CatalogLoaded: false})
			continue
		}
		if relPath == "" {
			out = append(out, FileVersionInfo{
				Snapshot:      snap,
				Present:       true,
				CatalogLoaded: true,
			})
			continue
		}
		ent, ok := byPath[relPath]
		out = append(out, FileVersionInfo{
			Snapshot:      snap,
			Entry:         ent,
			Present:       ok,
			CatalogLoaded: true,
		})
	}
	return out
}

func newJobID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("job_%s_%s", time.Now().Format("20060102_150405"), hex.EncodeToString(b[:]))
}

func (e *Engine) saveJobLocked(job *RestoreJob) error {
	cfg := e.ConfigSnapshot()
	path := filepath.Join(cfg.JobsDir(), job.ID+".json")
	payload, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	return writeAtomic0600(path, payload)
}

// LoadJobs loads persisted RestoreJob records from `/var/db/kerr/jobs/*.json`.
func (e *Engine) LoadJobs() error {
	cfg := e.ConfigSnapshot()
	if err := EnsureDirs(cfg); err != nil {
		return err
	}
	entries, err := os.ReadDir(cfg.JobsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	e.jobMu.Lock()
	defer e.jobMu.Unlock()

	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		full := filepath.Join(cfg.JobsDir(), de.Name())
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var job RestoreJob
		if err := json.Unmarshal(raw, &job); err != nil || job.ID == "" {
			continue
		}
		if !e.runningIDs[job.ID] && (job.Status == JobDownloading || job.Status == JobVerifying || job.Status == JobCommitting) {
			job.Status = JobQueued
			job.SpeedBPS = 0
			job.Message = "Interrupted previously; queued to retry"
			_ = e.saveJobLocked(&job)
		}
		e.jobs[job.ID] = &job
	}
	return nil
}

// JobsSnapshot returns all RestoreJobs sorted newest-first.
func (e *Engine) JobsSnapshot() []RestoreJob {
	e.jobMu.Lock()
	defer e.jobMu.Unlock()

	list := make([]RestoreJob, 0, len(e.jobs))
	for _, j := range e.jobs {
		list = append(list, j.Clone())
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.After(list[j].CreatedAt)
	})
	return list
}

// EnqueueRestoreJob creates, persists, and returns a new RestoreJob ready for execution or Glacier thaw.
// When targetSlot == 0, stepJob automatically selects the fastest READY target holding the archive.
func (e *Engine) EnqueueRestoreJob(
	client string,
	targetSlot int,
	archive ArchiveMeta,
	mountPoint string,
	tier string,
	mode string,
	targetDest string,
	markedPaths []string,
	fullSnapshot bool,
) (*RestoreJob, error) {
	cfg := e.ConfigSnapshot()
	if err := EnsureDirs(cfg); err != nil {
		return nil, err
	}
	cleanMount := filepath.Clean(mountPoint)
	if cleanMount == "" || cleanMount == "." {
		cleanMount = archive.MountGuess
	}
	if mode != RestoreModeOverwrite {
		mode = RestoreModeNewPath
	}
	if mode == RestoreModeNewPath && strings.TrimSpace(targetDest) == "" {
		return nil, errors.New("NEW_PATH restore mode requires a non-empty target filename/path/suffix")
	}

	now := time.Now()
	job := &RestoreJob{
		ID:           newJobID(),
		CreatedAt:    now,
		UpdatedAt:    now,
		Client:       client,
		TargetSlot:   targetSlot,
		Archive:      archive,
		MountPoint:   cleanMount,
		Tier:         cfg.EffectiveTier(tier),
		Mode:         mode,
		TargetDest:   strings.TrimSpace(targetDest),
		MarkedPaths:  append([]string(nil), markedPaths...),
		FullSnapshot: fullSnapshot || len(markedPaths) == 0,
		Status:       JobQueued,
		Message:      "Queued — checking target archive availability",
	}

	e.jobMu.Lock()
	e.jobs[job.ID] = job
	err := e.saveJobLocked(job)
	cp := job.Clone()
	e.jobMu.Unlock()
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// DeleteJob removes a non-running job record from memory and `/var/db/kerr/jobs/`.
func (e *Engine) DeleteJob(id string) error {
	cfg := e.ConfigSnapshot()
	e.jobMu.Lock()
	defer e.jobMu.Unlock()

	if e.runningIDs[id] {
		return errors.New("cannot delete an actively running job")
	}
	delete(e.jobs, id)
	path := filepath.Join(cfg.JobsDir(), id+".json")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RetryJob resets a FAILED job back to QUEUED and triggers background processing.
func (e *Engine) RetryJob(ctx context.Context, id string) error {
	e.jobMu.Lock()
	job, ok := e.jobs[id]
	if !ok {
		e.jobMu.Unlock()
		return errors.New("job not found")
	}
	if e.runningIDs[id] {
		e.jobMu.Unlock()
		return errors.New("job is already running")
	}
	job.Status = JobQueued
	job.Error = ""
	job.DoneBytes = 0
	job.SpeedBPS = 0
	job.UpdatedAt = time.Now()
	job.Message = "Queued for retry"
	_ = e.saveJobLocked(job)
	e.jobMu.Unlock()

	e.StartJobAsync(ctx, id)
	return nil
}

// StartJobAsync launches background processing for a specific RestoreJob if not already active.
func (e *Engine) StartJobAsync(ctx context.Context, id string) {
	e.jobMu.Lock()
	if e.runningIDs[id] {
		e.jobMu.Unlock()
		return
	}
	if _, ok := e.jobs[id]; !ok {
		e.jobMu.Unlock()
		return
	}
	e.runningIDs[id] = true
	e.jobMu.Unlock()

	go func() {
		defer func() {
			e.jobMu.Lock()
			delete(e.runningIDs, id)
			e.jobMu.Unlock()
		}()
		_ = e.stepJob(ctx, id, nil)
	}()
}

// PollAndRunPendingJobs checks all QUEUED and THAWING jobs synchronously (used by `-J` cron mode and TUI poll),
// and runs a lock-guarded once-daily sweep for stale incomplete multipart uploads and orphaned temp files.
func (e *Engine) PollAndRunPendingJobs(ctx context.Context) error {
	if err := e.LoadJobs(); err != nil {
		return err
	}
	jobs := e.JobsSnapshot()
	var firstErr error
	for i := len(jobs) - 1; i >= 0; i-- {
		j := jobs[i]
		if j.Status != JobQueued && j.Status != JobThawing {
			continue
		}
		e.jobMu.Lock()
		if e.runningIDs[j.ID] {
			e.jobMu.Unlock()
			continue
		}
		e.runningIDs[j.ID] = true
		e.jobMu.Unlock()

		err := e.stepJob(ctx, j.ID, nil)

		e.jobMu.Lock()
		delete(e.runningIDs, j.ID)
		e.jobMu.Unlock()

		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if ctx.Err() == nil {
		e.maybeSweepStaleOrphans(ctx)
	}
	return firstErr
}

// maybeSweepStaleOrphans performs a best-effort 24-hour-throttled sweep of incomplete S3 multipart uploads
// and stranded target temporary files strictly under `<client>/` when no local backup or restore holds kerr.lock.
func (e *Engine) maybeSweepStaleOrphans(ctx context.Context) {
	cfg := e.ConfigSnapshot()
	targets, err := cfg.ConfiguredTargets()
	if err != nil || len(targets) == 0 {
		return
	}
	client := cfg.EffectiveClient()
	if client == "" {
		return
	}

	stampPath := cfg.PruneStampFile()
	if st, sErr := os.Stat(stampPath); sErr == nil && time.Since(st.ModTime()) < DefaultAutoPruneInterval {
		return
	}

	if !e.execMu.TryLock() {
		return
	}
	defer e.execMu.Unlock()

	lock, err := AcquireLock(cfg.EffectiveLockFile())
	if err != nil {
		return
	}
	defer lock.Release()

	anyChecked := false
	s3Failed := false
	hasS3 := false
	nonS3Failed := false

	for i, tc := range targets {
		if ctx.Err() != nil {
			return
		}
		isS3 := tc.DriverKind() == TargetTypeS3
		if isS3 {
			hasS3 = true
		}

		st, sErr := NewTargetStore(ctx, i+1, tc)
		if sErr != nil {
			if isS3 {
				s3Failed = true
			} else {
				nonS3Failed = true
			}
			Logf(cfg, "warning: daily orphan sweep skipped target %d (%s): %v", i+1, tc.Type, sErr)
			continue
		}

		reaped, pErr := st.PruneIncompleteUploads(ctx, client, DefaultAutoPruneMinAge)
		for _, u := range reaped {
			Logf(cfg, "auto-pruned stale incomplete upload on target %d (%s): key=%s id=%s size=%d initiated=%s",
				st.Slot(), st.DisplayURI(client), u.Key, u.UploadID, u.Size, u.Initiated.Format(time.RFC3339))
		}
		if pErr != nil {
			if isS3 {
				s3Failed = true
			} else {
				nonS3Failed = true
			}
			Logf(cfg, "warning: daily orphan sweep error on target %d (%s): %v", st.Slot(), st.DisplayURI(client), pErr)
			continue
		}

		anyChecked = true
		if s3st, ok := st.(*S3Store); ok {
			if _, staleBucket, oldest, bErr := s3st.BucketIncompleteSummary(ctx, DefaultAutoPruneMinAge); bErr == nil && staleBucket > 0 {
				Logf(cfg, "notice: s3://%s/ still contains %d stale incomplete multipart upload(s) outside %s/ (oldest=%s); inspect with 'kerr -c ALL -q MULTIPART'",
					s3st.BucketName(), staleBucket, client, oldest.Format(time.RFC3339))
			}
		}
	}

	if anyChecked && !s3Failed && (hasS3 || !nonS3Failed) {
		_ = writeAtomic0600(stampPath, []byte(time.Now().Format(time.RFC3339)+"\n"))
	}
}

// PruneTargetOrphans acquires the local kerr lock and aborts/removes incomplete S3 multipart uploads
// and stranded temporary files at least minAge old across the selected target(s).
// Pass scopeClient == "" (via `-c ALL`) to sweep across all client prefixes on the target.
func (e *Engine) PruneTargetOrphans(ctx context.Context, targetSlot int, scopeClient string, minAge time.Duration) ([]TargetOrphanResult, error) {
	cfg := e.ConfigSnapshot()
	if err := cfg.ValidateTargets(); err != nil {
		return nil, err
	}
	if err := EnsureDirs(cfg); err != nil {
		return nil, err
	}

	e.execMu.Lock()
	defer e.execMu.Unlock()

	lock, err := AcquireLock(cfg.EffectiveLockFile())
	if err != nil {
		return nil, err
	}
	defer lock.Release()

	stores, err := e.SelectStores(ctx, targetSlot)
	if err != nil {
		return nil, err
	}

	results := make([]TargetOrphanResult, 0, len(stores))
	var firstErr error
	for _, st := range stores {
		uri := st.DisplayURI(scopeClient)
		reaped, pErr := st.PruneIncompleteUploads(ctx, scopeClient, minAge)
		for _, u := range reaped {
			Logf(cfg, "pruned incomplete upload on target %d (%s): key=%s id=%s size=%d initiated=%s",
				st.Slot(), uri, u.Key, u.UploadID, u.Size, u.Initiated.Format(time.RFC3339))
		}
		results = append(results, TargetOrphanResult{
			Slot:       st.Slot(),
			Driver:     st.Driver(),
			DisplayURI: uri,
			Reaped:     reaped,
		})
		if pErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("target %d (%s): %w", st.Slot(), uri, pErr)
		}
	}

	if firstErr == nil && targetSlot == 0 && minAge <= DefaultAutoPruneMinAge {
		_ = writeAtomic0600(cfg.PruneStampFile(), []byte(time.Now().Format(time.RFC3339)+"\n"))
	}
	return results, firstErr
}

func (e *Engine) updateJob(id string, persist bool, fn func(j *RestoreJob)) RestoreJob {
	e.jobMu.Lock()
	defer e.jobMu.Unlock()
	j, ok := e.jobs[id]
	if !ok {
		return RestoreJob{}
	}
	fn(j)
	j.UpdatedAt = time.Now()
	if persist {
		_ = e.saveJobLocked(j)
	}
	return j.Clone()
}

func escapeRestoreGlob(relPath string) string {
	var sb strings.Builder
	sb.Grow(len(relPath) + 4)
	sb.WriteString("./")
	for i := 0; i < len(relPath); i++ {
		ch := relPath[i]
		switch ch {
		case '\\', '*', '?', '[':
			sb.WriteByte('\\')
		}
		sb.WriteByte(ch)
	}
	return sb.String()
}

func applyStatMetadata(dst string, st *unix.Stat_t) {
	if st == nil {
		return
	}
	rawMode := uint32(st.Mode)
	_ = os.Lchown(dst, int(st.Uid), int(st.Gid))
	if (rawMode & unix.S_IFMT) != unix.S_IFLNK {
		_ = os.Chmod(dst, os.FileMode(rawMode&07777))
	}
	atim, mtim, _ := statTimespecs(st)
	ts := []unix.Timespec{atim, mtim}
	_ = unix.UtimesNanoAt(unix.AT_FDCWD, dst, ts, unix.AT_SYMLINK_NOFOLLOW)
}

func copySingleFileCrossFS(src, dst string, st *unix.Stat_t) error {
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
		applyStatMetadata(dst, st)
		return nil

	case unix.S_IFIFO:
		_ = os.Remove(dst)
		if err := unix.Mkfifo(dst, rawMode&07777); err != nil {
			return err
		}
		applyStatMetadata(dst, st)
		return nil

	case unix.S_IFCHR, unix.S_IFBLK:
		_ = os.Remove(dst)
		if err := mknodSpecial(dst, rawMode, uint64(st.Rdev)); err != nil {
			return err
		}
		applyStatMetadata(dst, st)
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
		applyStatMetadata(tmpDst, st)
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
	var st unix.Stat_t
	if err := unix.Lstat(src, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("lstat staged path %s: %w", src, err)
	}

	rawMode := uint32(st.Mode)
	if (rawMode & unix.S_IFMT) != unix.S_IFDIR {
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
				if cErr := copySingleFileCrossFS(src, dst, &st); cErr != nil {
					return cErr
				}
				_ = os.Remove(src)
			} else {
				return fmt.Errorf("commit %s -> %s: %w", src, dst, err)
			}
		}
		restoreCommittedFlags(dst, &st, savedFlags)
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
		if err := commitNode(filepath.Join(src, name), filepath.Join(dst, name), count); err != nil {
			return err
		}
	}
	applyStatMetadata(dst, &st)
	restoreCommittedFlags(dst, &st, savedFlags)
	return nil
}

func resolveNewPathTarget(mountPoint, relPath, rawDest string, multiItem bool) string {
	dest := strings.TrimSpace(rawDest)
	origFull := filepath.Join(mountPoint, relPath)

	if !strings.Contains(dest, "/") && (strings.HasPrefix(dest, ".") || strings.HasPrefix(dest, "~")) {
		return origFull + dest
	}

	if multiItem {
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(mountPoint, dest)
		}
		return filepath.Join(dest, relPath)
	}

	if !strings.Contains(dest, "/") {
		return filepath.Join(filepath.Dir(origFull), dest)
	}
	if !filepath.IsAbs(dest) {
		dest = filepath.Join(mountPoint, dest)
	}
	if strings.HasSuffix(rawDest, "/") {
		return filepath.Join(dest, filepath.Base(relPath))
	}
	if st, err := os.Stat(dest); err == nil && st.IsDir() {
		return filepath.Join(dest, filepath.Base(relPath))
	}
	return dest
}

func (e *Engine) resolveJobStore(ctx context.Context, cfg *Config, jobSnap RestoreJob) (TargetStore, *ObjectStatus, error) {
	stores, err := NewTargetStores(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	if jobSnap.TargetSlot > 0 {
		for _, st := range stores {
			if st.Slot() == jobSnap.TargetSlot {
				headSt, hErr := st.HeadStatus(ctx, jobSnap.Archive.DataKey)
				if hErr != nil {
					return nil, nil, hErr
				}
				return st, headSt, nil
			}
		}
		return nil, nil, fmt.Errorf("target slot %d is not enabled", jobSnap.TargetSlot)
	}

	ordered := sortStoresByPriority(stores, 0)
	var fallbackStore TargetStore
	var fallbackHead *ObjectStatus
	var firstErr error

	for _, st := range ordered {
		headSt, hErr := st.HeadStatus(ctx, jobSnap.Archive.DataKey)
		if hErr != nil {
			if firstErr == nil {
				firstErr = hErr
			}
			continue
		}
		if headSt.GlacierState == GlacierReady {
			return st, headSt, nil
		}
		if fallbackStore == nil {
			fallbackStore = st
			fallbackHead = headSt
		}
	}

	if fallbackStore != nil {
		return fallbackStore, fallbackHead, nil
	}
	if firstErr != nil {
		return nil, nil, firstErr
	}
	return nil, nil, errors.New("archive not found on any configured target")
}

func (e *Engine) stepJob(ctx context.Context, id string, onProgress func(RestoreJob)) error {
	e.jobMu.Lock()
	jobPtr, exists := e.jobs[id]
	if !exists {
		e.jobMu.Unlock()
		return errors.New("job not found")
	}
	jobSnap := jobPtr.Clone()
	e.jobMu.Unlock()

	notify := func(j RestoreJob) {
		if onProgress != nil {
			onProgress(j)
		}
	}

	cfg := e.ConfigSnapshot()

	// 1. Resolve target store & archive readiness before acquiring local execution lock.
	store, headSt, err := e.resolveJobStore(ctx, cfg, jobSnap)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Archive not found or target unreachable"
		})
		notify(snap)
		return err
	}

	srcURI := store.DisplayURI(jobSnap.Client)
	if headSt.GlacierState != GlacierReady {
		thawState, thawErr := store.RequestThaw(ctx, jobSnap.Archive.DataKey, jobSnap.Tier, DefaultRestoreDays)
		if thawErr != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = thawErr.Error()
				j.Message = "Glacier RestoreObject request failed"
			})
			notify(snap)
			return thawErr
		}
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobThawing
			j.SourceURI = srcURI
			j.TotalBytes = headSt.Size
			j.Message = fmt.Sprintf("Glacier %s thaw in progress (%s tier)", headSt.StorageClass, j.Tier)
		})
		notify(snap)
		if thawState != GlacierReady {
			return nil
		}
	}

	// 2. Archive is READY: serialize local mount staging & verification.
	e.execMu.Lock()
	defer e.execMu.Unlock()

	lock, err := AcquireLock(cfg.EffectiveLockFile())
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.SourceURI = srcURI
			j.Message = "Waiting for active local kerr lock (" + err.Error() + ")"
		})
		notify(snap)
		return err
	}
	defer lock.Release()

	sslRT, err := ResolveSSLRuntime(cfg)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "SSL runtime resolution failed"
		})
		notify(snap)
		return err
	}

	km, err := e.EnsureKeyForClient(jobSnap.Client, false)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Keyfile load failed"
		})
		notify(snap)
		return err
	}
	defer km.Wipe()

	hmacRaw, err := store.GetBytes(ctx, jobSnap.Archive.DataHMAC, 4096)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Missing archive .hmac record on target"
		})
		notify(snap)
		return err
	}
	expectedMAC, err := ParseHMACRecord(hmacRaw, jobSnap.Archive.DataKey)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Invalid archive .hmac record"
		})
		notify(snap)
		return err
	}

	if st, statErr := os.Stat(jobSnap.MountPoint); statErr != nil || !st.IsDir() {
		mErr := fmt.Errorf("target mountpoint %s does not exist or is not a directory", jobSnap.MountPoint)
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = mErr.Error()
			j.Message = mErr.Error()
		})
		notify(snap)
		return mErr
	}

	stageDir := filepath.Join(jobSnap.MountPoint, ".kerr_stage_"+jobSnap.ID)
	removeStageDirAll(stageDir)
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Failed to create 0700 staging directory"
		})
		notify(snap)
		return err
	}
	defer func() {
		removeStageDirAll(stageDir)
	}()

	srcBody, contentLen, err := store.OpenStream(ctx, jobSnap.Archive.DataKey)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Failed to open target archive stream"
		})
		notify(snap)
		return err
	}
	defer srcBody.Close()
	if contentLen <= 0 && headSt.Size > 0 {
		contentLen = headSt.Size
	}

	snap := e.updateJob(id, true, func(j *RestoreJob) {
		j.Status = JobDownloading
		j.SourceURI = srcURI
		j.TotalBytes = contentLen
		j.DoneBytes = 0
		j.Message = fmt.Sprintf("Streaming %s -> HMAC-SHA256 -> %s -> zstd -> staging", strings.ToUpper(store.Driver()), sslRT.Provider)
	})
	notify(snap)

	decStream, err := NewDecryptStream(ctx, sslRT, km, jobSnap.Archive.DataKey, expectedMAC, srcBody)
	if err != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Failed to start decryption stream"
		})
		notify(snap)
		return err
	}
	defer decStream.Close()

	zstdDec, err := zstd.NewReader(decStream, zstd.WithDecoderConcurrency(1))
	if err != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Failed to initialize zstd decoder"
		})
		notify(snap)
		return err
	}
	var closeZstdOnce sync.Once
	closeZstd := func() {
		closeZstdOnce.Do(func() {
			zstdDec.Close()
		})
	}
	defer closeZstd()

	// Peek 512-byte decompressed header (without consuming bytes) so each OS auto-selects restore, xfsrestore, or tar.
	peekReader := bufio.NewReaderSize(zstdDec, 64*1024)
	magicHeader, peekErr := peekReader.Peek(512)
	if len(magicHeader) == 0 && peekErr != nil && peekErr != io.EOF {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = peekErr.Error()
			j.Message = "Stream decryption/decompression failed on archive header"
		})
		notify(snap)
		return peekErr
	}

	restoreCmd, err := BuildRestoreCmd(ctx, magicHeader, stageDir, jobSnap.MountPoint, jobSnap.MarkedPaths, jobSnap.FullSnapshot)
	if err != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = err.Error()
		})
		notify(snap)
		return err
	}

	resStdinR, resStdinW, err := os.Pipe()
	if err != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Failed to create restore stdin pipe"
		})
		notify(snap)
		return err
	}
	restoreCmd.Stdin = resStdinR
	var restoreStderr bytes.Buffer
	restoreCmd.Stderr = &restoreStderr

	if err := restoreCmd.Start(); err != nil {
		_ = resStdinR.Close()
		_ = resStdinW.Close()
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Failed to start restore tool"
		})
		notify(snap)
		return err
	}
	_ = resStdinR.Close()

	copyErrCh := make(chan error, 1)
	go func() {
		_, cErr := io.Copy(resStdinW, peekReader)
		_ = resStdinW.Close()
		copyErrCh <- cErr
	}()

	stopProg := make(chan struct{})
	var progWG sync.WaitGroup
	progWG.Add(1)
	go func() {
		defer progWG.Done()
		start := time.Now()
		tk := time.NewTicker(250 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopProg:
				return
			case <-tk.C:
				done := decStream.CiphertextBytesRead()
				elapsed := time.Since(start).Seconds()
				var bps float64
				if elapsed > 0 {
					bps = float64(done) / elapsed
				}
				cur := e.updateJob(id, false, func(j *RestoreJob) {
					j.DoneBytes = done
					j.SpeedBPS = bps
				})
				notify(cur)
			}
		}
	}()

	restoreWaitErr := restoreCmd.Wait()
	copyErr := <-copyErrCh
	closeZstd()

	if restoreWaitErr != nil && !IsBenignRestoreExit(restoreCmd, restoreWaitErr, restoreStderr.String(), jobSnap.MarkedPaths, jobSnap.FullSnapshot) {
		close(stopProg)
		progWG.Wait()
		errMsg := fmt.Errorf("%s failed: %w (%s)", filepath.Base(restoreCmd.Path), restoreWaitErr, strings.TrimSpace(restoreStderr.String()))
		if copyErr != nil && !errors.Is(copyErr, io.ErrClosedPipe) && !errors.Is(copyErr, unix.EPIPE) {
			errMsg = fmt.Errorf("%v (stream error: %v)", errMsg, copyErr)
		}
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = errMsg.Error()
			j.Message = "Staging extraction failed; live filesystem untouched"
		})
		notify(snap)
		return errMsg
	}

	if copyErr != nil && !errors.Is(copyErr, io.ErrClosedPipe) && !errors.Is(copyErr, unix.EPIPE) {
		close(stopProg)
		progWG.Wait()
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = copyErr.Error()
			j.Message = "Stream decompression error; staging discarded"
		})
		notify(snap)
		return copyErr
	}

	// 3. Enforce full-object HMAC-SHA256 authenticity BEFORE moving any staged file into place.
	snap = e.updateJob(id, false, func(j *RestoreJob) {
		j.Status = JobVerifying
		j.Message = "Verifying full-archive HMAC-SHA256 before committing files"
	})
	notify(snap)

	verifyErr := decStream.VerifyComplete()
	close(stopProg)
	progWG.Wait()

	if verifyErr != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = verifyErr.Error()
			j.Message = "CRITICAL: HMAC-SHA256 verification failed! Staging wiped, zero files touched"
		})
		notify(snap)
		Logf(cfg, "SECURITY ALERT: restore HMAC verification failed for %s (%s): %v", jobSnap.Archive.DataKey, srcURI, verifyErr)
		return verifyErr
	}

	// 4. Authenticated commit from staging directory to target paths.
	snap = e.updateJob(id, false, func(j *RestoreJob) {
		j.Status = JobCommitting
		j.DoneBytes = j.TotalBytes
		j.Message = "HMAC verified — committing staged files to target paths"
	})
	notify(snap)

	restoredCount := 0
	if jobSnap.FullSnapshot || len(jobSnap.MarkedPaths) == 0 {
		dstRoot := jobSnap.MountPoint
		if jobSnap.Mode == RestoreModeNewPath {
			dstRoot = jobSnap.TargetDest
			if !filepath.IsAbs(dstRoot) {
				dstRoot = filepath.Join(jobSnap.MountPoint, dstRoot)
			}
		}
		if err := commitNode(stageDir, dstRoot, &restoredCount); err != nil {
			snap = e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.Error = err.Error()
				j.Message = "Commit from staging failed"
			})
			notify(snap)
			return err
		}
	} else {
		multiItem := len(jobSnap.MarkedPaths) > 1
		for _, rel := range jobSnap.MarkedPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(rel, "./"), "/")
			if cleanRel == "" {
				continue
			}
			src := filepath.Join(stageDir, cleanRel)
			var dst string
			if jobSnap.Mode == RestoreModeNewPath {
				dst = resolveNewPathTarget(jobSnap.MountPoint, cleanRel, jobSnap.TargetDest, multiItem)
			} else {
				dst = filepath.Join(jobSnap.MountPoint, cleanRel)
			}
			if err := commitNode(src, dst, &restoredCount); err != nil {
				snap = e.updateJob(id, true, func(j *RestoreJob) {
					j.Status = JobFailed
					j.Error = err.Error()
					j.Message = fmt.Sprintf("Commit failed on %s", cleanRel)
				})
				notify(snap)
				return err
			}
		}
	}

	snap = e.updateJob(id, true, func(j *RestoreJob) {
		j.Status = JobCompleted
		j.DoneBytes = j.TotalBytes
		j.SpeedBPS = 0
		j.RestoredCount = restoredCount
		j.Message = fmt.Sprintf("Verified & restored from %s (%s mode, %d file items)", strings.ToUpper(store.Driver()), j.Mode, restoredCount)
	})
	notify(snap)
	Logf(cfg, "restore complete: job=%s source=%s archive=%s mode=%s items=%d",
		id, srcURI, jobSnap.Archive.BaseName, jobSnap.Mode, restoredCount)
	return nil
}

// RunCLIRestore executes a CLI restore (`kerr [-g 1|2] -r <archive> -m <mount> [-t Standard|Bulk] [-o <dest>]`),
// automatically preferring READY local/SSH/FTPS targets unless targetSlot > 0 is specified, and polling Glacier thaws when needed.
func (e *Engine) RunCLIRestore(
	ctx context.Context,
	targetSlot int,
	archiveArg string,
	mountPoint string,
	tier string,
	targetDest string,
	onProgress func(RestoreJob),
) error {
	cfg := e.ConfigSnapshot()
	if err := cfg.ValidateTargets(); err != nil {
		return err
	}
	if strings.TrimSpace(mountPoint) == "" {
		return errors.New("mountpoint (-m) is required for restore")
	}

	mounts, _ := ListMounts()
	meta, ok := ParseArchiveBase(cfg.EffectiveClient(), archiveArg, mounts)
	if !ok {
		return fmt.Errorf("cannot parse archive name %q", archiveArg)
	}

	mode := RestoreModeOverwrite
	if strings.TrimSpace(targetDest) != "" {
		mode = RestoreModeNewPath
	}

	job, err := e.EnqueueRestoreJob(meta.Client, targetSlot, meta, mountPoint, tier, mode, targetDest, nil, true)
	if err != nil {
		return err
	}

	for {
		if err := e.stepJob(ctx, job.ID, onProgress); err != nil {
			return err
		}
		var latest RestoreJob
		for _, j := range e.JobsSnapshot() {
			if j.ID == job.ID {
				latest = j
				break
			}
		}
		if latest.Status == JobCompleted {
			return nil
		}
		if latest.Status == JobFailed {
			return errors.New(latest.Error)
		}
		if onProgress != nil {
			onProgress(latest)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Minute):
		}
	}
}
