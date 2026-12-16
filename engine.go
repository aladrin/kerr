//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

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
	JobCancelled   = "CANCELLED"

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

// OriginTargetSlot pairs a validated TargetConfig with its original 1-based enabled slot number.
type OriginTargetSlot struct {
	Slot   int
	Config TargetConfig
}

// DumpPipeline encapsulates OS- and filesystem-specific dump, TOC, in-process PAX stream, and snapshot cleanup hooks.
type DumpPipeline struct {
	DriverName      string
	DumpCmd         *exec.Cmd
	TocCmd          *exec.Cmd
	StreamDump      func(ctx context.Context, w io.Writer, countAtomic *atomic.Int64) ([]CatalogEntry, error)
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

// RestoreJob tracks persistent and live progress for local, SSH, FTPS/FTP, S3 Glacier, and cross-peer restore operations.
type RestoreJob struct {
	ID              string      `json:"id"`
	CreatedAt       time.Time   `json:"created_at"`
	UpdatedAt       time.Time   `json:"updated_at"`
	Client          string      `json:"client"`
	OriginClient    string      `json:"origin_client,omitempty"`
	DestClient      string      `json:"dest_client,omitempty"`
	Controller      string      `json:"controller,omitempty"`
	TargetSlot      int         `json:"target_slot,omitempty"` // 0 = auto highest-ranked READY target; 1..2 = explicit target slot
	SourceURI       string      `json:"source_uri,omitempty"`
	Archive         ArchiveMeta `json:"archive"`
	MountPoint      string      `json:"mount_point"`
	Tier            string      `json:"tier"`
	Mode            string      `json:"mode"`                        // OVERWRITE | NEW_PATH
	TargetDest      string      `json:"target_dest"`                 // Destination file/dir/suffix when Mode == NEW_PATH
	TargetDestExact bool        `json:"target_dest_exact,omitempty"` // Pre-resolved single-item chain destination
	SandboxConfined bool        `json:"sandbox_confined,omitempty"`
	HasForeignLease bool        `json:"has_foreign_lease,omitempty"`
	DetachedWorker  bool        `json:"detached_worker,omitempty"`
	WorkerPID       int         `json:"worker_pid,omitempty"`
	StagePath       string      `json:"stage_path,omitempty"`
	MarkedPaths     []string    `json:"marked_paths"`
	FullSnapshot    bool        `json:"full_snapshot"`
	Status          string      `json:"status"`
	TotalBytes      int64       `json:"total_bytes"`
	DoneBytes       int64       `json:"done_bytes"`
	SpeedBPS        float64     `json:"speed_bps"`
	Message         string      `json:"message"`
	Error           string      `json:"error,omitempty"`
	RestoredCount   int         `json:"restored_count"`
}

// PeerRestoreJobSpec defines parameters for queuing a local, sandboxed, or cross-peer restore job.
type PeerRestoreJobSpec struct {
	OriginClient    string
	Controller      string
	TargetSlot      int
	Archive         ArchiveMeta
	MountPoint      string
	Tier            string
	Mode            string
	TargetDest      string
	TargetDestExact bool
	MarkedPaths     []string
	FullSnapshot    bool
	SandboxConfined bool
	ForeignKeyHex   string
	ForeignTargets  []TargetConfig
}

func (j *RestoreJob) Clone() RestoreJob {
	cp := *j
	if len(j.MarkedPaths) > 0 {
		cp.MarkedPaths = append([]string(nil), j.MarkedPaths...)
	}
	return cp
}

func (j RestoreJob) IsTerminal() bool {
	return j.Status == JobCompleted || j.Status == JobFailed || j.Status == JobCancelled
}

// Engine coordinates configuration, SSL/ChaCha20 cryptography, multi-target stores, peer sessions, catalogs, dumps, and staged restores.
type Engine struct {
	cfgMu      sync.RWMutex
	cfg        *Config
	configPath string

	peerMu        sync.RWMutex
	unsealedPeers map[string]*UnsealedPeerSession
	rpcClients    map[string]io.Closer

	catMu        sync.RWMutex
	catalogCache map[string]map[string]CatalogEntry // baseName -> relPath -> entry
	catalogOrder map[string][]CatalogEntry          // baseName -> ordered slice

	jobMu      sync.Mutex
	jobs       map[string]*RestoreJob
	runningIDs map[string]bool
	cancelFns  map[string]context.CancelFunc
	execMu     sync.Mutex // Serializes local staging/extraction executions

	lockMu       sync.Mutex
	heldLock     *FileLock
	heldLockPath string
	heldLockRefs int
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
		cfg:           cfg.Clone(),
		configPath:    configPath,
		unsealedPeers: make(map[string]*UnsealedPeerSession),
		rpcClients:    make(map[string]io.Closer),
		catalogCache:  make(map[string]map[string]CatalogEntry),
		catalogOrder:  make(map[string][]CatalogEntry),
		jobs:          make(map[string]*RestoreJob),
		runningIDs:    make(map[string]bool),
		cancelFns:     make(map[string]context.CancelFunc),
	}
}

// Close releases any cached SSH peer RPC pipes, active local lock handles, and wipes unsealed foreign keys from RAM.
func (e *Engine) Close() {
	e.ClearUnsealedPeers("")
	e.peerMu.Lock()
	for k, c := range e.rpcClients {
		if c != nil {
			_ = c.Close()
		}
		delete(e.rpcClients, k)
	}
	e.peerMu.Unlock()

	e.lockMu.Lock()
	fl := e.heldLock
	e.heldLock = nil
	e.heldLockPath = ""
	e.heldLockRefs = 0
	e.lockMu.Unlock()
	if fl != nil {
		_ = fl.Release()
	}
}

// AcquireImmediateLock acquires the configured local kerr lock without waiting (maxWait = 0),
// supporting safe in-process re-entrancy when the same Engine already holds the lock.
func (e *Engine) AcquireImmediateLock(ctx context.Context) (func() error, error) {
	rel, _, err := e.acquireProcessLock(ctx, 0, nil)
	return rel, err
}

func (e *Engine) acquireProcessLock(
	ctx context.Context,
	maxWait time.Duration,
	onWait func(holderPID string),
) (func() error, time.Duration, error) {
	lockPath := filepath.Clean(e.ConfigSnapshot().EffectiveLockFile())

	e.lockMu.Lock()
	if e.heldLock != nil && e.heldLockRefs > 0 && e.heldLockPath == lockPath {
		e.heldLockRefs++
		e.lockMu.Unlock()
		var once sync.Once
		return func() error {
			var relErr error
			once.Do(func() {
				relErr = e.releaseProcessLock()
			})
			return relErr
		}, 0, nil
	}
	e.lockMu.Unlock()

	fl, err := AcquireLockWait(ctx, lockPath, maxWait, onWait)
	if err != nil {
		return nil, 0, err
	}

	e.lockMu.Lock()
	if e.heldLock != nil && e.heldLockRefs > 0 && e.heldLockPath == lockPath {
		e.heldLockRefs++
		e.lockMu.Unlock()
		_ = fl.Release()
		var once sync.Once
		return func() error {
			var relErr error
			once.Do(func() {
				relErr = e.releaseProcessLock()
			})
			return relErr
		}, fl.Waited(), nil
	}
	e.heldLock = fl
	e.heldLockPath = lockPath
	e.heldLockRefs = 1
	e.lockMu.Unlock()

	var once sync.Once
	return func() error {
		var relErr error
		once.Do(func() {
			relErr = e.releaseProcessLock()
		})
		return relErr
	}, fl.Waited(), nil
}

func (e *Engine) releaseProcessLock() error {
	e.lockMu.Lock()
	if e.heldLockRefs <= 0 {
		e.lockMu.Unlock()
		return nil
	}
	e.heldLockRefs--
	if e.heldLockRefs > 0 {
		e.lockMu.Unlock()
		return nil
	}
	fl := e.heldLock
	e.heldLock = nil
	e.heldLockPath = ""
	e.lockMu.Unlock()
	if fl != nil {
		return fl.Release()
	}
	return nil
}

func (e *Engine) isActiveDetachedWorkerPID(pidStr string) bool {
	pidStr = strings.TrimSpace(pidStr)
	if pidStr == "" {
		return false
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 || !isProcessAliveKerr(pid) {
		return false
	}
	cfg := e.ConfigSnapshot()
	entries, err := os.ReadDir(cfg.JobsDir())
	if err != nil {
		return false
	}
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(cfg.JobsDir(), name))
		if rErr != nil {
			continue
		}
		var job RestoreJob
		if json.Unmarshal(raw, &job) != nil {
			continue
		}
		if job.DetachedWorker && !job.IsTerminal() && job.WorkerPID == pid {
			return true
		}
	}
	return false
}

// ProbeInteractiveLock performs an immediate non-blocking lock check before launching the TUI,
// failing fast if another local kerr command (-m, -J, -r, -P, -D) holds kerr.lock while permitting
// TUI launch when the lock holder is a detached background --run-job restore worker.
func (e *Engine) ProbeInteractiveLock(ctx context.Context) error {
	rel, err := e.AcquireImmediateLock(ctx)
	if err == nil {
		_ = rel()
		return nil
	}
	var busyErr *AlreadyRunningError
	if errors.As(err, &busyErr) && e.isActiveDetachedWorkerPID(busyErr.HolderPID) {
		return nil
	}
	return err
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

// UpdateAndSaveConfig validates, saves to disk (0600), activates newCfg, and refreshes local peer registry metadata.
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
	_ = ensurePeersStoragePerms(cp)
	e.cfgMu.Lock()
	e.cfg = cp
	e.cfgMu.Unlock()

	_, _ = RefreshSelfPeerState(context.Background(), cp, "")
	return nil
}

// SetUnsealedPeer caches a foreign peer's unsealed key and target configuration in controller RAM only.
func (e *Engine) SetUnsealedPeer(client string, km *KeyMaterial, targets []TargetConfig, trustMode string) {
	clean := strings.TrimSpace(client)
	if clean == "" || km == nil {
		return
	}
	clonedTargets := make([]TargetConfig, 0, len(targets))
	for _, t := range targets {
		clonedTargets = append(clonedTargets, t.Clone())
	}
	e.peerMu.Lock()
	if prev, ok := e.unsealedPeers[clean]; ok && prev != nil {
		prev.Wipe()
	}
	e.unsealedPeers[clean] = &UnsealedPeerSession{
		Client:    clean,
		Key:       km.Clone(),
		Targets:   clonedTargets,
		UnsealAt:  time.Now(),
		TrustMode: NormalizePeerTrustMode(trustMode),
	}
	e.peerMu.Unlock()
}

// HasUnsealedPeer reports whether a foreign peer's key is currently unsealed in controller RAM.
func (e *Engine) HasUnsealedPeer(client string) bool {
	clean := strings.TrimSpace(client)
	e.peerMu.RLock()
	sess, ok := e.unsealedPeers[clean]
	has := ok && sess != nil && sess.Key != nil
	e.peerMu.RUnlock()
	return has
}

func (e *Engine) rawForeignTargets(cfg *Config, cleanOrigin string, leaseTargets []TargetConfig) []TargetConfig {
	var rawTargets []TargetConfig
	if len(leaseTargets) > 0 {
		for _, t := range leaseTargets {
			rawTargets = append(rawTargets, t.Clone())
		}
	}
	if len(rawTargets) == 0 {
		e.peerMu.RLock()
		if sess, ok := e.unsealedPeers[cleanOrigin]; ok && sess != nil && len(sess.Targets) > 0 {
			for _, t := range sess.Targets {
				rawTargets = append(rawTargets, t.Clone())
			}
		}
		e.peerMu.RUnlock()
	}
	if len(rawTargets) == 0 {
		if env, err := LoadEscrowEnvelope(cfg, cleanOrigin); err == nil && env != nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustUnlocked {
			if poolKM, pErr := EnsurePoolKey(cfg, false); pErr == nil {
				if payload, km, uErr := UnsealEscrowBundle(context.Background(), env, "", poolKM); uErr == nil {
					for _, t := range payload.Targets {
						rawTargets = append(rawTargets, t.Clone())
					}
					payload.Wipe()
					km.Wipe()
				}
				poolKM.Wipe()
			}
		}
	}
	if len(rawTargets) == 0 {
		if reg, err := LoadPeerRegistry(cfg); err == nil && reg != nil {
			if peer, ok := reg.Peers[cleanOrigin]; ok && len(peer.Targets) > 0 {
				for _, t := range peer.Targets {
					rawTargets = append(rawTargets, t.Clone())
				}
			}
		}
	}
	return rawTargets
}

func enrichForeignTargetSlots(cfg *Config, rawTargets []TargetConfig) []OriginTargetSlot {
	localTargets, _ := cfg.ConfiguredTargets()
	var out []OriginTargetSlot
	enabledSlot := 0
	for _, tc := range rawTargets {
		if !tc.IsEnabled() {
			continue
		}
		enabledSlot++
		if enabledSlot > MaxTargets {
			break
		}
		cp := tc.Clone()
		cp.Normalize(defaultAWSRegion(), os.Getenv("AWS_PROFILE"))
		if cp.DriverKind() == TargetTypeS3 && cp.SecretAccessKey == "" {
			for _, lt := range localTargets {
				if lt.DriverKind() == TargetTypeS3 &&
					strings.EqualFold(lt.Bucket, cp.Bucket) &&
					strings.EqualFold(lt.Endpoint, cp.Endpoint) {
					if cp.AccessKeyID == "" || cp.AccessKeyID == lt.AccessKeyID {
						cp.AccessKeyID = lt.AccessKeyID
						cp.SecretAccessKey = lt.SecretAccessKey
						if cp.AWSProfile == "" {
							cp.AWSProfile = lt.AWSProfile
						}
						break
					}
				}
			}
		}
		out = append(out, OriginTargetSlot{
			Slot:   enabledSlot,
			Config: cp,
		})
	}
	return out
}

// ExportOriginCredentials returns a peer's hex master key and active TargetConfigs from RAM or unlocked pool escrow,
// preserving original 1-based target slot order so job leases retain deterministic slot numbering.
func (e *Engine) ExportOriginCredentials(ctx context.Context, originClient string) (string, []TargetConfig, error) {
	cfg := e.ConfigSnapshot()
	clean := strings.TrimSpace(originClient)
	if clean == "" || clean == cfg.EffectiveClient() {
		km, err := e.EnsureKeyForClient(cfg.EffectiveClient(), false)
		if err != nil {
			return "", nil, err
		}
		defer km.Wipe()
		hexBytes, err := km.EncodeHex()
		if err != nil {
			return "", nil, err
		}
		defer clear(hexBytes)
		targets, err := cfg.ConfiguredTargets()
		return strings.TrimSpace(string(hexBytes)), targets, err
	}

	exportConfigs := func(raw []TargetConfig) ([]TargetConfig, error) {
		enriched := enrichForeignTargetSlots(cfg, raw)
		if len(enriched) > 0 {
			out := make([]TargetConfig, len(enriched))
			for i := range enriched {
				out[i] = enriched[i].Config
			}
			return out, nil
		}
		return cfg.ActiveTargets()
	}

	e.peerMu.RLock()
	if sess, ok := e.unsealedPeers[clean]; ok && sess != nil && sess.Key != nil {
		kmCopy := sess.Key.Clone()
		tCopy := make([]TargetConfig, len(sess.Targets))
		for i := range sess.Targets {
			tCopy[i] = sess.Targets[i].Clone()
		}
		e.peerMu.RUnlock()
		defer kmCopy.Wipe()
		hexBytes, err := kmCopy.EncodeHex()
		if err != nil {
			return "", nil, err
		}
		defer clear(hexBytes)
		raw := tCopy
		if len(raw) == 0 {
			raw = e.rawForeignTargets(cfg, clean, nil)
		}
		targets, _ := exportConfigs(raw)
		return strings.TrimSpace(string(hexBytes)), targets, nil
	}
	e.peerMu.RUnlock()

	km, err := e.EnsureKeyForClient(clean, false)
	if err != nil {
		return "", nil, fmt.Errorf("origin %s key is sealed or unavailable (unseal peer first): %w", clean, err)
	}
	defer km.Wipe()
	hexBytes, err := km.EncodeHex()
	if err != nil {
		return "", nil, err
	}
	defer clear(hexBytes)
	targets, tErr := exportConfigs(e.rawForeignTargets(cfg, clean, nil))
	return strings.TrimSpace(string(hexBytes)), targets, tErr
}

// ClearUnsealedPeers wipes and drops one (or all when client == "") unsealed peer sessions from RAM.
func (e *Engine) ClearUnsealedPeers(client string) {
	clean := strings.TrimSpace(client)
	e.peerMu.Lock()
	defer e.peerMu.Unlock()
	if clean == "" {
		for k, sess := range e.unsealedPeers {
			if sess != nil {
				sess.Wipe()
			}
			delete(e.unsealedPeers, k)
		}
		return
	}
	if sess, ok := e.unsealedPeers[clean]; ok {
		if sess != nil {
			sess.Wipe()
		}
		delete(e.unsealedPeers, clean)
	}
}

// UnsealPeerIntoSession unseals `<db_dir>/peers/<client>.escrow` using `passphrase` (or `pool.key` when unlocked)
// and caches the key + target credentials in controller RAM.
func (e *Engine) UnsealPeerIntoSession(ctx context.Context, client, passphrase string) (string, error) {
	cfg := e.ConfigSnapshot()
	env, err := LoadEscrowEnvelope(cfg, client)
	if err != nil {
		return "", err
	}
	var poolKM *KeyMaterial
	if NormalizePeerTrustMode(env.TrustMode) == PeerTrustUnlocked {
		poolKM, err = EnsurePoolKey(cfg, false)
		if err != nil {
			return "", err
		}
		defer poolKM.Wipe()
	}
	payload, km, err := UnsealEscrowBundle(ctx, env, passphrase, poolKM)
	if err != nil {
		return "", err
	}
	fp := km.Fingerprint()
	e.SetUnsealedPeer(env.Client, km, payload.Targets, env.TrustMode)
	payload.Wipe()
	km.Wipe()
	return fp, nil
}

// NewStores builds all active TargetStores (1 or 2) from the current engine configuration.
func (e *Engine) NewStores(ctx context.Context) ([]TargetStore, error) {
	return NewTargetStores(ctx, e.ConfigSnapshot())
}

// ResolveTargetSlotsForOrigin resolves usable OriginTargetSlots for originClient while preserving
// each target's original 1-based enabled slot number from config.json / peers.json / .escrow:
//  1. Explicit job lease / RAM-unsealed session / unlocked pool.key escrow targets (skipping non-shared `local`).
//  2. Sanitized `peers.json` targets enriched with matching local S3 credentials when `SecretAccessKey` is empty.
//  3. Local `cfg.ActiveTargets()` fallback for unmanaged prefixes sharing this host's own target.
func (e *Engine) ResolveTargetSlotsForOrigin(originClient string, leaseTargets []TargetConfig) ([]OriginTargetSlot, error) {
	cfg := e.ConfigSnapshot()
	cleanOrigin := strings.TrimSpace(originClient)
	if cleanOrigin == "" || cleanOrigin == cfg.EffectiveClient() {
		targets, err := cfg.ActiveTargets()
		if err != nil {
			return nil, err
		}
		out := make([]OriginTargetSlot, len(targets))
		for i, tc := range targets {
			out[i] = OriginTargetSlot{Slot: i + 1, Config: tc}
		}
		return out, nil
	}

	rawTargets := e.rawForeignTargets(cfg, cleanOrigin, leaseTargets)
	enriched := enrichForeignTargetSlots(cfg, rawTargets)
	var usable []OriginTargetSlot
	for _, item := range enriched {
		if item.Config.DriverKind() == TargetTypeLocal && !item.Config.SharedMount {
			continue
		}
		if item.Config.Validate() == nil {
			usable = append(usable, item)
		}
	}
	if len(usable) > 0 {
		return usable, nil
	}

	targets, err := cfg.ActiveTargets()
	if err != nil {
		return nil, err
	}
	out := make([]OriginTargetSlot, len(targets))
	for i, tc := range targets {
		out[i] = OriginTargetSlot{Slot: i + 1, Config: tc}
	}
	return out, nil
}

// ResolveTargetConfigsForOrigin resolves usable TargetConfigs for originClient.
func (e *Engine) ResolveTargetConfigsForOrigin(originClient string, leaseTargets []TargetConfig) ([]TargetConfig, error) {
	slots, err := e.ResolveTargetSlotsForOrigin(originClient, leaseTargets)
	if err != nil {
		return nil, err
	}
	out := make([]TargetConfig, len(slots))
	for i := range slots {
		out[i] = slots[i].Config
	}
	return out, nil
}

// StoresForOrigin builds TargetStores for originClient and optional targetSlot (0 = all, 1..2 = specific 1-based slot).
func (e *Engine) StoresForOrigin(ctx context.Context, originClient string, targetSlot int, leaseTargets []TargetConfig) ([]TargetStore, error) {
	slots, err := e.ResolveTargetSlotsForOrigin(originClient, leaseTargets)
	if err != nil {
		return nil, err
	}
	if targetSlot > 0 {
		for _, item := range slots {
			if item.Slot == targetSlot {
				st, sErr := NewTargetStore(ctx, item.Slot, item.Config)
				if sErr != nil {
					return nil, sErr
				}
				return []TargetStore{st}, nil
			}
		}
		return nil, fmt.Errorf("target slot %d is not enabled or accessible for %s (available targets: %d)", targetSlot, originClient, len(slots))
	}

	stores := make([]TargetStore, 0, len(slots))
	for _, item := range slots {
		st, sErr := NewTargetStore(ctx, item.Slot, item.Config)
		if sErr != nil {
			return nil, sErr
		}
		stores = append(stores, st)
	}
	return stores, nil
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

// ResolveSSL resolves and validates the active OS SSL/ChaCha20 runtime.
func (e *Engine) ResolveSSL() (*SSLRuntime, error) {
	return ResolveSSLRuntime(e.ConfigSnapshot())
}

// EnsureKeyForClient resolves a client's KeyMaterial from RAM session cache, local 0400 keyfile, or unlocked pool.key escrow.
func (e *Engine) EnsureKeyForClient(client string, createIfMissing bool) (*KeyMaterial, error) {
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	cleanClient := strings.TrimSpace(client)
	if cleanClient == "" {
		cleanClient = selfClient
	}

	e.peerMu.RLock()
	if sess, ok := e.unsealedPeers[cleanClient]; ok && sess != nil && sess.Key != nil {
		cp := sess.Key.Clone()
		e.peerMu.RUnlock()
		return cp, nil
	}
	e.peerMu.RUnlock()

	keyPath := cfg.EffectiveKeyPath()
	if cleanClient != selfClient && strings.TrimSpace(cfg.KeyPath) == "" {
		keyPath = filepath.Join(cfg.EffectiveConfigDir(), cleanClient+".key")
	}
	if createIfMissing && cleanClient == selfClient {
		return LoadOrCreateKey(keyPath)
	}
	km, err := LoadKey(keyPath)
	if err == nil {
		return km, nil
	}

	if cleanClient != selfClient {
		if env, eErr := LoadEscrowEnvelope(cfg, cleanClient); eErr == nil && env != nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustUnlocked {
			if poolKM, pErr := EnsurePoolKey(cfg, false); pErr == nil {
				payload, uKM, uErr := UnsealEscrowBundle(context.Background(), env, "", poolKM)
				poolKM.Wipe()
				if uErr == nil {
					payload.Wipe()
					return uKM, nil
				}
			}
		}
	}
	return nil, err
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

type sharedAtomicWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (s *sharedAtomicWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if n > 0 && s.n != nil {
		s.n.Add(int64(n))
	}
	return n, err
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.max > 0 && l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func formatRestoreCmdDiag(stderrStr, stdoutStr string) string {
	se := strings.TrimSpace(stderrStr)
	so := strings.TrimSpace(stdoutStr)
	if so == "" {
		return se
	}
	var important []string
	var tail []string
	for _, rawLine := range strings.Split(so, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		tail = append(tail, line)
		if len(tail) > 6 {
			tail = tail[len(tail)-6:]
		}
		up := strings.ToUpper(line)
		if strings.Contains(up, "ERROR") || strings.Contains(up, "INVALID") || strings.Contains(up, "FAIL") || strings.Contains(up, "FATAL") {
			important = append(important, line)
		}
	}
	picked := important
	if len(picked) == 0 {
		picked = tail
	}
	soSummary := strings.Join(picked, "; ")
	if se == "" {
		return soSummary
	}
	if soSummary == "" {
		return se
	}
	return se + " | " + soSummary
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

func cleanMarkRelSlice(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		for strings.HasPrefix(s, "./") {
			s = strings.TrimPrefix(s, "./")
		}
		s = strings.Trim(s, "/")
		if s != "" && s != "." {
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
			p := strings.Trim(strings.TrimPrefix(rec.Path, "./"), "/")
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
		p := strings.Trim(strings.TrimPrefix(ent.Path, "./"), "/")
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

// filterArchiveMarkedPaths intersects cleanMarks with arch's authenticated catalog in O(1) memory.
// If the catalog object does not exist on store (e.g. a minimal synthetic archive without a catalog),
// it returns (cleanMarks, false, nil). If a catalog exists and fails HMAC/decryption, it fails closed.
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

	if entries, ok := e.CachedCatalogEntries(arch.BaseName); ok {
		return collectMatched(matchMarkedPathsInEntries(entries, cleanMarks)), true, nil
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
	if err := renameOverwriting(tmpName, path); err != nil {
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

// resolveCommonTargetBaseline silently enforces cross-target incremental consistency across all active targets.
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

	for _, cand := range commonSnaps {
		if cand.Meta.Level >= 1 && cand.Meta.Level < requestedLevel {
			if res, ok := tryCandidate(cand); ok {
				return res
			}
		}
	}

	for _, cand := range commonSnaps {
		if cand.Meta.Level == 0 {
			if res, ok := tryCandidate(cand); ok {
				return res
			}
		}
	}

	return baselineResolution{
		effectiveLevel: 0,
		fullDump:       true,
		note:           fmt.Sprintf("promoted-L%d->L0(baseline-exhausted)", requestedLevel),
	}
}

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
// to 1 or 2 targets (S3, Local/NFS/CIFS/GEFS, SSH, FTPS/FTP).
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
	_ = ensurePeersStoragePerms(cfg)
	sslRT, err := ResolveSSLRuntime(cfg)
	if err != nil {
		return nil, false, err
	}

	maxWait := cfg.EffectiveDumpLockWait()
	unlock, waited, err := e.acquireProcessLock(ctx, maxWait, func(holder string) {
		holderDesc := holder
		if holderDesc == "" {
			holderDesc = "unknown"
		}
		Logf(cfg, "notice: dump waiting up to %s for active kerr lock (%s, holder_pid=%s): mount=%s req_level=%d",
			maxWait, cfg.EffectiveLockFile(), holderDesc, mountPoint, level)
		if onProgress != nil {
			if holder != "" {
				onProgress(DumpProgress{Phase: fmt.Sprintf("Waiting for active kerr lock (pid %s)", holder)})
			} else {
				onProgress(DumpProgress{Phase: "Waiting for active kerr lock"})
			}
		}
	})
	if err != nil {
		if IsAlreadyRunningErr(err) {
			Logf(cfg, "error: dump lock contention timeout (%v): mount=%s req_level=%d", err, mountPoint, level)
		}
		return nil, false, err
	}
	defer func() { _ = unlock() }()
	if waited > 0 {
		Logf(cfg, "notice: dump acquired kerr lock after waiting %s: mount=%s req_level=%d",
			waited.Round(time.Millisecond), mountPoint, level)
	}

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
	if km.Created {
		_, _ = RefreshSelfPeerState(ctx, cfg, "")
	}

	stores, err := NewTargetStores(ctx, cfg)
	if err != nil {
		return nil, false, err
	}

	client := cfg.EffectiveClient()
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

	encPlainR, encPlainW := io.Pipe()
	encStream, err := NewEncryptStream(runCtx, sslRT, km, meta.DataKey, encPlainR)
	if err != nil {
		_ = encPlainR.Close()
		_ = encPlainW.Close()
		restoreOrigDumpDates()
		return nil, true, err
	}
	defer encStream.Close()

	var catalogCount atomic.Int64
	var rawDumpBytes atomic.Int64
	var uploadFailed atomic.Bool
	var upstreamFailed atomic.Bool

	type catResult struct {
		entries []CatalogEntry
		err     error
	}
	catCh := make(chan catResult, 1)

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

	if pipe.StreamDump != nil {
		go func() {
			zw, zErr := zstd.NewWriter(encPlainW, zstd.WithWindowSize(8<<20), zstd.WithEncoderLevel(zstd.SpeedDefault))
			if zErr != nil {
				catCh <- catResult{err: zErr}
				markUpstreamFailure(zErr)
				pumpErrCh <- zErr
				return
			}
			countedZw := &sharedAtomicWriter{w: zw, n: &rawDumpBytes}
			entries, sErr := pipe.StreamDump(runCtx, countedZw, &catalogCount)
			if sErr != nil {
				_ = zw.Close()
				wErr := fmt.Errorf("%s failed: %w", pipe.DriverName, sErr)
				catCh <- catResult{err: wErr}
				markUpstreamFailure(wErr)
				pumpErrCh <- wErr
				return
			}
			if closeErr := zw.Close(); closeErr != nil {
				fErr := fmt.Errorf("finalize zstd stream: %w", closeErr)
				catCh <- catResult{err: fErr}
				markUpstreamFailure(fErr)
				pumpErrCh <- fErr
				return
			}
			catCh <- catResult{entries: entries}
			_ = encPlainW.Close()
			pumpErrCh <- nil
		}()
	} else {
		var dumpStderr bytes.Buffer
		pipe.DumpCmd.Stderr = &dumpStderr
		dumpStdout, err := pipe.DumpCmd.StdoutPipe()
		if err != nil {
			_ = encPlainR.Close()
			_ = encPlainW.Close()
			restoreOrigDumpDates()
			return nil, true, fmt.Errorf("attach dump stdout: %w", err)
		}

		catPipeR, catPipeW, err := os.Pipe()
		if err != nil {
			_ = encPlainR.Close()
			_ = encPlainW.Close()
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
			_ = encPlainR.Close()
			_ = encPlainW.Close()
			restoreOrigDumpDates()
			return nil, true, fmt.Errorf("attach TOC stdout: %w", err)
		}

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
		_ = catPipeR.Close()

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
	}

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

// CacheCatalogEntries inserts verified catalog entries into the in-memory cache (used for live peer SSH delegation).
func (e *Engine) CacheCatalogEntries(baseName string, entries []CatalogEntry) {
	e.cacheCatalogInMemory(baseName, entries)
}

// CachedCatalogEntries returns an already-loaded snapshot catalog from memory without network or disk I/O.
func (e *Engine) CachedCatalogEntries(baseName string) ([]CatalogEntry, bool) {
	e.catMu.RLock()
	defer e.catMu.RUnlock()
	entries, ok := e.catalogOrder[baseName]
	return entries, ok
}

// LoadCatalog loads a snapshot's file catalog from memory, local 0600 cache, or the preferred / highest-ranked ready target store
// (verifying domain-bound HMAC-SHA256 and automatically handling cross-OS ChaCha20 dialect differences).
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
		sslRT = BuiltinSSLRuntime()
	}
	km, err := e.EnsureKeyForClient(meta.Client, false)
	if err != nil {
		return nil, fmt.Errorf("load key for client %s: %w", meta.Client, err)
	}
	defer km.Wipe()

	stores, err := e.StoresForOrigin(ctx, meta.Client, 0, nil)
	if err != nil {
		return nil, err
	}
	if len(stores) == 0 {
		return nil, errors.New("no target stores available to load catalog")
	}

	fetchFromStore := func(store TargetStore) ([]CatalogEntry, bool, error) {
		cipherCat, gErr := store.GetBytes(ctx, meta.ListKey, MaxCatalogBytes)
		if gErr != nil {
			return nil, false, gErr
		}
		hmacRec, hErr := store.GetBytes(ctx, meta.ListHMAC, 4096)
		if hErr != nil {
			return nil, false, fmt.Errorf("fetch catalog HMAC (%s) from target %d: %w", meta.ListHMAC, store.Slot(), hErr)
		}
		compressedCat, vErr := VerifyAndDecryptZstdBytes(ctx, sslRT, km, meta.ListKey, cipherCat, hmacRec)
		if vErr != nil {
			return nil, true, vErr
		}
		entries, dErr := decodeCatalogZstd(compressedCat)
		if dErr != nil {
			return nil, true, dErr
		}
		_ = writeAtomic0600(localCachePath, compressedCat)
		e.cacheCatalogInMemory(meta.BaseName, entries)
		return entries, false, nil
	}

	if len(stores) == 1 {
		entries, _, fErr := fetchFromStore(stores[0])
		return entries, fErr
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
			entries, fatal, fErr := fetchFromStore(prefStore)
			if fErr == nil || fatal {
				return entries, fErr
			}
			lastErr = fErr
			remaining = rest
		}
	}

	for _, r := range RankStoresByReadiness(ctx, remaining, meta.Client, 0) {
		if r.Rank == TargetRankUnreachable {
			if lastErr == nil && r.Err != nil {
				lastErr = r.Err
			}
			continue
		}
		entries, fatal, fErr := fetchFromStore(r.Store)
		if fErr == nil || fatal {
			return entries, fErr
		}
		lastErr = fErr
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no reachable target stores available to load catalog")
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

func parseStageDirPID(name string) (int, bool) {
	if !strings.HasPrefix(name, ".kerr_stage_") {
		return 0, false
	}
	rem := strings.TrimPrefix(name, ".kerr_stage_")
	sep := strings.IndexByte(rem, '_')
	if sep <= 0 {
		return 0, false
	}
	pid, err := strconv.Atoi(rem[:sep])
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func isLocalStageSweepFS(fsType string) bool {
	switch strings.ToLower(strings.TrimSpace(fsType)) {
	case "ffs", "ufs", "hammer2", "zfs", "ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "nilfs2", "gefs":
		return true
	default:
		return false
	}
}

func sweepOrphanStageDirs(cfg *Config, activeStagePaths map[string]bool) {
	if cfg == nil || !isPrivilegedRuntime() {
		return
	}
	roots := map[string]bool{
		cfg.EffectivePeerRestoreRoot():               true,
		filepath.Dir(cfg.EffectivePeerRestoreRoot()): true,
	}
	if mounts, err := ListMounts(); err == nil {
		for _, m := range mounts {
			if isLocalStageSweepFS(m.FSType) {
				roots[m.MountPoint] = true
			}
		}
	}
	for root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, de := range entries {
			name := de.Name()
			if !de.IsDir() || !strings.HasPrefix(name, ".kerr_stage_") {
				continue
			}
			full := filepath.Clean(filepath.Join(root, name))
			if activeStagePaths[full] {
				continue
			}
			if pid, ok := parseStageDirPID(name); ok && isProcessAliveKerr(pid) {
				continue
			}
			removeStageDirAll(full)
			Logf(cfg, "reaped orphaned restore staging directory %s", full)
		}
	}
}

// LoadJobs loads persisted RestoreJob records from `<db_dir>/jobs/*.json`, reaping dead worker staging trees
// and wiping completed, cancelled, or expired (>72h failed) `.lease` files.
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

	activeStages := make(map[string]bool)
	knownJobIDs := make(map[string]bool)

	e.jobMu.Lock()
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		full := filepath.Join(cfg.JobsDir(), name)
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var job RestoreJob
		if err := json.Unmarshal(raw, &job); err != nil || job.ID == "" {
			continue
		}
		knownJobIDs[job.ID] = true

		inFlightStatus := job.Status == JobDownloading || job.Status == JobVerifying || job.Status == JobCommitting
		workerAlive := e.runningIDs[job.ID] || (job.WorkerPID > 0 && isProcessAliveKerr(job.WorkerPID))

		if inFlightStatus && workerAlive {
			if job.StagePath != "" {
				activeStages[filepath.Clean(job.StagePath)] = true
			}
		} else if inFlightStatus && !workerAlive {
			if job.StagePath != "" {
				removeStageDirAll(job.StagePath)
				job.StagePath = ""
			}
			job.WorkerPID = 0
			job.DetachedWorker = false
			job.SpeedBPS = 0
			job.Status = JobFailed
			job.Error = "interrupted: restore worker exited unexpectedly"
			job.Message = "Interrupted mid-restore; staging cleaned (press R to retry)"
			_ = e.saveJobLocked(&job)
		}

		if job.Status == JobCompleted || job.Status == JobCancelled {
			if job.HasForeignLease {
				WipeJobLease(cfg, job.ID)
				job.HasForeignLease = false
				_ = e.saveJobLocked(&job)
			} else {
				WipeJobLease(cfg, job.ID)
			}
		} else if job.Status == JobFailed && job.HasForeignLease && time.Since(job.UpdatedAt) > StaleLeaseMaxAge {
			WipeJobLease(cfg, job.ID)
			job.HasForeignLease = false
			_ = e.saveJobLocked(&job)
		}

		e.jobs[job.ID] = &job
	}
	e.jobMu.Unlock()

	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, ".lease") {
			continue
		}
		id := strings.TrimSuffix(name, ".lease")
		if !knownJobIDs[id] {
			WipeJobLease(cfg, id)
		}
	}
	sweepOrphanStageDirs(cfg, activeStages)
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
	return e.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
		OriginClient: client,
		TargetSlot:   targetSlot,
		Archive:      archive,
		MountPoint:   mountPoint,
		Tier:         tier,
		Mode:         mode,
		TargetDest:   targetDest,
		MarkedPaths:  markedPaths,
		FullSnapshot: fullSnapshot,
	})
}

// EnqueuePeerRestoreJob validates cross-peer `NEW_PATH` and `sandbox` confinement rules, writes an optional
// self-wiping `.lease` file when restoring a foreign origin, and persists the RestoreJob.
func (e *Engine) EnqueuePeerRestoreJob(spec PeerRestoreJobSpec) (*RestoreJob, error) {
	cfg := e.ConfigSnapshot()
	if err := EnsureDirs(cfg); err != nil {
		return nil, err
	}
	selfClient := cfg.EffectiveClient()
	originClient := strings.TrimSpace(spec.OriginClient)
	if originClient == "" {
		originClient = strings.TrimSpace(spec.Archive.Client)
	}
	if originClient == "" {
		originClient = selfClient
	}

	cleanMount := filepath.Clean(spec.MountPoint)
	if cleanMount == "" || cleanMount == "." {
		cleanMount = spec.Archive.MountGuess
	}
	if cleanMount == "" || cleanMount == "." {
		cleanMount = "/"
	}

	mode := spec.Mode
	if mode != RestoreModeOverwrite {
		mode = RestoreModeNewPath
	}

	targetDest := strings.TrimSpace(spec.TargetDest)
	targetDestExact := spec.TargetDestExact
	isForeign := originClient != selfClient
	if isForeign && mode == RestoreModeOverwrite {
		mode = RestoreModeNewPath
	}
	if spec.SandboxConfined {
		mode = RestoreModeNewPath
		targetDestExact = false
		confined, sErr := SanitizeSandboxDest(cfg.EffectivePeerRestoreRoot(), originClient, targetDest)
		if sErr != nil {
			return nil, sErr
		}
		targetDest = confined
	}
	if mode == RestoreModeNewPath && targetDest == "" {
		return nil, errors.New("NEW_PATH restore mode requires a non-empty target filename/path/suffix")
	}

	id := newJobID()
	hasLease := false
	if strings.TrimSpace(spec.ForeignKeyHex) != "" {
		err := WriteJobLease(context.Background(), cfg, ForeignJobLease{
			JobID:        id,
			OriginClient: originClient,
			MasterKeyHex: strings.TrimSpace(spec.ForeignKeyHex),
			Targets:      spec.ForeignTargets,
		})
		if err != nil {
			return nil, fmt.Errorf("create job credential lease: %w", err)
		}
		hasLease = true
	}

	now := time.Now()
	job := &RestoreJob{
		ID:              id,
		CreatedAt:       now,
		UpdatedAt:       now,
		Client:          originClient,
		OriginClient:    originClient,
		DestClient:      selfClient,
		Controller:      strings.TrimSpace(spec.Controller),
		TargetSlot:      spec.TargetSlot,
		Archive:         spec.Archive,
		MountPoint:      cleanMount,
		Tier:            cfg.EffectiveTier(spec.Tier),
		Mode:            mode,
		TargetDest:      targetDest,
		TargetDestExact: targetDestExact,
		SandboxConfined: spec.SandboxConfined,
		HasForeignLease: hasLease,
		MarkedPaths:     append([]string(nil), spec.MarkedPaths...),
		FullSnapshot:    spec.FullSnapshot || len(spec.MarkedPaths) == 0,
		Status:          JobQueued,
		Message:         "Queued — checking target archive availability",
	}

	e.jobMu.Lock()
	e.jobs[job.ID] = job
	err := e.saveJobLocked(job)
	cp := job.Clone()
	e.jobMu.Unlock()
	if err != nil {
		if hasLease {
			WipeJobLease(cfg, id)
		}
		return nil, err
	}
	return &cp, nil
}

func isGoTestBinary(exePath string) bool {
	base := filepath.Base(exePath)
	return strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe")
}

// DispatchJobWorker launches a detached `kerr --run-job <id>` worker process so dropped SSH sessions
// never interrupt an active restore, falling back to StartJobAsync inside unit-test binaries.
func (e *Engine) DispatchJobWorker(ctx context.Context, id string) error {
	exe, err := os.Executable()
	if err != nil || isGoTestBinary(exe) {
		e.StartJobAsync(ctx, id)
		return nil
	}
	pid, sErr := spawnDetachedJobWorker(exe, e.ConfigPath(), id)
	if sErr != nil {
		e.StartJobAsync(ctx, id)
		return nil
	}
	e.updateJob(id, true, func(j *RestoreJob) {
		j.DetachedWorker = true
		j.WorkerPID = pid
	})
	return nil
}

// RunJobByID executes a single RestoreJob in a detached `--run-job` worker process.
func (e *Engine) RunJobByID(ctx context.Context, id string) error {
	ignoreHangupSignal()
	if err := e.LoadJobs(); err != nil {
		return err
	}
	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	e.jobMu.Lock()
	job, ok := e.jobs[id]
	if !ok {
		e.jobMu.Unlock()
		return fmt.Errorf("restore job %q not found", id)
	}
	if job.Status == JobCancelled {
		e.jobMu.Unlock()
		return nil
	}
	e.runningIDs[id] = true
	e.cancelFns[id] = cancel
	job.DetachedWorker = true
	job.WorkerPID = os.Getpid()
	_ = e.saveJobLocked(job)
	e.jobMu.Unlock()

	defer func() {
		e.jobMu.Lock()
		delete(e.runningIDs, id)
		delete(e.cancelFns, id)
		if j, exists := e.jobs[id]; exists && j.WorkerPID == os.Getpid() {
			j.WorkerPID = 0
			j.DetachedWorker = false
			_ = e.saveJobLocked(j)
		}
		e.jobMu.Unlock()
	}()

	return e.stepJob(jobCtx, id, nil)
}

// CancelJob terminates any active restore worker process group, deletes its staging directory,
// wipes any foreign `.lease` file, and marks the job `CANCELLED`.
func (e *Engine) CancelJob(id string) error {
	_ = e.LoadJobs()
	cfg := e.ConfigSnapshot()

	e.jobMu.Lock()
	job, ok := e.jobs[id]
	if !ok {
		e.jobMu.Unlock()
		return errors.New("job not found")
	}
	if job.IsTerminal() {
		e.jobMu.Unlock()
		return fmt.Errorf("job %s is already %s", id, job.Status)
	}
	pid := job.WorkerPID
	stagePath := job.StagePath
	cancelFn := e.cancelFns[id]
	job.Status = JobCancelled
	job.WorkerPID = 0
	job.DetachedWorker = false
	job.StagePath = ""
	job.HasForeignLease = false
	job.SpeedBPS = 0
	job.Error = ""
	job.UpdatedAt = time.Now()
	job.Message = "Cancelled by operator; staging & lease cleaned"
	_ = e.saveJobLocked(job)
	e.jobMu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if pid > 0 && pid != os.Getpid() {
		_ = terminateWorkerProcessGroup(pid)
	}
	if stagePath != "" {
		removeStageDirAll(stagePath)
	}
	WipeJobLease(cfg, id)
	Logf(cfg, "cancelled restore job %s (pid=%d stage=%s)", id, pid, stagePath)
	return nil
}

// DeleteJob removes a non-running job record and wipes any associated `.lease` file.
func (e *Engine) DeleteJob(id string) error {
	_ = e.LoadJobs()
	cfg := e.ConfigSnapshot()
	e.jobMu.Lock()
	defer e.jobMu.Unlock()

	if job, ok := e.jobs[id]; ok {
		if e.runningIDs[id] || (job.WorkerPID > 0 && isProcessAliveKerr(job.WorkerPID)) {
			return errors.New("cannot delete an actively running job (cancel it first)")
		}
		if job.StagePath != "" {
			removeStageDirAll(job.StagePath)
		}
	}
	delete(e.jobs, id)
	WipeJobLease(cfg, id)
	path := filepath.Join(cfg.JobsDir(), id+".json")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RetryJob resets a FAILED job back to QUEUED and dispatches a worker.
func (e *Engine) RetryJob(ctx context.Context, id string) error {
	_ = e.LoadJobs()
	e.jobMu.Lock()
	job, ok := e.jobs[id]
	if !ok {
		e.jobMu.Unlock()
		return errors.New("job not found")
	}
	if e.runningIDs[id] || (job.WorkerPID > 0 && isProcessAliveKerr(job.WorkerPID)) {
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

	return e.DispatchJobWorker(ctx, id)
}

// StartJobAsync launches background in-process processing for a specific RestoreJob if not already active.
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
	jobCtx, cancel := context.WithCancel(ctx)
	e.runningIDs[id] = true
	e.cancelFns[id] = cancel
	e.jobMu.Unlock()

	go func() {
		defer func() {
			e.jobMu.Lock()
			delete(e.runningIDs, id)
			delete(e.cancelFns, id)
			e.jobMu.Unlock()
		}()
		_ = e.stepJob(jobCtx, id, nil)
	}()
}

// RunPeriodicJobs executes a single non-blocking `kerr -J` maintenance pass while holding kerr.lock.
// If another local kerr process already holds kerr.lock, it returns nil silently so cron never spams alerts.
func (e *Engine) RunPeriodicJobs(ctx context.Context) error {
	unlock, err := e.AcquireImmediateLock(ctx)
	if err != nil {
		if IsAlreadyRunningErr(err) {
			return nil
		}
		return err
	}
	defer func() { _ = unlock() }()
	return e.PollAndRunPendingJobs(ctx)
}

// PollAndRunPendingJobs checks all QUEUED and THAWING jobs synchronously (`kerr -J`),
// sweeps stale multipart/temp orphans, and performs periodic peer registry/escrow sync.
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
		if e.runningIDs[j.ID] || (j.WorkerPID > 0 && isProcessAliveKerr(j.WorkerPID)) {
			e.jobMu.Unlock()
			continue
		}
		jobCtx, cancel := context.WithCancel(ctx)
		e.runningIDs[j.ID] = true
		e.cancelFns[j.ID] = cancel
		e.jobMu.Unlock()

		err := e.stepJob(jobCtx, j.ID, nil)
		cancel()

		e.jobMu.Lock()
		delete(e.runningIDs, j.ID)
		delete(e.cancelFns, j.ID)
		e.jobMu.Unlock()

		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if ctx.Err() == nil {
		e.maybeSweepStaleOrphans(ctx)
		if peerCronSyncFn != nil {
			peerCronSyncFn(ctx, e)
		}
	}
	return firstErr
}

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

	unlock, err := e.AcquireImmediateLock(ctx)
	if err != nil {
		return
	}
	defer func() { _ = unlock() }()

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
				Logf(cfg, "notice: %s still contains %d stale incomplete multipart upload(s) outside %s/%s/ (oldest=%s); inspect with 'kerr -c ALL -q MULTIPART'",
					s3st.DisplayURI(""), staleBucket, TargetStorageNamespace, client, oldest.Format(time.RFC3339))
			}
		}
	}

	if anyChecked && !s3Failed && (hasS3 || !nonS3Failed) {
		_ = writeAtomic0600(stampPath, []byte(time.Now().Format(time.RFC3339)+"\n"))
	}
}

// PruneTargetOrphans acquires the local kerr lock and aborts/removes incomplete S3 multipart uploads
// and stranded temporary files at least minAge old across the selected target(s).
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

	unlock, err := e.AcquireImmediateLock(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unlock() }()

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

func (e *Engine) isJobCancelled(id string) bool {
	e.jobMu.Lock()
	defer e.jobMu.Unlock()
	j, ok := e.jobs[id]
	return ok && j.Status == JobCancelled
}

func (e *Engine) updateJob(id string, persist bool, fn func(j *RestoreJob)) RestoreJob {
	e.jobMu.Lock()
	defer e.jobMu.Unlock()
	j, ok := e.jobs[id]
	if !ok {
		return RestoreJob{}
	}
	if j.Status == JobCancelled {
		return j.Clone()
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

func (e *Engine) resolveJobStore(ctx context.Context, originClient string, jobSnap RestoreJob, leaseTargets []TargetConfig) (TargetStore, *ObjectStatus, error) {
	if jobSnap.TargetSlot > 0 {
		stores, err := e.StoresForOrigin(ctx, originClient, jobSnap.TargetSlot, leaseTargets)
		if err != nil {
			return nil, nil, err
		}
		headSt, hErr := stores[0].HeadStatus(ctx, jobSnap.Archive.DataKey)
		if hErr != nil {
			return nil, nil, hErr
		}
		return stores[0], headSt, nil
	}

	stores, err := e.StoresForOrigin(ctx, originClient, 0, leaseTargets)
	if err != nil {
		return nil, nil, err
	}
	if len(stores) == 0 {
		return nil, nil, errors.New("archive not found on any configured target")
	}
	if len(stores) == 1 {
		headSt, hErr := stores[0].HeadStatus(ctx, jobSnap.Archive.DataKey)
		if hErr != nil {
			return nil, nil, hErr
		}
		return stores[0], headSt, nil
	}

	ranked := RankStoresByReadiness(ctx, stores, originClient, 0)
	var fallbackStore TargetStore
	var fallbackHead *ObjectStatus
	var firstErr error

	for _, r := range ranked {
		if r.Rank == TargetRankUnreachable {
			if firstErr == nil && r.Err != nil {
				firstErr = r.Err
			}
			continue
		}
		headSt, hErr := r.Store.HeadStatus(ctx, jobSnap.Archive.DataKey)
		if hErr != nil {
			if firstErr == nil {
				firstErr = hErr
			}
			continue
		}
		if headSt.GlacierState == GlacierReady {
			return r.Store, headSt, nil
		}
		if fallbackStore == nil {
			fallbackStore = r.Store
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

func (e *Engine) selectJobSSLRuntime(cfg *Config, originClient string) *SSLRuntime {
	rt, err := ResolveSSLRuntime(cfg)
	if err != nil {
		return BuiltinSSLRuntime()
	}
	if originClient != "" && originClient != cfg.EffectiveClient() {
		if reg, rErr := LoadPeerRegistry(cfg); rErr == nil && reg != nil {
			if peer, ok := reg.Peers[originClient]; ok {
				if peer.Capabilities.CipherFlag != "" && peer.Capabilities.CipherFlag != rt.CipherFlag {
					return BuiltinSSLRuntime()
				}
			}
		}
	}
	return rt
}

// ensureJobThawRequested pre-submits Glacier RestoreObject requests for subsequent levels in a CLI -X chain
// without extracting or committing out of chronological order if a later level is already READY.
func (e *Engine) ensureJobThawRequested(ctx context.Context, id string, onProgress func(RestoreJob)) {
	e.jobMu.Lock()
	jobPtr, ok := e.jobs[id]
	if !ok || jobPtr.Status != JobQueued {
		e.jobMu.Unlock()
		return
	}
	jobSnap := jobPtr.Clone()
	e.jobMu.Unlock()

	cfg := e.ConfigSnapshot()
	originClient := strings.TrimSpace(jobSnap.OriginClient)
	if originClient == "" {
		originClient = strings.TrimSpace(jobSnap.Client)
	}
	if originClient == "" {
		originClient = strings.TrimSpace(jobSnap.Archive.Client)
	}
	if originClient == "" {
		originClient = cfg.EffectiveClient()
	}

	var leaseTargets []TargetConfig
	var leaseKM *KeyMaterial
	if lData, lKM, lErr := ReadJobLease(ctx, cfg, id); lErr == nil && lData != nil {
		leaseTargets = lData.Targets
		leaseKM = lKM
	}
	defer func() {
		if leaseKM != nil {
			leaseKM.Wipe()
		}
	}()

	store, headSt, err := e.resolveJobStore(ctx, originClient, jobSnap, leaseTargets)
	if err != nil || headSt == nil || headSt.GlacierState == GlacierReady {
		return
	}

	// Skip thawing frozen incremental levels whose authenticated catalog has zero matching MarkedPaths.
	if !jobSnap.FullSnapshot && len(jobSnap.MarkedPaths) > 0 {
		var km *KeyMaterial
		if leaseKM != nil {
			km = leaseKM.Clone()
		} else if loadedKM, kErr := e.EnsureKeyForClient(originClient, false); kErr == nil {
			km = loadedKM
		}
		if km != nil {
			sslRT := e.selectJobSSLRuntime(cfg, originClient)
			present, catVerified, fErr := e.filterArchiveMarkedPaths(ctx, store, sslRT, km, originClient, jobSnap.Archive, jobSnap.MarkedPaths)
			km.Wipe()
			if fErr == nil && catVerified && len(present) == 0 {
				return
			}
		}
	}

	if _, thawErr := store.RequestThaw(ctx, jobSnap.Archive.DataKey, jobSnap.Tier, DefaultRestoreDays); thawErr != nil {
		return
	}
	srcURI := store.DisplayURI(originClient)
	snap := e.updateJob(id, true, func(j *RestoreJob) {
		j.Status = JobThawing
		j.SourceURI = srcURI
		j.TotalBytes = headSt.Size
		j.Message = fmt.Sprintf("Glacier %s thaw in progress (%s tier)", headSt.StorageClass, j.Tier)
	})
	if onProgress != nil {
		onProgress(snap)
	}
}

func (e *Engine) stepJob(ctx context.Context, id string, onProgress func(RestoreJob)) error {
	e.jobMu.Lock()
	jobPtr, exists := e.jobs[id]
	if !exists {
		e.jobMu.Unlock()
		return errors.New("job not found")
	}
	if jobPtr.Status == JobCancelled {
		e.jobMu.Unlock()
		return nil
	}
	jobSnap := jobPtr.Clone()
	e.jobMu.Unlock()

	notify := func(j RestoreJob) {
		if onProgress != nil {
			onProgress(j)
		}
	}

	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	originClient := strings.TrimSpace(jobSnap.OriginClient)
	if originClient == "" {
		originClient = strings.TrimSpace(jobSnap.Client)
	}
	if originClient == "" {
		originClient = strings.TrimSpace(jobSnap.Archive.Client)
	}
	if originClient == "" {
		originClient = selfClient
	}

	if originClient != selfClient && jobSnap.Mode == RestoreModeOverwrite {
		jobSnap.Mode = RestoreModeNewPath
	}

	var leaseTargets []TargetConfig
	var leaseKM *KeyMaterial
	if lData, lKM, lErr := ReadJobLease(ctx, cfg, id); lErr == nil && lData != nil {
		leaseTargets = lData.Targets
		leaseKM = lKM
	}
	defer func() {
		if leaseKM != nil {
			leaseKM.Wipe()
		}
	}()

	// 1. Resolve target store & archive readiness before acquiring local execution lock.
	store, headSt, err := e.resolveJobStore(ctx, originClient, jobSnap, leaseTargets)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = "Archive not found or target unreachable"
		})
		notify(snap)
		return err
	}

	srcURI := store.DisplayURI(originClient)
	sslRT := e.selectJobSSLRuntime(cfg, originClient)

	var km *KeyMaterial
	if leaseKM != nil {
		km = leaseKM.Clone()
	} else {
		km, err = e.EnsureKeyForClient(originClient, false)
		if err != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = err.Error()
				j.Message = "Keyfile / escrow load failed"
			})
			notify(snap)
			return err
		}
	}
	defer km.Wipe()

	extractPaths := cleanMarkRelSlice(jobSnap.MarkedPaths)
	if !jobSnap.FullSnapshot && len(extractPaths) > 0 {
		filtered, catVerified, fErr := e.filterArchiveMarkedPaths(ctx, store, sslRT, km, originClient, jobSnap.Archive, extractPaths)
		if fErr != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = fErr.Error()
				j.Message = "Catalog HMAC/decrypt verification failed"
			})
			notify(snap)
			return fErr
		}
		if catVerified && len(filtered) == 0 {
			WipeJobLease(cfg, id)
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobCompleted
				j.SourceURI = srcURI
				j.HasForeignLease = false
				j.StagePath = ""
				j.WorkerPID = 0
				j.DetachedWorker = false
				j.SpeedBPS = 0
				j.RestoredCount = 0
				j.Message = fmt.Sprintf("Verified %s catalog — 0 marked paths modified in L%d archive",
					strings.ToUpper(store.Driver()), j.Archive.Level)
			})
			notify(snap)
			Logf(cfg, "restore skipped archive with 0 matching marked paths: job=%s origin=%s archive=%s",
				id, originClient, jobSnap.Archive.BaseName)
			return nil
		}
		extractPaths = filtered
	}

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

	unlock, err := e.AcquireImmediateLock(ctx)
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.SourceURI = srcURI
			j.Message = "Waiting for active local kerr lock (" + err.Error() + ")"
		})
		notify(snap)
		return err
	}
	defer func() { _ = unlock() }()

	if e.isJobCancelled(id) || ctx.Err() != nil {
		return ctx.Err()
	}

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

	if jobSnap.SandboxConfined {
		confined, sErr := SanitizeSandboxDest(cfg.EffectivePeerRestoreRoot(), originClient, jobSnap.TargetDest)
		if sErr != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = sErr.Error()
				j.Message = sErr.Error()
			})
			notify(snap)
			return sErr
		}
		jobSnap.Mode = RestoreModeNewPath
		jobSnap.TargetDest = confined
	}

	stageBaseDir := jobSnap.MountPoint
	if jobSnap.SandboxConfined {
		stageBaseDir = cfg.EffectivePeerRestoreRoot()
		if err := os.MkdirAll(stageBaseDir, 0700); err != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = err.Error()
				j.Message = "Failed to create sandbox restore root"
			})
			notify(snap)
			return err
		}
	} else if jobSnap.Mode == RestoreModeNewPath && filepath.IsAbs(strings.TrimSpace(jobSnap.TargetDest)) {
		absDest := filepath.Clean(strings.TrimSpace(jobSnap.TargetDest))
		parentDir := filepath.Dir(absDest)
		if err := os.MkdirAll(parentDir, 0755); err != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.SourceURI = srcURI
				j.Error = err.Error()
				j.Message = "Failed to create destination parent directory"
			})
			notify(snap)
			return err
		}
		stageBaseDir = parentDir
	} else {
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
	}

	stageDir := filepath.Join(stageBaseDir, fmt.Sprintf(".kerr_stage_%d_%s", os.Getpid(), jobSnap.ID))
	e.updateJob(id, true, func(j *RestoreJob) {
		j.WorkerPID = os.Getpid()
		j.StagePath = stageDir
		if jobSnap.SandboxConfined {
			j.Mode = RestoreModeNewPath
			j.TargetDest = jobSnap.TargetDest
		}
	})
	removeStageDirAll(stageDir)
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.StagePath = ""
			j.Error = err.Error()
			j.Message = "Failed to create 0700 staging directory"
		})
		notify(snap)
		return err
	}
	defer func() {
		removeStageDirAll(stageDir)
		e.jobMu.Lock()
		if j, ok := e.jobs[id]; ok {
			j.StagePath = ""
			if j.WorkerPID == os.Getpid() {
				j.WorkerPID = 0
				j.DetachedWorker = false
			}
			_ = e.saveJobLocked(j)
		}
		e.jobMu.Unlock()
	}()

	openArchivePipeline := func(activeRT *SSLRuntime) (io.ReadCloser, *DecryptStream, *zstd.Decoder, *bufio.Reader, []byte, int64, error) {
		body, cLen, oErr := store.OpenStream(ctx, jobSnap.Archive.DataKey)
		if oErr != nil {
			return nil, nil, nil, nil, nil, 0, oErr
		}
		if cLen <= 0 && headSt.Size > 0 {
			cLen = headSt.Size
		}
		ds, dErr := NewDecryptStream(ctx, activeRT, km, jobSnap.Archive.DataKey, expectedMAC, body)
		if dErr != nil {
			_ = body.Close()
			return nil, nil, nil, nil, nil, 0, dErr
		}
		zd, zErr := zstd.NewReader(ds, zstd.WithDecoderConcurrency(1))
		if zErr != nil {
			_ = ds.Close()
			_ = body.Close()
			return nil, nil, nil, nil, nil, 0, zErr
		}
		pr := bufio.NewReaderSize(zd, 64*1024)
		magic, pErr := pr.Peek(512)
		if len(magic) == 0 && pErr != nil && pErr != io.EOF {
			zd.Close()
			_ = ds.Close()
			_ = body.Close()
			return nil, nil, nil, nil, nil, 0, pErr
		}
		return body, ds, zd, pr, magic, cLen, nil
	}

	srcBody, decStream, zstdDec, peekReader, magicHeader, contentLen, err := openArchivePipeline(sslRT)
	if err != nil && sslRT.Provider != BuiltinCryptoProvider && ctx.Err() == nil {
		sslRT = BuiltinSSLRuntime()
		srcBody, decStream, zstdDec, peekReader, magicHeader, contentLen, err = openArchivePipeline(sslRT)
	}
	if err != nil {
		snap := e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.SourceURI = srcURI
			j.Error = err.Error()
			j.Message = "Failed to open/decrypt archive stream"
		})
		notify(snap)
		return err
	}
	defer srcBody.Close()
	defer decStream.Close()

	var closeZstdOnce sync.Once
	closeZstd := func() {
		closeZstdOnce.Do(func() {
			zstdDec.Close()
		})
	}
	defer closeZstd()

	snap := e.updateJob(id, func() bool { return true }(), func(j *RestoreJob) {
		j.Status = JobDownloading
		j.SourceURI = srcURI
		j.TotalBytes = contentLen
		j.DoneBytes = 0
		j.Message = fmt.Sprintf("Streaming %s -> HMAC-SHA256 -> %s -> zstd -> staging", strings.ToUpper(store.Driver()), sslRT.Provider)
	})
	notify(snap)

	restoreCmd, err := BuildRestoreCmd(ctx, magicHeader, stageDir, jobSnap.MountPoint, extractPaths, jobSnap.FullSnapshot)
	if err != nil {
		snap = e.updateJob(id, true, func(j *RestoreJob) {
			j.Status = JobFailed
			j.Error = err.Error()
			j.Message = err.Error()
		})
		notify(snap)
		return err
	}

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

	if restoreCmd == nil {
		extractErr := ExtractPAXToStage(ctx, peekReader, stageDir, extractPaths, jobSnap.FullSnapshot)
		if extractErr == nil {
			if _, drainErr := io.Copy(io.Discard, peekReader); drainErr != nil && !isBrokenPipeErr(drainErr) {
				extractErr = drainErr
			}
		}
		closeZstd()
		if extractErr != nil {
			close(stopProg)
			progWG.Wait()
			snap = e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.Error = extractErr.Error()
				j.Message = "Staging extraction failed; live filesystem untouched"
			})
			notify(snap)
			return extractErr
		}
	} else {
		resStdinR, resStdinW, pErr := os.Pipe()
		if pErr != nil {
			close(stopProg)
			progWG.Wait()
			snap = e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.Error = pErr.Error()
				j.Message = "Failed to create restore stdin pipe"
			})
			notify(snap)
			return pErr
		}
		restoreCmd.Stdin = resStdinR
		restoreStderr := &limitedBuffer{max: 64 * 1024}
		restoreStdout := &limitedBuffer{max: 64 * 1024}
		restoreCmd.Stderr = restoreStderr
		restoreCmd.Stdout = restoreStdout

		if sErr := restoreCmd.Start(); sErr != nil {
			_ = resStdinR.Close()
			_ = resStdinW.Close()
			close(stopProg)
			progWG.Wait()
			snap = e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.Error = sErr.Error()
				j.Message = "Failed to start restore tool"
			})
			notify(snap)
			return sErr
		}
		_ = resStdinR.Close()

		copyErrCh := make(chan error, 1)
		go func() {
			_, cErr := io.Copy(resStdinW, peekReader)
			_ = resStdinW.Close()
			copyErrCh <- cErr
		}()

		restoreWaitErr := restoreCmd.Wait()
		copyErr := <-copyErrCh
		closeZstd()

		if restoreWaitErr != nil && !IsBenignRestoreExit(restoreCmd, restoreWaitErr, restoreStderr.String(), extractPaths, jobSnap.FullSnapshot) {
			close(stopProg)
			progWG.Wait()
			diag := formatRestoreCmdDiag(restoreStderr.String(), restoreStdout.String())
			errMsg := fmt.Errorf("%s failed: %w (%s)", filepath.Base(restoreCmd.Path), restoreWaitErr, diag)
			if copyErr != nil && !isBrokenPipeErr(copyErr) {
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

		if copyErr != nil && !isBrokenPipeErr(copyErr) {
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
	}

	if e.isJobCancelled(id) || ctx.Err() != nil {
		close(stopProg)
		progWG.Wait()
		return ctx.Err()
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

	if e.isJobCancelled(id) || ctx.Err() != nil {
		return ctx.Err()
	}

	// 4. Authenticated commit from staging directory to target paths.
	snap = e.updateJob(id, false, func(j *RestoreJob) {
		j.Status = JobCommitting
		j.DoneBytes = j.TotalBytes
		j.Message = "HMAC verified — committing staged files to target paths"
	})
	notify(snap)

	restoredCount := 0
	sandboxSafe := jobSnap.SandboxConfined
	if jobSnap.FullSnapshot || len(jobSnap.MarkedPaths) == 0 {
		dstRoot := jobSnap.MountPoint
		if jobSnap.Mode == RestoreModeNewPath {
			dstRoot = jobSnap.TargetDest
			if !filepath.IsAbs(dstRoot) {
				dstRoot = filepath.Join(jobSnap.MountPoint, dstRoot)
			}
		}
		if err := commitNodeOpts(stageDir, dstRoot, sandboxSafe, &restoredCount); err != nil {
			snap := e.updateJob(id, true, func(j *RestoreJob) {
				j.Status = JobFailed
				j.Error = err.Error()
				j.Message = "Commit from staging failed"
			})
			notify(snap)
			return err
		}
	} else {
		multiItem := len(jobSnap.MarkedPaths) > 1
		baseMount := jobSnap.MountPoint
		if sandboxSafe {
			multiItem = true
			baseMount = jobSnap.TargetDest
		}
		for _, rel := range extractPaths {
			cleanRel := strings.Trim(strings.TrimPrefix(rel, "./"), "/")
			if cleanRel == "" {
				continue
			}
			src := filepath.Join(stageDir, cleanRel)
			var dst string
			if sandboxSafe {
				dst = filepath.Join(jobSnap.TargetDest, cleanRel)
			} else if jobSnap.Mode == RestoreModeNewPath {
				if jobSnap.TargetDestExact && !multiItem {
					dst = jobSnap.TargetDest
				} else {
					dst = resolveNewPathTarget(baseMount, cleanRel, jobSnap.TargetDest, multiItem)
				}
			} else {
				dst = filepath.Join(baseMount, cleanRel)
			}
			if err := commitNodeOpts(src, dst, sandboxSafe, &restoredCount); err != nil {
				snap := e.updateJob(id, true, func(j *RestoreJob) {
					j.Status = JobFailed
					j.Error = err.Error()
					j.Message = fmt.Sprintf("Commit failed on %s", cleanRel)
				})
				notify(snap)
				return err
			}
		}
	}

	WipeJobLease(cfg, id)
	snap = e.updateJob(id, true, func(j *RestoreJob) {
		j.Status = JobCompleted
		j.HasForeignLease = false
		j.StagePath = ""
		j.WorkerPID = 0
		j.DetachedWorker = false
		j.DoneBytes = j.TotalBytes
		j.SpeedBPS = 0
		j.RestoredCount = restoredCount
		j.Message = fmt.Sprintf("Verified & restored from %s (%s mode, %d file items)", strings.ToUpper(store.Driver()), j.Mode, restoredCount)
	})
	notify(snap)
	Logf(cfg, "restore complete: job=%s origin=%s source=%s archive=%s mode=%s sandbox=%v items=%d",
		id, originClient, srcURI, jobSnap.Archive.BaseName, jobSnap.Mode, sandboxSafe, restoredCount)
	return nil
}

// ResolveRestoreChain resolves the chronological L0..Ln dump chain ending at target for CLI -X restores.
func (e *Engine) ResolveRestoreChain(ctx context.Context, originClient string, targetSlot int, target ArchiveMeta) ([]ArchiveMeta, error) {
	if target.Level == 0 {
		return []ArchiveMeta{target}, nil
	}
	cfg := e.ConfigSnapshot()
	cleanOrigin := strings.TrimSpace(originClient)
	if cleanOrigin == "" {
		cleanOrigin = strings.TrimSpace(target.Client)
	}
	if cleanOrigin == "" {
		cleanOrigin = cfg.EffectiveClient()
	}

	snaps, _, _, _, err := e.ListOriginSnapshotsWithSlot(ctx, cleanOrigin, targetSlot, false)
	if err != nil {
		return nil, fmt.Errorf("list snapshots to resolve dump chain for %s: %w", target.BaseName, err)
	}
	var targetRec *SnapshotRecord
	for i := range snaps {
		if snaps[i].Meta.BaseName == target.BaseName {
			cp := snaps[i]
			targetRec = &cp
			break
		}
	}
	if targetRec == nil {
		return nil, fmt.Errorf("snapshot %s not found on target store for %s", target.BaseName, cleanOrigin)
	}

	chain := SnapshotChainForTarget(snaps, *targetRec)
	if len(chain) == 0 || chain[len(chain)-1].Meta.BaseName != target.BaseName {
		return nil, fmt.Errorf("could not resolve snapshot chain for %s", target.BaseName)
	}
	if chain[0].Meta.Level != 0 {
		return nil, fmt.Errorf("incomplete dump chain for %s: missing Level 0 full baseline (oldest found is L%d %s)",
			target.BaseName, chain[0].Meta.Level, chain[0].Meta.BaseName)
	}

	out := make([]ArchiveMeta, len(chain))
	for i := range chain {
		if !chain[i].IsComplete() {
			return nil, fmt.Errorf("snapshot %s in dump chain is incomplete (missing archive or .hmac)", chain[i].Meta.BaseName)
		}
		out[i] = chain[i].Meta
	}
	return out, nil
}

// validateMarkedPathsAcrossArchives fails fast before extraction if any requested CLI `-p` path
// is absent from every authenticated catalog in the selected snapshot or chain.
func (e *Engine) validateMarkedPathsAcrossArchives(
	ctx context.Context,
	originClient string,
	targetSlot int,
	archives []ArchiveMeta,
	normPaths []string,
) error {
	if len(normPaths) == 0 || len(archives) == 0 {
		return nil
	}
	cfg := e.ConfigSnapshot()
	km, err := e.EnsureKeyForClient(originClient, false)
	if err != nil {
		return err
	}
	defer km.Wipe()

	sslRT := e.selectJobSSLRuntime(cfg, originClient)
	seenAny := make([]bool, len(normPaths))
	allVerified := true

	for _, arch := range archives {
		probeJob := RestoreJob{
			OriginClient: originClient,
			Client:       originClient,
			TargetSlot:   targetSlot,
			Archive:      arch,
		}
		store, _, sErr := e.resolveJobStore(ctx, originClient, probeJob, nil)
		if sErr != nil {
			return sErr
		}
		present, catVerified, fErr := e.filterArchiveMarkedPaths(ctx, store, sslRT, km, originClient, arch, normPaths)
		if fErr != nil {
			return fErr
		}
		if !catVerified {
			allVerified = false
			continue
		}
		presentSet := make(map[string]bool, len(present))
		for _, p := range present {
			presentSet[p] = true
		}
		for i, req := range normPaths {
			if presentSet[req] {
				seenAny[i] = true
			}
		}
	}

	if allVerified {
		for i, ok := range seenAny {
			if !ok {
				targetBase := archives[len(archives)-1].BaseName
				return fmt.Errorf("selective restore path %q not found in snapshot(s) ending at %s", normPaths[i], targetBase)
			}
		}
	}
	return nil
}

// RunCLIRestore executes a CLI restore (`kerr [-g 1|2] [-H origin] -r <archive> [-X] [-p relpath]... -m <mount> [-t Standard|Bulk] [-o <dest>]`).
func (e *Engine) RunCLIRestore(
	ctx context.Context,
	targetSlot int,
	archiveArg string,
	mountPoint string,
	tier string,
	targetDest string,
	markedPaths []string,
	includeChain bool,
	onProgress func(RestoreJob),
) error {
	cfg := e.ConfigSnapshot()
	if strings.TrimSpace(mountPoint) == "" && !filepath.IsAbs(strings.TrimSpace(targetDest)) {
		return errors.New("mountpoint (-m) is required for restore")
	}
	if strings.TrimSpace(mountPoint) == "" {
		mountPoint = filepath.Dir(filepath.Clean(strings.TrimSpace(targetDest)))
	}

	normPaths, err := NormalizeRestorePaths(markedPaths)
	if err != nil {
		return err
	}
	fullSnap := len(normPaths) == 0

	mounts, _ := ListMounts()
	meta, ok := ParseArchiveBase(cfg.EffectiveClient(), archiveArg, mounts)
	if !ok {
		return fmt.Errorf("cannot parse archive name %q", archiveArg)
	}
	if _, err := e.ResolveTargetConfigsForOrigin(meta.Client, nil); err != nil {
		return err
	}

	mode := RestoreModeOverwrite
	if strings.TrimSpace(targetDest) != "" || meta.Client != cfg.EffectiveClient() {
		mode = RestoreModeNewPath
		if strings.TrimSpace(targetDest) == "" {
			return fmt.Errorf("restoring foreign origin %q onto %q requires -o <dest_path> (NEW_PATH)", meta.Client, cfg.EffectiveClient())
		}
	}

	probeUnlock, err := e.AcquireImmediateLock(ctx)
	if err != nil {
		return err
	}
	_ = probeUnlock()

	archives := []ArchiveMeta{meta}
	if includeChain {
		chainMetas, cErr := e.ResolveRestoreChain(ctx, meta.Client, targetSlot, meta)
		if cErr != nil {
			return cErr
		}
		archives = chainMetas
	}

	if !fullSnap {
		if vErr := e.validateMarkedPathsAcrossArchives(ctx, meta.Client, targetSlot, archives, normPaths); vErr != nil {
			return vErr
		}
	}

	effectiveDest := targetDest
	destExact := false
	if mode == RestoreModeNewPath && !fullSnap && len(normPaths) == 1 && len(archives) > 1 {
		cleanMnt := filepath.Clean(mountPoint)
		if cleanMnt == "" || cleanMnt == "." {
			cleanMnt = meta.MountGuess
		}
		if cleanMnt == "" || cleanMnt == "." {
			cleanMnt = "/"
		}
		effectiveDest = resolveNewPathTarget(cleanMnt, normPaths[0], targetDest, false)
		destExact = true
	}

	jobIDs := make([]string, 0, len(archives))
	for _, arch := range archives {
		job, qErr := e.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
			OriginClient:    meta.Client,
			TargetSlot:      targetSlot,
			Archive:         arch,
			MountPoint:      mountPoint,
			Tier:            tier,
			Mode:            mode,
			TargetDest:      effectiveDest,
			TargetDestExact: destExact,
			MarkedPaths:     normPaths,
			FullSnapshot:    fullSnap,
		})
		if qErr != nil {
			return qErr
		}
		jobIDs = append(jobIDs, job.ID)
	}

	cancelRemaining := func(fromIdx int) {
		for k := fromIdx; k < len(jobIDs); k++ {
			_ = e.CancelJob(jobIDs[k])
		}
	}

	for idx, jobID := range jobIDs {
		for {
			if err := e.stepJob(ctx, jobID, onProgress); err != nil {
				cancelRemaining(idx + 1)
				return err
			}
			var latest RestoreJob
			for _, j := range e.JobsSnapshot() {
				if j.ID == jobID {
					latest = j
					break
				}
			}
			if latest.Status == JobCompleted {
				break
			}
			if latest.Status == JobFailed {
				cancelRemaining(idx + 1)
				return errors.New(latest.Error)
			}
			if latest.Status == JobCancelled {
				cancelRemaining(idx + 1)
				return errors.New("restore job cancelled")
			}
			for remIdx := idx + 1; remIdx < len(jobIDs); remIdx++ {
				e.ensureJobThawRequested(ctx, jobIDs[remIdx], onProgress)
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
	return nil
}
