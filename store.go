//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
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
)

const (
	MaxTargets = 2

	TargetTypeS3    = "s3"
	TargetTypeLocal = "local"
	TargetTypeSSH   = "ssh"
	TargetTypeFTPS  = "ftps"
	TargetTypeFTP   = "ftp"

	GlacierReady   = "READY"
	GlacierThawing = "THAWING"
	GlacierFrozen  = "FROZEN"
	GlacierUnknown = "UNKNOWN"

	TargetRankReadyHot     = 1 // Reachable target with immediately streamable READY archives
	TargetRankReadyArchive = 2 // Reachable archive target (e.g. S3 DEEP_ARCHIVE / GLACIER) with browsable STANDARD catalogs
	TargetRankUnreachable  = 3 // Unmounted local target or unreachable/timed-out remote endpoint

	DefaultTargetProbeTimeout = 3 * time.Second

	DefaultRestoreDays = 2

	fanOutChunkSize  = 256 * 1024
	fanOutQueueDepth = 16 // 4 MiB per target (8 MiB max total fan-out buffer)
)

// ObjectStatus represents stored object metadata and archive readiness state across all target drivers.
type ObjectStatus struct {
	Key           string    `json:"key"`
	Size          int64     `json:"size"`
	StorageClass  string    `json:"storage_class"`
	LastModified  time.Time `json:"last_modified"`
	GlacierState  string    `json:"glacier_state"`
	RestoreHeader string    `json:"restore_header,omitempty"`
	RestoreExpiry time.Time `json:"restore_expiry,omitempty"`
}

// IncompleteUpload represents an uncompleted S3 multipart upload or stranded temporary file on a target store.
type IncompleteUpload struct {
	Key          string    `json:"key"`
	UploadID     string    `json:"upload_id,omitempty"`
	StorageClass string    `json:"storage_class"`
	Initiated    time.Time `json:"initiated"`
	Parts        int       `json:"parts,omitempty"`
	Size         int64     `json:"size"`
}

// SnapshotRecord groups a backup archive, its file catalog, and both HMAC records on a target store.
type SnapshotRecord struct {
	Meta          ArchiveMeta `json:"meta"`
	DataSize      int64       `json:"data_size"`
	DataClass     string      `json:"data_class"`
	ListSize      int64       `json:"list_size"`
	HasData       bool        `json:"has_data"`
	HasDataHMAC   bool        `json:"has_data_hmac"`
	HasList       bool        `json:"has_list"`
	HasListHMAC   bool        `json:"has_list_hmac"`
	LastModified  time.Time   `json:"last_modified"`
	GlacierState  string      `json:"glacier_state"`
	RestoreExpiry time.Time   `json:"restore_expiry,omitempty"`
	TargetSlot    int         `json:"target_slot,omitempty"`
	TargetSummary string      `json:"target_summary,omitempty"`
}

// IsComplete reports whether both the encrypted dump archive and its HMAC record exist.
func (s SnapshotRecord) IsComplete() bool {
	return s.HasData && s.HasDataHMAC
}

// HasAuthenticatedCatalog reports whether both the catalog and its HMAC record exist.
func (s SnapshotRecord) HasAuthenticatedCatalog() bool {
	return s.HasList && s.HasListHMAC
}

// TargetStore defines the unified storage backend contract implemented by S3, Local/NFS/CIFS/GEFS, SSH, and FTPS/FTP.
type TargetStore interface {
	Slot() int
	Driver() string
	ProbeReadiness(ctx context.Context, client string) (int, error)
	DisplayURI(client string) string
	TestConnection(ctx context.Context, clientPrefix string) error
	PutMetadataBytes(ctx context.Context, key string, data []byte) error
	UploadArchiveStream(ctx context.Context, key string, body io.Reader) error
	GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error)
	OpenStream(ctx context.Context, key string) (io.ReadCloser, int64, error)
	HeadStatus(ctx context.Context, key string) (*ObjectStatus, error)
	RequestThaw(ctx context.Context, key string, tier string, days int32) (string, error)
	DeleteObject(ctx context.Context, key string) error
	DeleteSnapshot(ctx context.Context, meta ArchiveMeta) error
	ListClients(ctx context.Context) ([]string, error)
	ListObjects(ctx context.Context, client string, storageClassFilter string) ([]ObjectStatus, error)
	ListSnapshots(ctx context.Context, client string, knownMounts []MountInfo, probeRestore bool) ([]SnapshotRecord, error)
	ListIncompleteUploads(ctx context.Context, client string) ([]IncompleteUpload, error)
	PruneIncompleteUploads(ctx context.Context, client string, minAge time.Duration) ([]IncompleteUpload, error)
}

// TargetProbeResult captures a target store's bounded runtime readiness rank and 1-based config slot.
type TargetProbeResult struct {
	Store TargetStore
	Slot  int
	Rank  int
	Err   error
}

// RankStoresByReadiness probes target stores concurrently under DefaultTargetProbeTimeout and orders them by:
//  1. Reachable preferredSlot (when preferredSlot > 0 and its rank is not TargetRankUnreachable),
//  2. Runtime readiness & stream immediacy (Rank 1 READY hot -> Rank 2 archive FROZEN -> Rank 3 unreachable),
//  3. Configured 1-based slot order (config.json array index tie-breaker).
func RankStoresByReadiness(ctx context.Context, stores []TargetStore, client string, preferredSlot int) []TargetProbeResult {
	if len(stores) == 0 {
		return nil
	}
	results := make([]TargetProbeResult, len(stores))
	var wg sync.WaitGroup
	for i, st := range stores {
		wg.Add(1)
		go func(idx int, store TargetStore) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, DefaultTargetProbeTimeout)
			rank, err := store.ProbeReadiness(probeCtx, client)
			cancel()
			if rank < TargetRankReadyHot || rank > TargetRankUnreachable {
				if err != nil {
					rank = TargetRankUnreachable
				} else {
					rank = TargetRankReadyHot
				}
			}
			results[idx] = TargetProbeResult{
				Store: store,
				Slot:  store.Slot(),
				Rank:  rank,
				Err:   err,
			}
		}(i, st)
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if preferredSlot > 0 {
			pi := results[i].Slot == preferredSlot && results[i].Rank != TargetRankUnreachable
			pj := results[j].Slot == preferredSlot && results[j].Rank != TargetRankUnreachable
			if pi != pj {
				return pi
			}
		}
		if results[i].Rank != results[j].Rank {
			return results[i].Rank < results[j].Rank
		}
		return results[i].Slot < results[j].Slot
	})
	return results
}

func isKerrOrphanTempName(name string) bool {
	return strings.HasPrefix(name, ".tmp.kerr.") ||
		strings.HasPrefix(name, ".kerr_probe_") ||
		strings.HasPrefix(name, ".kerr_probe.")
}

func sortIncompleteUploads(items []IncompleteUpload) {
	sort.Slice(items, func(i, j int) bool {
		if !items[i].Initiated.Equal(items[j].Initiated) {
			return items[i].Initiated.Before(items[j].Initiated)
		}
		if items[i].Key != items[j].Key {
			return items[i].Key < items[j].Key
		}
		return items[i].UploadID < items[j].UploadID
	})
}

// ResolveClientKey ensures nameOrKey is scoped as a logical "<client>/<file>" key without duplicating prefixes.
func ResolveClientKey(client, nameOrKey string) string {
	cleanKey := strings.TrimLeft(strings.TrimSpace(nameOrKey), "/")
	if strings.HasPrefix(cleanKey, TargetStorageNamespace+"/") && strings.Count(cleanKey, "/") >= 2 {
		cleanKey = strings.TrimPrefix(cleanKey, TargetStorageNamespace+"/")
	}
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	if cleanClient == "" || strings.HasPrefix(cleanKey, cleanClient+"/") {
		return cleanKey
	}
	return cleanClient + "/" + cleanKey
}

func cleanStoreRelKey(key string) ([]string, string, error) {
	trimmed := strings.TrimSpace(key)
	trimmed = strings.TrimLeft(trimmed, "/")
	if trimmed == "" {
		return nil, "", errors.New("empty object key")
	}
	if strings.ContainsAny(trimmed, "\\\x00\r\n") {
		return nil, "", fmt.Errorf("invalid characters in object key %q", key)
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) == 0 || len(parts) > 3 {
		return nil, "", fmt.Errorf("invalid object key layout %q", key)
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, "", fmt.Errorf("disallowed path segment in object key %q", key)
		}
	}
	return parts, strings.Join(parts, "/"), nil
}

func matchNonS3StorageClassFilter(key, nativeClass, filter string) bool {
	f := strings.ToUpper(strings.TrimSpace(filter))
	switch f {
	case "", "ALL":
		return true
	case strings.ToUpper(nativeClass):
		return true
	case "DEEP_ARCHIVE":
		return strings.HasSuffix(key, ".zst.dat") && !strings.HasSuffix(key, "_list.zst.dat")
	case "STANDARD":
		return strings.HasSuffix(key, ".hmac") || strings.HasSuffix(key, "_list.zst.dat")
	default:
		return false
	}
}

func randomTempSuffix() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d.%s", os.Getpid(), hex.EncodeToString(b[:]))
}

// BuildSnapshotRecords aggregates flat ObjectStatus records under "<client>/" into sorted SnapshotRecords.
func BuildSnapshotRecords(slot int, summary string, client string, objs []ObjectStatus, knownMounts []MountInfo) []SnapshotRecord {
	byBase := make(map[string]*SnapshotRecord)
	for _, obj := range objs {
		meta, ok := ParseArchiveBase(client, obj.Key, knownMounts)
		if !ok {
			continue
		}
		rec, exists := byBase[meta.BaseName]
		if !exists {
			rec = &SnapshotRecord{
				Meta:          meta,
				GlacierState:  GlacierUnknown,
				TargetSlot:    slot,
				TargetSummary: summary,
			}
			byBase[meta.BaseName] = rec
		}
		if obj.LastModified.After(rec.LastModified) {
			rec.LastModified = obj.LastModified
		}

		switch {
		case strings.HasSuffix(obj.Key, "_list.zst.dat"):
			rec.HasList = true
			rec.ListSize = obj.Size
		case strings.HasSuffix(obj.Key, "_list.hmac"):
			rec.HasListHMAC = true
		case strings.HasSuffix(obj.Key, ".zst.dat"):
			rec.HasData = true
			rec.DataSize = obj.Size
			rec.DataClass = obj.StorageClass
			rec.GlacierState = obj.GlacierState
		case strings.HasSuffix(obj.Key, ".hmac"):
			rec.HasDataHMAC = true
		}
	}

	records := make([]SnapshotRecord, 0, len(byBase))
	for _, rec := range byBase {
		records = append(records, *rec)
	}

	sort.Slice(records, func(i, j int) bool {
		if !records[i].Meta.Timestamp.Equal(records[j].Meta.Timestamp) {
			return records[i].Meta.Timestamp.After(records[j].Meta.Timestamp)
		}
		if records[i].Meta.MountGuess != records[j].Meta.MountGuess {
			return records[i].Meta.MountGuess < records[j].Meta.MountGuess
		}
		return records[i].Meta.Level < records[j].Meta.Level
	})
	return records
}

// NewTargetStore instantiates a single TargetStore from a validated TargetConfig.
func NewTargetStore(ctx context.Context, slot int, t TargetConfig) (TargetStore, error) {
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("target %d: %w", slot, err)
	}
	switch t.DriverKind() {
	case TargetTypeS3:
		return NewS3TargetStore(ctx, slot, t)
	case TargetTypeLocal:
		return NewLocalStore(slot, t)
	case TargetTypeSSH:
		return NewSSHStore(slot, t)
	case TargetTypeFTP:
		return NewFTPStore(slot, t)
	default:
		return nil, fmt.Errorf("target %d: unsupported target type %q", slot, t.Type)
	}
}

// NewTargetStores builds all active TargetStores (strictly capped at MaxTargets = 2).
func NewTargetStores(ctx context.Context, cfg *Config) ([]TargetStore, error) {
	targets, err := cfg.ActiveTargets()
	if err != nil {
		return nil, err
	}
	if len(targets) > MaxTargets {
		return nil, fmt.Errorf("kerr supports at most %d targets simultaneously (got %d)", MaxTargets, len(targets))
	}
	stores := make([]TargetStore, 0, len(targets))
	for i, tc := range targets {
		st, sErr := NewTargetStore(ctx, i+1, tc)
		if sErr != nil {
			return nil, sErr
		}
		stores = append(stores, st)
	}
	return stores, nil
}

type fanOutChanReader struct {
	ctx    context.Context
	ch     chan []byte
	cur    []byte
	mu     sync.Mutex
	srcErr error
}

func (r *fanOutChanReader) setErr(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	if r.srcErr == nil {
		r.srcErr = err
	}
	r.mu.Unlock()
}

func (r *fanOutChanReader) getErr() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srcErr
}

func (r *fanOutChanReader) Read(p []byte) (int, error) {
	if len(r.cur) == 0 {
		select {
		case chunk, ok := <-r.ch:
			if !ok {
				if err := r.getErr(); err != nil {
					return 0, err
				}
				return 0, io.EOF
			}
			r.cur = chunk
		case <-r.ctx.Done():
			if err := r.getErr(); err != nil {
				return 0, err
			}
			return 0, r.ctx.Err()
		}
	}
	n := copy(p, r.cur)
	r.cur = r.cur[n:]
	return n, nil
}

// UploadArchiveFanOut streams a single ciphertext reader concurrently across 1 or 2 TargetStores.
// Under the strict atomic policy, if either target fails, both abort and any partial archive is removed.
func UploadArchiveFanOut(ctx context.Context, stores []TargetStore, key string, src io.Reader) error {
	if len(stores) == 0 {
		return errors.New("no target stores configured")
	}
	if len(stores) > MaxTargets {
		return fmt.Errorf("cannot fan out to %d targets (limit %d)", len(stores), MaxTargets)
	}
	if len(stores) == 1 {
		return stores[0].UploadArchiveStream(ctx, key, src)
	}

	fanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	readers := make([]*fanOutChanReader, len(stores))
	for i := range stores {
		readers[i] = &fanOutChanReader{
			ctx: fanCtx,
			ch:  make(chan []byte, fanOutQueueDepth),
		}
	}

	errs := make([]error, len(stores))
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := stores[idx].UploadArchiveStream(fanCtx, key, readers[idx])
			if err != nil {
				errs[idx] = fmt.Errorf("target %d (%s): %w", stores[idx].Slot(), stores[idx].Driver(), err)
				cancel()
			}
		}(i)
	}

	buf := make([]byte, fanOutChunkSize)
	var readErr error
pumpLoop:
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			chunk := bytes.Clone(buf[:n])
			for i := range readers {
				select {
				case readers[i].ch <- chunk:
				case <-fanCtx.Done():
					break pumpLoop
				}
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			readErr = rErr
			for i := range readers {
				readers[i].setErr(rErr)
			}
			cancel()
			break
		}
	}

	for i := range readers {
		close(readers[i].ch)
	}
	wg.Wait()

	var joined []string
	if readErr != nil {
		joined = append(joined, readErr.Error())
	}
	for _, e := range errs {
		if e != nil {
			joined = append(joined, e.Error())
		}
	}
	if len(joined) > 0 {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		for _, st := range stores {
			_ = st.DeleteObject(cleanCtx, key)
		}
		cleanCancel()
		return errors.New(strings.Join(joined, "; "))
	}
	return nil
}

// PutMetadataFanOut writes small authenticated metadata objects (.hmac, _list.zst.dat, _list.hmac) to all active targets.
func PutMetadataFanOut(ctx context.Context, stores []TargetStore, key string, data []byte) error {
	if len(stores) == 0 {
		return errors.New("no target stores configured")
	}
	if len(stores) == 1 {
		return stores[0].PutMetadataBytes(ctx, key, data)
	}
	errs := make([]error, len(stores))
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := stores[idx].PutMetadataBytes(ctx, key, data); err != nil {
				errs[idx] = fmt.Errorf("target %d (%s): %w", stores[idx].Slot(), stores[idx].Driver(), err)
			}
		}(i)
	}
	wg.Wait()

	var joined []string
	for _, e := range errs {
		if e != nil {
			joined = append(joined, e.Error())
		}
	}
	if len(joined) > 0 {
		return errors.New(strings.Join(joined, "; "))
	}
	return nil
}

// ============================================================================
// LOCAL / OS-MOUNTED NFS, CIFS & GEFS TARGET STORE
// ============================================================================

// LocalStore stores snapshots under "<basePath>/kerr/<client>/" in a local directory
// or kernel-mounted NFS/CIFS/GEFS share while validating require_mount on "<basePath>".
type LocalStore struct {
	slot         int
	basePath     string
	requireMount bool
}

var _ TargetStore = (*LocalStore)(nil)

func NewLocalStore(slot int, t TargetConfig) (*LocalStore, error) {
	clean := filepath.Clean(strings.TrimSpace(t.Path))
	if !filepath.IsAbs(clean) || clean == "/" {
		return nil, fmt.Errorf("local target path %q must be an absolute directory below /", t.Path)
	}
	return &LocalStore{
		slot:         slot,
		basePath:     clean,
		requireMount: t.RequireMount,
	}, nil
}

func (l *LocalStore) Slot() int      { return l.slot }
func (l *LocalStore) Driver() string { return TargetTypeLocal }

func (l *LocalStore) namespacePath() string {
	return filepath.Join(l.basePath, TargetStorageNamespace)
}

func (l *LocalStore) DisplayURI(client string) string {
	c := strings.Trim(strings.TrimSpace(client), "/")
	nsPath := l.namespacePath()
	if c == "" {
		return "local:" + nsPath + "/"
	}
	return "local:" + filepath.Join(nsPath, c) + "/"
}

func resolveExistingAncestor(p string) string {
	cur := filepath.Clean(p)
	var suffix []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(p)
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
}

func (l *LocalStore) checkReady() error {
	if !l.requireMount {
		return nil
	}
	mounts, err := ListMounts()
	if err != nil {
		return fmt.Errorf("verify mount table for %s: %w", l.basePath, err)
	}
	resolved := resolveExistingAncestor(l.basePath)
	bestMount := ""
	for _, m := range mounts {
		mp := filepath.Clean(m.MountPoint)
		if mp == "/" {
			continue
		}
		if resolved == mp || strings.HasPrefix(resolved, mp+"/") {
			if len(mp) > len(bestMount) {
				bestMount = mp
			}
		}
	}
	if bestMount == "" {
		return fmt.Errorf("local target %s has require_mount=true, but resolves to root '/' (mount NFS/CIFS/disk first)", l.basePath)
	}
	return nil
}

// ProbeReadiness performs a non-mutating mount and base-directory check for runtime target selection.
func (l *LocalStore) ProbeReadiness(ctx context.Context, _ string) (int, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return TargetRankUnreachable, err
		}
	}
	if err := l.checkReady(); err != nil {
		return TargetRankUnreachable, err
	}
	st, err := os.Stat(l.basePath)
	if err != nil {
		return TargetRankUnreachable, fmt.Errorf("stat local target %s: %w", l.basePath, err)
	}
	if !st.IsDir() {
		return TargetRankUnreachable, fmt.Errorf("local target %s is not a directory", l.basePath)
	}
	return TargetRankReadyHot, nil
}

func (l *LocalStore) resolveObjectPath(key string) (string, error) {
	parts, _, err := cleanStoreRelKey(key)
	if err != nil {
		return "", err
	}
	elems := append([]string{l.namespacePath()}, parts...)
	return filepath.Join(elems...), nil
}

func renameOverwriting(tmpPath, finalPath string) error {
	if err := os.Rename(tmpPath, finalPath); err != nil {
		// Retry once after unlinking destination for Plan 9 wstat and SMB/CIFS mounts that disallow overwrite-on-rename.
		_ = os.Remove(finalPath)
		if err2 := os.Rename(tmpPath, finalPath); err2 != nil {
			return err
		}
	}
	return nil
}

func (l *LocalStore) TestConnection(_ context.Context, clientPrefix string) error {
	if err := l.checkReady(); err != nil {
		return err
	}
	c := strings.Trim(strings.TrimSpace(clientPrefix), "/")
	dir := l.namespacePath()
	if c != "" {
		if strings.ContainsAny(c, "/\\\x00") || c == "." || c == ".." {
			return fmt.Errorf("invalid client prefix %q", clientPrefix)
		}
		dir = filepath.Join(dir, c)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir local target %s: %w", dir, err)
	}
	probeTmp := filepath.Join(dir, ".kerr_probe_tmp_"+randomTempSuffix())
	probeDst := filepath.Join(dir, ".kerr_probe_"+randomTempSuffix())
	f, err := os.OpenFile(probeTmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("write probe in %s: %w", dir, err)
	}
	_, wErr := f.Write([]byte("kerr-probe"))
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(probeTmp)
		return fmt.Errorf("flush probe in %s: %v / %v / %v", dir, wErr, sErr, cErr)
	}
	if err := renameOverwriting(probeTmp, probeDst); err != nil {
		_ = os.Remove(probeTmp)
		return fmt.Errorf("atomic rename probe in %s: %w", dir, err)
	}
	_ = os.Remove(probeDst)
	return nil
}

func (l *LocalStore) UploadArchiveStream(ctx context.Context, key string, body io.Reader) error {
	if err := l.checkReady(); err != nil {
		return err
	}
	finalPath, err := l.resolveObjectPath(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(finalPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmpPath := filepath.Join(dir, fmt.Sprintf(".tmp.kerr.%s.%s", filepath.Base(finalPath), randomTempSuffix()))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create temp archive %s: %w", tmpPath, err)
	}
	_ = f.Chmod(0600) // Best-effort; CIFS mounts with file_mode masks may ignore POSIX chmod.

	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	buf := make([]byte, 256*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rErr := body.Read(buf)
		if n > 0 {
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				return fmt.Errorf("write local archive %s: %w", finalPath, wErr)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return rErr
		}
	}

	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync local archive %s: %w", finalPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close local archive %s: %w", finalPath, err)
	}
	if err := renameOverwriting(tmpPath, finalPath); err != nil {
		return fmt.Errorf("commit local archive %s: %w", finalPath, err)
	}
	ok = true
	return nil
}

func (l *LocalStore) PutMetadataBytes(ctx context.Context, key string, data []byte) error {
	return l.UploadArchiveStream(ctx, key, bytes.NewReader(data))
}

func (l *LocalStore) GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	rc, _, err := l.OpenStream(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var r io.Reader = rc
	if maxBytes > 0 {
		r = io.LimitReader(rc, maxBytes+1)
	}
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read local object %s: %w", key, err)
	}
	if maxBytes > 0 && int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("local object %s exceeds maximum size (%d bytes)", key, maxBytes)
	}
	return buf, nil
}

func (l *LocalStore) OpenStream(_ context.Context, key string) (io.ReadCloser, int64, error) {
	if err := l.checkReady(); err != nil {
		return nil, 0, err
	}
	fullPath, err := l.resolveObjectPath(key)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open local object %s: %w", fullPath, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("stat local object %s: %w", fullPath, err)
	}
	return f, st.Size(), nil
}

func (l *LocalStore) HeadStatus(_ context.Context, key string) (*ObjectStatus, error) {
	if err := l.checkReady(); err != nil {
		return nil, err
	}
	_, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return nil, err
	}
	fullPath, err := l.resolveObjectPath(cleanKey)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(fullPath)
	if err != nil {
		return nil, fmt.Errorf("stat local object %s: %w", fullPath, err)
	}
	return &ObjectStatus{
		Key:          cleanKey,
		Size:         st.Size(),
		StorageClass: "LOCAL",
		LastModified: st.ModTime().Local(),
		GlacierState: GlacierReady,
	}, nil
}

func (l *LocalStore) RequestThaw(ctx context.Context, key string, _ string, _ int32) (string, error) {
	if _, err := l.HeadStatus(ctx, key); err != nil {
		return GlacierUnknown, err
	}
	return GlacierReady, nil
}

func (l *LocalStore) DeleteObject(_ context.Context, key string) error {
	if err := l.checkReady(); err != nil {
		return err
	}
	fullPath, err := l.resolveObjectPath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete local object %s: %w", fullPath, err)
	}
	return nil
}

func (l *LocalStore) DeleteSnapshot(ctx context.Context, meta ArchiveMeta) error {
	var firstErr error
	for _, k := range []string{meta.DataKey, meta.DataHMAC, meta.ListKey, meta.ListHMAC} {
		if err := l.DeleteObject(ctx, k); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (l *LocalStore) ListClients(_ context.Context) ([]string, error) {
	if err := l.checkReady(); err != nil {
		return nil, err
	}
	nsDir := l.namespacePath()
	entries, err := os.ReadDir(nsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("readdir %s: %w", nsDir, err)
	}
	var clients []string
	for _, de := range entries {
		name := de.Name()
		if !de.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		clients = append(clients, name)
	}
	sort.Strings(clients)
	return clients, nil
}

func (l *LocalStore) ListObjects(_ context.Context, client string, storageClassFilter string) ([]ObjectStatus, error) {
	if err := l.checkReady(); err != nil {
		return nil, err
	}
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	if cleanClient == "" || strings.ContainsAny(cleanClient, "/\\\x00") || cleanClient == "." || cleanClient == ".." {
		return nil, fmt.Errorf("invalid client identifier %q", client)
	}
	dir := filepath.Join(l.namespacePath(), cleanClient)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("readdir %s: %w", dir, err)
	}

	var results []ObjectStatus
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		info, iErr := de.Info()
		if iErr != nil {
			continue
		}
		relKey := cleanClient + "/" + name
		if !matchNonS3StorageClassFilter(relKey, "LOCAL", storageClassFilter) {
			continue
		}
		results = append(results, ObjectStatus{
			Key:          relKey,
			Size:         info.Size(),
			StorageClass: "LOCAL",
			LastModified: info.ModTime().Local(),
			GlacierState: GlacierReady,
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Key < results[j].Key })
	return results, nil
}

func (l *LocalStore) ListSnapshots(ctx context.Context, client string, knownMounts []MountInfo, _ bool) ([]SnapshotRecord, error) {
	objs, err := l.ListObjects(ctx, client, "ALL")
	if err != nil {
		return nil, err
	}
	return BuildSnapshotRecords(l.slot, l.DisplayURI(client), client, objs, knownMounts), nil
}

func (l *LocalStore) scanClientIncomplete(cleanClient string) ([]IncompleteUpload, error) {
	dir := filepath.Join(l.namespacePath(), cleanClient)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("readdir %s: %w", dir, err)
	}
	var out []IncompleteUpload
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !isKerrOrphanTempName(name) {
			continue
		}
		info, iErr := de.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, IncompleteUpload{
			Key:          cleanClient + "/" + name,
			UploadID:     "local-temp",
			StorageClass: "LOCAL_TMP",
			Initiated:    info.ModTime().Local(),
			Parts:        1,
			Size:         info.Size(),
		})
	}
	return out, nil
}

func (l *LocalStore) ListIncompleteUploads(ctx context.Context, client string) ([]IncompleteUpload, error) {
	if err := l.checkReady(); err != nil {
		return nil, err
	}
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	var clients []string
	if cleanClient == "" {
		var err error
		clients, err = l.ListClients(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		if strings.ContainsAny(cleanClient, "/\\\x00") || cleanClient == "." || cleanClient == ".." {
			return nil, fmt.Errorf("invalid client identifier %q", client)
		}
		clients = []string{cleanClient}
	}

	var results []IncompleteUpload
	for _, c := range clients {
		items, err := l.scanClientIncomplete(c)
		if err != nil {
			return nil, err
		}
		results = append(results, items...)
	}
	sortIncompleteUploads(results)
	return results, nil
}

func (l *LocalStore) PruneIncompleteUploads(ctx context.Context, client string, minAge time.Duration) ([]IncompleteUpload, error) {
	uploads, err := l.ListIncompleteUploads(ctx, client)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var reaped []IncompleteUpload
	var firstErr error
	for _, u := range uploads {
		if minAge > 0 && (u.Initiated.IsZero() || now.Sub(u.Initiated) < minAge) {
			continue
		}
		fullPath, rErr := l.resolveObjectPath(u.Key)
		if rErr != nil {
			if firstErr == nil {
				firstErr = rErr
			}
			continue
		}
		if !isKerrOrphanTempName(filepath.Base(fullPath)) {
			continue
		}
		if rmErr := os.Remove(fullPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = fmt.Errorf("remove orphaned temp file %s: %w", fullPath, rmErr)
			}
			continue
		}
		reaped = append(reaped, u)
	}
	return reaped, firstErr
}

// ============================================================================
// SSH TARGET STORE (POSIX OpenSSH BatchMode=yes / Plan 9 native /bin/ssh)
// ============================================================================

// SSHStore streams backups and restores over SSH under "<basePath>/kerr/<client>/"
// with length-verified atomic remote renames.
type SSHStore struct {
	slot     int
	sshBin   string
	host     string
	port     int
	user     string
	basePath string
	sshKey   string
}

var _ TargetStore = (*SSHStore)(nil)

func resolveSSHBinary() (string, error) {
	return resolvePlatformSSHBinary()
}

func validateSafeSSHToken(label, val string) error {
	if val == "" {
		return nil
	}
	if strings.HasPrefix(val, "-") || strings.ContainsAny(val, " \t\r\n\x00") {
		return fmt.Errorf("invalid SSH %s %q", label, val)
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func NewSSHStore(slot int, t TargetConfig) (*SSHStore, error) {
	sshBin, err := resolveSSHBinary()
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(t.Host)
	user := strings.TrimSpace(t.User)
	basePath := strings.TrimSpace(t.Path)
	sshKey := strings.TrimSpace(t.SSHKey)

	if err := validateSafeSSHToken("host", host); err != nil {
		return nil, err
	}
	if err := validateSafeSSHToken("user", user); err != nil {
		return nil, err
	}
	if basePath == "" || strings.ContainsAny(basePath, "\r\n\x00") {
		return nil, fmt.Errorf("invalid SSH remote path %q", basePath)
	}
	if strings.ContainsAny(sshKey, "\r\n\x00") {
		return nil, errors.New("invalid SSH identity key path")
	}

	cleanBase := strings.TrimRight(basePath, "/")
	if cleanBase == "" && strings.HasPrefix(basePath, "/") {
		cleanBase = "/"
	}

	return &SSHStore{
		slot:     slot,
		sshBin:   sshBin,
		host:     host,
		port:     t.EffectivePort(),
		user:     user,
		basePath: cleanBase,
		sshKey:   sshKey,
	}, nil
}

func (s *SSHStore) Slot() int      { return s.slot }
func (s *SSHStore) Driver() string { return TargetTypeSSH }

func (s *SSHStore) targetDestination() string {
	if s.user != "" {
		return s.user + "@" + s.host
	}
	return s.host
}

func (s *SSHStore) DisplayURI(client string) string {
	hostPart := s.targetDestination()
	if s.port > 0 && s.port != 22 {
		hostPart = fmt.Sprintf("%s:%d", hostPart, s.port)
	}
	rp := strings.Trim(s.basePath, "/")
	c := strings.Trim(strings.TrimSpace(client), "/")
	switch {
	case rp != "" && c != "":
		return fmt.Sprintf("ssh://%s/%s/%s/%s/", hostPart, rp, TargetStorageNamespace, c)
	case rp != "":
		return fmt.Sprintf("ssh://%s/%s/%s/", hostPart, rp, TargetStorageNamespace)
	case c != "":
		return fmt.Sprintf("ssh://%s/%s/%s/", hostPart, TargetStorageNamespace, c)
	default:
		return fmt.Sprintf("ssh://%s/%s/", hostPart, TargetStorageNamespace)
	}
}

const sshRemotePathInit = `PATH="${PATH:+$PATH:}/usr/bin:/bin:/sbin:/usr/sbin:/usr/gnu/bin:/opt/ooce/bin:/opt/local/bin:/usr/pkg/bin:/usr/local/bin"; export PATH; `

func (s *SSHStore) buildCmd(ctx context.Context, posixScript string) *exec.Cmd {
	remoteCmd := "/bin/sh -c " + shellSingleQuote(sshRemotePathInit+posixScript)
	return buildPlatformSSHCmd(ctx, s.sshBin, s.host, s.port, s.user, s.sshKey, remoteCmd)
}

func (s *SSHStore) runScript(ctx context.Context, script string) ([]byte, error) {
	cmd := s.buildCmd(ctx, script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("ssh %s: %w (%s)", s.targetDestination(), err, msg)
		}
		return nil, fmt.Errorf("ssh %s: %w", s.targetDestination(), err)
	}
	return stdout.Bytes(), nil
}

func (s *SSHStore) remoteBaseDir() string {
	if s.basePath == "" {
		return "."
	}
	return s.basePath
}

func (s *SSHStore) remoteNamespaceDir() string {
	base := s.remoteBaseDir()
	if base == "/" {
		return "/" + TargetStorageNamespace
	}
	return strings.TrimRight(base, "/") + "/" + TargetStorageNamespace
}

func (s *SSHStore) remoteObjectPath(key string) (string, string, error) {
	parts, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return "", "", err
	}
	nsDir := s.remoteNamespaceDir()
	full := nsDir + "/" + strings.Join(parts, "/")
	dir := nsDir
	if len(parts) > 1 {
		dir = nsDir + "/" + strings.Join(parts[:len(parts)-1], "/")
	}
	return dir, full, cleanKeyError(cleanKey)
}

func cleanKeyError(_ string) error { return nil }

// ProbeReadiness performs a bounded, read-only SSH directory check on remoteBaseDir.
func (s *SSHStore) ProbeReadiness(ctx context.Context, _ string) (int, error) {
	probeCtx, cancel := context.WithTimeout(ctx, DefaultTargetProbeTimeout)
	defer cancel()

	cmd := s.buildCmd(probeCtx, "[ -d "+shellSingleQuote(s.remoteBaseDir())+" ]")
	cmd.WaitDelay = 250 * time.Millisecond
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return TargetRankUnreachable, fmt.Errorf("ssh probe %s: %w (%s)", s.targetDestination(), err, msg)
		}
		return TargetRankUnreachable, fmt.Errorf("ssh probe %s: %w", s.targetDestination(), err)
	}
	return TargetRankReadyHot, nil
}

func (s *SSHStore) TestConnection(ctx context.Context, clientPrefix string) error {
	c := strings.Trim(strings.TrimSpace(clientPrefix), "/")
	dir := s.remoteNamespaceDir()
	if c != "" {
		if strings.ContainsAny(c, "/\\\x00\r\n") || c == "." || c == ".." {
			return fmt.Errorf("invalid client prefix %q", clientPrefix)
		}
		dir = dir + "/" + c
	}
	probe := fmt.Sprintf("%s/.kerr_probe.%s", dir, randomTempSuffix())
	script := fmt.Sprintf(
		"umask 077 && mkdir -p -m 0700 -- %s && : > %s && rm -f -- %s",
		shellSingleQuote(dir), shellSingleQuote(probe), shellSingleQuote(probe),
	)
	_, err := s.runScript(ctx, script)
	return err
}

func (s *SSHStore) UploadArchiveStream(ctx context.Context, key string, body io.Reader) error {
	dir, finalPath, err := s.remoteObjectPath(key)
	if err != nil {
		return err
	}
	parts, _, _ := cleanStoreRelKey(key)
	baseName := parts[len(parts)-1]
	tmpPath := fmt.Sprintf("%s/.tmp.kerr.%s.%s", dir, baseName, randomTempSuffix())

	// Step 1: Stream ciphertext to remote 0600 temp file.
	writeScript := fmt.Sprintf(
		"umask 077 && mkdir -p -m 0700 -- %s && cat > %s",
		shellSingleQuote(dir), shellSingleQuote(tmpPath),
	)
	cmd := s.buildCmd(ctx, writeScript)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("attach ssh stdin: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		return fmt.Errorf("start ssh upload to %s: %w", s.targetDestination(), err)
	}

	written, copyErr := io.Copy(stdinPipe, body)
	closeErr := stdinPipe.Close()
	waitErr := cmd.Wait()

	cleanupRemoteTmp := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = s.runScript(cleanCtx, "rm -f -- "+shellSingleQuote(tmpPath))
	}

	if copyErr != nil {
		cleanupRemoteTmp()
		return fmt.Errorf("stream to ssh %s: %w", s.targetDestination(), copyErr)
	}
	if err := ctx.Err(); err != nil {
		cleanupRemoteTmp()
		return err
	}
	if closeErr != nil || waitErr != nil {
		cleanupRemoteTmp()
		errTxt := strings.TrimSpace(stderr.String())
		return fmt.Errorf("ssh stream %s failed: %v / %v (%s)", s.targetDestination(), closeErr, waitErr, errTxt)
	}

	// Step 2: Verify exact remote byte count before atomic rename so truncated TCP drops can never commit.
	commitScript := fmt.Sprintf(
		"sz=$(wc -c < %s | tr -d ' \\t\\r\\n') && [ \"$sz\" = \"%d\" ] && mv -f -- %s %s",
		shellSingleQuote(tmpPath), written, shellSingleQuote(tmpPath), shellSingleQuote(finalPath),
	)
	if _, err := s.runScript(ctx, commitScript); err != nil {
		cleanupRemoteTmp()
		return fmt.Errorf("verify & commit remote ssh object %s: %w", finalPath, err)
	}
	return nil
}

func (s *SSHStore) PutMetadataBytes(ctx context.Context, key string, data []byte) error {
	dir, finalPath, err := s.remoteObjectPath(key)
	if err != nil {
		return err
	}
	parts, _, _ := cleanStoreRelKey(key)
	baseName := parts[len(parts)-1]
	tmpPath := fmt.Sprintf("%s/.tmp.kerr.%s.%s", dir, baseName, randomTempSuffix())

	script := fmt.Sprintf(
		"umask 077 && mkdir -p -m 0700 -- %s && cat > %s && sz=$(wc -c < %s | tr -d ' \\t\\r\\n') && if [ \"$sz\" = \"%d\" ]; then mv -f -- %s %s; else rm -f -- %s; exit 1; fi",
		shellSingleQuote(dir),
		shellSingleQuote(tmpPath),
		shellSingleQuote(tmpPath),
		len(data),
		shellSingleQuote(tmpPath),
		shellSingleQuote(finalPath),
		shellSingleQuote(tmpPath),
	)
	cmd := s.buildCmd(ctx, script)
	cmd.Stdin = bytes.NewReader(data)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("put ssh metadata %s: %w (%s)", finalPath, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type sshStreamReader struct {
	cmd        *exec.Cmd
	stdout     io.ReadCloser
	stderr     *bytes.Buffer
	eof        atomic.Bool
	aborted    bool
	finishOnce sync.Once
	finishErr  error
}

func (r *sshStreamReader) Read(p []byte) (int, error) {
	if r.eof.Load() {
		if r.aborted {
			return 0, os.ErrClosed
		}
		if r.finishErr != nil {
			return 0, r.finishErr
		}
		return 0, io.EOF
	}
	n, err := r.stdout.Read(p)
	if err == io.EOF {
		if wErr := r.finish(false); wErr != nil {
			return n, wErr
		}
		return n, io.EOF
	}
	if err != nil {
		_ = r.finish(true)
		return n, err
	}
	return n, nil
}

func (r *sshStreamReader) finish(abort bool) error {
	r.finishOnce.Do(func() {
		defer r.eof.Store(true)
		r.aborted = abort
		_ = r.stdout.Close()
		if abort && r.cmd.Process != nil {
			_ = r.cmd.Process.Kill()
		}
		wErr := r.cmd.Wait()
		if !abort && wErr != nil {
			r.finishErr = fmt.Errorf("ssh stream read failed: %w (%s)", wErr, strings.TrimSpace(r.stderr.String()))
		}
	})
	return r.finishErr
}

func (r *sshStreamReader) Close() error {
	return r.finish(true)
}

func (s *SSHStore) OpenStream(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	st, err := s.HeadStatus(ctx, key)
	if err != nil {
		return nil, 0, err
	}
	_, fullPath, err := s.remoteObjectPath(key)
	if err != nil {
		return nil, 0, err
	}
	cmd := s.buildCmd(ctx, "cat -- "+shellSingleQuote(fullPath))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, fmt.Errorf("attach ssh stdout: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = stdout.Close()
		return nil, 0, fmt.Errorf("start ssh stream %s: %w", fullPath, err)
	}
	return &sshStreamReader{
		cmd:    cmd,
		stdout: stdout,
		stderr: &stderr,
	}, st.Size, nil
}

func (s *SSHStore) GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	rc, _, err := s.OpenStream(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var r io.Reader = rc
	if maxBytes > 0 {
		r = io.LimitReader(rc, maxBytes+1)
	}
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read ssh object %s: %w", key, err)
	}
	if maxBytes > 0 && int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("ssh object %s exceeds maximum size (%d bytes)", key, maxBytes)
	}
	return buf, nil
}

func (s *SSHStore) HeadStatus(ctx context.Context, key string) (*ObjectStatus, error) {
	_, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return nil, err
	}
	_, fullPath, err := s.remoteObjectPath(cleanKey)
	if err != nil {
		return nil, err
	}
	q := shellSingleQuote(fullPath)
	script := fmt.Sprintf(
		"[ -f %s ] || exit 2; if stat -c '%%s %%Y' %s >/dev/null 2>&1; then stat -c '%%s %%Y' -- %s; else stat -f '%%z %%m' -- %s; fi",
		q, q, q, q,
	)
	out, err := s.runScript(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("head ssh object %s: %w", fullPath, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return nil, fmt.Errorf("unexpected stat output for ssh object %s: %q", fullPath, string(out))
	}
	sz, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse ssh object size %s: %w", fullPath, err)
	}
	sec, _ := strconv.ParseInt(fields[1], 10, 64)
	var modTime time.Time
	if sec > 0 {
		modTime = time.Unix(sec, 0).Local()
	}
	return &ObjectStatus{
		Key:          cleanKey,
		Size:         sz,
		StorageClass: "SSH",
		LastModified: modTime,
		GlacierState: GlacierReady,
	}, nil
}

func (s *SSHStore) RequestThaw(ctx context.Context, key string, _ string, _ int32) (string, error) {
	if _, err := s.HeadStatus(ctx, key); err != nil {
		return GlacierUnknown, err
	}
	return GlacierReady, nil
}

func (s *SSHStore) DeleteObject(ctx context.Context, key string) error {
	_, fullPath, err := s.remoteObjectPath(key)
	if err != nil {
		return err
	}
	_, err = s.runScript(ctx, "rm -f -- "+shellSingleQuote(fullPath))
	return err
}

func (s *SSHStore) DeleteSnapshot(ctx context.Context, meta ArchiveMeta) error {
	var quoted []string
	for _, k := range []string{meta.DataKey, meta.DataHMAC, meta.ListKey, meta.ListHMAC} {
		_, fullPath, err := s.remoteObjectPath(k)
		if err != nil {
			return err
		}
		quoted = append(quoted, shellSingleQuote(fullPath))
	}
	_, err := s.runScript(ctx, "rm -f -- "+strings.Join(quoted, " "))
	return err
}

func (s *SSHStore) ListClients(ctx context.Context) ([]string, error) {
	qb := shellSingleQuote(s.remoteNamespaceDir())
	script := fmt.Sprintf(
		"b=%s; [ -d \"$b\" ] || exit 0; for d in \"$b\"/*; do [ -d \"$d\" ] || continue; printf '%%s\\n' \"${d##*/}\"; done",
		qb,
	)
	out, err := s.runScript(ctx, script)
	if err != nil {
		return nil, err
	}
	var clients []string
	for _, raw := range strings.Split(string(out), "\n") {
		name := strings.TrimSpace(raw)
		if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		clients = append(clients, name)
	}
	sort.Strings(clients)
	return clients, nil
}

func (s *SSHStore) ListObjects(ctx context.Context, client string, storageClassFilter string) ([]ObjectStatus, error) {
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	if cleanClient == "" || strings.ContainsAny(cleanClient, "/\\\x00\r\n") || cleanClient == "." || cleanClient == ".." {
		return nil, fmt.Errorf("invalid client identifier %q", client)
	}
	clientDir := s.remoteNamespaceDir() + "/" + cleanClient
	qd := shellSingleQuote(clientDir)

	script := fmt.Sprintf(
		"d=%s; [ -d \"$d\" ] || exit 0; "+
			"if stat -c '%%s %%Y' . >/dev/null 2>&1; then "+
			"for f in \"$d\"/*; do [ -f \"$f\" ] || continue; printf '%%s\\t%%s\\n' \"$(stat -c '%%s %%Y' -- \"$f\")\" \"${f##*/}\"; done; "+
			"else "+
			"for f in \"$d\"/*; do [ -f \"$f\" ] || continue; printf '%%s\\t%%s\\n' \"$(stat -f '%%z %%m' -- \"$f\")\" \"${f##*/}\"; done; "+
			"fi",
		qd,
	)
	out, err := s.runScript(ctx, script)
	if err != nil {
		return nil, err
	}

	var results []ObjectStatus
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		tabIdx := strings.IndexByte(line, '\t')
		if tabIdx <= 0 {
			continue
		}
		metaPart := strings.Fields(line[:tabIdx])
		name := line[tabIdx+1:]
		if len(metaPart) < 2 || name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		sz, sErr := strconv.ParseInt(metaPart[0], 10, 64)
		if sErr != nil {
			continue
		}
		sec, _ := strconv.ParseInt(metaPart[1], 10, 64)
		var modTime time.Time
		if sec > 0 {
			modTime = time.Unix(sec, 0).Local()
		}
		relKey := cleanClient + "/" + name
		if !matchNonS3StorageClassFilter(relKey, "SSH", storageClassFilter) {
			continue
		}
		results = append(results, ObjectStatus{
			Key:          relKey,
			Size:         sz,
			StorageClass: "SSH",
			LastModified: modTime,
			GlacierState: GlacierReady,
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Key < results[j].Key })
	return results, nil
}

func (s *SSHStore) ListSnapshots(ctx context.Context, client string, knownMounts []MountInfo, _ bool) ([]SnapshotRecord, error) {
	objs, err := s.ListObjects(ctx, client, "ALL")
	if err != nil {
		return nil, err
	}
	return BuildSnapshotRecords(s.slot, s.DisplayURI(client), client, objs, knownMounts), nil
}

func (s *SSHStore) scanClientIncomplete(ctx context.Context, cleanClient string) ([]IncompleteUpload, error) {
	clientDir := s.remoteNamespaceDir() + "/" + cleanClient
	qd := shellSingleQuote(clientDir)

	script := fmt.Sprintf(
		"d=%s; [ -d \"$d\" ] || exit 0; "+
			"if stat -c '%%s %%Y' . >/dev/null 2>&1; then "+
			"for f in \"$d\"/.tmp.kerr.* \"$d\"/.kerr_probe_* \"$d\"/.kerr_probe.*; do [ -f \"$f\" ] || continue; printf '%%s\\t%%s\\n' \"$(stat -c '%%s %%Y' -- \"$f\")\" \"${f##*/}\"; done; "+
			"else "+
			"for f in \"$d\"/.tmp.kerr.* \"$d\"/.kerr_probe_* \"$d\"/.kerr_probe.*; do [ -f \"$f\" ] || continue; printf '%%s\\t%%s\\n' \"$(stat -f '%%z %%m' -- \"$f\")\" \"${f##*/}\"; done; "+
			"fi",
		qd,
	)
	out, err := s.runScript(ctx, script)
	if err != nil {
		return nil, err
	}

	var results []IncompleteUpload
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		tabIdx := strings.IndexByte(line, '\t')
		if tabIdx <= 0 {
			continue
		}
		metaPart := strings.Fields(line[:tabIdx])
		name := line[tabIdx+1:]
		if len(metaPart) < 2 || !isKerrOrphanTempName(name) {
			continue
		}
		sz, sErr := strconv.ParseInt(metaPart[0], 10, 64)
		if sErr != nil {
			continue
		}
		sec, _ := strconv.ParseInt(metaPart[1], 10, 64)
		var modTime time.Time
		if sec > 0 {
			modTime = time.Unix(sec, 0).Local()
		}
		results = append(results, IncompleteUpload{
			Key:          cleanClient + "/" + name,
			UploadID:     "ssh-temp",
			StorageClass: "SSH_TMP",
			Initiated:    modTime,
			Parts:        1,
			Size:         sz,
		})
	}
	return results, nil
}

func (s *SSHStore) ListIncompleteUploads(ctx context.Context, client string) ([]IncompleteUpload, error) {
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	var clients []string
	if cleanClient == "" {
		var err error
		clients, err = s.ListClients(ctx)
		if err != nil {
			return nil, err
		}
	} else {
		if strings.ContainsAny(cleanClient, "/\\\x00\r\n") || cleanClient == "." || cleanClient == ".." {
			return nil, fmt.Errorf("invalid client identifier %q", client)
		}
		clients = []string{cleanClient}
	}

	var results []IncompleteUpload
	for _, c := range clients {
		items, err := s.scanClientIncomplete(ctx, c)
		if err != nil {
			return nil, err
		}
		results = append(results, items...)
	}
	sortIncompleteUploads(results)
	return results, nil
}

func (s *SSHStore) PruneIncompleteUploads(ctx context.Context, client string, minAge time.Duration) ([]IncompleteUpload, error) {
	uploads, err := s.ListIncompleteUploads(ctx, client)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var candidates []IncompleteUpload
	var quotedPaths []string
	for _, u := range uploads {
		if minAge > 0 && (u.Initiated.IsZero() || now.Sub(u.Initiated) < minAge) {
			continue
		}
		_, fullPath, rErr := s.remoteObjectPath(u.Key)
		if rErr != nil {
			continue
		}
		base := fullPath
		if idx := strings.LastIndexByte(fullPath, '/'); idx >= 0 {
			base = fullPath[idx+1:]
		}
		if !isKerrOrphanTempName(base) {
			continue
		}
		candidates = append(candidates, u)
		quotedPaths = append(quotedPaths, shellSingleQuote(fullPath))
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	if _, err := s.runScript(ctx, "rm -f -- "+strings.Join(quotedPaths, " ")); err != nil {
		return nil, err
	}
	return candidates, nil
}
