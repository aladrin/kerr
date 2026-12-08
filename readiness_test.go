//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type stubReadinessStore struct {
	slot   int
	driver string
	rank   int
	err    error
}

var _ TargetStore = (*stubReadinessStore)(nil)

func (s *stubReadinessStore) Slot() int      { return s.slot }
func (s *stubReadinessStore) Driver() string { return s.driver }
func (s *stubReadinessStore) ProbeReadiness(_ context.Context, _ string) (int, error) {
	return s.rank, s.err
}
func (s *stubReadinessStore) DisplayURI(client string) string {
	return fmt.Sprintf("%s://slot-%d/%s/", s.driver, s.slot, client)
}
func (s *stubReadinessStore) TestConnection(_ context.Context, _ string) error { return s.err }
func (s *stubReadinessStore) PutMetadataBytes(_ context.Context, _ string, _ []byte) error {
	return nil
}
func (s *stubReadinessStore) UploadArchiveStream(_ context.Context, _ string, _ io.Reader) error {
	return nil
}
func (s *stubReadinessStore) GetBytes(_ context.Context, _ string, _ int64) ([]byte, error) {
	return nil, errors.New("not implemented")
}
func (s *stubReadinessStore) OpenStream(_ context.Context, _ string) (io.ReadCloser, int64, error) {
	return nil, 0, errors.New("not implemented")
}
func (s *stubReadinessStore) HeadStatus(_ context.Context, _ string) (*ObjectStatus, error) {
	return nil, errors.New("not implemented")
}
func (s *stubReadinessStore) RequestThaw(_ context.Context, _ string, _ string, _ int32) (string, error) {
	return GlacierUnknown, errors.New("not implemented")
}
func (s *stubReadinessStore) DeleteObject(_ context.Context, _ string) error        { return nil }
func (s *stubReadinessStore) DeleteSnapshot(_ context.Context, _ ArchiveMeta) error { return nil }
func (s *stubReadinessStore) ListClients(_ context.Context) ([]string, error)       { return nil, nil }
func (s *stubReadinessStore) ListObjects(_ context.Context, _ string, _ string) ([]ObjectStatus, error) {
	return nil, nil
}
func (s *stubReadinessStore) ListSnapshots(_ context.Context, _ string, _ []MountInfo, _ bool) ([]SnapshotRecord, error) {
	return nil, nil
}
func (s *stubReadinessStore) ListIncompleteUploads(_ context.Context, _ string) ([]IncompleteUpload, error) {
	return nil, nil
}
func (s *stubReadinessStore) PruneIncompleteUploads(_ context.Context, _ string, _ time.Duration) ([]IncompleteUpload, error) {
	return nil, nil
}

func TestRankStoresByReadinessOrderingAndTieBreak(t *testing.T) {
	ctx := context.Background()

	// 1. Production layout (nettle / docked ibex / tintin):
	//    Slot 1 = S3 DEEP_ARCHIVE (Rank 2), Slot 2 = local/ssh READY (Rank 1) -> Slot 2 wins.
	ranked := RankStoresByReadiness(ctx, []TargetStore{
		&stubReadinessStore{slot: 1, driver: TargetTypeS3, rank: TargetRankReadyArchive},
		&stubReadinessStore{slot: 2, driver: TargetTypeLocal, rank: TargetRankReadyHot},
	}, "nettle", 0)
	if len(ranked) != 2 || ranked[0].Slot != 2 || ranked[1].Slot != 1 {
		t.Fatalf("expected Slot 2 (Rank 1) ahead of Slot 1 (Rank 2), got [%d, %d]", ranked[0].Slot, ranked[1].Slot)
	}

	// 2. Undocked ibex / offline SSH target:
	//    Slot 1 = S3 DEEP_ARCHIVE (Rank 2), Slot 2 = detached/offline (Rank 3) -> Slot 1 wins.
	ranked = RankStoresByReadiness(ctx, []TargetStore{
		&stubReadinessStore{slot: 1, driver: TargetTypeS3, rank: TargetRankReadyArchive},
		&stubReadinessStore{slot: 2, driver: TargetTypeLocal, rank: TargetRankUnreachable, err: errors.New("not mounted")},
	}, "ibex", 0)
	if len(ranked) != 2 || ranked[0].Slot != 1 || ranked[1].Slot != 2 {
		t.Fatalf("expected reachable archive Slot 1 ahead of unreachable Slot 2, got [%d, %d]", ranked[0].Slot, ranked[1].Slot)
	}

	// 3. Hot S3 (MinIO / Ceph STANDARD) in Slot 1 vs Local READY in Slot 2:
	//    Both Rank 1 -> config.json array order tie-breaker selects Slot 1 (proving S3 is not hardcoded cold).
	ranked = RankStoresByReadiness(ctx, []TargetStore{
		&stubReadinessStore{slot: 1, driver: TargetTypeS3, rank: TargetRankReadyHot},
		&stubReadinessStore{slot: 2, driver: TargetTypeLocal, rank: TargetRankReadyHot},
	}, "nettle", 0)
	if len(ranked) != 2 || ranked[0].Slot != 1 || ranked[1].Slot != 2 {
		t.Fatalf("expected config-order tie-break to keep hot S3 Slot 1 first, got [%d, %d]", ranked[0].Slot, ranked[1].Slot)
	}

	// 4. Preferred slot honored when reachable, skipped when unreachable.
	ranked = RankStoresByReadiness(ctx, []TargetStore{
		&stubReadinessStore{slot: 1, driver: TargetTypeS3, rank: TargetRankReadyArchive},
		&stubReadinessStore{slot: 2, driver: TargetTypeSSH, rank: TargetRankReadyHot},
	}, "tintin", 1)
	if ranked[0].Slot != 1 {
		t.Fatalf("expected reachable preferredSlot=1 to lead, got slot %d", ranked[0].Slot)
	}

	ranked = RankStoresByReadiness(ctx, []TargetStore{
		&stubReadinessStore{slot: 1, driver: TargetTypeS3, rank: TargetRankReadyArchive},
		&stubReadinessStore{slot: 2, driver: TargetTypeSSH, rank: TargetRankUnreachable, err: errors.New("timeout")},
	}, "tintin", 2)
	if ranked[0].Slot != 1 {
		t.Fatalf("expected unreachable preferredSlot=2 to fall back to Slot 1, got slot %d", ranked[0].Slot)
	}
}

func TestLocalStoreProbeReadinessReadOnly(t *testing.T) {
	ctx := context.Background()
	readyDir := t.TempDir()

	stReady, err := NewLocalStore(2, TargetConfig{
		Type:         TargetTypeLocal,
		Path:         readyDir,
		RequireMount: false,
	})
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	rank, err := stReady.ProbeReadiness(ctx, "nettle")
	if err != nil || rank != TargetRankReadyHot {
		t.Fatalf("expected Rank 1 on existing directory, got rank=%d err=%v", rank, err)
	}
	entries, err := os.ReadDir(readyDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("ProbeReadiness must be strictly read-only; found %d entries (err=%v)", len(entries), err)
	}

	missingPath := filepath.Join(readyDir, "detached_usb_drive")
	stMissing, err := NewLocalStore(2, TargetConfig{
		Type:         TargetTypeLocal,
		Path:         missingPath,
		RequireMount: false,
	})
	if err != nil {
		t.Fatalf("NewLocalStore(missing): %v", err)
	}
	rank, err = stMissing.ProbeReadiness(ctx, "ibex")
	if err == nil || rank != TargetRankUnreachable {
		t.Fatalf("expected Rank 3 on missing directory, got rank=%d err=%v", rank, err)
	}
}

func TestS3StoreProbeReadinessInspectsTierSemantics(t *testing.T) {
	var storageClass atomic.Value
	storageClass.Store("DEEP_ARCHIVE")
	var emptyBucket atomic.Bool
	var failServer atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failServer.Load() {
			http.Error(w, "upstream offline", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		if emptyBucket.Load() {
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>kerr-test</Name>
  <Prefix>kerr/nettle/</Prefix>
  <MaxKeys>16</MaxKeys>
  <IsTruncated>false</IsTruncated>
</ListBucketResult>`)
			return
		}
		sc := storageClass.Load().(string)
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <Name>kerr-test</Name>
  <Prefix>kerr/nettle/</Prefix>
  <MaxKeys>16</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>kerr/nettle/2026-12-08_02:00:00_nettle__0_list.zst.dat</Key>
    <Size>1024</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
  <Contents>
    <Key>kerr/nettle/2026-12-08_02:00:00_nettle__0.zst.dat</Key>
    <Size>65536</Size>
    <StorageClass>%s</StorageClass>
  </Contents>
</ListBucketResult>`, sc)
	}))
	defer srv.Close()

	ctx := context.Background()
	s3St, err := NewS3TargetStore(ctx, 1, TargetConfig{
		Type:            TargetTypeS3,
		Bucket:          "kerr-test",
		Region:          "ap-southeast-2",
		Endpoint:        srv.URL,
		ForcePathStyle:  true,
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatalf("NewS3TargetStore: %v", err)
	}

	// 1. Catalog in STANDARD + data stream in DEEP_ARCHIVE -> Rank 2 (Reachable + Cold Archive).
	rank, err := s3St.ProbeReadiness(ctx, "nettle")
	if err != nil || rank != TargetRankReadyArchive {
		t.Fatalf("expected DEEP_ARCHIVE stream to rank %d, got rank=%d err=%v", TargetRankReadyArchive, rank, err)
	}

	// 2. Data stream in STANDARD (MinIO / Ceph / hot S3) -> Rank 1 (Reachable + Hot).
	storageClass.Store("STANDARD")
	rank, err = s3St.ProbeReadiness(ctx, "nettle")
	if err != nil || rank != TargetRankReadyHot {
		t.Fatalf("expected STANDARD stream to rank %d, got rank=%d err=%v", TargetRankReadyHot, rank, err)
	}

	// 3. Empty prefix falls back to configured archive upload class.
	emptyBucket.Store(true)
	rank, err = s3St.ProbeReadiness(ctx, "nettle")
	if err != nil || rank != TargetRankReadyArchive {
		t.Fatalf("expected empty DEEP_ARCHIVE store to rank %d, got rank=%d err=%v", TargetRankReadyArchive, rank, err)
	}
	s3St.archiveClass = types.StorageClassStandard
	rank, err = s3St.ProbeReadiness(ctx, "nettle")
	if err != nil || rank != TargetRankReadyHot {
		t.Fatalf("expected empty STANDARD store to rank %d, got rank=%d err=%v", TargetRankReadyHot, rank, err)
	}

	// 4. Failing endpoint -> Rank 3 (Unreachable).
	failServer.Store(true)
	rank, err = s3St.ProbeReadiness(ctx, "nettle")
	if err == nil || rank != TargetRankUnreachable {
		t.Fatalf("expected failing S3 endpoint to rank %d, got rank=%d err=%v", TargetRankUnreachable, rank, err)
	}
}

func TestFTPStoreProbeReadinessHonorsContextDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				<-done
				_ = c.Close()
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	ftpSt, err := NewFTPStore(1, TargetConfig{
		Type:     TargetTypeFTP,
		Host:     "127.0.0.1",
		Port:     tcpAddr.Port,
		User:     "backup",
		Password: "secret",
		Path:     "/backups",
		TLS:      BoolPtr(false),
	})
	if err != nil {
		t.Fatalf("NewFTPStore: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	rank, pErr := ftpSt.ProbeReadiness(ctx, "nettle")
	elapsed := time.Since(start)
	if pErr == nil || rank != TargetRankUnreachable {
		t.Fatalf("expected hung FTP server to rank %d with error, got rank=%d err=%v", TargetRankUnreachable, rank, pErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected FTP probe deadline clamp (<2s), took %s", elapsed)
	}
}

func TestEngineAutoSelectionAndForeignSlotPreservation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	readyDir := filepath.Join(root, "slot2_ready")
	if err := os.MkdirAll(readyDir, 0700); err != nil {
		t.Fatalf("mkdir readyDir: %v", err)
	}
	unmountedDir := filepath.Join(root, "slot1_unmounted_missing")

	cfg := DefaultConfig()
	cfg.Client = "nettle"
	cfg.ConfigDir = filepath.Join(root, "etc")
	cfg.DBDir = filepath.Join(root, "db")
	cfg.LockFile = filepath.Join(root, "kerr.lock")
	cfg.LogFile = filepath.Join(root, "kerr.log")
	cfg.Targets = []TargetConfig{
		{Type: TargetTypeLocal, Path: unmountedDir, RequireMount: false},
		{Type: TargetTypeLocal, Path: readyDir, RequireMount: false},
	}
	cfg.Normalize()

	eng := NewEngine(cfg, filepath.Join(cfg.ConfigDir, "config.json"))
	defer eng.Close()

	st2, err := NewLocalStore(2, cfg.Targets[1])
	if err != nil {
		t.Fatalf("NewLocalStore(2): %v", err)
	}
	meta := FormatArchiveBase(time.Date(2026, 12, 8, 2, 0, 0, 0, time.Local), "nettle", "/var", 0)
	for _, k := range []string{meta.DataKey, meta.DataHMAC, meta.ListKey, meta.ListHMAC} {
		if err := st2.PutMetadataBytes(ctx, k, []byte("stub-payload")); err != nil {
			t.Fatalf("seed %s: %v", k, err)
		}
	}

	// Automatic origin snapshot listing (targetSlot == 0) must skip unmounted Slot 1 and select Slot 2.
	snaps, _, selSlot, badge, err := eng.ListOriginSnapshotsWithSlot(ctx, "nettle", 0, false)
	if err != nil {
		t.Fatalf("ListOriginSnapshotsWithSlot: %v", err)
	}
	if badge != "SELF" || selSlot != 2 || len(snaps) != 1 || snaps[0].TargetSlot != 2 {
		t.Fatalf("expected SELF slot 2 with 1 snapshot, got badge=%s slot=%d snaps=%d", badge, selSlot, len(snaps))
	}

	// Automatic restore job resolution (TargetSlot == 0) must select READY Slot 2 while preserving explicit -g 1 failure.
	chosenStore, headSt, err := eng.resolveJobStore(ctx, "nettle", RestoreJob{
		TargetSlot: 0,
		Archive:    meta,
	}, nil)
	if err != nil {
		t.Fatalf("resolveJobStore(auto): %v", err)
	}
	if chosenStore.Slot() != 2 || headSt.GlacierState != GlacierReady {
		t.Fatalf("expected READY store Slot 2, got slot=%d state=%s", chosenStore.Slot(), headSt.GlacierState)
	}
	if _, _, err := eng.resolveJobStore(ctx, "nettle", RestoreJob{
		TargetSlot: 1,
		Archive:    meta,
	}, nil); err == nil {
		t.Fatalf("expected explicit -g 1 against missing Slot 1 to fail")
	}

	// Foreign peer with non-shared local Slot 1 + shared local Slot 2 must preserve 1-based Slot 2 index.
	sharedDir := filepath.Join(root, "shared_nfs")
	if err := os.MkdirAll(sharedDir, 0700); err != nil {
		t.Fatalf("mkdir sharedDir: %v", err)
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0700); err != nil {
		t.Fatalf("mkdir ConfigDir: %v", err)
	}
	ibexKM, err := LoadOrCreateKey(filepath.Join(cfg.ConfigDir, "ibex.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer ibexKM.Wipe()

	eng.SetUnsealedPeer("ibex", ibexKM, []TargetConfig{
		{Type: TargetTypeLocal, Path: "/backup_usb", SharedMount: false},
		{Type: TargetTypeLocal, Path: sharedDir, SharedMount: true},
	}, PeerTrustSealed)

	slots, err := eng.ResolveTargetSlotsForOrigin("ibex", nil)
	if err != nil {
		t.Fatalf("ResolveTargetSlotsForOrigin(ibex): %v", err)
	}
	if len(slots) != 1 || slots[0].Slot != 2 {
		t.Fatalf("expected filtered foreign target to retain 1-based Slot 2, got %+v", slots)
	}
	if _, err := eng.StoresForOrigin(ctx, "ibex", 1, nil); err == nil {
		t.Fatalf("expected non-shared foreign Slot 1 to be inaccessible from controller")
	}
	stores2, err := eng.StoresForOrigin(ctx, "ibex", 2, nil)
	if err != nil || len(stores2) != 1 || stores2[0].Slot() != 2 {
		t.Fatalf("expected foreign Slot 2 store with Slot()==2, got len=%d err=%v", len(stores2), err)
	}
}
