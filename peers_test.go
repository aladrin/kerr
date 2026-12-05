//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func newTempTestConfig(t *testing.T, client string) (*Config, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc")
	dbDir := filepath.Join(root, "db")
	storeDir := filepath.Join(root, "store")
	if err := os.MkdirAll(storeDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Client = client
	cfg.ConfigDir = cfgDir
	cfg.DBDir = dbDir
	cfg.LockFile = filepath.Join(root, "kerr.lock")
	cfg.LogFile = filepath.Join(root, "kerr.log")
	cfg.PeerRestoreRoot = filepath.Join(dbDir, "restores")
	cfg.Targets = []TargetConfig{
		{
			Type:        TargetTypeLocal,
			Path:        storeDir,
			SharedMount: true,
		},
	}
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := SaveConfig(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	if err := EnsureDirs(cfg); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	return cfg, cfgPath
}

func TestSealUnsealEscrowUnlockedSealedAndAntiRollback(t *testing.T) {
	ctx := context.Background()
	cfg, _ := newTempTestConfig(t, "controller")

	originKM, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "ibex.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer originKM.Wipe()

	targets := []TargetConfig{
		{
			Type:            TargetTypeS3,
			Bucket:          "kerr-archive",
			Region:          "ap-southeast-2",
			AccessKeyID:     "AKIAEXAMPLE123",
			SecretAccessKey: "super-secret-s3-key",
		},
	}

	poolKM, err := EnsurePoolKey(cfg, true)
	if err != nil {
		t.Fatalf("EnsurePoolKey: %v", err)
	}
	defer poolKM.Wipe()

	unlockedEnv, err := SealEscrowBundle(ctx, "ibex", originKM, targets, false, PeerTrustUnlocked, 1, "", "", poolKM)
	if err != nil {
		t.Fatalf("SealEscrowBundle(unlocked): %v", err)
	}
	if unlockedEnv.HasTargetCreds {
		t.Fatal("expected HasTargetCreds=false when includeSecrets=false")
	}
	uPayload, uKM, err := UnsealEscrowBundle(ctx, unlockedEnv, "", poolKM)
	if err != nil {
		t.Fatalf("UnsealEscrowBundle(unlocked): %v", err)
	}
	if uKM.Fingerprint() != originKM.Fingerprint() {
		t.Fatalf("unsealed fingerprint = %s, want %s", uKM.Fingerprint(), originKM.Fingerprint())
	}
	if len(uPayload.Targets) != 1 || uPayload.Targets[0].SecretAccessKey != "" {
		t.Fatalf("expected stripped SecretAccessKey when includeSecrets=false, got %+v", uPayload.Targets)
	}
	uPayload.Wipe()
	uKM.Wipe()

	sealedSeq2, err := SealEscrowBundle(ctx, "ibex", originKM, targets, true, PeerTrustSealed, 2, "correct-horse-battery", "", nil)
	if err != nil {
		t.Fatalf("SealEscrowBundle(sealed): %v", err)
	}
	if !sealedSeq2.HasTargetCreds {
		t.Fatal("expected HasTargetCreds=true when static S3 SecretAccessKey is exported")
	}
	if _, _, err := UnsealEscrowBundle(ctx, sealedSeq2, "wrong-passphrase", nil); err == nil {
		t.Fatal("expected wrong passphrase to fail HMAC verification")
	}
	sPayload, sKM, err := UnsealEscrowBundle(ctx, sealedSeq2, "correct-horse-battery", nil)
	if err != nil {
		t.Fatalf("UnsealEscrowBundle(sealed): %v", err)
	}
	if sPayload.Targets[0].SecretAccessKey != "super-secret-s3-key" {
		t.Fatalf("expected exported S3 SecretAccessKey, got %q", sPayload.Targets[0].SecretAccessKey)
	}
	sPayload.Wipe()
	sKM.Wipe()

	saved, err := SaveEscrowEnvelope(cfg, sealedSeq2, false)
	if err != nil || !saved {
		t.Fatalf("SaveEscrowEnvelope(seq=2) = (%v, %v)", saved, err)
	}
	savedOld, err := SaveEscrowEnvelope(cfg, unlockedEnv, false)
	if err != nil || savedOld {
		t.Fatalf("expected anti-rollback to ignore seq=1 over seq=2, got saved=%v err=%v", savedOld, err)
	}
}

func TestRotatePoolPassphraseLocalReEncryptsCachedPeers(t *testing.T) {
	ctx := context.Background()
	cfg, _ := newTempTestConfig(t, "ctrl")
	cfg.PeerTrustMode = PeerTrustSealed

	if _, err := LoadOrCreateKey(cfg.EffectiveKeyPath()); err != nil {
		t.Fatal(err)
	}

	peerKM, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "remote1.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer peerKM.Wipe()

	peerTargets := []TargetConfig{
		{Type: TargetTypeS3, Bucket: "peer-bkt", Region: "ap-southeast-2", AccessKeyID: "AKIA1", SecretAccessKey: "SEC1"},
	}
	env1, err := SealEscrowBundle(ctx, "remote1", peerKM, peerTargets, true, PeerTrustSealed, 4, "old-passphrase-123", "epoch0", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveEscrowEnvelope(cfg, env1, true); err != nil {
		t.Fatal(err)
	}
	reg := &PeerRegistry{
		Version: PeerRegistryVersion,
		Peers: map[string]PeerRecord{
			"remote1": {Client: "remote1", TrustMode: PeerTrustSealed, EscrowSeq: 4, HasEscrow: true},
		},
	}
	if err := SavePeerRegistry(cfg, reg); err != nil {
		t.Fatal(err)
	}

	rotated, newEpochID, err := RotatePoolPassphraseLocal(ctx, cfg, "old-passphrase-123", "new-passphrase-456")
	if err != nil {
		t.Fatalf("RotatePoolPassphraseLocal: %v", err)
	}
	if len(rotated) == 0 || newEpochID == "" {
		t.Fatalf("unexpected rotation output: rotated=%v epoch=%q", rotated, newEpochID)
	}

	reloaded, err := LoadEscrowEnvelope(cfg, "remote1")
	if err != nil {
		t.Fatalf("LoadEscrowEnvelope: %v", err)
	}
	if reloaded.EscrowSeq != 5 || reloaded.PassphraseID != newEpochID {
		t.Fatalf("rotated envelope seq=%d passID=%q, want seq=5 passID=%q", reloaded.EscrowSeq, reloaded.PassphraseID, newEpochID)
	}
	if _, _, err := UnsealEscrowBundle(ctx, reloaded, "old-passphrase-123", nil); err == nil {
		t.Fatal("old passphrase should no longer unseal rotated envelope")
	}
	payload, uKM, err := UnsealEscrowBundle(ctx, reloaded, "new-passphrase-456", nil)
	if err != nil {
		t.Fatalf("UnsealEscrowBundle with new passphrase failed: %v", err)
	}
	if uKM.Fingerprint() != peerKM.Fingerprint() || payload.Targets[0].SecretAccessKey != "SEC1" {
		t.Fatal("rotated escrow lost peer key or S3 credentials")
	}
	payload.Wipe()
	uKM.Wipe()
}

func TestRestoreDestinationCompatibilityGroupingAndPackageHints(t *testing.T) {
	cfg, _ := newTempTestConfig(t, "linux-ctrl")
	reg := &PeerRegistry{
		Version: PeerRegistryVersion,
		Peers: map[string]PeerRecord{
			"obsd-origin": {
				Client:     "obsd-origin",
				Online:     false,
				PeerAccess: PeerAccessSandbox,
				Capabilities: HostCapabilities{
					OS:            "openbsd",
					Arch:          "amd64",
					HasBSDRestore: true,
					HasBuiltinPAX: true,
				},
				Mounts: []PeerMountInfo{
					{MountPoint: "/var", MountSlug: "_var", FSType: "ffs", StreamFamily: StreamOpenBSDFFSDump},
				},
			},
			"obsd-standby": {
				Client:     "obsd-standby",
				Online:     true,
				PeerAccess: PeerAccessSandbox,
				Capabilities: HostCapabilities{
					OS:            "openbsd",
					Arch:          "amd64",
					HasBSDRestore: true,
					HasBuiltinPAX: true,
				},
			},
			"fbsd-peer": {
				Client:     "fbsd-peer",
				Online:     true,
				PeerAccess: PeerAccessFull,
				Capabilities: HostCapabilities{
					OS:            "freebsd",
					Arch:          "amd64",
					HasBSDRestore: true,
					HasBSDTar:     true,
				},
			},
			"ubuntu-missing-xfs": {
				Client:     "ubuntu-missing-xfs",
				Online:     true,
				PeerAccess: PeerAccessSandbox,
				Capabilities: HostCapabilities{
					OS:            "linux",
					Arch:          "amd64",
					DistroID:      "ubuntu",
					HasGNUTar:     true,
					HasXFSRestore: false,
				},
				Mounts: []PeerMountInfo{
					{MountPoint: "/srv", MountSlug: "_srv", FSType: "xfs", StreamFamily: StreamLinuxXFSDump},
				},
			},
			"illumos-zfs": {
				Client:     "illumos-zfs",
				Online:     true,
				PeerAccess: PeerAccessSandbox,
				Capabilities: HostCapabilities{
					OS:        "illumos",
					Arch:      "amd64",
					DistroID:  "omnios",
					HasBSDTar: true,
				},
				Mounts: []PeerMountInfo{
					{MountPoint: "/export", MountSlug: "_export", FSType: "zfs", StreamFamily: StreamPAX},
				},
			},
		},
	}

	obsdSnap := SnapshotRecord{Meta: FormatArchiveBase(time.Now(), "obsd-origin", "/var", 0)}
	obsdCands := EvaluateRestoreDestinations(cfg, reg, obsdSnap)
	byClient := make(map[string]RestoreDestCandidate)
	for _, c := range obsdCands {
		byClient[c.Client] = c
	}
	if byClient["obsd-origin"].Selectable {
		t.Fatal("offline obsd-origin must not be selectable")
	}
	if !byClient["obsd-standby"].Selectable || byClient["obsd-standby"].Group != CompatGroupReadyNative || !byClient["obsd-standby"].ForceNewPath {
		t.Fatalf("expected obsd-standby to be selectable READY — NATIVE (ForceNewPath=true), got %+v", byClient["obsd-standby"])
	}
	if byClient["fbsd-peer"].Selectable || byClient["fbsd-peer"].Group != CompatGroupUnsupported {
		t.Fatalf("expected fbsd-peer to reject foreign OpenBSD FFS dump, got %+v", byClient["fbsd-peer"])
	}

	xfsSnap := SnapshotRecord{Meta: FormatArchiveBase(time.Now(), "ubuntu-missing-xfs", "/srv", 0)}
	xfsCands := EvaluateRestoreDestinations(cfg, reg, xfsSnap)
	for _, c := range xfsCands {
		if c.Client == "ubuntu-missing-xfs" {
			if c.Selectable || c.PackageHint != "apt install xfsdump" {
				t.Fatalf("expected ubuntu-missing-xfs hint 'apt install xfsdump', got %+v", c)
			}
		}
	}

	paxSnap := SnapshotRecord{Meta: FormatArchiveBase(time.Now(), "illumos-zfs", "/export", 0)}
	paxCands := EvaluateRestoreDestinations(cfg, reg, paxSnap)
	for _, c := range paxCands {
		if c.Client == "obsd-standby" {
			if !c.Selectable || c.Group != CompatGroupReadyCrossPAX || !c.ForceNewPath {
				t.Fatalf("expected obsd-standby to support cross-OS PAX in NEW_PATH, got %+v", c)
			}
		}
	}
}

func TestSanitizeSandboxDestAndSetuidStrip(t *testing.T) {
	sandboxRoot := filepath.Join(t.TempDir(), "restores")
	got, err := SanitizeSandboxDest(sandboxRoot, "ibex", "etc_recovery")
	if err != nil {
		t.Fatalf("SanitizeSandboxDest valid: %v", err)
	}
	if !strings.HasPrefix(got, sandboxRoot+string(os.PathSeparator)) {
		t.Fatalf("sandbox path %q outside %q", got, sandboxRoot)
	}

	if _, err := SanitizeSandboxDest(sandboxRoot, "ibex", "../../etc/passwd"); err == nil {
		t.Fatal("expected parent traversal '..' to fail SanitizeSandboxDest")
	}

	if runtime.GOOS != "plan9" {
		linkDir := filepath.Join(sandboxRoot, "ibex", "escape_link")
		if err := os.MkdirAll(filepath.Dir(linkDir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/tmp", linkDir); err == nil {
			if _, sErr := SanitizeSandboxDest(sandboxRoot, "ibex", "escape_link/sub"); sErr == nil {
				t.Fatal("expected symlink component inside sandboxRoot to be rejected")
			}
		}

		srcDir := filepath.Join(t.TempDir(), "stage")
		dstDir := filepath.Join(t.TempDir(), "out")
		if err := os.MkdirAll(srcDir, 0700); err != nil {
			t.Fatal(err)
		}
		suidFile := filepath.Join(srcDir, "suidbin")
		if err := os.WriteFile(suidFile, []byte("#!/bin/sh\n"), 0755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(suidFile, 0755|os.ModeSetuid|os.ModeSetgid)

		cnt := 0
		if err := commitNodeOpts(srcDir, dstDir, true, &cnt); err != nil {
			t.Fatalf("commitNodeOpts(sandboxSafe=true): %v", err)
		}
		fi, err := os.Lstat(filepath.Join(dstDir, "suidbin"))
		if err != nil {
			t.Fatalf("Lstat committed file: %v", err)
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			t.Fatalf("expected setuid/setgid bits stripped in sandbox commit, got mode %v", fi.Mode())
		}
	}
}

func TestCrossPeerPAXRestoreAndSelfWipingLease(t *testing.T) {
	ctx := context.Background()
	destCfg, destCfgPath := newTempTestConfig(t, "destbox")
	eng := NewEngine(destCfg, destCfgPath)
	defer eng.Close()

	if _, err := LoadOrCreateKey(destCfg.EffectiveKeyPath()); err != nil {
		t.Fatal(err)
	}

	originKM, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "originbox.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer originKM.Wipe()

	snapSrc := filepath.Join(t.TempDir(), "src_tree")
	if err := os.MkdirAll(filepath.Join(snapSrc, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	wantContent := []byte("relayd-edge-proxy-config=ok\n")
	if err := os.WriteFile(filepath.Join(snapSrc, "etc", "relayd.conf"), wantContent, 0640); err != nil {
		t.Fatal(err)
	}

	var paxBuf bytes.Buffer
	entries, err := StreamPAXSnapshot(ctx, snapSrc, true, 0, time.Time{}, &paxBuf, nil)
	if err != nil {
		t.Fatalf("StreamPAXSnapshot: %v", err)
	}

	var zstdBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zstdBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(paxBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	meta := FormatArchiveBase(time.Now().Truncate(time.Second), "originbox", "/etc", 0)
	cipherData, dataHMAC, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), originKM, meta.DataKey, zstdBuf.Bytes())
	if err != nil {
		t.Fatalf("EncryptAndSignBytes(data): %v", err)
	}
	catZstd, err := encodeCatalogZstd(entries)
	if err != nil {
		t.Fatal(err)
	}
	cipherCat, catHMAC, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), originKM, meta.ListKey, catZstd)
	if err != nil {
		t.Fatal(err)
	}

	originStore, err := NewLocalStore(1, destCfg.Targets[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range []struct {
		k string
		v []byte
	}{
		{meta.DataKey, cipherData},
		{meta.DataHMAC, dataHMAC},
		{meta.ListKey, cipherCat},
		{meta.ListHMAC, catHMAC},
	} {
		if err := originStore.PutMetadataBytes(ctx, kv.k, kv.v); err != nil {
			t.Fatalf("store %s: %v", kv.k, err)
		}
	}

	keyHexBytes, err := originKM.EncodeHex()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyHexBytes)

	job, err := eng.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
		OriginClient:    "originbox",
		Controller:      "workstation",
		Archive:         meta,
		MountPoint:      "/etc",
		Mode:            RestoreModeOverwrite,
		TargetDest:      "salvage_run",
		FullSnapshot:    true,
		SandboxConfined: true,
		ForeignKeyHex:   strings.TrimSpace(string(keyHexBytes)),
		ForeignTargets:  destCfg.Targets,
	})
	if err != nil {
		t.Fatalf("EnqueuePeerRestoreJob: %v", err)
	}
	if job.Mode != RestoreModeNewPath {
		t.Fatalf("expected foreign restore mode forced to NEW_PATH, got %s", job.Mode)
	}

	leaseFile := jobLeasePath(destCfg, job.ID)
	if _, err := os.Stat(leaseFile); err != nil {
		t.Fatalf("expected encrypted .lease file to exist prior to job completion: %v", err)
	}

	if err := eng.stepJob(ctx, job.ID, nil); err != nil {
		t.Fatalf("stepJob cross-peer restore failed: %v", err)
	}

	if _, err := os.Stat(leaseFile); !os.IsNotExist(err) {
		t.Fatalf("expected .lease file %s to be self-wiped after completion, err=%v", leaseFile, err)
	}

	restoredFile := filepath.Join(job.TargetDest, "etc", "relayd.conf")
	gotContent, err := os.ReadFile(restoredFile)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", restoredFile, err)
	}
	if !bytes.Equal(gotContent, wantContent) {
		t.Fatalf("restored content = %q, want %q", gotContent, wantContent)
	}
}

func TestPeerStdioRPCFramingSyncAndEscrowOnlyGate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvCfg, srvCfgPath := newTempTestConfig(t, "dmz-mail")
	srvCfg.PeerAccess = PeerAccessEscrowOnly
	srvCfg.PeerTrustMode = PeerTrustSealed
	if err := SaveConfig(srvCfgPath, srvCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(srvCfg.EffectiveKeyPath()); err != nil {
		t.Fatal(err)
	}
	_, _ = RefreshSelfPeerState(ctx, srvCfg, "dmz-escrow-passphrase")

	srvEng := NewEngine(srvCfg, srvCfgPath)
	defer srvEng.Close()

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- ServePeerStdioStream(ctx, srvEng, "ctrl-node", serverR, serverW)
	}()

	rpcCli := &PeerRPCClient{
		stdin:  clientW,
		stdout: bufio.NewReaderSize(clientR, 64*1024),
		stderr: &bytes.Buffer{},
	}

	var pingRes PeerPingResult
	if err := rpcCli.Call(ctx, "peer.ping", PeerPingParams{Caller: "ctrl-node", TestPriv: true}, &pingRes); err != nil {
		t.Fatalf("peer.ping failed: %v", err)
	}
	if pingRes.Self.Client != "dmz-mail" || pingRes.PrivCheckOK {
		t.Fatalf("unexpected ping response for escrow_only host: %+v", pingRes)
	}

	var syncRes PeerSyncResult
	err := rpcCli.Call(ctx, "peer.sync", PeerSyncParams{
		Caller: "ctrl-node",
		Registry: &PeerRegistry{
			Version: PeerRegistryVersion,
			Peers: map[string]PeerRecord{
				"ctrl-node": {Client: "ctrl-node", Generation: 1, TrustMode: PeerTrustSealed, PeerAccess: PeerAccessSandbox},
			},
		},
	}, &syncRes)
	if err != nil {
		t.Fatalf("peer.sync failed: %v", err)
	}
	if len(syncRes.Escrows) != 1 || syncRes.Escrows[0].Client != "dmz-mail" {
		t.Fatalf("expected dmz-mail sealed .escrow in sync response, got %+v", syncRes.Escrows)
	}

	var snaps PrivListSnapshotsResult
	if err := rpcCli.Call(ctx, "priv.list_snapshots", PrivListSnapshotsParams{}, &snaps); err == nil {
		t.Fatal("expected priv.list_snapshots to be denied when peer_access=escrow_only")
	}

	_ = rpcCli.Close()
	_ = serverW.Close()
	<-srvDone
}
