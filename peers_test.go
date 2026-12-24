//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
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
	payload, uKM, err := UnsealLocalEscrowEnvelope(ctx, cfg, reloaded, "new-passphrase-456")
	if err != nil {
		t.Fatalf("UnsealLocalEscrowEnvelope with new passphrase failed: %v", err)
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
	if !pingRes.Self.P2PPublic.HasPQKEM() || !pingRes.Self.P2PPublic.HasPQSig() {
		t.Fatalf("expected dmz-mail to advertise PQ-hybrid KEM+SIG public keys, got %+v", pingRes.Self.P2PPublic)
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
	if syncRes.Escrows[0].SigAlg != SigAlgPQHybrid || syncRes.Escrows[0].SignatureB64 == "" {
		t.Fatalf("expected dmz-mail sealed .escrow to carry %s signature, got alg=%q", SigAlgPQHybrid, syncRes.Escrows[0].SigAlg)
	}

	var snaps PrivListSnapshotsResult
	if err := rpcCli.Call(ctx, "priv.list_snapshots", PrivListSnapshotsParams{}, &snaps); err == nil {
		t.Fatal("expected priv.list_snapshots to be denied when peer_access=escrow_only")
	}

	_ = rpcCli.Close()
	_ = serverW.Close()
	<-srvDone
}

func TestTargetStorageNamespaceIsolationAndHMACCompatibility(t *testing.T) {
	ctx := context.Background()

	// 1. Verify canonical "kerr/" DisplayURI across all 4 target drivers and TargetConfig.
	s3TC := TargetConfig{Type: TargetTypeS3, Bucket: "34fdf17ab5ac7f17-kerr-archive", Region: "ap-southeast-2"}
	if got, want := s3TC.DisplayURI(""), "s3://34fdf17ab5ac7f17-kerr-archive/kerr/"; got != want {
		t.Fatalf("S3 DisplayURI(\"\") = %q, want %q", got, want)
	}
	if got, want := s3TC.DisplayURI("nettle"), "s3://34fdf17ab5ac7f17-kerr-archive/kerr/nettle/"; got != want {
		t.Fatalf("S3 DisplayURI(nettle) = %q, want %q", got, want)
	}
	s3Dummy := &S3Store{bucket: s3TC.Bucket}
	if got := s3Dummy.DisplayURI("ibex"); got != "s3://34fdf17ab5ac7f17-kerr-archive/kerr/ibex/" {
		t.Fatalf("S3Store.DisplayURI(ibex) = %q", got)
	}

	sshTC := TargetConfig{Type: TargetTypeSSH, Host: "103.138.37.135", Port: 222, User: "_kerr_store", Path: "/backup"}
	if got, want := sshTC.DisplayURI("tintin"), "ssh://_kerr_store@103.138.37.135:222/backup/kerr/tintin/"; got != want {
		t.Fatalf("SSH DisplayURI(tintin) = %q, want %q", got, want)
	}
	if got, want := sshTC.DisplayURI(""), "ssh://_kerr_store@103.138.37.135:222/backup/kerr/"; got != want {
		t.Fatalf("SSH DisplayURI(\"\") = %q, want %q", got, want)
	}

	ftpTC := TargetConfig{Type: TargetTypeFTPS, Host: "nas.air", User: "bk", Path: "/"}
	if got, want := ftpTC.DisplayURI("ibex"), "ftps://bk@nas.air/kerr/ibex/"; got != want {
		t.Fatalf("FTPS DisplayURI(/) = %q, want %q", got, want)
	}
	ftpSt, err := NewFTPStore(1, ftpTC)
	if err != nil {
		t.Fatalf("NewFTPStore: %v", err)
	}
	if got, want := ftpSt.DisplayURI("ibex"), "ftps://bk@nas.air/kerr/ibex/"; got != want {
		t.Fatalf("FTPStore.DisplayURI(ibex) = %q, want %q", got, want)
	}

	// 2. Verify S3 physical key translation and legacy top-level prefix rejection.
	if got, err := s3ObjectKey("nettle/2026-12-07_02:00:21_nettle__2.zst.dat"); err != nil || got != "kerr/nettle/2026-12-07_02:00:21_nettle__2.zst.dat" {
		t.Fatalf("s3ObjectKey(nettle) = (%q, %v)", got, err)
	}
	if got, err := s3ObjectKey("kerr/2026-12-07_02:00:21_kerr__0.zst.dat"); err != nil || got != "kerr/kerr/2026-12-07_02:00:21_kerr__0.zst.dat" {
		t.Fatalf("s3ObjectKey(client=kerr) = (%q, %v)", got, err)
	}
	if pfx, err := s3ClientPrefix(""); err != nil || pfx != "kerr/" {
		t.Fatalf("s3ClientPrefix(\"\") = (%q, %v)", pfx, err)
	}
	if pfx, err := s3ClientPrefix("tintin"); err != nil || pfx != "kerr/tintin/" {
		t.Fatalf("s3ClientPrefix(tintin) = (%q, %v)", pfx, err)
	}
	if _, ok := stripS3NamespacePrefix("bex/legacy_tardis.tar.gpg"); ok {
		t.Fatal("stripS3NamespacePrefix must reject unprefixed legacy bucket root objects")
	}
	if rel, ok := stripS3NamespacePrefix("kerr/ibex/2026-12-07_02:00:02_ibex__2.zst.dat"); !ok || rel != "ibex/2026-12-07_02:00:02_ibex__2.zst.dat" {
		t.Fatalf("stripS3NamespacePrefix(kerr/ibex/...) = (%q, %v)", rel, ok)
	}
	if rel, ok := stripS3NamespacePrefix("kerr/kerr/2026-12-07_02:00:02_kerr__0.zst.dat"); !ok || rel != "kerr/2026-12-07_02:00:02_kerr__0.zst.dat" {
		t.Fatalf("stripS3NamespacePrefix(kerr/kerr/...) = (%q, %v)", rel, ok)
	}

	// 3. Verify ParseArchiveBase & ResolveClientKey handle 3-segment kerr/<client>/<file> without breaking client="kerr".
	ts := time.Date(2026, 12, 7, 2, 0, 21, 0, time.Local)
	metaKerrHost := FormatArchiveBase(ts, "kerr", "/", 0)
	if got := ResolveClientKey("kerr", metaKerrHost.DataKey); got != metaKerrHost.DataKey {
		t.Fatalf("ResolveClientKey(client=kerr, 2-seg) = %q, want %q", got, metaKerrHost.DataKey)
	}
	if got := ResolveClientKey("nettle", "kerr/nettle/foo.zst.dat"); got != "nettle/foo.zst.dat" {
		t.Fatalf("ResolveClientKey(3-seg) = %q, want nettle/foo.zst.dat", got)
	}
	if parsed, ok := ParseArchiveBase("", "kerr/nettle/2026-12-07_02:00:21_nettle__2.zst.dat", nil); !ok || parsed.Client != "nettle" || parsed.DataKey != "nettle/2026-12-07_02:00:21_nettle__2.zst.dat" {
		t.Fatalf("ParseArchiveBase(3-seg) = (%+v, %v)", parsed, ok)
	}
	if parsed, ok := ParseArchiveBase("kerr", metaKerrHost.DataKey, nil); !ok || parsed.Client != "kerr" || parsed.DataKey != metaKerrHost.DataKey {
		t.Fatalf("ParseArchiveBase(client=kerr) = (%+v, %v)", parsed, ok)
	}

	// 4. Verify LocalStore writes exclusively under <path>/kerr/<client>/, ignores root legacy dirs,
	// and preserves logical KERR-V2 HMAC domain binding across relocated local archives.
	backupRoot := filepath.Join(t.TempDir(), "backup")
	for _, legacyDir := range []string{"bex", "elle", "lost+found", "oxo", "purslane", "woo", filepath.Join("nettle", "2026-02-05")} {
		full := filepath.Join(backupRoot, legacyDir)
		if err := os.MkdirAll(full, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(full, ".tmp.kerr.legacy_should_not_be_reaped"), []byte("legacy"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	localTC := TargetConfig{Type: TargetTypeLocal, Path: backupRoot}
	st, err := NewLocalStore(1, localTC)
	if err != nil {
		t.Fatalf("NewLocalStore: %v", err)
	}
	wantLocalURI := "local:" + filepath.Join(backupRoot, "kerr", "nettle") + "/"
	if got := st.DisplayURI("nettle"); got != wantLocalURI {
		t.Fatalf("LocalStore.DisplayURI(nettle) = %q, want %q", got, wantLocalURI)
	}

	if clients, err := st.ListClients(ctx); err != nil || len(clients) != 0 {
		t.Fatalf("expected 0 Kerr clients before kerr/ exists (despite legacy root dirs), got (%v, %v)", clients, err)
	}
	if err := st.TestConnection(ctx, "nettle"); err != nil {
		t.Fatalf("LocalStore.TestConnection(nettle): %v", err)
	}

	km, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "nettle.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer km.Wipe()

	meta := FormatArchiveBase(ts, "nettle", "/", 0)
	plainArchive := []byte("namespaced-archive-payload")
	cipherData, dataHMAC, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), km, meta.DataKey, plainArchive)
	if err != nil {
		t.Fatal(err)
	}
	catEntries := []CatalogEntry{{Inode: 1, Type: "-", Mode: 0600, Size: 12, Path: "etc/kerr.d/config.json"}}
	catZstd, err := encodeCatalogZstd(catEntries)
	if err != nil {
		t.Fatal(err)
	}
	cipherCat, catHMAC, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), km, meta.ListKey, catZstd)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate moving pre-existing v0.2.18 files straight into <backupRoot>/kerr/nettle/ without re-encrypting.
	nsClientDir := filepath.Join(backupRoot, "kerr", "nettle")
	if err := os.MkdirAll(nsClientDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		relKey string
		data   []byte
	}{
		{meta.DataKey, cipherData},
		{meta.DataHMAC, dataHMAC},
		{meta.ListKey, cipherCat},
		{meta.ListHMAC, catHMAC},
	} {
		dst := filepath.Join(backupRoot, "kerr", filepath.FromSlash(f.relKey))
		if err := os.WriteFile(dst, f.data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Also store an object for a client literally named "kerr" -> <backupRoot>/kerr/kerr/...
	if err := st.PutMetadataBytes(ctx, metaKerrHost.DataHMAC, []byte("hmac")); err != nil {
		t.Fatalf("PutMetadataBytes(client=kerr): %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, "kerr", "kerr", filepath.Base(metaKerrHost.DataHMAC))); err != nil {
		t.Fatalf("expected physical path kerr/kerr/... to exist: %v", err)
	}

	clients, err := st.ListClients(ctx)
	if err != nil || len(clients) != 2 || clients[0] != "kerr" || clients[1] != "nettle" {
		t.Fatalf("ListClients() = (%v, %v), want [kerr nettle]", clients, err)
	}

	snaps, err := st.ListSnapshots(ctx, "nettle", nil, false)
	if err != nil || len(snaps) != 1 || !snaps[0].IsComplete() || !snaps[0].HasAuthenticatedCatalog() {
		t.Fatalf("ListSnapshots(nettle) = (%+v, %v)", snaps, err)
	}

	gotCipher, err := st.GetBytes(ctx, meta.DataKey, MaxCatalogBytes)
	if err != nil {
		t.Fatalf("GetBytes(DataKey): %v", err)
	}
	gotHMAC, err := st.GetBytes(ctx, meta.DataHMAC, 4096)
	if err != nil {
		t.Fatalf("GetBytes(DataHMAC): %v", err)
	}
	gotPlain, err := VerifyAndDecryptBytes(ctx, BuiltinSSLRuntime(), km, meta.DataKey, gotCipher, gotHMAC)
	if err != nil || !bytes.Equal(gotPlain, plainArchive) {
		t.Fatalf("VerifyAndDecryptBytes after kerr/ move = (%q, %v)", gotPlain, err)
	}

	// Verify orphan pruning touches only <backupRoot>/kerr/<client>/ and never legacy root directories.
	kerrOrphan := filepath.Join(nsClientDir, ".tmp.kerr.orphan_test")
	if err := os.WriteFile(kerrOrphan, []byte("orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	reaped, err := st.PruneIncompleteUploads(ctx, "", 0)
	if err != nil || len(reaped) != 1 || reaped[0].Key != "nettle/.tmp.kerr.orphan_test" {
		t.Fatalf("PruneIncompleteUploads = (%+v, %v)", reaped, err)
	}
	if _, err := os.Stat(filepath.Join(backupRoot, "bex", ".tmp.kerr.legacy_should_not_be_reaped")); err != nil {
		t.Fatalf("legacy root directory file was unexpectedly touched: %v", err)
	}
}

func TestP2PPQHybridEscrowECFallbackAndSignatureVerification(t *testing.T) {
	ctx := context.Background()

	summary, err := SelfTestPQCrypto()
	if err != nil || !strings.Contains(summary, "MLKEM768-X25519") {
		t.Fatalf("SelfTestPQCrypto() = (%q, %v)", summary, err)
	}

	alphaCfg, _ := newTempTestConfig(t, "alpha")
	ecCfg, _ := newTempTestConfig(t, "ec-peer")

	alphaKM, err := LoadOrCreateKey(alphaCfg.EffectiveKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	defer alphaKM.Wipe()

	alphaKS, err := EnsurePeerP2PKeySet(alphaCfg, true)
	if err != nil {
		t.Fatalf("EnsurePeerP2PKeySet(alpha): %v", err)
	}
	defer alphaKS.Wipe()

	ecKS, err := EnsurePeerP2PKeySet(ecCfg, true)
	if err != nil {
		t.Fatalf("EnsurePeerP2PKeySet(ec-peer): %v", err)
	}
	defer ecKS.Wipe()

	ecOnlyPub := ecKS.Public.ECOnlyFallbackKeys()
	reg := &PeerRegistry{
		Version: PeerRegistryVersion,
		Peers: map[string]PeerRecord{
			"alpha":   {Client: "alpha", P2PPublic: alphaKS.Public},
			"ec-peer": {Client: "ec-peer", P2PPublic: ecOnlyPub},
		},
	}

	targets := []TargetConfig{
		{Type: TargetTypeS3, Bucket: "pq-bkt", Region: "ap-southeast-2", AccessKeyID: "AKIA_PQ", SecretAccessKey: "SECRET_PQ_KEY"},
	}
	recips := map[string]PeerP2PPublicKeys{
		"alpha":   alphaKS.Public,
		"ec-peer": ecOnlyPub,
	}

	// Strict PQ mode (allowECFallback=false) must refuse encapsulating to an EC-only peer.
	if _, err := SealEscrowBundleP2P(ctx, "alpha", alphaKM, targets, true, PeerTrustUnlocked, 1, "", "", nil, recips, "alpha", alphaKS, false); !errors.Is(err, ErrP2PECFallbackDisabled) {
		t.Fatalf("expected ErrP2PECFallbackDisabled when allowECFallback=false, got %v", err)
	}

	// Default mode (allowECFallback=true) encapsulates MLKEM768-X25519 for alpha and X25519 fallback for ec-peer.
	env, err := SealEscrowBundleP2P(ctx, "alpha", alphaKM, targets, true, PeerTrustUnlocked, 1, "", "", nil, recips, "alpha", alphaKS, true)
	if err != nil {
		t.Fatalf("SealEscrowBundleP2P: %v", err)
	}
	if env.Version != EscrowFormatVersion || env.KEMMode != EscrowKEMModeMixedFallback || env.SigAlg != SigAlgPQHybrid {
		t.Fatalf("unexpected envelope headers: ver=%d kem=%s sig=%s", env.Version, env.KEMMode, env.SigAlg)
	}

	// Both PQ-hybrid recipient (alpha) and EC-fallback recipient (ec-peer) unseal cleanly without pool.key.
	pAlpha, kAlpha, err := UnsealEscrowBundleP2P(ctx, env, "", nil, "alpha", alphaKS, reg, false)
	if err != nil {
		t.Fatalf("UnsealEscrowBundleP2P(alpha PQ): %v", err)
	}
	if kAlpha.Fingerprint() != alphaKM.Fingerprint() || pAlpha.Targets[0].SecretAccessKey != "SECRET_PQ_KEY" {
		t.Fatal("alpha PQ unseal mismatch")
	}
	pAlpha.Wipe()
	kAlpha.Wipe()

	if _, _, err := UnsealEscrowBundleP2P(ctx, env, "", nil, "ec-peer", ecKS, reg, false); !errors.Is(err, ErrP2PECFallbackDisabled) {
		t.Fatalf("expected ec-peer unseal with allowECFallback=false to fail with ErrP2PECFallbackDisabled, got %v", err)
	}
	pEC, kEC, err := UnsealEscrowBundleP2P(ctx, env, "", nil, "ec-peer", ecKS, reg, true)
	if err != nil {
		t.Fatalf("UnsealEscrowBundleP2P(ec-peer fallback): %v", err)
	}
	if kEC.Fingerprint() != alphaKM.Fingerprint() || pEC.Targets[0].SecretAccessKey != "SECRET_PQ_KEY" {
		t.Fatal("ec-peer fallback unseal mismatch")
	}
	pEC.Wipe()
	kEC.Wipe()

	// Composite ML-DSA-44 + Ed25519 signature tamper rejection.
	rawSig, err := base64.RawStdEncoding.DecodeString(env.SignatureB64)
	if err != nil {
		t.Fatalf("decode SignatureB64: %v", err)
	}
	tamperedEnv := *env
	rawSig[0] ^= 0x01
	tamperedEnv.SignatureB64 = base64.RawStdEncoding.EncodeToString(rawSig)
	if _, _, err := UnsealEscrowBundleP2P(ctx, &tamperedEnv, "", nil, "alpha", alphaKS, reg, true); !errors.Is(err, ErrP2PSignatureInvalid) {
		t.Fatalf("expected tampered composite signature to fail with ErrP2PSignatureInvalid, got %v", err)
	}

	// Signed -> unsigned downgrade protection in SaveEscrowEnvelopeWithRegistry.
	if saved, err := SaveEscrowEnvelopeWithRegistry(ecCfg, reg, env, false); err != nil || !saved {
		t.Fatalf("SaveEscrowEnvelopeWithRegistry(signed seq=1) = (%v, %v)", saved, err)
	}
	unsignedSeq2, err := SealEscrowBundleP2P(ctx, "alpha", alphaKM, targets, true, PeerTrustUnlocked, 2, "", "", nil, recips, "alpha", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveEscrowEnvelopeWithRegistry(ecCfg, reg, unsignedSeq2, false); err == nil {
		t.Fatal("expected SaveEscrowEnvelopeWithRegistry to refuse unsigned downgrade over signed escrow")
	}
}

func TestUnlockedP2PSyncWithoutPoolKeyAndHPKERestoreCreds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if got := StreamFamilyForMount("plan9", "gefs"); got != StreamPAX {
		t.Fatalf("StreamFamilyForMount(plan9, gefs) = %q, want %q", got, StreamPAX)
	}

	cfgA, cfgAPath := newTempTestConfig(t, "node-a")
	cfgA.PeerTrustMode = PeerTrustUnlocked
	cfgA.Targets = []TargetConfig{
		{Type: TargetTypeS3, Bucket: "pool-s3", Region: "ap-southeast-2", AccessKeyID: "AKIA_A", SecretAccessKey: "SEC_A"},
	}
	if err := SaveConfig(cfgAPath, cfgA); err != nil {
		t.Fatal(err)
	}
	kmA, err := LoadOrCreateKey(cfgA.EffectiveKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	defer kmA.Wipe()
	selfA, err := RefreshSelfPeerState(ctx, cfgA, "")
	if err != nil {
		t.Fatalf("RefreshSelfPeerState(node-a): %v", err)
	}

	cfgB, cfgBPath := newTempTestConfig(t, "node-b")
	cfgB.PeerTrustMode = PeerTrustUnlocked
	cfgB.PeerAccess = PeerAccessSandbox
	cfgB.Targets = []TargetConfig{
		{Type: TargetTypeS3, Bucket: "pool-s3", Region: "ap-southeast-2", AccessKeyID: "AKIA_B", SecretAccessKey: "SEC_B"},
	}
	if err := SaveConfig(cfgBPath, cfgB); err != nil {
		t.Fatal(err)
	}
	kmB, err := LoadOrCreateKey(cfgB.EffectiveKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	defer kmB.Wipe()
	if _, err := RefreshSelfPeerState(ctx, cfgB, ""); err != nil {
		t.Fatalf("RefreshSelfPeerState(node-b): %v", err)
	}

	engB := NewEngine(cfgB, cfgBPath)
	defer engB.Close()

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- ServePeerStdioStream(ctx, engB, "node-a", serverR, serverW)
	}()

	rpcCli := &PeerRPCClient{
		stdin:  clientW,
		stdout: bufio.NewReaderSize(clientR, 64*1024),
		stderr: &bytes.Buffer{},
	}

	regA, err := LoadPeerRegistry(cfgA)
	if err != nil {
		t.Fatal(err)
	}
	var syncRes PeerSyncResult
	if err := rpcCli.Call(ctx, "peer.sync", PeerSyncParams{
		Caller:   "node-a",
		Registry: regA,
		Escrows:  loadAllLocalEscrows(cfgA),
	}, &syncRes); err != nil {
		t.Fatalf("peer.sync(node-a -> node-b): %v", err)
	}

	// Verify neither node created legacy /etc/kerr.d/pool.key.
	if _, err := os.Stat(cfgA.PoolKeyPath()); !os.IsNotExist(err) {
		t.Fatalf("expected zero pool.key on node-a, stat err=%v", err)
	}
	if _, err := os.Stat(cfgB.PoolKeyPath()); !os.IsNotExist(err) {
		t.Fatalf("expected zero pool.key on node-b, stat err=%v", err)
	}

	MergePeerRecord(regA, syncRes.Self, true)
	if err := SavePeerRegistry(cfgA, regA); err != nil {
		t.Fatal(err)
	}

	var envB *EscrowEnvelope
	for i := range syncRes.Escrows {
		if syncRes.Escrows[i].Client == "node-b" {
			cp := syncRes.Escrows[i]
			envB = &cp
			break
		}
	}
	if envB == nil {
		t.Fatalf("expected node-b escrow in sync result, got %+v", syncRes.Escrows)
	}
	if envB.KEMMode != EscrowKEMModePQHybrid || envB.SigAlg != SigAlgPQHybrid {
		t.Fatalf("expected node-b escrow KEM=%s SIG=%s, got KEM=%s SIG=%s",
			EscrowKEMModePQHybrid, SigAlgPQHybrid, envB.KEMMode, envB.SigAlg)
	}
	if _, err := SaveEscrowEnvelopeWithRegistry(cfgA, regA, envB, false); err != nil {
		t.Fatalf("SaveEscrowEnvelopeWithRegistry(node-b on node-a): %v", err)
	}

	// node-a unseals node-b's unlocked escrow using node-a's 0400 MLKEM768-X25519 keyset alone.
	unsealedB, unsealedKMB, err := UnsealLocalEscrowEnvelope(ctx, cfgA, envB, "")
	if err != nil {
		t.Fatalf("UnsealLocalEscrowEnvelope(node-b on node-a): %v", err)
	}
	if unsealedKMB.Fingerprint() != kmB.Fingerprint() || unsealedB.Targets[0].SecretAccessKey != "SEC_B" {
		t.Fatalf("unsealed node-b mismatch: fp=%s secret=%q", unsealedKMB.Fingerprint(), unsealedB.Targets[0].SecretAccessKey)
	}
	unsealedB.Wipe()
	unsealedKMB.Wipe()

	// Test MLKEM768-X25519 HPKE foreign restore credential transport into EnqueuePeerRestoreJob on node-b.
	hexA, err := kmA.EncodeHex()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(hexA)
	meta := FormatArchiveBase(time.Now().Truncate(time.Second), "node-a", "/var", 0)
	stanza, err := SealForeignCredsForPeer(syncRes.Self.P2PPublic, "node-b", meta.BaseName, ForeignCredsPayload{
		OriginClient: "node-a",
		MasterKeyHex: strings.TrimSpace(string(hexA)),
		Targets:      cfgA.Targets,
	}, false)
	if err != nil {
		t.Fatalf("SealForeignCredsForPeer: %v", err)
	}
	if stanza.Alg != KEMAlgPQHybrid {
		t.Fatalf("expected ForeignCredsHPKE alg %s, got %s", KEMAlgPQHybrid, stanza.Alg)
	}

	job, err := engB.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
		OriginClient:     "node-a",
		Controller:       selfA.Client,
		Archive:          meta,
		MountPoint:       "/var",
		Mode:             RestoreModeNewPath,
		TargetDest:       "hpke_restore_check",
		FullSnapshot:     true,
		SandboxConfined:  true,
		ForeignCredsHPKE: stanza,
	})
	if err != nil {
		t.Fatalf("EnqueuePeerRestoreJob(ForeignCredsHPKE): %v", err)
	}
	lease, leaseKM, err := ReadJobLease(ctx, cfgB, job.ID)
	if err != nil {
		t.Fatalf("ReadJobLease: %v", err)
	}
	if lease.OriginClient != "node-a" || leaseKM.Fingerprint() != kmA.Fingerprint() || lease.Targets[0].SecretAccessKey != "SEC_A" {
		t.Fatalf("decapsulated job lease mismatch: origin=%s fp=%s", lease.OriginClient, leaseKM.Fingerprint())
	}
	leaseKM.Wipe()
	WipeJobLease(cfgB, job.ID)

	_ = rpcCli.Close()
	_ = serverW.Close()
	<-srvDone
}
