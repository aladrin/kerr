//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestResolveOpenBSDDeviceDUID(t *testing.T) {
	hw := "sd0:450f8512f13eea0c,fd0:,vnd0:320d5f85f716f33b,raid0:ABCDEF0123456789,vnd1:0000000000000000\x00"

	cases := []struct {
		dev  string
		want string
	}{
		{"/dev/sd0a", "450f8512f13eea0c.a"},
		{"/dev/sd0k", "450f8512f13eea0c.k"},
		{"/dev/vnd0a", "320d5f85f716f33b.a"},
		{"/dev/rvnd0a", "320d5f85f716f33b.a"},
		{"/dev/raid0d", "abcdef0123456789.d"},
		{"/dev/rraid0d", "abcdef0123456789.d"},
		{"320D5F85F716F33B.a", "320d5f85f716f33b.a"},
		{"/dev/fd0a", ""},
		{"/dev/vnd1a", ""},
		{"/dev/vnd0z", ""},
		{"0000000000000000.a", ""},
	}
	for _, tc := range cases {
		if got := ResolveOpenBSDDeviceDUID(tc.dev, hw); got != tc.want {
			t.Fatalf("ResolveOpenBSDDeviceDUID(%q) = %q, want %q", tc.dev, got, tc.want)
		}
	}

	mnt := MountInfo{
		MountPoint:      "/mnt/obsdffs",
		Device:          "/dev/vnd0a",
		CanonicalDevice: "/dev/vnd0a",
		RawDevice:       "/dev/rvnd0a",
		DUID:            ResolveOpenBSDDeviceDUID("/dev/vnd0a", hw),
		FSType:          "ffs",
	}
	if !mnt.MatchesDumpIdent("320d5f85f716f33b.a") {
		t.Fatalf("expected MountInfo with resolved DUID %q to match dumpdates entry 320d5f85f716f33b.a", mnt.DUID)
	}
}

func TestNormalizeRestorePaths(t *testing.T) {
	got, err := NormalizeRestorePaths([]string{
		" /home/bigi/ ",
		"./home",
		"root/docker/",
		"/root/.ssh",
		"home/aladrin",
		"root/docker/traefik",
	})
	if err != nil {
		t.Fatalf("NormalizeRestorePaths unexpected error: %v", err)
	}
	want := []string{"home", "root/docker", "root/.ssh"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeRestorePaths = %v, want %v", got, want)
	}

	for _, bad := range [][]string{
		{"/"},
		{"."},
		{"./"},
		{"   "},
		{"home/../etc/passwd"},
		{".."},
		{"home/bad\x00path"},
	} {
		if _, err := NormalizeRestorePaths(bad); err == nil {
			t.Fatalf("expected NormalizeRestorePaths(%q) to fail", bad)
		}
	}
}

func TestParseCLISelectiveAndChainFlags(t *testing.T) {
	opts, _, _, _, err := parseCLI("kerr", []string{
		"-m", "/",
		"-r", "2026-12-08_02:00:00_nettle__2.zst.dat",
		"-X",
		"-p", "/home/",
		"--path", "./root/docker",
		"-p", "home/bigi",
		"-p", "root/.ssh",
	})
	if err != nil {
		t.Fatalf("parseCLI unexpected error: %v", err)
	}
	if !opts.RestoreChain {
		t.Fatalf("expected RestoreChain=true")
	}
	wantPaths := []string{"home", "root/docker", "root/.ssh"}
	if !reflect.DeepEqual(opts.RestorePaths, wantPaths) {
		t.Fatalf("opts.RestorePaths = %v, want %v", opts.RestorePaths, wantPaths)
	}

	if _, _, _, _, err := parseCLI("kerr", []string{"-p", "home"}); err == nil {
		t.Fatalf("expected -p without -r to fail")
	}
	if _, _, _, _, err := parseCLI("kerr", []string{"-X"}); err == nil {
		t.Fatalf("expected -X without -r to fail")
	}
}

func seedTestPAXSnapshot(
	t *testing.T,
	ctx context.Context,
	store TargetStore,
	km *KeyMaterial,
	meta ArchiveMeta,
	srcDir string,
	fullDump bool,
	since time.Time,
) {
	t.Helper()
	sslRT := BuiltinSSLRuntime()

	var paxRaw bytes.Buffer
	entries, err := StreamPAXSnapshot(ctx, srcDir, fullDump, meta.Level, since, &paxRaw, nil)
	if err != nil {
		t.Fatalf("StreamPAXSnapshot(%s): %v", meta.BaseName, err)
	}

	var zstdBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zstdBuf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	if _, err := zw.Write(paxRaw.Bytes()); err != nil {
		t.Fatalf("zw.Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close: %v", err)
	}

	encStream, err := NewEncryptStream(ctx, sslRT, km, meta.DataKey, bytes.NewReader(zstdBuf.Bytes()))
	if err != nil {
		t.Fatalf("NewEncryptStream: %v", err)
	}
	if err := store.UploadArchiveStream(ctx, meta.DataKey, encStream); err != nil {
		_ = encStream.Close()
		t.Fatalf("UploadArchiveStream: %v", err)
	}
	_, dataHMAC, err := encStream.SumHMAC()
	_ = encStream.Close()
	if err != nil {
		t.Fatalf("SumHMAC: %v", err)
	}
	if err := store.PutMetadataBytes(ctx, meta.DataHMAC, dataHMAC); err != nil {
		t.Fatalf("PutMetadataBytes(DataHMAC): %v", err)
	}

	catCompressed, err := encodeCatalogZstd(entries)
	if err != nil {
		t.Fatalf("encodeCatalogZstd: %v", err)
	}
	catCipher, listHMAC, err := EncryptAndSignBytes(ctx, sslRT, km, meta.ListKey, catCompressed)
	if err != nil {
		t.Fatalf("EncryptAndSignBytes: %v", err)
	}
	if err := store.PutMetadataBytes(ctx, meta.ListKey, catCipher); err != nil {
		t.Fatalf("PutMetadataBytes(ListKey): %v", err)
	}
	if err := store.PutMetadataBytes(ctx, meta.ListHMAC, listHMAC); err != nil {
		t.Fatalf("PutMetadataBytes(ListHMAC): %v", err)
	}
}

func TestRunCLIRestoreSelectiveChain(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	storeRoot := filepath.Join(tmp, "backup")
	if err := os.MkdirAll(storeRoot, 0700); err != nil {
		t.Fatalf("mkdir storeRoot: %v", err)
	}

	cfg := DefaultConfig()
	cfg.Client = "nettle"
	cfg.ConfigDir = filepath.Join(tmp, "etc")
	cfg.DBDir = filepath.Join(tmp, "db")
	cfg.LockFile = filepath.Join(tmp, "kerr.lock")
	cfg.LogFile = filepath.Join(tmp, "kerr.log")
	cfg.Targets = []TargetConfig{
		{Type: TargetTypeLocal, Path: storeRoot, RequireMount: false},
	}
	cfg.Normalize()
	if err := EnsureDirs(cfg); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}

	eng := NewEngine(cfg, filepath.Join(cfg.ConfigDir, "config.json"))
	defer eng.Close()

	km, err := eng.EnsureKeyForClient("nettle", true)
	if err != nil {
		t.Fatalf("EnsureKeyForClient: %v", err)
	}
	defer km.Wipe()

	stores, err := eng.SelectStores(ctx, 1)
	if err != nil || len(stores) != 1 {
		t.Fatalf("SelectStores: %v", err)
	}
	store := stores[0]

	srcTree := filepath.Join(tmp, "live_src")
	writeSrc := func(rel, body string, mtime time.Time) {
		full := filepath.Join(srcTree, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		if err := os.Chtimes(full, mtime, mtime); err != nil {
			t.Fatalf("chtimes %s: %v", full, err)
		}
	}

	// L0: OS /etc drift + /home/aladrin + /root/docker + /root/.ssh (no home/bigi/pilot.json yet).
	t0 := time.Date(2026, 12, 6, 2, 0, 0, 0, time.Local)
	writeSrc("etc/os-release", "VERSION_ID=22.04\n", t0)
	writeSrc("home/aladrin/notes.txt", "l0-notes\n", t0)
	writeSrc("root/docker/traefik/docker-compose.yml", "services:\n  traefik:\n", t0)
	writeSrc("root/.ssh/authorized_keys", "ssh-ed25519 AAAA... aladrin@runda\n", t0)

	metaL0 := FormatArchiveBase(t0, "nettle", "/", 0)
	seedTestPAXSnapshot(t, ctx, store, km, metaL0, srcTree, true, time.Time{})

	// L1: mutates ONLY unselected etc/os-release (0 matching marked paths -> must skip L1 archive stream).
	time.Sleep(15 * time.Millisecond)
	sinceL1 := time.Now()
	time.Sleep(15 * time.Millisecond)
	t1 := time.Date(2026, 12, 7, 2, 0, 0, 0, time.Local)
	writeSrc("etc/os-release", "VERSION_ID=22.04-l1\n", time.Now().Add(time.Second))

	metaL1 := FormatArchiveBase(t1, "nettle", "/", 1)
	seedTestPAXSnapshot(t, ctx, store, km, metaL1, srcTree, false, sinceL1)

	// L2: updates home/aladrin/notes.txt and adds L2-only home/bigi/pilot.json (leaves root/docker & root/.ssh in L0 only).
	time.Sleep(15 * time.Millisecond)
	sinceL2 := time.Now()
	time.Sleep(15 * time.Millisecond)
	t2 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.Local)
	nowL2 := time.Now().Add(2 * time.Second)
	writeSrc("home/aladrin/notes.txt", "l2-updated-notes\n", nowL2)
	writeSrc("home/bigi/pilot.json", "{\"solar_peak_kw\":6.6}\n", nowL2)

	metaL2 := FormatArchiveBase(t2, "nettle", "/", 2)
	seedTestPAXSnapshot(t, ctx, store, km, metaL2, srcTree, false, sinceL2)

	cleanTarget := filepath.Join(tmp, "clean_2604_root")
	if err := os.MkdirAll(filepath.Join(cleanTarget, "etc"), 0755); err != nil {
		t.Fatalf("mkdir cleanTarget/etc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cleanTarget, "etc", "os-release"), []byte("VERSION_ID=26.04\n"), 0644); err != nil {
		t.Fatalf("seed clean 26.04 os-release: %v", err)
	}

	// 1. Nonexistent -p path across the entire L0..L2 chain must fail fast without touching cleanTarget.
	badErr := eng.RunCLIRestore(
		ctx,
		0,
		metaL2.DataFile,
		cleanTarget,
		"",
		"",
		[]string{"home/aladrin/notes.txt", "nonexistent/typo.txt"},
		true,
		nil,
	)
	if badErr == nil || !strings.Contains(badErr.Error(), "not found in snapshot(s)") {
		t.Fatalf("expected nonexistent -p path to fail fast, got: %v", badErr)
	}
	if _, statErr := os.Stat(filepath.Join(cleanTarget, "home")); !os.IsNotExist(statErr) {
		t.Fatalf("failed-fast restore should not have extracted any files into cleanTarget")
	}

	// 2. Disjoint L0-only (root/docker, root/.ssh) + L2-only (home/bigi/pilot.json) + L0->L2 updated file,
	//    with L1 containing 0 matching marked paths.
	err = eng.RunCLIRestore(
		ctx,
		0,
		metaL2.DataFile,
		cleanTarget,
		"",
		"",
		[]string{"home/aladrin/notes.txt", "home/bigi/pilot.json", "root/docker", "root/.ssh"},
		true,
		nil,
	)
	if err != nil {
		t.Fatalf("RunCLIRestore selective chain failed: %v", err)
	}

	assertFileContent := func(rel, want string) {
		t.Helper()
		raw, rErr := os.ReadFile(filepath.Join(cleanTarget, filepath.FromSlash(rel)))
		if rErr != nil {
			t.Fatalf("expected restored file %s: %v", rel, rErr)
		}
		if string(raw) != want {
			t.Fatalf("%s content = %q, want %q", rel, string(raw), want)
		}
	}

	assertFileContent("etc/os-release", "VERSION_ID=26.04\n")
	assertFileContent("home/aladrin/notes.txt", "l2-updated-notes\n")
	assertFileContent("home/bigi/pilot.json", "{\"solar_peak_kw\":6.6}\n")
	assertFileContent("root/docker/traefik/docker-compose.yml", "services:\n  traefik:\n")
	assertFileContent("root/.ssh/authorized_keys", "ssh-ed25519 AAAA... aladrin@runda\n")

	sawSkippedL1 := false
	for _, j := range eng.JobsSnapshot() {
		if j.Archive.BaseName == metaL1.BaseName {
			if j.Status != JobCompleted || j.RestoredCount != 0 || !strings.Contains(j.Message, "0 marked paths modified") {
				t.Fatalf("expected L1 zero-match catalog skip, got status=%s count=%d msg=%q",
					j.Status, j.RestoredCount, j.Message)
			}
			sawSkippedL1 = true
		}
	}
	if !sawSkippedL1 {
		t.Fatalf("missing L1 job record in JobsSnapshot")
	}
}
