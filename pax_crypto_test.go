//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func builtinTestSSLRuntime() *SSLRuntime {
	return BuiltinSSLRuntime()
}

func TestOpenSSL3KnownChaCha20PBKDF2Vector(t *testing.T) {
	// Verified against OpenSSL 3.0.2:
	// printf 'kerr-vector-check' | openssl enc -chacha20 -pbkdf2 -iter 100000 -S 0001020304050607 -pass pass:testsecret
	const wantHex = "468b6449b298b900f8a4422d1a98749be7"
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	plain := []byte("kerr-vector-check")

	key, iv, err := deriveOpenSSLChaChaKeyIV([]byte("testsecret"), salt)
	if err != nil {
		t.Fatalf("deriveOpenSSLChaChaKeyIV: %v", err)
	}
	defer clear(key[:])
	defer clear(iv[:])

	got := make([]byte, len(plain))
	st := newChaCha20State(key, iv)
	st.xorKeyStream(got, plain)
	st.wipe()

	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Fatalf("ChaCha20+PBKDF2 vector = %s, want %s", gotHex, wantHex)
	}

	var framed bytes.Buffer
	framed.WriteString(opensslSaltMagic)
	framed.Write(salt)
	framed.Write(got)

	rc, err := newChaChaDecryptReaderVariant(context.Background(), []byte("testsecret"), bytes.NewReader(framed.Bytes()), chaChaVariantEVP16)
	if err != nil {
		t.Fatalf("newChaChaDecryptReaderVariant: %v", err)
	}
	defer rc.Close()

	decPlain, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll(decrypt): %v", err)
	}
	if !bytes.Equal(decPlain, plain) {
		t.Fatalf("decrypted vector = %q, want %q", decPlain, plain)
	}
}

func TestBuiltinChaChaAutoDetectsEVP16AndDJB8ZstdCatalogs(t *testing.T) {
	km, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "dialect.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer km.Wipe()

	entries := []CatalogEntry{
		{Inode: 10, Type: "d", Mode: 0755, Path: "etc"},
		{Inode: 11, Type: "-", Mode: 0600, Size: 42, Mtime: 1700000000, Path: "etc/pf.conf"},
	}
	compressed, err := encodeCatalogZstd(entries)
	if err != nil {
		t.Fatalf("encodeCatalogZstd: %v", err)
	}

	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		variant chaChaVariant
	}{
		{name: "EVP16", variant: chaChaVariantEVP16},
		{name: "DJB8", variant: chaChaVariantDJB8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objKey := "ibex/2026-12-05_01:00:00_ibex__0_list.zst.dat"
			encR, err := newChaChaEncryptReaderVariant(ctx, km.EncSecret, bytes.NewReader(compressed), tc.variant)
			if err != nil {
				t.Fatalf("newChaChaEncryptReaderVariant: %v", err)
			}
			cipher, err := io.ReadAll(encR)
			_ = encR.Close()
			if err != nil {
				t.Fatalf("ReadAll(encR): %v", err)
			}

			mac := NewObjectMAC(km.MACKey, objKey)
			_, _ = mac.Write(cipher)
			hmacRec := FormatHMACRecord(mac.Sum(nil), objKey)

			rt, rErr := ResolveSSLRuntime(DefaultConfig())
			if rErr != nil {
				rt = BuiltinSSLRuntime()
			}
			decZstd, err := VerifyAndDecryptZstdBytes(ctx, rt, km, objKey, cipher, hmacRec)
			if err != nil {
				t.Fatalf("VerifyAndDecryptZstdBytes(%s): %v", tc.name, err)
			}
			decoded, err := decodeCatalogZstd(decZstd)
			if err != nil {
				t.Fatalf("decodeCatalogZstd(%s): %v", tc.name, err)
			}
			if len(decoded) != len(entries) || decoded[1].Path != "etc/pf.conf" {
				t.Fatalf("unexpected decoded catalog entries: %+v", decoded)
			}
		})
	}
}

func TestBuiltinChaCha20RoundTripAndTamperRejection(t *testing.T) {
	km, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "builtin.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer km.Wipe()

	rt := builtinTestSSLRuntime()
	ctx := context.Background()
	const objKey = "plan9/2026-12-04_04:00:00_plan9__n_gefsdata_0.zst.dat"

	plain := bytes.Repeat([]byte("gefs-snapshot-chacha20-block-stream-verification\n"), 600)
	cipher, hmacRec, err := EncryptAndSignBytes(ctx, rt, km, objKey, plain)
	if err != nil {
		t.Fatalf("EncryptAndSignBytes: %v", err)
	}
	if len(cipher) != opensslHeaderLen+len(plain) {
		t.Fatalf("ciphertext len = %d, want %d", len(cipher), opensslHeaderLen+len(plain))
	}
	if string(cipher[:8]) != opensslSaltMagic {
		t.Fatalf("missing Salted__ header: %q", cipher[:8])
	}

	got, err := VerifyAndDecryptBytes(ctx, rt, km, objKey, cipher, hmacRec)
	if err != nil {
		t.Fatalf("VerifyAndDecryptBytes: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("builtin ChaCha20 round-trip plaintext mismatch")
	}

	tampered := bytes.Clone(cipher)
	tampered[len(tampered)/2] ^= 0x80
	if _, err := VerifyAndDecryptBytes(ctx, rt, km, objKey, tampered, hmacRec); !errors.Is(err, ErrHMACMismatch) {
		t.Fatalf("expected ErrHMACMismatch on tampered ciphertext, got %v", err)
	}
}

func TestBuiltinChaCha20OpenSSLWireCompatibility(t *testing.T) {
	if runtime.GOOS == "plan9" {
		t.Skip("OpenSSL CLI not present on Plan 9")
	}
	sslRT, err := ResolveSSLRuntime(DefaultConfig())
	if err != nil || sslRT.Provider == BuiltinCryptoProvider {
		t.Skipf("external SSL CLI unavailable: %v", err)
	}

	km, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "wire.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer km.Wipe()

	goRT := builtinTestSSLRuntime()
	ctx := context.Background()
	const objKey = "p9/2026-12-04_05:00:00_p9__0.zst.dat"
	plain := bytes.Repeat([]byte("cross-os-wire-format-openssl-libressl-plan9-check\n"), 512)

	cipherFromGo, hmacFromGo, err := EncryptAndSignBytes(ctx, goRT, km, objKey, plain)
	if err != nil {
		t.Fatalf("Go EncryptAndSignBytes: %v", err)
	}
	gotBySSL, err := VerifyAndDecryptBytes(ctx, sslRT, km, objKey, cipherFromGo, hmacFromGo)
	if err != nil {
		t.Fatalf("SSL VerifyAndDecryptBytes on Go ciphertext failed: %v", err)
	}
	if !bytes.Equal(gotBySSL, plain) {
		t.Fatal("OpenSSL/LibreSSL decrypted different plaintext from Go ciphertext")
	}

	cipherFromSSL, hmacFromSSL, err := EncryptAndSignBytes(ctx, sslRT, km, objKey, plain)
	if err != nil {
		t.Fatalf("SSL EncryptAndSignBytes: %v", err)
	}
	gotByGo, err := VerifyAndDecryptBytes(ctx, goRT, km, objKey, cipherFromSSL, hmacFromSSL)
	if err != nil {
		t.Fatalf("Go VerifyAndDecryptBytes on SSL ciphertext failed: %v", err)
	}
	if !bytes.Equal(gotByGo, plain) {
		t.Fatal("Go decrypted different plaintext from OpenSSL/LibreSSL ciphertext")
	}

	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	iv := [16]byte{0xfe, 0xff, 0xff, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc}
	wrapPlain := bytes.Repeat([]byte("wrap-ctr-boundary!"), 20)
	goWrapCipher := make([]byte, len(wrapPlain))
	newChaCha20State(key, iv).xorKeyStream(goWrapCipher, wrapPlain)

	cmd := exec.Command(sslRT.Binary, "enc", sslRT.CipherFlag, "-d",
		"-K", hex.EncodeToString(key[:]),
		"-iv", hex.EncodeToString(iv[:]))
	if sslRT.LDLibraryPath != "" {
		cmd.Env = applyLDLibraryPath(os.Environ(), sslRT.LDLibraryPath)
	}
	cmd.Stdin = bytes.NewReader(goWrapCipher)
	sslWrapOut, err := cmd.Output()
	if err == nil && !bytes.Equal(sslWrapOut, wrapPlain) {
		t.Fatal("counter wraparound mismatch against openssl enc -K/-iv")
	}
}

func TestStreamAndExtractPAXSnapshotL0L1AndSelective(t *testing.T) {
	ctx := context.Background()
	snapDir := filepath.Join(t.TempDir(), "snap")
	if err := os.MkdirAll(filepath.Join(snapDir, "etc", "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(snapDir, ".kerr_snaps", "ignored"), 0700); err != nil {
		t.Fatal(err)
	}

	oldTS := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	newTS := time.Now().Add(-1 * time.Minute).Truncate(time.Second)
	cutoff := time.Now().Add(-30 * time.Minute).Truncate(time.Second)

	fA := filepath.Join(snapDir, "etc", "unchanged.conf")
	fB := filepath.Join(snapDir, "etc", "sub", "updated [2026].txt")
	fIgnored := filepath.Join(snapDir, ".kerr_snaps", "ignored", "skip.txt")

	if err := os.WriteFile(fA, []byte("alpha-unchanged\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fB, []byte("bravo-updated-payload\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fIgnored, []byte("should-never-appear\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(fA, oldTS, oldTS)
	_ = os.Chtimes(fB, newTS, newTS)

	var l0Buf bytes.Buffer
	l0Entries, err := StreamPAXSnapshot(ctx, snapDir, true, 0, time.Time{}, &l0Buf, nil)
	if err != nil {
		t.Fatalf("StreamPAXSnapshot L0: %v", err)
	}
	if !isPAXTarStream(l0Buf.Bytes()[:512]) {
		t.Fatal("expected L0 output to match isPAXTarStream")
	}
	for _, ent := range l0Entries {
		if ent.Path == ".kerr_snaps" || bytes.Contains([]byte(ent.Path), []byte(".kerr_snaps")) {
			t.Fatalf("excluded path leaked into L0 catalog: %s", ent.Path)
		}
	}

	stageFull := filepath.Join(t.TempDir(), "stage_full")
	if err := os.MkdirAll(stageFull, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ExtractPAXToStage(ctx, bytes.NewReader(l0Buf.Bytes()), stageFull, nil, true); err != nil {
		t.Fatalf("ExtractPAXToStage full: %v", err)
	}
	gotA, err := os.ReadFile(filepath.Join(stageFull, "etc", "unchanged.conf"))
	if err != nil || string(gotA) != "alpha-unchanged\n" {
		t.Fatalf("restored unchanged.conf = %q, err=%v", string(gotA), err)
	}

	stageSel := filepath.Join(t.TempDir(), "stage_sel")
	if err := os.MkdirAll(stageSel, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ExtractPAXToStage(ctx, bytes.NewReader(l0Buf.Bytes()), stageSel, []string{"etc/sub/updated [2026].txt"}, false); err != nil {
		t.Fatalf("ExtractPAXToStage selective: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stageSel, "etc", "unchanged.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unmarked file should not exist in selective stage")
	}
	gotB, err := os.ReadFile(filepath.Join(stageSel, "etc", "sub", "updated [2026].txt"))
	if err != nil || string(gotB) != "bravo-updated-payload\n" {
		t.Fatalf("selective restored updated [2026].txt = %q, err=%v", string(gotB), err)
	}

	if runtime.GOOS == "plan9" {
		var l1Buf bytes.Buffer
		l1Entries, err := StreamPAXSnapshot(ctx, snapDir, false, 1, cutoff, &l1Buf, nil)
		if err != nil {
			t.Fatalf("StreamPAXSnapshot L1: %v", err)
		}
		for _, ent := range l1Entries {
			if ent.Path == "etc/unchanged.conf" {
				t.Fatal("old mtime file should be omitted from Plan 9 L1")
			}
		}
	}
}

func TestTTYReaderSplitEscapeAndPlan9Runes(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()

	out := make(chan tuiEvent, 16)
	stop := make(chan struct{})
	defer close(stop)

	startInputReader(pr, out, stop)

	mustWrite := func(b []byte) {
		t.Helper()
		if _, err := pw.Write(b); err != nil {
			t.Fatalf("pipe write: %v", err)
		}
	}
	mustRecv := func(want tuiEvent) {
		t.Helper()
		select {
		case got := <-out:
			if got != want {
				t.Fatalf("got event %+v, want %+v", got, want)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("timed out waiting for %+v", want)
		}
	}

	mustWrite([]byte{0x1b})
	time.Sleep(5 * time.Millisecond)
	mustWrite([]byte("[A"))
	mustRecv(tuiEvent{Kind: keyUp})

	for _, b := range []byte("\x1b[5~\x1bOD") {
		mustWrite([]byte{b})
		time.Sleep(2 * time.Millisecond)
	}
	mustRecv(tuiEvent{Kind: keyPageUp})
	mustRecv(tuiEvent{Kind: keyLeft})

	mustWrite([]byte{0x1b})
	mustRecv(tuiEvent{Kind: keyEsc})
	mustWrite([]byte("a"))
	mustRecv(tuiEvent{Kind: keyRune, Ch: 'a'})

	mustWrite([]byte{0xef})
	time.Sleep(5 * time.Millisecond)
	mustWrite([]byte{0xa0, 0x80})
	mustRecv(tuiEvent{Kind: keyDown})

	mustWrite([]byte{0x03})
	mustRecv(tuiEvent{Kind: keyQuit})
	_ = pw.Close()
}
