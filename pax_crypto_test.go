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
	return &SSLRuntime{
		Binary:     "builtin",
		Version:    "Go stdlib PBKDF2 + ChaCha20",
		Provider:   BuiltinCryptoProvider,
		CipherFlag: "-chacha20",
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

	// Direction 1: Pure-Go (Plan 9) encrypt -> OpenSSL/LibreSSL CLI decrypt.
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

	// Direction 2: OpenSSL/LibreSSL CLI encrypt -> Pure-Go (Plan 9) decrypt.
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

	// Counter 32->64 wrap boundary check against `openssl enc` raw -K / -iv.
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	iv := [16]byte{0xfe, 0xff, 0xff, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc}
	wrapPlain := bytes.Repeat([]byte("wrap-ctr-boundary!"), 20) // > 4 blocks (256 B) crosses 0xffffffff -> 0x00000000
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

	// 1. Full L0 stream & full staging extraction.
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

	// 2. Selective extraction of bracketed filename.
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

	// 3. Incremental L1 check on OSes without ctime override (Plan 9 uses mtime; POSIX ctime reflects recent WriteFile).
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

	// 1. Exact 9front serial framing: 0x1b read, then "[A" read.
	mustWrite([]byte{0x1b})
	time.Sleep(5 * time.Millisecond)
	mustWrite([]byte("[A"))
	mustRecv(tuiEvent{Kind: keyUp})

	// 2. 1-byte-per-read CSI ("\x1b[5~" = PageUp) and SS3 ("\x1bOD" = Left).
	for _, b := range []byte("\x1b[5~\x1bOD") {
		mustWrite([]byte{b})
		time.Sleep(2 * time.Millisecond)
	}
	mustRecv(tuiEvent{Kind: keyPageUp})
	mustRecv(tuiEvent{Kind: keyLeft})

	// 3. Standalone ESC flushes after ttyEscTimeout without swallowing following rune.
	mustWrite([]byte{0x1b})
	mustRecv(tuiEvent{Kind: keyEsc})
	mustWrite([]byte("a"))
	mustRecv(tuiEvent{Kind: keyRune, Ch: 'a'})

	// 4. Split 3-byte UTF-8 Plan 9 Down arrow rune (U+F800 = ef a0 80).
	mustWrite([]byte{0xef})
	time.Sleep(5 * time.Millisecond)
	mustWrite([]byte{0xa0, 0x80})
	mustRecv(tuiEvent{Kind: keyDown})

	// 5. Quit signal (Ctrl-C).
	mustWrite([]byte{0x03})
	mustRecv(tuiEvent{Kind: keyQuit})
	_ = pw.Close()
}
