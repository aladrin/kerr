//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	KerrDomainTag    = "KERR-V2\x00"
	KerrKeyIDTag     = "KERR-KEY-ID\x00"
	KerrPassKDFTag   = "KERR-PASS-KDF\x00"
	KerrPassIDTag    = "KERR-PASS-ID\x00"
	PBKDF2Iterations = "100000"
	KeyHexTotalLen   = 128 // 64 hex chars (256-bit enc secret) + 64 hex chars (256-bit MAC key)
)

var (
	ErrHMACMismatch     = errors.New("HMAC-SHA256 authentication failed: ciphertext tampered or truncated")
	ErrStreamIncomplete = errors.New("cryptographic stream did not complete cleanly")
)

// SSLRuntime describes the validated stream cipher provider (LibreSSL -chacha, OpenSSL -chacha20, or builtin GoChaCha20).
type SSLRuntime struct {
	Binary        string
	Version       string
	Provider      string // "LibreSSL", "OpenSSL", or BuiltinCryptoProvider ("GoChaCha20")
	CipherFlag    string // "-chacha" (LibreSSL) or "-chacha20" (OpenSSL / GoChaCha20)
	LDLibraryPath string
}

// BuiltinSSLRuntime returns the pure-Go ChaCha20+PBKDF2 runtime capable of universal cross-OS decryption.
func BuiltinSSLRuntime() *SSLRuntime {
	return &SSLRuntime{
		Binary:     "builtin",
		Version:    "GoChaCha20 (stdlib PBKDF2-SHA256 + ChaCha20)",
		Provider:   BuiltinCryptoProvider,
		CipherFlag: "-chacha20",
	}
}

// Summary returns a concise display label for headers and logs.
func (rt *SSLRuntime) Summary() string {
	if rt == nil {
		return "SSL:UNRESOLVED"
	}
	return fmt.Sprintf("%s [%s]", rt.Version, rt.CipherFlag)
}

func probeCipherSupport(bin, ldPath, cipherFlag string) bool {
	cmd := exec.Command(bin, "enc", cipherFlag, "-pbkdf2", "-iter", "1000", "-salt", "-e", "-pass", "pass:kerrprobe")
	if ldPath != "" {
		cmd.Env = applyLDLibraryPath(os.Environ(), ldPath)
	}
	cmd.Stdin = bytes.NewReader([]byte("probe"))
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run() == nil
}

// KeyMaterial holds domain-separated encryption and authentication secrets loaded from a 0400 keyfile or escrow envelope.
type KeyMaterial struct {
	Path      string
	EncSecret []byte // 64 ASCII hex bytes passed via fd:3 or PBKDF2 (zero NUL/LF truncation risk)
	MACKey    []byte // 32 raw bytes used for domain-bound HMAC-SHA256
	Created   bool
}

// Clone returns an independent deep copy of KeyMaterial.
func (k *KeyMaterial) Clone() *KeyMaterial {
	if k == nil {
		return nil
	}
	return &KeyMaterial{
		Path:      k.Path,
		EncSecret: bytes.Clone(k.EncSecret),
		MACKey:    bytes.Clone(k.MACKey),
		Created:   k.Created,
	}
}

// EncodeHex serializes KeyMaterial into its canonical 128-char ASCII hex + newline representation.
// Callers must clear() the returned slice when finished.
func (k *KeyMaterial) EncodeHex() ([]byte, error) {
	if k == nil || len(k.EncSecret) != 64 || len(k.MACKey) != 32 {
		return nil, errors.New("invalid key material for hex encoding")
	}
	var chk [32]byte
	if _, err := hex.Decode(chk[:], k.EncSecret); err != nil {
		clear(chk[:])
		return nil, fmt.Errorf("invalid EncSecret hex: %w", err)
	}
	clear(chk[:])

	out := make([]byte, KeyHexTotalLen+1)
	copy(out[:64], bytes.ToLower(k.EncSecret))
	hex.Encode(out[64:KeyHexTotalLen], k.MACKey)
	out[KeyHexTotalLen] = '\n'
	return out, nil
}

// Fingerprint returns a short non-secret identifier suitable for UI/log display.
func (k *KeyMaterial) Fingerprint() string {
	if k == nil || len(k.MACKey) == 0 {
		return "unloaded"
	}
	mac := hmac.New(sha256.New, k.MACKey)
	_, _ = mac.Write([]byte(KerrKeyIDTag))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

// Wipe zeroes sensitive byte slices in memory.
func (k *KeyMaterial) Wipe() {
	if k == nil {
		return
	}
	clear(k.EncSecret)
	clear(k.MACKey)
}

// ParseKeyHex parses and validates a 128-hex-character Kerr master key in memory.
func ParseKeyHex(raw []byte, sourceLabel string) (*KeyMaterial, error) {
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) != KeyHexTotalLen {
		return nil, fmt.Errorf("invalid keyfile %s: expected %d hex chars, got %d", sourceLabel, KeyHexTotalLen, len(trimmed))
	}

	decoded := make([]byte, 64)
	if _, err := hex.Decode(decoded, trimmed); err != nil {
		clear(decoded)
		return nil, fmt.Errorf("invalid hex in keyfile %s: %w", sourceLabel, err)
	}
	defer clear(decoded)

	// Preserve exact 64 ASCII hex characters for fd:3 / emergency CLI `head -c 64` compatibility.
	encSecret := make([]byte, 64)
	copy(encSecret, trimmed[:64])

	macKey := make([]byte, 32)
	copy(macKey, decoded[32:64])

	return &KeyMaterial{
		Path:      sourceLabel,
		EncSecret: encSecret,
		MACKey:    macKey,
	}, nil
}

// DerivePassphraseKey derives domain-separated encryption and HMAC keys from an operator passphrase and salt.
func DerivePassphraseKey(passphrase string, salt []byte) (*KeyMaterial, error) {
	if passphrase == "" {
		return nil, errors.New("escrow passphrase is empty")
	}
	if len(salt) < 16 {
		return nil, fmt.Errorf("invalid passphrase KDF salt length %d", len(salt))
	}
	domainSalt := make([]byte, 0, len(KerrPassKDFTag)+len(salt))
	domainSalt = append(domainSalt, KerrPassKDFTag...)
	domainSalt = append(domainSalt, salt...)

	dk, err := pbkdf2.Key(sha256.New, passphrase, domainSalt, pbkdf2IterCount, 64)
	if err != nil {
		return nil, fmt.Errorf("derive passphrase key: %w", err)
	}
	defer clear(dk)

	encHex := make([]byte, 64)
	hex.Encode(encHex, dk[:32])

	macKey := make([]byte, 32)
	copy(macKey, dk[32:64])

	return &KeyMaterial{
		Path:      "memory:passphrase",
		EncSecret: encHex,
		MACKey:    macKey,
	}, nil
}

// ComputePassphraseID derives a 12-hex-character epoch fingerprint bound to a random pool passphrase salt.
func ComputePassphraseID(passphrase string, salt []byte) (string, error) {
	if passphrase == "" {
		return "", errors.New("escrow passphrase is empty")
	}
	if len(salt) < 16 {
		return "", fmt.Errorf("invalid passphrase ID salt length %d", len(salt))
	}
	domainSalt := make([]byte, 0, len(KerrPassIDTag)+len(salt))
	domainSalt = append(domainSalt, KerrPassIDTag...)
	domainSalt = append(domainSalt, salt...)

	dk, err := pbkdf2.Key(sha256.New, passphrase, domainSalt, pbkdf2IterCount, 6)
	if err != nil {
		return "", fmt.Errorf("derive passphrase ID: %w", err)
	}
	defer clear(dk)
	return hex.EncodeToString(dk), nil
}

// LoadKey reads and validates an existing 0400/0600-restricted Kerr keyfile without following symlinks.
func LoadKey(path string) (*KeyMaterial, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("key path is empty")
	}
	raw, err := readRestrictedKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return ParseKeyHex(raw, path)
}

// LoadOrCreateKey loads an existing keyfile or atomically generates a new 0400 keyfile.
func LoadOrCreateKey(path string) (*KeyMaterial, error) {
	km, err := LoadKey(path)
	if err == nil {
		return km, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir key dir %s: %w", dir, err)
	}

	raw := make([]byte, 64)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, fmt.Errorf("read CSPRNG for key generation: %w", err)
	}
	defer clear(raw)

	hexBuf := make([]byte, KeyHexTotalLen+1)
	hex.Encode(hexBuf[:KeyHexTotalLen], raw)
	hexBuf[KeyHexTotalLen] = '\n'
	defer clear(hexBuf)

	created, createErr := createRestrictedKeyFile(path, hexBuf)
	if createErr != nil {
		return nil, createErr
	}
	km, err = LoadKey(path)
	if err != nil {
		return nil, err
	}
	km.Created = created
	return km, nil
}

// NewObjectMAC initializes a domain-separated HMAC-SHA256 bound to a specific S3/target object key.
func NewObjectMAC(macKey []byte, objectKey string) hash.Hash {
	mac := hmac.New(sha256.New, macKey)
	_, _ = mac.Write([]byte(KerrDomainTag))
	_, _ = mac.Write([]byte(objectKey))
	_, _ = mac.Write([]byte{0})
	return mac
}

// FormatHMACRecord formats a BSD-style authenticated digest line bound to objectKey.
func FormatHMACRecord(sum []byte, objectKey string) []byte {
	return []byte(fmt.Sprintf("HMAC-SHA256 (%s) = %s\n", objectKey, hex.EncodeToString(sum)))
}

// ParseHMACRecord parses a FormatHMACRecord payload and verifies the embedded objectKey matches expectedObjectKey.
func ParseHMACRecord(raw []byte, expectedObjectKey string) ([]byte, error) {
	line := strings.TrimSpace(string(raw))
	if line == "" {
		return nil, errors.New("empty HMAC record")
	}
	const prefix = "HMAC-SHA256 ("
	const sep = ") = "
	if !strings.HasPrefix(line, prefix) {
		return nil, fmt.Errorf("malformed HMAC record header: %q", line)
	}
	rest := line[len(prefix):]
	idx := strings.LastIndex(rest, sep)
	if idx <= 0 {
		return nil, fmt.Errorf("malformed HMAC record separator: %q", line)
	}
	recordedKey := rest[:idx]
	hexTag := strings.TrimSpace(rest[idx+len(sep):])
	if expectedObjectKey != "" && recordedKey != expectedObjectKey {
		return nil, fmt.Errorf("HMAC object key mismatch: record=%q expected=%q", recordedKey, expectedObjectKey)
	}
	sum, err := hex.DecodeString(hexTag)
	if err != nil || len(sum) != sha256.Size {
		return nil, fmt.Errorf("invalid HMAC hex digest for %s", expectedObjectKey)
	}
	return sum, nil
}

// EncryptStream streams plaintext through ChaCha20 (PBKDF2) and computes a domain-bound HMAC-SHA256.
type EncryptStream struct {
	cmd         *exec.Cmd
	stdout      io.ReadCloser
	stderr      *bytes.Buffer
	mac         hash.Hash
	provider    string
	objectKey   string
	cipherBytes atomic.Int64
	eof         atomic.Bool

	finishOnce sync.Once
	completed  bool
	finishErr  error
}

// NewEncryptStream starts either the pure-Go ChaCha20+PBKDF2 stream or `<openssl> enc <cipher> -pbkdf2 -iter 100000 -salt -e -pass fd:3`.
func NewEncryptStream(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, plain io.Reader) (*EncryptStream, error) {
	if rt == nil || strings.TrimSpace(rt.Binary) == "" || strings.TrimSpace(rt.CipherFlag) == "" {
		return nil, errors.New("unresolved SSL runtime")
	}
	if km == nil || len(km.EncSecret) != 64 || len(km.MACKey) != 32 {
		return nil, errors.New("invalid key material")
	}
	if strings.TrimSpace(objectKey) == "" {
		return nil, errors.New("empty object key for HMAC binding")
	}

	if rt.Provider == BuiltinCryptoProvider {
		rc, err := newChaChaEncryptReader(ctx, km.EncSecret, plain)
		if err != nil {
			return nil, err
		}
		return &EncryptStream{
			stdout:    rc,
			mac:       NewObjectMAC(km.MACKey, objectKey),
			provider:  rt.Provider,
			objectKey: objectKey,
		}, nil
	}

	cmd, stdout, stderrBuf, err := startSSLSubprocess(ctx, rt, "-e", km.EncSecret, plain)
	if err != nil {
		return nil, err
	}
	return &EncryptStream{
		cmd:       cmd,
		stdout:    stdout,
		stderr:    stderrBuf,
		mac:       NewObjectMAC(km.MACKey, objectKey),
		provider:  rt.Provider,
		objectKey: objectKey,
	}, nil
}

func (e *EncryptStream) Read(p []byte) (int, error) {
	if e.eof.Load() {
		if e.finishErr != nil {
			return 0, e.finishErr
		}
		return 0, io.EOF
	}
	n, err := e.stdout.Read(p)
	if n > 0 {
		_, _ = e.mac.Write(p[:n])
		e.cipherBytes.Add(int64(n))
	}
	if err == io.EOF {
		if fErr := e.finalize(false); fErr != nil {
			return n, fErr
		}
		return n, io.EOF
	}
	if err != nil {
		_ = e.finalize(true)
		return n, err
	}
	return n, nil
}

func (e *EncryptStream) finalize(abort bool) error {
	e.finishOnce.Do(func() {
		defer e.eof.Store(true)
		_ = e.stdout.Close()
		if e.cmd == nil {
			if abort {
				e.finishErr = ErrStreamIncomplete
				return
			}
			e.completed = true
			return
		}
		if abort && e.cmd.Process != nil {
			_ = e.cmd.Process.Kill()
		}
		waitErr := e.cmd.Wait()
		if abort {
			if waitErr != nil {
				e.finishErr = waitErr
			} else {
				e.finishErr = ErrStreamIncomplete
			}
			return
		}
		if waitErr != nil {
			errTxt := ""
			if e.stderr != nil {
				errTxt = strings.TrimSpace(e.stderr.String())
			}
			e.finishErr = fmt.Errorf("%s encrypt failed (%s): %w (%s)",
				e.provider, e.objectKey, waitErr, errTxt)
			return
		}
		e.completed = true
	})
	return e.finishErr
}

// CiphertextBytes returns the total encrypted byte count emitted so far.
func (e *EncryptStream) CiphertextBytes() int64 {
	return e.cipherBytes.Load()
}

// SumHMAC returns the raw 32-byte HMAC-SHA256 and formatted `.hmac` record once encryption has completed cleanly.
func (e *EncryptStream) SumHMAC() ([]byte, []byte, error) {
	if !e.completed {
		if e.finishErr != nil {
			return nil, nil, e.finishErr
		}
		return nil, nil, ErrStreamIncomplete
	}
	sum := e.mac.Sum(nil)
	return sum, FormatHMACRecord(sum, e.objectKey), nil
}

// Close aborts or reaps the underlying encryption stream.
func (e *EncryptStream) Close() error {
	return e.finalize(true)
}

type macTrackingReader struct {
	mu  sync.Mutex
	r   io.Reader
	mac hash.Hash
	n   atomic.Int64
	eof bool
}

func (m *macTrackingReader) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.eof {
		return 0, io.EOF
	}
	n, err := m.r.Read(p)
	if n > 0 {
		_, _ = m.mac.Write(p[:n])
		m.n.Add(int64(n))
	}
	if err == io.EOF {
		m.eof = true
	}
	return n, err
}

func (m *macTrackingReader) Sum() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mac.Sum(nil)
}

// DecryptStream verifies domain-bound HMAC-SHA256 over ciphertext while streaming plaintext.
type DecryptStream struct {
	cmd         *exec.Cmd
	stdout      io.ReadCloser
	stderr      *bytes.Buffer
	macReader   *macTrackingReader
	expectedMAC []byte
	provider    string
	objectKey   string
	eof         atomic.Bool

	finishOnce sync.Once
	verified   bool
	aborted    bool
	finishErr  error
}

// NewDecryptStream starts either the pure-Go ChaCha20+PBKDF2 decryptor or `<openssl> enc <cipher> -pbkdf2 -iter 100000 -salt -d -pass fd:3`,
// automatically switching to pure-Go ChaCha20 when a foreign peer's `.zst.dat` stream uses the opposite ChaCha20 IV/counter dialect.
func NewDecryptStream(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, expectedMAC []byte, cipher io.Reader) (*DecryptStream, error) {
	if rt == nil || strings.TrimSpace(rt.Binary) == "" || strings.TrimSpace(rt.CipherFlag) == "" {
		return nil, errors.New("unresolved SSL runtime")
	}
	if km == nil || len(km.EncSecret) != 64 || len(km.MACKey) != 32 {
		return nil, errors.New("invalid key material")
	}
	if len(expectedMAC) != sha256.Size {
		return nil, fmt.Errorf("invalid expected HMAC length (%d) for %s", len(expectedMAC), objectKey)
	}

	mr := &macTrackingReader{
		r:   cipher,
		mac: NewObjectMAC(km.MACKey, objectKey),
	}

	if rt.Provider == BuiltinCryptoProvider {
		rc, err := newChaChaDecryptReader(ctx, km.EncSecret, mr)
		if err != nil {
			return nil, err
		}
		return &DecryptStream{
			stdout:      rc,
			macReader:   mr,
			expectedMAC: bytes.Clone(expectedMAC),
			provider:    rt.Provider,
			objectKey:   objectKey,
		}, nil
	}

	var cipherStream io.Reader = mr
	if strings.HasSuffix(objectKey, ".zst.dat") || strings.HasSuffix(objectKey, ".zst") {
		var hdr [20]byte
		n, rErr := io.ReadFull(mr, hdr[:])
		if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("read cipher header (%s): %w", objectKey, rErr)
		}
		cipherStream = io.MultiReader(bytes.NewReader(hdr[:n]), mr)
		if n == 20 && string(hdr[:8]) == opensslSaltMagic {
			hostVariant := chaChaVariantEVP16
			altVariant := chaChaVariantDJB8
			if rt.CipherFlag == "-chacha" {
				hostVariant = chaChaVariantDJB8
				altVariant = chaChaVariantEVP16
			}
			matchedHost := false
			if probeHost, pErr := newChaChaDecryptReaderVariant(ctx, km.EncSecret, bytes.NewReader(hdr[:20]), hostVariant); pErr == nil {
				dec4, dErr := io.ReadAll(probeHost)
				_ = probeHost.Close()
				if dErr == nil && len(dec4) == 4 && isZstdFrameMagic(dec4) {
					matchedHost = true
				}
			}
			if !matchedHost {
				if probeAlt, pErr := newChaChaDecryptReaderVariant(ctx, km.EncSecret, bytes.NewReader(hdr[:20]), altVariant); pErr == nil {
					dec4, dErr := io.ReadAll(probeAlt)
					_ = probeAlt.Close()
					if dErr == nil && len(dec4) == 4 && isZstdFrameMagic(dec4) {
						rc, bErr := newChaChaDecryptReaderVariant(ctx, km.EncSecret, cipherStream, altVariant)
						if bErr != nil {
							return nil, bErr
						}
						return &DecryptStream{
							stdout:      rc,
							macReader:   mr,
							expectedMAC: bytes.Clone(expectedMAC),
							provider:    BuiltinCryptoProvider,
							objectKey:   objectKey,
						}, nil
					}
				}
			}
		}
	}

	cmd, stdout, stderrBuf, err := startSSLSubprocess(ctx, rt, "-d", km.EncSecret, cipherStream)
	if err != nil {
		return nil, err
	}
	return &DecryptStream{
		cmd:         cmd,
		stdout:      stdout,
		stderr:      stderrBuf,
		macReader:   mr,
		expectedMAC: bytes.Clone(expectedMAC),
		provider:    rt.Provider,
		objectKey:   objectKey,
	}, nil
}

func (d *DecryptStream) Read(p []byte) (int, error) {
	if d.eof.Load() {
		if d.aborted {
			return 0, ErrStreamIncomplete
		}
		if d.finishErr != nil {
			return 0, d.finishErr
		}
		return 0, io.EOF
	}
	n, err := d.stdout.Read(p)
	if err == io.EOF {
		if fErr := d.completeAndVerify(false); fErr != nil {
			return n, fErr
		}
		return n, io.EOF
	}
	if err != nil {
		_ = d.Close()
		return n, err
	}
	return n, nil
}

func (d *DecryptStream) completeAndVerify(allowEarlyPipeClose bool) error {
	d.finishOnce.Do(func() {
		defer d.eof.Store(true)
		_ = d.stdout.Close()
		if d.cmd != nil {
			waitErr := d.cmd.Wait()
			if waitErr != nil && !allowEarlyPipeClose {
				errTxt := ""
				if d.stderr != nil {
					errTxt = strings.TrimSpace(d.stderr.String())
				}
				d.finishErr = fmt.Errorf("%s decrypt failed (%s): %w (%s)",
					d.provider, d.objectKey, waitErr, errTxt)
				return
			}
		}
		// Drain any unread tail so full-object HMAC-SHA256 is verified even when selective restore exits early.
		if _, err := io.Copy(io.Discard, d.macReader); err != nil {
			d.finishErr = fmt.Errorf("drain ciphertext for HMAC check (%s): %w", d.objectKey, err)
			return
		}
		actual := d.macReader.Sum()
		if !hmac.Equal(actual, d.expectedMAC) {
			d.finishErr = fmt.Errorf("%w (%s)", ErrHMACMismatch, d.objectKey)
			return
		}
		d.verified = true
	})
	if d.aborted {
		return ErrStreamIncomplete
	}
	return d.finishErr
}

// VerifyComplete finalizes decryption (including selective early-exit restores) and enforces full-object HMAC-SHA256.
func (d *DecryptStream) VerifyComplete() error {
	return d.completeAndVerify(true)
}

// CiphertextBytesRead returns how many ciphertext bytes have been read from the source so far.
func (d *DecryptStream) CiphertextBytesRead() int64 {
	return d.macReader.n.Load()
}

// Close aborts an in-flight decryption without draining remaining network ciphertext if not yet verified.
func (d *DecryptStream) Close() error {
	d.finishOnce.Do(func() {
		defer d.eof.Store(true)
		d.aborted = true
		_ = d.stdout.Close()
		if d.cmd != nil {
			if d.cmd.Process != nil {
				_ = d.cmd.Process.Kill()
			}
			_ = d.cmd.Wait()
		}
		d.finishErr = ErrStreamIncomplete
	})
	return d.finishErr
}

// EncryptAndSignBytes encrypts an in-memory buffer and returns ciphertext plus formatted `.hmac` record.
func EncryptAndSignBytes(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, plain []byte) ([]byte, []byte, error) {
	if rt == nil {
		rt = BuiltinSSLRuntime()
	}
	enc, err := NewEncryptStream(ctx, rt, km, objectKey, bytes.NewReader(plain))
	if err != nil {
		return nil, nil, err
	}
	defer enc.Close()

	cipher, err := io.ReadAll(enc)
	if err != nil {
		return nil, nil, err
	}
	_, hmacRec, err := enc.SumHMAC()
	if err != nil {
		return nil, nil, err
	}
	return cipher, hmacRec, nil
}

func decryptVerifiedMemory(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, expectedMAC, cipher []byte) ([]byte, error) {
	dec, err := NewDecryptStream(ctx, rt, km, objectKey, expectedMAC, bytes.NewReader(cipher))
	if err != nil {
		return nil, err
	}
	defer dec.Close()

	plain, err := io.ReadAll(dec)
	if err != nil {
		return nil, err
	}
	if err := dec.VerifyComplete(); err != nil {
		return nil, err
	}
	return plain, nil
}

// VerifyAndDecryptBytes verifies `.hmac` authenticity before and after decrypting an in-memory ciphertext buffer.
func VerifyAndDecryptBytes(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, cipher []byte, hmacRecord []byte) ([]byte, error) {
	if rt == nil {
		rt = BuiltinSSLRuntime()
	}
	expectedMAC, err := ParseHMACRecord(hmacRecord, objectKey)
	if err != nil {
		return nil, err
	}
	actualMAC := NewObjectMAC(km.MACKey, objectKey)
	_, _ = actualMAC.Write(cipher)
	if !hmac.Equal(actualMAC.Sum(nil), expectedMAC) {
		return nil, fmt.Errorf("%w (%s)", ErrHMACMismatch, objectKey)
	}

	plain, err := decryptVerifiedMemory(ctx, rt, km, objectKey, expectedMAC, cipher)
	if err != nil && rt.Provider != BuiltinCryptoProvider {
		return decryptVerifiedMemory(ctx, BuiltinSSLRuntime(), km, objectKey, expectedMAC, cipher)
	}
	return plain, err
}

// VerifyAndDecryptZstdBytes verifies `.hmac` authenticity and decrypts a zstd-compressed payload,
// automatically falling back to BuiltinSSLRuntime (`EVP16` / `DJB8` auto-detect) on cross-OS cipher dialect mismatches.
func VerifyAndDecryptZstdBytes(ctx context.Context, rt *SSLRuntime, km *KeyMaterial, objectKey string, cipher []byte, hmacRecord []byte) ([]byte, error) {
	plain, err := VerifyAndDecryptBytes(ctx, rt, km, objectKey, cipher, hmacRecord)
	if err != nil {
		return nil, err
	}
	if len(plain) >= 4 && !isZstdFrameMagic(plain) && rt != nil && rt.Provider != BuiltinCryptoProvider {
		return VerifyAndDecryptBytes(ctx, BuiltinSSLRuntime(), km, objectKey, cipher, hmacRecord)
	}
	return plain, nil
}

// SelfTestSSL performs a live ChaCha20 + PBKDF2 + HMAC-SHA256 round-trip and tamper-rejection test.
func SelfTestSSL(ctx context.Context, cfg *Config, km *KeyMaterial) (*SSLRuntime, error) {
	rt, err := ResolveSSLRuntime(cfg)
	if err != nil {
		return nil, err
	}
	probe := []byte("kerr-crypto-selftest-probe")
	const testKey = "_selftest/probe.dat"

	cipher, hmacRec, err := EncryptAndSignBytes(ctx, rt, km, testKey, probe)
	if err != nil {
		return rt, fmt.Errorf("encrypt self-test: %w", err)
	}
	out, err := VerifyAndDecryptBytes(ctx, rt, km, testKey, cipher, hmacRec)
	if err != nil {
		return rt, fmt.Errorf("decrypt self-test: %w", err)
	}
	if !bytes.Equal(out, probe) {
		return rt, errors.New("self-test plaintext mismatch")
	}

	tampered := bytes.Clone(cipher)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyAndDecryptBytes(ctx, rt, km, testKey, tampered, hmacRec); !errors.Is(err, ErrHMACMismatch) {
		return rt, errors.New("self-test failed to reject tampered ciphertext")
	}

	return rt, nil
}
