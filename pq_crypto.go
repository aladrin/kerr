//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	P2PKeyFileMagic = "KERR-P2P-V2"

	KEMAlgPQHybrid   = "mlkem768-x25519"
	KEMAlgECFallback = "x25519"

	SigAlgPQHybrid   = "mldsa44-ed25519"
	SigAlgECFallback = "ed25519"

	EscrowKEMModePQHybrid      = "mlkem768-x25519"
	EscrowKEMModeECFallback    = "x25519-fallback"
	EscrowKEMModeMixedFallback = "mlkem768-x25519+x25519-fallback"
	EscrowKEMModeLegacyPoolKey = "legacy-pool-key"
	EscrowKEMModePassphrase    = "pbkdf2-passphrase"

	kerrP2PIDDomain       = "KERR-P2P-ID-V2\x00"
	kerrHPKEEscrowDomain  = "KERR-ESCROW-HPKE-V2\x00"
	kerrHPKERPCDomain     = "KERR-RPC-HPKE-V2\x00"
	kerrHPKEPoolKeyDomain = "KERR-POOLKEY-HPKE-V2\x00"
	kerrMLDSAContext      = "KERR-P2P-SIG-V2"
	kerrHybridSigPrefix   = "KERR-P2P-SIG-HYBRID-V2\x00"
	kerrECSigPrefix       = "KERR-P2P-SIG-EC-V2\x00"

	compositeSigPubSize = mldsa.MLDSA44PublicKeySize + ed25519.PublicKeySize
	compositeSigSize    = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize
)

var (
	ErrPeerNoKEMPublicKey    = errors.New("peer advertises no P2P KEM public key")
	ErrP2PECFallbackDisabled = errors.New("peer requires classical EC fallback but peer_pq_allow_ec_fallback is false")
	ErrP2PSignatureInvalid   = errors.New("P2P signature verification failed")
)

// PeerP2PPublicKeys holds a node's post-quantum hybrid and independent classical EC fallback public keys.
type PeerP2PPublicKeys struct {
	KEMHybridPubB64 string `json:"kem_hybrid_pub_b64,omitempty"` // MLKEM768-X25519 (1216B)
	KEMECPubB64     string `json:"kem_ec_pub_b64,omitempty"`     // Independent DHKEM(X25519) fallback (32B)
	SigHybridPubB64 string `json:"sig_hybrid_pub_b64,omitempty"` // ML-DSA-44 (1312B) || Ed25519 (32B)
	SigECPubB64     string `json:"sig_ec_pub_b64,omitempty"`     // Independent Ed25519 fallback (32B)
	KeyID           string `json:"key_id,omitempty"`             // 12-hex SHA-256 fingerprint
}

func (p PeerP2PPublicKeys) HasPQKEM() bool { return strings.TrimSpace(p.KEMHybridPubB64) != "" }
func (p PeerP2PPublicKeys) HasECKEM() bool { return strings.TrimSpace(p.KEMECPubB64) != "" }
func (p PeerP2PPublicKeys) HasKEM() bool   { return p.HasPQKEM() || p.HasECKEM() }
func (p PeerP2PPublicKeys) HasPQSig() bool { return strings.TrimSpace(p.SigHybridPubB64) != "" }
func (p PeerP2PPublicKeys) HasECSig() bool { return strings.TrimSpace(p.SigECPubB64) != "" }
func (p PeerP2PPublicKeys) HasSig() bool   { return p.HasPQSig() || p.HasECSig() }
func (p PeerP2PPublicKeys) HasAny() bool   { return p.HasKEM() || p.HasSig() }

// ECOnlyFallbackKeys returns a copy of p advertising only the standalone classical EC public keys.
func (p PeerP2PPublicKeys) ECOnlyFallbackKeys() PeerP2PPublicKeys {
	out := PeerP2PPublicKeys{
		KEMECPubB64: strings.TrimSpace(p.KEMECPubB64),
		SigECPubB64: strings.TrimSpace(p.SigECPubB64),
	}
	out.KeyID = out.ComputeKeyID()
	return out
}

// ComputeKeyID returns a deterministic 12-hex-character identifier over the advertised public keys.
func (p PeerP2PPublicKeys) ComputeKeyID() string {
	if !p.HasAny() {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte(kerrP2PIDDomain))
	for _, part := range []string{
		strings.TrimSpace(p.KEMHybridPubB64),
		strings.TrimSpace(p.KEMECPubB64),
		strings.TrimSpace(p.SigHybridPubB64),
		strings.TrimSpace(p.SigECPubB64),
	} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

// ShortBadge renders a compact posture label for CLI and TUI peer tables.
func (p PeerP2PPublicKeys) ShortBadge() string {
	switch {
	case p.HasPQKEM() && p.HasPQSig():
		return "PQ-HYBRID"
	case p.HasPQKEM():
		return "PQ-KEM/EC-SIG"
	case p.HasECKEM() || p.HasECSig():
		return "EC-FALLBACK"
	default:
		return "LEGACY-V1"
	}
}

// PostureSummary renders a detailed KEM + signature capability summary for inspection views.
func (p PeerP2PPublicKeys) PostureSummary() string {
	kem := "none"
	switch {
	case p.HasPQKEM() && p.HasECKEM():
		kem = "mlkem768-x25519 (+x25519 fallback)"
	case p.HasPQKEM():
		kem = "mlkem768-x25519"
	case p.HasECKEM():
		kem = "x25519 (EC fallback)"
	}
	sig := "none"
	switch {
	case p.HasPQSig() && p.HasECSig():
		sig = "mldsa44-ed25519 (+ed25519 fallback)"
	case p.HasPQSig():
		sig = "mldsa44-ed25519"
	case p.HasECSig():
		sig = "ed25519 (EC fallback)"
	}
	if !p.HasAny() {
		return "legacy-v1 (symmetric-only)"
	}
	id := p.KeyID
	if id == "" {
		id = p.ComputeKeyID()
	}
	return fmt.Sprintf("KEM=%s  SIG=%s  ID=%s", kem, sig, id)
}

// Validate parses and verifies all populated public key encodings.
func (p PeerP2PPublicKeys) Validate() error {
	if s := strings.TrimSpace(p.KEMHybridPubB64); s != "" {
		raw, err := decodeB64Flexible(s)
		if err != nil {
			return fmt.Errorf("decode mlkem768-x25519 public key: %w", err)
		}
		if _, err := hpke.MLKEM768X25519().NewPublicKey(raw); err != nil {
			return fmt.Errorf("invalid mlkem768-x25519 public key: %w", err)
		}
	}
	if s := strings.TrimSpace(p.KEMECPubB64); s != "" {
		raw, err := decodeB64Flexible(s)
		if err != nil {
			return fmt.Errorf("decode x25519 public key: %w", err)
		}
		if _, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(raw); err != nil {
			return fmt.Errorf("invalid x25519 public key: %w", err)
		}
	}
	if s := strings.TrimSpace(p.SigHybridPubB64); s != "" {
		raw, err := decodeB64Flexible(s)
		if err != nil || len(raw) != compositeSigPubSize {
			return fmt.Errorf("invalid mldsa44-ed25519 public key length (got %d, want %d)", len(raw), compositeSigPubSize)
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), raw[:mldsa.MLDSA44PublicKeySize]); err != nil {
			return fmt.Errorf("invalid mldsa44 component public key: %w", err)
		}
	}
	if s := strings.TrimSpace(p.SigECPubB64); s != "" {
		raw, err := decodeB64Flexible(s)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid ed25519 public key length (got %d, want %d)", len(raw), ed25519.PublicKeySize)
		}
	}
	if p.HasAny() && strings.TrimSpace(p.KeyID) != "" {
		if want := p.ComputeKeyID(); p.KeyID != want {
			return fmt.Errorf("P2P KeyID mismatch (got %q, computed %q)", p.KeyID, want)
		}
	}
	return nil
}

// EscrowRecipientStanza wraps a symmetric secret or RPC credential payload to a single peer via HPKE.
type EscrowRecipientStanza struct {
	Recipient string `json:"recipient"`
	KeyID     string `json:"key_id,omitempty"`
	Alg       string `json:"alg"` // "mlkem768-x25519" | "x25519"
	SealedB64 string `json:"sealed_b64"`
}

// ForeignCredsPayload carries an origin peer's master key and target configs inside an HPKE stanza.
type ForeignCredsPayload struct {
	OriginClient string         `json:"origin_client"`
	MasterKeyHex string         `json:"master_key_hex"`
	Targets      []TargetConfig `json:"targets,omitempty"`
}

// Wipe zeroes sensitive strings inside ForeignCredsPayload best-effort.
func (f *ForeignCredsPayload) Wipe() {
	if f == nil {
		return
	}
	f.MasterKeyHex = ""
	for i := range f.Targets {
		f.Targets[i].SecretAccessKey = ""
		f.Targets[i].Password = ""
	}
}

// PeerP2PKeySet holds a host's 0400 P2P hybrid and fallback private keys in memory.
type PeerP2PKeySet struct {
	Path    string
	Created bool
	Public  PeerP2PPublicKeys

	kemHybridPriv hpke.PrivateKey
	kemECPriv     hpke.PrivateKey
	mldsaPriv     *mldsa.PrivateKey
	compEdPriv    ed25519.PrivateKey
	fallEdPriv    ed25519.PrivateKey
}

// Wipe clears sensitive private key buffers in RAM.
func (k *PeerP2PKeySet) Wipe() {
	if k == nil {
		return
	}
	clear(k.compEdPriv)
	clear(k.fallEdPriv)
	k.kemHybridPriv = nil
	k.kemECPriv = nil
	k.mldsaPriv = nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, errors.New("empty base64 input")
	}
	if strings.HasSuffix(trimmed, "=") {
		return base64.StdEncoding.DecodeString(trimmed)
	}
	if raw, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return raw, nil
	}
	return base64.StdEncoding.DecodeString(trimmed)
}

func appendB64KeyLine(buf *bytes.Buffer, slot byte, secret []byte) {
	buf.WriteByte(slot)
	buf.WriteByte(':')
	encLen := base64.RawStdEncoding.EncodedLen(len(secret))
	tmp := make([]byte, encLen)
	base64.RawStdEncoding.Encode(tmp, secret)
	buf.Write(tmp)
	clear(tmp)
	buf.WriteByte('\n')
}

// GeneratePeerP2PKeySet generates fresh domain-separated MLKEM768-X25519, X25519, ML-DSA-44+Ed25519,
// and standalone Ed25519 keypairs and returns both the in-memory keyset and 0400 file encoding.
// Callers must clear() the returned raw byte slice when finished.
func GeneratePeerP2PKeySet(sourceLabel string) (*PeerP2PKeySet, []byte, error) {
	pqKEMPriv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate mlkem768-x25519 key: %w", err)
	}
	pqKEMRaw, err := pqKEMPriv.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("serialize mlkem768-x25519 key: %w", err)
	}
	defer clear(pqKEMRaw)

	ecKEMPriv, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("generate x25519 fallback key: %w", err)
	}
	ecKEMRaw, err := ecKEMPriv.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("serialize x25519 fallback key: %w", err)
	}
	defer clear(ecKEMRaw)

	var seeds [3][32]byte
	for i := range seeds {
		if _, err := io.ReadFull(rand.Reader, seeds[i][:]); err != nil {
			for j := range seeds {
				clear(seeds[j][:])
			}
			return nil, nil, fmt.Errorf("read CSPRNG for P2P signing seeds: %w", err)
		}
	}
	defer func() {
		for i := range seeds {
			clear(seeds[i][:])
		}
	}()

	var buf bytes.Buffer
	buf.Grow(256)
	buf.WriteString(P2PKeyFileMagic)
	buf.WriteByte('\n')
	appendB64KeyLine(&buf, '1', pqKEMRaw)
	appendB64KeyLine(&buf, '2', ecKEMRaw)
	appendB64KeyLine(&buf, '3', seeds[0][:])
	appendB64KeyLine(&buf, '4', seeds[1][:])
	appendB64KeyLine(&buf, '5', seeds[2][:])

	serialized := bytes.Clone(buf.Bytes())
	clear(buf.Bytes())

	ks, err := ParsePeerP2PKeySet(serialized, sourceLabel)
	if err != nil {
		clear(serialized)
		return nil, nil, err
	}
	return ks, serialized, nil
}

// ParsePeerP2PKeySet parses a KERR-P2P-V2 0400 keyfile payload into memory.
func ParsePeerP2PKeySet(raw []byte, sourceLabel string) (*PeerP2PKeySet, error) {
	lines := strings.Split(strings.TrimRight(string(bytes.TrimSpace(raw)), "\r\n"), "\n")
	if len(lines) < 6 || strings.TrimSpace(lines[0]) != P2PKeyFileMagic {
		return nil, fmt.Errorf("invalid P2P keyfile %s: missing %s header", sourceLabel, P2PKeyFileMagic)
	}

	slots := make(map[string][]byte, 5)
	defer func() {
		for _, v := range slots {
			clear(v)
		}
	}()

	for _, line := range lines[1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, fmt.Errorf("malformed line in P2P keyfile %s", sourceLabel)
		}
		dec, err := decodeB64Flexible(v)
		if err != nil {
			return nil, fmt.Errorf("decode slot %s in %s: %w", k, sourceLabel, err)
		}
		slots[strings.TrimSpace(k)] = dec
	}

	for _, req := range []string{"1", "2", "3", "4", "5"} {
		if len(slots[req]) == 0 {
			return nil, fmt.Errorf("missing key slot %s in %s", req, sourceLabel)
		}
	}
	if len(slots["3"]) != mldsa.PrivateKeySize || len(slots["4"]) != ed25519.SeedSize || len(slots["5"]) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid signing seed length in %s", sourceLabel)
	}

	pqKEMPriv, err := hpke.MLKEM768X25519().NewPrivateKey(slots["1"])
	if err != nil {
		return nil, fmt.Errorf("parse mlkem768-x25519 key (%s): %w", sourceLabel, err)
	}
	ecKEMPriv, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(slots["2"])
	if err != nil {
		return nil, fmt.Errorf("parse x25519 fallback key (%s): %w", sourceLabel, err)
	}

	compEdPriv := ed25519.NewKeyFromSeed(slots["4"])
	fallEdPriv := ed25519.NewKeyFromSeed(slots["5"])
	fallEdPub := fallEdPriv.Public().(ed25519.PublicKey)

	pub := PeerP2PPublicKeys{
		KEMHybridPubB64: base64.RawStdEncoding.EncodeToString(pqKEMPriv.PublicKey().Bytes()),
		KEMECPubB64:     base64.RawStdEncoding.EncodeToString(ecKEMPriv.PublicKey().Bytes()),
		SigECPubB64:     base64.RawStdEncoding.EncodeToString(fallEdPub),
	}

	mldsaPriv, mldsaErr := mldsa.NewPrivateKey(mldsa.MLDSA44(), slots["3"])
	if mldsaErr == nil && mldsaPriv != nil {
		compEdPub := compEdPriv.Public().(ed25519.PublicKey)
		compPub := make([]byte, 0, compositeSigPubSize)
		compPub = append(compPub, mldsaPriv.PublicKey().Bytes()...)
		compPub = append(compPub, compEdPub...)
		pub.SigHybridPubB64 = base64.RawStdEncoding.EncodeToString(compPub)
	}
	pub.KeyID = pub.ComputeKeyID()

	return &PeerP2PKeySet{
		Path:          sourceLabel,
		Public:        pub,
		kemHybridPriv: pqKEMPriv,
		kemECPriv:     ecKEMPriv,
		mldsaPriv:     mldsaPriv,
		compEdPriv:    compEdPriv,
		fallEdPriv:    fallEdPriv,
	}, nil
}

// LoadPeerP2PKeySet loads an existing 0400 P2P keyfile without following symlinks.
func LoadPeerP2PKeySet(path string) (*PeerP2PKeySet, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("P2P key path is empty")
	}
	raw, err := readRestrictedKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return ParsePeerP2PKeySet(raw, path)
}

// LoadOrCreatePeerP2PKeySet loads an existing 0400 P2P keyfile or atomically creates one.
func LoadOrCreatePeerP2PKeySet(path string) (*PeerP2PKeySet, error) {
	ks, err := LoadPeerP2PKeySet(path)
	if err == nil {
		return ks, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir P2P key dir %s: %w", dir, err)
	}
	genKS, serialized, err := GeneratePeerP2PKeySet(path)
	if err != nil {
		return nil, err
	}
	genKS.Wipe()
	defer clear(serialized)

	created, createErr := createRestrictedKeyFile(path, serialized)
	if createErr != nil {
		return nil, createErr
	}
	ks, err = LoadPeerP2PKeySet(path)
	if err != nil {
		return nil, err
	}
	ks.Created = created
	return ks, nil
}

// EnsurePeerP2PKeySet loads or generates `/etc/kerr.d/<client>.p2p.key` (`0400`).
func EnsurePeerP2PKeySet(cfg *Config, createIfMissing bool) (*PeerP2PKeySet, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	if createIfMissing {
		return LoadOrCreatePeerP2PKeySet(cfg.EffectiveP2PKeyPath())
	}
	return LoadPeerP2PKeySet(cfg.EffectiveP2PKeyPath())
}

func buildHPKEInfo(domainInfo, recipientClient, alg string) []byte {
	var b bytes.Buffer
	b.Grow(len(domainInfo) + len(recipientClient) + len(alg) + 4)
	b.WriteString(domainInfo)
	b.WriteByte(0)
	b.WriteString(strings.TrimSpace(recipientClient))
	b.WriteByte(0)
	b.WriteString(alg)
	return b.Bytes()
}

func escrowHPKEContext(client string, version int, seq uint64, trustMode string) string {
	return fmt.Sprintf("%sclient=%s/v=%d/seq=%d/mode=%s",
		kerrHPKEEscrowDomain, strings.TrimSpace(client), version, seq, NormalizePeerTrustMode(trustMode))
}

func rpcRestoreHPKEContext(originClient, destClient, archiveBase string) string {
	return fmt.Sprintf("%sorigin=%s/dest=%s/archive=%s",
		kerrHPKERPCDomain, strings.TrimSpace(originClient), strings.TrimSpace(destClient), strings.TrimSpace(archiveBase))
}

func rpcPoolKeyHPKEContext(senderClient, recipientClient string) string {
	return fmt.Sprintf("%ssender=%s/recipient=%s",
		kerrHPKEPoolKeyDomain, strings.TrimSpace(senderClient), strings.TrimSpace(recipientClient))
}

// SealForPeerPublicKeys encapsulates plaintext to pub, defaulting to OpenBSD-aligned MLKEM768-X25519
// and falling back to standalone DHKEM(X25519) only when pub advertises no hybrid KEM key.
func SealForPeerPublicKeys(
	pub PeerP2PPublicKeys,
	recipientClient string,
	domainInfo string,
	plaintext []byte,
	allowECFallback bool,
) (*EscrowRecipientStanza, error) {
	cleanRecip := strings.TrimSpace(recipientClient)
	if cleanRecip == "" {
		return nil, errors.New("recipient client is empty")
	}
	keyID := pub.KeyID
	if keyID == "" {
		keyID = pub.ComputeKeyID()
	}

	if pub.HasPQKEM() {
		rawPub, err := decodeB64Flexible(pub.KEMHybridPubB64)
		if err != nil {
			return nil, fmt.Errorf("decode %s mlkem768-x25519 public key: %w", cleanRecip, err)
		}
		pk, err := hpke.MLKEM768X25519().NewPublicKey(rawPub)
		if err != nil {
			return nil, fmt.Errorf("parse %s mlkem768-x25519 public key: %w", cleanRecip, err)
		}
		info := buildHPKEInfo(domainInfo, cleanRecip, KEMAlgPQHybrid)
		sealed, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
		if err != nil {
			return nil, fmt.Errorf("hpke seal (%s, %s): %w", cleanRecip, KEMAlgPQHybrid, err)
		}
		return &EscrowRecipientStanza{
			Recipient: cleanRecip,
			KeyID:     keyID,
			Alg:       KEMAlgPQHybrid,
			SealedB64: base64.RawStdEncoding.EncodeToString(sealed),
		}, nil
	}

	if pub.HasECKEM() {
		if !allowECFallback {
			return nil, fmt.Errorf("%s: %w", cleanRecip, ErrP2PECFallbackDisabled)
		}
		rawPub, err := decodeB64Flexible(pub.KEMECPubB64)
		if err != nil {
			return nil, fmt.Errorf("decode %s x25519 public key: %w", cleanRecip, err)
		}
		pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(rawPub)
		if err != nil {
			return nil, fmt.Errorf("parse %s x25519 public key: %w", cleanRecip, err)
		}
		info := buildHPKEInfo(domainInfo, cleanRecip, KEMAlgECFallback)
		sealed, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
		if err != nil {
			return nil, fmt.Errorf("hpke seal (%s, %s): %w", cleanRecip, KEMAlgECFallback, err)
		}
		return &EscrowRecipientStanza{
			Recipient: cleanRecip,
			KeyID:     keyID,
			Alg:       KEMAlgECFallback,
			SealedB64: base64.RawStdEncoding.EncodeToString(sealed),
		}, nil
	}

	return nil, fmt.Errorf("%s: %w", cleanRecip, ErrPeerNoKEMPublicKey)
}

// OpenWithLocalP2PKey decapsulates an EscrowRecipientStanza using the local host's 0400 P2P keyset.
func OpenWithLocalP2PKey(
	ks *PeerP2PKeySet,
	localClient string,
	domainInfo string,
	stanza EscrowRecipientStanza,
	allowECFallback bool,
) ([]byte, error) {
	if ks == nil {
		return nil, errors.New("local P2P keyset is nil")
	}
	cleanLocal := strings.TrimSpace(localClient)
	if stanza.Recipient != "" && cleanLocal != "" && stanza.Recipient != cleanLocal {
		return nil, fmt.Errorf("HPKE stanza recipient mismatch (stanza=%q local=%q)", stanza.Recipient, cleanLocal)
	}
	rawSealed, err := decodeB64Flexible(stanza.SealedB64)
	if err != nil {
		return nil, fmt.Errorf("decode HPKE ciphertext: %w", err)
	}

	switch strings.TrimSpace(stanza.Alg) {
	case KEMAlgPQHybrid:
		if ks.kemHybridPriv == nil {
			return nil, errors.New("local mlkem768-x25519 private key unavailable")
		}
		info := buildHPKEInfo(domainInfo, cleanLocal, KEMAlgPQHybrid)
		plain, err := hpke.Open(ks.kemHybridPriv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, rawSealed)
		if err != nil {
			return nil, fmt.Errorf("hpke open (%s): %w", KEMAlgPQHybrid, err)
		}
		return plain, nil

	case KEMAlgECFallback:
		if !allowECFallback {
			return nil, ErrP2PECFallbackDisabled
		}
		if ks.kemECPriv == nil {
			return nil, errors.New("local x25519 fallback private key unavailable")
		}
		info := buildHPKEInfo(domainInfo, cleanLocal, KEMAlgECFallback)
		plain, err := hpke.Open(ks.kemECPriv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, rawSealed)
		if err != nil {
			return nil, fmt.Errorf("hpke open (%s): %w", KEMAlgECFallback, err)
		}
		return plain, nil

	default:
		return nil, fmt.Errorf("unsupported HPKE KEM algorithm %q", stanza.Alg)
	}
}

func buildSigTranscript(prefix, domain string, msg []byte) []byte {
	out := make([]byte, 0, len(prefix)+len(domain)+1+len(msg))
	out = append(out, prefix...)
	out = append(out, domain...)
	out = append(out, 0)
	out = append(out, msg...)
	return out
}

// SignP2PPayload signs msg using composite ML-DSA-44 + Ed25519 by default,
// falling back to standalone Ed25519 only when forceECFallback is set or ML-DSA-44 is unavailable.
func SignP2PPayload(ks *PeerP2PKeySet, domain string, msg []byte, forceECFallback bool) (alg, sigB64, keyID string, err error) {
	if ks == nil {
		return "", "", "", errors.New("P2P keyset is nil")
	}
	keyID = ks.Public.KeyID
	if keyID == "" {
		keyID = ks.Public.ComputeKeyID()
	}

	if !forceECFallback && ks.mldsaPriv != nil && len(ks.compEdPriv) == ed25519.PrivateKeySize {
		transcript := buildSigTranscript(kerrHybridSigPrefix, domain, msg)
		pqSig, sErr := ks.mldsaPriv.Sign(rand.Reader, transcript, &mldsa.Options{Context: kerrMLDSAContext})
		if sErr == nil {
			edSig := ed25519.Sign(ks.compEdPriv, transcript)
			combined := make([]byte, 0, compositeSigSize)
			combined = append(combined, pqSig...)
			combined = append(combined, edSig...)
			return SigAlgPQHybrid, base64.RawStdEncoding.EncodeToString(combined), keyID, nil
		}
	}

	if len(ks.fallEdPriv) != ed25519.PrivateKeySize {
		return "", "", "", errors.New("P2P fallback ed25519 signing key unavailable")
	}
	transcript := buildSigTranscript(kerrECSigPrefix, domain, msg)
	edSig := ed25519.Sign(ks.fallEdPriv, transcript)
	return SigAlgECFallback, base64.RawStdEncoding.EncodeToString(edSig), keyID, nil
}

// VerifyP2PPayload verifies either a composite ML-DSA-44 + Ed25519 signature (requiring both halves to verify)
// or a standalone classical Ed25519 fallback signature against pub.
func VerifyP2PPayload(pub PeerP2PPublicKeys, alg, sigB64, domain string, msg []byte, allowECFallback bool) error {
	rawSig, err := decodeB64Flexible(sigB64)
	if err != nil {
		return fmt.Errorf("%w: decode signature: %v", ErrP2PSignatureInvalid, err)
	}

	switch strings.TrimSpace(alg) {
	case SigAlgPQHybrid:
		if !pub.HasPQSig() {
			return fmt.Errorf("%w: signer has no mldsa44-ed25519 public key", ErrP2PSignatureInvalid)
		}
		if len(rawSig) != compositeSigSize {
			return fmt.Errorf("%w: invalid composite signature size %d", ErrP2PSignatureInvalid, len(rawSig))
		}
		rawPub, err := decodeB64Flexible(pub.SigHybridPubB64)
		if err != nil || len(rawPub) != compositeSigPubSize {
			return fmt.Errorf("%w: invalid composite public key", ErrP2PSignatureInvalid)
		}
		mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), rawPub[:mldsa.MLDSA44PublicKeySize])
		if err != nil {
			return fmt.Errorf("%w: parse mldsa44 key: %v", ErrP2PSignatureInvalid, err)
		}
		edPub := ed25519.PublicKey(rawPub[mldsa.MLDSA44PublicKeySize:])
		transcript := buildSigTranscript(kerrHybridSigPrefix, domain, msg)
		if err := mldsa.Verify(mldsaPub, transcript, rawSig[:mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: kerrMLDSAContext}); err != nil {
			return fmt.Errorf("%w: mldsa44 verification failed: %v", ErrP2PSignatureInvalid, err)
		}
		if !ed25519.Verify(edPub, transcript, rawSig[mldsa.MLDSA44SignatureSize:]) {
			return fmt.Errorf("%w: composite ed25519 verification failed", ErrP2PSignatureInvalid)
		}
		return nil

	case SigAlgECFallback:
		if !allowECFallback {
			return ErrP2PECFallbackDisabled
		}
		if !pub.HasECSig() {
			return fmt.Errorf("%w: signer has no ed25519 fallback public key", ErrP2PSignatureInvalid)
		}
		if len(rawSig) != ed25519.SignatureSize {
			return fmt.Errorf("%w: invalid ed25519 signature size %d", ErrP2PSignatureInvalid, len(rawSig))
		}
		rawPub, err := decodeB64Flexible(pub.SigECPubB64)
		if err != nil || len(rawPub) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: invalid ed25519 public key", ErrP2PSignatureInvalid)
		}
		transcript := buildSigTranscript(kerrECSigPrefix, domain, msg)
		if !ed25519.Verify(ed25519.PublicKey(rawPub), transcript, rawSig) {
			return fmt.Errorf("%w: ed25519 verification failed", ErrP2PSignatureInvalid)
		}
		return nil

	default:
		return fmt.Errorf("%w: unsupported signature algorithm %q", ErrP2PSignatureInvalid, alg)
	}
}

// SealForeignCredsForPeer wraps foreign origin restore credentials under destClient's P2P KEM public key.
func SealForeignCredsForPeer(
	pub PeerP2PPublicKeys,
	destClient string,
	archiveBase string,
	creds ForeignCredsPayload,
	allowECFallback bool,
) (*EscrowRecipientStanza, error) {
	plain, err := json.Marshal(creds)
	if err != nil {
		return nil, fmt.Errorf("marshal foreign restore credentials: %w", err)
	}
	defer clear(plain)
	return SealForPeerPublicKeys(pub, destClient, rpcRestoreHPKEContext(creds.OriginClient, destClient, archiveBase), plain, allowECFallback)
}

// OpenForeignCredsWithLocal decapsulates HPKE-wrapped foreign origin restore credentials inside --peer-priv.
func OpenForeignCredsWithLocal(
	ks *PeerP2PKeySet,
	localClient string,
	originClient string,
	archiveBase string,
	stanza EscrowRecipientStanza,
	allowECFallback bool,
) (*ForeignCredsPayload, error) {
	plain, err := OpenWithLocalP2PKey(ks, localClient, rpcRestoreHPKEContext(originClient, localClient, archiveBase), stanza, allowECFallback)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var out ForeignCredsPayload
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("unmarshal HPKE foreign restore credentials: %w", err)
	}
	return &out, nil
}

// SealPoolKeyForPeer wraps a legacy V1 128-hex pool.key under recipientClient's P2P KEM public key.
func SealPoolKeyForPeer(
	pub PeerP2PPublicKeys,
	senderClient string,
	recipientClient string,
	poolKeyHex string,
	allowECFallback bool,
) (*EscrowRecipientStanza, error) {
	raw := []byte(strings.TrimSpace(poolKeyHex))
	defer clear(raw)
	return SealForPeerPublicKeys(pub, recipientClient, rpcPoolKeyHPKEContext(senderClient, recipientClient), raw, allowECFallback)
}

// OpenPoolKeyWithLocal decapsulates an HPKE-wrapped legacy V1 pool.key.
func OpenPoolKeyWithLocal(
	ks *PeerP2PKeySet,
	senderClient string,
	localClient string,
	stanza EscrowRecipientStanza,
	allowECFallback bool,
) (string, error) {
	plain, err := OpenWithLocalP2PKey(ks, localClient, rpcPoolKeyHPKEContext(senderClient, localClient), stanza, allowECFallback)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return strings.TrimSpace(string(plain)), nil
}

// SelfTestPQCrypto runs an in-memory round-trip and tamper-rejection test of MLKEM768-X25519,
// DHKEM(X25519) fallback, composite ML-DSA-44 + Ed25519, and standalone Ed25519 fallback.
func SelfTestPQCrypto() (string, error) {
	ks, rawFile, err := GeneratePeerP2PKeySet("memory:selftest")
	if err != nil {
		return "", err
	}
	defer clear(rawFile)
	defer ks.Wipe()

	if err := ks.Public.Validate(); err != nil {
		return "", fmt.Errorf("P2P public key validation: %w", err)
	}
	probe := []byte("kerr-pq-hybrid-escrow-selftest")

	// 1. Default PQ-hybrid HPKE (MLKEM768-X25519).
	pqStanza, err := SealForPeerPublicKeys(ks.Public, "selftest", "selftest/kem", probe, true)
	if err != nil {
		return "", err
	}
	if pqStanza.Alg != KEMAlgPQHybrid {
		return "", fmt.Errorf("expected default KEM %s, got %s", KEMAlgPQHybrid, pqStanza.Alg)
	}
	pqOut, err := OpenWithLocalP2PKey(ks, "selftest", "selftest/kem", *pqStanza, true)
	if err != nil || !bytes.Equal(pqOut, probe) {
		return "", fmt.Errorf("mlkem768-x25519 open failed: %w", err)
	}

	// 2. Classical EC fallback HPKE (DHKEM-X25519).
	ecPub := ks.Public.ECOnlyFallbackKeys()
	ecStanza, err := SealForPeerPublicKeys(ecPub, "selftest", "selftest/kem", probe, true)
	if err != nil {
		return "", err
	}
	if ecStanza.Alg != KEMAlgECFallback {
		return "", fmt.Errorf("expected fallback KEM %s, got %s", KEMAlgECFallback, ecStanza.Alg)
	}
	ecOut, err := OpenWithLocalP2PKey(ks, "selftest", "selftest/kem", *ecStanza, true)
	if err != nil || !bytes.Equal(ecOut, probe) {
		return "", fmt.Errorf("x25519 fallback open failed: %w", err)
	}

	// 3. Composite signature (ML-DSA-44 + Ed25519) + dual-half tamper rejection.
	sigAlg, sigB64, _, err := SignP2PPayload(ks, "selftest/sig", probe, false)
	if err != nil {
		return "", err
	}
	if sigAlg != SigAlgPQHybrid {
		return "", fmt.Errorf("expected composite signature %s, got %s", SigAlgPQHybrid, sigAlg)
	}
	if err := VerifyP2PPayload(ks.Public, sigAlg, sigB64, "selftest/sig", probe, true); err != nil {
		return "", err
	}
	rawSig, _ := decodeB64Flexible(sigB64)
	for _, flipIdx := range []int{0, len(rawSig) - 1} {
		tampered := bytes.Clone(rawSig)
		tampered[flipIdx] ^= 0x01
		if VerifyP2PPayload(ks.Public, sigAlg, base64.RawStdEncoding.EncodeToString(tampered), "selftest/sig", probe, true) == nil {
			return "", errors.New("composite signature failed to reject single-component tamper")
		}
	}

	// 4. Standalone Ed25519 fallback signature.
	ecSigAlg, ecSigB64, _, err := SignP2PPayload(ks, "selftest/sig", probe, true)
	if err != nil || ecSigAlg != SigAlgECFallback {
		return "", fmt.Errorf("ed25519 fallback sign failed (%s): %w", ecSigAlg, err)
	}
	if err := VerifyP2PPayload(ecPub, ecSigAlg, ecSigB64, "selftest/sig", probe, true); err != nil {
		return "", fmt.Errorf("ed25519 fallback verify failed: %w", err)
	}

	return "MLKEM768-X25519 + ML-DSA-44/Ed25519 (fallback: X25519 + Ed25519)", nil
}
