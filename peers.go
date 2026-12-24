//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PeerRegistryVersion   = 2
	EscrowFormatVersionV1 = 1
	EscrowFormatVersion   = 2

	StreamUnknown          = "unknown"
	StreamPAX              = "pax"
	StreamLinuxXFSDump     = "linux-xfsdump"
	StreamLinuxExtDump     = "linux-ext-dump"
	StreamOpenBSDFFSDump   = "openbsd-ffs-dump"
	StreamFreeBSDUFSDump   = "freebsd-ufs-dump"
	StreamNetBSDFFSDump    = "netbsd-ffs-dump"
	StreamDragonFlyUFSDump = "dragonfly-ufs-dump"

	StaleLeaseMaxAge        = 72 * time.Hour
	DefaultPeerSyncInterval = 6 * time.Hour
)

// peerCronSyncFn is wired by peer_rpc.go so `kerr -J` runs background registry/escrow gossip.
var peerCronSyncFn func(ctx context.Context, eng *Engine)

var peerRegMu sync.Mutex

// HostCapabilities describes an OS node's runtime archive extractors, cipher dialect, SSH PQ capabilities, and privilege helpers.
type HostCapabilities struct {
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Platform        string `json:"platform"`
	DistroID        string `json:"distro_id,omitempty"`
	DistroPretty    string `json:"distro_pretty,omitempty"`
	SSLProvider     string `json:"ssl_provider,omitempty"`
	CipherFlag      string `json:"cipher_flag,omitempty"`
	SSHPreferredKex string `json:"ssh_preferred_kex,omitempty"`
	HasSSHPQKey     bool   `json:"has_ssh_pq_key,omitempty"`
	HasBSDRestore   bool   `json:"has_bsd_restore,omitempty"`
	HasLinuxRestore bool   `json:"has_linux_restore,omitempty"`
	HasXFSRestore   bool   `json:"has_xfsrestore,omitempty"`
	HasBSDTar       bool   `json:"has_bsdtar,omitempty"`
	HasGNUTar       bool   `json:"has_gtar,omitempty"`
	HasBuiltinPAX   bool   `json:"has_builtin_pax,omitempty"`
	HasSSH          bool   `json:"has_ssh,omitempty"`
	HasDoas         bool   `json:"has_doas,omitempty"`
	HasSudo         bool   `json:"has_sudo,omitempty"`
	HasPFExec       bool   `json:"has_pfexec,omitempty"`
}

// Summary renders a compact extractor inventory string for TUI and CLI inspection.
func (c HostCapabilities) Summary() string {
	var tools []string
	if c.HasBSDRestore {
		tools = append(tools, "bsd-restore")
	}
	if c.HasLinuxRestore {
		tools = append(tools, "ext-restore")
	}
	if c.HasXFSRestore {
		tools = append(tools, "xfsrestore")
	}
	if c.HasBSDTar {
		tools = append(tools, "bsdtar")
	}
	if c.HasGNUTar {
		tools = append(tools, "gtar")
	}
	if c.HasBuiltinPAX {
		tools = append(tools, "builtin-pax")
	}
	if len(tools) == 0 {
		return "none"
	}
	return strings.Join(tools, ",")
}

// PeerMountInfo records a peer's dump-capable filesystem mount and its archive stream format.
type PeerMountInfo struct {
	MountPoint   string `json:"mount_point"`
	MountSlug    string `json:"mount_slug"`
	FSType       string `json:"fs_type"`
	StreamFamily string `json:"stream_family"`
}

// PeerRecord stores cleartext operational metadata and P2P public keys for a node in peers.json (never raw secret keys or target passwords).
type PeerRecord struct {
	Client              string            `json:"client"`
	Host                string            `json:"host,omitempty"`
	Port                int               `json:"port,omitempty"`
	User                string            `json:"user,omitempty"`
	SSHKey              string            `json:"ssh_key,omitempty"`
	KerrBin             string            `json:"kerr_bin,omitempty"`
	Generation          uint64            `json:"generation"`
	TrustMode           string            `json:"trust_mode"`
	PeerAccess          string            `json:"peer_access"`
	PeerRestoreRoot     string            `json:"peer_restore_root,omitempty"`
	EscrowTargetSecrets bool              `json:"escrow_target_secrets"`
	KeyFingerprint      string            `json:"key_fingerprint,omitempty"`
	P2PPublic           PeerP2PPublicKeys `json:"p2p_public,omitempty"`
	EscrowSeq           uint64            `json:"escrow_seq,omitempty"`
	EscrowKEM           string            `json:"escrow_kem,omitempty"`
	EscrowSigAlg        string            `json:"escrow_sig_alg,omitempty"`
	PassphraseID        string            `json:"passphrase_id,omitempty"`
	HasEscrow           bool              `json:"has_escrow"`
	Capabilities        HostCapabilities  `json:"capabilities"`
	Mounts              []PeerMountInfo   `json:"mounts,omitempty"`
	Targets             []TargetConfig    `json:"targets,omitempty"` // Always sanitized
	LastSeen            time.Time         `json:"last_seen,omitempty"`
	LastSyncErr         string            `json:"last_sync_err,omitempty"`
	Online              bool              `json:"online,omitempty"`
}

// CryptoPostureBadge summarizes the peer's P2P PQ-hybrid vs classical EC fallback posture.
func (p PeerRecord) CryptoPostureBadge() string {
	switch p.EscrowKEM {
	case EscrowKEMModeMixedFallback:
		return "PQ+EC-MIX"
	case EscrowKEMModeECFallback:
		return "EC-FALLBACK"
	case EscrowKEMModeLegacyPoolKey:
		return "V1-POOLKEY"
	}
	return p.P2PPublic.ShortBadge()
}

// Clone returns a deep copy of PeerRecord with sanitized target descriptors.
func (p PeerRecord) Clone() PeerRecord {
	cp := p
	if cp.P2PPublic.HasAny() && cp.P2PPublic.KeyID == "" {
		cp.P2PPublic.KeyID = cp.P2PPublic.ComputeKeyID()
	}
	if len(p.Mounts) > 0 {
		cp.Mounts = append([]PeerMountInfo(nil), p.Mounts...)
	}
	if len(p.Targets) > 0 {
		cp.Targets = make([]TargetConfig, len(p.Targets))
		for i := range p.Targets {
			cp.Targets[i] = p.Targets[i].SanitizedCopy()
		}
	}
	return cp
}

// EffectivePort returns the peer's SSH port (default 22).
func (p PeerRecord) EffectivePort() int {
	if p.Port > 0 {
		return p.Port
	}
	return 22
}

// EffectiveUser returns the configured SSH transport user (default `_kerr` on POSIX, empty on Plan 9).
func (p PeerRecord) EffectiveUser() string {
	if u := strings.TrimSpace(p.User); u != "" {
		return u
	}
	if p.Capabilities.OS == "plan9" {
		return ""
	}
	return "_kerr"
}

// EffectiveKerrBin returns the remote kerr executable path or command name.
func (p PeerRecord) EffectiveKerrBin() string {
	if b := strings.TrimSpace(p.KerrBin); b != "" {
		return b
	}
	return "kerr"
}

// EndpointDisplay formats `user@host[:port]` for TUI/CLI tables.
func (p PeerRecord) EndpointDisplay() string {
	if strings.TrimSpace(p.Host) == "" {
		return "(outbound-only)"
	}
	h := p.Host
	if port := p.EffectivePort(); port != 22 {
		h = net.JoinHostPort(h, strconv.Itoa(port))
	}
	if u := strings.TrimSpace(p.User); u != "" {
		return u + "@" + h
	}
	return h
}

// PeerRegistry persists the distributed peer table and passphrase epoch metadata in `peers.json`.
type PeerRegistry struct {
	Version        int                   `json:"version"`
	UpdatedAt      time.Time             `json:"updated_at"`
	SelfClient     string                `json:"self_client,omitempty"`
	PassphraseSalt string                `json:"passphrase_salt,omitempty"`
	PassphraseID   string                `json:"passphrase_id,omitempty"`
	PassphraseSeq  uint64                `json:"passphrase_seq,omitempty"`
	Peers          map[string]PeerRecord `json:"peers"`
}

// EscrowSecretPayload is the inner confidential JSON sealed inside `{client}.escrow`.
type EscrowSecretPayload struct {
	Client       string         `json:"client"`
	MasterKeyHex string         `json:"master_key_hex"`
	KeyFP        string         `json:"key_fp"`
	Targets      []TargetConfig `json:"targets,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

// Wipe zeroes sensitive strings inside EscrowSecretPayload best-effort.
func (p *EscrowSecretPayload) Wipe() {
	if p == nil {
		return
	}
	p.MasterKeyHex = ""
	for i := range p.Targets {
		p.Targets[i].SecretAccessKey = ""
		p.Targets[i].Password = ""
	}
}

// EscrowEnvelope is the authenticated ciphertext artifact stored at `<db_dir>/peers/<client>.escrow`.
// Version 2 defaults to per-recipient MLKEM768-X25519 HPKE wrapping (with X25519 fallback for EC-only peers)
// in "unlocked" mode, PBKDF2-HMAC-SHA256 in "sealed" mode, and composite ML-DSA-44 + Ed25519 signatures
// (with Ed25519 fallback) across both modes, while remaining backwards-compatible with Version 1 envelopes.
type EscrowEnvelope struct {
	Version        int                     `json:"version"`
	Client         string                  `json:"client"`
	TrustMode      string                  `json:"trust_mode"` // "sealed" | "unlocked"
	EscrowSeq      uint64                  `json:"escrow_seq"`
	KEMMode        string                  `json:"kem_mode,omitempty"`
	Recipients     []EscrowRecipientStanza `json:"recipients,omitempty"`
	PassphraseSalt string                  `json:"passphrase_salt,omitempty"`
	PassphraseID   string                  `json:"passphrase_id,omitempty"`
	PoolKeyFP      string                  `json:"pool_key_fp,omitempty"`
	HasTargetCreds bool                    `json:"has_target_creds"`
	SigAlg         string                  `json:"sig_alg,omitempty"`
	SignerClient   string                  `json:"signer_client,omitempty"`
	SignerKeyID    string                  `json:"signer_key_id,omitempty"`
	SignatureB64   string                  `json:"signature_b64,omitempty"`
	UpdatedAt      time.Time               `json:"updated_at"`
	CipherHex      string                  `json:"cipher_hex"`
	HMACRecord     string                  `json:"hmac_record"`
}

// UnsealedPeerSession holds an unsealed foreign peer's master key and target configs in controller RAM only.
type UnsealedPeerSession struct {
	Client    string
	Key       *KeyMaterial
	Targets   []TargetConfig
	UnsealAt  time.Time
	TrustMode string
}

// Wipe clears sensitive key material in controller RAM.
func (u *UnsealedPeerSession) Wipe() {
	if u == nil {
		return
	}
	if u.Key != nil {
		u.Key.Wipe()
		u.Key = nil
	}
	for i := range u.Targets {
		u.Targets[i].SecretAccessKey = ""
		u.Targets[i].Password = ""
	}
	u.Targets = nil
}

// ForeignJobLease wraps foreign origin secrets under Destination D's local 0400 key for cron (`kerr -J`) Glacier thaws.
type ForeignJobLease struct {
	JobID        string         `json:"job_id"`
	OriginClient string         `json:"origin_client"`
	MasterKeyHex string         `json:"master_key_hex"`
	Targets      []TargetConfig `json:"targets,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

func validatePeerClientName(client string) (string, error) {
	c := strings.TrimSpace(client)
	if c == "" {
		return "", errors.New("peer client identifier is empty")
	}
	if c == "." || c == ".." || strings.ContainsAny(c, "/\\\x00 \t\r\n") {
		return "", fmt.Errorf("invalid peer client identifier %q", client)
	}
	return c, nil
}

// ParsePeerEndpointSpec parses `[user@]host[:port]` for `--peer-add` and TUI enrollment.
func ParsePeerEndpointSpec(spec string) (user, host string, port int, err error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", "", 0, errors.New("peer endpoint is empty (expected [user@]host[:port])")
	}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		user = strings.TrimSpace(s[:at])
		s = strings.TrimSpace(s[at+1:])
		if err := validateSafeSSHToken("user", user); err != nil {
			return "", "", 0, err
		}
	}
	port = 22
	if h, pStr, splitErr := net.SplitHostPort(s); splitErr == nil {
		pNum, pErr := strconv.Atoi(pStr)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return "", "", 0, fmt.Errorf("invalid SSH port %q", pStr)
		}
		host = strings.TrimSpace(h)
		port = pNum
	} else {
		host = strings.TrimSpace(s)
	}
	if host == "" {
		return "", "", 0, errors.New("peer host is empty")
	}
	if err := validateSafeSSHToken("host", host); err != nil {
		return "", "", 0, err
	}
	if user == "" && runtime.GOOS != "plan9" {
		user = "_kerr"
	}
	return user, host, port, nil
}

// StreamFamilyForMount maps `(goos, fsType)` to the canonical archive stream family produced by Kerr.
func StreamFamilyForMount(goos, fsType string) string {
	osName := strings.ToLower(strings.TrimSpace(goos))
	fs := strings.ToLower(strings.TrimSpace(fsType))
	switch fs {
	case "zfs", "btrfs", "hammer2", "gefs":
		return StreamPAX
	case "vfat", "nilfs2", "ceph", "fuse.ceph-fuse":
		if osName == "linux" {
			return StreamPAX
		}
	case "xfs":
		if osName == "linux" {
			return StreamLinuxXFSDump
		}
	case "ext2", "ext3", "ext4":
		if osName == "linux" {
			return StreamLinuxExtDump
		}
	case "ffs":
		switch osName {
		case "openbsd":
			return StreamOpenBSDFFSDump
		case "netbsd":
			return StreamNetBSDFFSDump
		}
	case "ufs":
		switch osName {
		case "freebsd":
			return StreamFreeBSDUFSDump
		case "dragonfly":
			return StreamDragonFlyUFSDump
		}
	}
	return StreamUnknown
}

// InferSnapshotStreamFamily determines the archive stream format of snap using origin peer mount metadata.
func InferSnapshotStreamFamily(snap SnapshotRecord, origin *PeerRecord) string {
	if origin != nil {
		for _, m := range origin.Mounts {
			if m.StreamFamily == "" || m.StreamFamily == StreamUnknown {
				continue
			}
			if m.MountSlug == snap.Meta.MountSlug || m.MountPoint == snap.Meta.MountGuess {
				return m.StreamFamily
			}
		}
		switch origin.Capabilities.OS {
		case "plan9", "illumos":
			return StreamPAX
		case "openbsd":
			return StreamOpenBSDFFSDump
		}
	}
	return StreamUnknown
}

func detectOSDistro() (id, pretty string) {
	if runtime.GOOS == "linux" || runtime.GOOS == "illumos" {
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			var idLike string
			sc := bufio.NewScanner(bytes.NewReader(raw))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				val := strings.Trim(strings.TrimSpace(v), `"'`)
				switch k {
				case "ID":
					id = strings.ToLower(val)
				case "ID_LIKE":
					idLike = strings.ToLower(val)
				case "PRETTY_NAME":
					pretty = val
				}
			}
			if id == "" && idLike != "" {
				fields := strings.Fields(idLike)
				if len(fields) > 0 {
					id = fields[0]
				}
			}
		}
	}
	if runtime.GOOS == "illumos" && id == "" {
		if raw, err := os.ReadFile("/etc/release"); err == nil {
			first := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
			pretty = first
			low := strings.ToLower(first)
			switch {
			case strings.Contains(low, "omnios"):
				id = "omnios"
			case strings.Contains(low, "openindiana"):
				id = "openindiana"
			case strings.Contains(low, "smartos"):
				id = "smartos"
			default:
				id = "illumos"
			}
		}
	}
	if id == "" {
		id = runtime.GOOS
	}
	if pretty == "" {
		pretty = PlatformName
	}
	return id, pretty
}

func findExecutableInDirs(names []string, dirs []string) (string, bool) {
	for _, name := range names {
		for _, dir := range dirs {
			if dir == "" {
				continue
			}
			cand := filepath.Join(dir, name)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
				return cand, true
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}

func probeTarFlavour(bin string) (isBSD, isGNU bool) {
	if bin == "" || runtime.GOOS == "plan9" {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	if err != nil {
		return false, false
	}
	s := string(out)
	if strings.Contains(s, "bsdtar") || strings.Contains(s, "libarchive") {
		return true, false
	}
	if strings.Contains(s, "GNU tar") {
		return false, true
	}
	return false, false
}

// ProbeLocalCapabilities inspects the running host's OS/distro, SSL runtime, SSH PQ support, extractors, escalators, and mounts.
func ProbeLocalCapabilities(cfg *Config) (HostCapabilities, []PeerMountInfo) {
	distroID, distroPretty := detectOSDistro()
	caps := HostCapabilities{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Platform:      PlatformName,
		DistroID:      distroID,
		DistroPretty:  distroPretty,
		HasBuiltinPAX: runtime.GOOS == "openbsd" || runtime.GOOS == "plan9" || runtime.GOOS == "linux",
	}
	if rt, err := ResolveSSLRuntime(cfg); err == nil && rt != nil {
		caps.SSLProvider = rt.Provider
		caps.CipherFlag = rt.CipherFlag
	}
	if _, err := resolvePlatformSSHBinary(); err == nil {
		caps.HasSSH = true
		caps.SSHPreferredKex = localSSHPreferredKexSummary()
		caps.HasSSHPQKey = localSSHSupportsPQHybridKey()
	}

	if runtime.GOOS != "plan9" {
		stdDirs := []string{
			"/opt/kerr/bin", "/sbin", "/bin", "/usr/sbin", "/usr/bin",
			"/usr/gnu/bin", "/opt/ooce/bin", "/opt/local/sbin", "/opt/local/bin",
			"/usr/pkg/sbin", "/usr/pkg/bin", "/usr/local/sbin", "/usr/local/bin",
		}
		switch runtime.GOOS {
		case "openbsd", "freebsd", "netbsd", "dragonfly":
			if st, err := os.Stat("/sbin/restore"); err == nil && !st.IsDir() && (st.Mode()&0111) != 0 {
				caps.HasBSDRestore = true
			}
		case "linux":
			_, caps.HasLinuxRestore = findExecutableInDirs([]string{"restore"}, stdDirs)
			_, caps.HasXFSRestore = findExecutableInDirs([]string{"xfsrestore"}, stdDirs)
		}

		seenTar := make(map[string]bool)
		for _, name := range []string{"bsdtar", "gtar", "tar"} {
			if p, ok := findExecutableInDirs([]string{name}, stdDirs); ok && !seenTar[p] {
				seenTar[p] = true
				bsd, gnu := probeTarFlavour(p)
				if bsd {
					caps.HasBSDTar = true
				}
				if gnu {
					caps.HasGNUTar = true
				}
			}
		}
		_, caps.HasDoas = findExecutableInDirs([]string{"doas"}, []string{"/usr/bin", "/usr/local/bin"})
		_, caps.HasSudo = findExecutableInDirs([]string{"sudo"}, []string{"/usr/bin", "/usr/local/bin", "/usr/pkg/bin", "/opt/ooce/bin", "/opt/local/bin"})
		_, caps.HasPFExec = findExecutableInDirs([]string{"pfexec"}, []string{"/usr/bin"})
	}

	var peerMounts []PeerMountInfo
	if mounts, err := ListMounts(); err == nil {
		for _, m := range mounts {
			sf := StreamFamilyForMount(runtime.GOOS, m.FSType)
			if sf == StreamUnknown {
				continue
			}
			cleanMP := filepath.Clean(m.MountPoint)
			peerMounts = append(peerMounts, PeerMountInfo{
				MountPoint:   cleanMP,
				MountSlug:    strings.ReplaceAll(cleanMP, "/", "_"),
				FSType:       m.FSType,
				StreamFamily: sf,
			})
		}
	}
	return caps, peerMounts
}

// ============================================================================
// RESTORE DESTINATION COMPATIBILITY GROUPING & PACKAGE HINTS
// ============================================================================

// CompatGroup orders Restore Destination candidates into deterministic compatibility tiers.
type CompatGroup int

const (
	CompatGroupOrigin CompatGroup = iota
	CompatGroupReadyNative
	CompatGroupReadyCrossPAX
	CompatGroupNeedsPackage
	CompatGroupUnsupported
)

// Label returns the section heading displayed in the TUI Destination Picker.
func (g CompatGroup) Label() string {
	switch g {
	case CompatGroupOrigin:
		return "ORIGIN HOST"
	case CompatGroupReadyNative:
		return "READY — NATIVE"
	case CompatGroupReadyCrossPAX:
		return "READY — CROSS-OS PAX"
	case CompatGroupNeedsPackage:
		return "NEEDS PACKAGE"
	default:
		return "UNSUPPORTED OS / BLOCKED"
	}
}

// RestoreDestCandidate describes whether a pool peer can extract a specific snapshot and what packages are needed.
type RestoreDestCandidate struct {
	Client       string
	IsSelf       bool
	IsOrigin     bool
	Online       bool
	OS           string
	Arch         string
	Distro       string
	PeerAccess   string
	SandboxRoot  string
	Group        CompatGroup
	Badge        string
	Selectable   bool
	ForceNewPath bool
	PackageHint  string
	Note         string
}

func packageHintLinux(distroID, pkgName, binName string) string {
	switch strings.ToLower(strings.TrimSpace(distroID)) {
	case "debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian":
		return "apt install " + pkgName
	case "fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn":
		return "dnf install " + pkgName
	case "arch", "manjaro", "endeavouros":
		return "pacman -S " + pkgName
	case "alpine":
		return "apk add " + pkgName
	case "opensuse", "opensuse-leap", "opensuse-tumbleweed", "suse", "sles":
		return "zypper install " + pkgName
	case "void":
		return "xbps-install -S " + pkgName
	case "gentoo":
		if pkgName == "xfsdump" {
			return "emerge sys-fs/xfsdump"
		}
		if pkgName == "dump" {
			return "emerge sys-fs/dump"
		}
		return "emerge app-arch/" + pkgName
	default:
		return fmt.Sprintf("install package '%s' (provides %s)", pkgName, binName)
	}
}

func packageHintPAX(caps HostCapabilities) string {
	switch caps.OS {
	case "linux":
		return packageHintLinux(caps.DistroID, "tar", "GNU tar")
	case "illumos":
		switch caps.DistroID {
		case "smartos":
			return "pkgin install libarchive"
		case "omnios":
			return "pfexec pkg install ooce/archiver/libarchive"
		default:
			return "pfexec pkg install archiver/libarchive"
		}
	case "freebsd":
		return "pkg install libarchive (or restore base /usr/bin/bsdtar)"
	case "netbsd":
		return "pkgin install bsdtar (or restore base /bin/tar)"
	case "dragonfly":
		return "pkg install libarchive (or restore base /usr/bin/bsdtar)"
	default:
		return "install bsdtar or GNU tar"
	}
}

func checkStreamExtractorSupport(caps HostCapabilities, streamFamily, originOS string) (nativeOK, crossPAXOK, needsPkg bool, pkgHint, reason string) {
	checkPAX := func() (bool, bool, string) {
		switch caps.OS {
		case "openbsd", "plan9":
			if caps.HasBuiltinPAX || caps.HasBSDTar || caps.HasGNUTar {
				return true, false, ""
			}
		case "freebsd", "netbsd", "dragonfly":
			if caps.HasBSDTar {
				return true, false, ""
			}
		case "illumos":
			if caps.HasBSDTar || caps.HasGNUTar {
				return true, false, ""
			}
		case "linux":
			if caps.HasGNUTar || caps.HasBuiltinPAX {
				return true, false, ""
			}
		}
		return false, true, packageHintPAX(caps)
	}

	switch streamFamily {
	case StreamPAX:
		ok, miss, hint := checkPAX()
		if miss {
			return false, false, true, hint, "Missing PAX tar extractor"
		}
		if !ok {
			return false, false, false, "", "PAX extractor unavailable"
		}
		if originOS == "" || caps.OS == originOS {
			return true, false, false, "", "Native PAX archive support"
		}
		return false, true, false, "", "Cross-OS PAX extract (NEW_PATH; origin chflags/ACLs/Wstat map to local modes)"

	case StreamLinuxXFSDump:
		if caps.OS != "linux" {
			return false, false, false, "", "Requires Linux host with xfsrestore(8)"
		}
		if !caps.HasXFSRestore {
			h := packageHintLinux(caps.DistroID, "xfsdump", "xfsrestore")
			return false, false, true, h, "Missing xfsrestore(8)"
		}
		return true, false, false, "", "Linux xfsrestore -F -J (extracts onto any Linux directory)"

	case StreamLinuxExtDump:
		if caps.OS != "linux" {
			return false, false, false, "", "Requires Linux host with e2fs restore(8)"
		}
		if !caps.HasLinuxRestore {
			h := packageHintLinux(caps.DistroID, "dump", "restore")
			return false, false, true, h, "Missing Linux restore(8)"
		}
		return true, false, false, "", "Linux ext2/3/4 restore(8)"

	case StreamOpenBSDFFSDump, StreamFreeBSDUFSDump, StreamNetBSDFFSDump, StreamDragonFlyUFSDump:
		wantOS := map[string]string{
			StreamOpenBSDFFSDump:   "openbsd",
			StreamFreeBSDUFSDump:   "freebsd",
			StreamNetBSDFFSDump:    "netbsd",
			StreamDragonFlyUFSDump: "dragonfly",
		}[streamFamily]
		if caps.OS != wantOS {
			return false, false, false, "", fmt.Sprintf("Requires %s /sbin/restore (BSD FFS/UFS dump headers are OS-specific)", wantOS)
		}
		if !caps.HasBSDRestore {
			return false, false, true, fmt.Sprintf("restore base %s /sbin/restore", wantOS), "Missing /sbin/restore"
		}
		return true, false, false, "", fmt.Sprintf("Native %s /sbin/restore", wantOS)

	default:
		if originOS != "" && caps.OS != originOS {
			ok, miss, hint := checkPAX()
			if miss {
				return false, false, true, hint, "Missing PAX tar extractor"
			}
			if ok {
				return false, true, false, "", fmt.Sprintf("Supports PAX streams (NEW_PATH); native dump requires %s", originOS)
			}
			return false, false, false, "", fmt.Sprintf("Requires %s host", originOS)
		}
		return true, false, false, "", "Auto-detects stream header on restore"
	}
}

func evaluateSingleDestCandidate(
	peer PeerRecord,
	isSelf bool,
	originClient string,
	originOS string,
	streamFamily string,
) RestoreDestCandidate {
	isOrigin := peer.Client == originClient
	online := isSelf || peer.Online
	access := NormalizePeerAccess(peer.PeerAccess)
	sandboxRoot := peer.PeerRestoreRoot
	if sandboxRoot == "" {
		if peer.Capabilities.OS == "plan9" {
			sandboxRoot = "/cfg/kerr/db/restores"
		} else {
			sandboxRoot = "/var/db/kerr/restores"
		}
	}

	cand := RestoreDestCandidate{
		Client:       peer.Client,
		IsSelf:       isSelf,
		IsOrigin:     isOrigin,
		Online:       online,
		OS:           peer.Capabilities.OS,
		Arch:         peer.Capabilities.Arch,
		Distro:       peer.Capabilities.DistroID,
		PeerAccess:   access,
		SandboxRoot:  sandboxRoot,
		ForceNewPath: !isOrigin,
	}

	nativeOK, crossPAXOK, needsPkg, pkgHint, reason := checkStreamExtractorSupport(peer.Capabilities, streamFamily, originOS)

	if isOrigin {
		cand.Group = CompatGroupOrigin
		switch {
		case !online:
			cand.Badge = "OFFLINE"
			cand.Note = "Origin host is unreachable — pick a compatible standby peer below"
		case !isSelf && access == PeerAccessEscrowOnly:
			cand.Badge = "ESCROW_ONLY"
			cand.Note = "Origin inbound peer_access=escrow_only blocks remote restores"
		case needsPkg:
			cand.Badge = "NEEDS PACKAGE"
			cand.PackageHint = pkgHint
			cand.Note = "Install on " + peer.Client + ": " + pkgHint
		case !nativeOK && !crossPAXOK:
			cand.Badge = "UNSUPPORTED"
			cand.Note = reason
		default:
			cand.Selectable = true
			if !isSelf && access == PeerAccessSandbox {
				cand.ForceNewPath = true
				cand.Badge = "ORIGIN [SANDBOX]"
				cand.Note = "Confined to NEW_PATH under " + sandboxRoot
			} else {
				cand.ForceNewPath = false
				cand.Badge = "ORIGIN [READY]"
				cand.Note = "Native restore onto origin (OVERWRITE or NEW_PATH)"
			}
		}
		return cand
	}

	switch {
	case !online:
		cand.Group = CompatGroupUnsupported
		cand.Badge = "OFFLINE"
		cand.Note = "Peer is offline"
	case !isSelf && access == PeerAccessEscrowOnly:
		cand.Group = CompatGroupUnsupported
		cand.Badge = "ESCROW_ONLY"
		cand.Note = "Inbound peer_access=escrow_only disables restores onto this host"
	case needsPkg:
		cand.Group = CompatGroupNeedsPackage
		cand.Badge = "NEEDS PACKAGE"
		cand.PackageHint = pkgHint
		cand.Note = "Install on " + peer.Client + ": " + pkgHint
	case nativeOK:
		cand.Group = CompatGroupReadyNative
		cand.Selectable = true
		if !isSelf && access == PeerAccessSandbox {
			cand.Badge = "NATIVE [SANDBOX]"
			cand.Note = "NEW_PATH under " + sandboxRoot
		} else {
			cand.Badge = "READY (NATIVE)"
			cand.Note = reason + " [locked to NEW_PATH]"
		}
	case crossPAXOK:
		cand.Group = CompatGroupReadyCrossPAX
		cand.Selectable = true
		if !isSelf && access == PeerAccessSandbox {
			cand.Badge = "PAX [SANDBOX]"
			cand.Note = "Cross-OS PAX -> " + sandboxRoot
		} else {
			cand.Badge = "READY (PAX)"
			cand.Note = reason
		}
	default:
		cand.Group = CompatGroupUnsupported
		cand.Badge = "UNSUPPORTED OS"
		cand.Note = reason
	}
	return cand
}

// EvaluateRestoreDestinations evaluates and sorts all pool peers (including self and unmanaged origins)
// into compatibility groups for a given SnapshotRecord.
func EvaluateRestoreDestinations(cfg *Config, reg *PeerRegistry, snap SnapshotRecord) []RestoreDestCandidate {
	selfRec := BuildSelfPeerRecord(cfg, reg)
	selfClient := selfRec.Client
	originClient := strings.TrimSpace(snap.Meta.Client)
	if originClient == "" {
		originClient = selfClient
	}

	byClient := make(map[string]PeerRecord)
	if reg != nil {
		for k, p := range reg.Peers {
			byClient[k] = p.Clone()
		}
	}
	byClient[selfClient] = selfRec

	var originRec *PeerRecord
	if p, ok := byClient[originClient]; ok {
		cp := p.Clone()
		originRec = &cp
	} else {
		stub := PeerRecord{
			Client:     originClient,
			PeerAccess: PeerAccessEscrowOnly,
			Online:     false,
		}
		byClient[originClient] = stub
		originRec = &stub
	}

	streamFamily := InferSnapshotStreamFamily(snap, originRec)
	originOS := ""
	if originRec != nil {
		originOS = originRec.Capabilities.OS
	}

	candidates := make([]RestoreDestCandidate, 0, len(byClient))
	for client, rec := range byClient {
		isSelf := (client == selfClient)
		candidates = append(candidates, evaluateSingleDestCandidate(rec, isSelf, originClient, originOS, streamFamily))
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Group != candidates[j].Group {
			return candidates[i].Group < candidates[j].Group
		}
		if candidates[i].Selectable != candidates[j].Selectable {
			return candidates[i].Selectable
		}
		if candidates[i].IsSelf != candidates[j].IsSelf {
			return candidates[i].IsSelf
		}
		return candidates[i].Client < candidates[j].Client
	})
	return candidates
}

// SanitizeSandboxDest confines a remote peer restore strictly beneath sandboxRoot/<originClient>/,
// rejecting parent traversal (`..`) and pre-existing symlink directory escapes.
func SanitizeSandboxDest(sandboxRoot, originClient, requestedDest string) (string, error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(sandboxRoot))
	if !filepath.IsAbs(cleanRoot) || cleanRoot == "/" {
		return "", fmt.Errorf("invalid sandbox restore root %q", sandboxRoot)
	}
	cleanOrigin, err := validatePeerClientName(originClient)
	if err != nil {
		cleanOrigin = "peer"
	}

	req := strings.TrimSpace(requestedDest)
	if strings.ContainsRune(req, 0) {
		return "", errors.New("NUL byte in destination path")
	}

	var candidate string
	rootPrefix := cleanRoot + string(os.PathSeparator)
	switch {
	case req == "" || req == ".restored":
		candidate = filepath.Join(cleanRoot, cleanOrigin, "restore_"+time.Now().Format("20060102_150405"))
	case filepath.IsAbs(req) && strings.HasPrefix(filepath.Clean(req), rootPrefix):
		candidate = filepath.Clean(req)
	default:
		rel := strings.TrimLeft(req, "/\\")
		for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
			if part == ".." {
				return "", fmt.Errorf("sandbox restore path %q may not contain '..'", requestedDest)
			}
		}
		candidate = filepath.Join(cleanRoot, cleanOrigin, filepath.FromSlash(rel))
	}

	candidate = filepath.Clean(candidate)
	if !strings.HasPrefix(candidate, rootPrefix) || candidate == cleanRoot {
		return "", fmt.Errorf("sandbox restore path %q escapes %s", requestedDest, cleanRoot)
	}

	if err := os.MkdirAll(cleanRoot, 0700); err != nil {
		return "", fmt.Errorf("mkdir sandbox root %s: %w", cleanRoot, err)
	}
	relSub, err := filepath.Rel(cleanRoot, candidate)
	if err != nil {
		return "", err
	}
	cur := cleanRoot
	for _, seg := range strings.Split(relSub, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if fi, lErr := os.Lstat(cur); lErr == nil && (fi.Mode()&os.ModeSymlink) != 0 {
			return "", fmt.Errorf("refusing symlink component %s inside sandbox restore root", cur)
		}
	}
	return candidate, nil
}

// ============================================================================
// PEER REGISTRY, ESCROW ENVELOPES (V2 PQ-HYBRID + V1 COMPAT), & ROTATION
// ============================================================================

func writePeerFileAtomic0600(cfg *Config, path string, data []byte) error {
	if err := ensurePeersStoragePerms(cfg); err != nil {
		return err
	}
	if err := writeAtomic0600(path, data); err != nil {
		return err
	}
	fixPeerArtifactOwner(path)
	return nil
}

// SaveSelfP2PPublicBundle mirrors this host's non-secret P2P public keys into `<db_dir>/peers/self.p2p.pub`
// (`0600`, readable by `_kerr`) so unprivileged `--peer-stdio` queries always advertise live public keys.
func SaveSelfP2PPublicBundle(cfg *Config, pub PeerP2PPublicKeys) error {
	if cfg == nil || !pub.HasAny() {
		return nil
	}
	if pub.KeyID == "" {
		pub.KeyID = pub.ComputeKeyID()
	}
	raw, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writePeerFileAtomic0600(cfg, cfg.SelfP2PPublicPath(), raw)
}

// LoadSelfP2PPublicBundle reads `<db_dir>/peers/self.p2p.pub` when present and valid.
func LoadSelfP2PPublicBundle(cfg *Config) (PeerP2PPublicKeys, bool) {
	if cfg == nil {
		return PeerP2PPublicKeys{}, false
	}
	raw, err := os.ReadFile(cfg.SelfP2PPublicPath())
	if err != nil {
		return PeerP2PPublicKeys{}, false
	}
	var pub PeerP2PPublicKeys
	if err := json.Unmarshal(raw, &pub); err != nil || !pub.HasAny() {
		return PeerP2PPublicKeys{}, false
	}
	if pub.KeyID == "" {
		pub.KeyID = pub.ComputeKeyID()
	}
	if pub.Validate() != nil {
		return PeerP2PPublicKeys{}, false
	}
	return pub, true
}

// LoadPeerRegistry reads `<db_dir>/peers/peers.json` or returns an empty initialized registry.
func LoadPeerRegistry(cfg *Config) (*PeerRegistry, error) {
	reg := &PeerRegistry{
		Version: PeerRegistryVersion,
		Peers:   make(map[string]PeerRecord),
	}
	if cfg == nil {
		return reg, nil
	}
	raw, err := os.ReadFile(cfg.PeersRegistryPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return reg, nil
		}
		return nil, fmt.Errorf("read %s: %w", cfg.PeersRegistryPath(), err)
	}
	if err := json.Unmarshal(raw, reg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", cfg.PeersRegistryPath(), err)
	}
	if reg.Version <= 0 {
		reg.Version = PeerRegistryVersion
	}
	if reg.Peers == nil {
		reg.Peers = make(map[string]PeerRecord)
	}
	for k, p := range reg.Peers {
		reg.Peers[k] = p.Clone()
	}
	return reg, nil
}

// SavePeerRegistry atomically persists PeerRegistry to `<db_dir>/peers/peers.json` (`0600`).
func SavePeerRegistry(cfg *Config, reg *PeerRegistry) error {
	if cfg == nil || reg == nil {
		return errors.New("nil config or registry")
	}
	reg.Version = PeerRegistryVersion
	reg.UpdatedAt = time.Now()
	if sc := strings.TrimSpace(reg.SelfClient); sc != "" {
		if cleanSC, err := validatePeerClientName(sc); err == nil {
			reg.SelfClient = cleanSC
		} else {
			reg.SelfClient = ""
		}
	}
	if reg.Peers == nil {
		reg.Peers = make(map[string]PeerRecord)
	}
	cleanPeers := make(map[string]PeerRecord, len(reg.Peers))
	for k, p := range reg.Peers {
		cleanName, err := validatePeerClientName(k)
		if err != nil {
			continue
		}
		cp := p.Clone()
		cp.Client = cleanName
		if cp.P2PPublic.HasAny() && cp.P2PPublic.Validate() != nil {
			cp.P2PPublic = PeerP2PPublicKeys{}
		}
		if _, err := os.Stat(cfg.PeerEscrowPath(cleanName)); err == nil {
			cp.HasEscrow = true
		}
		cleanPeers[cleanName] = cp
	}
	reg.Peers = cleanPeers

	payload, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal peers.json: %w", err)
	}
	payload = append(payload, '\n')
	return writePeerFileAtomic0600(cfg, cfg.PeersRegistryPath(), payload)
}

// MergePeerRecord merges an incoming PeerRecord into reg using monotonic Generation counters
// while preserving controller-local SSH endpoint parameters (`Host`, `Port`, `User`, `SSHKey`, `KerrBin`).
func MergePeerRecord(reg *PeerRegistry, incoming PeerRecord, overwriteEndpoint bool) bool {
	if reg == nil {
		return false
	}
	if reg.Peers == nil {
		reg.Peers = make(map[string]PeerRecord)
	}
	cleanClient, err := validatePeerClientName(incoming.Client)
	if err != nil {
		return false
	}
	inc := incoming.Clone()
	inc.Client = cleanClient
	if inc.P2PPublic.HasAny() && inc.P2PPublic.Validate() != nil {
		inc.P2PPublic = PeerP2PPublicKeys{}
	}

	existing, exists := reg.Peers[cleanClient]
	if !exists {
		reg.Peers[cleanClient] = inc
		return true
	}

	if inc.Generation < existing.Generation && !overwriteEndpoint {
		return false
	}

	merged := inc
	if !merged.P2PPublic.HasAny() && existing.P2PPublic.HasAny() {
		merged.P2PPublic = existing.P2PPublic
	}
	if !overwriteEndpoint {
		if existing.Host != "" {
			merged.Host = existing.Host
		}
		if existing.Port > 0 {
			merged.Port = existing.Port
		}
		if existing.User != "" {
			merged.User = existing.User
		}
		if existing.SSHKey != "" {
			merged.SSHKey = existing.SSHKey
		}
		if existing.KerrBin != "" {
			merged.KerrBin = existing.KerrBin
		}
		if !inc.Online && existing.Online {
			merged.Online = existing.Online
		}
	}
	if merged.EscrowSeq < existing.EscrowSeq {
		merged.EscrowSeq = existing.EscrowSeq
		merged.PassphraseID = existing.PassphraseID
		merged.EscrowKEM = existing.EscrowKEM
		merged.EscrowSigAlg = existing.EscrowSigAlg
	}
	if existing.HasEscrow {
		merged.HasEscrow = true
	}
	reg.Peers[cleanClient] = merged
	return true
}

// BuildSelfPeerRecord constructs this host's sanitized PeerRecord (including P2P hybrid public keys) for registry storage and gossip.
func BuildSelfPeerRecord(cfg *Config, existingReg *PeerRegistry) PeerRecord {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	selfClient := cfg.EffectiveClient()
	caps, mounts := ProbeLocalCapabilities(cfg)

	var sanitizedTargets []TargetConfig
	if enabled, err := cfg.ConfiguredTargets(); err == nil {
		for _, tc := range enabled {
			sanitizedTargets = append(sanitizedTargets, tc.SanitizedCopy())
		}
	}

	var prev PeerRecord
	if existingReg != nil {
		prev = existingReg.Peers[selfClient]
	}
	gen := uint64(time.Now().Unix())
	if gen <= prev.Generation {
		gen = prev.Generation + 1
	}

	keyFP := prev.KeyFingerprint
	p2pPub := prev.P2PPublic
	if hasLocalConfigAccess(cfg) {
		if km, err := LoadKey(cfg.EffectiveKeyPath()); err == nil {
			keyFP = km.Fingerprint()
			km.Wipe()
		}
		if ks, err := EnsurePeerP2PKeySet(cfg, false); err == nil {
			p2pPub = ks.Public
			ks.Wipe()
		}
	}
	if !p2pPub.HasAny() {
		if cachedPub, ok := LoadSelfP2PPublicBundle(cfg); ok {
			p2pPub = cachedPub
		}
	}

	escrowSeq := prev.EscrowSeq
	escrowKEM := prev.EscrowKEM
	escrowSig := prev.EscrowSigAlg
	passID := prev.PassphraseID
	hasEscrow := false
	if env, err := LoadEscrowEnvelope(cfg, selfClient); err == nil && env != nil {
		hasEscrow = true
		escrowSeq = env.EscrowSeq
		escrowKEM = env.KEMMode
		escrowSig = env.SigAlg
		passID = env.PassphraseID
	}

	return PeerRecord{
		Client:              selfClient,
		Host:                prev.Host,
		Port:                prev.Port,
		User:                prev.User,
		SSHKey:              prev.SSHKey,
		KerrBin:             prev.KerrBin,
		Generation:          gen,
		TrustMode:           cfg.EffectivePeerTrustMode(),
		PeerAccess:          cfg.EffectivePeerAccess(),
		PeerRestoreRoot:     cfg.EffectivePeerRestoreRoot(),
		EscrowTargetSecrets: cfg.EffectiveEscrowTargetSecrets(),
		KeyFingerprint:      keyFP,
		P2PPublic:           p2pPub,
		EscrowSeq:           escrowSeq,
		EscrowKEM:           escrowKEM,
		EscrowSigAlg:        escrowSig,
		PassphraseID:        passID,
		HasEscrow:           hasEscrow,
		Capabilities:        caps,
		Mounts:              mounts,
		Targets:             sanitizedTargets,
		LastSeen:            time.Now(),
		Online:              true,
	}
}

func effectiveEscrowVersion(v int) int {
	if v <= 0 {
		return EscrowFormatVersionV1
	}
	return v
}

func escrowObjectDomainKeyVersioned(version int, client string, seq uint64, trustMode string) string {
	return fmt.Sprintf("_escrow/%s/v%d/seq=%d/mode=%s",
		client, effectiveEscrowVersion(version), seq, NormalizePeerTrustMode(trustMode))
}

func escrowObjectDomainKey(client string, seq uint64, trustMode string) string {
	return escrowObjectDomainKeyVersioned(EscrowFormatVersion, client, seq, trustMode)
}

func escrowSignatureMessage(env *EscrowEnvelope) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "v=%d\nclient=%s\nmode=%s\nseq=%d\nkem=%s\nsalt=%s\npass_id=%s\npool_fp=%s\ncreds=%v\nhmac=%s\ncipher=%s\n",
		effectiveEscrowVersion(env.Version),
		strings.TrimSpace(env.Client),
		NormalizePeerTrustMode(env.TrustMode),
		env.EscrowSeq,
		strings.TrimSpace(env.KEMMode),
		strings.TrimSpace(env.PassphraseSalt),
		strings.TrimSpace(env.PassphraseID),
		strings.TrimSpace(env.PoolKeyFP),
		env.HasTargetCreds,
		strings.TrimSpace(env.HMACRecord),
		strings.TrimSpace(env.CipherHex),
	)
	if len(env.Recipients) > 0 {
		recips := append([]EscrowRecipientStanza(nil), env.Recipients...)
		sort.Slice(recips, func(i, j int) bool {
			if recips[i].Recipient != recips[j].Recipient {
				return recips[i].Recipient < recips[j].Recipient
			}
			return recips[i].Alg < recips[j].Alg
		})
		for _, r := range recips {
			fmt.Fprintf(&b, "rcpt=%s:%s:%s:%s\n",
				strings.TrimSpace(r.Recipient),
				strings.TrimSpace(r.KeyID),
				strings.TrimSpace(r.Alg),
				strings.TrimSpace(r.SealedB64))
		}
	}
	return b.Bytes()
}

// AttachEscrowSignature signs an EscrowEnvelope using ks (ML-DSA-44 + Ed25519 by default, Ed25519 fallback).
func AttachEscrowSignature(env *EscrowEnvelope, signerClient string, ks *PeerP2PKeySet, forceECFallback bool) error {
	if env == nil || ks == nil {
		return nil
	}
	cleanSigner, err := validatePeerClientName(signerClient)
	if err != nil {
		return err
	}
	domain := escrowObjectDomainKeyVersioned(env.Version, env.Client, env.EscrowSeq, env.TrustMode)
	alg, sigB64, keyID, err := SignP2PPayload(ks, domain, escrowSignatureMessage(env), forceECFallback)
	if err != nil {
		return err
	}
	env.SigAlg = alg
	env.SignerClient = cleanSigner
	env.SignerKeyID = keyID
	env.SignatureB64 = sigB64
	return nil
}

// VerifyEscrowSignatureAgainstRegistry verifies an EscrowEnvelope's P2P signature when the signer's
// public key is known in reg. Unsigned envelopes are tolerated for V1 rolling upgrades unless a pinned
// peer already advertises P2P signing keys and an attacker attempts an unsigned self-claim.
func VerifyEscrowSignatureAgainstRegistry(reg *PeerRegistry, env *EscrowEnvelope, allowECFallback bool) error {
	if env == nil {
		return errors.New("nil escrow envelope")
	}
	if strings.TrimSpace(env.SignatureB64) == "" {
		return nil
	}
	signer := strings.TrimSpace(env.SignerClient)
	if signer == "" {
		signer = strings.TrimSpace(env.Client)
	}
	if signer != env.Client && NormalizePeerTrustMode(env.TrustMode) != PeerTrustSealed {
		return fmt.Errorf("unlocked escrow for %s cannot be signed by foreign peer %s", env.Client, signer)
	}
	if reg == nil {
		return nil
	}
	rec, ok := reg.Peers[signer]
	if !ok || !rec.P2PPublic.HasSig() {
		return nil
	}
	if env.SignerKeyID != "" && rec.P2PPublic.KeyID != "" && env.SignerKeyID != rec.P2PPublic.KeyID {
		return fmt.Errorf("escrow signer key ID mismatch for %s (envelope=%s registry=%s)",
			signer, env.SignerKeyID, rec.P2PPublic.KeyID)
	}
	domain := escrowObjectDomainKeyVersioned(env.Version, env.Client, env.EscrowSeq, env.TrustMode)
	return VerifyP2PPayload(rec.P2PPublic, env.SigAlg, env.SignatureB64, domain, escrowSignatureMessage(env), allowECFallback)
}

// EnsurePoolKey loads or generates the 0400 `/etc/kerr.d/pool.key` used for legacy V1 `"unlocked"` peer escrow fallback.
func EnsurePoolKey(cfg *Config, createIfMissing bool) (*KeyMaterial, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	if createIfMissing {
		return LoadOrCreateKey(cfg.PoolKeyPath())
	}
	return LoadKey(cfg.PoolKeyPath())
}

// InstallPoolKeyHex writes a received 128-hex pool key to `/etc/kerr.d/pool.key` (`0400`) if absent or forced.
func InstallPoolKeyHex(cfg *Config, rawHex string, force bool) (*KeyMaterial, error) {
	km, err := ParseKeyHex([]byte(strings.TrimSpace(rawHex)), "pool.key")
	if err != nil {
		return nil, err
	}
	defer km.Wipe()

	path := cfg.PoolKeyPath()
	if existing, lErr := LoadKey(path); lErr == nil {
		if existing.Fingerprint() == km.Fingerprint() {
			return existing, nil
		}
		existing.Wipe()
		if !force {
			return nil, fmt.Errorf("existing %s has different fingerprint (use force to overwrite)", path)
		}
		_ = os.Chmod(path, 0600)
		_ = os.Remove(path)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	encoded, err := km.EncodeHex()
	if err != nil {
		return nil, err
	}
	defer clear(encoded)

	if _, err := createRestrictedKeyFile(path, encoded); err != nil {
		return nil, err
	}
	return LoadKey(path)
}

func generateEphemeralBundleKey() (*KeyMaterial, []byte, error) {
	var raw [64]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return nil, nil, fmt.Errorf("read CSPRNG for escrow bundle DEK: %w", err)
	}
	defer clear(raw[:])

	hexBuf := make([]byte, KeyHexTotalLen)
	hex.Encode(hexBuf, raw[:])
	km, err := ParseKeyHex(hexBuf, "memory:escrow-dek")
	if err != nil {
		clear(hexBuf)
		return nil, nil, err
	}
	return km, hexBuf, nil
}

func collectPoolRecipientPublicKeys(reg *PeerRegistry, selfClient string, selfPub PeerP2PPublicKeys) map[string]PeerP2PPublicKeys {
	out := make(map[string]PeerP2PPublicKeys)
	if selfClient != "" && selfPub.HasKEM() {
		out[selfClient] = selfPub
	}
	if reg != nil {
		for client, rec := range reg.Peers {
			if rec.P2PPublic.HasKEM() {
				out[client] = rec.P2PPublic
			}
		}
	}
	return out
}

func unlockedRecipientsMatch(env *EscrowEnvelope, want map[string]PeerP2PPublicKeys) bool {
	if env == nil || len(env.Recipients) != len(want) || len(want) == 0 {
		return false
	}
	for _, r := range env.Recipients {
		pub, ok := want[r.Recipient]
		if !ok {
			return false
		}
		wantID := pub.KeyID
		if wantID == "" {
			wantID = pub.ComputeKeyID()
		}
		if r.KeyID != wantID {
			return false
		}
		wantAlg := KEMAlgECFallback
		if pub.HasPQKEM() {
			wantAlg = KEMAlgPQHybrid
		}
		if r.Alg != wantAlg {
			return false
		}
	}
	return true
}

// SealEscrowBundleP2P encrypts and signs a Version 2 EscrowEnvelope, defaulting to per-recipient
// MLKEM768-X25519 HPKE wrapping (with X25519 EC fallback for EC-only peers, or legacy pool.key fallback
// only when zero recipient KEM keys are supplied) in "unlocked" mode, and PBKDF2-HMAC-SHA256 in "sealed" mode.
func SealEscrowBundleP2P(
	ctx context.Context,
	client string,
	masterKM *KeyMaterial,
	targets []TargetConfig,
	includeSecrets bool,
	trustMode string,
	seq uint64,
	passphrase string,
	passID string,
	poolKM *KeyMaterial,
	recipientPubs map[string]PeerP2PPublicKeys,
	signerClient string,
	signerKS *PeerP2PKeySet,
	allowECFallback bool,
) (*EscrowEnvelope, error) {
	cleanClient, err := validatePeerClientName(client)
	if err != nil {
		return nil, err
	}
	if masterKM == nil {
		return nil, errors.New("master key is nil")
	}
	hexBytes, err := masterKM.EncodeHex()
	if err != nil {
		return nil, err
	}
	defer clear(hexBytes)

	mode := NormalizePeerTrustMode(trustMode)
	if seq == 0 {
		seq = 1
	}

	exported := make([]TargetConfig, 0, len(targets))
	hasCreds := false
	for _, t := range targets {
		if !t.IsEnabled() {
			continue
		}
		if includeSecrets {
			cp := t.Clone()
			if cp.HasStaticSecrets() {
				hasCreds = true
			}
			exported = append(exported, cp)
		} else {
			exported = append(exported, t.SanitizedCopy())
		}
	}

	secretPayload := EscrowSecretPayload{
		Client:       cleanClient,
		MasterKeyHex: strings.TrimSpace(string(hexBytes)),
		KeyFP:        masterKM.Fingerprint(),
		Targets:      exported,
		CreatedAt:    time.Now(),
	}
	plainJSON, err := json.Marshal(secretPayload)
	secretPayload.Wipe()
	if err != nil {
		return nil, fmt.Errorf("marshal escrow payload: %w", err)
	}
	defer clear(plainJSON)

	var (
		wrapKM     *KeyMaterial
		saltHex    string
		poolFP     string
		kemMode    string
		recipients []EscrowRecipientStanza
	)

	if mode == PeerTrustUnlocked {
		var recipientNames []string
		for rName, pub := range recipientPubs {
			if pub.HasKEM() {
				recipientNames = append(recipientNames, rName)
			}
		}
		sort.Strings(recipientNames)

		if len(recipientNames) > 0 {
			var dekHex []byte
			wrapKM, dekHex, err = generateEphemeralBundleKey()
			if err != nil {
				return nil, err
			}
			defer clear(dekHex)

			hpkeCtx := escrowHPKEContext(cleanClient, EscrowFormatVersion, seq, mode)
			sawPQ, sawEC := false, false
			for _, rName := range recipientNames {
				stanza, sErr := SealForPeerPublicKeys(recipientPubs[rName], rName, hpkeCtx, dekHex, allowECFallback)
				if sErr != nil {
					wrapKM.Wipe()
					return nil, sErr
				}
				if stanza.Alg == KEMAlgPQHybrid {
					sawPQ = true
				} else {
					sawEC = true
				}
				recipients = append(recipients, *stanza)
			}
			switch {
			case sawPQ && sawEC:
				kemMode = EscrowKEMModeMixedFallback
			case sawPQ:
				kemMode = EscrowKEMModePQHybrid
			default:
				kemMode = EscrowKEMModeECFallback
			}
		} else {
			if poolKM == nil {
				return nil, errors.New("recipient P2P public keys or legacy pool.key required for unlocked trust mode")
			}
			wrapKM = poolKM.Clone()
			poolFP = poolKM.Fingerprint()
			kemMode = EscrowKEMModeLegacyPoolKey
		}
	} else {
		if passphrase == "" {
			return nil, errors.New("escrow passphrase is required for sealed trust mode")
		}
		var salt [16]byte
		if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
			return nil, fmt.Errorf("read CSPRNG escrow salt: %w", err)
		}
		saltHex = hex.EncodeToString(salt[:])
		wrapKM, err = DerivePassphraseKey(passphrase, salt[:])
		if err != nil {
			return nil, err
		}
		if passID == "" {
			passID, _ = ComputePassphraseID(passphrase, salt[:])
		}
		kemMode = EscrowKEMModePassphrase
	}
	defer wrapKM.Wipe()

	objKey := escrowObjectDomainKeyVersioned(EscrowFormatVersion, cleanClient, seq, mode)
	cipher, hmacRec, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), wrapKM, objKey, plainJSON)
	if err != nil {
		return nil, fmt.Errorf("seal escrow envelope: %w", err)
	}

	env := &EscrowEnvelope{
		Version:        EscrowFormatVersion,
		Client:         cleanClient,
		TrustMode:      mode,
		EscrowSeq:      seq,
		KEMMode:        kemMode,
		Recipients:     recipients,
		PassphraseSalt: saltHex,
		PassphraseID:   passID,
		PoolKeyFP:      poolFP,
		HasTargetCreds: hasCreds,
		UpdatedAt:      time.Now(),
		CipherHex:      hex.EncodeToString(cipher),
		HMACRecord:     strings.TrimSpace(string(hmacRec)),
	}
	if signerKS != nil {
		effSigner := strings.TrimSpace(signerClient)
		if effSigner == "" {
			effSigner = cleanClient
		}
		if err := AttachEscrowSignature(env, effSigner, signerKS, false); err != nil {
			return nil, fmt.Errorf("sign escrow envelope: %w", err)
		}
	}
	return env, nil
}

// SealEscrowBundle preserves the V1 helper call signature while emitting Version 2 envelopes.
func SealEscrowBundle(
	ctx context.Context,
	client string,
	masterKM *KeyMaterial,
	targets []TargetConfig,
	includeSecrets bool,
	trustMode string,
	seq uint64,
	passphrase string,
	passID string,
	poolKM *KeyMaterial,
) (*EscrowEnvelope, error) {
	return SealEscrowBundleP2P(ctx, client, masterKM, targets, includeSecrets, trustMode, seq, passphrase, passID, poolKM, nil, "", nil, true)
}

// UnsealEscrowBundleP2P verifies any attached P2P composite/fallback signature, verifies domain-bound
// KERR-V2 HMAC-SHA256, and decrypts an EscrowEnvelope using localKS (HPKE MLKEM768-X25519 / X25519 fallback),
// legacy pool.key (V1 unlocked fallback), or PBKDF2 passphrase ("sealed" mode).
func UnsealEscrowBundleP2P(
	ctx context.Context,
	env *EscrowEnvelope,
	passphrase string,
	poolKM *KeyMaterial,
	localClient string,
	localKS *PeerP2PKeySet,
	reg *PeerRegistry,
	allowECFallback bool,
) (*EscrowSecretPayload, *KeyMaterial, error) {
	if env == nil {
		return nil, nil, errors.New("escrow envelope is nil")
	}
	cleanClient, err := validatePeerClientName(env.Client)
	if err != nil {
		return nil, nil, err
	}
	if err := VerifyEscrowSignatureAgainstRegistry(reg, env, allowECFallback); err != nil {
		return nil, nil, fmt.Errorf("escrow signature verification failed for %s: %w", cleanClient, err)
	}
	cipher, err := hex.DecodeString(strings.TrimSpace(env.CipherHex))
	if err != nil || len(cipher) == 0 {
		return nil, nil, fmt.Errorf("invalid escrow ciphertext hex for %s", cleanClient)
	}

	effVer := effectiveEscrowVersion(env.Version)
	mode := NormalizePeerTrustMode(env.TrustMode)
	var wrapKM *KeyMaterial

	if mode == PeerTrustUnlocked {
		if len(env.Recipients) > 0 && localKS != nil && strings.TrimSpace(localClient) != "" {
			cleanLocal := strings.TrimSpace(localClient)
			hpkeCtx := escrowHPKEContext(cleanClient, effVer, env.EscrowSeq, mode)
			var lastOpenErr error
			for _, stanza := range env.Recipients {
				if stanza.Recipient != cleanLocal {
					continue
				}
				dekHex, oErr := OpenWithLocalP2PKey(localKS, cleanLocal, hpkeCtx, stanza, allowECFallback)
				if oErr != nil {
					lastOpenErr = oErr
					continue
				}
				km, pErr := ParseKeyHex(dekHex, "hpke-escrow:"+cleanClient)
				clear(dekHex)
				if pErr != nil {
					lastOpenErr = pErr
					continue
				}
				wrapKM = km
				break
			}
			if wrapKM == nil && poolKM == nil {
				if lastOpenErr != nil {
					return nil, nil, fmt.Errorf("HPKE decapsulation failed for %s escrow: %w", cleanClient, lastOpenErr)
				}
				return nil, nil, fmt.Errorf("local host %s is not listed in %s unlocked HPKE recipients (re-sync peer pool)", cleanLocal, cleanClient)
			}
		}
		if wrapKM == nil {
			if poolKM == nil {
				return nil, nil, errors.New("missing local 0400 P2P key stanza (or legacy pool.key) required to unseal unlocked peer escrow")
			}
			wrapKM = poolKM.Clone()
		}
	} else {
		if passphrase == "" {
			return nil, nil, fmt.Errorf("peer %s escrow is SEALED (passphrase required)", cleanClient)
		}
		salt, sErr := hex.DecodeString(strings.TrimSpace(env.PassphraseSalt))
		if sErr != nil || len(salt) < 16 {
			return nil, nil, fmt.Errorf("invalid passphrase salt in %s escrow", cleanClient)
		}
		wrapKM, err = DerivePassphraseKey(passphrase, salt)
		if err != nil {
			return nil, nil, err
		}
	}
	defer wrapKM.Wipe()

	objKey := escrowObjectDomainKeyVersioned(effVer, cleanClient, env.EscrowSeq, mode)
	plainJSON, err := VerifyAndDecryptBytes(ctx, BuiltinSSLRuntime(), wrapKM, objKey, cipher, []byte(env.HMACRecord))
	if err != nil {
		if errors.Is(err, ErrHMACMismatch) && mode == PeerTrustSealed {
			return nil, nil, fmt.Errorf("incorrect escrow passphrase or tampered escrow bundle for %s: %w", cleanClient, err)
		}
		return nil, nil, err
	}
	defer clear(plainJSON)

	var payload EscrowSecretPayload
	if err := json.Unmarshal(plainJSON, &payload); err != nil {
		return nil, nil, fmt.Errorf("parse decrypted escrow payload for %s: %w", cleanClient, err)
	}
	if payload.Client != cleanClient {
		payload.Wipe()
		return nil, nil, fmt.Errorf("escrow client mismatch: inner=%q outer=%q", payload.Client, cleanClient)
	}
	km, err := ParseKeyHex([]byte(payload.MasterKeyHex), "escrow:"+cleanClient)
	if err != nil {
		payload.Wipe()
		return nil, nil, err
	}
	return &payload, km, nil
}

// UnsealEscrowBundle preserves the V1 helper call signature while transparently handling V1 and V2 envelopes.
func UnsealEscrowBundle(ctx context.Context, env *EscrowEnvelope, passphrase string, poolKM *KeyMaterial) (*EscrowSecretPayload, *KeyMaterial, error) {
	return UnsealEscrowBundleP2P(ctx, env, passphrase, poolKM, "", nil, nil, true)
}

// UnsealLocalEscrowEnvelope unseals env using cfg's 0400 P2P keyset, registry public keys, and legacy pool.key fallback.
func UnsealLocalEscrowEnvelope(ctx context.Context, cfg *Config, env *EscrowEnvelope, passphrase string) (*EscrowSecretPayload, *KeyMaterial, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	var (
		localKS *PeerP2PKeySet
		poolKM  *KeyMaterial
	)
	if NormalizePeerTrustMode(env.TrustMode) == PeerTrustUnlocked {
		if ks, err := EnsurePeerP2PKeySet(cfg, false); err == nil {
			localKS = ks
			defer localKS.Wipe()
		}
		if km, err := EnsurePoolKey(cfg, false); err == nil {
			poolKM = km
			defer poolKM.Wipe()
		}
	}
	reg, _ := LoadPeerRegistry(cfg)
	return UnsealEscrowBundleP2P(ctx, env, passphrase, poolKM, cfg.EffectiveClient(), localKS, reg, cfg.EffectivePeerPQAllowECFallback())
}

// LoadEscrowEnvelope reads `<db_dir>/peers/<client>.escrow` from disk (supporting both V1 and V2 domain tags).
func LoadEscrowEnvelope(cfg *Config, client string) (*EscrowEnvelope, error) {
	cleanClient, err := validatePeerClientName(client)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(cfg.PeerEscrowPath(cleanClient))
	if err != nil {
		return nil, err
	}
	var env EscrowEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse escrow %s: %w", cleanClient, err)
	}
	if env.Client != cleanClient {
		return nil, fmt.Errorf("escrow filename/client mismatch (%s vs %s)", cleanClient, env.Client)
	}
	if env.Version <= 0 {
		env.Version = EscrowFormatVersionV1
	}
	domainKey := escrowObjectDomainKeyVersioned(env.Version, env.Client, env.EscrowSeq, env.TrustMode)
	if _, err := ParseHMACRecord([]byte(env.HMACRecord), domainKey); err != nil {
		return nil, fmt.Errorf("invalid escrow HMAC header for %s: %w", cleanClient, err)
	}
	return &env, nil
}

// SaveEscrowEnvelopeWithRegistry validates HMAC domain binding, verifies any P2P signature against reg,
// enforces monotonic EscrowSeq anti-rollback, and writes `0600`.
func SaveEscrowEnvelopeWithRegistry(cfg *Config, reg *PeerRegistry, env *EscrowEnvelope, force bool) (bool, error) {
	if cfg == nil || env == nil {
		return false, errors.New("nil config or escrow envelope")
	}
	cleanClient, err := validatePeerClientName(env.Client)
	if err != nil {
		return false, err
	}
	if env.Version <= 0 {
		env.Version = EscrowFormatVersionV1
	}
	domainKey := escrowObjectDomainKeyVersioned(env.Version, cleanClient, env.EscrowSeq, env.TrustMode)
	if _, err := ParseHMACRecord([]byte(env.HMACRecord), domainKey); err != nil {
		return false, fmt.Errorf("rejecting malformed escrow envelope for %s: %w", cleanClient, err)
	}
	if err := VerifyEscrowSignatureAgainstRegistry(reg, env, cfg.EffectivePeerPQAllowECFallback()); err != nil {
		return false, fmt.Errorf("rejecting unverified escrow envelope for %s: %w", cleanClient, err)
	}

	if !force {
		if existing, lErr := LoadEscrowEnvelope(cfg, cleanClient); lErr == nil && existing != nil {
			if existing.SignatureB64 != "" && env.SignatureB64 == "" {
				return false, fmt.Errorf("refusing unsigned downgrade of signed escrow envelope for %s", cleanClient)
			}
			if env.EscrowSeq < existing.EscrowSeq {
				return false, nil
			}
			if env.EscrowSeq == existing.EscrowSeq &&
				env.HMACRecord == existing.HMACRecord &&
				env.SignatureB64 == existing.SignatureB64 {
				return false, nil
			}
		}
	}

	payload, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return false, err
	}
	payload = append(payload, '\n')
	if err := writePeerFileAtomic0600(cfg, cfg.PeerEscrowPath(cleanClient), payload); err != nil {
		return false, err
	}
	return true, nil
}

// SaveEscrowEnvelope validates HMAC + signature (against disk peers.json), enforces anti-rollback, and writes `0600`.
func SaveEscrowEnvelope(cfg *Config, env *EscrowEnvelope, force bool) (bool, error) {
	var reg *PeerRegistry
	if cfg != nil {
		reg, _ = LoadPeerRegistry(cfg)
	}
	return SaveEscrowEnvelopeWithRegistry(cfg, reg, env, force)
}

// RefreshSelfPeerState updates `self`'s PeerRecord (and `0400` P2P hybrid keyset) in `peers.json`
// and refreshes `self.escrow` automatically when operating in `"unlocked"` mode (or when `passphrase` is provided for `"sealed"` mode).
func RefreshSelfPeerState(ctx context.Context, cfg *Config, passphrase string) (PeerRecord, error) {
	peerRegMu.Lock()
	defer peerRegMu.Unlock()

	if err := ensurePeersStoragePerms(cfg); err != nil {
		return PeerRecord{}, err
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return PeerRecord{}, err
	}

	selfClient := cfg.EffectiveClient()
	mode := cfg.EffectivePeerTrustMode()
	allowEC := cfg.EffectivePeerPQAllowECFallback()

	if hasLocalConfigAccess(cfg) {
		if prevSC := strings.TrimSpace(reg.SelfClient); prevSC != "" && prevSC != selfClient {
			if oldRec, ok := reg.Peers[prevSC]; ok && oldRec.Host == "" && !oldRec.HasEscrow {
				delete(reg.Peers, prevSC)
			}
		}
		reg.SelfClient = selfClient

		var p2pKS *PeerP2PKeySet
		if ks, p2pErr := EnsurePeerP2PKeySet(cfg, true); p2pErr == nil {
			p2pKS = ks
			_ = SaveSelfP2PPublicBundle(cfg, ks.Public)
		}
		defer func() {
			if p2pKS != nil {
				p2pKS.Wipe()
			}
		}()

		km, kErr := LoadOrCreateKey(cfg.EffectiveKeyPath())
		if kErr == nil {
			targets, _ := cfg.ConfiguredTargets()
			existing, _ := LoadEscrowEnvelope(cfg, selfClient)
			prevSeq := uint64(0)
			if existing != nil {
				prevSeq = existing.EscrowSeq
			}

			switch {
			case mode == PeerTrustUnlocked:
				var selfPub PeerP2PPublicKeys
				if p2pKS != nil {
					selfPub = p2pKS.Public
				}
				recips := collectPoolRecipientPublicKeys(reg, selfClient, selfPub)
				needReseal := existing == nil ||
					existing.Version < EscrowFormatVersion ||
					NormalizePeerTrustMode(existing.TrustMode) != PeerTrustUnlocked ||
					(p2pKS != nil && existing.SignatureB64 == "") ||
					!unlockedRecipientsMatch(existing, recips)

				if needReseal {
					var poolKM *KeyMaterial
					if len(recips) == 0 {
						poolKM, _ = EnsurePoolKey(cfg, true)
					}
					env, sErr := SealEscrowBundleP2P(
						ctx,
						selfClient,
						km,
						targets,
						cfg.EffectiveEscrowTargetSecrets(),
						PeerTrustUnlocked,
						prevSeq+1,
						"",
						"",
						poolKM,
						recips,
						selfClient,
						p2pKS,
						allowEC,
					)
					if poolKM != nil {
						poolKM.Wipe()
					}
					if sErr == nil {
						_, _ = SaveEscrowEnvelopeWithRegistry(cfg, reg, env, true)
					}
				}

			case mode == PeerTrustSealed && passphrase != "":
				passID := reg.PassphraseID
				if reg.PassphraseSalt != "" {
					if saltBytes, dErr := hex.DecodeString(reg.PassphraseSalt); dErr == nil && len(saltBytes) >= 16 {
						passID, _ = ComputePassphraseID(passphrase, saltBytes)
					}
				}
				if passID == "" {
					var pSalt [16]byte
					_, _ = io.ReadFull(rand.Reader, pSalt[:])
					reg.PassphraseSalt = hex.EncodeToString(pSalt[:])
					passID, _ = ComputePassphraseID(passphrase, pSalt[:])
					reg.PassphraseID = passID
					if reg.PassphraseSeq == 0 {
						reg.PassphraseSeq = 1
					}
				}
				env, sErr := SealEscrowBundleP2P(
					ctx,
					selfClient,
					km,
					targets,
					cfg.EffectiveEscrowTargetSecrets(),
					PeerTrustSealed,
					prevSeq+1,
					passphrase,
					passID,
					nil,
					nil,
					selfClient,
					p2pKS,
					allowEC,
				)
				if sErr == nil {
					_, _ = SaveEscrowEnvelopeWithRegistry(cfg, reg, env, true)
				}
			}
			km.Wipe()
		}
	}

	selfRec := BuildSelfPeerRecord(cfg, reg)
	reg.Peers[selfClient] = selfRec
	if err := SavePeerRegistry(cfg, reg); err != nil {
		return selfRec, err
	}
	return selfRec, nil
}

// RotatePoolPassphraseLocal unseals all cached `"sealed"` peer `.escrow` bundles with `oldPassphrase`,
// re-encrypts them + `self.escrow` under `newPassphrase` as signed V2 bundles with incremented `EscrowSeq` and a new `PassphraseID`.
func RotatePoolPassphraseLocal(ctx context.Context, cfg *Config, oldPassphrase, newPassphrase string) ([]string, string, error) {
	if strings.TrimSpace(newPassphrase) == "" {
		return nil, "", errors.New("new pool escrow passphrase cannot be empty")
	}
	if len(newPassphrase) < 8 {
		return nil, "", errors.New("pool escrow passphrase must be at least 8 characters")
	}

	peerRegMu.Lock()
	defer peerRegMu.Unlock()

	if err := ensurePeersStoragePerms(cfg); err != nil {
		return nil, "", err
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return nil, "", err
	}

	selfClient := cfg.EffectiveClient()
	allowEC := cfg.EffectivePeerPQAllowECFallback()
	var selfP2P *PeerP2PKeySet
	if hasLocalConfigAccess(cfg) {
		reg.SelfClient = selfClient
		if ks, pErr := EnsurePeerP2PKeySet(cfg, true); pErr == nil {
			selfP2P = ks
			_ = SaveSelfP2PPublicBundle(cfg, ks.Public)
		}
	}
	defer func() {
		if selfP2P != nil {
			selfP2P.Wipe()
		}
	}()

	entries, _ := os.ReadDir(cfg.PeersDir())

	type pendingReseal struct {
		client  string
		payload *EscrowSecretPayload
		km      *KeyMaterial
		nextSeq uint64
		hasCred bool
	}
	var pending []pendingReseal
	cleanupPending := func() {
		for _, item := range pending {
			if item.payload != nil {
				item.payload.Wipe()
			}
			if item.km != nil {
				item.km.Wipe()
			}
		}
	}
	defer cleanupPending()

	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".escrow") {
			continue
		}
		client := strings.TrimSuffix(de.Name(), ".escrow")
		if client == selfClient {
			continue
		}
		env, lErr := LoadEscrowEnvelope(cfg, client)
		if lErr != nil || NormalizePeerTrustMode(env.TrustMode) != PeerTrustSealed {
			continue
		}
		if oldPassphrase == "" {
			return nil, "", fmt.Errorf("current passphrase is required to re-encrypt existing sealed escrow for peer %s", client)
		}
		payload, km, uErr := UnsealEscrowBundleP2P(ctx, env, oldPassphrase, nil, selfClient, selfP2P, reg, allowEC)
		if uErr != nil {
			return nil, "", uErr
		}
		pending = append(pending, pendingReseal{
			client:  client,
			payload: payload,
			km:      km,
			nextSeq: env.EscrowSeq + 1,
			hasCred: env.HasTargetCreds,
		})
	}

	var epochSalt [16]byte
	if _, err := io.ReadFull(rand.Reader, epochSalt[:]); err != nil {
		return nil, "", fmt.Errorf("read CSPRNG passphrase epoch salt: %w", err)
	}
	epochSaltHex := hex.EncodeToString(epochSalt[:])
	newPassID, err := ComputePassphraseID(newPassphrase, epochSalt[:])
	if err != nil {
		return nil, "", err
	}

	var rotated []string
	for _, item := range pending {
		newEnv, sErr := SealEscrowBundleP2P(
			ctx,
			item.client,
			item.km,
			item.payload.Targets,
			true,
			PeerTrustSealed,
			item.nextSeq,
			newPassphrase,
			newPassID,
			nil,
			nil,
			selfClient,
			selfP2P,
			allowEC,
		)
		if sErr != nil {
			return nil, "", sErr
		}
		if _, wErr := SaveEscrowEnvelopeWithRegistry(cfg, reg, newEnv, true); wErr != nil {
			return nil, "", wErr
		}
		if rec, ok := reg.Peers[item.client]; ok {
			rec.EscrowSeq = newEnv.EscrowSeq
			rec.EscrowKEM = newEnv.KEMMode
			rec.EscrowSigAlg = newEnv.SigAlg
			rec.PassphraseID = newPassID
			rec.HasEscrow = true
			reg.Peers[item.client] = rec
		}
		rotated = append(rotated, item.client)
	}

	if cfg.EffectivePeerTrustMode() == PeerTrustSealed && hasLocalConfigAccess(cfg) {
		selfKM, kErr := LoadOrCreateKey(cfg.EffectiveKeyPath())
		if kErr != nil {
			return nil, "", kErr
		}
		defer selfKM.Wipe()

		prevSelfSeq := uint64(0)
		if selfEnv, eErr := LoadEscrowEnvelope(cfg, selfClient); eErr == nil && selfEnv != nil {
			if len(pending) == 0 && NormalizePeerTrustMode(selfEnv.TrustMode) == PeerTrustSealed && oldPassphrase != "" {
				if p, k, uErr := UnsealEscrowBundleP2P(ctx, selfEnv, oldPassphrase, nil, selfClient, selfP2P, reg, allowEC); uErr != nil {
					return nil, "", uErr
				} else {
					p.Wipe()
					k.Wipe()
				}
			}
			prevSelfSeq = selfEnv.EscrowSeq
		}
		targets, _ := cfg.ConfiguredTargets()
		selfEnv, sErr := SealEscrowBundleP2P(
			ctx,
			selfClient,
			selfKM,
			targets,
			cfg.EffectiveEscrowTargetSecrets(),
			PeerTrustSealed,
			prevSelfSeq+1,
			newPassphrase,
			newPassID,
			nil,
			nil,
			selfClient,
			selfP2P,
			allowEC,
		)
		if sErr != nil {
			return nil, "", sErr
		}
		if _, wErr := SaveEscrowEnvelopeWithRegistry(cfg, reg, selfEnv, true); wErr != nil {
			return nil, "", wErr
		}
		rotated = append(rotated, selfClient)
	}

	reg.PassphraseSalt = epochSaltHex
	reg.PassphraseID = newPassID
	reg.PassphraseSeq++
	selfRec := BuildSelfPeerRecord(cfg, reg)
	reg.Peers[selfClient] = selfRec

	if err := SavePeerRegistry(cfg, reg); err != nil {
		return nil, "", err
	}
	sort.Strings(rotated)
	return rotated, newPassID, nil
}

// ============================================================================
// SELF-WIPING `.lease` CREDENTIAL WRAPPER FOR DETACHED / GLACIER CRON JOBS
// ============================================================================

func jobLeasePath(cfg *Config, jobID string) string {
	return filepath.Join(cfg.JobsDir(), strings.TrimSpace(jobID)+".lease")
}

func jobLeaseDomainKey(jobID string) string {
	return "_lease/" + strings.TrimSpace(jobID)
}

type storedJobLeaseEnvelope struct {
	JobID      string `json:"job_id"`
	CipherHex  string `json:"cipher_hex"`
	HMACRecord string `json:"hmac_record"`
}

// WriteJobLease encrypts foreign restore credentials under this host's own 0400 master key into `<jobs_dir>/<id>.lease`.
func WriteJobLease(ctx context.Context, cfg *Config, lease ForeignJobLease) error {
	if strings.TrimSpace(lease.JobID) == "" || strings.TrimSpace(lease.MasterKeyHex) == "" {
		return errors.New("incomplete foreign job lease")
	}
	if err := EnsureDirs(cfg); err != nil {
		return err
	}
	localKM, err := LoadOrCreateKey(cfg.EffectiveKeyPath())
	if err != nil {
		return fmt.Errorf("load local key for job lease encryption: %w", err)
	}
	defer localKM.Wipe()

	now := time.Now()
	lease.CreatedAt = now
	lease.ExpiresAt = now.Add(StaleLeaseMaxAge)

	plain, err := json.Marshal(lease)
	if err != nil {
		return err
	}
	defer clear(plain)

	objKey := jobLeaseDomainKey(lease.JobID)
	cipher, hmacRec, err := EncryptAndSignBytes(ctx, BuiltinSSLRuntime(), localKM, objKey, plain)
	if err != nil {
		return err
	}

	env := storedJobLeaseEnvelope{
		JobID:      lease.JobID,
		CipherHex:  hex.EncodeToString(cipher),
		HMACRecord: strings.TrimSpace(string(hmacRec)),
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAtomic0600(jobLeasePath(cfg, lease.JobID), raw)
}

// ReadJobLease verifies and decrypts `<jobs_dir>/<id>.lease` into memory using this host's 0400 master key.
func ReadJobLease(ctx context.Context, cfg *Config, jobID string) (*ForeignJobLease, *KeyMaterial, error) {
	path := jobLeasePath(cfg, jobID)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var env storedJobLeaseEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, nil, fmt.Errorf("parse job lease %s: %w", jobID, err)
	}
	cipher, err := hex.DecodeString(strings.TrimSpace(env.CipherHex))
	if err != nil {
		return nil, nil, fmt.Errorf("decode job lease %s: %w", jobID, err)
	}

	localKM, err := LoadKey(cfg.EffectiveKeyPath())
	if err != nil {
		return nil, nil, err
	}
	defer localKM.Wipe()

	plain, err := VerifyAndDecryptBytes(ctx, BuiltinSSLRuntime(), localKM, jobLeaseDomainKey(jobID), cipher, []byte(env.HMACRecord))
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)

	var lease ForeignJobLease
	if err := json.Unmarshal(plain, &lease); err != nil {
		return nil, nil, err
	}
	foreignKM, err := ParseKeyHex([]byte(lease.MasterKeyHex), "lease:"+lease.OriginClient)
	if err != nil {
		return nil, nil, err
	}
	return &lease, foreignKM, nil
}

// WipeJobLease overwrites `<jobs_dir>/<id>.lease` with zeros, syncs to disk, and unlinks the file.
func WipeJobLease(cfg *Config, jobID string) {
	if cfg == nil || strings.TrimSpace(jobID) == "" {
		return
	}
	path := jobLeasePath(cfg, jobID)
	if f, err := os.OpenFile(path, os.O_WRONLY, 0600); err == nil {
		if st, sErr := f.Stat(); sErr == nil && st.Size() > 0 {
			zeros := make([]byte, min(int64(64*1024), st.Size()))
			rem := st.Size()
			_, _ = f.Seek(0, 0)
			for rem > 0 {
				step := min(int64(len(zeros)), rem)
				if _, wErr := f.Write(zeros[:step]); wErr != nil {
					break
				}
				rem -= step
			}
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(path)
}

// ============================================================================
// SSH HOST-KEY PINNING, PQ-HYBRID + ED25519 PEER KEYGEN, & ONBOARDING SNIPPETS
// ============================================================================

// ProbeSSHHostKey queries a peer's SSH host key and returns `(fingerprint, knownHostsLine, error)`.
func ProbeSSHHostKey(ctx context.Context, host string, port int) (string, string, error) {
	return probeSSHHostKeyPlatform(ctx, host, port)
}

// PinSSHHostKey appends a verified host key line to `/etc/kerr.d/peer_known_hosts` (`0600`) without duplicating entries.
func PinSSHHostKey(cfg *Config, knownLine string) error {
	line := strings.TrimSpace(knownLine)
	if line == "" {
		return nil
	}
	khPath := cfg.PeerKnownHostsPath()
	if err := os.MkdirAll(filepath.Dir(khPath), 0700); err != nil {
		return err
	}
	var kept []string
	if raw, err := os.ReadFile(khPath); err == nil {
		for _, existing := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(existing)
			if trimmed == "" {
				continue
			}
			if trimmed == line {
				return nil
			}
			kept = append(kept, trimmed)
		}
	}
	kept = append(kept, line)
	return writeAtomic0600(khPath, []byte(strings.Join(kept, "\n")+"\n"))
}

func appendSSHBytes(dst []byte, b []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, b...)
}

func appendSSHString(dst []byte, s string) []byte {
	return appendSSHBytes(dst, []byte(s))
}

func encodeOpenSSHEd25519Keypair(pub ed25519.PublicKey, priv ed25519.PrivateKey, comment string) (privPEM []byte, pubLine string, err error) {
	var pubWire []byte
	pubWire = appendSSHString(pubWire, "ssh-ed25519")
	pubWire = appendSSHBytes(pubWire, pub)

	var checkBytes [4]byte
	if _, err := io.ReadFull(rand.Reader, checkBytes[:]); err != nil {
		return nil, "", err
	}

	var privSect []byte
	privSect = append(privSect, checkBytes[:]...)
	privSect = append(privSect, checkBytes[:]...)
	privSect = appendSSHString(privSect, "ssh-ed25519")
	privSect = appendSSHBytes(privSect, pub)
	privSect = appendSSHBytes(privSect, priv)
	privSect = appendSSHString(privSect, comment)
	for pad := byte(1); len(privSect)%8 != 0; pad++ {
		privSect = append(privSect, pad)
	}

	var outer []byte
	outer = append(outer, "openssh-key-v1\x00"...)
	outer = appendSSHString(outer, "none")
	outer = appendSSHString(outer, "none")
	outer = appendSSHString(outer, "")
	var numKeys [4]byte
	binary.BigEndian.PutUint32(numKeys[:], 1)
	outer = append(outer, numKeys[:]...)
	outer = appendSSHBytes(outer, pubWire)
	outer = appendSSHBytes(outer, privSect)
	clear(privSect)

	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: outer,
	})
	authorizedLine := fmt.Sprintf("ssh-ed25519 %s %s", base64.StdEncoding.EncodeToString(pubWire), comment)
	return pemBytes, authorizedLine, nil
}

func ensureSingleEd25519SSHKey(privPath, comment string) (pubLine string, created bool, err error) {
	pubPath := privPath + ".pub"
	if _, sErr := os.Stat(privPath); sErr == nil {
		if rawPub, rErr := os.ReadFile(pubPath); rErr == nil && len(bytes.TrimSpace(rawPub)) > 0 {
			return strings.TrimSpace(string(rawPub)), false, nil
		}
		if keygenBin, ok := findExecutableInDirs([]string{"ssh-keygen"}, []string{"/usr/bin", "/usr/local/bin", "/bin"}); ok {
			if out, kErr := exec.Command(keygenBin, "-y", "-f", privPath).Output(); kErr == nil && len(bytes.TrimSpace(out)) > 0 {
				line := strings.TrimSpace(string(out)) + " " + comment
				_ = os.WriteFile(pubPath, []byte(line+"\n"), 0644)
				return line, false, nil
			}
		}
		return "(public key at " + pubPath + " unavailable)", false, nil
	}

	if err := os.MkdirAll(filepath.Dir(privPath), 0700); err != nil {
		return "", false, err
	}
	if runtime.GOOS != "plan9" {
		if keygenBin, ok := findExecutableInDirs([]string{"ssh-keygen"}, []string{"/usr/bin", "/usr/local/bin", "/bin"}); ok {
			if _, kErr := exec.Command(keygenBin, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", privPath).CombinedOutput(); kErr == nil {
				_ = os.Chmod(privPath, 0400)
				_ = os.Chmod(pubPath, 0644)
				rawPub, _ := os.ReadFile(pubPath)
				return strings.TrimSpace(string(rawPub)), true, nil
			}
		}
	}

	pub, priv, gErr := ed25519.GenerateKey(rand.Reader)
	if gErr != nil {
		return "", false, fmt.Errorf("generate ed25519 peer key: %w", gErr)
	}
	defer clear(priv)

	privPEM, pubStr, eErr := encodeOpenSSHEd25519Keypair(pub, priv, comment)
	if eErr != nil {
		return "", false, eErr
	}
	defer clear(privPEM)

	if _, cErr := createRestrictedKeyFile(privPath, privPEM); cErr != nil {
		return "", false, cErr
	}
	if err := os.WriteFile(pubPath, []byte(pubStr+"\n"), 0644); err != nil {
		return "", false, err
	}
	return pubStr, true, nil
}

// EnsurePeerSSHKeypair loads or generates OpenBSD 8.0 PQ-hybrid `/etc/kerr.d/id_mldsa44_ed25519_peer` (`0400`)
// when supported by local OpenSSH, while always provisioning `/etc/kerr.d/id_ed25519_peer` (`0400`) as a classical EC fallback.
func EnsurePeerSSHKeypair(cfg *Config) (privPath, pubLine string, created bool, err error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	comment := "kerr-peer@" + cfg.EffectiveClient()

	if custom := strings.TrimSpace(cfg.PeerSSHKey); custom != "" &&
		custom != cfg.DefaultPeerSSHKeyPath() &&
		custom != cfg.DefaultPeerPQSSHKeyPath() {
		line, cr, e := ensureSingleEd25519SSHKey(custom, comment)
		return custom, line, cr, e
	}

	ecPath := cfg.DefaultPeerSSHKeyPath()
	ecLine, ecCreated, ecErr := ensureSingleEd25519SSHKey(ecPath, comment)
	if ecErr != nil {
		return "", "", false, ecErr
	}

	if runtime.GOOS != "plan9" && localSSHSupportsPQHybridKey() {
		pqPath := cfg.DefaultPeerPQSSHKeyPath()
		pqPubPath := pqPath + ".pub"
		pqCreated := false
		if _, sErr := os.Stat(pqPath); errors.Is(sErr, os.ErrNotExist) {
			if keygenBin, ok := findExecutableInDirs([]string{"ssh-keygen"}, []string{"/usr/bin", "/usr/local/bin", "/bin"}); ok {
				for _, kt := range []string{"mldsa44-ed25519", "ssh-mldsa44-ed25519"} {
					if _, kErr := exec.Command(keygenBin, "-q", "-t", kt, "-N", "", "-C", comment, "-f", pqPath).CombinedOutput(); kErr == nil {
						_ = os.Chmod(pqPath, 0400)
						_ = os.Chmod(pqPubPath, 0644)
						pqCreated = true
						break
					}
				}
			}
		}
		if _, sErr := os.Stat(pqPath); sErr == nil {
			rawPQPub, rErr := os.ReadFile(pqPubPath)
			if rErr == nil && len(bytes.TrimSpace(rawPQPub)) > 0 {
				combined := strings.TrimSpace(string(rawPQPub))
				if ecLine != "" {
					combined += "\n" + ecLine
				}
				return pqPath, combined, ecCreated || pqCreated, nil
			}
		}
	}

	return ecPath, ecLine, ecCreated, nil
}

// BuildPeerOnboardingGuide returns copy-ready `_kerr` SSH transport + `--peer-priv` setup snippets
// (rendering both PQ-hybrid `ssh-mldsa44-ed25519` and fallback `ssh-ed25519` lines when present).
func BuildPeerOnboardingGuide(cfg *Config, pubKeyLine string) []string {
	caller := cfg.EffectiveClient()
	var authLines []string
	for _, rawLine := range strings.Split(strings.TrimSpace(pubKeyLine), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		authLines = append(authLines, fmt.Sprintf(`   restrict,command="/usr/local/sbin/kerr --peer-stdio --peer-caller=%s" %s`, caller, trimmed))
	}
	if len(authLines) == 0 {
		authLines = append(authLines, fmt.Sprintf(`   restrict,command="/usr/local/sbin/kerr --peer-stdio --peer-caller=%s" <pubkey>`, caller))
	}

	guide := []string{
		"1. Create recommended unprivileged '_kerr' SSH transport account on target peer (POSIX):",
		"   OpenBSD : useradd -m -d /var/db/kerr/home -s /bin/sh _kerr",
		"   Linux   : useradd -r -m -d /var/lib/kerr-ssh -s /bin/sh _kerr",
		"   FreeBSD : pw useradd _kerr -d /var/db/kerr/home -m -s /bin/sh",
		"   (Ensure 'kerr -J' or 'kerr -S' has run once as root so /var/db/kerr/peers is 0700 _kerr)",
		"",
		"2. Append to ~_kerr/.ssh/authorized_keys (0600) on the remote peer (PQ-hybrid + EC fallback):",
	}
	guide = append(guide, authLines...)
	guide = append(guide,
		"",
		"3. Enable Plane 2 '--peer-priv' escalation ONLY if peer_access is 'sandbox' or 'full':",
		"   OpenBSD (/etc/doas.conf)    : permit nopass _kerr as root cmd /usr/local/sbin/kerr args --peer-priv",
		"   Linux   (/etc/sudoers.d/kerr): _kerr ALL=(root) NOPASSWD: /usr/local/sbin/kerr --peer-priv",
		"   illumos (/etc/security/exec_attr): Maintenance and Repair:solaris:cmd:::/usr/local/sbin/kerr:uid=0",
		"   Base-only BSD (optional)    : user 'root' with PermitRootLogin forced-commands-only",
	)
	return guide
}
