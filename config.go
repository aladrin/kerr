//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	ArchiveTimeLayout      = "2006-01-02_15:04:05"
	TargetStorageNamespace = "kerr"

	DefaultDumpLockWait        = 2 * time.Hour
	DefaultDumpLockWaitSeconds = 7200

	PeerTrustSealed   = "sealed"
	PeerTrustUnlocked = "unlocked"

	PeerAccessEscrowOnly = "escrow_only"
	PeerAccessSandbox    = "sandbox"
	PeerAccessFull       = "full"
)

// BoolPtr returns a pointer to b for tri-state JSON boolean fields.
func BoolPtr(b bool) *bool {
	v := b
	return &v
}

// IntPtr returns a pointer to v for optional JSON integer fields.
func IntPtr(v int) *int {
	n := v
	return &n
}

// ErrAlreadyRunning indicates that another local kerr process currently holds kerr.lock.
var ErrAlreadyRunning = errors.New("already running")

// AlreadyRunningError reports active local kerr.lock contention, including the holder PID
// (when readable) and optional bounded-wait timeout duration.
type AlreadyRunningError struct {
	LockPath  string
	HolderPID string
	Waited    time.Duration
}

func (e *AlreadyRunningError) Error() string {
	if e == nil {
		return "already running"
	}
	holder := strings.TrimSpace(e.HolderPID)
	if e.Waited > 0 {
		w := e.Waited.Round(time.Second)
		if w <= 0 {
			w = e.Waited.Round(time.Millisecond)
		}
		if holder != "" {
			return fmt.Sprintf("timed out after %s waiting for lock held by pid %s", w, holder)
		}
		if strings.TrimSpace(e.LockPath) != "" {
			return fmt.Sprintf("timed out after %s waiting for active lock (%s)", w, e.LockPath)
		}
		return fmt.Sprintf("timed out after %s waiting for active lock", w)
	}
	if holder != "" {
		return fmt.Sprintf("already running (pid %s)", holder)
	}
	return "already running"
}

func (e *AlreadyRunningError) Unwrap() error {
	return ErrAlreadyRunning
}

// IsAlreadyRunningErr reports whether err represents local kerr.lock contention.
func IsAlreadyRunningErr(err error) bool {
	return errors.Is(err, ErrAlreadyRunning)
}

// NormalizePeerTrustMode canonicalizes peer key/credential export trust modes ("sealed" or "unlocked").
func NormalizePeerTrustMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case PeerTrustUnlocked:
		return PeerTrustUnlocked
	default:
		return PeerTrustSealed
	}
}

// NormalizePeerAccess canonicalizes local inbound peer authorization tiers ("escrow_only", "sandbox", or "full").
func NormalizePeerAccess(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case PeerAccessEscrowOnly:
		return PeerAccessEscrowOnly
	case PeerAccessFull:
		return PeerAccessFull
	default:
		return PeerAccessSandbox
	}
}

// TargetConfig defines a single backup/restore destination (maximum 2 active targets per process).
// Supported types: "s3", "local" (including OS-mounted NFS/CIFS/GEFS), "ssh", and "ftps" (or "ftp" with "tls": false).
type TargetConfig struct {
	Type               string `json:"type"`                           // s3 | local | ssh | ftps | ftp | none
	Bucket             string `json:"bucket,omitempty"`               // s3
	Region             string `json:"region,omitempty"`               // s3
	Endpoint           string `json:"endpoint,omitempty"`             // s3
	ForcePathStyle     bool   `json:"force_path_style,omitempty"`     // s3
	AWSProfile         string `json:"aws_profile,omitempty"`          // s3
	AccessKeyID        string `json:"access_key_id,omitempty"`        // s3
	SecretAccessKey    string `json:"secret_access_key,omitempty"`    // s3
	Path               string `json:"path,omitempty"`                 // local / ssh / ftps directory path
	RequireMount       bool   `json:"require_mount,omitempty"`        // local: require non-root mountpoint (NFS/CIFS/USB safety)
	SharedMount        bool   `json:"shared_mount,omitempty"`         // local: true when path is a cluster-shared NFS/CIFS/9P mount
	Host               string `json:"host,omitempty"`                 // ssh / ftps
	Port               int    `json:"port,omitempty"`                 // ssh (default 22) / ftps (default 21)
	User               string `json:"user,omitempty"`                 // ssh / ftps
	Password           string `json:"password,omitempty"`             // ftps / ftp
	SSHKey             string `json:"ssh_key,omitempty"`              // ssh optional -i private key path (or Plan 9 -t thumbfile)
	TLS                *bool  `json:"tls,omitempty"`                  // ftps/ftp: nil or true = Explicit FTPS; false = plain FTP
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"` // ftps: allow self-signed TLS certs
}

// Clone returns a deep copy of TargetConfig.
func (t TargetConfig) Clone() TargetConfig {
	cp := t
	if t.TLS != nil {
		cp.TLS = BoolPtr(*t.TLS)
	}
	return cp
}

// SanitizedCopy returns a copy of TargetConfig with secret credentials stripped for cleartext peer metadata.
func (t TargetConfig) SanitizedCopy() TargetConfig {
	cp := t.Clone()
	cp.SecretAccessKey = ""
	cp.Password = ""
	return cp
}

// HasStaticSecrets reports whether TargetConfig holds exportable S3 or FTPS/FTP secret credentials.
func (t TargetConfig) HasStaticSecrets() bool {
	return strings.TrimSpace(t.SecretAccessKey) != "" || t.Password != ""
}

// IsEnabled reports whether this target slot is active.
func (t TargetConfig) IsEnabled() bool {
	tp := strings.ToLower(strings.TrimSpace(t.Type))
	return tp != "" && tp != "none" && tp != "disabled"
}

// DriverKind maps Type aliases ("ftps" and "ftp") onto canonical driver identifiers.
func (t TargetConfig) DriverKind() string {
	switch strings.ToLower(strings.TrimSpace(t.Type)) {
	case "", "none", "disabled":
		return ""
	case TargetTypeS3:
		return TargetTypeS3
	case TargetTypeLocal:
		return TargetTypeLocal
	case TargetTypeSSH:
		return TargetTypeSSH
	case TargetTypeFTPS, TargetTypeFTP:
		return TargetTypeFTP
	default:
		return strings.ToLower(strings.TrimSpace(t.Type))
	}
}

// UseTLS reports whether Explicit FTPS (AUTH TLS + PROT P) is enabled. Defaults to true when omitted.
func (t TargetConfig) UseTLS() bool {
	if t.TLS == nil {
		return true
	}
	return *t.TLS
}

// EffectivePort returns the configured port or protocol default (22 for SSH, 21 for FTPS/FTP).
func (t TargetConfig) EffectivePort() int {
	if t.Port > 0 {
		return t.Port
	}
	switch t.DriverKind() {
	case TargetTypeSSH:
		return 22
	case TargetTypeFTP:
		return 21
	default:
		return 0
	}
}

// Normalize cleans whitespace and populates protocol defaults on TargetConfig.
func (t *TargetConfig) Normalize(defaultRegion, defaultProfile string) {
	t.Type = strings.ToLower(strings.TrimSpace(t.Type))
	t.Bucket = strings.TrimSpace(t.Bucket)
	t.Region = strings.TrimSpace(t.Region)
	t.Endpoint = strings.TrimSpace(t.Endpoint)
	t.AWSProfile = strings.TrimSpace(t.AWSProfile)
	t.AccessKeyID = strings.TrimSpace(t.AccessKeyID)
	t.SecretAccessKey = strings.TrimSpace(t.SecretAccessKey)
	t.Path = strings.TrimSpace(t.Path)
	t.Host = strings.TrimSpace(t.Host)
	t.User = strings.TrimSpace(t.User)
	t.SSHKey = strings.TrimSpace(t.SSHKey)

	switch t.DriverKind() {
	case TargetTypeS3:
		if t.Region == "" {
			t.Region = defaultRegion
		}
		if t.AWSProfile == "" && defaultProfile != "" {
			t.AWSProfile = defaultProfile
		}
	case TargetTypeLocal:
		if t.Path != "" {
			t.Path = filepath.Clean(t.Path)
		}
	case TargetTypeFTP:
		if t.UseTLS() {
			t.Type = TargetTypeFTPS
		} else {
			t.Type = TargetTypeFTP
		}
		if t.Path == "" {
			t.Path = "/"
		}
	}
}

// Validate checks required parameters for an enabled TargetConfig.
func (t TargetConfig) Validate() error {
	if !t.IsEnabled() {
		return errors.New("target is disabled")
	}
	switch t.DriverKind() {
	case TargetTypeS3:
		if strings.TrimSpace(t.Bucket) == "" {
			return errors.New("S3 bucket is not configured")
		}
		if strings.TrimSpace(t.Region) == "" {
			return errors.New("S3 region is empty")
		}
		return nil

	case TargetTypeLocal:
		raw := strings.TrimSpace(t.Path)
		if raw == "" {
			return errors.New("local target path is empty")
		}
		clean := filepath.Clean(raw)
		if !filepath.IsAbs(clean) || clean == "/" {
			return fmt.Errorf("local target path %q must be an absolute directory below /", raw)
		}
		return nil

	case TargetTypeSSH:
		if strings.TrimSpace(t.Host) == "" {
			return errors.New("SSH target host is empty")
		}
		if strings.TrimSpace(t.Path) == "" {
			return errors.New("SSH target remote path is empty")
		}
		if t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("invalid SSH port %d", t.Port)
		}
		return nil

	case TargetTypeFTP:
		if strings.TrimSpace(t.Host) == "" {
			return errors.New("FTPS/FTP target host is empty")
		}
		if strings.TrimSpace(t.User) == "" {
			return errors.New("FTPS/FTP target user is empty")
		}
		if t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("invalid FTPS/FTP port %d", t.Port)
		}
		return nil

	default:
		return fmt.Errorf("unsupported target type %q (expected s3, local, ssh, ftps, or ftp)", t.Type)
	}
}

// DisplayURI renders a concise URI label (including the canonical kerr/ target namespace) for headers, logs, and TUI views.
func (t TargetConfig) DisplayURI(client string) string {
	c := strings.Trim(strings.TrimSpace(client), "/")
	switch t.DriverKind() {
	case TargetTypeS3:
		b := t.Bucket
		if b == "" {
			b = "(unset-bucket)"
		}
		if c != "" {
			return fmt.Sprintf("s3://%s/%s/%s/", b, TargetStorageNamespace, c)
		}
		return fmt.Sprintf("s3://%s/%s/", b, TargetStorageNamespace)

	case TargetTypeLocal:
		p := t.Path
		if p == "" {
			p = "(unset-path)"
		}
		base := strings.TrimRight(p, "/")
		if c != "" {
			return fmt.Sprintf("local:%s/%s/%s/", base, TargetStorageNamespace, c)
		}
		return fmt.Sprintf("local:%s/%s/", base, TargetStorageNamespace)

	case TargetTypeSSH:
		h := t.Host
		if h == "" {
			h = "(unset-host)"
		}
		if t.User != "" {
			h = t.User + "@" + h
		}
		if p := t.EffectivePort(); p != 22 {
			h = fmt.Sprintf("%s:%d", h, p)
		}
		rp := strings.Trim(t.Path, "/")
		switch {
		case rp != "" && c != "":
			return fmt.Sprintf("ssh://%s/%s/%s/%s/", h, rp, TargetStorageNamespace, c)
		case rp != "":
			return fmt.Sprintf("ssh://%s/%s/%s/", h, rp, TargetStorageNamespace)
		case c != "":
			return fmt.Sprintf("ssh://%s/%s/%s/", h, TargetStorageNamespace, c)
		default:
			return fmt.Sprintf("ssh://%s/%s/", h, TargetStorageNamespace)
		}

	case TargetTypeFTP:
		scheme := "ftps"
		if !t.UseTLS() {
			scheme = "ftp"
		}
		h := t.Host
		if h == "" {
			h = "(unset-host)"
		}
		if p := t.EffectivePort(); p != 21 {
			h = net.JoinHostPort(h, strconv.Itoa(p))
		}
		if t.User != "" {
			h = t.User + "@" + h
		}
		rp := strings.Trim(t.Path, "/")
		switch {
		case rp != "" && c != "":
			return fmt.Sprintf("%s://%s/%s/%s/%s/", scheme, h, rp, TargetStorageNamespace, c)
		case rp != "":
			return fmt.Sprintf("%s://%s/%s/%s/", scheme, h, rp, TargetStorageNamespace)
		case c != "":
			return fmt.Sprintf("%s://%s/%s/%s/", scheme, h, TargetStorageNamespace, c)
		default:
			return fmt.Sprintf("%s://%s/%s/", scheme, h, TargetStorageNamespace)
		}

	default:
		return "(disabled)"
	}
}

// Config holds persistent target definitions (max 2), SSL/cryptographic settings, peer escrow policy, and local OS paths.
// Legacy top-level S3 fields remain supported and auto-migrate into Targets[0] when "targets" is omitted.
type Config struct {
	Targets               []TargetConfig `json:"targets,omitempty"`
	Bucket                string         `json:"bucket,omitempty"`
	Region                string         `json:"region,omitempty"`
	Endpoint              string         `json:"endpoint,omitempty"`
	ForcePathStyle        bool           `json:"force_path_style,omitempty"`
	AWSProfile            string         `json:"aws_profile,omitempty"`
	AccessKeyID           string         `json:"access_key_id,omitempty"`
	SecretAccessKey       string         `json:"secret_access_key,omitempty"`
	Client                string         `json:"client"`
	KeyPath               string         `json:"key_path"`
	P2PKeyPath            string         `json:"p2p_key_path,omitempty"` // optional 0400 P2P hybrid KEM/sig keyfile path
	DefaultTier           string         `json:"default_tier"`
	OpenSSLBin            string         `json:"openssl_bin,omitempty"`
	LDLibraryPath         string         `json:"ld_library_path,omitempty"`
	DumpDatesFile         string         `json:"dumpdates_file,omitempty"`
	PeerTrustMode         string         `json:"peer_trust_mode,omitempty"`           // sealed (default) | unlocked
	EscrowTargetSecrets   *bool          `json:"escrow_target_secrets,omitempty"`     // nil or true = bundle S3/FTPS secrets in .escrow
	PeerPQAllowECFallback *bool          `json:"peer_pq_allow_ec_fallback,omitempty"` // nil or true = allow X25519/Ed25519 fallback for legacy EC peers
	PeerAccess            string         `json:"peer_access,omitempty"`               // escrow_only | sandbox (default) | full
	PeerRestoreRoot       string         `json:"peer_restore_root,omitempty"`         // sandbox restore root (default <db_dir>/restores)
	PeerSSHKey            string         `json:"peer_ssh_key,omitempty"`              // optional SSH key for peer RPC
	ConfigDir             string         `json:"config_dir"`
	DBDir                 string         `json:"db_dir"`
	LockFile              string         `json:"lock_file"`
	LockWaitSeconds       *int           `json:"lock_wait_seconds,omitempty"`
	LogFile               string         `json:"log_file"`
}

// CLIOptions represents command-line flag overrides and execution modes.
type CLIOptions struct {
	ConfigPath     string
	TargetSlot     int    // -g 1|2 optional target selector (0 = automatic / all configured targets)
	Bucket         string // -b S3 bucket override
	Client         string
	KeyPath        string
	OpenSSLBin     string
	Tier           string
	Mount          string
	DumpLevel      int      // -1 when unset
	RestoreObj     string   // -r archive name
	RestoreDst     string   // -o optional alternate destination path
	RestorePaths   []string // -p / --path repeatable relative path filter(s) for selective restore
	RestoreChain   bool     // -X / --chain restore chronological L0..Ln dump chain ending at -r
	OriginPeer     string   // -H / --origin snapshot origin peer client
	DestPeer       string   // -R / --dest-peer restore destination peer client
	DeleteObj      string   // -D object or snapshot base name
	QueryMode      string   // -q ALL|STANDARD|DEEP_ARCHIVE|LOCAL|SSH|FTPS|FTP|MULTIPART
	RunJobs        bool     // -J poll and execute pending restore jobs (+ daily orphan & peer sweep)
	RunJobID       string   // --run-job <id> detached background restore worker
	CancelJobID    string   // --cancel-job <id> terminate active restore worker & clean staging
	PruneOrphans   bool     // -P abort/remove stale incomplete uploads & temp files
	ForceTUI       bool     // -u force interactive TUI
	PeerStdio      bool     // --peer-stdio SSH stdio JSON-RPC server
	PeerPriv       bool     // --peer-priv single-entrypoint privileged helper
	PeerCaller     string   // --peer-caller optional authorized_keys peer label
	PeerList       bool     // --peer-list display peer pool status
	PeerAdd        string   // --peer-add [user@]host[:port]
	PeerRemove     string   // --peer-remove <client>
	PeerSync       bool     // --peer-sync synchronize peer registry and escrow bundles
	PeerPasswd     bool     // --peer-passwd set or rotate Pool Escrow Passphrase
	PeerSSHKeyFlag string   // --peer-key SSH identity path for --peer-add
}

// DefaultHostnameShort returns the short local hostname without domain suffix.
func DefaultHostnameShort() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return strings.ToLower(PlatformName)
	}
	h = strings.TrimSpace(h)
	if idx := strings.IndexByte(h, '.'); idx > 0 {
		h = h[:idx]
	}
	return h
}

func defaultAWSRegion() string {
	if r := strings.TrimSpace(os.Getenv("AWS_REGION")); r != "" {
		return r
	}
	if r := strings.TrimSpace(os.Getenv("AWS_DEFAULT_REGION")); r != "" {
		return r
	}
	return "ap-southeast-2"
}

// NormalizeTier normalizes Glacier retrieval tier names to "Standard" or "Bulk".
func NormalizeTier(tier string) string {
	if strings.EqualFold(strings.TrimSpace(tier), "standard") {
		return "Standard"
	}
	return "Bulk"
}

// DefaultConfig returns a baseline configuration populated with OS-appropriate defaults.
func DefaultConfig() *Config {
	return &Config{
		Region:                defaultAWSRegion(),
		AWSProfile:            os.Getenv("AWS_PROFILE"),
		Client:                DefaultHostnameShort(),
		DefaultTier:           "Bulk",
		OpenSSLBin:            DefaultOpenSSLBin,
		DumpDatesFile:         DefaultDumpDatesPath,
		PeerTrustMode:         PeerTrustSealed,
		EscrowTargetSecrets:   BoolPtr(true),
		PeerPQAllowECFallback: BoolPtr(true),
		PeerAccess:            PeerAccessSandbox,
		ConfigDir:             DefaultConfigDir,
		DBDir:                 DefaultDBDir,
		LockFile:              DefaultLockFile,
		LogFile:               DefaultLogFile,
	}
}

// Clone returns a deep copy of Config for safe editing inside the TUI.
func (c *Config) Clone() *Config {
	if c == nil {
		return DefaultConfig()
	}
	cp := *c
	if c.EscrowTargetSecrets != nil {
		cp.EscrowTargetSecrets = BoolPtr(*c.EscrowTargetSecrets)
	}
	if c.PeerPQAllowECFallback != nil {
		cp.PeerPQAllowECFallback = BoolPtr(*c.PeerPQAllowECFallback)
	}
	if c.LockWaitSeconds != nil {
		cp.LockWaitSeconds = IntPtr(*c.LockWaitSeconds)
	}
	if len(c.Targets) > 0 {
		cp.Targets = make([]TargetConfig, len(c.Targets))
		for i := range c.Targets {
			cp.Targets[i] = c.Targets[i].Clone()
		}
	}
	return &cp
}

func (c *Config) legacyS3Target() TargetConfig {
	reg := strings.TrimSpace(c.Region)
	if reg == "" {
		reg = defaultAWSRegion()
	}
	return TargetConfig{
		Type:            TargetTypeS3,
		Bucket:          strings.TrimSpace(c.Bucket),
		Region:          reg,
		Endpoint:        strings.TrimSpace(c.Endpoint),
		ForcePathStyle:  c.ForcePathStyle,
		AWSProfile:      strings.TrimSpace(c.AWSProfile),
		AccessKeyID:     strings.TrimSpace(c.AccessKeyID),
		SecretAccessKey: strings.TrimSpace(c.SecretAccessKey),
	}
}

// Normalize fills missing fields with system defaults and promotes legacy top-level S3 settings into Targets[0].
func (c *Config) Normalize() {
	defReg := strings.TrimSpace(c.Region)
	if defReg == "" {
		defReg = defaultAWSRegion()
	}
	defProf := strings.TrimSpace(c.AWSProfile)
	if defProf == "" {
		defProf = os.Getenv("AWS_PROFILE")
	}

	if len(c.Targets) == 0 && strings.TrimSpace(c.Bucket) != "" {
		c.Targets = []TargetConfig{c.legacyS3Target()}
	}
	for i := range c.Targets {
		c.Targets[i].Normalize(defReg, defProf)
	}

	if strings.TrimSpace(c.Client) == "" {
		c.Client = DefaultHostnameShort()
	}
	c.DefaultTier = NormalizeTier(c.DefaultTier)
	c.PeerTrustMode = NormalizePeerTrustMode(c.PeerTrustMode)
	if c.EscrowTargetSecrets == nil {
		c.EscrowTargetSecrets = BoolPtr(true)
	}
	if c.PeerPQAllowECFallback == nil {
		c.PeerPQAllowECFallback = BoolPtr(true)
	}
	c.PeerAccess = NormalizePeerAccess(c.PeerAccess)
	c.PeerRestoreRoot = strings.TrimSpace(c.PeerRestoreRoot)
	if c.PeerRestoreRoot != "" {
		c.PeerRestoreRoot = filepath.Clean(c.PeerRestoreRoot)
	}
	c.PeerSSHKey = strings.TrimSpace(c.PeerSSHKey)
	c.P2PKeyPath = strings.TrimSpace(c.P2PKeyPath)

	if strings.TrimSpace(c.ConfigDir) == "" {
		c.ConfigDir = DefaultConfigDir
	}
	if strings.TrimSpace(c.DBDir) == "" {
		c.DBDir = DefaultDBDir
	}
	if strings.TrimSpace(c.LockFile) == "" {
		c.LockFile = DefaultLockFile
	}
	if c.LockWaitSeconds != nil && *c.LockWaitSeconds < 0 {
		c.LockWaitSeconds = IntPtr(0)
	}
	if strings.TrimSpace(c.LogFile) == "" {
		c.LogFile = DefaultLogFile
	}
	if strings.TrimSpace(c.DumpDatesFile) == "" {
		c.DumpDatesFile = DefaultDumpDatesPath
	}
}

// EnsureTargetSlots guarantees exactly 2 editable slots in c.Targets for the interactive TUI editor.
func (c *Config) EnsureTargetSlots() {
	c.Normalize()
	defReg := defaultAWSRegion()
	for len(c.Targets) < MaxTargets {
		if len(c.Targets) == 0 {
			c.Targets = append(c.Targets, TargetConfig{
				Type:   TargetTypeS3,
				Region: defReg,
			})
		} else {
			c.Targets = append(c.Targets, TargetConfig{
				Type:   "none",
				Region: defReg,
			})
		}
	}
	if len(c.Targets) > MaxTargets {
		c.Targets = c.Targets[:MaxTargets]
	}
}

// CompactTargets strips disabled slots and clears legacy top-level S3 duplicates prior to marshaling config.json.
func (c *Config) CompactTargets() error {
	c.Normalize()
	var active []TargetConfig
	for _, tc := range c.Targets {
		if tc.IsEnabled() {
			active = append(active, tc.Clone())
		}
	}
	if len(active) > MaxTargets {
		return fmt.Errorf("kerr allows at most %d targets simultaneously (got %d)", MaxTargets, len(active))
	}
	c.Targets = active
	c.Bucket = ""
	c.Region = ""
	c.Endpoint = ""
	c.ForcePathStyle = false
	c.AWSProfile = ""
	c.AccessKeyID = ""
	c.SecretAccessKey = ""
	return nil
}

// ConfiguredTargets returns enabled targets (0, 1, or 2), enforcing the hard 2-target ceiling.
func (c *Config) ConfiguredTargets() ([]TargetConfig, error) {
	if c == nil {
		return nil, errors.New("configuration is nil")
	}
	var enabled []TargetConfig
	for _, tc := range c.Targets {
		if tc.IsEnabled() {
			cp := tc.Clone()
			cp.Normalize(defaultAWSRegion(), os.Getenv("AWS_PROFILE"))
			enabled = append(enabled, cp)
		}
	}
	if len(enabled) == 0 && strings.TrimSpace(c.Bucket) != "" {
		enabled = append(enabled, c.legacyS3Target())
	}
	if len(enabled) > MaxTargets {
		return nil, fmt.Errorf("too many targets configured (%d); kerr supports at most %d targets simultaneously", len(enabled), MaxTargets)
	}
	return enabled, nil
}

// ActiveTargets returns 1 or 2 validated TargetConfigs ready for backup/restore execution.
func (c *Config) ActiveTargets() ([]TargetConfig, error) {
	enabled, err := c.ConfiguredTargets()
	if err != nil {
		return nil, err
	}
	if len(enabled) == 0 {
		return nil, fmt.Errorf("no backup targets configured (configure in %s or TUI View 4)", DefaultConfigFile)
	}
	for i, tc := range enabled {
		if vErr := tc.Validate(); vErr != nil {
			return nil, fmt.Errorf("target %d (%s): %w", i+1, tc.Type, vErr)
		}
	}
	return enabled, nil
}

// ValidateTargets verifies client identity and 1..2 valid backup targets.
func (c *Config) ValidateTargets() error {
	if c == nil {
		return errors.New("configuration is nil")
	}
	if strings.TrimSpace(c.EffectiveClient()) == "" {
		return errors.New("client identifier (-c or config client) is empty")
	}
	_, err := c.ActiveTargets()
	return err
}

// ValidateS3 is preserved as an alias to ValidateTargets.
func (c *Config) ValidateS3() error {
	return c.ValidateTargets()
}

func (c *Config) EffectiveClient() string {
	if c == nil || strings.TrimSpace(c.Client) == "" {
		return DefaultHostnameShort()
	}
	return strings.TrimSpace(c.Client)
}

func (c *Config) EffectiveConfigDir() string {
	if c == nil || strings.TrimSpace(c.ConfigDir) == "" {
		return DefaultConfigDir
	}
	return c.ConfigDir
}

func (c *Config) EffectiveDBDir() string {
	if c == nil || strings.TrimSpace(c.DBDir) == "" {
		return DefaultDBDir
	}
	return c.DBDir
}

func (c *Config) EffectiveKeyPath() string {
	if c != nil && strings.TrimSpace(c.KeyPath) != "" {
		return strings.TrimSpace(c.KeyPath)
	}
	return filepath.Join(c.EffectiveConfigDir(), c.EffectiveClient()+".key")
}

func (c *Config) EffectiveP2PKeyPath() string {
	if c != nil && strings.TrimSpace(c.P2PKeyPath) != "" {
		return strings.TrimSpace(c.P2PKeyPath)
	}
	return filepath.Join(c.EffectiveConfigDir(), c.EffectiveClient()+".p2p.key")
}

func (c *Config) EffectiveLockFile() string {
	if c == nil || strings.TrimSpace(c.LockFile) == "" {
		return DefaultLockFile
	}
	return c.LockFile
}

func (c *Config) EffectiveDumpLockWait() time.Duration {
	if c == nil || c.LockWaitSeconds == nil {
		return DefaultDumpLockWait
	}
	if *c.LockWaitSeconds <= 0 {
		return 0
	}
	return time.Duration(*c.LockWaitSeconds) * time.Second
}

func (c *Config) EffectiveLogFile() string {
	if c == nil || strings.TrimSpace(c.LogFile) == "" {
		return DefaultLogFile
	}
	return c.LogFile
}

func (c *Config) EffectiveDumpDatesPath() string {
	if c != nil && strings.TrimSpace(c.DumpDatesFile) != "" {
		return strings.TrimSpace(c.DumpDatesFile)
	}
	return DefaultDumpDatesPath
}

func (c *Config) EffectiveTier(override string) string {
	if strings.TrimSpace(override) != "" {
		return NormalizeTier(override)
	}
	if c != nil && strings.TrimSpace(c.DefaultTier) != "" {
		return NormalizeTier(c.DefaultTier)
	}
	return "Bulk"
}

func (c *Config) EffectivePeerTrustMode() string {
	if c == nil {
		return PeerTrustSealed
	}
	return NormalizePeerTrustMode(c.PeerTrustMode)
}

func (c *Config) EffectiveEscrowTargetSecrets() bool {
	if c == nil || c.EscrowTargetSecrets == nil {
		return true
	}
	return *c.EscrowTargetSecrets
}

func (c *Config) EffectivePeerPQAllowECFallback() bool {
	if c == nil || c.PeerPQAllowECFallback == nil {
		return true
	}
	return *c.PeerPQAllowECFallback
}

func (c *Config) EffectivePeerAccess() string {
	if c == nil {
		return PeerAccessSandbox
	}
	return NormalizePeerAccess(c.PeerAccess)
}

func (c *Config) EffectivePeerRestoreRoot() string {
	if c != nil && strings.TrimSpace(c.PeerRestoreRoot) != "" {
		clean := filepath.Clean(strings.TrimSpace(c.PeerRestoreRoot))
		if filepath.IsAbs(clean) && clean != "/" {
			return clean
		}
	}
	return filepath.Join(c.EffectiveDBDir(), "restores")
}

func (c *Config) DefaultPeerPQSSHKeyPath() string {
	return filepath.Join(c.EffectiveConfigDir(), "id_mldsa44_ed25519_peer")
}

func (c *Config) DefaultPeerSSHKeyPath() string {
	return filepath.Join(c.EffectiveConfigDir(), "id_ed25519_peer")
}

func (c *Config) EffectivePeerSSHKey() string {
	if c != nil && strings.TrimSpace(c.PeerSSHKey) != "" {
		return strings.TrimSpace(c.PeerSSHKey)
	}
	pqKey := c.DefaultPeerPQSSHKeyPath()
	if st, err := os.Stat(pqKey); err == nil && !st.IsDir() {
		return pqKey
	}
	defKey := c.DefaultPeerSSHKeyPath()
	if st, err := os.Stat(defKey); err == nil && !st.IsDir() {
		return defKey
	}
	return ""
}

func (c *Config) PoolKeyPath() string {
	return filepath.Join(c.EffectiveConfigDir(), "pool.key")
}

func (c *Config) PeerKnownHostsPath() string {
	return filepath.Join(c.EffectiveConfigDir(), "peer_known_hosts")
}

func (c *Config) PeersDir() string {
	return filepath.Join(c.EffectiveDBDir(), "peers")
}

func (c *Config) PeersRegistryPath() string {
	return filepath.Join(c.PeersDir(), "peers.json")
}

func (c *Config) SelfP2PPublicPath() string {
	return filepath.Join(c.PeersDir(), "self.p2p.pub")
}

func (c *Config) PeerEscrowPath(client string) string {
	clean := strings.Trim(strings.TrimSpace(client), "/")
	return filepath.Join(c.PeersDir(), clean+".escrow")
}

func (c *Config) PeerSyncStampFile() string {
	return filepath.Join(c.EffectiveDBDir(), ".peer_sync_last")
}

func (c *Config) JobsDir() string {
	return filepath.Join(c.EffectiveDBDir(), "jobs")
}

func (c *Config) PruneStampFile() string {
	return filepath.Join(c.EffectiveDBDir(), ".gc_last")
}

func (c *Config) CatalogCacheDir(client string) string {
	if strings.TrimSpace(client) == "" {
		client = c.EffectiveClient()
	}
	return filepath.Join(c.EffectiveDBDir(), client)
}

// ApplyCLI overlays non-empty CLI flags onto the in-memory configuration.
func (c *Config) ApplyCLI(opts CLIOptions) {
	c.Normalize()
	if b := strings.TrimSpace(opts.Bucket); b != "" {
		updated := false
		for i := range c.Targets {
			if c.Targets[i].DriverKind() == TargetTypeS3 {
				c.Targets[i].Bucket = b
				updated = true
				break
			}
		}
		if !updated {
			s3t := c.legacyS3Target()
			s3t.Bucket = b
			if len(c.Targets) == 0 {
				c.Targets = []TargetConfig{s3t}
			} else if !c.Targets[0].IsEnabled() {
				c.Targets[0] = s3t
			} else if len(c.Targets) < MaxTargets {
				c.Targets = append(c.Targets, s3t)
			} else {
				c.Targets[0] = s3t
			}
		}
	}
	if strings.TrimSpace(opts.Client) != "" {
		c.Client = strings.TrimSpace(opts.Client)
	}
	if strings.TrimSpace(opts.KeyPath) != "" {
		c.KeyPath = strings.TrimSpace(opts.KeyPath)
	}
	if strings.TrimSpace(opts.OpenSSLBin) != "" {
		c.OpenSSLBin = strings.TrimSpace(opts.OpenSSLBin)
	}
	if strings.TrimSpace(opts.Tier) != "" {
		c.DefaultTier = NormalizeTier(opts.Tier)
	}
	if strings.TrimSpace(opts.PeerSSHKeyFlag) != "" {
		c.PeerSSHKey = strings.TrimSpace(opts.PeerSSHKeyFlag)
	}
	c.Normalize()
}

// applyLDLibraryPath prepends ldPath onto LD_LIBRARY_PATH in a child process environment slice.
func applyLDLibraryPath(baseEnv []string, ldPath string) []string {
	ldPath = strings.TrimSpace(ldPath)
	if ldPath == "" {
		return baseEnv
	}
	out := make([]string, 0, len(baseEnv)+1)
	var existing string
	for _, kv := range baseEnv {
		if strings.HasPrefix(kv, "LD_LIBRARY_PATH=") {
			existing = strings.TrimPrefix(kv, "LD_LIBRARY_PATH=")
			continue
		}
		out = append(out, kv)
	}
	if existing != "" {
		out = append(out, "LD_LIBRARY_PATH="+ldPath+":"+existing)
	} else {
		out = append(out, "LD_LIBRARY_PATH="+ldPath)
	}
	return out
}

// EnsureDirs creates required configuration, cache, peer, and job directories with 0700 permissions.
func EnsureDirs(cfg *Config) error {
	dirs := []string{
		cfg.EffectiveConfigDir(),
		cfg.EffectiveDBDir(),
		cfg.JobsDir(),
		cfg.PeersDir(),
		cfg.CatalogCacheDir(cfg.EffectiveClient()),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	return nil
}

// LoadConfig loads DefaultConfigFile if present, enforcing the 2-target limit.
func LoadConfig(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigFile
	}
	cfg := DefaultConfig()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg.Normalize()
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Normalize()
	if _, err := cfg.ConfiguredTargets(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// SaveConfig atomically writes Config to disk with 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigFile
	}
	toSave := cfg.Clone()
	if err := toSave.CompactTargets(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir config dir %s: %w", dir, err)
	}
	payload, err := json.MarshalIndent(toSave, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".config.json.tmp.*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := renameOverwriting(tmpName, path); err != nil {
		return fmt.Errorf("rename temp config to %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// Logf appends a timestamped line to DefaultLogFile on a best-effort basis.
func Logf(cfg *Config, format string, args ...any) {
	logPath := DefaultLogFile
	if cfg != nil {
		logPath = cfg.EffectiveLogFile()
	}
	_ = os.MkdirAll(filepath.Dir(logPath), 0755)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	msg := fmt.Sprintf(format, args...)
	_, _ = fmt.Fprintf(f, "%s kerr[%d]: %s\n", time.Now().Format(time.RFC3339), os.Getpid(), msg)
}

// MountInfo represents a mounted filesystem on OpenBSD, FreeBSD, NetBSD, DragonFly, illumos, Linux, or Plan 9.
type MountInfo struct {
	MountPoint      string
	Device          string // e.g. /dev/sd0a, /dev/vtbd0p2, /dev/vbd0@DATA, /dev/mapper/vg0-root, ZFS dataset, Ceph spec, or /srv/<gefs>
	CanonicalDevice string // symlink-resolved block device, dataset/PFS name, Ceph spec, or /srv/<gefs>[@branch]
	RawDevice       string // BSD raw character device (e.g. /dev/rsd0a, /dev/rdk2)
	DUID            string // OpenBSD disklabel DUID, FreeBSD/NetBSD/DragonFly fstab spec, or Linux filesystem UUID
	FSType          string // ffs, ufs, hammer2, ext2, ext3, ext4, xfs, btrfs, zfs, vfat, nilfs2, ceph, fuse.ceph-fuse, gefs, etc.
	SubvolRoot      string // Linux mountinfo root within filesystem (e.g. /, /@) or Plan 9 GEFS branch (e.g. main)
	Options         string
	DevID           uint64
}

// HasMountOption reports whether the comma-separated MountInfo.Options contains opt as an exact token.
func (m MountInfo) HasMountOption(opt string) bool {
	want := strings.TrimSpace(opt)
	if want == "" || m.Options == "" {
		return false
	}
	for _, tok := range strings.Split(m.Options, ",") {
		if strings.TrimSpace(tok) == want {
			return true
		}
	}
	return false
}

// MountOptionValue returns the value of a key=value mount option (such as "snapdirname" or "cp"), if present.
func (m MountInfo) MountOptionValue(key string) (string, bool) {
	want := strings.TrimSpace(key)
	if want == "" || m.Options == "" {
		return "", false
	}
	prefix := want + "="
	for _, tok := range strings.Split(m.Options, ",") {
		tok = strings.TrimSpace(tok)
		if strings.HasPrefix(tok, prefix) {
			return strings.TrimPrefix(tok, prefix), true
		}
	}
	return "", false
}

// CephSnapDirName returns the active CephFS virtual snapshot directory name (default ".snap",
// or the custom `snapdirname=` mount option value when configured).
func (m MountInfo) CephSnapDirName() string {
	if m.FSType == "ceph" || m.FSType == "fuse.ceph-fuse" {
		if v, ok := m.MountOptionValue("snapdirname"); ok {
			clean := strings.Trim(strings.TrimSpace(v), "/")
			if clean != "" && clean != "." && clean != ".." && !strings.ContainsRune(clean, '/') {
				return clean
			}
		}
	}
	return ".snap"
}

func deriveRawDevice(dev string) string {
	if strings.HasPrefix(dev, "/dev/") && !strings.HasPrefix(dev, "/dev/r") {
		return "/dev/r" + strings.TrimPrefix(dev, "/dev/")
	}
	return dev
}

func isOpenBSDHex16NonZero(s string) bool {
	if len(s) != 16 {
		return false
	}
	nonZero := false
	for i := 0; i < 16; i++ {
		ch := s[i]
		switch {
		case ch >= '0' && ch <= '9':
			if ch != '0' {
				nonZero = true
			}
		case (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'):
			nonZero = true
		default:
			return false
		}
	}
	return nonZero
}

// ResolveOpenBSDDeviceDUID maps an OpenBSD block or raw partition path (such as "/dev/vnd0a",
// "/dev/rvnd0a", "/dev/sd0a", or "/dev/raid0a") onto its canonical "<16-hex-duid>.<part>" identifier
// using OpenBSD's comma-separated `hw.disknames` sysctl string ("sd0:450f8512f13eea0c,fd0:,vnd0:...").
// OpenBSD `/sbin/mount -v` omits `(duid.part)` when a filesystem is mounted by `/dev/<disk><part>`,
// whereas `/sbin/dump -u` always writes `<duid>.<part>` to `/etc/dumpdates` whenever the disklabel DUID is non-zero.
func ResolveOpenBSDDeviceDUID(dev, hwDiskNames string) string {
	s := strings.TrimSpace(dev)
	if len(s) == 18 && s[16] == '.' && s[17] >= 'a' && s[17] <= 'p' && isOpenBSDHex16NonZero(s[:16]) {
		return strings.ToLower(s)
	}
	if !strings.HasPrefix(s, "/dev/") {
		return ""
	}
	name := strings.TrimPrefix(s, "/dev/")
	if len(name) < 3 || strings.ContainsRune(name, '/') {
		return ""
	}
	part := name[len(name)-1]
	if part < 'a' || part > 'p' {
		return ""
	}
	disk := name[:len(name)-1]
	if last := disk[len(disk)-1]; last < '0' || last > '9' {
		return ""
	}

	cleanSysctl := strings.Trim(hwDiskNames, " \t\r\n\x00")
	if cleanSysctl == "" {
		return ""
	}
	diskDUIDs := make(map[string]string)
	for _, item := range strings.Split(cleanSysctl, ",") {
		item = strings.TrimSpace(item)
		sep := strings.IndexByte(item, ':')
		if sep <= 0 {
			continue
		}
		dName := strings.TrimSpace(item[:sep])
		dDUID := strings.TrimSpace(item[sep+1:])
		if dName != "" && isOpenBSDHex16NonZero(dDUID) {
			diskDUIDs[dName] = strings.ToLower(dDUID)
		}
	}
	if duid, ok := diskDUIDs[disk]; ok {
		return duid + "." + string(part)
	}
	if len(disk) > 2 && disk[0] == 'r' {
		if duid, ok := diskDUIDs[disk[1:]]; ok {
			return duid + "." + string(part)
		}
	}
	return ""
}

func escapeDumpToken(s string) string {
	s = strings.ReplaceAll(s, " ", "\\040")
	s = strings.ReplaceAll(s, "\t", "\\011")
	return s
}

func unescapeDumpToken(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	s = strings.ReplaceAll(s, "\\040", " ")
	s = strings.ReplaceAll(s, "\\011", "\t")
	return s
}

func (m MountInfo) normalizedSubvolRoot() string {
	sub := strings.TrimSpace(m.SubvolRoot)
	if sub == "" || sub == "." {
		return "/"
	}
	return escapeDumpToken(filepath.Clean(sub))
}

func (m MountInfo) normalizedMountQual() string {
	mp := strings.TrimSpace(m.MountPoint)
	if mp == "" || mp == "." {
		return "/"
	}
	return escapeDumpToken(filepath.Clean(mp))
}

// DumpIdent returns the canonical single-token identifier written to dumpdates for this mount.
func (m MountInfo) DumpIdent() string {
	ident := m.CanonicalDevice
	if ident == "" {
		ident = m.Device
	}
	if m.FSType == "btrfs" {
		return escapeDumpToken(ident) + "[" + m.normalizedSubvolRoot() + "]"
	}
	if m.FSType == "fuse.ceph-fuse" {
		return escapeDumpToken(ident) + "[" + m.normalizedMountQual() + "]"
	}
	return escapeDumpToken(ident)
}

func (m MountInfo) matchDeviceOnly(devIdent string) bool {
	devIdent = strings.TrimSpace(devIdent)
	if devIdent == "" {
		return false
	}
	if devIdent == m.Device || devIdent == m.CanonicalDevice || devIdent == m.RawDevice {
		return true
	}
	if m.DUID != "" && (devIdent == m.DUID || strings.TrimPrefix(devIdent, "UUID=") == m.DUID) {
		return true
	}
	if deriveRawDevice(devIdent) == m.RawDevice && m.RawDevice != "" {
		return true
	}
	if strings.HasPrefix(devIdent, "/dev/") && m.CanonicalDevice != "" {
		if resolved, err := filepath.EvalSymlinks(devIdent); err == nil && resolved == m.CanonicalDevice {
			return true
		}
	}
	return false
}

// MatchesDumpIdent reports whether a dumpdates device/DUID/UUID/LVM/subvolume/dataset/Ceph/srv identifier matches this mount.
func (m MountInfo) MatchesDumpIdent(ident string) bool {
	ident = strings.TrimSpace(ident)
	if ident == "" {
		return false
	}
	if m.FSType == "btrfs" {
		if ident == m.DumpIdent() || ident == m.MountPoint || ident == escapeDumpToken(m.MountPoint) {
			return true
		}
		openIdx := strings.IndexByte(ident, '[')
		if openIdx > 0 && strings.HasSuffix(ident, "]") {
			devPart := ident[:openIdx]
			subPart := ident[openIdx+1 : len(ident)-1]
			if subPart == m.normalizedSubvolRoot() &&
				(m.matchDeviceOnly(devPart) || m.matchDeviceOnly(unescapeDumpToken(devPart))) {
				return true
			}
		}
		return false
	}
	if m.FSType == "fuse.ceph-fuse" {
		return ident == m.DumpIdent() || ident == m.MountPoint || ident == escapeDumpToken(m.MountPoint)
	}
	if ident == m.DumpIdent() || ident == m.MountPoint || ident == escapeDumpToken(m.MountPoint) {
		return true
	}
	if m.matchDeviceOnly(ident) {
		return true
	}
	if unesc := unescapeDumpToken(ident); unesc != ident {
		if unesc == m.MountPoint || m.matchDeviceOnly(unesc) {
			return true
		}
	}
	return false
}

// ResolveMount locates an active mountpoint by path. If multiple entries share the same mountpoint
// (such as Linux rootfs + real block mount), the last (topmost) mount table entry wins.
func ResolveMount(mountPoint string) (*MountInfo, error) {
	if strings.TrimSpace(mountPoint) == "" {
		return nil, errors.New("mountpoint (-m) is empty")
	}
	clean := filepath.Clean(mountPoint)
	mounts, err := ListMounts()
	if err != nil {
		return nil, err
	}
	var matched *MountInfo
	for i := range mounts {
		if mounts[i].MountPoint == clean {
			matched = &mounts[i]
		}
	}
	if matched != nil {
		return matched, nil
	}
	return nil, fmt.Errorf("%s: not mounted", clean)
}

// DumpDateEntry represents a single record in /etc/dumpdates, /var/lib/dumpdates, or /cfg/kerr/dumpdates.
type DumpDateEntry struct {
	Ident   string
	Level   int
	Time    time.Time
	RawLine string
}

func parseDumpDateTimestamp(fields []string) (time.Time, bool) {
	if len(fields) >= 5 {
		s5 := strings.Join(fields[:5], " ")
		if ts, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", s5, time.Local); err == nil {
			if len(fields) >= 6 {
				s6 := strings.Join(fields[:6], " ")
				if tsTZ, errTZ := time.Parse("Mon Jan 2 15:04:05 2006 -0700", s6); errTZ == nil {
					return tsTZ.Local(), true
				}
				if tsMST, errMST := time.ParseInLocation("Mon Jan 2 15:04:05 2006 MST", s6, time.Local); errMST == nil {
					return tsMST, true
				}
			}
			return ts, true
		}
	}
	if len(fields) >= 6 {
		s6 := strings.Join(fields[:6], " ")
		if ts, err := time.ParseInLocation("Mon Jan 2 15:04:05 MST 2006", s6, time.Local); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

// ReadDumpDates parses BSD, Linux, and Plan 9 dumpdates entries while preserving original formatting.
func ReadDumpDates(path string) ([]DumpDateEntry, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultDumpDatesPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var entries []DumpDateEntry
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		lvl, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		if ts, ok := parseDumpDateTimestamp(fields[2:]); ok {
			entries = append(entries, DumpDateEntry{
				Ident:   fields[0],
				Level:   lvl,
				Time:    ts,
				RawLine: rawLine,
			})
		}
	}
	return entries, scanner.Err()
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// FindMatchingDumpDate locates a dumpdates entry for (mnt, level) matching approxTS within 2 minutes
// (accounting for dump(8) startup elapsed seconds between FormatArchiveBase and dump's time(NULL) header).
func FindMatchingDumpDate(entries []DumpDateEntry, mnt *MountInfo, level int, approxTS time.Time) (DumpDateEntry, bool) {
	if mnt == nil {
		return DumpDateEntry{}, false
	}
	const maxSkew = 2 * time.Minute
	var best DumpDateEntry
	bestDelta := maxSkew + time.Second
	found := false

	for _, e := range entries {
		if e.Level != level || !mnt.MatchesDumpIdent(e.Ident) {
			continue
		}
		delta := absDuration(e.Time.Sub(approxTS))
		if delta <= maxSkew && (!found || delta < bestDelta) {
			best = e
			bestDelta = delta
			found = true
		}
	}
	return best, found
}

// PruneDumpDatesAfter reconciles dumpdates in-place for mnt so native `dump(8)` or GEFS increments strictly
// from the shared multi-target baseline (or starts clean when keepMaxLevel < 0 for a promoted Level 0).
func PruneDumpDatesAfter(path string, mnt *MountInfo, keepMaxLevel int, keepRefTime time.Time) error {
	if mnt == nil {
		return nil
	}
	if strings.TrimSpace(path) == "" {
		path = DefaultDumpDatesPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	var keptLines []string
	changed := false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		rawLine := sc.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 7 && !strings.HasPrefix(trimmed, "#") {
			if lvl, lErr := strconv.Atoi(fields[1]); lErr == nil {
				if ts, ok := parseDumpDateTimestamp(fields[2:]); ok && mnt.MatchesDumpIdent(fields[0]) {
					if keepMaxLevel < 0 || lvl > keepMaxLevel || ts.After(keepRefTime.Add(2*time.Minute)) {
						changed = true
						continue
					}
				}
			}
		}
		keptLines = append(keptLines, rawLine)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if !changed {
		return nil
	}

	content := ""
	if len(keptLines) > 0 {
		content = strings.Join(keptLines, "\n") + "\n"
	}
	return os.WriteFile(path, []byte(content), 0664)
}

// UpdateDumpDate records a completed dump timestamp for drivers (such as ZFS, HAMMER2, Btrfs, NILFS2, CephFS, GEFS, and Linux xfsdump)
// that do not write dumpdates directly, clearing any superseded higher-level entries for mnt.
func UpdateDumpDate(path string, mnt *MountInfo, level int, ts time.Time) error {
	if mnt == nil {
		return nil
	}
	if strings.TrimSpace(path) == "" {
		path = DefaultDumpDatesPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	ident := mnt.DumpIdent()

	var keptLines []string
	if raw, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			line := sc.Text()
			fields := strings.Fields(line)
			if len(fields) >= 7 {
				if lvl, lErr := strconv.Atoi(fields[1]); lErr == nil && lvl >= level && mnt.MatchesDumpIdent(fields[0]) {
					continue
				}
			}
			if strings.TrimSpace(line) != "" {
				keptLines = append(keptLines, line)
			}
		}
	}

	newLine := fmt.Sprintf("%-16s %d %s", ident, level, ts.Local().Format(DumpDatesWriteLayout))
	keptLines = append(keptLines, newLine)
	content := strings.Join(keptLines, "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0664)
}

// ReferenceDumpTime implements dump(8)'s incremental rule: for level N > 0,
// find the most recent dump timestamp for this filesystem whose level < N.
func ReferenceDumpTime(dumpDatesPath string, mnt *MountInfo, dumpLevel int) (time.Time, bool, error) {
	if dumpLevel <= 0 {
		return time.Time{}, false, nil
	}
	entries, err := ReadDumpDates(dumpDatesPath)
	if err != nil {
		return time.Time{}, false, err
	}
	var latest time.Time
	found := false
	for _, e := range entries {
		if mnt.MatchesDumpIdent(e.Ident) && e.Level < dumpLevel {
			if !found || e.Time.After(latest) {
				latest = e.Time
				found = true
			}
		}
	}
	return latest, found, nil
}

// inodeModifiedSince evaluates inclusive >= modification/change bounds matching BSD/Linux dump(8) CHANGEDSINCE.
func inodeModifiedSince(mtime, ctime, since time.Time) bool {
	if since.IsZero() {
		return true
	}
	return !mtime.Before(since) || !ctime.Before(since)
}

// ArchiveMeta describes naming and relative object keys for a backup snapshot.
type ArchiveMeta struct {
	BaseName   string    `json:"base_name"`
	DataFile   string    `json:"data_file"`
	DataKey    string    `json:"data_key"`
	DataHMAC   string    `json:"data_hmac"`
	ListFile   string    `json:"list_file"`
	ListKey    string    `json:"list_key"`
	ListHMAC   string    `json:"list_hmac"`
	Client     string    `json:"client"`
	MountSlug  string    `json:"mount_slug"`
	MountGuess string    `json:"mount_guess"`
	Level      int       `json:"level"`
	Timestamp  time.Time `json:"timestamp"`
}

// FormatArchiveBase constructs all object filenames/keys for a new snapshot.
func FormatArchiveBase(ts time.Time, client, mountPoint string, level int) ArchiveMeta {
	cleanMount := filepath.Clean(mountPoint)
	mountSlug := strings.ReplaceAll(cleanMount, "/", "_")
	base := fmt.Sprintf("%s_%s%s_%d", ts.Format(ArchiveTimeLayout), client, mountSlug, level)
	return buildArchiveMeta(base, client, mountSlug, cleanMount, level, ts)
}

func buildArchiveMeta(base, client, mountSlug, mountGuess string, level int, ts time.Time) ArchiveMeta {
	dataFile := base + ".zst.dat"
	listFile := base + "_list.zst.dat"
	return ArchiveMeta{
		BaseName:   base,
		DataFile:   dataFile,
		DataKey:    client + "/" + dataFile,
		DataHMAC:   client + "/" + base + ".hmac",
		ListFile:   listFile,
		ListKey:    client + "/" + listFile,
		ListHMAC:   client + "/" + base + "_list.hmac",
		Client:     client,
		MountSlug:  mountSlug,
		MountGuess: mountGuess,
		Level:      level,
		Timestamp:  ts,
	}
}

// ParseArchiveBase extracts snapshot metadata from a logical object key, physical kerr/-prefixed key, or archive filename.
func ParseArchiveBase(expectedClient, keyOrName string, knownMounts []MountInfo) (ArchiveMeta, bool) {
	s := strings.TrimLeft(strings.TrimSpace(keyOrName), "/")
	if strings.HasPrefix(s, TargetStorageNamespace+"/") && strings.Count(s, "/") >= 2 {
		s = strings.TrimPrefix(s, TargetStorageNamespace+"/")
	}
	var prefixClient string
	if idx := strings.LastIndexByte(s, '/'); idx != -1 {
		prefixClient = s[:idx]
		s = s[idx+1:]
	}

	for _, suffix := range []string{"_list.zst.dat", "_list.hmac", "_list.zst", ".zst.dat", ".hmac"} {
		if strings.HasSuffix(s, suffix) {
			s = strings.TrimSuffix(s, suffix)
			break
		}
	}

	if len(s) < 23 || s[19] != '_' {
		return ArchiveMeta{}, false
	}
	ts, err := time.ParseInLocation(ArchiveTimeLayout, s[:19], time.Local)
	if err != nil {
		return ArchiveMeta{}, false
	}

	rem := s[20:]
	lastUS := strings.LastIndexByte(rem, '_')
	if lastUS <= 0 || lastUS == len(rem)-1 {
		return ArchiveMeta{}, false
	}
	lvl, err := strconv.Atoi(rem[lastUS+1:])
	if err != nil || lvl < 0 || lvl > 9 {
		return ArchiveMeta{}, false
	}

	mid := rem[:lastUS]
	client := expectedClient
	if prefixClient != "" && !strings.Contains(prefixClient, "/") {
		client = prefixClient
	}

	var mountSlug string
	if client != "" && strings.HasPrefix(mid, client+"_") {
		mountSlug = mid[len(client):]
	} else {
		idx := strings.IndexByte(mid, '_')
		if idx <= 0 {
			return ArchiveMeta{}, false
		}
		client = mid[:idx]
		mountSlug = mid[idx:]
	}

	mountGuess := "/"
	if mountSlug != "_" {
		mountGuess = strings.ReplaceAll(mountSlug, "_", "/")
	}
	for _, m := range knownMounts {
		if strings.ReplaceAll(m.MountPoint, "/", "_") == mountSlug {
			mountGuess = m.MountPoint
			break
		}
	}

	return buildArchiveMeta(s, client, mountSlug, mountGuess, lvl, ts), true
}
