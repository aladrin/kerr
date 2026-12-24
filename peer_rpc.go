//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rpcWireMagic     = "KERR-RPC-1 "
	maxRPCFrameBytes = 128 * 1024 * 1024
)

func init() {
	peerCronSyncFn = maybeCronSyncPeers
}

type rpcRequestFrame struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcResponseFrame struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// PeerPingParams configures a `peer.ping` health and `--peer-priv` check.
type PeerPingParams struct {
	Caller   string `json:"caller,omitempty"`
	TestPriv bool   `json:"test_priv,omitempty"`
}

// PeerPingResult reports a peer's sanitized capabilities, policy, and `--peer-priv` status.
type PeerPingResult struct {
	Self        PeerRecord `json:"self"`
	Version     string     `json:"version"`
	Privileged  bool       `json:"privileged"`
	PrivCheckOK bool       `json:"priv_check_ok"`
	PrivNote    string     `json:"priv_note,omitempty"`
}

// PeerSyncParams carries peer registry state and encrypted `.escrow` envelopes during gossip.
type PeerSyncParams struct {
	Caller           string                 `json:"caller,omitempty"`
	Registry         *PeerRegistry          `json:"registry"`
	Escrows          []EscrowEnvelope       `json:"escrows,omitempty"`
	OfferPoolKeyHPKE *EscrowRecipientStanza `json:"offer_pool_key_hpke,omitempty"`
	OfferPoolKeyHex  string                 `json:"offer_pool_key_hex,omitempty"`
	WantPoolKey      bool                   `json:"want_pool_key,omitempty"`
}

// PeerSyncResult returns the remote peer's merged registry and `.escrow` envelopes.
type PeerSyncResult struct {
	Self        PeerRecord             `json:"self"`
	Registry    *PeerRegistry          `json:"registry"`
	Escrows     []EscrowEnvelope       `json:"escrows,omitempty"`
	PoolKeyHPKE *EscrowRecipientStanza `json:"pool_key_hpke,omitempty"`
	PoolKeyHex  string                 `json:"pool_key_hex,omitempty"`
}

type privInstallPoolKeyParams struct {
	SenderClient string                 `json:"sender_client,omitempty"`
	PoolKeyHPKE  *EscrowRecipientStanza `json:"pool_key_hpke,omitempty"`
	PoolKeyHex   string                 `json:"pool_key_hex,omitempty"`
}

type privExportPoolKeyParams struct {
	RecipientClient string            `json:"recipient_client"`
	RecipientPub    PeerP2PPublicKeys `json:"recipient_pub"`
}

type privExportPoolKeyResult struct {
	PoolKeyHPKE *EscrowRecipientStanza `json:"pool_key_hpke,omitempty"`
	PoolKeyHex  string                 `json:"pool_key_hex,omitempty"`
}

// PrivListSnapshotsParams requests snapshot listings from an online Origin peer.
type PrivListSnapshotsParams struct {
	TargetSlot   int  `json:"target_slot,omitempty"`
	ProbeRestore bool `json:"probe_restore,omitempty"`
}

// PrivListSnapshotsResult returns an online Origin peer's snapshots, selected 1-based target slot, and known prefixes.
type PrivListSnapshotsResult struct {
	Self         PeerRecord       `json:"self"`
	SelectedSlot int              `json:"selected_slot,omitempty"`
	Clients      []string         `json:"clients,omitempty"`
	Snapshots    []SnapshotRecord `json:"snapshots,omitempty"`
}

// PrivLoadCatalogParams requests HMAC-verified catalog decryption on an online Origin peer.
type PrivLoadCatalogParams struct {
	Meta          ArchiveMeta `json:"meta"`
	PreferredSlot int         `json:"preferred_slot,omitempty"`
}

// PrivLoadCatalogResult carries zstd-compressed JSONL catalog entries over SSH RPC.
type PrivLoadCatalogResult struct {
	CatalogZstdB64 string `json:"catalog_zstd_b64"`
	EntryCount     int    `json:"entry_count"`
}

// PrivRequestThawParams submits an S3 Glacier RestoreObject request via an online Origin peer.
type PrivRequestThawParams struct {
	TargetSlot int    `json:"target_slot,omitempty"`
	DataKey    string `json:"data_key"`
	Tier       string `json:"tier,omitempty"`
}

// PrivRequestThawResult returns the updated Glacier readiness state.
type PrivRequestThawResult struct {
	State string `json:"state"`
}

type privJobIDParams struct {
	JobID string `json:"job_id"`
}

func selectAndListStoreSnapshots(
	ctx context.Context,
	stores []TargetStore,
	client string,
	knownMounts []MountInfo,
	targetSlot int,
	probeRestore bool,
) ([]SnapshotRecord, []string, int, error) {
	if len(stores) == 0 {
		return nil, nil, max(1, targetSlot), errors.New("no target configured")
	}
	if targetSlot > 0 || len(stores) == 1 {
		st := stores[0]
		clients, _ := st.ListClients(ctx)
		snaps, err := st.ListSnapshots(ctx, client, knownMounts, probeRestore)
		return snaps, clients, st.Slot(), err
	}

	ranked := RankStoresByReadiness(ctx, stores, client, 0)
	var firstErr error
	fallbackSlot := stores[0].Slot()
	if len(ranked) > 0 && ranked[0].Slot > 0 {
		fallbackSlot = ranked[0].Slot
	}

	for _, r := range ranked {
		if r.Rank == TargetRankUnreachable {
			if firstErr == nil && r.Err != nil {
				firstErr = r.Err
			}
			continue
		}
		clients, _ := r.Store.ListClients(ctx)
		snaps, err := r.Store.ListSnapshots(ctx, client, knownMounts, probeRestore)
		if err == nil {
			return snaps, clients, r.Slot, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}

	if firstErr != nil {
		return nil, nil, fallbackSlot, firstErr
	}
	st := ranked[0].Store
	clients, _ := st.ListClients(ctx)
	snaps, err := st.ListSnapshots(ctx, client, knownMounts, probeRestore)
	return snaps, clients, st.Slot(), err
}

func selectStoreForThaw(ctx context.Context, stores []TargetStore, client string, targetSlot int) TargetStore {
	if len(stores) == 0 {
		return nil
	}
	if targetSlot > 0 || len(stores) == 1 {
		return stores[0]
	}
	ranked := RankStoresByReadiness(ctx, stores, client, 0)
	for _, r := range ranked {
		if r.Store.Driver() == TargetTypeS3 && r.Rank != TargetRankUnreachable {
			return r.Store
		}
	}
	for _, r := range ranked {
		if r.Rank != TargetRankUnreachable {
			return r.Store
		}
	}
	return ranked[0].Store
}

func writeRPCFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var line bytes.Buffer
	line.Grow(len(rpcWireMagic) + len(payload) + 1)
	line.WriteString(rpcWireMagic)
	line.Write(payload)
	line.WriteByte('\n')
	_, err = w.Write(line.Bytes())
	return err
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, fmt.Errorf("RPC frame exceeds maximum size (%d bytes)", maxBytes)
			}
			buf = append(buf, frag...)
		}
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				return buf, nil
			}
			return nil, err
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

func readRPCFrameJSON(br *bufio.Reader) ([]byte, error) {
	var stray []string
	for {
		rawLine, err := readBoundedLine(br, maxRPCFrameBytes)
		if err != nil {
			if err == io.EOF && len(stray) > 0 {
				return nil, fmt.Errorf("unexpected remote output before RPC frame: %s", strings.Join(stray, " | "))
			}
			return nil, err
		}
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			continue
		}
		if bytes.HasPrefix(trimmed, []byte(rpcWireMagic)) {
			return bytes.TrimSpace(trimmed[len(rpcWireMagic):]), nil
		}
		if len(stray) < 3 {
			stray = append(stray, string(trimmed))
		}
	}
}

// ============================================================================
// SERVER PLANES: `--peer-stdio` (PLANE 1) & `--peer-priv` (PLANE 2)
// ============================================================================

func loadAllLocalEscrows(cfg *Config) []EscrowEnvelope {
	entries, err := os.ReadDir(cfg.PeersDir())
	if err != nil {
		return nil
	}
	var out []EscrowEnvelope
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".escrow") {
			continue
		}
		client := strings.TrimSuffix(de.Name(), ".escrow")
		if env, lErr := LoadEscrowEnvelope(cfg, client); lErr == nil && env != nil {
			out = append(out, *env)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Client < out[j].Client })
	return out
}

func resolveUnprivSelfRecord(cfg *Config, reg *PeerRegistry) PeerRecord {
	var rec PeerRecord
	resolved := false
	if reg != nil {
		if sc := strings.TrimSpace(reg.SelfClient); sc != "" {
			if existing, ok := reg.Peers[sc]; ok {
				existing.Online = true
				existing.LastSeen = time.Now()
				rec = existing
				resolved = true
			} else {
				cpCfg := cfg.Clone()
				cpCfg.Client = sc
				rec = BuildSelfPeerRecord(cpCfg, reg)
				resolved = true
			}
		} else {
			selfClient := cfg.EffectiveClient()
			if existing, ok := reg.Peers[selfClient]; ok {
				existing.Online = true
				existing.LastSeen = time.Now()
				rec = existing
				resolved = true
			} else if len(reg.Peers) == 1 {
				for _, only := range reg.Peers {
					if only.Host == "" {
						only.Online = true
						only.LastSeen = time.Now()
						rec = only
						resolved = true
					}
				}
			}
		}
	}
	if !resolved {
		rec = BuildSelfPeerRecord(cfg, reg)
	}
	if !rec.P2PPublic.HasAny() {
		if pub, ok := LoadSelfP2PPublicBundle(cfg); ok {
			rec.P2PPublic = pub
		}
	}
	return rec
}

func callLocalPeerPriv(ctx context.Context, configPath, method string, params any, out any) error {
	cmds, err := buildPrivHelperCmds(ctx, "", configPath)
	if err != nil {
		return err
	}
	var rawParams json.RawMessage
	if params != nil {
		b, mErr := json.Marshal(params)
		if mErr != nil {
			return mErr
		}
		rawParams = b
	}
	var reqBuf bytes.Buffer
	if err := writeRPCFrame(&reqBuf, rpcRequestFrame{
		ID:     1,
		Method: method,
		Params: rawParams,
	}); err != nil {
		return err
	}
	reqBytes := reqBuf.Bytes()

	var frameJSON []byte
	var lastErr error
	for _, cmd := range cmds {
		cmd.Stdin = bytes.NewReader(reqBytes)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if runErr == nil {
			fBytes, fErr := readRPCFrameJSON(bufio.NewReader(&stdout))
			if fErr == nil {
				frameJSON = fBytes
				lastErr = nil
				break
			}
			lastErr = fmt.Errorf("read peer-priv response (%s): %w", method, fErr)
			break
		}
		if fBytes, fErr := readRPCFrameJSON(bufio.NewReader(&stdout)); fErr == nil {
			frameJSON = fBytes
			lastErr = nil
			break
		}
		errTxt := strings.TrimSpace(stderr.String())
		if errTxt != "" {
			lastErr = fmt.Errorf("peer-priv (%s): %w (%s)", method, runErr, errTxt)
		} else {
			lastErr = fmt.Errorf("peer-priv (%s): %w", method, runErr)
		}
	}
	if lastErr != nil {
		return lastErr
	}

	var resp rpcResponseFrame
	if err := json.Unmarshal(frameJSON, &resp); err != nil {
		return fmt.Errorf("decode peer-priv response (%s): %w", method, err)
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("unmarshal peer-priv result (%s): %w", method, err)
		}
	}
	return nil
}

func dispatchPrivAction(ctx context.Context, eng *Engine, method string, rawParams json.RawMessage) (any, error) {
	cfg := eng.ConfigSnapshot()
	if hasLocalConfigAccess(cfg) {
		return executePrivMethodInProcess(ctx, eng, method, rawParams)
	}
	if method != "priv.refresh_escrow" {
		if reg, err := LoadPeerRegistry(cfg); err == nil {
			selfRec := resolveUnprivSelfRecord(cfg, reg)
			if NormalizePeerAccess(selfRec.PeerAccess) == PeerAccessEscrowOnly {
				return nil, errors.New("remote operation denied: host peer_access is escrow_only")
			}
		}
	}
	var rawResult json.RawMessage
	if err := callLocalPeerPriv(ctx, eng.ConfigPath(), method, rawParams, &rawResult); err != nil {
		return nil, err
	}
	return rawResult, nil
}

func executePrivMethodInProcess(ctx context.Context, eng *Engine, method string, rawParams json.RawMessage) (any, error) {
	cfg, err := LoadConfig(eng.ConfigPath())
	if err != nil {
		return nil, err
	}
	if !hasLocalConfigAccess(cfg) {
		return nil, errors.New("kerr --peer-priv requires root privileges")
	}
	eng.ApplyRuntimeConfig(cfg)
	if err := EnsureDirs(cfg); err != nil {
		return nil, err
	}
	_ = ensurePeersStoragePerms(cfg)

	if method == "priv.refresh_escrow" {
		selfRec, rErr := RefreshSelfPeerState(ctx, cfg, "")
		if rErr != nil {
			return nil, rErr
		}
		return selfRec, nil
	}

	access := cfg.EffectivePeerAccess()
	if access == PeerAccessEscrowOnly {
		return nil, errors.New("remote operation denied: host peer_access is escrow_only")
	}

	switch method {
	case "priv.ping":
		selfRec, rErr := RefreshSelfPeerState(ctx, cfg, "")
		if rErr != nil {
			return nil, rErr
		}
		return PeerPingResult{
			Self:        selfRec,
			Version:     Version(),
			Privileged:  true,
			PrivCheckOK: true,
			PrivNote:    fmt.Sprintf("privileged helper active (peer_access=%s, p2p=%s)", access, selfRec.P2PPublic.ShortBadge()),
		}, nil

	case "priv.install_pool_key":
		if cfg.EffectivePeerTrustMode() != PeerTrustUnlocked {
			return nil, errors.New("host peer_trust_mode is sealed; refusing pool.key install")
		}
		var p privInstallPoolKeyParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		rawHex := strings.TrimSpace(p.PoolKeyHex)
		if p.PoolKeyHPKE != nil {
			ks, kErr := EnsurePeerP2PKeySet(cfg, true)
			if kErr != nil {
				return nil, kErr
			}
			decHex, oErr := OpenPoolKeyWithLocal(
				ks,
				p.SenderClient,
				cfg.EffectiveClient(),
				*p.PoolKeyHPKE,
				cfg.EffectivePeerPQAllowECFallback(),
			)
			ks.Wipe()
			if oErr != nil {
				return nil, oErr
			}
			rawHex = decHex
		} else if rawHex != "" && !cfg.EffectivePeerPQAllowECFallback() {
			return nil, ErrP2PECFallbackDisabled
		}
		km, kErr := InstallPoolKeyHex(cfg, rawHex, false)
		if kErr != nil {
			return nil, kErr
		}
		fp := km.Fingerprint()
		km.Wipe()
		_, _ = RefreshSelfPeerState(ctx, cfg, "")
		return map[string]string{"pool_key_fp": fp}, nil

	case "priv.export_pool_key":
		if cfg.EffectivePeerTrustMode() != PeerTrustUnlocked {
			return nil, errors.New("host peer_trust_mode is sealed; refusing pool.key export")
		}
		var p privExportPoolKeyParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		createIfMissing := !p.RecipientPub.HasKEM()
		poolKM, pErr := EnsurePoolKey(cfg, createIfMissing)
		if pErr != nil {
			return privExportPoolKeyResult{}, nil
		}
		defer poolKM.Wipe()
		hexBytes, hErr := poolKM.EncodeHex()
		if hErr != nil {
			return nil, hErr
		}
		defer clear(hexBytes)
		hexStr := strings.TrimSpace(string(hexBytes))

		if p.RecipientPub.HasKEM() {
			stanza, sErr := SealPoolKeyForPeer(
				p.RecipientPub,
				cfg.EffectiveClient(),
				p.RecipientClient,
				hexStr,
				cfg.EffectivePeerPQAllowECFallback(),
			)
			if sErr != nil {
				return nil, sErr
			}
			return privExportPoolKeyResult{PoolKeyHPKE: stanza}, nil
		}
		if !cfg.EffectivePeerPQAllowECFallback() {
			return nil, ErrP2PECFallbackDisabled
		}
		return privExportPoolKeyResult{PoolKeyHex: hexStr}, nil

	case "priv.list_snapshots":
		var p PrivListSnapshotsParams
		if len(rawParams) > 0 {
			if err := json.Unmarshal(rawParams, &p); err != nil {
				return nil, err
			}
		}
		selfRec, _ := RefreshSelfPeerState(ctx, cfg, "")
		stores, sErr := eng.SelectStores(ctx, p.TargetSlot)
		if sErr != nil {
			return nil, sErr
		}
		mounts, _ := ListMounts()
		selfClient := cfg.EffectiveClient()
		snaps, rawClients, selectedSlot, lErr := selectAndListStoreSnapshots(ctx, stores, selfClient, mounts, p.TargetSlot, p.ProbeRestore)
		if lErr != nil {
			return nil, lErr
		}
		seenClients := make(map[string]bool, len(rawClients))
		var allClients []string
		for _, c := range rawClients {
			if !seenClients[c] {
				seenClients[c] = true
				allClients = append(allClients, c)
			}
		}
		sort.Strings(allClients)
		return PrivListSnapshotsResult{
			Self:         selfRec,
			SelectedSlot: selectedSlot,
			Clients:      allClients,
			Snapshots:    snaps,
		}, nil

	case "priv.load_catalog":
		var p PrivLoadCatalogParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		selfClient := cfg.EffectiveClient()
		if p.Meta.Client != "" && p.Meta.Client != selfClient && access != PeerAccessFull {
			return nil, fmt.Errorf("catalog delegation restricted to local client %s", selfClient)
		}
		if p.Meta.Client == "" {
			p.Meta.Client = selfClient
		}
		compressed, _, lErr := eng.LoadCatalogZstd(ctx, p.Meta, p.PreferredSlot)
		if lErr != nil {
			return nil, lErr
		}
		entryCnt, _ := countEntriesInZstd(compressed)
		return PrivLoadCatalogResult{
			CatalogZstdB64: base64.StdEncoding.EncodeToString(compressed),
			EntryCount:     entryCnt,
		}, nil

	case "priv.request_thaw":
		var p PrivRequestThawParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		selfClient := cfg.EffectiveClient()
		if !strings.HasPrefix(strings.TrimLeft(p.DataKey, "/"), selfClient+"/") {
			return nil, fmt.Errorf("thaw key %q does not belong to %s", p.DataKey, selfClient)
		}
		slot := max(0, p.TargetSlot)
		stores, sErr := eng.SelectStores(ctx, slot)
		if sErr != nil || len(stores) == 0 {
			if sErr != nil {
				return nil, sErr
			}
			return nil, errors.New("target store unavailable")
		}
		st := selectStoreForThaw(ctx, stores, selfClient, slot)
		state, tErr := st.RequestThaw(ctx, p.DataKey, cfg.EffectiveTier(p.Tier), DefaultRestoreDays)
		if tErr != nil {
			return nil, tErr
		}
		return PrivRequestThawResult{State: state}, nil

	case "priv.enqueue_restore":
		var spec PeerRestoreJobSpec
		if err := json.Unmarshal(rawParams, &spec); err != nil {
			return nil, err
		}
		if access == PeerAccessSandbox {
			spec.SandboxConfined = true
			spec.Mode = RestoreModeNewPath
		}
		job, qErr := eng.EnqueuePeerRestoreJob(spec)
		if qErr != nil {
			return nil, qErr
		}
		if dErr := eng.DispatchJobWorker(ctx, job.ID); dErr != nil {
			return nil, dErr
		}
		return job, nil

	case "priv.enqueue_restore_deferred":
		var spec PeerRestoreJobSpec
		if err := json.Unmarshal(rawParams, &spec); err != nil {
			return nil, err
		}
		if access == PeerAccessSandbox {
			spec.SandboxConfined = true
			spec.Mode = RestoreModeNewPath
		}
		job, qErr := eng.EnqueuePeerRestoreJob(spec)
		if qErr != nil {
			return nil, qErr
		}
		eng.ensureJobThawRequested(ctx, job.ID, nil)
		for _, j := range eng.JobsSnapshot() {
			if j.ID == job.ID {
				cp := j
				return &cp, nil
			}
		}
		return job, nil

	case "priv.start_job":
		var p privJobIDParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := eng.LoadJobs(); err != nil {
			return nil, err
		}
		eng.reconcileDependentJobs(ctx)
		for _, j := range eng.JobsSnapshot() {
			if j.ID == p.JobID {
				if (j.Status == JobQueued || j.Status == JobThawing) &&
					!eng.isJobBlockedByDependency(j) &&
					(j.WorkerPID <= 0 || !isProcessAliveKerr(j.WorkerPID)) {
					if dErr := eng.DispatchJobWorker(ctx, j.ID); dErr != nil {
						return nil, dErr
					}
				}
				break
			}
		}
		return map[string]string{"started": p.JobID}, nil

	case "priv.list_jobs":
		if err := eng.LoadJobs(); err != nil {
			return nil, err
		}
		return eng.JobsSnapshot(), nil

	case "priv.poll_jobs":
		if err := eng.LoadJobs(); err != nil {
			return nil, err
		}
		eng.reconcileDependentJobs(ctx)
		jobs := eng.JobsSnapshot()
		for i := len(jobs) - 1; i >= 0; i-- {
			j := jobs[i]
			if (j.Status == JobQueued || j.Status == JobThawing) &&
				!eng.isJobBlockedByDependency(j) &&
				(j.WorkerPID <= 0 || !isProcessAliveKerr(j.WorkerPID)) {
				_ = eng.DispatchJobWorker(ctx, j.ID)
			}
		}
		return eng.JobsSnapshot(), nil

	case "priv.cancel_job":
		var p privJobIDParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := eng.CancelJob(p.JobID); err != nil {
			return nil, err
		}
		return map[string]string{"cancelled": p.JobID}, nil

	case "priv.retry_job":
		var p privJobIDParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := eng.RetryJob(ctx, p.JobID); err != nil {
			return nil, err
		}
		return map[string]string{"retried": p.JobID}, nil

	case "priv.delete_job":
		var p privJobIDParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := eng.DeleteJob(p.JobID); err != nil {
			return nil, err
		}
		return map[string]string{"deleted": p.JobID}, nil

	default:
		return nil, fmt.Errorf("unknown privileged RPC method %q", method)
	}
}

func handlePeerStdioMethod(ctx context.Context, eng *Engine, caller string, method string, rawParams json.RawMessage) (any, error) {
	cfg := eng.ConfigSnapshot()
	hasAccess := hasLocalConfigAccess(cfg)

	switch method {
	case "peer.ping":
		var p PeerPingParams
		if len(rawParams) > 0 {
			_ = json.Unmarshal(rawParams, &p)
		}
		var selfRec PeerRecord
		if hasAccess {
			var rErr error
			selfRec, rErr = RefreshSelfPeerState(ctx, cfg, "")
			if rErr != nil {
				reg, _ := LoadPeerRegistry(cfg)
				selfRec = BuildSelfPeerRecord(cfg, reg)
			}
		} else {
			reg, _ := LoadPeerRegistry(cfg)
			selfRec = resolveUnprivSelfRecord(cfg, reg)
		}

		res := PeerPingResult{
			Self:       selfRec,
			Version:    Version(),
			Privileged: hasAccess,
		}
		if p.TestPriv {
			if NormalizePeerAccess(selfRec.PeerAccess) == PeerAccessEscrowOnly {
				res.PrivCheckOK = false
				res.PrivNote = "peer_access=escrow_only (registry/escrow sync only)"
			} else if hasAccess {
				res.PrivCheckOK = true
				res.PrivNote = fmt.Sprintf("in-process root (peer_access=%s, p2p=%s)", selfRec.PeerAccess, selfRec.P2PPublic.ShortBadge())
			} else {
				var privPing PeerPingResult
				if err := callLocalPeerPriv(ctx, eng.ConfigPath(), "priv.ping", nil, &privPing); err != nil {
					res.PrivCheckOK = false
					res.PrivNote = err.Error()
				} else {
					res.Self = privPing.Self
					res.PrivCheckOK = true
					res.PrivNote = privPing.PrivNote
				}
			}
		}
		return res, nil

	case "peer.sync":
		var p PeerSyncParams
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}

		senderID := strings.TrimSpace(p.Caller)
		if senderID == "" {
			senderID = strings.TrimSpace(caller)
		}
		if p.OfferPoolKeyHPKE != nil || strings.TrimSpace(p.OfferPoolKeyHex) != "" {
			_, _ = dispatchPrivAction(ctx, eng, "priv.install_pool_key", mustMarshalRaw(privInstallPoolKeyParams{
				SenderClient: senderID,
				PoolKeyHPKE:  p.OfferPoolKeyHPKE,
				PoolKeyHex:   p.OfferPoolKeyHex,
			}))
		}

		// Phase 1: Merge incoming peer registry (including P2P public keys) and verify incoming .escrow bundles.
		peerRegMu.Lock()
		localReg, err := LoadPeerRegistry(cfg)
		if err != nil {
			peerRegMu.Unlock()
			return nil, err
		}
		var selfRec PeerRecord
		if hasAccess {
			selfRec = BuildSelfPeerRecord(cfg, localReg)
		} else {
			selfRec = resolveUnprivSelfRecord(cfg, localReg)
		}

		var callerPub PeerP2PPublicKeys
		if p.Registry != nil {
			if p.Registry.PassphraseSeq > localReg.PassphraseSeq && p.Registry.PassphraseID != "" {
				localReg.PassphraseSalt = p.Registry.PassphraseSalt
				localReg.PassphraseID = p.Registry.PassphraseID
				localReg.PassphraseSeq = p.Registry.PassphraseSeq
			}
			for _, incRec := range p.Registry.Peers {
				if incRec.Client == selfRec.Client {
					continue
				}
				MergePeerRecord(localReg, incRec, false)
			}
		}
		if senderID != "" {
			if cRec, ok := localReg.Peers[senderID]; ok {
				callerPub = cRec.P2PPublic
			}
		}

		for i := range p.Escrows {
			env := p.Escrows[i]
			saved, sErr := SaveEscrowEnvelopeWithRegistry(cfg, localReg, &env, false)
			if sErr == nil && saved {
				if rec, ok := localReg.Peers[env.Client]; ok {
					rec.HasEscrow = true
					if env.EscrowSeq >= rec.EscrowSeq {
						rec.EscrowSeq = env.EscrowSeq
						rec.EscrowKEM = env.KEMMode
						rec.EscrowSigAlg = env.SigAlg
						rec.PassphraseID = env.PassphraseID
					}
					localReg.Peers[env.Client] = rec
				}
			}
		}

		if selfRec.Client != "" {
			MergePeerRecord(localReg, selfRec, false)
		}
		if sErr := SavePeerRegistry(cfg, localReg); sErr != nil {
			peerRegMu.Unlock()
			return nil, sErr
		}
		peerRegMu.Unlock()

		// Phase 2: Refresh self.escrow so newly merged peer P2P KEM public keys receive HPKE recipient stanzas immediately.
		if hasAccess {
			if refreshed, rErr := RefreshSelfPeerState(ctx, cfg, ""); rErr == nil {
				selfRec = refreshed
			}
		} else if NormalizePeerTrustMode(selfRec.TrustMode) == PeerTrustUnlocked {
			_, _ = dispatchPrivAction(ctx, eng, "priv.refresh_escrow", nil)
		}

		// Phase 3: Snapshot merged registry and updated .escrow bundles to return to caller.
		peerRegMu.Lock()
		localReg, err = LoadPeerRegistry(cfg)
		if err != nil {
			peerRegMu.Unlock()
			return nil, err
		}
		if !hasAccess {
			selfRec = resolveUnprivSelfRecord(cfg, localReg)
		}
		if selfRec.Client != "" {
			MergePeerRecord(localReg, selfRec, false)
			_ = SavePeerRegistry(cfg, localReg)
		}
		if senderID != "" && !callerPub.HasKEM() {
			if cRec, ok := localReg.Peers[senderID]; ok {
				callerPub = cRec.P2PPublic
			}
		}
		escrows := loadAllLocalEscrows(cfg)
		regSnap := *localReg
		regSnap.SelfClient = ""
		peerRegMu.Unlock()

		out := PeerSyncResult{
			Self:     selfRec,
			Registry: &regSnap,
			Escrows:  escrows,
		}
		if p.WantPoolKey && NormalizePeerTrustMode(selfRec.TrustMode) == PeerTrustUnlocked && senderID != "" {
			rawExp, eErr := dispatchPrivAction(ctx, eng, "priv.export_pool_key", mustMarshalRaw(privExportPoolKeyParams{
				RecipientClient: senderID,
				RecipientPub:    callerPub,
			}))
			if eErr == nil && rawExp != nil {
				if exported, ok := rawExp.(privExportPoolKeyResult); ok {
					out.PoolKeyHPKE = exported.PoolKeyHPKE
					out.PoolKeyHex = exported.PoolKeyHex
				} else if rawJSON, ok := rawExp.(json.RawMessage); ok {
					var exported privExportPoolKeyResult
					if json.Unmarshal(rawJSON, &exported) == nil {
						out.PoolKeyHPKE = exported.PoolKeyHPKE
						out.PoolKeyHex = exported.PoolKeyHex
					}
				}
			}
		}
		return out, nil

	default:
		if strings.HasPrefix(method, "priv.") {
			return dispatchPrivAction(ctx, eng, method, rawParams)
		}
		return nil, fmt.Errorf("unsupported peer RPC method %q", method)
	}
}

func mustMarshalRaw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ServePeerStdioStream processes framed JSON-RPC requests on `in` and writes responses to `out`.
func ServePeerStdioStream(ctx context.Context, eng *Engine, caller string, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64*1024)
	var writeMu sync.Mutex

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		frameJSON, err := readRPCFrameJSON(br)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		var req rpcRequestFrame
		if uErr := json.Unmarshal(frameJSON, &req); uErr != nil {
			writeMu.Lock()
			_ = writeRPCFrame(out, rpcResponseFrame{Error: "malformed RPC request: " + uErr.Error()})
			writeMu.Unlock()
			continue
		}

		resVal, mErr := handlePeerStdioMethod(ctx, eng, caller, req.Method, req.Params)
		var resp rpcResponseFrame
		resp.ID = req.ID
		if mErr != nil {
			resp.Error = mErr.Error()
		} else if resVal != nil {
			if raw, ok := resVal.(json.RawMessage); ok {
				resp.Result = raw
			} else {
				b, jErr := json.Marshal(resVal)
				if jErr != nil {
					resp.Error = jErr.Error()
				} else {
					resp.Result = b
				}
			}
		}

		writeMu.Lock()
		wErr := writeRPCFrame(out, resp)
		writeMu.Unlock()
		if wErr != nil {
			return wErr
		}
	}
}

// RunPeerPrivOneShot handles a single privileged `--peer-priv` request frame on `stdin`/`stdout`.
func RunPeerPrivOneShot(ctx context.Context, eng *Engine, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64*1024)
	frameJSON, err := readRPCFrameJSON(br)
	if err != nil {
		return err
	}
	var req rpcRequestFrame
	if err := json.Unmarshal(frameJSON, &req); err != nil {
		return writeRPCFrame(out, rpcResponseFrame{Error: err.Error()})
	}
	resVal, mErr := executePrivMethodInProcess(ctx, eng, req.Method, req.Params)
	resp := rpcResponseFrame{ID: req.ID}
	if mErr != nil {
		resp.Error = mErr.Error()
	} else if resVal != nil {
		b, jErr := json.Marshal(resVal)
		if jErr != nil {
			resp.Error = jErr.Error()
		} else {
			resp.Result = b
		}
	}
	return writeRPCFrame(out, resp)
}

// ============================================================================
// PERSISTENT SSH STDIO CLIENT & POOL ORCHESTRATION
// ============================================================================

// PeerRPCClient maintains a single kept-open `ssh <peer> kerr --peer-stdio` pipe for sub-ms RPC calls.
type PeerRPCClient struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	stderr *bytes.Buffer
	nextID atomic.Uint64
	closed atomic.Bool
}

func buildRemotePeerStdioCmd(peer PeerRecord, caller string, barePlan9 bool) string {
	kerrBin := peer.EffectiveKerrBin()
	cleanCaller := strings.TrimSpace(caller)
	if cleanCaller == "" {
		cleanCaller = "peer"
	}
	if barePlan9 || peer.Capabilities.OS == "plan9" || strings.HasPrefix(peer.Host, "tcp!") {
		return fmt.Sprintf("%s --peer-stdio --peer-caller=%s", kerrBin, cleanCaller)
	}
	qCaller := shellSingleQuote(cleanCaller)
	if kerrBin == "kerr" {
		return sshRemotePathInit +
			fmt.Sprintf("if [ -x /usr/local/sbin/kerr ]; then exec /usr/local/sbin/kerr --peer-stdio --peer-caller=%s; else exec kerr --peer-stdio --peer-caller=%s; fi",
				qCaller, qCaller)
	}
	return sshRemotePathInit + fmt.Sprintf("exec %s --peer-stdio --peer-caller=%s", shellSingleQuote(kerrBin), qCaller)
}

// DialPeerRPC opens an SSH stdio RPC session to `peer`.
func DialPeerRPC(cfg *Config, peer PeerRecord, barePlan9 bool) (*PeerRPCClient, error) {
	if strings.TrimSpace(peer.Host) == "" {
		return nil, fmt.Errorf("peer %s has no SSH host configured", peer.Client)
	}
	sshBin, err := resolvePlatformSSHBinary()
	if err != nil {
		return nil, err
	}
	sshKey := strings.TrimSpace(peer.SSHKey)
	if sshKey == "" && cfg != nil {
		sshKey = cfg.EffectivePeerSSHKey()
	}
	khPath := ""
	caller := "peer"
	if cfg != nil {
		khPath = cfg.PeerKnownHostsPath()
		caller = cfg.EffectiveClient()
	}
	remoteCmd := buildRemotePeerStdioCmd(peer, caller, barePlan9)
	cmd := buildPlatformPeerSSHCmd(context.Background(), sshBin, peer.Host, peer.EffectivePort(), peer.EffectiveUser(), sshKey, khPath, remoteCmd)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("attach peer ssh stdin: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, fmt.Errorf("attach peer ssh stdout: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = stdoutPipe.Close()
		return nil, fmt.Errorf("start ssh to %s: %w", peer.EndpointDisplay(), err)
	}

	return &PeerRPCClient{
		cmd:    cmd,
		stdin:  stdinPipe,
		stdout: bufio.NewReaderSize(stdoutPipe, 64*1024),
		stderr: &stderrBuf,
	}, nil
}

// Close terminates the underlying SSH stdio session.
func (c *PeerRPCClient) Close() error {
	if c == nil || !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = c.stdin.Close()
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}
	return nil
}

// Call executes a single framed JSON-RPC request/response round-trip honoring `ctx`.
func (c *PeerRPCClient) Call(ctx context.Context, method string, params any, out any) error {
	if c == nil || c.closed.Load() {
		return io.EOF
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return io.EOF
	}
	var rawParams json.RawMessage
	if params != nil {
		if passthrough, ok := params.(json.RawMessage); ok {
			rawParams = passthrough
		} else {
			b, mErr := json.Marshal(params)
			if mErr != nil {
				return mErr
			}
			rawParams = b
		}
	}

	reqID := c.nextID.Add(1)
	reqFrame := rpcRequestFrame{
		ID:     reqID,
		Method: method,
		Params: rawParams,
	}

	type callOutcome struct {
		resp rpcResponseFrame
		err  error
	}
	doneCh := make(chan callOutcome, 1)

	go func() {
		if wErr := writeRPCFrame(c.stdin, reqFrame); wErr != nil {
			doneCh <- callOutcome{err: wErr}
			return
		}
		frameBytes, rErr := readRPCFrameJSON(c.stdout)
		if rErr != nil {
			errTxt := strings.TrimSpace(c.stderr.String())
			if errTxt != "" {
				doneCh <- callOutcome{err: fmt.Errorf("%w (%s)", rErr, errTxt)}
			} else {
				doneCh <- callOutcome{err: rErr}
			}
			return
		}
		var resp rpcResponseFrame
		if uErr := json.Unmarshal(frameBytes, &resp); uErr != nil {
			doneCh <- callOutcome{err: uErr}
			return
		}
		doneCh <- callOutcome{resp: resp}
	}()

	select {
	case <-ctx.Done():
		_ = c.Close()
		return ctx.Err()
	case outcome := <-doneCh:
		if outcome.err != nil {
			_ = c.Close()
			return outcome.err
		}
		if outcome.resp.ID != reqID {
			_ = c.Close()
			return fmt.Errorf("RPC response ID mismatch (%d != %d)", outcome.resp.ID, reqID)
		}
		if outcome.resp.Error != "" {
			return errors.New(outcome.resp.Error)
		}
		if out != nil && len(outcome.resp.Result) > 0 {
			if uErr := json.Unmarshal(outcome.resp.Result, out); uErr != nil {
				return fmt.Errorf("unmarshal RPC result (%s): %w", method, uErr)
			}
		}
		return nil
	}
}

func (e *Engine) callPeerRPC(ctx context.Context, peer PeerRecord, method string, params any, out any) error {
	cfg := e.ConfigSnapshot()
	cacheKey := strings.TrimSpace(peer.Client)

	if cacheKey != "" {
		e.peerMu.RLock()
		existing, ok := e.rpcClients[cacheKey]
		e.peerMu.RUnlock()
		if ok {
			if client, cOK := existing.(*PeerRPCClient); cOK && !client.closed.Load() {
				err := client.Call(ctx, method, params, out)
				if err == nil {
					return nil
				}
				if !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "broken pipe") && !strings.Contains(err.Error(), "closed pipe") {
					return err
				}
			}
			e.peerMu.Lock()
			delete(e.rpcClients, cacheKey)
			e.peerMu.Unlock()
		}
	}

	client, err := DialPeerRPC(cfg, peer, false)
	if err != nil {
		return err
	}
	callErr := client.Call(ctx, method, params, out)
	if callErr != nil && peer.Capabilities.OS == "" && runtime.GOOS != "plan9" {
		_ = client.Close()
		if retryClient, rErr := DialPeerRPC(cfg, peer, true); rErr == nil {
			if rCallErr := retryClient.Call(ctx, method, params, out); rCallErr == nil {
				client = retryClient
				callErr = nil
			} else {
				_ = retryClient.Close()
			}
		}
	}
	if callErr != nil {
		_ = client.Close()
		return callErr
	}

	if cacheKey != "" {
		e.peerMu.Lock()
		if prev, exists := e.rpcClients[cacheKey]; exists && prev != nil {
			_ = prev.Close()
		}
		e.rpcClients[cacheKey] = client
		e.peerMu.Unlock()
	} else {
		_ = client.Close()
	}
	return nil
}

func (e *Engine) evictPeerRPC(client string) {
	clean := strings.TrimSpace(client)
	if clean == "" {
		return
	}
	e.peerMu.Lock()
	if c, ok := e.rpcClients[clean]; ok && c != nil {
		_ = c.Close()
		delete(e.rpcClients, clean)
	}
	e.peerMu.Unlock()
}

// SyncWithPeer performs bidirectional registry and `.escrow` replication with `peer`.
func (e *Engine) SyncWithPeer(ctx context.Context, peer PeerRecord, enrollUnlocked bool) (*PeerRecord, error) {
	cfg := e.ConfigSnapshot()
	hasAccess := hasLocalConfigAccess(cfg)
	allowEC := cfg.EffectivePeerPQAllowECFallback()

	// Persist any P2P public keys discovered during peer.ping prior to RefreshSelfPeerState
	// so self.escrow immediately includes an MLKEM768-X25519 (or X25519 fallback) recipient stanza for peer.
	if peer.Client != "" && peer.P2PPublic.HasAny() {
		peerRegMu.Lock()
		if preReg, pErr := LoadPeerRegistry(cfg); pErr == nil {
			if MergePeerRecord(preReg, peer, true) {
				_ = SavePeerRegistry(cfg, preReg)
			}
		}
		peerRegMu.Unlock()
	}

	_, _ = RefreshSelfPeerState(ctx, cfg, "")

	peerRegMu.Lock()
	localReg, err := LoadPeerRegistry(cfg)
	if err != nil {
		peerRegMu.Unlock()
		return nil, err
	}
	remotePub := peer.P2PPublic
	if !remotePub.HasKEM() && peer.Client != "" {
		if existing, ok := localReg.Peers[peer.Client]; ok {
			remotePub = existing.P2PPublic
		}
	}
	localRegCopy := *localReg
	localRegCopy.SelfClient = ""
	localEscrows := loadAllLocalEscrows(cfg)
	peerRegMu.Unlock()

	var (
		offerPoolHPKE *EscrowRecipientStanza
		offerPoolHex  string
		wantPool      bool
	)
	if enrollUnlocked && hasAccess && cfg.EffectivePeerTrustMode() == PeerTrustUnlocked {
		if remotePub.HasKEM() {
			// Only wrap a pre-existing legacy pool.key via HPKE if one exists on disk; V2 peers otherwise rely on per-peer HPKE stanzas.
			if poolKM, pErr := EnsurePoolKey(cfg, false); pErr == nil {
				if hexBytes, hErr := poolKM.EncodeHex(); hErr == nil {
					stanza, sErr := SealPoolKeyForPeer(remotePub, cfg.EffectiveClient(), peer.Client, strings.TrimSpace(string(hexBytes)), allowEC)
					clear(hexBytes)
					if sErr == nil {
						offerPoolHPKE = stanza
					}
				}
				poolKM.Wipe()
			}
			wantPool = true
		} else if allowEC {
			// Rolling-upgrade fallback for legacy V1 (0.2.27) unlocked peers advertising no P2P KEM key.
			if poolKM, pErr := EnsurePoolKey(cfg, true); pErr == nil {
				if hexBytes, hErr := poolKM.EncodeHex(); hErr == nil {
					offerPoolHex = strings.TrimSpace(string(hexBytes))
					clear(hexBytes)
				}
				poolKM.Wipe()
			}
			wantPool = true
		}
	}

	var syncRes PeerSyncResult
	err = e.callPeerRPC(ctx, peer, "peer.sync", PeerSyncParams{
		Caller:           cfg.EffectiveClient(),
		Registry:         &localRegCopy,
		Escrows:          localEscrows,
		OfferPoolKeyHPKE: offerPoolHPKE,
		OfferPoolKeyHex:  offerPoolHex,
		WantPoolKey:      wantPool,
	}, &syncRes)

	peerRegMu.Lock()
	regNow, lErr := LoadPeerRegistry(cfg)
	if lErr != nil {
		peerRegMu.Unlock()
		return nil, lErr
	}
	if err != nil {
		if existing, ok := regNow.Peers[peer.Client]; ok {
			existing.Online = false
			existing.LastSyncErr = err.Error()
			regNow.Peers[peer.Client] = existing
			_ = SavePeerRegistry(cfg, regNow)
		}
		peerRegMu.Unlock()
		return nil, err
	}

	if hasAccess && cfg.EffectivePeerTrustMode() == PeerTrustUnlocked {
		if syncRes.PoolKeyHPKE != nil {
			if ks, kErr := EnsurePeerP2PKeySet(cfg, true); kErr == nil {
				if decHex, oErr := OpenPoolKeyWithLocal(ks, syncRes.Self.Client, cfg.EffectiveClient(), *syncRes.PoolKeyHPKE, allowEC); oErr == nil {
					if km, iErr := InstallPoolKeyHex(cfg, decHex, false); iErr == nil {
						km.Wipe()
					}
				}
				ks.Wipe()
			}
		} else if syncRes.PoolKeyHex != "" && allowEC {
			if km, iErr := InstallPoolKeyHex(cfg, syncRes.PoolKeyHex, false); iErr == nil {
				km.Wipe()
			}
		}
	}

	remoteSelf := syncRes.Self.Clone()
	remoteSelf.Host = peer.Host
	remoteSelf.Port = peer.EffectivePort()
	remoteSelf.User = peer.User
	remoteSelf.SSHKey = peer.SSHKey
	remoteSelf.KerrBin = peer.KerrBin
	remoteSelf.Online = true
	remoteSelf.LastSeen = time.Now()
	remoteSelf.LastSyncErr = ""

	prevRemotePub := regNow.Peers[remoteSelf.Client].P2PPublic
	newKEMDiscovered := !prevRemotePub.HasKEM() && remoteSelf.P2PPublic.HasKEM()

	if syncRes.Registry != nil {
		if syncRes.Registry.PassphraseSeq > regNow.PassphraseSeq && syncRes.Registry.PassphraseID != "" {
			regNow.PassphraseSalt = syncRes.Registry.PassphraseSalt
			regNow.PassphraseID = syncRes.Registry.PassphraseID
			regNow.PassphraseSeq = syncRes.Registry.PassphraseSeq
		}
		for _, rec := range syncRes.Registry.Peers {
			if rec.Client == cfg.EffectiveClient() || rec.Client == remoteSelf.Client {
				continue
			}
			if !regNow.Peers[rec.Client].P2PPublic.HasKEM() && rec.P2PPublic.HasKEM() {
				newKEMDiscovered = true
			}
			MergePeerRecord(regNow, rec, false)
		}
	}

	MergePeerRecord(regNow, remoteSelf, true)

	for i := range syncRes.Escrows {
		env := syncRes.Escrows[i]
		saved, sErr := SaveEscrowEnvelopeWithRegistry(cfg, regNow, &env, false)
		if sErr == nil && saved {
			if rec, ok := regNow.Peers[env.Client]; ok {
				rec.HasEscrow = true
				if env.EscrowSeq >= rec.EscrowSeq {
					rec.EscrowSeq = env.EscrowSeq
					rec.EscrowKEM = env.KEMMode
					rec.EscrowSigAlg = env.SigAlg
					rec.PassphraseID = env.PassphraseID
				}
				regNow.Peers[env.Client] = rec
			}
		}
	}

	if err := SavePeerRegistry(cfg, regNow); err != nil {
		peerRegMu.Unlock()
		return nil, err
	}
	updated := regNow.Peers[remoteSelf.Client]
	peerRegMu.Unlock()

	if newKEMDiscovered && hasAccess && cfg.EffectivePeerTrustMode() == PeerTrustUnlocked {
		_, _ = RefreshSelfPeerState(ctx, cfg, "")
	}
	return &updated, nil
}

// EnrollPeer probes, authenticates, exchanges registry/escrow state, and saves a new peer in `peers.json`.
func (e *Engine) EnrollPeer(ctx context.Context, endpointSpec, sshKeyOverride, kerrBinOverride, passphrase string) (*PeerRecord, *PeerPingResult, error) {
	user, host, port, err := ParsePeerEndpointSpec(endpointSpec)
	if err != nil {
		return nil, nil, err
	}
	cfg := e.ConfigSnapshot()
	if _, err := RefreshSelfPeerState(ctx, cfg, passphrase); err != nil {
		return nil, nil, err
	}

	cand := PeerRecord{
		Host:    host,
		Port:    port,
		User:    user,
		SSHKey:  strings.TrimSpace(sshKeyOverride),
		KerrBin: strings.TrimSpace(kerrBinOverride),
	}

	var pingRes PeerPingResult
	if err := e.callPeerRPC(ctx, cand, "peer.ping", PeerPingParams{
		Caller:   cfg.EffectiveClient(),
		TestPriv: true,
	}, &pingRes); err != nil {
		return nil, nil, err
	}
	if pingRes.Self.Client == "" {
		return nil, nil, errors.New("remote peer returned an empty client identifier")
	}
	if pingRes.Self.Client == cfg.EffectiveClient() {
		return nil, nil, fmt.Errorf("remote peer reports identical client ID %q as self (each pool host must have a unique client ID)", pingRes.Self.Client)
	}

	cand = pingRes.Self.Clone()
	cand.Host = host
	cand.Port = port
	cand.User = user
	cand.SSHKey = strings.TrimSpace(sshKeyOverride)
	cand.KerrBin = strings.TrimSpace(kerrBinOverride)
	cand.Online = true
	cand.LastSeen = time.Now()

	syncedRec, err := e.SyncWithPeer(ctx, cand, cfg.EffectivePeerTrustMode() == PeerTrustUnlocked)
	if err != nil {
		return nil, &pingRes, err
	}
	return syncedRec, &pingRes, nil
}

// ProbePeer tests live `--peer-stdio` and `--peer-priv` health and updates `peers.json`.
func (e *Engine) ProbePeer(ctx context.Context, client string) (*PeerPingResult, time.Duration, error) {
	cfg := e.ConfigSnapshot()
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return nil, 0, err
	}
	peer, ok := reg.Peers[strings.TrimSpace(client)]
	if !ok {
		return nil, 0, fmt.Errorf("peer %q not found in registry", client)
	}
	start := time.Now()
	var pingRes PeerPingResult
	callErr := e.callPeerRPC(ctx, peer, "peer.ping", PeerPingParams{
		Caller:   cfg.EffectiveClient(),
		TestPriv: true,
	}, &pingRes)
	rtt := time.Since(start)

	peerRegMu.Lock()
	if regNow, lErr := LoadPeerRegistry(cfg); lErr == nil {
		if cur, exists := regNow.Peers[peer.Client]; exists {
			if callErr != nil {
				cur.Online = false
				cur.LastSyncErr = callErr.Error()
				regNow.Peers[peer.Client] = cur
			} else {
				merged := pingRes.Self.Clone()
				merged.Host = cur.Host
				merged.Port = cur.Port
				merged.User = cur.User
				merged.SSHKey = cur.SSHKey
				merged.KerrBin = cur.KerrBin
				merged.Online = true
				merged.LastSeen = time.Now()
				merged.LastSyncErr = ""
				MergePeerRecord(regNow, merged, true)
			}
			_ = SavePeerRegistry(cfg, regNow)
		}
	}
	peerRegMu.Unlock()

	if callErr != nil {
		return nil, rtt, callErr
	}
	return &pingRes, rtt, nil
}

// SyncAllPeers synchronizes `peers.json` and `.escrow` bundles across all configured SSH peers.
func (e *Engine) SyncAllPeers(ctx context.Context) (int, []string) {
	cfg := e.ConfigSnapshot()
	_, _ = RefreshSelfPeerState(ctx, cfg, "")
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return 0, []string{err.Error()}
	}

	selfClient := cfg.EffectiveClient()
	var targets []PeerRecord
	for _, p := range reg.Peers {
		if p.Client == selfClient || strings.TrimSpace(p.Host) == "" {
			continue
		}
		targets = append(targets, p.Clone())
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Client < targets[j].Client })

	synced := 0
	var errs []string
	for _, p := range targets {
		opCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		_, sErr := e.SyncWithPeer(opCtx, p, false)
		cancel()
		if sErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p.Client, sErr))
		} else {
			synced++
		}
	}
	if len(targets) > 0 && hasLocalConfigAccess(cfg) {
		_ = writeAtomic0600(cfg.PeerSyncStampFile(), []byte(time.Now().Format(time.RFC3339)+"\n"))
	}
	return synced, errs
}

func maybeCronSyncPeers(ctx context.Context, eng *Engine) {
	cfg := eng.ConfigSnapshot()
	reg, err := LoadPeerRegistry(cfg)
	if err != nil || len(reg.Peers) == 0 {
		return
	}
	hasRemote := false
	for _, p := range reg.Peers {
		if p.Client != cfg.EffectiveClient() && strings.TrimSpace(p.Host) != "" {
			hasRemote = true
			break
		}
	}
	if !hasRemote {
		_, _ = RefreshSelfPeerState(ctx, cfg, "")
		return
	}
	stamp := cfg.PeerSyncStampFile()
	if st, sErr := os.Stat(stamp); sErr == nil && time.Since(st.ModTime()) < DefaultPeerSyncInterval {
		return
	}
	synced, errs := eng.SyncAllPeers(ctx)
	if len(errs) > 0 {
		Logf(cfg, "peer-sync: synced=%d errors=%s", synced, strings.Join(errs, "; "))
	} else if synced > 0 {
		Logf(cfg, "peer-sync: synchronized registry & escrow with %d peer(s)", synced)
	}
}

// UpdatePeerEndpoint edits an existing peer's SSH connection settings in `peers.json`.
func (e *Engine) UpdatePeerEndpoint(client, host string, port int, user, sshKey, kerrBin string) error {
	cfg := e.ConfigSnapshot()
	cleanClient, err := validatePeerClientName(client)
	if err != nil {
		return err
	}
	if host != "" {
		if err := validateSafeSSHToken("host", host); err != nil {
			return err
		}
	}
	if user != "" {
		if err := validateSafeSSHToken("user", user); err != nil {
			return err
		}
	}

	peerRegMu.Lock()
	defer peerRegMu.Unlock()

	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	rec, ok := reg.Peers[cleanClient]
	if !ok {
		return fmt.Errorf("peer %q not found", cleanClient)
	}
	rec.Host = strings.TrimSpace(host)
	rec.Port = port
	rec.User = strings.TrimSpace(user)
	rec.SSHKey = strings.TrimSpace(sshKey)
	rec.KerrBin = strings.TrimSpace(kerrBin)
	reg.Peers[cleanClient] = rec
	if err := SavePeerRegistry(cfg, reg); err != nil {
		return err
	}
	e.evictPeerRPC(cleanClient)
	return nil
}

// RemovePeer deletes a peer from `peers.json`, optionally unlinks its cached `.escrow` artifact,
// and re-seals local unlocked escrow so the removed peer is excluded from future HPKE recipient stanzas.
func (e *Engine) RemovePeer(client string, purgeEscrow bool) error {
	cfg := e.ConfigSnapshot()
	cleanClient, err := validatePeerClientName(client)
	if err != nil {
		return err
	}
	if cleanClient == cfg.EffectiveClient() {
		return errors.New("cannot remove self from peer registry")
	}
	e.evictPeerRPC(cleanClient)
	e.ClearUnsealedPeers(cleanClient)

	peerRegMu.Lock()
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		peerRegMu.Unlock()
		return err
	}
	delete(reg.Peers, cleanClient)
	if purgeEscrow {
		_ = os.Remove(cfg.PeerEscrowPath(cleanClient))
	}
	saveErr := SavePeerRegistry(cfg, reg)
	peerRegMu.Unlock()
	if saveErr != nil {
		return saveErr
	}
	if hasLocalConfigAccess(cfg) && cfg.EffectivePeerTrustMode() == PeerTrustUnlocked {
		_, _ = RefreshSelfPeerState(context.Background(), cfg, "")
	}
	return nil
}

// RotatePoolPassphrase rotates all local and cached `"sealed"` `.escrow` bundles and replicates them to online peers.
func (e *Engine) RotatePoolPassphrase(ctx context.Context, oldPassphrase, newPassphrase string) ([]string, int, string, error) {
	cfg := e.ConfigSnapshot()
	rotated, passID, err := RotatePoolPassphraseLocal(ctx, cfg, oldPassphrase, newPassphrase)
	if err != nil {
		return nil, 0, "", err
	}
	synced, _ := e.SyncAllPeers(ctx)
	return rotated, synced, passID, nil
}

// ============================================================================
// 3-ROLE CONTROLLER (`C`) -> ORIGIN (`O`) -> DESTINATION (`D`) OPERATIONS
// ============================================================================

// ListOriginSnapshotsWithSlot lists snapshots for `originClient` via live SSH delegation (`ONLINE`)
// or target/escrow fallback (`ESCROW`), dynamically selecting the highest-ranked ready target when `targetSlot == 0`
// and returning the chosen 1-based slot number.
func (e *Engine) ListOriginSnapshotsWithSlot(ctx context.Context, originClient string, targetSlot int, probeRestore bool) ([]SnapshotRecord, []string, int, string, error) {
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	cleanOrigin := strings.TrimSpace(originClient)
	if cleanOrigin == "" || cleanOrigin == selfClient {
		stores, err := e.SelectStores(ctx, targetSlot)
		if err != nil || len(stores) == 0 {
			if err != nil {
				return nil, nil, max(1, targetSlot), "SELF", err
			}
			return nil, nil, max(1, targetSlot), "SELF", errors.New("no target configured")
		}
		mounts, _ := ListMounts()
		snaps, clients, selSlot, err := selectAndListStoreSnapshots(ctx, stores, selfClient, mounts, targetSlot, probeRestore)
		return snaps, clients, selSlot, "SELF", err
	}

	reg, _ := LoadPeerRegistry(cfg)
	if reg != nil {
		if peer, ok := reg.Peers[cleanOrigin]; ok && strings.TrimSpace(peer.Host) != "" && NormalizePeerAccess(peer.PeerAccess) != PeerAccessEscrowOnly {
			var res PrivListSnapshotsResult
			rpcErr := e.callPeerRPC(ctx, peer, "priv.list_snapshots", PrivListSnapshotsParams{
				TargetSlot:   targetSlot,
				ProbeRestore: probeRestore,
			}, &res)
			if rpcErr == nil {
				peerRegMu.Lock()
				if regNow, lErr := LoadPeerRegistry(cfg); lErr == nil {
					res.Self.Host = peer.Host
					res.Self.Port = peer.Port
					res.Self.User = peer.User
					res.Self.SSHKey = peer.SSHKey
					res.Self.KerrBin = peer.KerrBin
					res.Self.Online = true
					res.Self.LastSeen = time.Now()
					res.Self.LastSyncErr = ""
					MergePeerRecord(regNow, res.Self, true)
					_ = SavePeerRegistry(cfg, regNow)
				}
				peerRegMu.Unlock()
				selSlot := res.SelectedSlot
				if selSlot <= 0 {
					if targetSlot > 0 {
						selSlot = targetSlot
					} else if len(res.Snapshots) > 0 && res.Snapshots[0].TargetSlot > 0 {
						selSlot = res.Snapshots[0].TargetSlot
					} else {
						selSlot = 1
					}
				}
				return res.Snapshots, res.Clients, selSlot, "ONLINE", nil
			}
			peerRegMu.Lock()
			if regNow, lErr := LoadPeerRegistry(cfg); lErr == nil {
				if cur, exists := regNow.Peers[cleanOrigin]; exists {
					cur.Online = false
					cur.LastSyncErr = rpcErr.Error()
					regNow.Peers[cleanOrigin] = cur
					_ = SavePeerRegistry(cfg, regNow)
				}
			}
			peerRegMu.Unlock()
		}
	}

	stores, err := e.StoresForOrigin(ctx, cleanOrigin, targetSlot, nil)
	if err != nil || len(stores) == 0 {
		if err != nil {
			return nil, nil, max(1, targetSlot), "ESCROW", err
		}
		return nil, nil, max(1, targetSlot), "ESCROW", fmt.Errorf("no target stores available for %s", cleanOrigin)
	}
	var knownMounts []MountInfo
	if reg != nil {
		if peer, ok := reg.Peers[cleanOrigin]; ok {
			for _, pm := range peer.Mounts {
				knownMounts = append(knownMounts, MountInfo{
					MountPoint: pm.MountPoint,
					FSType:     pm.FSType,
				})
			}
		}
	}
	snaps, clients, selSlot, err := selectAndListStoreSnapshots(ctx, stores, cleanOrigin, knownMounts, targetSlot, probeRestore)
	modeBadge := "TARGET"
	if reg != nil {
		if _, ok := reg.Peers[cleanOrigin]; ok {
			modeBadge = "ESCROW"
		}
	}
	return snaps, clients, selSlot, modeBadge, err
}

// ListOriginSnapshots lists snapshots for `originClient` via live SSH delegation (`ONLINE`) or target/escrow fallback (`ESCROW`).
func (e *Engine) ListOriginSnapshots(ctx context.Context, originClient string, targetSlot int, probeRestore bool) ([]SnapshotRecord, []string, string, error) {
	snaps, clients, _, modeBadge, err := e.ListOriginSnapshotsWithSlot(ctx, originClient, targetSlot, probeRestore)
	return snaps, clients, modeBadge, err
}

// EnsureOriginCatalogIndex opens or builds a low-RAM KERRIDX1 catalog index for meta,
// checking local disk cache first, delegating raw zstd bytes over SSH to an online Origin peer
// when sealed, and falling back to direct target store verification.
func (e *Engine) EnsureOriginCatalogIndex(ctx context.Context, meta ArchiveMeta, preferredSlot int) (*CatalogIndex, error) {
	if idx, ok := e.tryOpenLocalCatalogIndex(meta); ok {
		return idx, nil
	}
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()

	if meta.Client != "" && meta.Client != selfClient {
		reg, _ := LoadPeerRegistry(cfg)
		if reg != nil {
			if peer, ok := reg.Peers[meta.Client]; ok && strings.TrimSpace(peer.Host) != "" && NormalizePeerAccess(peer.PeerAccess) != PeerAccessEscrowOnly {
				var res PrivLoadCatalogResult
				if err := e.callPeerRPC(ctx, peer, "priv.load_catalog", PrivLoadCatalogParams{
					Meta:          meta,
					PreferredSlot: preferredSlot,
				}, &res); err == nil && res.CatalogZstdB64 != "" {
					if compressed, dErr := base64.StdEncoding.DecodeString(res.CatalogZstdB64); dErr == nil {
						if idx, iErr := e.IndexCatalogZstdBytes(meta, compressed); iErr == nil {
							return idx, nil
						}
					}
				}
			}
		}
	}
	return e.EnsureCatalogIndex(ctx, meta, preferredSlot)
}

// LoadOriginCatalog loads and verifies a snapshot catalog, delegating over SSH to an online Origin peer
// when the peer's key is sealed (zero passphrase required while Origin is online).
func (e *Engine) LoadOriginCatalog(ctx context.Context, meta ArchiveMeta, preferredSlot int) ([]CatalogEntry, error) {
	idx, err := e.EnsureOriginCatalogIndex(ctx, meta, preferredSlot)
	if err != nil {
		return nil, err
	}
	return idx.ReadAllEntries()
}

// RequestOriginThaw submits a Glacier RestoreObject request via online Origin delegation or direct target fallback.
func (e *Engine) RequestOriginThaw(ctx context.Context, snap SnapshotRecord, targetSlot int, tier string) (string, error) {
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	slot := targetSlot
	if slot <= 0 && snap.TargetSlot > 0 {
		slot = snap.TargetSlot
	}
	if slot < 0 {
		slot = 0
	}

	if snap.Meta.Client != "" && snap.Meta.Client != selfClient {
		if reg, err := LoadPeerRegistry(cfg); err == nil && reg != nil {
			if peer, ok := reg.Peers[snap.Meta.Client]; ok && strings.TrimSpace(peer.Host) != "" && NormalizePeerAccess(peer.PeerAccess) != PeerAccessEscrowOnly {
				var res PrivRequestThawResult
				if rErr := e.callPeerRPC(ctx, peer, "priv.request_thaw", PrivRequestThawParams{
					TargetSlot: slot,
					DataKey:    snap.Meta.DataKey,
					Tier:       tier,
				}, &res); rErr == nil && res.State != "" {
					return res.State, nil
				}
			}
		}
	}

	stores, err := e.StoresForOrigin(ctx, snap.Meta.Client, slot, nil)
	if err != nil || len(stores) == 0 {
		if err != nil {
			return "", err
		}
		return "", errors.New("target store unavailable")
	}
	st := selectStoreForThaw(ctx, stores, snap.Meta.Client, slot)
	return st.RequestThaw(ctx, snap.Meta.DataKey, cfg.EffectiveTier(tier), DefaultRestoreDays)
}

func (e *Engine) dispatchPoolRestoreInternal(ctx context.Context, destClient string, spec PeerRestoreJobSpec, deferred bool) (*RestoreJob, error) {
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" {
		cleanDest = selfClient
	}
	cleanOrigin := strings.TrimSpace(spec.OriginClient)
	if cleanOrigin == "" {
		cleanOrigin = strings.TrimSpace(spec.Archive.Client)
	}
	if cleanOrigin == "" {
		cleanOrigin = selfClient
	}
	spec.OriginClient = cleanOrigin
	spec.Controller = selfClient

	if cleanDest != cleanOrigin {
		spec.Mode = RestoreModeNewPath
	}

	if cleanDest == selfClient {
		if cleanOrigin != selfClient {
			keyHex, targets, err := e.ExportOriginCredentials(ctx, cleanOrigin)
			if err != nil {
				return nil, err
			}
			spec.ForeignKeyHex = keyHex
			spec.ForeignTargets = targets
		}
		job, err := e.EnqueuePeerRestoreJob(spec)
		spec.ForeignKeyHex = ""
		spec.ForeignTargets = nil
		if err != nil {
			return nil, err
		}
		if deferred {
			e.ensureJobThawRequested(ctx, job.ID, nil)
			for _, j := range e.JobsSnapshot() {
				if j.ID == job.ID {
					cp := j
					return &cp, nil
				}
			}
			return job, nil
		}
		if err := e.DispatchJobWorker(ctx, job.ID); err != nil {
			return nil, err
		}
		return job, nil
	}

	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return nil, err
	}
	destPeer, ok := reg.Peers[cleanDest]
	if !ok || strings.TrimSpace(destPeer.Host) == "" {
		return nil, fmt.Errorf("destination peer %q has no configured SSH endpoint", cleanDest)
	}
	if NormalizePeerAccess(destPeer.PeerAccess) == PeerAccessEscrowOnly {
		return nil, fmt.Errorf("destination peer %q has peer_access=escrow_only (remote restores disabled)", cleanDest)
	}

	if cleanDest != cleanOrigin {
		keyHex, targets, cErr := e.ExportOriginCredentials(ctx, cleanOrigin)
		if cErr != nil {
			return nil, cErr
		}
		if !destPeer.P2PPublic.HasKEM() {
			var pingRes PeerPingResult
			if e.callPeerRPC(ctx, destPeer, "peer.ping", PeerPingParams{Caller: selfClient}, &pingRes) == nil && pingRes.Self.P2PPublic.HasKEM() {
				destPeer.P2PPublic = pingRes.Self.P2PPublic
				peerRegMu.Lock()
				if regNow, lErr := LoadPeerRegistry(cfg); lErr == nil {
					if cur, exists := regNow.Peers[cleanDest]; exists {
						cur.P2PPublic = destPeer.P2PPublic
						regNow.Peers[cleanDest] = cur
						_ = SavePeerRegistry(cfg, regNow)
					}
				}
				peerRegMu.Unlock()
			}
		}

		allowEC := cfg.EffectivePeerPQAllowECFallback()
		if destPeer.P2PPublic.HasKEM() {
			creds := ForeignCredsPayload{
				OriginClient: cleanOrigin,
				MasterKeyHex: keyHex,
				Targets:      targets,
			}
			stanza, sErr := SealForeignCredsForPeer(destPeer.P2PPublic, cleanDest, spec.Archive.BaseName, creds, allowEC)
			creds.Wipe()
			if sErr != nil {
				return nil, fmt.Errorf("seal foreign restore credentials to %s: %w", cleanDest, sErr)
			}
			spec.ForeignCredsHPKE = stanza
			spec.ForeignKeyHex = ""
			spec.ForeignTargets = nil
		} else {
			if !allowEC {
				return nil, fmt.Errorf("destination peer %s advertises no P2P KEM public key: %w", cleanDest, ErrP2PECFallbackDisabled)
			}
			spec.ForeignKeyHex = keyHex
			spec.ForeignTargets = targets
		}
	}

	rpcMethod := "priv.enqueue_restore"
	if deferred {
		rpcMethod = "priv.enqueue_restore_deferred"
	}
	var remoteJob RestoreJob
	err = e.callPeerRPC(ctx, destPeer, rpcMethod, spec, &remoteJob)
	spec.ForeignCredsHPKE = nil
	spec.ForeignKeyHex = ""
	spec.ForeignTargets = nil
	if err != nil {
		return nil, err
	}
	return &remoteJob, nil
}

// DispatchPoolRestore dispatches a 3-role (`Controller -> Origin -> Destination`) restore job locally or over SSH RPC.
func (e *Engine) DispatchPoolRestore(ctx context.Context, destClient string, spec PeerRestoreJobSpec) (*RestoreJob, error) {
	return e.dispatchPoolRestoreInternal(ctx, destClient, spec, false)
}

// DispatchPoolRestoreDeferred enqueues a restore job without immediately starting an extraction worker,
// pre-submitting any S3 Glacier thaw request on destClient so multi-archive chains execute strictly in order.
func (e *Engine) DispatchPoolRestoreDeferred(ctx context.Context, destClient string, spec PeerRestoreJobSpec) (*RestoreJob, error) {
	return e.dispatchPoolRestoreInternal(ctx, destClient, spec, true)
}

// StartPeerRestoreJob launches the detached worker for jobID on self or a remote Destination peer,
// falling back to priv.poll_jobs if a remote peer is running an older binary without priv.start_job.
func (e *Engine) StartPeerRestoreJob(ctx context.Context, destClient, jobID string) error {
	cfg := e.ConfigSnapshot()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" || cleanDest == cfg.EffectiveClient() {
		_ = e.LoadJobs()
		e.reconcileDependentJobs(ctx)
		for _, j := range e.JobsSnapshot() {
			if j.ID == jobID {
				if (j.Status == JobQueued || j.Status == JobThawing) &&
					!e.isJobBlockedByDependency(j) &&
					(j.WorkerPID <= 0 || !isProcessAliveKerr(j.WorkerPID)) {
					return e.DispatchJobWorker(ctx, jobID)
				}
				return nil
			}
		}
		return fmt.Errorf("restore job %q not found", jobID)
	}

	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	peer, ok := reg.Peers[cleanDest]
	if !ok || strings.TrimSpace(peer.Host) == "" {
		return fmt.Errorf("peer %q has no SSH endpoint", cleanDest)
	}
	err = e.callPeerRPC(ctx, peer, "priv.start_job", privJobIDParams{JobID: jobID}, nil)
	if err != nil && strings.Contains(err.Error(), "unknown privileged RPC method") {
		_, fErr := e.FetchPeerJobs(ctx, cleanDest, true)
		return fErr
	}
	return err
}

// WaitForPeerRestoreJob polls destClient until jobID reaches COMPLETED, THAWING, FAILED, or CANCELLED,
// preventing lock races between consecutive levels of a remote `-R <dest_peer> -X` chain restore.
func (e *Engine) WaitForPeerRestoreJob(ctx context.Context, destClient, jobID string) (*RestoreJob, error) {
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" {
		cleanDest = e.ConfigSnapshot().EffectiveClient()
	}
	for poll := 0; ; poll++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		nudge := poll > 0 && poll%8 == 0
		jobs, err := e.FetchPeerJobs(ctx, cleanDest, nudge)
		if err != nil {
			return nil, err
		}
		for i := range jobs {
			if jobs[i].ID != jobID {
				continue
			}
			cp := jobs[i]
			switch cp.Status {
			case JobCompleted, JobThawing:
				return &cp, nil
			case JobFailed:
				msg := strings.TrimSpace(cp.Error)
				if msg == "" {
					msg = cp.Message
				}
				return &cp, fmt.Errorf("restore job %s failed on %s: %s", jobID, cleanDest, msg)
			case JobCancelled:
				return &cp, fmt.Errorf("restore job %s cancelled on %s", jobID, cleanDest)
			}
			break
		}
		delay := 300 * time.Millisecond
		if poll >= 15 {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// FetchPeerJobs retrieves the restore job queue from `self` or a remote Destination peer.
func (e *Engine) FetchPeerJobs(ctx context.Context, destClient string, pollPending bool) ([]RestoreJob, error) {
	cfg := e.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" || cleanDest == selfClient {
		if pollPending {
			_ = e.PollAndRunPendingJobs(ctx)
		} else {
			_ = e.LoadJobs()
		}
		return e.JobsSnapshot(), nil
	}

	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return nil, err
	}
	peer, ok := reg.Peers[cleanDest]
	if !ok || strings.TrimSpace(peer.Host) == "" {
		return nil, fmt.Errorf("peer %q has no SSH endpoint", cleanDest)
	}
	method := "priv.list_jobs"
	if pollPending {
		method = "priv.poll_jobs"
	}
	var jobs []RestoreJob
	if err := e.callPeerRPC(ctx, peer, method, nil, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// CancelPeerJob cancels an active or queued restore job on `self` or a remote Destination peer.
func (e *Engine) CancelPeerJob(ctx context.Context, destClient, jobID string) error {
	cfg := e.ConfigSnapshot()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" || cleanDest == cfg.EffectiveClient() {
		return e.CancelJob(jobID)
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	peer, ok := reg.Peers[cleanDest]
	if !ok {
		return fmt.Errorf("peer %q not found", cleanDest)
	}
	return e.callPeerRPC(ctx, peer, "priv.cancel_job", privJobIDParams{JobID: jobID}, nil)
}

// RetryPeerJob retries a FAILED or CANCELLED restore job on `self` or a remote Destination peer.
func (e *Engine) RetryPeerJob(ctx context.Context, destClient, jobID string) error {
	cfg := e.ConfigSnapshot()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" || cleanDest == cfg.EffectiveClient() {
		return e.RetryJob(ctx, jobID)
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	peer, ok := reg.Peers[cleanDest]
	if !ok {
		return fmt.Errorf("peer %q not found", cleanDest)
	}
	return e.callPeerRPC(ctx, peer, "priv.retry_job", privJobIDParams{JobID: jobID}, nil)
}

// DeletePeerJob deletes a terminal restore job record (and `.lease`) on `self` or a remote Destination peer.
func (e *Engine) DeletePeerJob(ctx context.Context, destClient, jobID string) error {
	cfg := e.ConfigSnapshot()
	cleanDest := strings.TrimSpace(destClient)
	if cleanDest == "" || cleanDest == cfg.EffectiveClient() {
		return e.DeleteJob(jobID)
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil {
		return err
	}
	peer, ok := reg.Peers[cleanDest]
	if !ok {
		return fmt.Errorf("peer %q not found", cleanDest)
	}
	return e.callPeerRPC(ctx, peer, "priv.delete_job", privJobIDParams{JobID: jobID}, nil)
}
