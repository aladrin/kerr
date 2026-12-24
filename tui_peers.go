//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const viewPeersIdx = viewPeers

type peerModalKind int

const (
	peerModalNone peerModalKind = iota
	peerModalOriginPicker
	peerModalDestPicker
	peerModalJobsHostPicker
	peerModalOnboarding
	peerModalInspect
	peerModalHostKeyConfirm
	peerModalConfirmRemove
)

type peerPromptKind int

const (
	peerPromptNone peerPromptKind = iota
	peerPromptSandboxRoot
	peerPromptAddEndpoint
	peerPromptAddSSHKey
	peerPromptEnrollPassphrase
	peerPromptEditEndpoint
	peerPromptEditSSHKey
	peerPromptEditKerrBin
	peerPromptUnsealPeer
	peerPromptUnsealOrigin
	peerPromptPasswdOld
	peerPromptPasswdNew1
	peerPromptPasswdNew2
)

type originCandidate struct {
	Client     string
	IsSelf     bool
	Managed    bool
	Online     bool
	OSArch     string
	TrustBadge string
	StateBadge string
	NeedUnseal bool
}

type tuiPeerState struct {
	reg             *PeerRegistry
	originModeBadge string // SELF | ONLINE | ESCROW | TARGET
	destClient      string // Restore Destination D (defaults to Origin O when online, else self)
	jobsHost        string // Monitored host in View 2 (defaults to self)
	remoteJobs      []RestoreJob
	remoteJobsErr   string

	// View 4: Peer Registry table cursor
	peerSelected int
	peerScroll   int

	// Active modal state
	modal           peerModalKind
	modalSelected   int
	modalScroll     int
	originItems     []originCandidate
	destItems       []RestoreDestCandidate
	jobsHostItems   []string
	onboardingLines []string
	onboardingKey   string
	onboardingPubs  string
	inspectClient   string
	removeClient    string

	// Multi-step enrollment / edit / passphrase prompt state
	promptKind       peerPromptKind
	promptTitle      string
	promptBuf        string
	promptMasked     bool
	pendingEndpoint  string
	pendingSSHKey    string
	pendingKerrBin   string
	pendingHostFP    string
	pendingKnownLine string
	pendingPeerID    string
	pendingOldPass   string
	pendingNewPass1  string
	reopenBrowser    bool
}

func (p *tuiPeerState) init(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	if hasLocalConfigAccess(cfg) {
		_, _ = RefreshSelfPeerState(s.ctx, cfg, "")
	}
	reg, err := LoadPeerRegistry(cfg)
	if err != nil || reg == nil {
		reg = &PeerRegistry{
			Version: PeerRegistryVersion,
			Peers:   make(map[string]PeerRecord),
		}
	}
	p.reg = reg
	p.originModeBadge = "SELF"
	p.destClient = selfClient
	p.jobsHost = selfClient
}

func (p *tuiPeerState) reloadRegistry(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	reg, err := LoadPeerRegistry(cfg)
	if err == nil && reg != nil {
		p.reg = reg
	} else if p.reg == nil {
		p.reg = &PeerRegistry{
			Version: PeerRegistryVersion,
			Peers:   make(map[string]PeerRecord),
		}
	}
}

func (p *tuiPeerState) hasActiveOverlay() bool {
	return p.modal != peerModalNone || p.promptKind != peerPromptNone
}

func (p *tuiPeerState) effectiveDestClient(s *tuiState) string {
	if strings.TrimSpace(p.destClient) != "" {
		return p.destClient
	}
	return s.eng.ConfigSnapshot().EffectiveClient()
}

func (p *tuiPeerState) effectiveJobsHost(s *tuiState) string {
	if strings.TrimSpace(p.jobsHost) != "" {
		return p.jobsHost
	}
	return s.eng.ConfigSnapshot().EffectiveClient()
}

func (p *tuiPeerState) sortedPeerRecords(cfg *Config) []PeerRecord {
	selfClient := cfg.EffectiveClient()
	byClient := make(map[string]PeerRecord)
	if p.reg != nil {
		for k, rec := range p.reg.Peers {
			byClient[k] = rec.Clone()
		}
	}
	if _, ok := byClient[selfClient]; !ok {
		byClient[selfClient] = BuildSelfPeerRecord(cfg, p.reg)
	}
	out := make([]PeerRecord, 0, len(byClient))
	for _, rec := range byClient {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Client == selfClient) != (out[j].Client == selfClient) {
			return out[i].Client == selfClient
		}
		return out[i].Client < out[j].Client
	})
	return out
}

func (p *tuiPeerState) originHeaderLabel(s *tuiState, cfg *Config) string {
	selfClient := cfg.EffectiveClient()
	orig := s.activeClient
	if orig == "" || orig == selfClient {
		return fmt.Sprintf("Origin:%s [SELF]", selfClient)
	}
	badge := p.originModeBadge
	if badge == "" {
		badge = "PEER"
	}
	if s.eng.HasUnsealedPeer(orig) && badge != "ONLINE" {
		badge = "UNSEALED"
	}
	return fmt.Sprintf("Origin:%s [%s]", orig, badge)
}

func (p *tuiPeerState) destSummaryBadge(s *tuiState, cfg *Config) string {
	selfClient := cfg.EffectiveClient()
	dest := p.effectiveDestClient(s)
	orig := s.activeClient
	if orig == "" {
		orig = selfClient
	}
	if dest == selfClient && orig == selfClient {
		return LIME + BOLD + dest + " (SELF)" + RESET
	}
	if dest == orig {
		access := PeerAccessSandbox
		if p.reg != nil {
			if rec, ok := p.reg.Peers[dest]; ok {
				access = NormalizePeerAccess(rec.PeerAccess)
			}
		}
		if dest != selfClient && access == PeerAccessSandbox {
			return CYAN + BOLD + dest + " (ORIGIN/SANDBOX)" + RESET
		}
		return LIME + BOLD + dest + " (ORIGIN)" + RESET
	}
	if dest == selfClient {
		return YELLOW + BOLD + dest + " (LOCAL SALVAGE)" + RESET
	}
	return CYAN + BOLD + dest + " (CROSS-PEER)" + RESET
}

func (p *tuiPeerState) enforceDestModeGuardrails(s *tuiState, cfg *Config) {
	selfClient := cfg.EffectiveClient()
	orig := s.activeClient
	if orig == "" {
		orig = selfClient
	}
	dest := p.effectiveDestClient(s)
	forceNewPath := (dest != orig)
	var sandboxRoot string

	if dest != selfClient && p.reg != nil {
		if rec, ok := p.reg.Peers[dest]; ok && NormalizePeerAccess(rec.PeerAccess) == PeerAccessSandbox {
			forceNewPath = true
			sandboxRoot = rec.PeerRestoreRoot
			if sandboxRoot == "" {
				sandboxRoot = "/var/db/kerr/restores"
			}
		}
	}
	if forceNewPath && s.restoreMode == RestoreModeOverwrite {
		s.restoreMode = RestoreModeNewPath
		if strings.TrimSpace(s.restoreDest) == "" {
			if sandboxRoot != "" {
				s.restoreDest = filepath.Join(sandboxRoot, orig, "restore_"+time.Now().Format("20060102_150405"))
			} else if dest == selfClient && orig != selfClient {
				s.restoreDest = filepath.Join(cfg.EffectivePeerRestoreRoot(), orig, "restore_"+time.Now().Format("20060102_150405"))
			} else {
				s.restoreDest = ".restored"
			}
		}
	}
	if s.restoreSlotPin > 0 {
		validPin := false
		for _, item := range s.restorePinAvailableSlots(cfg) {
			if item.Slot == s.restoreSlotPin {
				validPin = true
				break
			}
		}
		if !validPin {
			s.restoreSlotPin = 0
		}
	}
}

// enrichOriginSnapshotMounts resolves exact multi-level mountpoints (such as /boot/efi or /srv/data)
// from PeerRecord.Mounts (and local mounts when browsing self) so VFS grafting uses canonical mount paths.
func enrichOriginSnapshotMounts(cfg *Config, reg *PeerRegistry, localMounts []MountInfo, origin string, snaps []SnapshotRecord) {
	if len(snaps) == 0 {
		return
	}
	slugToMount := make(map[string]string)
	registerMount := func(mp, slug string) {
		cleanMP := canonicalMountPoint(mp)
		if slug != "" {
			slugToMount[slug] = cleanMP
		}
		derivedSlug := strings.ReplaceAll(cleanMP, "/", "_")
		if derivedSlug != "" {
			slugToMount[derivedSlug] = cleanMP
		}
	}

	if cfg != nil && origin == cfg.EffectiveClient() {
		for _, lm := range localMounts {
			if strings.TrimSpace(lm.MountPoint) != "" {
				registerMount(lm.MountPoint, "")
			}
		}
	}
	if reg != nil {
		if rec, ok := reg.Peers[origin]; ok {
			for _, pm := range rec.Mounts {
				if strings.TrimSpace(pm.MountPoint) != "" {
					registerMount(pm.MountPoint, pm.MountSlug)
				}
			}
		}
	}

	for i := range snaps {
		if mp, ok := slugToMount[snaps[i].Meta.MountSlug]; ok {
			snaps[i].Meta.MountGuess = mp
			continue
		}
		snaps[i].Meta.MountGuess = canonicalMountPoint(snaps[i].Meta.MountGuess)
	}
}

func sortedOriginMounts(snaps []SnapshotRecord) []string {
	seen := make(map[string]bool)
	var ms []string
	for _, sn := range snaps {
		mp := snapshotMountKey(sn)
		if mp != "" && !seen[mp] {
			seen[mp] = true
			ms = append(ms, mp)
		}
	}
	sort.Slice(ms, func(i, j int) bool {
		di, dj := vfsMountDepth(ms[i]), vfsMountDepth(ms[j])
		if di != dj {
			return di < dj
		}
		return ms[i] < ms[j]
	})
	if len(ms) > 9 {
		ms = ms[:9]
	}
	return ms
}

func findUnifiedCaptureIndexForSnapshot(pts []UnifiedCapturePoint, baseName string) int {
	if len(pts) == 0 || baseName == "" {
		return 0
	}
	for i, pt := range pts {
		for _, bs := range pt.BatchSnaps {
			if bs.Meta.BaseName == baseName {
				return i
			}
		}
	}
	for i, pt := range pts {
		for _, at := range pt.ActiveTargets {
			if at.Meta.BaseName == baseName {
				return i
			}
		}
	}
	return 0
}

func updateSnapshotSetGlacierState(set *PointInTimeSnapshotSet, baseName, newState string) {
	if set == nil || baseName == "" {
		return
	}
	if set.Target.Meta.BaseName == baseName {
		set.Target.GlacierState = newState
	}
	for i := range set.LiveChain {
		if set.LiveChain[i].Meta.BaseName == baseName {
			set.LiveChain[i].GlacierState = newState
		}
	}
	for m := range set.Mounts {
		if set.Mounts[m].Target.Meta.BaseName == baseName {
			set.Mounts[m].Target.GlacierState = newState
		}
		for i := range set.Mounts[m].LiveChain {
			if set.Mounts[m].LiveChain[i].Meta.BaseName == baseName {
				set.Mounts[m].LiveChain[i].GlacierState = newState
			}
		}
	}
}

// --- ASYNC DELEGATED / ESCROW & UNIFIED CATALOG OPERATIONS ---

func (p *tuiPeerState) triggerRefreshOriginSnapshots(s *tuiState, probeRestore bool, autoOpenBrowser bool) {
	cfg := s.eng.ConfigSnapshot()
	origin := strings.TrimSpace(s.activeClient)
	if origin == "" {
		origin = cfg.EffectiveClient()
		s.activeClient = origin
	}
	querySlot := 0
	if s.targetSlotPinned && s.activeTargetSlot > 0 {
		querySlot = s.activeTargetSlot
	}
	s.busyLabel = fmt.Sprintf("Querying snapshots for origin %s ...", origin)

	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
		defer cancel()
		snaps, clients, selectedSlot, modeBadge, err := s.eng.ListOriginSnapshotsWithSlot(opCtx, origin, querySlot, probeRestore)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if st.activeClient != origin {
				return
			}
			p.originModeBadge = modeBadge
			if selectedSlot > 0 {
				st.activeTargetSlot = selectedSlot
			} else if st.activeTargetSlot <= 0 {
				st.activeTargetSlot = 1
			}
			if err != nil {
				st.snapshots = nil
				st.mountSnaps = nil
				st.unifiedCaptures = nil
				st.unifiedCaptureIdx = 0
				st.clearBrowserState()
				st.setStatus(fmt.Sprintf("Origin %s: %v", origin, err), true)
				return
			}
			if len(clients) > 0 {
				st.knownClients = clients
			}
			enrichOriginSnapshotMounts(cfg, p.reg, st.localMounts, origin, snaps)
			st.snapshots = snaps
			st.mountSnaps = sortedOriginMounts(snaps)
			st.unifiedCaptures = BuildUnifiedCapturePoints(snaps, DefaultUnifiedCaptureWindow)
			if st.unifiedCaptureIdx >= len(st.unifiedCaptures) {
				st.unifiedCaptureIdx = 0
			}
			p.refreshActiveKeyFP(st)

			if modeBadge == "ONLINE" && origin != cfg.EffectiveClient() {
				p.destClient = origin
			} else if origin != cfg.EffectiveClient() && p.destClient == origin {
				p.destClient = cfg.EffectiveClient()
			}
			p.enforceDestModeGuardrails(st, cfg)
			st.setStatus(fmt.Sprintf("Loaded %d snapshots across %d mount(s) for %s [%s, T%d]",
				len(snaps), max(1, len(st.mountSnaps)), origin, modeBadge, st.activeTargetSlot), false)

			if (autoOpenBrowser || (st.view == viewBrowser && !st.timelineSubView)) && len(snaps) > 0 {
				anchor := ""
				if st.activeSnap != nil && st.activeSnap.Meta.Client == origin {
					anchor = st.currentBrowserAnchorPath()
				}
				if st.mountFilter == "" && len(st.unifiedCaptures) > 0 {
					capIdx := 0
					if st.activeSnap != nil && st.activeSnap.Meta.Client == origin && st.browserUnifiedVFS {
						capIdx = findUnifiedCaptureIndexForSnapshot(st.unifiedCaptures, st.activeSnap.Meta.BaseName)
					}
					p.openUnifiedCaptureInBrowserPeerAware(st, capIdx, anchor)
					return
				}

				targetSnap := preferredDefaultSnapshot(snaps)
				if st.mountFilter != "" {
					for _, cand := range snaps {
						if strings.EqualFold(cand.Meta.MountGuess, st.mountFilter) {
							targetSnap = cand
							break
						}
					}
				}
				if st.activeSnap != nil && st.activeSnap.Meta.Client == origin {
					matchedExact := false
					for _, cand := range snaps {
						if cand.Meta.BaseName == st.activeSnap.Meta.BaseName &&
							(st.mountFilter == "" || strings.EqualFold(cand.Meta.MountGuess, st.mountFilter)) {
							targetSnap = cand
							matchedExact = true
							break
						}
					}
					if !matchedExact && st.mountFilter == "" {
						for _, cand := range snaps {
							if cand.Meta.MountSlug == st.activeSnap.Meta.MountSlug {
								targetSnap = cand
								break
							}
						}
					}
				}
				p.openSnapshotInBrowserPeerAware(st, targetSnap, anchor)
			}
		})
	}()
}

func (p *tuiPeerState) refreshActiveKeyFP(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	orig := s.activeClient
	if orig == "" {
		orig = cfg.EffectiveClient()
	}
	if km, err := s.eng.EnsureKeyForClient(orig, false); err == nil {
		s.keyFP = km.Fingerprint()
		km.Wipe()
		return
	}
	if p.reg != nil {
		if rec, ok := p.reg.Peers[orig]; ok && rec.KeyFingerprint != "" {
			if rec.Online {
				s.keyFP = rec.KeyFingerprint + " (delegated)"
			} else {
				s.keyFP = rec.KeyFingerprint + " (sealed)"
			}
			return
		}
	}
	s.keyFP = "NO-KEY"
}

func formatUnifiedChainStatus(snap SnapshotRecord, liveChain []SnapshotRecord, liveIdxs []*CatalogIndex, showDel bool, priorEpochs int, missingAncestors int) string {
	loadedCnt := 0
	var targetEntries int
	for i, idx := range liveIdxs {
		if idx != nil {
			loadedCnt++
			if liveChain[i].Meta.BaseName == snap.Meta.BaseName {
				targetEntries = idx.EntryCount()
			}
		}
	}
	if len(liveChain) <= 1 {
		msg := fmt.Sprintf("HMAC verified & indexed %d entries (%s)", targetEntries, snap.Meta.BaseName)
		if showDel && priorEpochs > 0 {
			msg += fmt.Sprintf(" [+%d prior L0 epoch(s) diffed]", priorEpochs)
		}
		return msg
	}
	msg := fmt.Sprintf("Merged %d/%d chain catalogs (%s L%d -> %s L%d)",
		loadedCnt, len(liveChain),
		liveChain[0].Meta.Timestamp.Format("01-02"), liveChain[0].Meta.Level,
		snap.Meta.Timestamp.Format("01-02 15:04"), snap.Meta.Level)
	if showDel && priorEpochs > 0 {
		msg += fmt.Sprintf(" [+%d prior L0 epoch(s)]", priorEpochs)
	}
	if missingAncestors > 0 {
		msg += fmt.Sprintf(" [warn: %d older catalog(s) missing]", missingAncestors)
	}
	return msg
}

func formatUnifiedVFSStatus(pt UnifiedCapturePoint, mounts []PointInTimeMountSet, showDel bool, priorEpochs int, missingAncestors int) string {
	if len(mounts) == 1 && !strings.EqualFold(mounts[0].MountPoint, "/") {
		// Still grafted under / VFS, summarize mount & chain cleanly.
	}
	totalChains := 0
	loadedChains := 0
	mountNames := make([]string, 0, len(mounts))
	for _, m := range mounts {
		mountNames = append(mountNames, m.MountPoint)
		totalChains += len(m.LiveChain)
		for _, idx := range m.LiveIndexes {
			if idx != nil {
				loadedChains++
			}
		}
	}
	var span string
	if !pt.EarliestBatch.IsZero() && !pt.EarliestBatch.Equal(pt.Cutoff) {
		span = fmt.Sprintf("%s..%s", pt.EarliestBatch.Format("15:04"), pt.Cutoff.Format("2006-01-02 15:04"))
	} else {
		span = pt.Cutoff.Format("2006-01-02 15:04:05")
	}
	msg := fmt.Sprintf("Unified VFS / (%d mount(s): %s | %d/%d chain catalogs @ %s)",
		len(mounts), strings.Join(mountNames, " "), loadedChains, max(1, totalChains), span)
	if showDel && priorEpochs > 0 {
		msg += fmt.Sprintf(" [+%d prior epoch(s)]", priorEpochs)
	}
	if missingAncestors > 0 {
		msg += fmt.Sprintf(" [warn: %d catalog(s) missing]", missingAncestors)
	}
	return msg
}

func describeCatalogLoadStep(eng *Engine, rec SnapshotRecord, stepIdx, totalSteps int) string {
	verb := "Fetching & indexing catalog"
	if eng.HasLocalCatalogZstd(rec.Meta.Client, rec.Meta.BaseName) {
		verb = "Building fast catalog index"
	}
	if totalSteps <= 1 {
		return fmt.Sprintf("%s: %s (L%d) ...", verb, rec.Meta.BaseName, rec.Meta.Level)
	}
	return fmt.Sprintf("%s [%d/%d]: %s (L%d) ...", verb, stepIdx, totalSteps, rec.Meta.BaseName, rec.Meta.Level)
}

// openUnifiedCaptureInBrowserPeerAware synthesizes a host-wide `/` VFS across all active mounts at captureIdx.
func (p *tuiPeerState) openUnifiedCaptureInBrowserPeerAware(s *tuiState, captureIdx int, anchorPath string) {
	if len(s.unifiedCaptures) == 0 {
		if len(s.snapshots) == 0 {
			return
		}
		s.unifiedCaptures = BuildUnifiedCapturePoints(s.snapshots, DefaultUnifiedCaptureWindow)
		if len(s.unifiedCaptures) == 0 {
			return
		}
	}
	if captureIdx < 0 {
		captureIdx = 0
	}
	if captureIdx >= len(s.unifiedCaptures) {
		captureIdx = len(s.unifiedCaptures) - 1
	}
	pt := s.unifiedCaptures[captureIdx]
	if len(pt.ActiveTargets) == 0 {
		return
	}

	origin := pt.Primary.Meta.Client
	if s.browserUnifiedVFS && s.activeSnap != nil && s.activeSnap.Meta.Client == origin && s.browserTree != nil {
		s.captureTreeState()
	} else {
		s.savedExpanded = nil
		s.savedMarks = nil
		s.savedFullMarked = false
	}

	wasInBrowser := (s.view == viewBrowser && !s.timelineSubView && !s.lastTimelineSub)
	s.browserLoadSeq++
	loadSeq := s.browserLoadSeq
	s.browserUnifiedVFS = true
	s.unifiedCaptureIdx = captureIdx
	s.browserMountSnaps = append([]SnapshotRecord(nil), pt.ActiveTargets...)
	s.browserSnapIdx = 0
	cp := pt.Primary
	s.activeSnap = &cp
	s.view = viewBrowser
	s.timelineSubView = false
	if !wasInBrowser && s.promptMode != promptFilter {
		s.filterText = ""
	}
	p.enforceDestModeGuardrails(s, s.eng.ConfigSnapshot())

	type mountPlan struct {
		mountPoint     string
		vfsPrefix      string
		target         SnapshotRecord
		liveChain      []SnapshotRecord
		priorChains    [][]SnapshotRecord
		priorDeletedBy []SnapshotRecord
	}

	showDel := s.browserShowDel
	plans := make([]mountPlan, 0, len(pt.ActiveTargets))
	for _, target := range pt.ActiveTargets {
		mp := snapshotMountKey(target)
		var sameMount []SnapshotRecord
		for _, cand := range s.snapshots {
			if snapshotMountKey(cand) == mp || cand.Meta.MountSlug == target.Meta.MountSlug {
				sameMount = append(sameMount, cand)
			}
		}
		if len(sameMount) == 0 {
			sameMount = []SnapshotRecord{target}
		}
		liveChain := SnapshotChainForTarget(sameMount, target)
		if len(liveChain) == 0 {
			liveChain = []SnapshotRecord{target}
		}
		var pChains [][]SnapshotRecord
		var pDelBy []SnapshotRecord
		if showDel {
			pChains, pDelBy = PriorEpochChainsForTarget(sameMount, liveChain)
		}
		plans = append(plans, mountPlan{
			mountPoint:     mp,
			vfsPrefix:      mountPointToVFSPrefix(mp),
			target:         target,
			liveChain:      liveChain,
			priorChains:    pChains,
			priorDeletedBy: pDelBy,
		})
	}

	// Non-blocking fast path when every active mount's KERRIDX1 (.idx) headers are already open/cached on disk.
	allLocalReady := true
	fastMounts := make([]PointInTimeMountSet, 0, len(plans))
	totalPriorEpochs := 0
	for _, pl := range plans {
		liveIdxs := make([]*CatalogIndex, len(pl.liveChain))
		hasAny := false
		for i, cs := range pl.liveChain {
			if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(cs.Meta); ok {
				liveIdxs[i] = cIdx
				hasAny = true
				continue
			}
			if cs.HasAuthenticatedCatalog() || cs.Meta.BaseName == pl.target.Meta.BaseName {
				allLocalReady = false
				break
			}
		}
		if !allLocalReady || !hasAny {
			allLocalReady = false
			break
		}
		var priorIdxs [][]*CatalogIndex
		if len(pl.priorChains) > 0 {
			priorIdxs = make([][]*CatalogIndex, len(pl.priorChains))
			for eIdx, pChain := range pl.priorChains {
				priorIdxs[eIdx] = make([]*CatalogIndex, len(pChain))
				epochAny := false
				for sIdx, ps := range pChain {
					if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(ps.Meta); ok {
						priorIdxs[eIdx][sIdx] = cIdx
						epochAny = true
						continue
					}
					if ps.HasAuthenticatedCatalog() {
						allLocalReady = false
						break
					}
				}
				if epochAny {
					totalPriorEpochs++
				}
				if !allLocalReady {
					break
				}
			}
		}
		if !allLocalReady {
			break
		}
		fastMounts = append(fastMounts, PointInTimeMountSet{
			MountPoint:     pl.mountPoint,
			VFSPrefix:      pl.vfsPrefix,
			Target:         pl.target,
			LiveChain:      pl.liveChain,
			LiveIndexes:    liveIdxs,
			PriorChains:    pl.priorChains,
			PriorIndexes:   priorIdxs,
			PriorDeletedBy: pl.priorDeletedBy,
		})
	}

	if allLocalReady && len(fastMounts) > 0 {
		set := &PointInTimeSnapshotSet{
			MountPoint: "/",
			UnifiedVFS: true,
			Target:     pt.Primary,
			Mounts:     fastMounts,
		}
		s.applyUnifiedSnapshotSet(set, anchorPath)
		s.setStatus(formatUnifiedVFSStatus(pt, fastMounts, showDel, totalPriorEpochs, 0), false)
		p.prefetchOriginAdjacentCatalogs(s)
		return
	}

	needSet := make(map[string]bool)
	var firstPending *SnapshotRecord
	notePending := func(rec SnapshotRecord, force bool) {
		if (!rec.HasAuthenticatedCatalog() && !force) || needSet[rec.Meta.BaseName] {
			return
		}
		if s.eng.HasIndexedCatalog(rec.Meta) {
			return
		}
		needSet[rec.Meta.BaseName] = true
		if firstPending == nil {
			cpRec := rec
			firstPending = &cpRec
		}
	}
	for _, pl := range plans {
		for _, cs := range pl.liveChain {
			notePending(cs, cs.Meta.BaseName == pl.target.Meta.BaseName)
		}
		for _, pc := range pl.priorChains {
			for _, ps := range pc {
				notePending(ps, false)
			}
		}
	}

	totalPending := max(1, len(needSet))
	s.browserTree = nil
	s.visibleNodes = nil
	fallbackSlot := s.activeTargetSlot
	if firstPending != nil {
		s.busyLabel = describeCatalogLoadStep(s.eng, *firstPending, 1, totalPending)
	} else {
		s.busyLabel = describeCatalogLoadStep(s.eng, pt.Primary, 1, 1)
	}

	go func() {
		loadedByBase := make(map[string]*CatalogIndex, len(needSet)+len(plans)*2)
		stepCounter := 0

		loadOne := func(rec SnapshotRecord) (*CatalogIndex, error) {
			if existing, ok := loadedByBase[rec.Meta.BaseName]; ok {
				return existing, nil
			}
			if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(rec.Meta); ok {
				loadedByBase[rec.Meta.BaseName] = cIdx
				return cIdx, nil
			}
			stepCounter++
			curStep := min(stepCounter, totalPending)
			msg := describeCatalogLoadStep(s.eng, rec, curStep, totalPending)
			s.post(func(st *tuiState) {
				if st.browserLoadSeq == loadSeq {
					st.busyLabel = msg
				}
			})

			slot := rec.TargetSlot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 60*time.Second)
			defer cancel()
			cIdx, err := s.eng.EnsureOriginCatalogIndex(opCtx, rec.Meta, slot)
			if err == nil && cIdx != nil {
				loadedByBase[rec.Meta.BaseName] = cIdx
			}
			return cIdx, err
		}

		var builtMounts []PointInTimeMountSet
		missingAncestors := 0
		loadedPriorEpochs := 0
		var fatalErr error

		for _, pl := range plans {
			resolvedLive := make([]*CatalogIndex, len(pl.liveChain))
			mountHasLive := false
			for i, cs := range pl.liveChain {
				isTarget := (cs.Meta.BaseName == pl.target.Meta.BaseName)
				if !cs.HasAuthenticatedCatalog() && !isTarget {
					missingAncestors++
					continue
				}
				cIdx, err := loadOne(cs)
				if err != nil {
					if isCatalogNotFoundErr(err) {
						missingAncestors++
						continue
					}
					fatalErr = err
					break
				}
				resolvedLive[i] = cIdx
				mountHasLive = true
			}
			if fatalErr != nil {
				break
			}
			if !mountHasLive {
				continue
			}

			var resolvedPrior [][]*CatalogIndex
			if len(pl.priorChains) > 0 {
				resolvedPrior = make([][]*CatalogIndex, len(pl.priorChains))
				for eIdx, pChain := range pl.priorChains {
					resolvedPrior[eIdx] = make([]*CatalogIndex, len(pChain))
					epochAny := false
					for sIdx, ps := range pChain {
						if !ps.HasAuthenticatedCatalog() {
							continue
						}
						cIdx, err := loadOne(ps)
						if err != nil {
							if isCatalogNotFoundErr(err) {
								continue
							}
							fatalErr = err
							break
						}
						resolvedPrior[eIdx][sIdx] = cIdx
						epochAny = true
					}
					if epochAny {
						loadedPriorEpochs++
					}
					if fatalErr != nil {
						break
					}
				}
			}
			if fatalErr != nil {
				break
			}

			builtMounts = append(builtMounts, PointInTimeMountSet{
				MountPoint:     pl.mountPoint,
				VFSPrefix:      pl.vfsPrefix,
				Target:         pl.target,
				LiveChain:      pl.liveChain,
				LiveIndexes:    resolvedLive,
				PriorChains:    pl.priorChains,
				PriorIndexes:   resolvedPrior,
				PriorDeletedBy: pl.priorDeletedBy,
			})
		}

		if fatalErr == nil && len(builtMounts) == 0 {
			fatalErr = fmt.Errorf("no authenticated catalogs available at %s", pt.Primary.Meta.BaseName)
		}

		s.post(func(st *tuiState) {
			if st.browserLoadSeq != loadSeq {
				return
			}
			st.busyLabel = ""
			if fatalErr != nil {
				st.browserTree = nil
				st.visibleNodes = nil
				cfg := st.eng.ConfigSnapshot()
				if origin != cfg.EffectiveClient() && !st.eng.HasUnsealedPeer(origin) {
					if env, eErr := LoadEscrowEnvelope(cfg, origin); eErr == nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustSealed {
						p.pendingPeerID = origin
						p.reopenBrowser = true
						p.openPeerPrompt(peerPromptUnsealOrigin, fmt.Sprintf("Peer %s is offline/sealed — enter Pool Escrow Passphrase to unseal", origin), "", true)
						st.setStatus("Catalog requires unsealing "+origin+" escrow.", false)
						return
					}
				}
				st.setStatus("Catalog load error: "+fatalErr.Error(), true)
				return
			}

			set := &PointInTimeSnapshotSet{
				MountPoint: "/",
				UnifiedVFS: true,
				Target:     pt.Primary,
				Mounts:     builtMounts,
			}
			st.applyUnifiedSnapshotSet(set, anchorPath)
			st.setStatus(formatUnifiedVFSStatus(pt, builtMounts, showDel, loadedPriorEpochs, missingAncestors), missingAncestors > 0)
			p.prefetchOriginAdjacentCatalogs(st)
		})
	}()
}

func (p *tuiPeerState) openSnapshotInBrowserPeerAware(s *tuiState, snap SnapshotRecord, anchorPath string) {
	var sameMount []SnapshotRecord
	for _, cand := range s.snapshots {
		if cand.Meta.MountSlug == snap.Meta.MountSlug {
			sameMount = append(sameMount, cand)
		}
	}
	if len(sameMount) == 0 {
		sameMount = []SnapshotRecord{snap}
	}
	idx := 0
	for i, cand := range sameMount {
		if cand.Meta.BaseName == snap.Meta.BaseName {
			idx = i
			break
		}
	}

	if !s.browserUnifiedVFS &&
		s.activeSnap != nil &&
		s.activeSnap.Meta.Client == snap.Meta.Client &&
		s.activeSnap.Meta.MountSlug == snap.Meta.MountSlug &&
		s.browserTree != nil {
		s.captureTreeState()
	} else if s.browserUnifiedVFS ||
		s.activeSnap == nil ||
		s.activeSnap.Meta.Client != snap.Meta.Client ||
		s.activeSnap.Meta.MountSlug != snap.Meta.MountSlug {
		s.savedExpanded = nil
		s.savedMarks = nil
		s.savedFullMarked = false
	}

	wasInBrowser := (s.view == viewBrowser && !s.timelineSubView && !s.lastTimelineSub)
	s.browserLoadSeq++
	loadSeq := s.browserLoadSeq
	s.browserUnifiedVFS = false
	s.browserMountSnaps = sameMount
	s.browserSnapIdx = idx
	cp := snap
	s.activeSnap = &cp
	s.view = viewBrowser
	s.timelineSubView = false
	if !wasInBrowser && s.promptMode != promptFilter {
		s.filterText = ""
	}
	p.enforceDestModeGuardrails(s, s.eng.ConfigSnapshot())

	liveChain := SnapshotChainForTarget(sameMount, snap)
	if len(liveChain) == 0 {
		liveChain = []SnapshotRecord{snap}
	}
	showDel := s.browserShowDel
	var priorChains [][]SnapshotRecord
	var priorDeletedBy []SnapshotRecord
	if showDel {
		priorChains, priorDeletedBy = PriorEpochChainsForTarget(sameMount, liveChain)
	}

	// Non-blocking fast path: only succeeds synchronously when all required KERRIDX1 (.idx) headers are ready.
	liveIdxs := make([]*CatalogIndex, len(liveChain))
	allLocalReady := true
	hasAnyLive := false
	for i, cs := range liveChain {
		if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(cs.Meta); ok {
			liveIdxs[i] = cIdx
			hasAnyLive = true
			continue
		}
		if cs.HasAuthenticatedCatalog() || cs.Meta.BaseName == snap.Meta.BaseName {
			allLocalReady = false
			break
		}
	}
	var priorIdxs [][]*CatalogIndex
	if allLocalReady && hasAnyLive && len(priorChains) > 0 {
		priorIdxs = make([][]*CatalogIndex, len(priorChains))
		for eIdx, pChain := range priorChains {
			priorIdxs[eIdx] = make([]*CatalogIndex, len(pChain))
			for sIdx, ps := range pChain {
				if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(ps.Meta); ok {
					priorIdxs[eIdx][sIdx] = cIdx
					continue
				}
				if ps.HasAuthenticatedCatalog() {
					allLocalReady = false
					break
				}
			}
			if !allLocalReady {
				break
			}
		}
	}

	if allLocalReady && hasAnyLive {
		set := &PointInTimeSnapshotSet{
			MountPoint:     snap.Meta.MountGuess,
			Target:         snap,
			LiveChain:      liveChain,
			LiveIndexes:    liveIdxs,
			PriorChains:    priorChains,
			PriorIndexes:   priorIdxs,
			PriorDeletedBy: priorDeletedBy,
		}
		s.applyUnifiedSnapshotSet(set, anchorPath)
		s.setStatus(formatUnifiedChainStatus(snap, liveChain, liveIdxs, showDel, len(priorChains), 0), false)
		p.prefetchOriginAdjacentCatalogs(s)
		return
	}

	// Count unindexed catalogs up front so the operator immediately sees accurate [1/N] progress.
	needSet := make(map[string]bool)
	var firstPending *SnapshotRecord
	notePending := func(rec SnapshotRecord, force bool) {
		if (!rec.HasAuthenticatedCatalog() && !force) || needSet[rec.Meta.BaseName] {
			return
		}
		if s.eng.HasIndexedCatalog(rec.Meta) {
			return
		}
		needSet[rec.Meta.BaseName] = true
		if firstPending == nil {
			cpRec := rec
			firstPending = &cpRec
		}
	}
	for _, cs := range liveChain {
		notePending(cs, cs.Meta.BaseName == snap.Meta.BaseName)
	}
	for _, pc := range priorChains {
		for _, ps := range pc {
			notePending(ps, false)
		}
	}

	totalPending := max(1, len(needSet))
	s.browserTree = nil
	s.visibleNodes = nil
	fallbackSlot := s.activeTargetSlot
	if firstPending != nil {
		s.busyLabel = describeCatalogLoadStep(s.eng, *firstPending, 1, totalPending)
	} else {
		s.busyLabel = describeCatalogLoadStep(s.eng, snap, 1, 1)
	}

	go func() {
		loadedByBase := make(map[string]*CatalogIndex, len(liveChain)+4)
		stepCounter := 0

		loadOne := func(rec SnapshotRecord) (*CatalogIndex, error) {
			if existing, ok := loadedByBase[rec.Meta.BaseName]; ok {
				return existing, nil
			}
			if cIdx, ok := s.eng.tryOpenLocalCatalogIndex(rec.Meta); ok {
				loadedByBase[rec.Meta.BaseName] = cIdx
				return cIdx, nil
			}
			stepCounter++
			curStep := min(stepCounter, totalPending)
			msg := describeCatalogLoadStep(s.eng, rec, curStep, totalPending)
			s.post(func(st *tuiState) {
				if st.browserLoadSeq == loadSeq {
					st.busyLabel = msg
				}
			})

			slot := rec.TargetSlot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 60*time.Second)
			defer cancel()
			cIdx, err := s.eng.EnsureOriginCatalogIndex(opCtx, rec.Meta, slot)
			if err == nil && cIdx != nil {
				loadedByBase[rec.Meta.BaseName] = cIdx
			}
			return cIdx, err
		}

		resolvedLive := make([]*CatalogIndex, len(liveChain))
		missingAncestors := 0
		var fatalErr error
		anyLoaded := false

		for i, cs := range liveChain {
			isTarget := (cs.Meta.BaseName == snap.Meta.BaseName)
			if !cs.HasAuthenticatedCatalog() && !isTarget {
				missingAncestors++
				continue
			}
			cIdx, err := loadOne(cs)
			if err != nil {
				if !isTarget && isCatalogNotFoundErr(err) {
					missingAncestors++
					continue
				}
				fatalErr = err
				break
			}
			resolvedLive[i] = cIdx
			anyLoaded = true
		}
		if fatalErr == nil && !anyLoaded {
			fatalErr = fmt.Errorf("no authenticated catalog available for %s", snap.Meta.BaseName)
		}

		var resolvedPrior [][]*CatalogIndex
		loadedPriorEpochs := 0
		if fatalErr == nil && len(priorChains) > 0 {
			resolvedPrior = make([][]*CatalogIndex, len(priorChains))
			for eIdx, pChain := range priorChains {
				resolvedPrior[eIdx] = make([]*CatalogIndex, len(pChain))
				epochHasAny := false
				for sIdx, ps := range pChain {
					if !ps.HasAuthenticatedCatalog() {
						continue
					}
					cIdx, err := loadOne(ps)
					if err != nil {
						if isCatalogNotFoundErr(err) {
							continue
						}
						fatalErr = err
						break
					}
					resolvedPrior[eIdx][sIdx] = cIdx
					epochHasAny = true
				}
				if epochHasAny {
					loadedPriorEpochs++
				}
				if fatalErr != nil {
					break
				}
			}
		}

		s.post(func(st *tuiState) {
			if st.browserLoadSeq != loadSeq {
				return
			}
			st.busyLabel = ""
			if fatalErr != nil {
				st.browserTree = nil
				st.visibleNodes = nil
				cfg := st.eng.ConfigSnapshot()
				if snap.Meta.Client != cfg.EffectiveClient() && !st.eng.HasUnsealedPeer(snap.Meta.Client) {
					if env, eErr := LoadEscrowEnvelope(cfg, snap.Meta.Client); eErr == nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustSealed {
						p.pendingPeerID = snap.Meta.Client
						p.reopenBrowser = true
						p.openPeerPrompt(peerPromptUnsealOrigin, fmt.Sprintf("Peer %s is offline/sealed — enter Pool Escrow Passphrase to unseal", snap.Meta.Client), "", true)
						st.setStatus("Catalog requires unsealing "+snap.Meta.Client+" escrow.", false)
						return
					}
				}
				st.setStatus("Catalog load error: "+fatalErr.Error(), true)
				return
			}

			set := &PointInTimeSnapshotSet{
				MountPoint:     snap.Meta.MountGuess,
				Target:         snap,
				LiveChain:      liveChain,
				LiveIndexes:    resolvedLive,
				PriorChains:    priorChains,
				PriorIndexes:   resolvedPrior,
				PriorDeletedBy: priorDeletedBy,
			}
			st.applyUnifiedSnapshotSet(set, anchorPath)
			st.setStatus(formatUnifiedChainStatus(snap, liveChain, resolvedLive, showDel, loadedPriorEpochs, missingAncestors), missingAncestors > 0)
			p.prefetchOriginAdjacentCatalogs(st)
		})
	}()
}

func (p *tuiPeerState) prefetchOriginAdjacentCatalogs(s *tuiState) {
	type req struct {
		meta ArchiveMeta
		slot int
	}
	seen := make(map[string]bool)
	var items []req
	addSnap := func(c SnapshotRecord) {
		if !c.HasAuthenticatedCatalog() || seen[c.Meta.BaseName] {
			return
		}
		seen[c.Meta.BaseName] = true
		if !s.eng.HasIndexedCatalog(c.Meta) {
			items = append(items, req{meta: c.Meta, slot: c.TargetSlot})
		}
	}

	if s.browserUnifiedVFS && len(s.unifiedCaptures) > 0 {
		for _, off := range []int{-1, 1, -2, 2} {
			idx := s.unifiedCaptureIdx + off
			if idx >= 0 && idx < len(s.unifiedCaptures) {
				for _, target := range s.unifiedCaptures[idx].ActiveTargets {
					for _, cs := range SnapshotChainForTarget(s.snapshots, target) {
						addSnap(cs)
					}
				}
			}
		}
	} else {
		for _, off := range []int{-1, 1, -2, 2} {
			idx := s.browserSnapIdx + off
			if idx >= 0 && idx < len(s.browserMountSnaps) {
				neighbor := s.browserMountSnaps[idx]
				for _, cs := range SnapshotChainForTarget(s.browserMountSnaps, neighbor) {
					addSnap(cs)
				}
			}
		}
	}
	if len(items) == 0 {
		return
	}
	fallbackSlot := s.activeTargetSlot
	go func() {
		for _, it := range items {
			slot := it.slot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 35*time.Second)
			_, _ = s.eng.EnsureOriginCatalogIndex(opCtx, it.meta, slot)
			cancel()
		}
		s.post(func(st *tuiState) {
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
		})
	}()
}

func (p *tuiPeerState) preloadAllOriginMountCatalogs(s *tuiState) {
	var snaps []SnapshotRecord
	scopeLabel := ""
	if s.browserUnifiedVFS || s.mountFilter == "" {
		snaps = append([]SnapshotRecord(nil), s.snapshots...)
		scopeLabel = fmt.Sprintf("ALL (%d mount(s))", max(1, len(s.mountSnaps)))
	} else {
		snaps = append([]SnapshotRecord(nil), s.browserMountSnaps...)
		if len(snaps) > 0 {
			scopeLabel = snaps[0].Meta.MountGuess
		}
	}
	if len(snaps) == 0 {
		return
	}
	fallbackSlot := s.activeTargetSlot
	s.busyLabel = fmt.Sprintf("Indexing 0/%d snapshot catalogs for %s ...", len(snaps), scopeLabel)
	go func() {
		loaded := 0
		for i, sn := range snaps {
			if !sn.HasAuthenticatedCatalog() {
				continue
			}
			if !s.eng.HasIndexedCatalog(sn.Meta) {
				msg := describeCatalogLoadStep(s.eng, sn, i+1, len(snaps))
				s.post(func(st *tuiState) {
					st.busyLabel = msg
				})
			}
			slot := sn.TargetSlot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
			if _, err := s.eng.EnsureOriginCatalogIndex(opCtx, sn.Meta, slot); err == nil {
				loaded++
			}
			cancel()
		}
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			st.setStatus(fmt.Sprintf("Indexed & HMAC-verified %d/%d catalogs for %s", loaded, len(snaps), scopeLabel), false)
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
			if st.browserShowDel && st.activeSnap != nil {
				if st.browserUnifiedVFS {
					p.openUnifiedCaptureInBrowserPeerAware(st, st.unifiedCaptureIdx, st.currentBrowserAnchorPath())
				} else {
					st.openSnapshotInBrowser(*st.activeSnap, st.currentBrowserAnchorPath())
				}
			}
		})
	}()
}

func (p *tuiPeerState) preloadVersionTimelineCatalogs(s *tuiState) {
	sourceSnaps := s.versionModalMountSnaps
	if len(sourceSnaps) == 0 {
		sourceSnaps = s.browserMountSnaps
	}
	if len(sourceSnaps) == 0 || s.versionModalLoading {
		return
	}
	var pending []SnapshotRecord
	for _, sn := range sourceSnaps {
		if sn.HasAuthenticatedCatalog() && !s.eng.HasIndexedCatalog(sn.Meta) {
			pending = append(pending, sn)
		}
	}
	if len(pending) == 0 {
		s.refreshVersionModalHistory()
		return
	}
	fallbackSlot := s.activeTargetSlot
	s.versionModalLoading = true
	s.versionModalLoadMsg = describeCatalogLoadStep(s.eng, pending[0], 1, len(pending))
	go func() {
		for i, sn := range pending {
			msg := describeCatalogLoadStep(s.eng, sn, i+1, len(pending))
			s.post(func(st *tuiState) {
				if st.versionModalLoading {
					st.versionModalLoadMsg = msg
				}
			})
			slot := sn.TargetSlot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
			_, _ = s.eng.EnsureOriginCatalogIndex(opCtx, sn.Meta, slot)
			cancel()
			s.post(func(st *tuiState) {
				if st.versionModalOpen {
					st.refreshVersionModalHistory()
				}
			})
		}
		s.post(func(st *tuiState) {
			st.versionModalLoading = false
			st.versionModalLoadMsg = ""
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
		})
	}()
}

func (p *tuiPeerState) triggerThawOriginSnapshot(s *tuiState, snap SnapshotRecord) {
	slot := snap.TargetSlot
	if slot <= 0 {
		slot = max(1, s.activeTargetSlot)
	}
	tier := s.restoreTier
	s.busyLabel = fmt.Sprintf("Submitting Glacier thaw (%s) for %s ...", tier, snap.Meta.DataFile)
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
		defer cancel()
		state, err := s.eng.RequestOriginThaw(opCtx, snap, slot, tier)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			if err != nil {
				st.setStatus(err.Error(), true)
				return
			}
			for i := range st.snapshots {
				if st.snapshots[i].Meta.BaseName == snap.Meta.BaseName {
					st.snapshots[i].GlacierState = state
				}
			}
			for i := range st.browserMountSnaps {
				if st.browserMountSnaps[i].Meta.BaseName == snap.Meta.BaseName {
					st.browserMountSnaps[i].GlacierState = state
				}
			}
			for i := range st.versionModalMountSnaps {
				if st.versionModalMountSnaps[i].Meta.BaseName == snap.Meta.BaseName {
					st.versionModalMountSnaps[i].GlacierState = state
				}
			}
			for pIdx := range st.unifiedCaptures {
				if st.unifiedCaptures[pIdx].Primary.Meta.BaseName == snap.Meta.BaseName {
					st.unifiedCaptures[pIdx].Primary.GlacierState = state
				}
				for bIdx := range st.unifiedCaptures[pIdx].BatchSnaps {
					if st.unifiedCaptures[pIdx].BatchSnaps[bIdx].Meta.BaseName == snap.Meta.BaseName {
						st.unifiedCaptures[pIdx].BatchSnaps[bIdx].GlacierState = state
					}
				}
				for aIdx := range st.unifiedCaptures[pIdx].ActiveTargets {
					if st.unifiedCaptures[pIdx].ActiveTargets[aIdx].Meta.BaseName == snap.Meta.BaseName {
						st.unifiedCaptures[pIdx].ActiveTargets[aIdx].GlacierState = state
					}
				}
			}
			if st.activeSnap != nil && st.activeSnap.Meta.BaseName == snap.Meta.BaseName {
				st.activeSnap.GlacierState = state
			}
			if st.browserTree != nil && st.browserTree.Set != nil {
				updateSnapshotSetGlacierState(st.browserTree.Set, snap.Meta.BaseName, state)
			}
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
			st.setStatus(fmt.Sprintf("Archive %s state: %s (%s tier)", snap.Meta.BaseName, state, tier), false)
		})
	}()
}

func isRestoreSuffixDest(raw string) bool {
	d := strings.TrimSpace(raw)
	return d != "" && !strings.Contains(d, "/") && (strings.HasPrefix(d, ".") || strings.HasPrefix(d, "~"))
}

func countDistinctStepMounts(steps []PlannedRestoreStep) int {
	seen := make(map[string]bool, len(steps))
	for _, st := range steps {
		mp := canonicalMountPoint(st.MountPoint)
		if strings.TrimSpace(st.MountPoint) == "" {
			mp = snapshotMountKey(st.Snapshot)
		}
		seen[mp] = true
	}
	return len(seen)
}

func dedupeTargetSnapshotsByMount(snaps []SnapshotRecord) []SnapshotRecord {
	seen := make(map[string]bool, len(snaps))
	out := make([]SnapshotRecord, 0, len(snaps))
	for _, sn := range snaps {
		mp := snapshotMountKey(sn)
		if seen[mp] {
			continue
		}
		seen[mp] = true
		out = append(out, sn)
	}
	sort.Slice(out, func(i, j int) bool {
		mi, mj := snapshotMountKey(out[i]), snapshotMountKey(out[j])
		di, dj := vfsMountDepth(mi), vfsMountDepth(mj)
		if di != dj {
			return di < dj
		}
		return mi < mj
	})
	return out
}

// evaluateMultiMountRestoreDestinations aggregates per-mount RestoreDestCandidate evaluations
// across 1..N target snapshots, merging missing package install hints across heterogeneous filesystems.
func evaluateMultiMountRestoreDestinations(cfg *Config, reg *PeerRegistry, snaps []SnapshotRecord) []RestoreDestCandidate {
	unique := dedupeTargetSnapshotsByMount(snaps)
	if len(unique) == 0 {
		return nil
	}
	if len(unique) == 1 {
		return EvaluateRestoreDestinations(cfg, reg, unique[0])
	}

	perMount := make([]map[string]RestoreDestCandidate, len(unique))
	var clientOrder []string
	seenClient := make(map[string]bool)
	for i, sn := range unique {
		cands := EvaluateRestoreDestinations(cfg, reg, sn)
		m := make(map[string]RestoreDestCandidate, len(cands))
		for _, c := range cands {
			m[c.Client] = c
			if !seenClient[c.Client] {
				seenClient[c.Client] = true
				clientOrder = append(clientOrder, c.Client)
			}
		}
		perMount[i] = m
	}

	merged := make([]RestoreDestCandidate, 0, len(clientOrder))
	for _, client := range clientOrder {
		base, ok := perMount[0][client]
		if !ok {
			continue
		}
		var okMounts []string
		var pkgMounts []string
		var badMounts []string
		var pkgHints []string
		seenHint := make(map[string]bool)
		worstOKGroup := base.Group
		firstBadReason := ""

		for i, sn := range unique {
			mp := snapshotMountKey(sn)
			c, exists := perMount[i][client]
			if !exists {
				continue
			}
			if c.ForceNewPath {
				base.ForceNewPath = true
			}
			if c.Selectable {
				okMounts = append(okMounts, mp)
				if len(okMounts) == 1 || c.Group > worstOKGroup {
					worstOKGroup = c.Group
				}
				continue
			}
			if c.PackageHint != "" {
				pkgMounts = append(pkgMounts, mp)
				if !seenHint[c.PackageHint] {
					seenHint[c.PackageHint] = true
					pkgHints = append(pkgHints, c.PackageHint)
				}
			} else {
				badMounts = append(badMounts, mp)
				if firstBadReason == "" {
					firstBadReason = c.Note
				}
			}
		}

		combinedHint := strings.Join(pkgHints, " && ")
		switch {
		case len(okMounts) == len(unique):
			base.Selectable = true
			if !base.IsOrigin {
				base.Group = worstOKGroup
				if worstOKGroup == CompatGroupReadyCrossPAX && !strings.Contains(base.Badge, "PAX") {
					if !base.IsSelf && base.PeerAccess == PeerAccessSandbox {
						base.Badge = "PAX [SANDBOX]"
					} else {
						base.Badge = "READY (PAX)"
					}
				}
			}
			base.Note = fmt.Sprintf("All %d mounts ready (%s)", len(unique), strings.Join(okMounts, " "))

		case len(okMounts) > 0:
			// At least one mount (e.g. a PAX ZFS/Btrfs/vfat mount) can restore onto this peer;
			// dispatchPoolRestoreFromBrowser strictly checks the actual mounts touched by marked paths.
			base.Selectable = true
			if !base.IsOrigin {
				base.Group = worstOKGroup
			}
			base.Badge = fmt.Sprintf("PARTIAL (%d/%d)", len(okMounts), len(unique))
			base.PackageHint = combinedHint
			if len(pkgMounts) > 0 && combinedHint != "" {
				base.Note = fmt.Sprintf("Ready: %s | Needs pkg on %s: %s",
					strings.Join(okMounts, " "), strings.Join(pkgMounts, " "), combinedHint)
			} else {
				base.Note = fmt.Sprintf("Ready: %s | Unsupported: %s (%s)",
					strings.Join(okMounts, " "), strings.Join(badMounts, " "), firstBadReason)
			}

		case len(pkgHints) > 0 && base.Online && (base.IsSelf || base.PeerAccess != PeerAccessEscrowOnly):
			base.Selectable = false
			if !base.IsOrigin {
				base.Group = CompatGroupNeedsPackage
			}
			base.Badge = "NEEDS PACKAGE"
			base.PackageHint = combinedHint
			base.Note = fmt.Sprintf("Install on %s (%s): %s", client, strings.Join(pkgMounts, " "), combinedHint)

		default:
			base.Selectable = false
			if !base.IsOrigin {
				base.Group = CompatGroupUnsupported
			}
			if firstBadReason != "" {
				base.Note = firstBadReason
			}
		}
		merged = append(merged, base)
	}

	sort.Slice(merged, func(i, j int) bool {
		if merged[i].Group != merged[j].Group {
			return merged[i].Group < merged[j].Group
		}
		if merged[i].Selectable != merged[j].Selectable {
			return merged[i].Selectable
		}
		if merged[i].IsSelf != merged[j].IsSelf {
			return merged[i].IsSelf
		}
		return merged[i].Client < merged[j].Client
	})
	return merged
}

func (p *tuiPeerState) activeBrowserTargetSnapshots(s *tuiState, preferMarked bool) []SnapshotRecord {
	if s.browserTree != nil && s.browserTree.Set != nil {
		if preferMarked {
			markedNodes, full := s.browserTree.EffectiveMarkedNodes()
			if full || len(markedNodes) > 0 {
				if steps, _, _, err := ResolveUnifiedRestorePlan(s.browserTree, nil, false); err == nil && len(steps) > 0 {
					snaps := make([]SnapshotRecord, 0, len(steps))
					for _, st := range steps {
						snaps = append(snaps, st.Snapshot)
					}
					return dedupeTargetSnapshotsByMount(snaps)
				}
			}
		}
		mSets := s.browserTree.Set.MountSets()
		if len(mSets) > 0 {
			snaps := make([]SnapshotRecord, 0, len(mSets))
			for _, ms := range mSets {
				if ms.Target.Meta.BaseName != "" {
					snaps = append(snaps, ms.Target)
				}
			}
			if len(snaps) > 0 {
				return dedupeTargetSnapshotsByMount(snaps)
			}
		}
	}
	if s.activeSnap != nil {
		return []SnapshotRecord{*s.activeSnap}
	}
	return nil
}

func (p *tuiPeerState) dispatchPoolRestoreFromBrowser(s *tuiState, rawSingleArchive bool) {
	if s.activeSnap == nil || s.browserTree == nil {
		s.setStatus("No snapshot catalog loaded.", true)
		return
	}
	cfg := s.eng.ConfigSnapshot()
	p.reloadRegistry(s)
	p.enforceDestModeGuardrails(s, cfg)

	dest := p.effectiveDestClient(s)
	orig := s.activeSnap.Meta.Client
	if orig == "" {
		orig = s.activeClient
	}

	var fallbackNode *BrowserNode
	if s.browserSelected >= 0 && s.browserSelected < len(s.visibleNodes) {
		fallbackNode = s.visibleNodes[s.browserSelected]
	}
	steps, allPaths, fullSnap, planErr := ResolveUnifiedRestorePlan(s.browserTree, fallbackNode, rawSingleArchive)
	if planErr != nil {
		s.setStatus(planErr.Error(), true)
		return
	}

	// Validate destination extractor compatibility against every distinct mount in the resolved restore plan.
	checkedMount := make(map[string]bool, len(steps))
	for _, st := range steps {
		mp := canonicalMountPoint(st.MountPoint)
		if strings.TrimSpace(st.MountPoint) == "" {
			mp = snapshotMountKey(st.Snapshot)
		}
		if checkedMount[mp] {
			continue
		}
		checkedMount[mp] = true
		cands := EvaluateRestoreDestinations(cfg, p.reg, st.Snapshot)
		for _, c := range cands {
			if c.Client == dest && !c.Selectable {
				msg := fmt.Sprintf("Destination %s cannot restore %s mount %s: %s", dest, orig, mp, c.Note)
				if c.PackageHint != "" {
					msg += " (" + c.PackageHint + ") — press 'd' to pick a compatible peer"
				}
				s.setStatus(msg, true)
				return
			}
		}
	}

	if orig != cfg.EffectiveClient() && dest != orig && !s.eng.HasUnsealedPeer(orig) {
		if _, err := s.eng.EnsureKeyForClient(orig, false); err != nil {
			p.pendingPeerID = orig
			p.reopenBrowser = false
			p.openPeerPrompt(peerPromptUnsealPeer, fmt.Sprintf("Unseal %s escrow passphrase for cross-peer restore onto %s", orig, dest), "", true)
			return
		}
	}

	isUnifiedVFS := s.browserTree.Set != nil && s.browserTree.Set.IsMultiMount()
	distinctMounts := countDistinctStepMounts(steps)

	destIsSandbox := false
	destSandboxRoot := cfg.EffectivePeerRestoreRoot()
	if dest != cfg.EffectiveClient() && p.reg != nil {
		if rec, ok := p.reg.Peers[dest]; ok {
			if NormalizePeerAccess(rec.PeerAccess) == PeerAccessSandbox {
				destIsSandbox = true
			}
			if strings.TrimSpace(rec.PeerRestoreRoot) != "" {
				destSandboxRoot = rec.PeerRestoreRoot
			}
		}
	}

	if s.restoreMode == RestoreModeNewPath && strings.TrimSpace(s.restoreDest) == "" {
		tsTag := s.activeSnap.Meta.Timestamp.Format("20060102_150405")
		baseMnt := s.activeSnap.Meta.MountGuess
		if isUnifiedVFS || strings.TrimSpace(baseMnt) == "" {
			baseMnt = "/"
		}
		defDest := filepath.Join(baseMnt, "restore_"+tsTag)
		if dest != orig || destIsSandbox {
			defDest = filepath.Join(destSandboxRoot, orig, "restore_"+tsTag)
		} else if len(allPaths) == 1 && !fullSnap && distinctMounts == 1 {
			defDest = filepath.Base(allPaths[0]) + ".restored"
		}
		s.promptMode = promptDestPath
		s.promptMasked = false
		s.promptTitle = fmt.Sprintf("Enter NEW_PATH target on %s", dest)
		s.promptBuf = defDest
		return
	}

	mode := s.restoreMode
	baseTargetDest := strings.TrimSpace(s.restoreDest)
	isSuffix := isRestoreSuffixDest(baseTargetDest)

	// Normalize empty/suffix destinations into a single shared directory root for cross-peer or sandboxed runs.
	if mode == RestoreModeNewPath && (dest != orig || destIsSandbox) && (baseTargetDest == "" || isSuffix) {
		baseTargetDest = filepath.Join(destSandboxRoot, orig, "restore_"+time.Now().Format("20060102_150405"))
		isSuffix = false
	}

	singleMountSingleItem := mode == RestoreModeNewPath &&
		!fullSnap &&
		len(allPaths) == 1 &&
		distinctMounts == 1 &&
		dest == orig &&
		!destIsSandbox

	destExact := false
	if singleMountSingleItem && len(steps) > 1 && dest == cfg.EffectiveClient() && len(steps[0].MarkedPaths) == 1 {
		cleanMnt := canonicalMountPoint(steps[0].MountPoint)
		if strings.TrimSpace(steps[0].MountPoint) == "" {
			cleanMnt = snapshotMountKey(steps[0].Snapshot)
		}
		baseTargetDest = resolveNewPathTarget(cleanMnt, steps[0].MarkedPaths[0], baseTargetDest, false)
		destExact = true
	}

	preserveVFSTreeInNewPath := mode == RestoreModeNewPath &&
		isUnifiedVFS &&
		!isSuffix &&
		!singleMountSingleItem

	if preserveVFSTreeInNewPath && dest == orig && !destIsSandbox && !filepath.IsAbs(baseTargetDest) {
		baseTargetDest = filepath.Join("/", baseTargetDest)
	}

	tier := s.restoreTier
	slotPin := s.restoreSlotPin
	s.busyLabel = fmt.Sprintf("Dispatching %d ordered restore job(s) across %d mount(s) onto %s ...",
		len(steps), max(1, distinctMounts), dest)

	go func() {
		var dispatched int
		var firstJobID string
		var prevJobID string
		var firstErr error

		for i, step := range steps {
			stepMount := strings.TrimSpace(step.MountPoint)
			if stepMount == "" {
				stepMount = step.Snapshot.Meta.MountGuess
			}
			stepMount = canonicalMountPoint(stepMount)

			stepTargetDest := baseTargetDest
			stepPreserveRel := false
			if preserveVFSTreeInNewPath {
				stepPreserveRel = true
				vfsPfx := cleanCatalogRelPath(step.VFSPrefix)
				if vfsPfx != "" {
					stepTargetDest = filepath.Join(baseTargetDest, filepath.FromSlash(vfsPfx))
				}
			}

			opCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			spec := PeerRestoreJobSpec{
				DependsOnJobID:  prevJobID,
				OriginClient:    orig,
				TargetSlot:      slotPin,
				Archive:         step.Snapshot.Meta,
				MountPoint:      stepMount,
				Tier:            tier,
				Mode:            mode,
				TargetDest:      stepTargetDest,
				TargetDestExact: destExact,
				PreserveRelPath: stepPreserveRel,
				MarkedPaths:     step.MarkedPaths,
				FullSnapshot:    step.FullSnapshot,
			}
			var job *RestoreJob
			var err error
			if len(steps) == 1 {
				job, err = s.eng.DispatchPoolRestore(opCtx, dest, spec)
			} else {
				job, err = s.eng.DispatchPoolRestoreDeferred(opCtx, dest, spec)
			}
			cancel()
			if err != nil {
				firstErr = err
				break
			}
			if i == 0 && job != nil {
				firstJobID = job.ID
			}
			if job != nil {
				prevJobID = job.ID
			}
			dispatched++
		}

		if firstErr == nil && len(steps) > 1 && firstJobID != "" {
			startCtx, startCancel := context.WithTimeout(s.ctx, 20*time.Second)
			firstErr = s.eng.StartPeerRestoreJob(startCtx, dest, firstJobID)
			startCancel()
		}

		s.post(func(st *tuiState) {
			st.busyLabel = ""
			if firstErr != nil {
				st.setStatus("Dispatch restore failed: "+firstErr.Error(), true)
				return
			}
			p.jobsHost = dest
			st.view = viewJobs
			st.jobsSelected = 0
			kind := "smart chain"
			if rawSingleArchive {
				kind = "single archive"
			} else if dispatched == 1 && !fullSnap {
				kind = fmt.Sprintf("direct L%d", steps[0].Snapshot.Meta.Level)
			} else if distinctMounts > 1 {
				kind = fmt.Sprintf("%d-mount VFS chain", distinctMounts)
			}
			st.setStatus(fmt.Sprintf("Dispatched %d restore job(s) [%s, Origin:%s -> Dest:%s, %s]",
				dispatched, kind, orig, dest, mode), false)
			p.triggerRefreshPeerJobs(st, false, true)
		})
	}()
}

func (p *tuiPeerState) activeJobsList(s *tuiState) []RestoreJob {
	cfg := s.eng.ConfigSnapshot()
	if p.effectiveJobsHost(s) == cfg.EffectiveClient() {
		return s.eng.JobsSnapshot()
	}
	return p.remoteJobs
}

func (p *tuiPeerState) triggerRefreshPeerJobs(s *tuiState, pollPending bool, silent bool) {
	host := p.effectiveJobsHost(s)
	if !silent {
		s.busyLabel = fmt.Sprintf("Polling restore jobs on %s ...", host)
	}
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 35*time.Second)
		defer cancel()
		jobs, err := s.eng.FetchPeerJobs(opCtx, host, pollPending)
		s.post(func(st *tuiState) {
			if !silent {
				st.busyLabel = ""
			}
			if host != st.eng.ConfigSnapshot().EffectiveClient() {
				p.remoteJobs = jobs
				if err != nil {
					p.remoteJobsErr = err.Error()
				} else {
					p.remoteJobsErr = ""
				}
			}
			if !silent {
				if err != nil {
					st.setStatus(fmt.Sprintf("Jobs (%s): %v", host, err), true)
				} else {
					st.setStatus(fmt.Sprintf("Refreshed %d job(s) on %s.", len(jobs), host), false)
				}
			}
		})
	}()
}

// --- MODAL OPENERS ---

func (p *tuiPeerState) openOriginPicker(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	p.reloadRegistry(s)

	var items []originCandidate
	items = append(items, originCandidate{
		Client:     selfClient,
		IsSelf:     true,
		Managed:    true,
		Online:     true,
		OSArch:     PlatformArch(),
		TrustBadge: strings.ToUpper(cfg.EffectivePeerTrustMode()),
		StateBadge: "SELF (default)",
	})

	seen := map[string]bool{selfClient: true}
	for _, rec := range p.sortedPeerRecords(cfg) {
		if seen[rec.Client] {
			continue
		}
		seen[rec.Client] = true
		unsealed := s.eng.HasUnsealedPeer(rec.Client)
		trustMode := NormalizePeerTrustMode(rec.TrustMode)
		state := "OFFLINE"
		needUnseal := false
		switch {
		case rec.Online:
			state = "ONLINE (SSH)"
		case unsealed:
			state = "ESCROW [UNSEALED]"
		case rec.HasEscrow && trustMode == PeerTrustUnlocked:
			state = "ESCROW [UNLOCKED]"
		case rec.HasEscrow && trustMode == PeerTrustSealed:
			state = "ESCROW [SEALED]"
			needUnseal = true
		default:
			state = "NO-ESCROW"
		}
		items = append(items, originCandidate{
			Client:     rec.Client,
			Managed:    true,
			Online:     rec.Online,
			OSArch:     rec.Capabilities.OS + "/" + rec.Capabilities.Arch,
			TrustBadge: strings.ToUpper(trustMode),
			StateBadge: state,
			NeedUnseal: needUnseal,
		})
	}

	for _, kc := range s.knownClients {
		if seen[kc] || strings.TrimSpace(kc) == "" {
			continue
		}
		seen[kc] = true
		items = append(items, originCandidate{
			Client:     kc,
			Managed:    false,
			OSArch:     "unknown",
			TrustBadge: "UNMANAGED",
			StateBadge: "TARGET-PREFIX",
		})
	}

	selIdx := 0
	for i, it := range items {
		if it.Client == s.activeClient {
			selIdx = i
			break
		}
	}

	p.originItems = items
	p.modal = peerModalOriginPicker
	p.modalSelected = selIdx
	p.modalScroll = 0
}

func (p *tuiPeerState) openDestPicker(s *tuiState) {
	if s.activeSnap == nil {
		s.setStatus("Open a snapshot first before selecting Restore Destination.", true)
		return
	}
	cfg := s.eng.ConfigSnapshot()
	p.reloadRegistry(s)
	targetSnaps := p.activeBrowserTargetSnapshots(s, true)
	cands := evaluateMultiMountRestoreDestinations(cfg, p.reg, targetSnaps)
	selIdx := 0
	curDest := p.effectiveDestClient(s)
	for i, c := range cands {
		if c.Client == curDest {
			selIdx = i
			break
		}
	}
	p.destItems = cands
	p.modal = peerModalDestPicker
	p.modalSelected = selIdx
	p.modalScroll = 0
}

func (p *tuiPeerState) openJobsHostPicker(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	selfClient := cfg.EffectiveClient()
	p.reloadRegistry(s)
	hosts := []string{selfClient}
	for _, rec := range p.sortedPeerRecords(cfg) {
		if rec.Client != selfClient && strings.TrimSpace(rec.Host) != "" {
			hosts = append(hosts, rec.Client)
		}
	}
	selIdx := 0
	cur := p.effectiveJobsHost(s)
	for i, h := range hosts {
		if h == cur {
			selIdx = i
			break
		}
	}
	p.jobsHostItems = hosts
	p.modal = peerModalJobsHostPicker
	p.modalSelected = selIdx
	p.modalScroll = 0
}

func (p *tuiPeerState) openOnboardingModal(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	privPath, pubLine, created, err := EnsurePeerSSHKeypair(cfg)
	if err != nil {
		s.setStatus("Peer SSH keygen failed: "+err.Error(), true)
		return
	}
	var pubPaths []string
	seenPub := make(map[string]bool)
	addPubIfExists := func(cand string) {
		if cand == "" || seenPub[cand] {
			return
		}
		if _, sErr := os.Stat(cand); sErr == nil {
			seenPub[cand] = true
			pubPaths = append(pubPaths, cand)
		}
	}
	if privPath != "" {
		addPubIfExists(privPath + ".pub")
	}
	cfgDir := cfg.EffectiveConfigDir()
	addPubIfExists(filepath.Join(cfgDir, "id_mldsa44_ed25519_peer.pub"))
	addPubIfExists(filepath.Join(cfgDir, "id_ed25519_peer.pub"))

	if created {
		if strings.Contains(pubLine, "mldsa44") || strings.Contains(privPath, "mldsa44") {
			s.setStatus("Generated 0400 PQ-hybrid + Ed25519 peer SSH keys ("+privPath+")", false)
		} else {
			s.setStatus("Generated 0400 Ed25519 peer SSH key "+privPath, false)
		}
	}
	p.onboardingKey = privPath
	p.onboardingPubs = strings.Join(pubPaths, " & ")
	p.onboardingLines = BuildPeerOnboardingGuide(cfg, pubLine)
	p.modal = peerModalOnboarding
}

func (p *tuiPeerState) openPeerPrompt(kind peerPromptKind, title, initial string, masked bool) {
	p.promptKind = kind
	p.promptTitle = title
	p.promptBuf = initial
	p.promptMasked = masked
}

// --- OVERLAY & VIEW 4 INPUT HANDLERS ---

func (p *tuiPeerState) handleOverlayInput(s *tuiState, ev tuiEvent) {
	if p.promptKind != peerPromptNone {
		p.handlePeerPromptInput(s, ev)
		return
	}

	switch p.modal {
	case peerModalOnboarding:
		switch ev.Kind {
		case keyEsc, keyEnter:
			p.modal = peerModalNone
		case keyRune:
			if ev.Ch == ' ' || ev.Ch == 'k' || ev.Ch == 'K' {
				p.modal = peerModalNone
			}
		}

	case peerModalConfirmRemove:
		if ev.Kind == keyRune && (ev.Ch == 'y' || ev.Ch == 'Y' || ev.Ch == 'P') {
			purge := (ev.Ch == 'P')
			target := p.removeClient
			p.modal = peerModalNone
			p.removeClient = ""
			if err := s.eng.RemovePeer(target, purge); err != nil {
				s.setStatus(err.Error(), true)
			} else {
				p.reloadRegistry(s)
				if purge {
					s.setStatus("Removed peer "+target+" and purged local .escrow.", false)
				} else {
					s.setStatus("Removed peer "+target+" (retained local .escrow backup).", false)
				}
			}
			return
		}
		p.modal = peerModalNone
		p.removeClient = ""
		s.setStatus("Peer removal cancelled.", false)

	case peerModalHostKeyConfirm:
		switch ev.Kind {
		case keyEsc:
			p.modal = peerModalNone
			s.setStatus("Peer enrollment cancelled.", false)
		case keyRune:
			switch ev.Ch {
			case 'y', 'Y':
				if err := PinSSHHostKey(s.eng.ConfigSnapshot(), p.pendingKnownLine); err != nil {
					p.modal = peerModalNone
					s.setStatus("Pin host key failed: "+err.Error(), true)
					return
				}
				p.modal = peerModalNone
				p.continuePeerEnrollmentAfterHostKey(s)
			case 's', 'S':
				p.modal = peerModalNone
				p.continuePeerEnrollmentAfterHostKey(s)
			default:
				p.modal = peerModalNone
				s.setStatus("Peer enrollment cancelled.", false)
			}
		}

	case peerModalInspect:
		switch ev.Kind {
		case keyEsc, keyEnter:
			p.modal = peerModalNone
		case keyRune:
			switch ev.Ch {
			case 'e', 'E':
				client := p.inspectClient
				p.modal = peerModalNone
				p.startEditPeerFlow(s, client)
			case 't', 'T':
				client := p.inspectClient
				p.modal = peerModalNone
				p.triggerProbePeer(s, client, false)
			case 'u', 'U':
				client := p.inspectClient
				p.modal = peerModalNone
				p.startUnsealPeerFlow(s, client, false)
			}
		}

	case peerModalOriginPicker:
		total := len(p.originItems)
		switch ev.Kind {
		case keyEsc:
			p.modal = peerModalNone
		case keyUp:
			p.modalSelected = moveCursor(p.modalSelected, -1, total)
		case keyDown:
			p.modalSelected = moveCursor(p.modalSelected, 1, total)
		case keyPageUp:
			p.modalSelected = moveCursor(p.modalSelected, -6, total)
		case keyPageDown:
			p.modalSelected = moveCursor(p.modalSelected, 6, total)
		case keyHome:
			p.modalSelected = 0
		case keyEnd:
			p.modalSelected = max(0, total-1)
		case keyRune:
			switch ev.Ch {
			case 'h', 'H':
				p.modal = peerModalNone
			case 's', 'S':
				p.modal = peerModalNone
				p.triggerSyncAllPeers(s)
			case 'u', 'U':
				if p.modalSelected >= 0 && p.modalSelected < total {
					cand := p.originItems[p.modalSelected]
					if !cand.IsSelf && cand.Managed {
						p.modal = peerModalNone
						if s.view == viewBrowser {
							s.resetTargetSelectionForOrigin(cand.Client)
						}
						p.startUnsealPeerFlow(s, cand.Client, s.view == viewBrowser)
					}
				}
			}
		case keyEnter:
			if p.modalSelected >= 0 && p.modalSelected < total {
				cand := p.originItems[p.modalSelected]
				p.modal = peerModalNone
				s.resetTargetSelectionForOrigin(cand.Client)
				s.timelineSelected = 0
				s.timelineScroll = 0
				autoOpen := (s.view == viewBrowser && !s.timelineSubView)
				if cand.NeedUnseal && !s.eng.HasUnsealedPeer(cand.Client) {
					p.pendingPeerID = cand.Client
					p.reopenBrowser = autoOpen
					p.openPeerPrompt(peerPromptUnsealOrigin, fmt.Sprintf("Enter Pool Escrow Passphrase to unseal offline peer %s", cand.Client), "", true)
					return
				}
				p.triggerRefreshOriginSnapshots(s, true, autoOpen)
			}
		}

	case peerModalDestPicker:
		total := len(p.destItems)
		switch ev.Kind {
		case keyEsc:
			p.modal = peerModalNone
		case keyUp:
			p.modalSelected = moveCursor(p.modalSelected, -1, total)
		case keyDown:
			p.modalSelected = moveCursor(p.modalSelected, 1, total)
		case keyPageUp:
			p.modalSelected = moveCursor(p.modalSelected, -6, total)
		case keyPageDown:
			p.modalSelected = moveCursor(p.modalSelected, 6, total)
		case keyHome:
			p.modalSelected = 0
		case keyEnd:
			p.modalSelected = max(0, total-1)
		case keyRune:
			switch ev.Ch {
			case 'd', 'D':
				p.modal = peerModalNone
			case 'r', 'R':
				if p.modalSelected >= 0 && p.modalSelected < total {
					cand := p.destItems[p.modalSelected]
					if !cand.IsSelf {
						p.triggerProbePeer(s, cand.Client, true)
					} else {
						p.openDestPicker(s)
					}
				}
			}
		case keyEnter:
			if p.modalSelected >= 0 && p.modalSelected < total {
				cand := p.destItems[p.modalSelected]
				if !cand.Selectable {
					msg := fmt.Sprintf("%s unavailable: %s", cand.Client, cand.Note)
					if cand.PackageHint != "" {
						msg += " [Install: " + cand.PackageHint + "]"
					}
					s.setStatus(msg, true)
					return
				}
				p.modal = peerModalNone
				p.destClient = cand.Client
				p.enforceDestModeGuardrails(s, s.eng.ConfigSnapshot())
				s.setStatus(fmt.Sprintf("Restore Destination set to %s [%s]", cand.Client, cand.Badge), false)
			}
		}

	case peerModalJobsHostPicker:
		total := len(p.jobsHostItems)
		switch ev.Kind {
		case keyEsc:
			p.modal = peerModalNone
		case keyUp:
			p.modalSelected = moveCursor(p.modalSelected, -1, total)
		case keyDown:
			p.modalSelected = moveCursor(p.modalSelected, 1, total)
		case keyRune:
			if ev.Ch == 'h' || ev.Ch == 'H' {
				p.modal = peerModalNone
			}
		case keyEnter:
			if p.modalSelected >= 0 && p.modalSelected < total {
				p.jobsHost = p.jobsHostItems[p.modalSelected]
				p.modal = peerModalNone
				s.jobsSelected = 0
				s.jobsScroll = 0
				p.triggerRefreshPeerJobs(s, false, false)
			}
		}
	}
}

func (p *tuiPeerState) handlePeerPromptInput(s *tuiState, ev tuiEvent) {
	switch ev.Kind {
	case keyEsc:
		p.promptKind = peerPromptNone
		p.promptMasked = false
		p.promptBuf = ""
		s.setStatus("Cancelled.", false)
	case keyCtrlU:
		p.promptBuf = ""
	case keyBackspace:
		if len(p.promptBuf) > 0 {
			_, sz := utf8.DecodeLastRuneInString(p.promptBuf)
			p.promptBuf = p.promptBuf[:len(p.promptBuf)-sz]
		}
	case keyRune:
		p.promptBuf += string(ev.Ch)
	case keyEnter:
		rawVal := strings.TrimRight(p.promptBuf, "\r\n")
		val := strings.TrimSpace(rawVal)
		kind := p.promptKind
		p.promptKind = peerPromptNone
		p.promptMasked = false
		p.promptBuf = ""

		switch kind {
		case peerPromptSandboxRoot:
			s.cfgDraft.PeerRestoreRoot = val
			s.cfgDirty = true
			s.syncDraftToEngine()
			s.setStatus("Updated Sandbox Restore Root (press 'w' to save 0600 config.json).", false)

		case peerPromptAddEndpoint:
			if val == "" {
				return
			}
			if _, _, _, err := ParsePeerEndpointSpec(val); err != nil {
				s.setStatus(err.Error(), true)
				return
			}
			p.pendingEndpoint = val
			defKey := s.eng.ConfigSnapshot().EffectivePeerSSHKey()
			p.openPeerPrompt(peerPromptAddSSHKey, "SSH Identity Key (-i) or Plan 9 Thumbfile (blank = default)", defKey, false)

		case peerPromptAddSSHKey:
			p.pendingSSHKey = val
			p.probeHostKeyBeforeEnroll(s)

		case peerPromptEnrollPassphrase:
			p.runAsyncEnroll(s, rawVal)

		case peerPromptEditEndpoint:
			if val != "" {
				if _, _, _, err := ParsePeerEndpointSpec(val); err != nil {
					s.setStatus(err.Error(), true)
					return
				}
			}
			p.pendingEndpoint = val
			p.openPeerPrompt(peerPromptEditSSHKey, "SSH Identity Key (-i) for "+p.pendingPeerID+" (blank = pool default)", p.pendingSSHKey, false)

		case peerPromptEditSSHKey:
			p.pendingSSHKey = val
			p.openPeerPrompt(peerPromptEditKerrBin, "Remote kerr binary path on "+p.pendingPeerID+" (blank = auto)", p.pendingKerrBin, false)

		case peerPromptEditKerrBin:
			var usr, host string
			var port int
			if p.pendingEndpoint != "" {
				u, h, pt, err := ParsePeerEndpointSpec(p.pendingEndpoint)
				if err != nil {
					s.setStatus(err.Error(), true)
					return
				}
				usr, host, port = u, h, pt
			}
			if err := s.eng.UpdatePeerEndpoint(p.pendingPeerID, host, port, usr, p.pendingSSHKey, val); err != nil {
				s.setStatus(err.Error(), true)
				return
			}
			p.reloadRegistry(s)
			s.setStatus("Updated SSH endpoint for peer "+p.pendingPeerID, false)

		case peerPromptUnsealPeer:
			p.runAsyncUnsealPeer(s, p.pendingPeerID, rawVal, false)

		case peerPromptUnsealOrigin:
			p.runAsyncUnsealPeer(s, p.pendingPeerID, rawVal, true)

		case peerPromptPasswdOld:
			p.pendingOldPass = rawVal
			p.openPeerPrompt(peerPromptPasswdNew1, "New Pool Escrow Passphrase (minimum 8 chars)", "", true)

		case peerPromptPasswdNew1:
			if len(rawVal) < 8 {
				s.setStatus("Pool Escrow Passphrase must be at least 8 characters.", true)
				return
			}
			p.pendingNewPass1 = rawVal
			p.openPeerPrompt(peerPromptPasswdNew2, "Confirm New Pool Escrow Passphrase", "", true)

		case peerPromptPasswdNew2:
			if rawVal != p.pendingNewPass1 {
				p.pendingOldPass = ""
				p.pendingNewPass1 = ""
				s.setStatus("Passphrases did not match.", true)
				return
			}
			oldP := p.pendingOldPass
			newP := p.pendingNewPass1
			p.pendingOldPass = ""
			p.pendingNewPass1 = ""
			p.runAsyncRotatePassphrase(s, oldP, newP)
		}
	}
}

func (p *tuiPeerState) probeHostKeyBeforeEnroll(s *tuiState) {
	_, host, port, err := ParsePeerEndpointSpec(p.pendingEndpoint)
	if err != nil {
		s.setStatus(err.Error(), true)
		return
	}
	s.busyLabel = fmt.Sprintf("Probing SSH host key on %s:%d ...", host, port)
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 12*time.Second)
		defer cancel()
		fp, knownLine, pErr := ProbeSSHHostKey(opCtx, host, port)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			if pErr == nil && knownLine != "" {
				p.pendingHostFP = fp
				p.pendingKnownLine = knownLine
				p.modal = peerModalHostKeyConfirm
				return
			}
			p.continuePeerEnrollmentAfterHostKey(st)
		})
	}()
}

func (p *tuiPeerState) continuePeerEnrollmentAfterHostKey(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	if cfg.EffectivePeerTrustMode() == PeerTrustSealed {
		if _, err := LoadEscrowEnvelope(cfg, cfg.EffectiveClient()); err != nil {
			p.openPeerPrompt(peerPromptEnrollPassphrase, "Pool Escrow Passphrase to seal local key bundle (blank to skip)", "", true)
			return
		}
	}
	p.runAsyncEnroll(s, "")
}

func (p *tuiPeerState) runAsyncEnroll(s *tuiState, passphrase string) {
	endpoint := p.pendingEndpoint
	sshKey := p.pendingSSHKey
	s.busyLabel = "Enrolling & syncing peer " + endpoint + " over SSH ..."
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 35*time.Second)
		defer cancel()
		rec, pingRes, err := s.eng.EnrollPeer(opCtx, endpoint, sshKey, "", passphrase)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if err != nil {
				st.setStatus("Enroll failed: "+err.Error(), true)
				return
			}
			st.setStatus(fmt.Sprintf("Enrolled %s (%s/%s, p2p=%s, access=%s, priv=%v)",
				rec.Client, rec.Capabilities.OS, rec.Capabilities.Arch, rec.CryptoPostureBadge(), rec.PeerAccess, pingRes.PrivCheckOK), false)
		})
	}()
}

func (p *tuiPeerState) startEditPeerFlow(s *tuiState, client string) {
	cfg := s.eng.ConfigSnapshot()
	if client == cfg.EffectiveClient() {
		s.setStatus("Local host uses local execution (edit policy with 1-5 above).", false)
		return
	}
	p.reloadRegistry(s)
	rec, ok := p.reg.Peers[client]
	if !ok {
		return
	}
	p.pendingPeerID = client
	p.pendingSSHKey = rec.SSHKey
	p.pendingKerrBin = rec.KerrBin
	curEp := ""
	if rec.Host != "" {
		curEp = rec.EndpointDisplay()
	}
	p.openPeerPrompt(peerPromptEditEndpoint, "Edit SSH Endpoint [user@]host[:port] for "+client, curEp, false)
}

func (p *tuiPeerState) startUnsealPeerFlow(s *tuiState, client string, reloadOriginAfter bool) {
	cfg := s.eng.ConfigSnapshot()
	if client == cfg.EffectiveClient() {
		s.setStatus("Local master key is already accessible.", false)
		return
	}
	env, err := LoadEscrowEnvelope(cfg, client)
	if err != nil {
		s.setStatus(fmt.Sprintf("No local .escrow file for %s (press 's' to sync peers first).", client), true)
		return
	}
	if NormalizePeerTrustMode(env.TrustMode) == PeerTrustUnlocked {
		p.runAsyncUnsealPeer(s, client, "", reloadOriginAfter)
		return
	}
	p.pendingPeerID = client
	p.reopenBrowser = (s.view == viewBrowser && !s.timelineSubView)
	if reloadOriginAfter {
		p.openPeerPrompt(peerPromptUnsealOrigin, "Enter Pool Escrow Passphrase to unseal "+client, "", true)
	} else {
		p.openPeerPrompt(peerPromptUnsealPeer, "Enter Pool Escrow Passphrase to unseal "+client+" in RAM", "", true)
	}
}

func (p *tuiPeerState) runAsyncUnsealPeer(s *tuiState, client, passphrase string, reloadOrigin bool) {
	s.busyLabel = "Verifying signature/HMAC & unsealing escrow for " + client + " ..."
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
		defer cancel()
		fp, err := s.eng.UnsealPeerIntoSession(opCtx, client, passphrase)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			if err != nil {
				st.setStatus("Unseal failed: "+err.Error(), true)
				return
			}
			p.refreshActiveKeyFP(st)
			st.setStatus(fmt.Sprintf("Unsealed %s into session RAM (key ID %s).", client, fp), false)
			if reloadOrigin {
				p.triggerRefreshOriginSnapshots(st, true, p.reopenBrowser)
			}
		})
	}()
}

func (p *tuiPeerState) startRotatePassphraseFlow(s *tuiState) {
	cfg := s.eng.ConfigSnapshot()
	needOld := false
	if entries, err := os.ReadDir(cfg.PeersDir()); err == nil {
		for _, de := range entries {
			if !de.IsDir() && strings.HasSuffix(de.Name(), ".escrow") {
				c := strings.TrimSuffix(de.Name(), ".escrow")
				if env, lErr := LoadEscrowEnvelope(cfg, c); lErr == nil && NormalizePeerTrustMode(env.TrustMode) == PeerTrustSealed {
					needOld = true
					break
				}
			}
		}
	}
	if needOld {
		p.openPeerPrompt(peerPromptPasswdOld, "Current Pool Escrow Passphrase (blank only if force-minting local)", "", true)
		return
	}
	p.pendingOldPass = ""
	p.openPeerPrompt(peerPromptPasswdNew1, "Set New Pool Escrow Passphrase (minimum 8 chars)", "", true)
}

func (p *tuiPeerState) runAsyncRotatePassphrase(s *tuiState, oldPass, newPass string) {
	s.busyLabel = "Re-sealing escrow bundles (PBKDF2-100k) & syncing online peers..."
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
		defer cancel()
		rotated, synced, passID, err := s.eng.RotatePoolPassphrase(opCtx, oldPass, newPass)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if err != nil {
				st.setStatus("Passphrase rotation failed: "+err.Error(), true)
				return
			}
			st.setStatus(fmt.Sprintf("Rotated %d escrow bundle(s) [epoch %s]; synced %d online peer(s).", len(rotated), passID, synced), false)
		})
	}()
}

func (p *tuiPeerState) triggerProbePeer(s *tuiState, client string, refreshDestModal bool) {
	cfg := s.eng.ConfigSnapshot()
	if client == cfg.EffectiveClient() {
		s.setStatus("Self is local and online.", false)
		return
	}
	s.busyLabel = "Probing --peer-stdio & --peer-priv on " + client + " ..."
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
		defer cancel()
		pingRes, rtt, err := s.eng.ProbePeer(opCtx, client)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if refreshDestModal && st.activeSnap != nil {
				p.destItems = evaluateMultiMountRestoreDestinations(
					st.eng.ConfigSnapshot(),
					p.reg,
					p.activeBrowserTargetSnapshots(st, true),
				)
			}
			if err != nil {
				st.setStatus(fmt.Sprintf("Probe %s failed: %v", client, err), true)
				return
			}
			st.setStatus(fmt.Sprintf("PASS %s (%dms): %s/%s, p2p=%s, access=%s, priv=%v (%s)",
				client, rtt.Milliseconds(), pingRes.Self.Capabilities.OS, pingRes.Self.Capabilities.Arch,
				pingRes.Self.CryptoPostureBadge(), pingRes.Self.PeerAccess, pingRes.PrivCheckOK, pingRes.PrivNote), false)
		})
	}()
}

func (p *tuiPeerState) triggerSyncAllPeers(s *tuiState) {
	s.busyLabel = "Synchronizing registry & .escrow bundles across peer pool..."
	go func() {
		synced, errs := s.eng.SyncAllPeers(s.ctx)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if len(errs) > 0 {
				st.setStatus(fmt.Sprintf("Synced %d peer(s); errors: %s", synced, strings.Join(errs, "; ")), true)
			} else {
				st.setStatus(fmt.Sprintf("Synchronized registry & escrow with %d peer(s).", synced), false)
			}
		})
	}()
}

func (p *tuiPeerState) triggerSyncSinglePeer(s *tuiState, peer PeerRecord) {
	if strings.TrimSpace(peer.Host) == "" {
		s.setStatus(peer.Client+" has no SSH endpoint configured (press 'e' to set endpoint).", true)
		return
	}
	s.busyLabel = "Syncing registry & .escrow with " + peer.Client + " ..."
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 25*time.Second)
		defer cancel()
		_, err := s.eng.SyncWithPeer(opCtx, peer, false)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			p.reloadRegistry(st)
			if err != nil {
				st.setStatus("Sync "+peer.Client+" failed: "+err.Error(), true)
			} else {
				st.setStatus("Synchronized registry & .escrow with "+peer.Client+".", false)
			}
		})
	}()
}

// --- VIEW 4 (`PEER POOL & ESCROW`) INPUT & RENDERING ---

func cyclePeerAccessTier(cur string) string {
	switch NormalizePeerAccess(cur) {
	case PeerAccessEscrowOnly:
		return PeerAccessSandbox
	case PeerAccessSandbox:
		return PeerAccessFull
	default:
		return PeerAccessEscrowOnly
	}
}

func (p *tuiPeerState) handlePeersViewInput(s *tuiState, ev tuiEvent) {
	cfg := s.eng.ConfigSnapshot()
	peers := p.sortedPeerRecords(cfg)
	step := max(4, p.peersViewportRows(s)-2)

	switch ev.Kind {
	case keyUp:
		p.peerSelected = moveCursor(p.peerSelected, -1, len(peers))
	case keyDown:
		p.peerSelected = moveCursor(p.peerSelected, 1, len(peers))
	case keyPageUp:
		p.peerSelected = moveCursor(p.peerSelected, -step, len(peers))
	case keyPageDown:
		p.peerSelected = moveCursor(p.peerSelected, step, len(peers))
	case keyHome:
		p.peerSelected = 0
	case keyEnd:
		p.peerSelected = max(0, len(peers)-1)
	case keyEnter:
		if p.peerSelected >= 0 && p.peerSelected < len(peers) {
			p.inspectClient = peers[p.peerSelected].Client
			p.modal = peerModalInspect
		}
	case keyRune:
		switch ev.Ch {
		case '1':
			if s.cfgDraft.EffectivePeerTrustMode() == PeerTrustSealed {
				s.cfgDraft.PeerTrustMode = PeerTrustUnlocked
			} else {
				s.cfgDraft.PeerTrustMode = PeerTrustSealed
			}
			s.cfgDirty = true
			s.syncDraftToEngine()
			s.setStatus("Local Trust Export Mode -> "+strings.ToUpper(s.cfgDraft.PeerTrustMode)+" (press 'w' to save 0600 config.json)", false)

		case '2':
			next := !s.cfgDraft.EffectiveEscrowTargetSecrets()
			s.cfgDraft.EscrowTargetSecrets = BoolPtr(next)
			s.cfgDirty = true
			s.syncDraftToEngine()
			s.setStatus(fmt.Sprintf("Escrow Target Secrets -> %v (press 'w' to save 0600 config.json)", next), false)

		case '3':
			s.cfgDraft.PeerAccess = cyclePeerAccessTier(s.cfgDraft.PeerAccess)
			s.cfgDirty = true
			s.syncDraftToEngine()
			s.setStatus("Inbound Peer Access -> "+strings.ToUpper(s.cfgDraft.PeerAccess)+" (press 'w' to save 0600 config.json)", false)

		case '4':
			p.openPeerPrompt(peerPromptSandboxRoot, "Sandbox Restore Root Path", s.cfgDraft.EffectivePeerRestoreRoot(), false)

		case '5':
			next := !s.cfgDraft.EffectivePeerPQAllowECFallback()
			s.cfgDraft.PeerPQAllowECFallback = BoolPtr(next)
			s.cfgDirty = true
			s.syncDraftToEngine()
			modeDesc := "ALLOWED (X25519/Ed25519 fallback)"
			if !next {
				modeDesc = "DISABLED (STRICT PQ-HYBRID ONLY)"
			}
			s.setStatus("P2P Classical EC Fallback -> "+modeDesc+" (press 'w' to save 0600 config.json)", false)

		case 'w', 'W':
			s.saveDraftConfig()
			p.reloadRegistry(s)

		case 'p', 'P':
			p.startRotatePassphraseFlow(s)

		case 'k', 'K':
			p.openOnboardingModal(s)

		case 'a':
			p.pendingEndpoint = ""
			p.pendingSSHKey = ""
			p.openPeerPrompt(peerPromptAddEndpoint, "Enroll Peer SSH Endpoint ([user@]host[:port], default user _kerr)", "", false)

		case 'e':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				p.startEditPeerFlow(s, peers[p.peerSelected].Client)
			}

		case 't':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				p.triggerProbePeer(s, peers[p.peerSelected].Client, false)
			}

		case 's':
			p.triggerSyncAllPeers(s)

		case 'S':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				p.triggerSyncSinglePeer(s, peers[p.peerSelected])
			}

		case 'u':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				p.startUnsealPeerFlow(s, peers[p.peerSelected].Client, false)
			}

		case 'U':
			s.eng.ClearUnsealedPeers("")
			p.refreshActiveKeyFP(s)
			s.setStatus("Wiped all unsealed foreign peer keys from controller RAM.", false)

		case 'h':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				cand := peers[p.peerSelected]
				chosen := cand.Client
				s.resetTargetSelectionForOrigin(chosen)
				s.view = viewBrowser
				s.timelineSubView = false
				s.timelineSelected = 0
				s.timelineScroll = 0
				if chosen != cfg.EffectiveClient() && !cand.Online && cand.HasEscrow &&
					NormalizePeerTrustMode(cand.TrustMode) == PeerTrustSealed && !s.eng.HasUnsealedPeer(chosen) {
					p.pendingPeerID = chosen
					p.reopenBrowser = true
					p.openPeerPrompt(peerPromptUnsealOrigin, fmt.Sprintf("Enter Pool Escrow Passphrase to unseal offline peer %s", chosen), "", true)
					return
				}
				p.triggerRefreshOriginSnapshots(s, true, true)
			}

		case 'D':
			if p.peerSelected >= 0 && p.peerSelected < len(peers) {
				cand := peers[p.peerSelected]
				if cand.Client == cfg.EffectiveClient() {
					s.setStatus("Cannot remove self from peer registry.", true)
					return
				}
				p.removeClient = cand.Client
				p.modal = peerModalConfirmRemove
			}
		}
	}
}

func (p *tuiPeerState) peersViewportRows(s *tuiState) int {
	return max(4, s.rows-15)
}

func (p *tuiPeerState) renderPeersView(s *tuiState, out *strings.Builder, cfg *Config, cols int) {
	maxCols := max(20, cols-1)
	p.reloadRegistry(s)
	drawTUIHeader(out, "PEER POOL & ESCROW", viewPeersIdx, p.originHeaderLabel(s, cfg), s.sslSummary, s.keyFP, cols)

	trustMode := strings.ToUpper(s.cfgDraft.EffectivePeerTrustMode())
	trustCol := YELLOW + BOLD
	if trustMode == "UNLOCKED" {
		trustCol = LIME + BOLD
	}
	escCreds := "ENABLED"
	if !s.cfgDraft.EffectiveEscrowTargetSecrets() {
		escCreds = "DISABLED"
	}
	accessStr := strings.ToUpper(s.cfgDraft.EffectivePeerAccess())
	accessCol := CYAN + BOLD
	switch s.cfgDraft.EffectivePeerAccess() {
	case PeerAccessEscrowOnly:
		accessCol = YELLOW + BOLD
	case PeerAccessFull:
		accessCol = LIME + BOLD
	}
	ecFallbackLabel := "ALLOWED"
	ecFallbackCol := LIME + BOLD
	if !s.cfgDraft.EffectivePeerPQAllowECFallback() {
		ecFallbackLabel = "STRICT-PQ"
		ecFallbackCol = YELLOW + BOLD
	}

	epochDisp := "unset"
	if p.reg != nil && p.reg.PassphraseID != "" {
		epochDisp = fmt.Sprintf("%s (seq %d)", p.reg.PassphraseID, p.reg.PassphraseSeq)
	}
	dirtyBadge := GREEN + "SAVED" + RESET
	if s.cfgDirty {
		dirtyBadge = YELLOW + BOLD + "UNSAVED [press 'w']" + RESET
	}

	sandboxBudget := max(14, maxCols-(43+len(ecFallbackLabel)+displayWidth(epochDisp)))
	out.WriteString(fmt.Sprintf("%s[1] Trust:%s %s%s%s │ %s[2] Escrow Creds:%s %s │ %s[3] Inbound:%s %s%s%s │ %s\n",
		BOLD, RESET, trustCol, trustMode, RESET,
		BOLD, RESET, escCreds,
		BOLD, RESET, accessCol, accessStr, RESET,
		dirtyBadge))
	out.WriteString(fmt.Sprintf("%s[4] Sandbox:%s %s │ %s[5] EC Fallback:%s %s%s%s │ %sEpoch:%s %s\n",
		BOLD, RESET, trimDisplayWidth(s.cfgDraft.EffectivePeerRestoreRoot(), sandboxBudget),
		BOLD, RESET, ecFallbackCol, ecFallbackLabel, RESET,
		BOLD, RESET, epochDisp))
	out.WriteString(fmt.Sprintf("%s[ Actions ]%s %s[a] Add Peer%s  %s[s] Sync Pool%s  %s[p] Rotate Passphrase%s  %s[k] SSH Key & _kerr Setup%s\n",
		BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET))
	out.WriteString(strings.Repeat("─", maxCols) + "\n")

	out.WriteString(fmt.Sprintf("%s  %-13s │ %-18s │ %-13s │ %-8s │ %-11s │ %-11s │ %-13s │ %s%s\n%s\n",
		BOLD, "PEER CLIENT", "SSH ENDPOINT", "OS / ARCH", "TRUST", "ACCESS", "P2P CRYPTO", "ESCROW", "STATE", RESET, strings.Repeat("─", maxCols)))

	peers := p.sortedPeerRecords(cfg)
	maxRows := p.peersViewportRows(s)
	p.peerSelected, p.peerScroll = clampViewport(p.peerSelected, p.peerScroll, len(peers), maxRows)
	end := min(len(peers), p.peerScroll+maxRows)
	selfClient := cfg.EffectiveClient()

	for i := p.peerScroll; i < end; i++ {
		rec := peers[i]
		prefix, nameStyle := "  ", ""
		if i == p.peerSelected {
			prefix, nameStyle = YELLOW+">"+RESET+" ", WHITE_BG+BOLD
		}
		ep := rec.EndpointDisplay()
		if rec.Client == selfClient {
			ep = "(self)"
		}
		osArch := trimDisplayWidth(rec.Capabilities.OS+"/"+rec.Capabilities.Arch, 13)
		osPad := max(0, 13-displayWidth(osArch))

		p2pBadge := rec.CryptoPostureBadge()
		p2pCell := trimDisplayWidth(p2pBadge, 11)
		p2pPad := max(0, 11-displayWidth(p2pCell))
		p2pCol := YELLOW
		switch p2pBadge {
		case "PQ-HYBRID":
			p2pCol = LIME + BOLD
		case "EC-FALLBACK", "PQ-KEM/EC-SIG":
			p2pCol = CYAN
		}

		escStr := RED + "MISSING      " + RESET
		if rec.HasEscrow {
			tag := fmt.Sprintf("SEQ %-3d", rec.EscrowSeq)
			if s.eng.HasUnsealedPeer(rec.Client) {
				escStr = LIME + BOLD + fmt.Sprintf("%-13s", tag+" [RAM]") + RESET
			} else if rec.PassphraseID != "" && p.reg != nil && p.reg.PassphraseID != "" && rec.PassphraseID != p.reg.PassphraseID {
				escStr = YELLOW + fmt.Sprintf("%-13s", tag+" [OLD]") + RESET
			} else {
				escStr = GREEN + fmt.Sprintf("%-13s", tag+" [OK]") + RESET
			}
		}

		stateStr := DIM + "OFFLINE" + RESET
		switch {
		case rec.Client == selfClient:
			stateStr = LIME + BOLD + "LOCAL (SELF)" + RESET
		case rec.Online:
			stateStr = GREEN + BOLD + "ONLINE" + RESET
		case rec.LastSyncErr != "":
			stateStr = RED + trimDisplayWidth("ERR: "+rec.LastSyncErr, max(8, maxCols-106)) + RESET
		}

		cCell := trimDisplayWidth(rec.Client, 13)
		cPad := max(0, 13-displayWidth(cCell))
		epCell := trimDisplayWidth(ep, 18)
		epPad := max(0, 18-displayWidth(epCell))

		out.WriteString(fmt.Sprintf("%s%s%s%s%s │ %s%s │ %s%s │ %-8s │ %-11s │ %s%s%s%s │ %s │ %s\n",
			prefix, nameStyle, cCell, RESET, strings.Repeat(" ", cPad),
			epCell, strings.Repeat(" ", epPad),
			osArch, strings.Repeat(" ", osPad),
			strings.ToUpper(NormalizePeerTrustMode(rec.TrustMode)),
			strings.ToUpper(NormalizePeerAccess(rec.PeerAccess)),
			p2pCol, p2pCell, RESET, strings.Repeat(" ", p2pPad),
			escStr, stateStr))
	}
	out.WriteString(strings.Repeat("\n", maxRows-(end-p.peerScroll)))

	if p.peerSelected >= 0 && p.peerSelected < len(peers) {
		sel := peers[p.peerSelected]
		var tURIs []string
		for _, t := range sel.Targets {
			if t.IsEnabled() {
				tURIs = append(tURIs, t.DisplayURI(sel.Client))
			}
		}
		tSummary := "(none advertised)"
		if len(tURIs) > 0 {
			tSummary = strings.Join(tURIs, " & ")
		}
		p2pTag := sel.CryptoPostureBadge()
		if id := sel.P2PPublic.KeyID; id != "" {
			p2pTag += ":" + id
		}
		info := fmt.Sprintf("P2P: %s │ Tools: %s │ Targets: %s", p2pTag, sel.Capabilities.Summary(), tSummary)
		out.WriteString(fmt.Sprintf("%s[ PEER ]%s %s\n", BOLD, RESET, trimDisplayWidth(info, max(10, maxCols-9))))
	} else {
		out.WriteString("\n")
	}
}

// --- CENTERED MODAL OVERLAY RENDERING ---

func makeBoxHelpers(maxCols, desiredWidth int) (boxW, innerW int, topFn func(string) string, div, bot, blank string, rowFn func(string, string) string) {
	boxW = min(desiredWidth, max(28, maxCols-2))
	innerW = boxW - 2

	topFn = func(title string) string {
		if innerW >= len(title)+4 {
			rem := innerW - len(title)
			lBar := rem / 2
			rBar := rem - lBar
			return CYAN + BOLD + "╔" + strings.Repeat("═", lBar) + WHITE_BG + BOLD + title + RESET + CYAN + BOLD + strings.Repeat("═", rBar) + "╗" + RESET
		}
		return CYAN + BOLD + "╔" + strings.Repeat("═", innerW) + "╗" + RESET
	}
	div = CYAN + BOLD + "╟" + strings.Repeat("─", innerW) + "╢" + RESET
	bot = CYAN + BOLD + "╚" + strings.Repeat("═", innerW) + "╝" + RESET
	blank = CYAN + BOLD + "║" + RESET + strings.Repeat(" ", innerW) + CYAN + BOLD + "║" + RESET
	rowFn = func(plain, style string) string {
		trimmed := trimDisplayWidth(plain, innerW-2)
		rPad := max(0, innerW-2-displayWidth(trimmed))
		return CYAN + BOLD + "║" + RESET + " " + style + trimmed + RESET + strings.Repeat(" ", rPad+1) + CYAN + BOLD + "║" + RESET
	}
	return
}

func overlayCenteredBox(lines, boxLines []string, boxWidth, maxCols, screenRows int) []string {
	targetRows := min(screenRows, max(len(lines), len(boxLines)+2))
	for len(lines) < targetRows {
		lines = append(lines, "")
	}
	if len(boxLines) > len(lines) {
		boxLines = boxLines[:len(lines)]
	}
	topRow := max(0, (len(lines)-len(boxLines))/2)
	leftCol := max(0, (maxCols-boxWidth)/2)
	rightCol := leftCol + boxWidth
	rightWidth := max(0, maxCols-rightCol)

	out := make([]string, len(lines))
	for rIdx, bg := range lines {
		plainBg := stripANSI(bg)
		if rIdx < topRow || rIdx >= topRow+len(boxLines) {
			trimmedBg := trimDisplayWidth(plainBg, maxCols)
			if trimmedBg == "" {
				out[rIdx] = ""
			} else {
				out[rIdx] = DIM + trimmedBg + RESET
			}
			continue
		}
		boxRow := boxLines[rIdx-topRow]
		leftBg := slicePlainCols(plainBg, 0, leftCol)
		rightBg := slicePlainCols(plainBg, rightCol, rightWidth)
		out[rIdx] = DIM + leftBg + RESET + boxRow + DIM + rightBg + RESET
	}
	return out
}

func (p *tuiPeerState) applyModalOverlay(s *tuiState, lines []string, maxCols int) []string {
	if p.modal == peerModalNone {
		return lines
	}

	switch p.modal {
	case peerModalOriginPicker:
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 80)
		box := []string{
			topFn(" SELECT SNAPSHOT ORIGIN HOST (O) "),
			rowFn(fmt.Sprintf("  %-15s │ %-15s │ %-10s │ %s", "HOST", "OS / ARCH", "TRUST", "STATUS"), BOLD),
			div,
		}
		maxVis := max(4, s.rows-10)
		p.modalSelected, p.modalScroll = clampViewport(p.modalSelected, p.modalScroll, len(p.originItems), maxVis)
		end := min(len(p.originItems), p.modalScroll+maxVis)
		for i := p.modalScroll; i < end; i++ {
			it := p.originItems[i]
			cur, st := "  ", RESET
			if i == p.modalSelected {
				cur, st = "> ", WHITE_BG+BOLD
			} else if it.Online {
				st = LIME
			}
			line := fmt.Sprintf("%s%-15s │ %-15s │ %-10s │ %s",
				cur, trimDisplayWidth(it.Client, 15), trimDisplayWidth(it.OSArch, 15), it.TrustBadge, it.StateBadge)
			box = append(box, rowFn(line, st))
		}
		box = append(box,
			div,
			rowFn("[ ENTER: Select Origin │ u: Unseal in RAM │ s: Sync Pool │ ESC: Cancel ]", YELLOW+BOLD),
			bot,
		)
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalDestPicker:
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 88)
		orig := ""
		if s.activeSnap != nil {
			orig = s.activeSnap.Meta.Client
		}
		targetSnaps := p.activeBrowserTargetSnapshots(s, true)
		title := fmt.Sprintf(" SELECT RESTORE DESTINATION (D) FOR %s ", strings.ToUpper(orig))
		if len(targetSnaps) > 1 {
			title = fmt.Sprintf(" SELECT RESTORE DESTINATION (D) FOR %s [%d MOUNTS] ", strings.ToUpper(orig), len(targetSnaps))
		}
		box := []string{
			topFn(title),
		}
		maxVis := max(5, s.rows-12)
		p.modalSelected, p.modalScroll = clampViewport(p.modalSelected, p.modalScroll, len(p.destItems), maxVis)
		end := min(len(p.destItems), p.modalScroll+maxVis)
		lastGroup := CompatGroup(-1)
		for i := p.modalScroll; i < end; i++ {
			c := p.destItems[i]
			if c.Group != lastGroup {
				box = append(box, rowFn("[ "+c.Group.Label()+" ]", CYAN+BOLD))
				lastGroup = c.Group
			}
			cur, st := "  ", RESET
			switch {
			case i == p.modalSelected:
				cur, st = "> ", WHITE_BG+BOLD
			case c.Selectable:
				st = LIME
			case c.Group == CompatGroupNeedsPackage:
				st = YELLOW
			default:
				st = DIM
			}
			osTag := c.OS + "/" + c.Arch
			if c.Distro != "" && c.Distro != c.OS {
				osTag = c.Distro + "/" + c.Arch
			}
			line := fmt.Sprintf("%s%-14s │ %-17s │ %-18s │ %s",
				cur, trimDisplayWidth(c.Client, 14), trimDisplayWidth(osTag, 17), trimDisplayWidth(c.Badge, 18), c.Note)
			box = append(box, rowFn(line, st))
		}
		box = append(box, div)
		if p.modalSelected >= 0 && p.modalSelected < len(p.destItems) {
			sel := p.destItems[p.modalSelected]
			if sel.PackageHint != "" {
				box = append(box, rowFn("Missing Package -> "+sel.PackageHint+"  (press 'r' to re-probe)", YELLOW+BOLD))
			} else {
				box = append(box, rowFn("Detail: "+sel.Note, DIM))
			}
		}
		box = append(box,
			rowFn("[ ENTER: Select Dest │ r: Re-Probe Peer Packages │ ESC: Close ]", YELLOW+BOLD),
			bot,
		)
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalJobsHostPicker:
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 58)
		box := []string{topFn(" MONITOR RESTORE JOBS ON HOST "), div}
		selfClient := s.eng.ConfigSnapshot().EffectiveClient()
		for i, h := range p.jobsHostItems {
			cur, st := "  ", RESET
			if i == p.modalSelected {
				cur, st = "> ", WHITE_BG+BOLD
			}
			tag := h
			if h == selfClient {
				tag += " (self)"
			}
			box = append(box, rowFn(cur+tag, st))
		}
		box = append(box, div, rowFn("[ ENTER: View Jobs │ ESC: Cancel ]", YELLOW+BOLD), bot)
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalOnboarding:
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 94)
		box := []string{
			topFn(" PEER SSH KEY & _kerr ONBOARDING GUIDE "),
			rowFn("Private Key (0400): "+p.onboardingKey, LIME+BOLD),
		}
		if p.onboardingPubs != "" {
			box = append(box, rowFn("Public Key File(s): "+p.onboardingPubs, CYAN))
		}
		box = append(box, div)
		for _, l := range p.onboardingLines {
			box = append(box, rowFn(l, RESET))
		}
		box = append(box, div, rowFn("[ ENTER / ESC / SPACE / k : Close ]", YELLOW+BOLD), bot)
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalInspect:
		cfg := s.eng.ConfigSnapshot()
		p.reloadRegistry(s)
		rec, ok := p.reg.Peers[p.inspectClient]
		if !ok {
			rec = BuildSelfPeerRecord(cfg, p.reg)
		}
		escDetail := fmt.Sprintf("present=%v  seq=%d  epoch=%s", rec.HasEscrow, rec.EscrowSeq, rec.PassphraseID)
		if env, eErr := LoadEscrowEnvelope(cfg, rec.Client); eErr == nil && env != nil {
			kemDisp := env.KEMMode
			if kemDisp == "" {
				kemDisp = "legacy-v1"
			}
			sigDisp := env.SigAlg
			if sigDisp == "" {
				sigDisp = "hmac-only"
			}
			escDetail = fmt.Sprintf("v%d  seq=%d  kem=%s  sig=%s  epoch=%s",
				env.Version, env.EscrowSeq, kemDisp, sigDisp, env.PassphraseID)
		}
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 90)
		box := []string{
			topFn(" PEER INSPECTION: " + strings.ToUpper(rec.Client) + " "),
			rowFn(fmt.Sprintf("Endpoint    : %s (kerr_bin=%s)", rec.EndpointDisplay(), rec.EffectiveKerrBin()), CYAN),
			rowFn(fmt.Sprintf("Platform    : %s/%s (%s)", rec.Capabilities.OS, rec.Capabilities.Arch, rec.Capabilities.DistroPretty), RESET),
			rowFn(fmt.Sprintf("Archive SSL : %s [%s]  KeyID: %s", rec.Capabilities.SSLProvider, rec.Capabilities.CipherFlag, rec.KeyFingerprint), LIME),
			rowFn(fmt.Sprintf("P2P Crypto  : %s", rec.P2PPublic.PostureSummary()), LIME+BOLD),
			rowFn(fmt.Sprintf("Extractors  : %s", rec.Capabilities.Summary()), RESET),
			rowFn(fmt.Sprintf("Policy      : trust=%s  inbound=%s  escrow_creds=%v", rec.TrustMode, rec.PeerAccess, rec.EscrowTargetSecrets), RESET),
			rowFn(fmt.Sprintf("Sandbox Root: %s", rec.PeerRestoreRoot), RESET),
			rowFn(fmt.Sprintf("Escrow      : %s", escDetail), RESET),
		}
		if len(rec.Targets) > 0 {
			for idx, t := range rec.Targets {
				box = append(box, rowFn(fmt.Sprintf("Target %d    : %s", idx+1, t.DisplayURI(rec.Client)), CYAN))
			}
		}
		if rec.LastSyncErr != "" {
			box = append(box, rowFn("Last Error  : "+rec.LastSyncErr, RED+BOLD))
		}
		box = append(box,
			div,
			rowFn("[ e: Edit SSH Endpoint │ t: Probe Peer │ u: Unseal in RAM │ ESC: Close ]", YELLOW+BOLD),
			bot,
		)
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalHostKeyConfirm:
		boxW, _, topFn, div, bot, blank, rowFn := makeBoxHelpers(maxCols, 80)
		box := []string{
			topFn(" VERIFY PEER SSH HOST KEY "),
			blank,
			rowFn("Endpoint   : "+p.pendingEndpoint, CYAN+BOLD),
			rowFn("Fingerprint: "+p.pendingHostFP, LIME+BOLD),
			rowFn("Pin File   : "+s.eng.ConfigSnapshot().PeerKnownHostsPath(), DIM),
			blank,
			div,
			rowFn("[ y: Pin Host Key & Enroll │ s: Enroll Without Pinning │ ESC: Cancel ]", YELLOW+BOLD),
			bot,
		}
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)

	case peerModalConfirmRemove:
		boxW, _, topFn, div, bot, blank, rowFn := makeBoxHelpers(maxCols, 76)
		box := []string{
			topFn(" CONFIRM PEER REMOVAL "),
			blank,
			rowFn("Remove peer '"+p.removeClient+"' from local peer registry?", YELLOW+BOLD),
			blank,
			div,
			rowFn("[ y: Remove (keep .escrow) │ P: Remove & Purge .escrow │ ESC: Cancel ]", RED_BG+BOLD),
			bot,
		}
		return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)
	}
	return lines
}
