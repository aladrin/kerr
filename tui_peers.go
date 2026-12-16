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
				st.clearBrowserState()
				st.setStatus(fmt.Sprintf("Origin %s: %v", origin, err), true)
				return
			}
			if len(clients) > 0 {
				st.knownClients = clients
			}
			st.snapshots = snaps
			seen := make(map[string]bool)
			var ms []string
			for _, sn := range snaps {
				if sn.Meta.MountGuess != "" && !seen[sn.Meta.MountGuess] {
					seen[sn.Meta.MountGuess] = true
					ms = append(ms, sn.Meta.MountGuess)
				}
			}
			sort.Strings(ms)
			if len(ms) > 9 {
				ms = ms[:9]
			}
			st.mountSnaps = ms
			p.refreshActiveKeyFP(st)

			if modeBadge == "ONLINE" && origin != cfg.EffectiveClient() {
				p.destClient = origin
			} else if origin != cfg.EffectiveClient() && p.destClient == origin {
				p.destClient = cfg.EffectiveClient()
			}
			p.enforceDestModeGuardrails(st, cfg)
			st.setStatus(fmt.Sprintf("Loaded %d snapshots for %s [%s, T%d]", len(snaps), origin, modeBadge, st.activeTargetSlot), false)

			if (autoOpenBrowser || (st.view == viewBrowser && !st.timelineSubView)) && len(snaps) > 0 {
				targetSnap := preferredDefaultSnapshot(snaps)
				if st.mountFilter != "" {
					for _, cand := range snaps {
						if strings.EqualFold(cand.Meta.MountGuess, st.mountFilter) {
							targetSnap = cand
							break
						}
					}
				}
				anchor := ""
				if st.activeSnap != nil && st.activeSnap.Meta.Client == origin {
					anchor = st.currentBrowserAnchorPath()
					matchedExact := false
					for _, cand := range snaps {
						if cand.Meta.BaseName == st.activeSnap.Meta.BaseName {
							targetSnap = cand
							matchedExact = true
							break
						}
					}
					if !matchedExact {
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

	if s.activeSnap != nil &&
		s.activeSnap.Meta.Client == snap.Meta.Client &&
		s.activeSnap.Meta.MountSlug == snap.Meta.MountSlug &&
		s.browserTree != nil {
		s.captureTreeState()
	} else if s.activeSnap == nil ||
		s.activeSnap.Meta.Client != snap.Meta.Client ||
		s.activeSnap.Meta.MountSlug != snap.Meta.MountSlug {
		s.savedExpanded = nil
		s.savedMarks = nil
		s.savedFullMarked = false
	}

	wasInBrowser := (s.view == viewBrowser && !s.timelineSubView && !s.lastTimelineSub)
	s.browserLoadSeq++
	loadSeq := s.browserLoadSeq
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

	for _, off := range []int{-1, 1, -2, 2} {
		idx := s.browserSnapIdx + off
		if idx >= 0 && idx < len(s.browserMountSnaps) {
			neighbor := s.browserMountSnaps[idx]
			for _, cs := range SnapshotChainForTarget(s.browserMountSnaps, neighbor) {
				addSnap(cs)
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
	if len(s.browserMountSnaps) == 0 {
		return
	}
	snaps := append([]SnapshotRecord(nil), s.browserMountSnaps...)
	fallbackSlot := s.activeTargetSlot
	s.busyLabel = fmt.Sprintf("Indexing 0/%d snapshot catalogs for %s ...", len(snaps), snaps[0].Meta.MountGuess)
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
			st.setStatus(fmt.Sprintf("Indexed & HMAC-verified %d/%d catalogs for %s", loaded, len(snaps), snaps[0].Meta.MountGuess), false)
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
			if st.browserShowDel && st.activeSnap != nil {
				st.openSnapshotInBrowser(*st.activeSnap, st.currentBrowserAnchorPath())
			}
		})
	}()
}

func (p *tuiPeerState) preloadVersionTimelineCatalogs(s *tuiState) {
	if len(s.browserMountSnaps) == 0 || s.versionModalLoading {
		return
	}
	var pending []SnapshotRecord
	for _, sn := range s.browserMountSnaps {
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
			if st.activeSnap != nil && st.activeSnap.Meta.BaseName == snap.Meta.BaseName {
				st.activeSnap.GlacierState = state
			}
			if st.browserTree != nil && st.browserTree.Set != nil {
				for i := range st.browserTree.Set.LiveChain {
					if st.browserTree.Set.LiveChain[i].Meta.BaseName == snap.Meta.BaseName {
						st.browserTree.Set.LiveChain[i].GlacierState = state
					}
				}
			}
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
			st.setStatus(fmt.Sprintf("Archive %s state: %s (%s tier)", snap.Meta.BaseName, state, tier), false)
		})
	}()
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

	cands := EvaluateRestoreDestinations(cfg, p.reg, *s.activeSnap)
	for _, c := range cands {
		if c.Client == dest && !c.Selectable {
			msg := fmt.Sprintf("Destination %s cannot restore %s: %s", dest, orig, c.Note)
			if c.PackageHint != "" {
				msg += " (" + c.PackageHint + ") — press 'd' to pick a compatible peer"
			}
			s.setStatus(msg, true)
			return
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

	var fallbackNode *BrowserNode
	if s.browserSelected >= 0 && s.browserSelected < len(s.visibleNodes) {
		fallbackNode = s.visibleNodes[s.browserSelected]
	}
	steps, allPaths, fullSnap, planErr := ResolveUnifiedRestorePlan(s.browserTree, fallbackNode, rawSingleArchive)
	if planErr != nil {
		s.setStatus(planErr.Error(), true)
		return
	}

	if s.restoreMode == RestoreModeNewPath && strings.TrimSpace(s.restoreDest) == "" {
		defDest := filepath.Join(s.activeSnap.Meta.MountGuess, "restore_"+s.activeSnap.Meta.Timestamp.Format("20060102_150405"))
		if dest != orig {
			defDest = filepath.Join(cfg.EffectivePeerRestoreRoot(), orig, "restore_"+s.activeSnap.Meta.Timestamp.Format("20060102_150405"))
		} else if len(allPaths) == 1 && !fullSnap {
			defDest = filepath.Base(allPaths[0]) + ".restored"
		}
		s.promptMode = promptDestPath
		s.promptMasked = false
		s.promptTitle = fmt.Sprintf("Enter NEW_PATH target on %s", dest)
		s.promptBuf = defDest
		return
	}

	mode := s.restoreMode
	targetDest := s.restoreDest
	destExact := false
	if mode == RestoreModeNewPath && !fullSnap && len(allPaths) == 1 && len(steps) > 1 &&
		dest == orig && dest == cfg.EffectiveClient() {
		cleanMnt := filepath.Clean(s.activeSnap.Meta.MountGuess)
		if cleanMnt == "" || cleanMnt == "." {
			cleanMnt = "/"
		}
		targetDest = resolveNewPathTarget(cleanMnt, allPaths[0], targetDest, false)
		destExact = true
	}

	tier := s.restoreTier
	slotPin := s.restoreSlotPin
	s.busyLabel = fmt.Sprintf("Dispatching %d ordered restore job(s) onto %s ...", len(steps), dest)

	go func() {
		var dispatched int
		var firstJobID string
		var prevJobID string
		var firstErr error

		for i, step := range steps {
			opCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			spec := PeerRestoreJobSpec{
				DependsOnJobID:  prevJobID,
				OriginClient:    orig,
				TargetSlot:      slotPin,
				Archive:         step.Snapshot.Meta,
				MountPoint:      step.Snapshot.Meta.MountGuess,
				Tier:            tier,
				Mode:            mode,
				TargetDest:      targetDest,
				TargetDestExact: destExact,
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
	cands := EvaluateRestoreDestinations(cfg, p.reg, *s.activeSnap)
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
	if created {
		s.cfgDraft.PeerSSHKey = privPath
		s.cfgDirty = true
		s.syncDraftToEngine()
		s.setStatus("Generated 0400 Ed25519 peer key "+privPath, false)
	}
	p.onboardingKey = privPath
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
			st.setStatus(fmt.Sprintf("Enrolled %s (%s/%s, access=%s, priv=%v)",
				rec.Client, rec.Capabilities.OS, rec.Capabilities.Arch, rec.PeerAccess, pingRes.PrivCheckOK), false)
		})
	}()
}

func (p *tuiPeerState) startEditPeerFlow(s *tuiState, client string) {
	cfg := s.eng.ConfigSnapshot()
	if client == cfg.EffectiveClient() {
		s.setStatus("Local host uses local execution (edit policy with 1/2/3/4 above).", false)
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
	s.busyLabel = "Verifying HMAC & unsealing escrow for " + client + " ..."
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
				p.destItems = EvaluateRestoreDestinations(st.eng.ConfigSnapshot(), p.reg, *st.activeSnap)
			}
			if err != nil {
				st.setStatus(fmt.Sprintf("Probe %s failed: %v", client, err), true)
				return
			}
			st.setStatus(fmt.Sprintf("PASS %s (%dms): %s/%s, access=%s, priv=%v (%s)",
				client, rtt.Milliseconds(), pingRes.Self.Capabilities.OS, pingRes.Self.Capabilities.Arch,
				pingRes.Self.PeerAccess, pingRes.PrivCheckOK, pingRes.PrivNote), false)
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

	epochDisp := "unset"
	if p.reg != nil && p.reg.PassphraseID != "" {
		epochDisp = fmt.Sprintf("%s (seq %d)", p.reg.PassphraseID, p.reg.PassphraseSeq)
	}
	dirtyBadge := GREEN + "SAVED" + RESET
	if s.cfgDirty {
		dirtyBadge = YELLOW + BOLD + "UNSAVED [press 'w']" + RESET
	}

	out.WriteString(fmt.Sprintf("%s[1] Trust:%s %s%s%s │ %s[2] Escrow Creds:%s %s │ %s[3] Inbound:%s %s%s%s │ %s\n",
		BOLD, RESET, trustCol, trustMode, RESET,
		BOLD, RESET, escCreds,
		BOLD, RESET, accessCol, accessStr, RESET,
		dirtyBadge))
	out.WriteString(fmt.Sprintf("%s[4] Sandbox Root:%s %s │ %sPassphrase Epoch:%s %s\n",
		BOLD, RESET, trimDisplayWidth(s.cfgDraft.EffectivePeerRestoreRoot(), max(16, maxCols-46)),
		BOLD, RESET, epochDisp))
	out.WriteString(fmt.Sprintf("%s[ Actions ]%s %s[a] Add Peer%s  %s[s] Sync Pool%s  %s[p] Rotate Passphrase%s  %s[k] SSH Key & _kerr Setup%s\n",
		BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET, CYAN+BOLD, RESET))
	out.WriteString(strings.Repeat("─", maxCols) + "\n")

	out.WriteString(fmt.Sprintf("%s  %-14s │ %-20s │ %-13s │ %-10s │ %-11s │ %-13s │ %s%s\n%s\n",
		BOLD, "PEER CLIENT", "SSH ENDPOINT", "OS / ARCH", "TRUST", "ACCESS", "ESCROW", "STATE", RESET, strings.Repeat("─", maxCols)))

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
			stateStr = RED + trimDisplayWidth("ERR: "+rec.LastSyncErr, max(8, maxCols-96)) + RESET
		}

		cCell := trimDisplayWidth(rec.Client, 14)
		cPad := max(0, 14-displayWidth(cCell))
		epCell := trimDisplayWidth(ep, 20)
		epPad := max(0, 20-displayWidth(epCell))

		out.WriteString(fmt.Sprintf("%s%s%s%s%s │ %s%s │ %s%s │ %-10s │ %-11s │ %s │ %s\n",
			prefix, nameStyle, cCell, RESET, strings.Repeat(" ", cPad),
			epCell, strings.Repeat(" ", epPad),
			osArch, strings.Repeat(" ", osPad),
			strings.ToUpper(NormalizePeerTrustMode(rec.TrustMode)),
			strings.ToUpper(NormalizePeerAccess(rec.PeerAccess)),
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
		info := fmt.Sprintf("Tools: %s │ Targets: %s", sel.Capabilities.Summary(), tSummary)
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
		box := []string{
			topFn(fmt.Sprintf(" SELECT RESTORE DESTINATION (D) FOR %s ", strings.ToUpper(orig))),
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
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 92)
		box := []string{
			topFn(" PEER SSH KEY & _kerr ONBOARDING GUIDE "),
			rowFn("Private Key (0400): "+p.onboardingKey, LIME+BOLD),
			div,
		}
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
		boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 84)
		box := []string{
			topFn(" PEER INSPECTION: " + strings.ToUpper(rec.Client) + " "),
			rowFn(fmt.Sprintf("Endpoint    : %s (kerr_bin=%s)", rec.EndpointDisplay(), rec.EffectiveKerrBin()), CYAN),
			rowFn(fmt.Sprintf("Platform    : %s/%s (%s)", rec.Capabilities.OS, rec.Capabilities.Arch, rec.Capabilities.DistroPretty), RESET),
			rowFn(fmt.Sprintf("Crypto      : %s [%s]  KeyID: %s", rec.Capabilities.SSLProvider, rec.Capabilities.CipherFlag, rec.KeyFingerprint), LIME),
			rowFn(fmt.Sprintf("Extractors  : %s", rec.Capabilities.Summary()), RESET),
			rowFn(fmt.Sprintf("Policy      : trust=%s  inbound=%s  escrow_creds=%v", rec.TrustMode, rec.PeerAccess, rec.EscrowTargetSecrets), RESET),
			rowFn(fmt.Sprintf("Sandbox Root: %s", rec.PeerRestoreRoot), RESET),
			rowFn(fmt.Sprintf("Escrow      : present=%v  seq=%d  epoch=%s", rec.HasEscrow, rec.EscrowSeq, rec.PassphraseID), RESET),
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
