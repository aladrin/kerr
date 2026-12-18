//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	RESET    = "\033[0m"
	BOLD     = "\033[1m"
	DIM      = "\033[2m"
	RED      = "\033[31m"
	GREEN    = "\033[32m"
	LIME     = "\033[92m"
	YELLOW   = "\033[33m"
	BLUE     = "\033[34m"
	CYAN     = "\033[36m"
	WHITE_BG = "\033[47;30m"
	RED_BG   = "\033[41;37m"

	ansiAltEnter   = "\033[?1049h\033[?7l\033[?25l\033[2J\033[H"
	ansiAltExit    = "\033[?7h\033[?25h\033[?1049l"
	ansiSyncBegin  = "\033[?2026h"
	ansiSyncEnd    = "\033[?2026l"
	ansiClearHome  = "\033[2J\033[H"
	ansiHome       = "\033[H"
	ansiClearBelow = "\033[J"
	ansiClearEOL   = "\033[K"

	ttyEscTimeout = 50 * time.Millisecond
)

const (
	viewBrowser = iota
	viewJobs
	viewSettings
	viewPeers
	totalViews
)

type tuiKey int

const (
	keyRune tuiKey = iota
	keyUp
	keyDown
	keyLeft
	keyRight
	keyPageUp
	keyPageDown
	keyHome
	keyEnd
	keyEnter
	keyBackspace
	keyTab
	keyEsc
	keyCtrlU
	keyRedraw
	keyQuit
)

type tuiEvent struct {
	Kind tuiKey
	Ch   rune
}

type promptKind int

const (
	promptNone promptKind = iota
	promptFilter
	promptDestPath
	promptClientSwitch
	promptConfirmDelete
	promptEditSetting
)

type settingFieldID int

const (
	fieldEditSlot settingFieldID = iota
	fieldTargetType
	fieldS3Bucket
	fieldS3Region
	fieldS3Endpoint
	fieldS3PathStyle
	fieldS3Profile
	fieldS3AccessKey
	fieldS3SecretKey
	fieldLocalPath
	fieldLocalRequireMount
	fieldLocalSharedMount
	fieldSSHHost
	fieldSSHPort
	fieldSSHUser
	fieldSSHPath
	fieldSSHKey
	fieldFTPHost
	fieldFTPPort
	fieldFTPUser
	fieldFTPPassword
	fieldFTPPath
	fieldFTPTLS
	fieldFTPSkipVerify
	fieldClient
	fieldKeyPath
	fieldOpenSSLBin
	fieldLDLibraryPath
	fieldDefaultTier
	fieldActionTest
	fieldActionSave
	fieldActionGenKey
	fieldActionPeersView
	fieldActionAbout
)

type settingRow struct {
	id       settingFieldID
	label    string
	value    string
	isToggle bool
	isSecret bool
	isAction bool
	gapAbove bool
}

type tuiState struct {
	ctx             context.Context
	eng             *Engine
	ttyFD           int
	asyncC          chan func(*tuiState)
	cols, rows      int
	view            int
	lastView        int
	lastTimelineSub bool
	lastFrame       string
	sslSummary      string
	keyFP           string
	localMounts     []MountInfo

	statusMsg   string
	statusIsErr bool
	busyLabel   string
	aboutOpen   bool

	// View 0: Unified Host VFS & Point-in-Time Snapshot Browser (default) + Archive Inventory ('i')
	timelineSubView   bool
	activeTargetSlot  int  // 0 = auto-selecting highest-ranked ready target; 1 or 2 = active 1-based slot
	targetSlotPinned  bool // true when -g 1|2 was passed or operator manually cycled slot with 'g'
	activeClient      string
	knownClients      []string
	snapshots         []SnapshotRecord
	mountSnaps        []string
	mountFilter       string
	unifiedCaptures   []UnifiedCapturePoint
	unifiedCaptureIdx int
	browserUnifiedVFS bool
	timelineSelected  int
	timelineScroll    int

	browserMountSnaps []SnapshotRecord
	browserSnapIdx    int
	activeSnap        *SnapshotRecord
	browserTree       *UnifiedBrowserTree
	visibleNodes      []*BrowserNode
	browserSelected   int
	browserScroll     int
	browserShowDel    bool
	savedExpanded     []string
	savedMarks        []string
	savedFullMarked   bool
	browserLoadSeq    uint64

	versionModalOpen       bool
	versionModalPath       string
	versionModalVFSPath    string
	versionModalMount      string
	versionModalActiveBase string
	versionModalMountSnaps []SnapshotRecord
	versionModalAll        []FileVersionInfo
	versionModalItems      []FileVersionInfo
	versionModalIdxs       []int
	versionModalShowAll    bool
	versionModalSel        int
	versionModalScroll     int
	versionModalLoading    bool
	versionModalLoadMsg    string

	restoreMode    string
	restoreDest    string
	restoreTier    string
	restoreSlotPin int // 0 = AUTO (Highest-ranked READY), 1 = Slot 1, 2 = Slot 2

	// View 1: Jobs & Glacier Monitor
	jobsSelected int
	jobsScroll   int

	// View 2: Targets & System Config
	cfgDraft        *Config
	cfgDirty        bool
	editSlotIdx     int // 0 = Slot 1, 1 = Slot 2
	settingSelected int
	settingScroll   int
	pendingField    settingFieldID

	// View 3: Peer Pool, Hybrid Escrow, & Cross-Peer Modals
	peers tuiPeerState

	// Shared filter & modal prompt
	filterText   string
	promptMode   promptKind
	promptTitle  string
	promptBuf    string
	promptMasked bool
	pendingSnap  *SnapshotRecord
}

func decodeCSISequence(params []byte, finalByte byte) (tuiEvent, bool) {
	switch finalByte {
	case 'A':
		return tuiEvent{Kind: keyUp}, true
	case 'B':
		return tuiEvent{Kind: keyDown}, true
	case 'C':
		return tuiEvent{Kind: keyRight}, true
	case 'D':
		return tuiEvent{Kind: keyLeft}, true
	case 'H':
		return tuiEvent{Kind: keyHome}, true
	case 'F':
		return tuiEvent{Kind: keyEnd}, true
	case '~':
		num := params
		if semi := bytes.IndexByte(num, ';'); semi >= 0 {
			num = num[:semi]
		}
		switch string(num) {
		case "1", "7":
			return tuiEvent{Kind: keyHome}, true
		case "4", "8":
			return tuiEvent{Kind: keyEnd}, true
		case "5":
			return tuiEvent{Kind: keyPageUp}, true
		case "6":
			return tuiEvent{Kind: keyPageDown}, true
		}
	}
	return tuiEvent{}, false
}

func stepTTYInput(b []byte, timeoutFlush bool) (ev tuiEvent, emit bool, consumed int, needMore bool) {
	if len(b) == 0 {
		return tuiEvent{}, false, 0, false
	}
	switch b[0] {
	case 0x03:
		return tuiEvent{Kind: keyQuit}, true, 1, false
	case 0x0c:
		return tuiEvent{Kind: keyRedraw}, true, 1, false
	case 0x1b:
		if len(b) == 1 {
			if timeoutFlush {
				return tuiEvent{Kind: keyEsc}, true, 1, false
			}
			return tuiEvent{}, false, 0, true
		}
		switch b[1] {
		case 'O':
			if len(b) < 3 {
				if timeoutFlush {
					return tuiEvent{Kind: keyEsc}, true, 1, false
				}
				return tuiEvent{}, false, 0, true
			}
			switch b[2] {
			case 'A':
				return tuiEvent{Kind: keyUp}, true, 3, false
			case 'B':
				return tuiEvent{Kind: keyDown}, true, 3, false
			case 'C':
				return tuiEvent{Kind: keyRight}, true, 3, false
			case 'D':
				return tuiEvent{Kind: keyLeft}, true, 3, false
			case 'H':
				return tuiEvent{Kind: keyHome}, true, 3, false
			case 'F':
				return tuiEvent{Kind: keyEnd}, true, 3, false
			default:
				return tuiEvent{}, false, 3, false
			}

		case '[':
			const maxCSILen = 16
			for idx := 2; idx < len(b); idx++ {
				ch := b[idx]
				if ch >= 0x40 && ch <= 0x7e {
					mapped, ok := decodeCSISequence(b[2:idx], ch)
					return mapped, ok, idx + 1, false
				}
				if ch < 0x20 || ch > 0x7e {
					return tuiEvent{Kind: keyEsc}, true, 1, false
				}
				if idx >= maxCSILen {
					return tuiEvent{}, false, idx + 1, false
				}
			}
			if timeoutFlush {
				return tuiEvent{Kind: keyEsc}, true, 1, false
			}
			return tuiEvent{}, false, 0, true

		default:
			return tuiEvent{Kind: keyEsc}, true, 1, false
		}

	case '\r', '\n':
		return tuiEvent{Kind: keyEnter}, true, 1, false
	case 127, '\b':
		return tuiEvent{Kind: keyBackspace}, true, 1, false
	case '\t':
		return tuiEvent{Kind: keyTab}, true, 1, false
	case 0x15:
		return tuiEvent{Kind: keyCtrlU}, true, 1, false
	}

	if b[0] < 0x20 {
		return tuiEvent{}, false, 1, false
	}
	if !utf8.FullRune(b) && !timeoutFlush {
		return tuiEvent{}, false, 0, true
	}
	r, sz := utf8.DecodeRune(b)
	if sz <= 0 {
		sz = 1
	}
	switch r {
	case 0xf00e:
		return tuiEvent{Kind: keyUp}, true, sz, false
	case 0xf010, 0xf800:
		return tuiEvent{Kind: keyDown}, true, sz, false
	case 0xf011:
		return tuiEvent{Kind: keyLeft}, true, sz, false
	case 0xf012:
		return tuiEvent{Kind: keyRight}, true, sz, false
	case 0xf00f:
		return tuiEvent{Kind: keyPageUp}, true, sz, false
	case 0xf013:
		return tuiEvent{Kind: keyPageDown}, true, sz, false
	case 0xf00d:
		return tuiEvent{Kind: keyHome}, true, sz, false
	case 0xf018:
		return tuiEvent{Kind: keyEnd}, true, sz, false
	default:
		if r != utf8.RuneError && r >= 32 {
			return tuiEvent{Kind: keyRune, Ch: r}, true, sz, false
		}
		return tuiEvent{}, false, sz, false
	}
}

func startInputReader(r io.Reader, out chan<- tuiEvent, stop <-chan struct{}) {
	rawCh := make(chan []byte, 32)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				select {
				case rawCh <- chunk:
				case <-stop:
					return
				}
			}
			if err != nil || n == 0 {
				select {
				case <-stop:
					return
				default:
					if err == io.EOF {
						close(rawCh)
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
		}
	}()

	go func() {
		var pending []byte
		escTimer := time.NewTimer(ttyEscTimeout)
		escTimer.Stop()
		timerArmed := false

		disarmTimer := func() {
			if timerArmed {
				escTimer.Stop()
				timerArmed = false
			}
		}
		armTimer := func() {
			escTimer.Reset(ttyEscTimeout)
			timerArmed = true
		}
		drainPending := func(forceHead bool) (needMore bool, quit bool) {
			force := forceHead
			for len(pending) > 0 {
				ev, emit, consumed, waitMore := stepTTYInput(pending, force)
				force = false
				if waitMore {
					return true, false
				}
				pending = pending[consumed:]
				if len(pending) == 0 {
					pending = nil
				}
				if emit {
					select {
					case out <- ev:
					case <-stop:
						return false, true
					}
					if ev.Kind == keyQuit {
						return false, true
					}
				}
			}
			return false, false
		}

		for {
			var timerCh <-chan time.Time
			if timerArmed {
				timerCh = escTimer.C
			}
			select {
			case <-stop:
				disarmTimer()
				return
			case chunk, ok := <-rawCh:
				disarmTimer()
				if !ok {
					for len(pending) > 0 {
						_, quit := drainPending(true)
						if quit {
							return
						}
					}
					return
				}
				pending = append(pending, chunk...)
				needMore, quit := drainPending(false)
				if quit {
					return
				}
				if needMore && len(pending) > 0 {
					armTimer()
				}
			case <-timerCh:
				timerArmed = false
				needMore, quit := drainPending(true)
				if quit {
					return
				}
				if needMore && len(pending) > 0 {
					armTimer()
				}
			}
		}
	}()
}

func startTTYReader(tty *os.File, out chan<- tuiEvent, stop <-chan struct{}) {
	startInputReader(tty, out, stop)
}

func compactSSLSummary(summary string) string {
	s := strings.TrimSpace(summary)
	for {
		idx := strings.Index(s, " (Library:")
		if idx == -1 {
			break
		}
		end := strings.IndexByte(s[idx:], ')')
		if end == -1 {
			break
		}
		s = s[:idx] + s[idx+end+1:]
	}
	return strings.Join(strings.Fields(s), " ")
}

// RunTUI launches the 4-view restore-first Kerr terminal console on OpenBSD, FreeBSD, NetBSD, DragonFly, illumos, Linux, or Plan 9.
func RunTUI(ctx context.Context, eng *Engine, initialSlot int) error {
	sess, err := openRawTTYSession()
	if err != nil {
		return err
	}
	tty := sess.File
	fd := sess.FD
	restoreTerm := sess.Restore
	defer func() {
		if r := recover(); r != nil {
			restoreTerm()
			panic(r)
		}
	}()

	_, _ = tty.WriteString(ansiAltEnter)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cfg := eng.ConfigSnapshot()
	draft := cfg.Clone()
	draft.EnsureTargetSlots()

	startSlot := 0
	slotPinned := false
	if initialSlot >= 1 && initialSlot <= MaxTargets {
		startSlot = initialSlot
		slotPinned = true
	}

	cols, rows := queryWinsize(fd)
	st := &tuiState{
		ctx:              runCtx,
		eng:              eng,
		ttyFD:            fd,
		asyncC:           make(chan func(*tuiState), 64),
		cols:             cols,
		rows:             rows,
		view:             viewBrowser,
		lastView:         -1,
		activeTargetSlot: startSlot,
		targetSlotPinned: slotPinned,
		activeClient:     cfg.EffectiveClient(),
		restoreMode:      RestoreModeOverwrite,
		restoreTier:      cfg.EffectiveTier(""),
		restoreSlotPin:   initialSlot,
		cfgDraft:         draft,
	}
	st.peers.init(st)

	if rt, err := eng.ResolveSSL(); err == nil {
		st.sslSummary = compactSSLSummary(rt.Summary())
	} else {
		st.sslSummary = "SSL:MISSING"
		st.setStatus(err.Error(), true)
	}
	st.refreshKeyFP()
	if mounts, err := ListMounts(); err == nil {
		st.localMounts = mounts
	}
	_ = eng.LoadJobs()

	if cfg.ValidateTargets() != nil {
		if st.peers.reg != nil && len(st.peers.reg.Peers) > 1 {
			st.view = viewPeers
			st.setStatus("No local targets configured — select an Origin peer ('h') or configure targets in View 3.", false)
		} else {
			st.view = viewSettings
			st.setStatus("Configure up to 2 backup targets (View 3) or enroll peers (View 4) & press 's' to save.", false)
		}
	} else {
		st.triggerRefreshSnapshots(true)
		st.triggerPollJobs(true)
	}

	stopReader := make(chan struct{})
	inputCh := make(chan tuiEvent, 64)
	startTTYReader(tty, inputCh, stopReader)

	sigCh := make(chan os.Signal, 4)
	notifyTUISignals(sigCh)
	defer signal.Stop(sigCh)

	renderTick := time.NewTicker(250 * time.Millisecond)
	defer renderTick.Stop()
	jobWatchTick := time.NewTicker(1500 * time.Millisecond)
	defer jobWatchTick.Stop()
	thawTick := time.NewTicker(60 * time.Second)
	defer thawTick.Stop()

	st.renderFrame(tty, true)
	for {
		select {
		case <-runCtx.Done():
			close(stopReader)
			restoreTerm()
			return nil
		case sig := <-sigCh:
			if isWinchSignal(sig) {
				st.cols, st.rows = queryWinsize(fd)
				st.lastFrame = ""
				st.renderFrame(tty, true)
			} else {
				close(stopReader)
				restoreTerm()
				return nil
			}
		case fn := <-st.asyncC:
			fn(st)
			st.renderFrame(tty, false)
		case ev := <-inputCh:
			if ev.Kind == keyRedraw {
				st.cols, st.rows = queryWinsize(fd)
				st.lastFrame = ""
				st.renderFrame(tty, true)
				continue
			}
			if st.handleInput(ev) {
				close(stopReader)
				restoreTerm()
				return nil
			}
			st.renderFrame(tty, false)
		case <-jobWatchTick.C:
			if st.view == viewJobs && st.busyLabel == "" {
				curHost := st.peers.effectiveJobsHost(st)
				if curHost == st.eng.ConfigSnapshot().EffectiveClient() {
					_ = st.eng.LoadJobs()
					st.renderFrame(tty, false)
				} else {
					hasActive := false
					for _, j := range st.peers.remoteJobs {
						if !j.IsTerminal() && j.Status != JobThawing {
							hasActive = true
							break
						}
					}
					if hasActive {
						st.peers.triggerRefreshPeerJobs(st, false, true)
					}
				}
			}
		case <-thawTick.C:
			if st.eng.ConfigSnapshot().ValidateTargets() == nil {
				st.triggerPollJobs(true)
			}
			if st.view == viewJobs && st.peers.effectiveJobsHost(st) != st.eng.ConfigSnapshot().EffectiveClient() {
				st.peers.triggerRefreshPeerJobs(st, false, true)
			}
		case <-renderTick.C:
			st.renderFrame(tty, false)
		}
	}
}

func (s *tuiState) setStatus(msg string, isErr bool) {
	s.statusMsg = msg
	s.statusIsErr = isErr
}

func preferredDefaultSnapshot(snaps []SnapshotRecord) SnapshotRecord {
	for _, sn := range snaps {
		if filepath.Clean(sn.Meta.MountGuess) == "/" {
			return sn
		}
	}
	return snaps[0]
}

func (s *tuiState) clearBrowserState() {
	s.browserLoadSeq++
	s.browserUnifiedVFS = false
	s.browserMountSnaps = nil
	s.browserSnapIdx = 0
	s.activeSnap = nil
	s.browserTree = nil
	s.visibleNodes = nil
	s.browserSelected = 0
	s.browserScroll = 0
	s.savedExpanded = nil
	s.savedMarks = nil
	s.savedFullMarked = false
	s.versionModalOpen = false
	s.versionModalPath = ""
	s.versionModalVFSPath = ""
	s.versionModalMount = ""
	s.versionModalActiveBase = ""
	s.versionModalMountSnaps = nil
	s.versionModalAll = nil
	s.versionModalItems = nil
	s.versionModalIdxs = nil
	s.versionModalLoading = false
	s.versionModalLoadMsg = ""
}

func (s *tuiState) resetTargetSelectionForOrigin(client string) {
	clean := strings.TrimSpace(client)
	if clean != s.activeClient {
		s.clearBrowserState()
		s.mountFilter = ""
		s.unifiedCaptures = nil
		s.unifiedCaptureIdx = 0
	}
	s.activeClient = clean
	s.activeTargetSlot = 0
	s.targetSlotPinned = false
	s.restoreSlotPin = 0
}

func (s *tuiState) ensureBrowserInitialized() {
	if s.activeSnap != nil || len(s.snapshots) == 0 || s.busyLabel != "" {
		return
	}
	if s.mountFilter == "" {
		if len(s.unifiedCaptures) == 0 {
			s.unifiedCaptures = BuildUnifiedCapturePoints(s.snapshots, DefaultUnifiedCaptureWindow)
		}
		if len(s.unifiedCaptures) > 0 {
			idx := s.unifiedCaptureIdx
			if idx < 0 || idx >= len(s.unifiedCaptures) {
				idx = 0
			}
			s.openUnifiedCaptureInBrowser(idx, "")
			return
		}
	}
	if s.mountFilter != "" {
		list := s.filteredTimelineSnapshots()
		if len(list) > 0 {
			idx := s.timelineSelected
			if idx < 0 || idx >= len(list) {
				idx = 0
			}
			s.openSnapshotInBrowser(list[idx], "")
			return
		}
	}
	s.openSnapshotInBrowser(preferredDefaultSnapshot(s.snapshots), "")
}

func (s *tuiState) toggleTimelineSubView() {
	if !s.timelineSubView {
		s.timelineSubView = true
		s.filterText = ""
		if s.browserTree != nil {
			s.browserTree.InvalidateFilter()
		}
		if s.activeSnap != nil {
			list := s.filteredTimelineSnapshots()
			for i, rec := range list {
				if rec.Meta.BaseName == s.activeSnap.Meta.BaseName {
					s.timelineSelected = i
					break
				}
			}
		}
		return
	}
	s.timelineSubView = false
	s.filterText = ""
	if s.activeSnap != nil && len(s.snapshots) > 0 {
		if s.mountFilter == "" && !s.browserUnifiedVFS {
			capIdx := findUnifiedCaptureIndexForSnapshot(s.unifiedCaptures, s.activeSnap.Meta.BaseName)
			s.openUnifiedCaptureInBrowser(capIdx, "")
			return
		}
		if s.mountFilter != "" && (s.browserUnifiedVFS || !strings.EqualFold(s.activeSnap.Meta.MountGuess, s.mountFilter)) {
			s.switchBrowserMount(s.mountFilter)
			return
		}
	}
	s.ensureBrowserInitialized()
}

func (s *tuiState) originAvailableSlots(cfg *Config) []OriginTargetSlot {
	selfClient := cfg.EffectiveClient()
	orig := strings.TrimSpace(s.activeClient)
	if orig == "" || orig == selfClient {
		targets, err := cfg.ConfiguredTargets()
		if err != nil || len(targets) == 0 {
			return nil
		}
		out := make([]OriginTargetSlot, len(targets))
		for i, tc := range targets {
			out[i] = OriginTargetSlot{Slot: i + 1, Config: tc}
		}
		return out
	}

	if s.peers.originModeBadge == "ONLINE" && s.peers.reg != nil {
		if rec, ok := s.peers.reg.Peers[orig]; ok && len(rec.Targets) > 0 {
			var out []OriginTargetSlot
			slotNum := 0
			for _, tc := range rec.Targets {
				if !tc.IsEnabled() {
					continue
				}
				slotNum++
				if slotNum > MaxTargets {
					break
				}
				cp := tc.Clone()
				cp.Normalize(defaultAWSRegion(), os.Getenv("AWS_PROFILE"))
				out = append(out, OriginTargetSlot{Slot: slotNum, Config: cp})
			}
			if len(out) > 0 {
				return out
			}
		}
	}

	slots, err := s.eng.ResolveTargetSlotsForOrigin(orig, nil)
	if err != nil {
		return nil
	}
	return slots
}

func (s *tuiState) originTotalConfiguredTargets(cfg *Config) int {
	selfClient := cfg.EffectiveClient()
	orig := strings.TrimSpace(s.activeClient)
	if orig == "" || orig == selfClient {
		targets, _ := cfg.ConfiguredTargets()
		return len(targets)
	}
	if s.peers.reg != nil {
		if rec, ok := s.peers.reg.Peers[orig]; ok && len(rec.Targets) > 0 {
			cnt := 0
			for _, tc := range rec.Targets {
				if tc.IsEnabled() {
					cnt++
				}
			}
			if cnt > 0 {
				return min(MaxTargets, cnt)
			}
		}
	}
	return len(s.originAvailableSlots(cfg))
}

func (s *tuiState) restorePinAvailableSlots(cfg *Config) []OriginTargetSlot {
	selfClient := cfg.EffectiveClient()
	orig := strings.TrimSpace(s.activeClient)
	if orig == "" {
		orig = selfClient
	}
	if s.activeSnap != nil && strings.TrimSpace(s.activeSnap.Meta.Client) != "" {
		orig = strings.TrimSpace(s.activeSnap.Meta.Client)
	}
	dest := s.peers.effectiveDestClient(s)
	if orig == selfClient || dest == orig {
		activeOrig := strings.TrimSpace(s.activeClient)
		if activeOrig == "" {
			activeOrig = selfClient
		}
		if orig == activeOrig {
			return s.originAvailableSlots(cfg)
		}
	}
	slots, err := s.eng.ResolveTargetSlotsForOrigin(orig, nil)
	if err != nil {
		return nil
	}
	return slots
}

func (s *tuiState) refreshKeyFP() {
	s.peers.refreshActiveKeyFP(s)
}

func (s *tuiState) refreshSSLSummary() {
	if rt, err := s.eng.ResolveSSL(); err == nil {
		s.sslSummary = compactSSLSummary(rt.Summary())
	} else {
		s.sslSummary = "SSL:MISSING"
	}
}

func (s *tuiState) post(fn func(*tuiState)) {
	select {
	case s.asyncC <- fn:
	case <-s.ctx.Done():
	}
}

func (s *tuiState) syncDraftToEngine() {
	working := s.cfgDraft.Clone()
	_ = working.CompactTargets()
	s.eng.ApplyRuntimeConfig(working)
}

func (s *tuiState) headerTargetDisplay(cfg *Config) string {
	selfClient := cfg.EffectiveClient()
	orig := strings.TrimSpace(s.activeClient)
	if orig == "" {
		orig = selfClient
	}
	slots := s.originAvailableSlots(cfg)
	totalCfg := max(len(slots), s.originTotalConfiguredTargets(cfg))

	if orig != selfClient {
		lbl := s.peers.originHeaderLabel(s, cfg)
		if len(slots) == 0 {
			return lbl
		}
		if s.activeTargetSlot <= 0 {
			return lbl + " [AUTO]"
		}
		chosen := slots[0]
		for _, it := range slots {
			if it.Slot == s.activeTargetSlot {
				chosen = it
				break
			}
		}
		if totalCfg > 1 {
			return fmt.Sprintf("%s [T%d/%d] %s", lbl, chosen.Slot, totalCfg, chosen.Config.DisplayURI(orig))
		}
		return lbl + " " + chosen.Config.DisplayURI(orig)
	}

	if len(slots) == 0 {
		return "(no target configured)"
	}
	if s.activeTargetSlot <= 0 {
		if totalCfg > 1 {
			return fmt.Sprintf("[AUTO/%d] probing ready target...", totalCfg)
		}
		return slots[0].Config.DisplayURI(orig)
	}
	chosen := slots[0]
	for _, it := range slots {
		if it.Slot == s.activeTargetSlot {
			chosen = it
			break
		}
	}
	uri := chosen.Config.DisplayURI(orig)
	if totalCfg > 1 {
		return fmt.Sprintf("[T%d/%d] %s", chosen.Slot, totalCfg, uri)
	}
	return uri
}

func moveCursor(cur, delta, total int) int {
	if total <= 0 {
		return 0
	}
	next := cur + delta
	if next < 0 {
		return 0
	}
	if next >= total {
		return total - 1
	}
	return next
}

func clampViewport(sel, scroll, total, height int) (int, int) {
	if total <= 0 {
		return 0, 0
	}
	if sel >= total {
		sel = total - 1
	}
	if sel < 0 {
		sel = 0
	}
	if sel < scroll {
		scroll = sel
	}
	if sel >= scroll+height {
		scroll = sel - height + 1
	}
	if scroll < 0 {
		scroll = 0
	}
	return sel, scroll
}

// --- ASYNC OPERATIONS & UNIFIED SNAPSHOT BROWSER STATE ---

func (s *tuiState) triggerRefreshSnapshots(probeRestore bool) {
	s.peers.triggerRefreshOriginSnapshots(s, probeRestore, !s.timelineSubView)
}

func (s *tuiState) cycleActiveTargetSlot() {
	cfg := s.eng.ConfigSnapshot()
	slots := s.originAvailableSlots(cfg)
	if len(slots) == 0 {
		s.setStatus("No accessible backup targets configured for "+s.activeClient+".", true)
		return
	}
	if len(slots) == 1 {
		s.activeTargetSlot = slots[0].Slot
		s.setStatus(fmt.Sprintf("Only 1 accessible target (Slot %d) configured for %s.", slots[0].Slot, s.activeClient), false)
		return
	}
	nextIdx := 0
	for i, it := range slots {
		if it.Slot == s.activeTargetSlot {
			nextIdx = (i + 1) % len(slots)
			break
		}
	}
	s.activeTargetSlot = slots[nextIdx].Slot
	s.targetSlotPinned = true
	s.timelineSelected = 0
	s.timelineScroll = 0
	s.unifiedCaptures = nil
	s.unifiedCaptureIdx = 0
	s.clearBrowserState()
	s.triggerRefreshSnapshots(true)
}

func (s *tuiState) filteredTimelineSnapshots() []SnapshotRecord {
	var out []SnapshotRecord
	for _, snap := range s.snapshots {
		if s.mountFilter != "" && !strings.EqualFold(snap.Meta.MountGuess, s.mountFilter) {
			continue
		}
		if s.filterText != "" && s.view == viewBrowser && s.timelineSubView {
			hay := snap.Meta.BaseName + " " + snap.Meta.MountGuess + " " + snap.GlacierState + " " + snap.DataClass
			if rx, err := regexp.Compile("(?i)" + s.filterText); err == nil {
				if !rx.MatchString(hay) {
					continue
				}
			} else if !strings.Contains(strings.ToUpper(hay), strings.ToUpper(s.filterText)) {
				continue
			}
		}
		out = append(out, snap)
	}
	return out
}

func (s *tuiState) captureTreeState() {
	if s.browserTree == nil || s.browserTree.Root == nil {
		return
	}
	s.savedExpanded, s.savedMarks, s.savedFullMarked = s.browserTree.CaptureUIState()
}

func (s *tuiState) openUnifiedCaptureInBrowser(captureIdx int, anchorPath string) {
	s.timelineSubView = false
	s.mountFilter = ""
	s.peers.openUnifiedCaptureInBrowserPeerAware(s, captureIdx, anchorPath)
}

func (s *tuiState) openSnapshotInBrowser(snap SnapshotRecord, anchorPath string) {
	s.timelineSubView = false
	s.peers.openSnapshotInBrowserPeerAware(s, snap, anchorPath)
}

func (s *tuiState) applyUnifiedSnapshotSet(set *PointInTimeSnapshotSet, anchorPath string) {
	tree, err := NewUnifiedBrowserTree(set, s.browserShowDel)
	if err != nil {
		s.browserTree = nil
		s.visibleNodes = nil
		s.setStatus("Catalog merge error: "+err.Error(), true)
		return
	}
	tree.RestoreUIState(s.savedExpanded, s.savedMarks, s.savedFullMarked)

	resolvedAnchor := anchorPath
	if resolvedAnchor != "" {
		if node, lErr := tree.ExpandPath(resolvedAnchor); lErr == nil && node != nil {
			resolvedAnchor = node.RelPath
		}
	}
	s.browserTree = tree
	s.refreshVisibleNodes(resolvedAnchor)
	if s.versionModalOpen {
		s.refreshVersionModalHistory()
	}
}

func (s *tuiState) refreshVisibleNodes(anchorPath string) {
	if s.browserTree == nil {
		s.visibleNodes = nil
		s.browserSelected = 0
		s.browserScroll = 0
		return
	}
	f := ""
	if s.view == viewBrowser && !s.timelineSubView {
		f = s.filterText
	}
	s.visibleNodes = s.browserTree.Flatten(f)
	if anchorPath != "" {
		for i, n := range s.visibleNodes {
			if n.RelPath == anchorPath {
				s.browserSelected = i
				break
			}
		}
	}
	s.browserSelected, s.browserScroll = clampViewport(s.browserSelected, s.browserScroll, len(s.visibleNodes), s.browserTreeRows())
}

func (s *tuiState) currentBrowserAnchorPath() string {
	if s.browserSelected >= 0 && s.browserSelected < len(s.visibleNodes) {
		return s.visibleNodes[s.browserSelected].RelPath
	}
	return ""
}

func (s *tuiState) stepSnapshotDate(delta int) {
	if s.browserUnifiedVFS {
		if len(s.unifiedCaptures) <= 1 {
			s.setStatus("Only 1 unified capture date available for this host.", false)
			return
		}
		next := s.unifiedCaptureIdx + delta
		if next < 0 {
			s.setStatus("Already at newest unified capture date for this host.", false)
			return
		}
		if next >= len(s.unifiedCaptures) {
			s.setStatus("Already at oldest unified capture date for this host.", false)
			return
		}
		s.openUnifiedCaptureInBrowser(next, s.currentBrowserAnchorPath())
		return
	}
	if len(s.browserMountSnaps) <= 1 {
		s.setStatus("Only 1 snapshot available for this mountpoint.", false)
		return
	}
	next := s.browserSnapIdx + delta
	if next < 0 {
		s.setStatus("Already at newest capture date for this mount.", false)
		return
	}
	if next >= len(s.browserMountSnaps) {
		s.setStatus("Already at oldest capture date for this mount.", false)
		return
	}
	s.openSnapshotInBrowser(s.browserMountSnaps[next], s.currentBrowserAnchorPath())
}

func (s *tuiState) switchToUnifiedAllMount() {
	if len(s.snapshots) == 0 {
		return
	}
	if len(s.unifiedCaptures) == 0 {
		s.unifiedCaptures = BuildUnifiedCapturePoints(s.snapshots, DefaultUnifiedCaptureWindow)
	}
	if len(s.unifiedCaptures) == 0 {
		return
	}
	if s.browserUnifiedVFS && s.mountFilter == "" {
		s.setStatus(fmt.Sprintf("Already viewing ALL (%d) mounts in Unified Host VFS (/).", max(1, len(s.mountSnaps))), false)
		return
	}
	curRel := s.currentBrowserAnchorPath()
	vfsAnchor := curRel
	capIdx := s.unifiedCaptureIdx
	if !s.browserUnifiedVFS && s.activeSnap != nil {
		vfsAnchor = joinVFSPrefix(mountPointToVFSPrefix(snapshotMountKey(*s.activeSnap)), curRel)
		capIdx = findUnifiedCaptureIndexForSnapshot(s.unifiedCaptures, s.activeSnap.Meta.BaseName)
	}
	s.mountFilter = ""
	s.timelineSelected = 0
	s.openUnifiedCaptureInBrowser(capIdx, vfsAnchor)
}

func (s *tuiState) switchBrowserMount(mountGuess string) {
	wantMP := canonicalMountPoint(mountGuess)
	var target *SnapshotRecord
	if s.browserUnifiedVFS && s.unifiedCaptureIdx >= 0 && s.unifiedCaptureIdx < len(s.unifiedCaptures) {
		for _, at := range s.unifiedCaptures[s.unifiedCaptureIdx].ActiveTargets {
			if strings.EqualFold(snapshotMountKey(at), wantMP) {
				cp := at
				target = &cp
				break
			}
		}
	}
	if target == nil {
		for _, sn := range s.snapshots {
			if strings.EqualFold(snapshotMountKey(sn), wantMP) || strings.EqualFold(sn.Meta.MountGuess, mountGuess) {
				cp := sn
				target = &cp
				break
			}
		}
	}
	if target == nil {
		return
	}

	curRel := s.currentBrowserAnchorPath()
	mntAnchor := ""
	if s.browserUnifiedVFS {
		if rel, ok := trimVFSPrefix(curRel, mountPointToVFSPrefix(snapshotMountKey(*target))); ok {
			mntAnchor = rel
		}
	} else if s.activeSnap != nil && strings.EqualFold(snapshotMountKey(*s.activeSnap), snapshotMountKey(*target)) {
		mntAnchor = curRel
	}

	s.mountFilter = target.Meta.MountGuess
	s.timelineSelected = 0
	s.openSnapshotInBrowser(*target, mntAnchor)
}

func (s *tuiState) cycleBrowserMount() {
	if len(s.mountSnaps) == 0 {
		s.setStatus("No mountpoints available for this origin.", false)
		return
	}
	if len(s.mountSnaps) == 1 {
		if s.browserUnifiedVFS {
			s.switchBrowserMount(s.mountSnaps[0])
		} else {
			s.switchToUnifiedAllMount()
		}
		return
	}
	if s.browserUnifiedVFS || s.mountFilter == "" {
		s.switchBrowserMount(s.mountSnaps[0])
		return
	}
	curMount := s.mountFilter
	if curMount == "" && s.activeSnap != nil {
		curMount = s.activeSnap.Meta.MountGuess
	}
	for i, m := range s.mountSnaps {
		if strings.EqualFold(m, curMount) {
			if i+1 < len(s.mountSnaps) {
				s.switchBrowserMount(s.mountSnaps[i+1])
			} else {
				s.switchToUnifiedAllMount()
			}
			return
		}
	}
	s.switchToUnifiedAllMount()
}

func (s *tuiState) toggleShowDeleted() {
	if s.activeSnap == nil {
		return
	}
	s.browserShowDel = !s.browserShowDel
	anchor := s.currentBrowserAnchorPath()
	if s.browserUnifiedVFS {
		s.openUnifiedCaptureInBrowser(s.unifiedCaptureIdx, anchor)
	} else {
		s.openSnapshotInBrowser(*s.activeSnap, anchor)
	}
	if s.browserShowDel {
		s.setStatus("Showing deleted historical entries [DEL] from prior L0 baselines ('.' to hide).", false)
	} else {
		s.setStatus("Hiding deleted historical entries ('.' to show).", false)
	}
}

func (s *tuiState) resolveBrowserNodeMountHistoryTarget(vfsRelPath string) (mountPoint string, mountRelPath string, activeBase string, mountSnaps []SnapshotRecord) {
	cleanVFS := cleanCatalogRelPath(vfsRelPath)
	snapsForMount := func(mp, slug string, fallback SnapshotRecord) []SnapshotRecord {
		var out []SnapshotRecord
		for _, cand := range s.snapshots {
			if snapshotMountKey(cand) == mp || (slug != "" && cand.Meta.MountSlug == slug) {
				out = append(out, cand)
			}
		}
		if len(out) == 0 && fallback.Meta.BaseName != "" {
			out = []SnapshotRecord{fallback}
		}
		return out
	}

	if s.browserTree != nil && s.browserTree.Set != nil && s.browserTree.Set.IsMultiMount() {
		if mntSet, mntRel, ok := s.browserTree.Set.ResolveVFSPath(cleanVFS); ok {
			mp := canonicalMountPoint(mntSet.MountPoint)
			return mp, mntRel, mntSet.Target.Meta.BaseName, snapsForMount(mp, mntSet.Target.Meta.MountSlug, mntSet.Target)
		}
		mSets := s.browserTree.Set.MountSets()
		if len(mSets) > 0 {
			chosen := mSets[0]
			for _, ms := range mSets {
				if cleanVFS != "" && strings.HasPrefix(ms.VFSPrefix, cleanVFS+"/") {
					chosen = ms
					break
				}
			}
			mp := canonicalMountPoint(chosen.MountPoint)
			rel, ok := trimVFSPrefix(cleanVFS, chosen.VFSPrefix)
			if !ok {
				rel = ""
			}
			return mp, rel, chosen.Target.Meta.BaseName, snapsForMount(mp, chosen.Target.Meta.MountSlug, chosen.Target)
		}
	}

	mp := "/"
	actBase := ""
	if s.activeSnap != nil {
		mp = snapshotMountKey(*s.activeSnap)
		actBase = s.activeSnap.Meta.BaseName
	}
	return mp, cleanVFS, actBase, s.browserMountSnaps
}

// selectCaptureEvents filters a full mountpoint FileHistory down to only the snapshots
// that directly captured (L0 baseline, added, modified) or first deleted the path.
func selectCaptureEvents(all []FileVersionInfo) ([]FileVersionInfo, []int) {
	var items []FileVersionInfo
	var idxs []int
	for i, h := range all {
		if h.CatalogLoaded && h.DirectEvent {
			items = append(items, h)
			idxs = append(idxs, i)
		}
	}
	if len(items) == 0 {
		seenSource := make(map[string]bool)
		for i, h := range all {
			if h.CatalogLoaded && h.Present && h.SourceArchive.BaseName == h.Snapshot.Meta.BaseName && !seenSource[h.SourceArchive.BaseName] {
				seenSource[h.SourceArchive.BaseName] = true
				items = append(items, h)
				idxs = append(idxs, i)
			}
		}
	}
	return items, idxs
}

func (s *tuiState) refreshVersionModalHistory() {
	var preferBase string
	if s.versionModalSel >= 0 && s.versionModalSel < len(s.versionModalItems) {
		preferBase = s.versionModalItems[s.versionModalSel].Snapshot.Meta.BaseName
	} else if s.browserSelected >= 0 && s.browserSelected < len(s.visibleNodes) {
		preferBase = s.visibleNodes[s.browserSelected].SourceSnap.Meta.BaseName
	}
	if preferBase == "" && s.versionModalActiveBase != "" {
		preferBase = s.versionModalActiveBase
	}
	if preferBase == "" && s.activeSnap != nil {
		preferBase = s.activeSnap.Meta.BaseName
	}

	sourceSnaps := s.versionModalMountSnaps
	if len(sourceSnaps) == 0 {
		sourceSnaps = s.browserMountSnaps
	}

	s.versionModalAll = s.eng.FileHistory(sourceSnaps, s.versionModalPath)
	if s.versionModalShowAll {
		s.versionModalItems = append([]FileVersionInfo(nil), s.versionModalAll...)
		s.versionModalIdxs = make([]int, len(s.versionModalAll))
		for i := range s.versionModalAll {
			s.versionModalIdxs[i] = i
		}
	} else {
		s.versionModalItems, s.versionModalIdxs = selectCaptureEvents(s.versionModalAll)
	}

	sel := 0
	if preferBase != "" {
		found := false
		for i, it := range s.versionModalItems {
			if it.Snapshot.Meta.BaseName == preferBase {
				sel = i
				found = true
				break
			}
		}
		if !found && s.versionModalActiveBase != "" {
			for i, it := range s.versionModalItems {
				if it.Snapshot.Meta.BaseName == s.versionModalActiveBase {
					sel = i
					found = true
					break
				}
			}
		}
		if !found && s.activeSnap != nil {
			for i, it := range s.versionModalItems {
				if it.Snapshot.Meta.BaseName == s.activeSnap.Meta.BaseName {
					sel = i
					break
				}
			}
		}
	}
	s.versionModalSel = sel
	if s.versionModalSel >= len(s.versionModalItems) {
		s.versionModalSel = max(0, len(s.versionModalItems)-1)
	}
}

func (s *tuiState) openVersionTimelineModal() {
	if s.activeSnap == nil {
		s.setStatus("No active snapshot loaded.", true)
		return
	}
	vfsAnchor := s.currentBrowserAnchorPath()
	mnt, mntRel, actBase, mSnaps := s.resolveBrowserNodeMountHistoryTarget(vfsAnchor)
	if len(mSnaps) == 0 {
		s.setStatus("No snapshots available for selected mount.", true)
		return
	}
	s.versionModalVFSPath = vfsAnchor
	s.versionModalPath = mntRel
	s.versionModalMount = mnt
	s.versionModalActiveBase = actBase
	s.versionModalMountSnaps = mSnaps
	s.versionModalShowAll = false
	s.versionModalItems = nil
	s.versionModalIdxs = nil
	s.versionModalSel = 0
	s.versionModalScroll = 0
	s.refreshVersionModalHistory()
	s.versionModalOpen = true

	needLoad := false
	for _, sn := range mSnaps {
		if sn.HasAuthenticatedCatalog() && !s.eng.HasIndexedCatalog(sn.Meta) {
			needLoad = true
			break
		}
	}
	if needLoad && !s.versionModalLoading {
		s.peers.preloadVersionTimelineCatalogs(s)
	}
}

func (s *tuiState) triggerThawSnapshot(snap SnapshotRecord) {
	s.peers.triggerThawOriginSnapshot(s, snap)
}

func (s *tuiState) cycleRestoreSlotPin() {
	cfg := s.eng.ConfigSnapshot()
	slots := s.restorePinAvailableSlots(cfg)
	if len(slots) <= 1 {
		s.restoreSlotPin = 0
		s.setStatus("Restore source: AUTO (single accessible target).", false)
		return
	}
	if s.restoreSlotPin <= 0 {
		s.restoreSlotPin = slots[0].Slot
	} else {
		nextPin := 0
		for i, it := range slots {
			if it.Slot == s.restoreSlotPin {
				if i+1 < len(slots) {
					nextPin = slots[i+1].Slot
				} else {
					nextPin = 0
				}
				break
			}
		}
		s.restoreSlotPin = nextPin
	}
	if s.restoreSlotPin == 0 {
		s.setStatus("Restore source: AUTO (prefers highest-ranked READY target; config order breaks ties)", false)
	} else {
		for _, it := range slots {
			if it.Slot == s.restoreSlotPin {
				s.setStatus(fmt.Sprintf("Restore source pinned to Target %d (%s)", it.Slot, it.Config.DisplayURI(s.activeClient)), false)
				return
			}
		}
	}
}

func (s *tuiState) dispatchRestoreFromBrowser(rawSingleArchive bool) {
	s.peers.dispatchPoolRestoreFromBrowser(s, rawSingleArchive)
}

func (s *tuiState) triggerPollJobs(silent bool) {
	s.peers.triggerRefreshPeerJobs(s, true, silent)
}

func (s *tuiState) triggerDeleteSnapshot(snap SnapshotRecord) {
	slot := snap.TargetSlot
	if slot <= 0 {
		slot = max(1, s.activeTargetSlot)
	}
	s.busyLabel = fmt.Sprintf("Deleting snapshot %s from target %d...", snap.Meta.BaseName, slot)
	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
		defer cancel()
		stores, err := s.eng.StoresForOrigin(opCtx, snap.Meta.Client, slot, nil)
		if err != nil || len(stores) == 0 {
			msg := "target unavailable"
			if err != nil {
				msg = err.Error()
			}
			s.post(func(st *tuiState) { st.busyLabel = ""; st.setStatus(msg, true) })
			return
		}
		err = stores[0].DeleteSnapshot(opCtx, snap.Meta)
		s.post(func(st *tuiState) {
			st.busyLabel = ""
			if err != nil {
				st.setStatus("Delete error: "+err.Error(), true)
				return
			}
			clearActive := st.activeSnap != nil && st.activeSnap.Meta.BaseName == snap.Meta.BaseName
			if !clearActive && st.browserTree != nil && st.browserTree.Set != nil {
				for _, ls := range st.browserTree.Set.AllLiveSnapshots() {
					if ls.Meta.BaseName == snap.Meta.BaseName {
						clearActive = true
						break
					}
				}
			}
			if clearActive {
				st.clearBrowserState()
			}
			st.setStatus(fmt.Sprintf("Deleted snapshot %s from target %d (%s).", snap.Meta.BaseName, slot, strings.ToUpper(stores[0].Driver())), false)
			st.triggerRefreshSnapshots(false)
		})
	}()
}

func (s *tuiState) triggerTestTargetsAndCrypto() {
	s.syncDraftToEngine()
	testCfg := s.eng.ConfigSnapshot()
	s.activeClient = testCfg.EffectiveClient()
	s.restoreTier = testCfg.EffectiveTier("")
	s.busyLabel = "Running ChaCha20+HMAC self-test & probing configured target(s)..."

	go func() {
		opCtx, cancel := context.WithTimeout(s.ctx, 35*time.Second)
		defer cancel()
		km, err := s.eng.EnsureKeyForClient(testCfg.EffectiveClient(), true)
		if err != nil {
			s.post(func(st *tuiState) { st.busyLabel = ""; st.setStatus("Key error: "+err.Error(), true) })
			return
		}
		fp := km.Fingerprint()
		rt, err := SelfTestSSL(opCtx, testCfg, km)
		km.Wipe()
		if err != nil {
			s.post(func(st *tuiState) {
				st.busyLabel = ""
				st.refreshSSLSummary()
				st.setStatus("Crypto self-test failed: "+err.Error(), true)
			})
			return
		}

		stores, err := NewTargetStores(opCtx, testCfg)
		var uris []string
		if err == nil {
			for _, store := range stores {
				if tErr := store.TestConnection(opCtx, testCfg.EffectiveClient()); tErr != nil {
					err = fmt.Errorf("target %d (%s): %w", store.Slot(), store.DisplayURI(testCfg.EffectiveClient()), tErr)
					break
				}
				uris = append(uris, store.DisplayURI(testCfg.EffectiveClient()))
			}
		}

		s.post(func(st *tuiState) {
			st.busyLabel = ""
			st.sslSummary = compactSSLSummary(rt.Summary())
			st.keyFP = fp
			if err != nil {
				st.setStatus(err.Error(), true)
			} else {
				st.setStatus(fmt.Sprintf("PASS: %s (key %s) + %d target(s): %s", st.sslSummary, fp, len(uris), strings.Join(uris, " & ")), false)
			}
		})
	}()
}

// --- SETTINGS SCHEMA BUILDER ---

func maskSecret(val string) string {
	if val == "" {
		return ""
	}
	return strings.Repeat("*", 16) + " (configured)"
}

func formatPortVal(p int, def int) string {
	if p <= 0 {
		return fmt.Sprintf("%d (default)", def)
	}
	return strconv.Itoa(p)
}

func (s *tuiState) buildSettingRows() []settingRow {
	s.cfgDraft.EnsureTargetSlots()
	if s.editSlotIdx < 0 || s.editSlotIdx >= MaxTargets {
		s.editSlotIdx = 0
	}
	tc := s.cfgDraft.Targets[s.editSlotIdx]
	slotNum := s.editSlotIdx + 1

	s1Tag := s.cfgDraft.Targets[0].Type
	if s1Tag == "" {
		s1Tag = "none"
	}
	s2Tag := s.cfgDraft.Targets[1].Type
	if s2Tag == "" {
		s2Tag = "none"
	}
	slotSwitch := fmt.Sprintf("Slot 1 (%s)  │  Slot 2 (%s)   [Editing Slot %d — press 1/2 or SPACE]",
		strings.ToUpper(s1Tag), strings.ToUpper(s2Tag), slotNum)

	typeVal := strings.ToUpper(tc.Type)
	if !tc.IsEnabled() {
		typeVal = "NONE (disabled)"
	}

	rows := []settingRow{
		{id: fieldEditSlot, label: "Target Slot Selector", value: slotSwitch, isToggle: true},
		{id: fieldTargetType, label: fmt.Sprintf("Slot %d Target Driver", slotNum), value: typeVal + "  (ENTER/SPACE to cycle)", isToggle: true},
	}

	switch tc.DriverKind() {
	case TargetTypeS3:
		secMask := "(empty — using AWS profile / IAM / env)"
		if tc.SecretAccessKey != "" {
			secMask = maskSecret(tc.SecretAccessKey)
		}
		rows = append(rows,
			settingRow{id: fieldS3Bucket, label: fmt.Sprintf("Slot %d S3 Bucket", slotNum), value: tc.Bucket},
			settingRow{id: fieldS3Region, label: fmt.Sprintf("Slot %d AWS Region", slotNum), value: tc.Region},
			settingRow{id: fieldS3Endpoint, label: fmt.Sprintf("Slot %d Custom Endpoint", slotNum), value: tc.Endpoint},
			settingRow{id: fieldS3PathStyle, label: fmt.Sprintf("Slot %d Force Path-Style", slotNum), value: fmt.Sprintf("%v", tc.ForcePathStyle), isToggle: true},
			settingRow{id: fieldS3Profile, label: fmt.Sprintf("Slot %d AWS Profile", slotNum), value: tc.AWSProfile},
			settingRow{id: fieldS3AccessKey, label: fmt.Sprintf("Slot %d AWS Access Key ID", slotNum), value: tc.AccessKeyID},
			settingRow{id: fieldS3SecretKey, label: fmt.Sprintf("Slot %d AWS Secret Key", slotNum), value: secMask, isSecret: true},
		)

	case TargetTypeLocal:
		rows = append(rows,
			settingRow{id: fieldLocalPath, label: fmt.Sprintf("Slot %d Directory Path", slotNum), value: tc.Path},
			settingRow{id: fieldLocalRequireMount, label: fmt.Sprintf("Slot %d Require Mount", slotNum), value: fmt.Sprintf("%v  (true = NFS/CIFS/USB guard)", tc.RequireMount), isToggle: true},
			settingRow{id: fieldLocalSharedMount, label: fmt.Sprintf("Slot %d Shared Cluster Mount", slotNum), value: fmt.Sprintf("%v  (true = shared NFS/CIFS/9P across peers)", tc.SharedMount), isToggle: true},
		)

	case TargetTypeSSH:
		usr := tc.User
		if usr == "" {
			usr = "(default SSH user / root)"
		}
		keyVal := tc.SSHKey
		if keyVal == "" {
			keyVal = "(default key / factotum)"
		}
		rows = append(rows,
			settingRow{id: fieldSSHHost, label: fmt.Sprintf("Slot %d SSH Host", slotNum), value: tc.Host},
			settingRow{id: fieldSSHPort, label: fmt.Sprintf("Slot %d SSH Port", slotNum), value: formatPortVal(tc.Port, 22)},
			settingRow{id: fieldSSHUser, label: fmt.Sprintf("Slot %d SSH User", slotNum), value: usr},
			settingRow{id: fieldSSHPath, label: fmt.Sprintf("Slot %d Remote Path", slotNum), value: tc.Path},
			settingRow{id: fieldSSHKey, label: fmt.Sprintf("Slot %d SSH Key / Thumbfile", slotNum), value: keyVal},
		)

	case TargetTypeFTP:
		rows = append(rows,
			settingRow{id: fieldFTPHost, label: fmt.Sprintf("Slot %d FTPS/FTP Host", slotNum), value: tc.Host},
			settingRow{id: fieldFTPPort, label: fmt.Sprintf("Slot %d FTPS/FTP Port", slotNum), value: formatPortVal(tc.Port, 21)},
			settingRow{id: fieldFTPUser, label: fmt.Sprintf("Slot %d FTPS/FTP User", slotNum), value: tc.User},
			settingRow{id: fieldFTPPassword, label: fmt.Sprintf("Slot %d FTPS/FTP Password", slotNum), value: maskSecret(tc.Password), isSecret: true},
			settingRow{id: fieldFTPPath, label: fmt.Sprintf("Slot %d Remote Path", slotNum), value: tc.Path},
			settingRow{id: fieldFTPTLS, label: fmt.Sprintf("Slot %d Explicit FTPS TLS", slotNum), value: fmt.Sprintf("%v  (AUTH TLS + PROT P)", tc.UseTLS()), isToggle: true},
			settingRow{id: fieldFTPSkipVerify, label: fmt.Sprintf("Slot %d Skip Cert Verify", slotNum), value: fmt.Sprintf("%v", tc.InsecureSkipVerify), isToggle: true},
		)
	}

	sslDisp := s.cfgDraft.OpenSSLBin
	if sslDisp == "" {
		sslDisp = "(auto-detect: " + s.sslSummary + ")"
	}
	ldDisp := s.cfgDraft.LDLibraryPath
	if ldDisp == "" && DefaultLDLibraryPath != "" {
		ldDisp = "(auto if present: " + DefaultLDLibraryPath + ")"
	}

	rows = append(rows,
		settingRow{id: fieldClient, label: "Client Identifier", value: s.cfgDraft.EffectiveClient(), gapAbove: true},
		settingRow{id: fieldKeyPath, label: "Master Keyfile (0400)", value: s.cfgDraft.EffectiveKeyPath()},
		settingRow{id: fieldOpenSSLBin, label: "SSL Binary Override", value: sslDisp},
		settingRow{id: fieldLDLibraryPath, label: "SSL LD_LIBRARY_PATH", value: ldDisp},
		settingRow{id: fieldDefaultTier, label: "Default Glacier Tier", value: s.cfgDraft.EffectiveTier(""), isToggle: true},
		settingRow{id: fieldActionTest, label: "[ Test Configured Target(s) & ChaCha20+HMAC Self-Test ]", isAction: true, gapAbove: true},
		settingRow{id: fieldActionSave, label: "[ Save Configuration to Disk (0600) ]", isAction: true},
		settingRow{id: fieldActionGenKey, label: "[ Generate / Verify Client 0400 Keyfile ]", isAction: true},
		settingRow{id: fieldActionPeersView, label: "[ Manage Peer Pool, Hybrid Escrow & Passphrase (View 4) -> ]", isAction: true},
		settingRow{id: fieldActionAbout, label: fmt.Sprintf("[ About Kerr v%s ]", Version()), isAction: true},
	)
	return rows
}

func cycleSlotDriverType(slotIdx int, current string) string {
	var order []string
	if slotIdx == 0 {
		order = []string{TargetTypeS3, TargetTypeLocal, TargetTypeSSH, TargetTypeFTPS, TargetTypeFTP}
	} else {
		order = []string{"none", TargetTypeLocal, TargetTypeSSH, TargetTypeFTPS, TargetTypeFTP, TargetTypeS3}
	}
	cur := strings.ToLower(strings.TrimSpace(current))
	for i, v := range order {
		if v == cur {
			return order[(i+1)%len(order)]
		}
	}
	return order[0]
}

// --- INPUT DISPATCH ---

func (s *tuiState) triggerThawActiveChain() {
	if s.activeSnap == nil {
		return
	}
	var chain []SnapshotRecord
	if s.browserTree != nil && s.browserTree.Set != nil {
		chain = s.browserTree.Set.AllLiveSnapshots()
	}
	if len(chain) == 0 {
		chain = []SnapshotRecord{*s.activeSnap}
	}

	var toThaw []SnapshotRecord
	for _, sn := range chain {
		if sn.GlacierState != GlacierReady {
			toThaw = append(toThaw, sn)
		}
	}
	if len(toThaw) == 0 && len(chain) > 1 {
		s.setStatus(fmt.Sprintf("All %d active mount chain archive(s) are already READY.", len(chain)), false)
		return
	}
	if len(toThaw) <= 1 {
		target := *s.activeSnap
		if len(toThaw) == 1 {
			target = toThaw[0]
		}
		s.triggerThawSnapshot(target)
		return
	}

	tier := s.restoreTier
	fallbackSlot := max(1, s.activeTargetSlot)
	s.busyLabel = fmt.Sprintf("Submitting Glacier thaw (%s) for %d chain archive(s) ...", tier, len(toThaw))

	go func() {
		statesByBase := make(map[string]string, len(toThaw))
		var firstErr error
		lastState := ""
		for _, sn := range toThaw {
			slot := sn.TargetSlot
			if slot <= 0 {
				slot = fallbackSlot
			}
			opCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			st, err := s.eng.RequestOriginThaw(opCtx, sn, slot, tier)
			cancel()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			statesByBase[sn.Meta.BaseName] = st
			lastState = st
		}

		s.post(func(st *tuiState) {
			st.busyLabel = ""
			for base, newState := range statesByBase {
				for i := range st.snapshots {
					if st.snapshots[i].Meta.BaseName == base {
						st.snapshots[i].GlacierState = newState
					}
				}
				for i := range st.browserMountSnaps {
					if st.browserMountSnaps[i].Meta.BaseName == base {
						st.browserMountSnaps[i].GlacierState = newState
					}
				}
				for i := range st.versionModalMountSnaps {
					if st.versionModalMountSnaps[i].Meta.BaseName == base {
						st.versionModalMountSnaps[i].GlacierState = newState
					}
				}
				for pIdx := range st.unifiedCaptures {
					if st.unifiedCaptures[pIdx].Primary.Meta.BaseName == base {
						st.unifiedCaptures[pIdx].Primary.GlacierState = newState
					}
					for bIdx := range st.unifiedCaptures[pIdx].BatchSnaps {
						if st.unifiedCaptures[pIdx].BatchSnaps[bIdx].Meta.BaseName == base {
							st.unifiedCaptures[pIdx].BatchSnaps[bIdx].GlacierState = newState
						}
					}
					for aIdx := range st.unifiedCaptures[pIdx].ActiveTargets {
						if st.unifiedCaptures[pIdx].ActiveTargets[aIdx].Meta.BaseName == base {
							st.unifiedCaptures[pIdx].ActiveTargets[aIdx].GlacierState = newState
						}
					}
				}
				if st.activeSnap != nil && st.activeSnap.Meta.BaseName == base {
					st.activeSnap.GlacierState = newState
				}
				if st.browserTree != nil && st.browserTree.Set != nil {
					updateSnapshotSetGlacierState(st.browserTree.Set, base, newState)
				}
			}
			if st.versionModalOpen {
				st.refreshVersionModalHistory()
			}
			if firstErr != nil {
				st.setStatus(firstErr.Error(), true)
				return
			}
			st.setStatus(fmt.Sprintf("Submitted Glacier thaw (%s) for %d chain archive(s) [state: %s]",
				tier, len(statesByBase), lastState), false)
		})
	}()
}

func (s *tuiState) handleInput(ev tuiEvent) bool {
	if ev.Kind == keyQuit {
		return true
	}
	if s.aboutOpen {
		switch ev.Kind {
		case keyEsc, keyEnter:
			s.aboutOpen = false
		case keyRune:
			switch ev.Ch {
			case ' ', 'a', 'A', '?', 'q', 'Q':
				s.aboutOpen = false
			}
		}
		return false
	}
	if s.versionModalOpen {
		s.handleVersionModalInput(ev)
		return false
	}
	if s.peers.hasActiveOverlay() {
		s.peers.handleOverlayInput(s, ev)
		return false
	}
	if s.promptMode != promptNone {
		s.handlePromptInput(ev)
		return false
	}
	switch ev.Kind {
	case keyLeft:
		s.timelineSubView = false
		s.view = (s.view - 1 + totalViews) % totalViews
		if s.view == viewBrowser {
			s.ensureBrowserInitialized()
		}
		return false
	case keyRight, keyTab:
		s.timelineSubView = false
		s.view = (s.view + 1) % totalViews
		if s.view == viewBrowser {
			s.ensureBrowserInitialized()
		}
		return false
	case keyEsc:
		if s.filterText != "" {
			s.filterText = ""
			if s.browserTree != nil {
				s.browserTree.InvalidateFilter()
			}
			s.refreshVisibleNodes("")
			return false
		}
		if s.view == viewBrowser && s.timelineSubView {
			s.toggleTimelineSubView()
		}
		return false
	case keyRune:
		if ev.Ch == 'q' || ev.Ch == 'Q' {
			return true
		}
		if ev.Ch == '?' || (s.view != viewPeers && (ev.Ch == 'a' || ev.Ch == 'A')) {
			s.aboutOpen = true
			return false
		}
	}
	switch s.view {
	case viewBrowser:
		if s.timelineSubView {
			s.handleTimelineInput(ev)
		} else {
			s.handleBrowserInput(ev)
		}
	case viewJobs:
		s.handleJobsInput(ev)
	case viewSettings:
		s.handleSettingsInput(ev)
	case viewPeers:
		s.peers.handlePeersViewInput(s, ev)
	}
	return false
}

func (s *tuiState) handleVersionModalInput(ev tuiEvent) {
	total := len(s.versionModalItems)
	switch ev.Kind {
	case keyEsc:
		s.versionModalOpen = false
	case keyUp:
		s.versionModalSel = moveCursor(s.versionModalSel, -1, total)
	case keyDown:
		s.versionModalSel = moveCursor(s.versionModalSel, 1, total)
	case keyPageUp:
		s.versionModalSel = moveCursor(s.versionModalSel, -6, total)
	case keyPageDown:
		s.versionModalSel = moveCursor(s.versionModalSel, 6, total)
	case keyHome:
		s.versionModalSel = 0
	case keyEnd:
		s.versionModalSel = max(0, total-1)
	case keyEnter:
		if s.versionModalSel >= 0 && s.versionModalSel < total {
			chosen := s.versionModalItems[s.versionModalSel]
			if chosen.CatalogLoaded && !chosen.Present && chosen.State == VersionDeleted {
				s.browserShowDel = true
			}
			s.versionModalOpen = false
			if s.browserUnifiedVFS {
				capIdx := findUnifiedCaptureIndexForSnapshot(s.unifiedCaptures, chosen.Snapshot.Meta.BaseName)
				s.openUnifiedCaptureInBrowser(capIdx, s.versionModalVFSPath)
			} else {
				s.openSnapshotInBrowser(chosen.Snapshot, s.versionModalPath)
			}
		}
	case keyRune:
		switch ev.Ch {
		case 'v', 'V', ' ':
			s.versionModalOpen = false
		case 'a', 'A':
			s.versionModalShowAll = !s.versionModalShowAll
			s.versionModalScroll = 0
			s.refreshVersionModalHistory()
		case '[', '<':
			s.versionModalSel = moveCursor(s.versionModalSel, 1, total)
		case ']', '>':
			s.versionModalSel = moveCursor(s.versionModalSel, -1, total)
		case 'p', 'P':
			if !s.versionModalLoading {
				s.peers.preloadVersionTimelineCatalogs(s)
			}
		case 'T':
			if s.versionModalSel >= 0 && s.versionModalSel < total {
				s.triggerThawSnapshot(s.versionModalItems[s.versionModalSel].Snapshot)
			}
		}
	}
}

func (s *tuiState) handlePromptInput(ev tuiEvent) {
	if s.promptMode == promptConfirmDelete {
		if ev.Kind == keyRune && (ev.Ch == 'y' || ev.Ch == 'Y') && s.pendingSnap != nil {
			t := *s.pendingSnap
			s.pendingSnap = nil
			s.promptMode = promptNone
			s.triggerDeleteSnapshot(t)
			return
		}
		s.pendingSnap = nil
		s.promptMode = promptNone
		s.setStatus("Delete cancelled.", false)
		return
	}
	switch ev.Kind {
	case keyEsc:
		if s.promptMode == promptFilter {
			s.filterText = ""
			if s.browserTree != nil {
				s.browserTree.InvalidateFilter()
			}
			s.refreshVisibleNodes("")
		}
		s.promptMode = promptNone
		s.promptMasked = false
	case keyCtrlU:
		s.promptBuf = ""
		if s.promptMode == promptFilter {
			s.filterText = ""
			if s.browserTree != nil {
				s.browserTree.InvalidateFilter()
			}
			s.refreshVisibleNodes("")
		}
	case keyBackspace:
		if len(s.promptBuf) > 0 {
			_, sz := utf8.DecodeLastRuneInString(s.promptBuf)
			s.promptBuf = s.promptBuf[:len(s.promptBuf)-sz]
		}
		if s.promptMode == promptFilter {
			s.filterText = s.promptBuf
			s.timelineSelected = 0
			s.refreshVisibleNodes("")
		}
	case keyRune:
		s.promptBuf += string(ev.Ch)
		if s.promptMode == promptFilter {
			s.filterText = s.promptBuf
			s.timelineSelected = 0
			s.refreshVisibleNodes("")
		}
	case keyEnter:
		rawVal := s.promptBuf
		val := strings.TrimSpace(rawVal)
		mode := s.promptMode
		masked := s.promptMasked
		s.promptMode = promptNone
		s.promptMasked = false
		switch mode {
		case promptFilter:
			s.filterText = val
			s.refreshVisibleNodes("")
		case promptDestPath:
			s.restoreDest = val
			if val != "" {
				s.restoreMode = RestoreModeNewPath
				s.setStatus("Set NEW_PATH target: "+val+" (press 'x' to restore)", false)
			}
		case promptClientSwitch:
			if val != "" {
				s.resetTargetSelectionForOrigin(val)
				s.timelineSelected = 0
				s.timelineScroll = 0
				s.triggerRefreshSnapshots(true)
			}
		case promptEditSetting:
			if masked {
				s.applySettingValue(s.pendingField, strings.TrimRight(rawVal, "\r\n"))
			} else {
				s.applySettingValue(s.pendingField, val)
			}
		}
	}
}

func (s *tuiState) handleTimelineInput(ev tuiEvent) {
	list := s.filteredTimelineSnapshots()
	step := max(5, s.viewportRows()-2)
	switch ev.Kind {
	case keyUp:
		s.timelineSelected = moveCursor(s.timelineSelected, -1, len(list))
	case keyDown:
		s.timelineSelected = moveCursor(s.timelineSelected, 1, len(list))
	case keyPageUp:
		s.timelineSelected = moveCursor(s.timelineSelected, -step, len(list))
	case keyPageDown:
		s.timelineSelected = moveCursor(s.timelineSelected, step, len(list))
	case keyHome:
		s.timelineSelected = 0
	case keyEnd:
		s.timelineSelected = max(0, len(list)-1)
	case keyEnter:
		if s.timelineSelected >= 0 && s.timelineSelected < len(list) {
			chosen := list[s.timelineSelected]
			if s.mountFilter == "" {
				capIdx := findUnifiedCaptureIndexForSnapshot(s.unifiedCaptures, chosen.Meta.BaseName)
				s.openUnifiedCaptureInBrowser(capIdx, "")
			} else {
				s.openSnapshotInBrowser(chosen, "")
			}
		}
	case keyRune:
		switch ev.Ch {
		case 'i', 'I':
			s.toggleTimelineSubView()
		case '/':
			s.promptMode, s.promptMasked, s.promptTitle, s.promptBuf = promptFilter, false, "Filter archive inventory (regex/substring)", s.filterText
		case 'w':
			s.timelineSelected = moveCursor(s.timelineSelected, -step, len(list))
		case 's':
			s.timelineSelected = moveCursor(s.timelineSelected, step, len(list))
		case 'r':
			s.triggerRefreshSnapshots(true)
		case 'g':
			s.cycleActiveTargetSlot()
		case 't':
			if s.restoreTier == "Bulk" {
				s.restoreTier = "Standard"
			} else {
				s.restoreTier = "Bulk"
			}
			s.setStatus("Glacier thaw tier set to "+s.restoreTier, false)
		case 'T':
			if s.timelineSelected >= 0 && s.timelineSelected < len(list) {
				s.triggerThawSnapshot(list[s.timelineSelected])
			}
		case 'h', 'H', 'c':
			s.peers.openOriginPicker(s)
		case '0':
			s.mountFilter, s.timelineSelected = "", 0
		case '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if idx := int(ev.Ch - '1'); idx < len(s.mountSnaps) {
				if strings.EqualFold(s.mountFilter, s.mountSnaps[idx]) {
					s.mountFilter = ""
				} else {
					s.mountFilter = s.mountSnaps[idx]
				}
				s.timelineSelected = 0
			}
		case 'D':
			if s.timelineSelected >= 0 && s.timelineSelected < len(list) {
				t := list[s.timelineSelected]
				s.pendingSnap = &t
				s.promptMode = promptConfirmDelete
				slot := t.TargetSlot
				if slot <= 0 {
					slot = max(1, s.activeTargetSlot)
				}
				s.promptTitle = fmt.Sprintf("Delete snapshot %s (%s) from Target %d? Press 'y' to confirm", t.Meta.BaseName, t.Meta.Client, slot)
			}
		}
	}
}

func (s *tuiState) handleBrowserInput(ev tuiEvent) {
	if s.activeSnap == nil && len(s.snapshots) > 0 {
		s.ensureBrowserInitialized()
	}
	total := len(s.visibleNodes)
	step := max(5, s.browserTreeRows()-2)
	switch ev.Kind {
	case keyUp:
		s.browserSelected = moveCursor(s.browserSelected, -1, total)
	case keyDown:
		s.browserSelected = moveCursor(s.browserSelected, 1, total)
	case keyPageUp:
		s.browserSelected = moveCursor(s.browserSelected, -step, total)
	case keyPageDown:
		s.browserSelected = moveCursor(s.browserSelected, step, total)
	case keyHome:
		s.browserSelected = 0
	case keyEnd:
		s.browserSelected = max(0, total-1)
	case keyEnter:
		if s.browserTree != nil && s.browserSelected >= 0 && s.browserSelected < total {
			node := s.visibleNodes[s.browserSelected]
			if s.filterText != "" {
				targetRel := node.RelPath
				s.filterText = ""
				s.browserTree.InvalidateFilter()
				if located, err := s.browserTree.ExpandPath(targetRel); err == nil && located != nil {
					targetRel = located.RelPath
				}
				s.refreshVisibleNodes(targetRel)
				return
			}
			if node.IsDir {
				if node != s.browserTree.Root {
					if err := s.browserTree.ToggleExpand(node); err != nil {
						s.setStatus("Directory index read error: "+err.Error(), true)
						return
					}
					s.refreshVisibleNodes(node.RelPath)
				}
			} else {
				s.browserTree.ToggleMark(node)
			}
		}
	case keyRune:
		switch ev.Ch {
		case ' ':
			if s.browserTree != nil && s.browserSelected >= 0 && s.browserSelected < total {
				s.browserTree.ToggleMark(s.visibleNodes[s.browserSelected])
			}
		case 'u':
			if s.browserTree != nil {
				s.browserTree.ClearMarks()
				s.savedMarks = nil
				s.savedFullMarked = false
				s.setStatus("Cleared all restore marks.", false)
			}
		case '[', '<':
			s.stepSnapshotDate(+1)
		case ']', '>':
			s.stepSnapshotDate(-1)
		case 'v', 'V':
			s.openVersionTimelineModal()
		case '.':
			s.toggleShowDeleted()
		case 'i', 'I':
			s.toggleTimelineSubView()
		case 'r':
			s.triggerRefreshSnapshots(true)
		case '0':
			s.switchToUnifiedAllMount()
		case 'M':
			s.cycleBrowserMount()
		case '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if idx := int(ev.Ch - '1'); idx < len(s.mountSnaps) {
				if !s.browserUnifiedVFS && strings.EqualFold(s.mountFilter, s.mountSnaps[idx]) {
					s.switchToUnifiedAllMount()
				} else {
					s.switchBrowserMount(s.mountSnaps[idx])
				}
			}
		case '/':
			title := "Filter merged point-in-time files (regex/substring)"
			if s.browserUnifiedVFS {
				title = "Filter unified host VFS files across active mounts (regex/substring)"
			}
			s.promptMode, s.promptMasked, s.promptTitle, s.promptBuf = promptFilter, false, title, s.filterText
		case 'w':
			s.browserSelected = moveCursor(s.browserSelected, -step, total)
		case 's':
			s.browserSelected = moveCursor(s.browserSelected, step, total)
		case 'h', 'H':
			s.peers.openOriginPicker(s)
		case 'd':
			s.peers.openDestPicker(s)
		case 'g':
			s.cycleRestoreSlotPin()
		case 'm':
			cfg := s.eng.ConfigSnapshot()
			dest := s.peers.effectiveDestClient(s)
			orig := s.activeClient
			if s.activeSnap != nil && s.activeSnap.Meta.Client != "" {
				orig = s.activeSnap.Meta.Client
			}
			if dest != orig {
				s.restoreMode = RestoreModeNewPath
				s.setStatus(fmt.Sprintf("Locked to NEW_PATH when restoring %s onto %s (prevents live OS clobber).", orig, dest), true)
				return
			}
			if dest != cfg.EffectiveClient() && s.peers.reg != nil {
				if rec, ok := s.peers.reg.Peers[dest]; ok && NormalizePeerAccess(rec.PeerAccess) == PeerAccessSandbox {
					s.restoreMode = RestoreModeNewPath
					s.setStatus(fmt.Sprintf("Peer %s enforces peer_access=sandbox (locked to NEW_PATH).", dest), true)
					return
				}
			}
			if s.restoreMode == RestoreModeOverwrite {
				s.restoreMode = RestoreModeNewPath
				if s.restoreDest == "" {
					s.restoreDest = ".restored"
				}
			} else {
				s.restoreMode = RestoreModeOverwrite
			}
			s.setStatus("Restore mode switched to "+s.restoreMode, false)
		case 'o':
			s.promptMode, s.promptMasked, s.promptTitle, s.promptBuf = promptDestPath, false, "Set NEW_PATH target filename, directory, or suffix", s.restoreDest
		case 't':
			if s.restoreTier == "Bulk" {
				s.restoreTier = "Standard"
			} else {
				s.restoreTier = "Bulk"
			}
			s.setStatus("Glacier thaw tier set to "+s.restoreTier, false)
		case 'T':
			s.triggerThawActiveChain()
		case 'p':
			s.peers.preloadAllOriginMountCatalogs(s)
		case 'x':
			s.dispatchRestoreFromBrowser(false)
		case 'X':
			s.dispatchRestoreFromBrowser(true)
		}
	}
}

func (s *tuiState) handleJobsInput(ev tuiEvent) {
	jobs := s.peers.activeJobsList(s)
	host := s.peers.effectiveJobsHost(s)
	switch ev.Kind {
	case keyUp:
		s.jobsSelected = moveCursor(s.jobsSelected, -1, len(jobs))
	case keyDown:
		s.jobsSelected = moveCursor(s.jobsSelected, 1, len(jobs))
	case keyRune:
		switch ev.Ch {
		case 'h', 'H':
			s.peers.openJobsHostPicker(s)
		case 'r':
			s.peers.triggerRefreshPeerJobs(s, true, false)
		case 'C':
			if s.jobsSelected >= 0 && s.jobsSelected < len(jobs) {
				id := jobs[s.jobsSelected].ID
				s.busyLabel = fmt.Sprintf("Cancelling job %s on %s ...", id, host)
				go func() {
					opCtx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
					defer cancel()
					err := s.eng.CancelPeerJob(opCtx, host, id)
					s.post(func(st *tuiState) {
						st.busyLabel = ""
						if err != nil {
							st.setStatus(err.Error(), true)
						} else {
							st.setStatus(fmt.Sprintf("Cancelled job %s on %s (staging & lease cleaned).", id, host), false)
							st.peers.triggerRefreshPeerJobs(st, false, true)
						}
					})
				}()
			}
		case 'R':
			if s.jobsSelected >= 0 && s.jobsSelected < len(jobs) {
				id := jobs[s.jobsSelected].ID
				s.busyLabel = fmt.Sprintf("Retrying job %s on %s ...", id, host)
				go func() {
					opCtx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
					defer cancel()
					err := s.eng.RetryPeerJob(opCtx, host, id)
					s.post(func(st *tuiState) {
						st.busyLabel = ""
						if err != nil {
							st.setStatus(err.Error(), true)
						} else {
							st.setStatus("Retrying job "+id+" on "+host, false)
							st.peers.triggerRefreshPeerJobs(st, false, true)
						}
					})
				}()
			}
		case 'd':
			if s.jobsSelected >= 0 && s.jobsSelected < len(jobs) {
				id := jobs[s.jobsSelected].ID
				s.busyLabel = fmt.Sprintf("Removing job record %s on %s ...", id, host)
				go func() {
					opCtx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
					defer cancel()
					err := s.eng.DeletePeerJob(opCtx, host, id)
					s.post(func(st *tuiState) {
						st.busyLabel = ""
						if err != nil {
							st.setStatus(err.Error(), true)
						} else {
							st.setStatus("Removed job record "+id, false)
							st.peers.triggerRefreshPeerJobs(st, false, true)
						}
					})
				}()
			}
		}
	}
}

func (s *tuiState) handleSettingsInput(ev tuiEvent) {
	rows := s.buildSettingRows()
	switch ev.Kind {
	case keyUp:
		s.settingSelected = moveCursor(s.settingSelected, -1, len(rows))
	case keyDown:
		s.settingSelected = moveCursor(s.settingSelected, 1, len(rows))
	case keyPageUp:
		s.settingSelected = moveCursor(s.settingSelected, -6, len(rows))
	case keyPageDown:
		s.settingSelected = moveCursor(s.settingSelected, 6, len(rows))
	case keyHome:
		s.settingSelected = 0
	case keyEnd:
		s.settingSelected = max(0, len(rows)-1)
	case keyEnter:
		if s.settingSelected >= 0 && s.settingSelected < len(rows) {
			s.activateSettingRow(rows[s.settingSelected])
		}
	case keyRune:
		switch ev.Ch {
		case '1':
			s.editSlotIdx = 0
			s.settingSelected = 0
			s.settingScroll = 0
		case '2':
			s.editSlotIdx = 1
			s.settingSelected = 0
			s.settingScroll = 0
		case 'g':
			s.editSlotIdx = 1 - s.editSlotIdx
			s.settingSelected = 0
			s.settingScroll = 0
		case ' ':
			if s.settingSelected >= 0 && s.settingSelected < len(rows) && rows[s.settingSelected].isToggle {
				s.activateSettingRow(rows[s.settingSelected])
			}
		case 's', 'S':
			s.saveDraftConfig()
		case 't', 'T':
			s.triggerTestTargetsAndCrypto()
		}
	}
}

func (s *tuiState) activateSettingRow(row settingRow) {
	s.cfgDraft.EnsureTargetSlots()
	tc := &s.cfgDraft.Targets[s.editSlotIdx]
	slotNum := s.editSlotIdx + 1

	openPrompt := func(id settingFieldID, title, cur string, masked bool) {
		s.pendingField = id
		s.promptMode = promptEditSetting
		s.promptMasked = masked
		s.promptTitle = title
		s.promptBuf = cur
	}

	switch row.id {
	case fieldEditSlot:
		s.editSlotIdx = 1 - s.editSlotIdx
	case fieldTargetType:
		nextType := cycleSlotDriverType(s.editSlotIdx, tc.Type)
		tc.Type = nextType
		if nextType == TargetTypeFTPS {
			tc.TLS = BoolPtr(true)
		} else if nextType == TargetTypeFTP {
			tc.TLS = BoolPtr(false)
		}
		tc.Normalize(defaultAWSRegion(), os.Getenv("AWS_PROFILE"))
		s.cfgDirty = true
		s.syncDraftToEngine()

	case fieldS3Bucket:
		openPrompt(row.id, fmt.Sprintf("Slot %d S3 Bucket Name", slotNum), tc.Bucket, false)
	case fieldS3Region:
		openPrompt(row.id, fmt.Sprintf("Slot %d AWS Region (e.g. ap-southeast-2)", slotNum), tc.Region, false)
	case fieldS3Endpoint:
		openPrompt(row.id, fmt.Sprintf("Slot %d Custom S3 Endpoint URL (blank = AWS S3)", slotNum), tc.Endpoint, false)
	case fieldS3PathStyle:
		tc.ForcePathStyle = !tc.ForcePathStyle
		s.cfgDirty = true
		s.syncDraftToEngine()
	case fieldS3Profile:
		openPrompt(row.id, fmt.Sprintf("Slot %d AWS Shared Profile", slotNum), tc.AWSProfile, false)
	case fieldS3AccessKey:
		openPrompt(row.id, fmt.Sprintf("Slot %d AWS Access Key ID", slotNum), tc.AccessKeyID, false)
	case fieldS3SecretKey:
		openPrompt(row.id, fmt.Sprintf("Slot %d AWS Secret Access Key (stored 0600)", slotNum), tc.SecretAccessKey, true)

	case fieldLocalPath:
		openPrompt(row.id, fmt.Sprintf("Slot %d Local / NFS / CIFS / GEFS Directory Path", slotNum), tc.Path, false)
	case fieldLocalRequireMount:
		tc.RequireMount = !tc.RequireMount
		s.cfgDirty = true
		s.syncDraftToEngine()
	case fieldLocalSharedMount:
		tc.SharedMount = !tc.SharedMount
		s.cfgDirty = true
		s.syncDraftToEngine()

	case fieldSSHHost:
		openPrompt(row.id, fmt.Sprintf("Slot %d SSH Hostname or IP", slotNum), tc.Host, false)
	case fieldSSHPort:
		cur := ""
		if tc.Port > 0 {
			cur = strconv.Itoa(tc.Port)
		}
		openPrompt(row.id, fmt.Sprintf("Slot %d SSH Port (blank = 22)", slotNum), cur, false)
	case fieldSSHUser:
		openPrompt(row.id, fmt.Sprintf("Slot %d SSH User (blank = default/root)", slotNum), tc.User, false)
	case fieldSSHPath:
		openPrompt(row.id, fmt.Sprintf("Slot %d Remote Backup Directory Path", slotNum), tc.Path, false)
	case fieldSSHKey:
		openPrompt(row.id, fmt.Sprintf("Slot %d SSH Key (-i) or Plan 9 Thumbfile (-t)", slotNum), tc.SSHKey, false)

	case fieldFTPHost:
		openPrompt(row.id, fmt.Sprintf("Slot %d FTPS/FTP Hostname or IP", slotNum), tc.Host, false)
	case fieldFTPPort:
		cur := ""
		if tc.Port > 0 {
			cur = strconv.Itoa(tc.Port)
		}
		openPrompt(row.id, fmt.Sprintf("Slot %d FTPS/FTP Port (blank = 21)", slotNum), cur, false)
	case fieldFTPUser:
		openPrompt(row.id, fmt.Sprintf("Slot %d FTPS/FTP Username", slotNum), tc.User, false)
	case fieldFTPPassword:
		openPrompt(row.id, fmt.Sprintf("Slot %d FTPS/FTP Password (stored 0600)", slotNum), tc.Password, true)
	case fieldFTPPath:
		openPrompt(row.id, fmt.Sprintf("Slot %d Remote FTPS/FTP Directory Path", slotNum), tc.Path, false)
	case fieldFTPTLS:
		nextTLS := !tc.UseTLS()
		tc.TLS = BoolPtr(nextTLS)
		if nextTLS {
			tc.Type = TargetTypeFTPS
		} else {
			tc.Type = TargetTypeFTP
		}
		s.cfgDirty = true
		s.syncDraftToEngine()
	case fieldFTPSkipVerify:
		tc.InsecureSkipVerify = !tc.InsecureSkipVerify
		s.cfgDirty = true
		s.syncDraftToEngine()

	case fieldClient:
		openPrompt(row.id, "Client Identifier", s.cfgDraft.EffectiveClient(), false)
	case fieldKeyPath:
		openPrompt(row.id, "Master Keyfile Path (0400)", s.cfgDraft.EffectiveKeyPath(), false)
	case fieldOpenSSLBin:
		openPrompt(row.id, "SSL Binary Path (blank = OS auto-detect)", s.cfgDraft.OpenSSLBin, false)
	case fieldLDLibraryPath:
		openPrompt(row.id, "SSL LD_LIBRARY_PATH (e.g. /opt/kerr/lib)", s.cfgDraft.LDLibraryPath, false)
	case fieldDefaultTier:
		if NormalizeTier(s.cfgDraft.DefaultTier) == "Bulk" {
			s.cfgDraft.DefaultTier = "Standard"
		} else {
			s.cfgDraft.DefaultTier = "Bulk"
		}
		s.restoreTier = s.cfgDraft.DefaultTier
		s.cfgDirty = true
		s.syncDraftToEngine()

	case fieldActionTest:
		s.triggerTestTargetsAndCrypto()
	case fieldActionSave:
		s.saveDraftConfig()
	case fieldActionGenKey:
		s.syncDraftToEngine()
		km, err := s.eng.EnsureKeyForClient(s.cfgDraft.EffectiveClient(), true)
		if err != nil {
			s.setStatus("Keyfile error: "+err.Error(), true)
			return
		}
		fp, created, path := km.Fingerprint(), km.Created, km.Path
		km.Wipe()
		s.keyFP = fp
		if created {
			s.setStatus(fmt.Sprintf("Generated new 0400 keyfile %s (ID %s)", path, fp), false)
		} else {
			s.setStatus(fmt.Sprintf("Verified existing keyfile %s (ID %s)", path, fp), false)
		}
	case fieldActionPeersView:
		s.view = viewPeers
	case fieldActionAbout:
		s.aboutOpen = true
	}
}

func parsePortInput(val string) (int, error) {
	if val == "" {
		return 0, nil
	}
	p, err := strconv.Atoi(val)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q (expected 1..65535)", val)
	}
	return p, nil
}

func (s *tuiState) applySettingValue(id settingFieldID, val string) {
	s.cfgDraft.EnsureTargetSlots()
	tc := &s.cfgDraft.Targets[s.editSlotIdx]

	switch id {
	case fieldS3Bucket:
		tc.Bucket = val
	case fieldS3Region:
		tc.Region = val
	case fieldS3Endpoint:
		tc.Endpoint = val
	case fieldS3Profile:
		tc.AWSProfile = val
	case fieldS3AccessKey:
		tc.AccessKeyID = val
	case fieldS3SecretKey:
		tc.SecretAccessKey = val

	case fieldLocalPath:
		tc.Path = val

	case fieldSSHHost:
		tc.Host = val
	case fieldSSHPort:
		p, err := parsePortInput(val)
		if err != nil {
			s.setStatus(err.Error(), true)
			return
		}
		tc.Port = p
	case fieldSSHUser:
		tc.User = val
	case fieldSSHPath:
		tc.Path = val
	case fieldSSHKey:
		tc.SSHKey = val

	case fieldFTPHost:
		tc.Host = val
	case fieldFTPPort:
		p, err := parsePortInput(val)
		if err != nil {
			s.setStatus(err.Error(), true)
			return
		}
		tc.Port = p
	case fieldFTPUser:
		tc.User = val
	case fieldFTPPassword:
		tc.Password = val
	case fieldFTPPath:
		tc.Path = val

	case fieldClient:
		s.cfgDraft.Client = val
		if val != "" {
			s.resetTargetSelectionForOrigin(val)
			s.peers.destClient = val
			s.peers.jobsHost = val
		}
	case fieldKeyPath:
		s.cfgDraft.KeyPath = val
	case fieldOpenSSLBin:
		s.cfgDraft.OpenSSLBin = val
	case fieldLDLibraryPath:
		s.cfgDraft.LDLibraryPath = val
	}

	s.cfgDraft.EnsureTargetSlots()
	s.cfgDirty = true
	s.syncDraftToEngine()
	s.refreshKeyFP()
	s.refreshSSLSummary()
}

func (s *tuiState) saveDraftConfig() {
	if err := s.eng.UpdateAndSaveConfig(s.cfgDraft); err != nil {
		s.setStatus("Save config failed: "+err.Error(), true)
		return
	}
	s.cfgDraft.EnsureTargetSlots()
	s.cfgDirty = false
	selfClient := s.cfgDraft.EffectiveClient()
	savedCfg := s.eng.ConfigSnapshot()
	if s.peers.originModeBadge == "SELF" {
		s.activeClient = selfClient
		if !s.targetSlotPinned {
			s.activeTargetSlot = 0
		} else if targets, tErr := savedCfg.ConfiguredTargets(); tErr == nil && s.activeTargetSlot > len(targets) {
			s.activeTargetSlot = 0
			s.targetSlotPinned = false
		}
	}
	s.restoreTier = s.cfgDraft.EffectiveTier("")
	s.peers.reloadRegistry(s)
	s.refreshKeyFP()
	s.refreshSSLSummary()
	s.setStatus("Saved configuration to "+s.eng.ConfigPath()+" (mode 0600)", false)
	if s.view != viewPeers && savedCfg.ValidateTargets() == nil {
		s.triggerRefreshSnapshots(true)
	}
}

// --- DISPLAY WIDTH & ANSI CLAMPING ---

func sanitizeDisplay(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			clean = false
			break
		}
	}
	if clean && utf8.ValidString(s) {
		hasCtrl := false
		for _, r := range s {
			if r >= 0x7f && r <= 0x9f {
				hasCtrl = true
				break
			}
		}
		if !hasCtrl {
			return s
		}
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for len(s) > 0 {
		r, sz := utf8.DecodeRuneInString(s)
		s = s[sz:]
		switch {
		case r == utf8.RuneError && sz == 1:
			sb.WriteByte('?')
		case r == '\t':
			sb.WriteString("  ")
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			sb.WriteByte('?')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func runeDisplayWidth(r rune) int {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return 0
	}
	if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf) {
		return 0
	}
	if (r >= 0x1100 && r <= 0x115F) ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x231A && r <= 0x231B) ||
		(r >= 0x23E9 && r <= 0x23F3) ||
		(r >= 0x23F8 && r <= 0x23FA) ||
		(r >= 0x2E80 && r <= 0x303E) ||
		(r >= 0x3040 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD) {
		return 2
	}
	return 1
}

func displayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += runeDisplayWidth(r)
	}
	return w
}

func trimDisplayWidth(str string, maxWidth int) string {
	str = sanitizeDisplay(str)
	if maxWidth <= 0 {
		return ""
	}
	if displayWidth(str) <= maxWidth {
		return str
	}
	if maxWidth <= 3 {
		var sb strings.Builder
		w := 0
		for _, r := range str {
			rw := runeDisplayWidth(r)
			if w+rw > maxWidth {
				break
			}
			sb.WriteRune(r)
			w += rw
		}
		return sb.String()
	}
	limit := maxWidth - 3
	var sb strings.Builder
	w := 0
	for _, r := range str {
		rw := runeDisplayWidth(r)
		if w+rw > limit {
			break
		}
		sb.WriteRune(r)
		w += rw
	}
	sb.WriteString("...")
	return sb.String()
}

func stripANSI(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				j++
			}
			i = j
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		i += sz
		if r == utf8.RuneError && sz == 1 {
			r = '?'
		} else if r == '\t' {
			r = ' '
		} else if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			r = '?'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func slicePlainCols(plain string, startCol, width int) string {
	if width <= 0 {
		return ""
	}
	var sb strings.Builder
	col := 0
	outWidth := 0
	for _, r := range plain {
		rw := runeDisplayWidth(r)
		if rw == 0 {
			continue
		}
		nextCol := col + rw
		if nextCol <= startCol {
			col = nextCol
			continue
		}
		if col < startCol && nextCol > startCol {
			sb.WriteByte(' ')
			outWidth++
			col = nextCol
			if outWidth >= width {
				break
			}
			continue
		}
		if outWidth+rw > width {
			sb.WriteByte(' ')
			outWidth++
			break
		}
		sb.WriteRune(r)
		outWidth += rw
		col = nextCol
		if outWidth >= width {
			break
		}
	}
	if outWidth < width {
		sb.WriteString(strings.Repeat(" ", width-outWidth))
	}
	return sb.String()
}

func clampANSILine(line string, maxCols int) string {
	if maxCols <= 0 || line == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(line) + 8)
	vis := 0
	sawESC := false

	for i := 0; i < len(line); {
		if line[i] == 0x1b && i+1 < len(line) && line[i+1] == '[' {
			sawESC = true
			j := i + 2
			for j < len(line) && (line[j] < 0x40 || line[j] > 0x7e) {
				j++
			}
			if j < len(line) {
				j++
			}
			sb.WriteString(line[i:j])
			i = j
			continue
		}
		r, sz := utf8.DecodeRuneInString(line[i:])
		i += sz
		if r == utf8.RuneError && sz == 1 {
			r = '?'
		} else if r == '\t' {
			r = ' '
		} else if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			r = '?'
		}
		rw := runeDisplayWidth(r)
		if vis+rw > maxCols {
			break
		}
		sb.WriteRune(r)
		vis += rw
	}
	if sawESC {
		sb.WriteString(RESET)
	}
	return sb.String()
}

// --- ABOUT KERR & VERSION TIMELINE MODAL OVERLAYS ---

func (s *tuiState) buildAboutModal(maxCols int) ([]string, int) {
	boxWidth := min(76, max(26, maxCols-4))
	innerWidth := boxWidth - 2

	topBorder := func(title string) string {
		if innerWidth >= len(title)+4 {
			rem := innerWidth - len(title)
			lBar := rem / 2
			rBar := rem - lBar
			return CYAN + BOLD + "╔" + strings.Repeat("═", lBar) + WHITE_BG + BOLD + title + RESET + CYAN + BOLD + strings.Repeat("═", rBar) + "╗" + RESET
		}
		return CYAN + BOLD + "╔" + strings.Repeat("═", innerWidth) + "╗" + RESET
	}

	divider := CYAN + BOLD + "╟" + strings.Repeat("─", innerWidth) + "╢" + RESET
	bottomBorder := CYAN + BOLD + "╚" + strings.Repeat("═", innerWidth) + "╝" + RESET
	blankRow := CYAN + BOLD + "║" + RESET + strings.Repeat(" ", innerWidth) + CYAN + BOLD + "║" + RESET

	centerRow := func(text, style string) string {
		trimmed := trimDisplayWidth(text, innerWidth)
		pad := max(0, innerWidth-displayWidth(trimmed))
		lPad := pad / 2
		rPad := pad - lPad
		return CYAN + BOLD + "║" + RESET + strings.Repeat(" ", lPad) + style + trimmed + RESET + strings.Repeat(" ", rPad) + CYAN + BOLD + "║" + RESET
	}

	kvRow := func(label, val, valStyle string) string {
		const prefixCols = 13
		if innerWidth <= prefixCols+2 {
			return centerRow(label+": "+val, valStyle)
		}
		vTrim := trimDisplayWidth(val, innerWidth-prefixCols)
		rPad := max(0, innerWidth-prefixCols-displayWidth(vTrim))
		return fmt.Sprintf("%s║%s  %s%-9s%s: %s%s%s%s%s║%s",
			CYAN+BOLD, RESET,
			BOLD, label, RESET,
			valStyle, vTrim, RESET,
			strings.Repeat(" ", rPad),
			CYAN+BOLD, RESET)
	}

	box := []string{
		topBorder(" ABOUT KERR "),
		blankRow,
		centerRow(fmt.Sprintf("Kerr v%s (%s)", Version(), PlatformArch()), LIME+BOLD),
		centerRow("Zero-CGO Incremental Streaming Backup & Peer Recovery", BOLD),
		divider,
		kvRow("Crypto", "ChaCha20 + PBKDF2-100k + KERR-V2 HMAC-SHA256", RESET),
		kvRow("Provider", s.sslSummary, LIME),
		kvRow("Key ID", s.keyFP, RESET),
		kvRow("Browser", "Unified Host VFS & L0..Ln Merger (KERRIDX1)", CYAN),
		kvRow("Peer Pool", "SSH --peer-stdio + Hybrid Sealed/Unlocked Escrow", CYAN),
		kvRow("BSD", "OpenBSD ffs │ FreeBSD ufs,zfs │ NetBSD ffs,zfs", RESET),
		kvRow("DragonFly", "hammer2 (pfs-snap + bsdtar), ufs (dump/restore)", RESET),
		kvRow("illumos", "zfs (.zfs/snapshot + bsdtar/gtar)", RESET),
		kvRow("Linux", "ext2-4, xfs, btrfs, zfs, vfat, nilfs2, cephfs", RESET),
		kvRow("Plan 9", "9front gefs (adm/ctl snap + builtin PAX)", RESET),
		kvRow("Targets", "s3, local/nfs/cifs, ssh, ftps/ftp (max 2)", CYAN),
		kvRow("Source", RepoURL, BLUE+BOLD),
		divider,
		centerRow("[ ENTER / ESC / SPACE / ? : Close ]", YELLOW+BOLD),
		bottomBorder,
	}
	return box, boxWidth
}

func (s *tuiState) applyAboutOverlay(lines []string, maxCols int) []string {
	boxLines, boxWidth := s.buildAboutModal(maxCols)
	return overlayCenteredBox(lines, boxLines, boxWidth, maxCols, s.rows)
}

func (s *tuiState) applyVersionModalOverlay(lines []string, maxCols int) []string {
	boxW, _, topFn, div, bot, _, rowFn := makeBoxHelpers(maxCols, 96)
	mntGuess := s.versionModalMount
	if mntGuess == "" && s.activeSnap != nil && s.activeSnap.Meta.MountGuess != "" {
		mntGuess = s.activeSnap.Meta.MountGuess
	}
	if mntGuess == "" {
		mntGuess = "/"
	}
	fullPath := filepath.Join(mntGuess, s.versionModalPath)
	pathLine := "Path: " + fullPath
	if s.browserUnifiedVFS || len(s.mountSnaps) > 1 {
		pathLine = fmt.Sprintf("Path: %s  [Mount: %s]", fullPath, mntGuess)
	}

	totalDates := len(s.versionModalAll)
	captureCnt := 0
	unchangedCnt := 0
	for _, h := range s.versionModalAll {
		if !h.CatalogLoaded {
			continue
		}
		if h.Present && !h.Inherited {
			captureCnt++
		} else if h.Present && h.Inherited {
			unchangedCnt++
		}
	}

	var modeLine string
	if s.versionModalShowAll {
		modeLine = fmt.Sprintf("View: ALL %d MOUNT DATES (%d archive capture(s), %d unchanged — press 'a' for captures only)",
			totalDates, captureCnt, unchangedCnt)
	} else {
		modeLine = fmt.Sprintf("View: CAPTURES ONLY — backed up in %d archive(s) across %d mount dates (press 'a' for all dates)",
			captureCnt, totalDates)
	}

	box := []string{
		topFn(" INODE CAPTURE HISTORY & DATE PICKER "),
		rowFn(pathLine, CYAN+BOLD),
		rowFn(modeLine, DIM),
		div,
		rowFn(fmt.Sprintf("   %-5s │ %-19s │ %-3s │ %-12s │ %-10s │ %-16s │ %s",
			"DATE#", "CAPTURE TIMESTAMP", "LVL", "BACKUP EVENT", "SIZE", "MTIME", "STATE"), BOLD),
		div,
	}

	sourceSnaps := s.versionModalMountSnaps
	if len(sourceSnaps) == 0 {
		sourceSnaps = s.browserMountSnaps
	}
	activeMountIdx := -1
	if s.versionModalActiveBase != "" {
		for idx, sn := range sourceSnaps {
			if sn.Meta.BaseName == s.versionModalActiveBase {
				activeMountIdx = idx
				break
			}
		}
	} else if !s.browserUnifiedVFS {
		activeMountIdx = s.browserSnapIdx
	}

	var activeSourceBase string
	if activeMountIdx >= 0 && activeMountIdx < len(s.versionModalAll) {
		curH := s.versionModalAll[activeMountIdx]
		if curH.Present {
			activeSourceBase = curH.SourceArchive.BaseName
		}
	}

	items := s.versionModalItems
	maxVis := max(4, s.rows-13)
	if len(items) == 0 {
		waitMsg := "  (no captures indexed yet — indexing mountpoint catalogs in background...)"
		if !s.versionModalLoading {
			waitMsg = "  (not captured in indexed snapshots — press 'a' to inspect all mount dates)"
		}
		box = append(box, rowFn(waitMsg, DIM))
	} else {
		s.versionModalSel, s.versionModalScroll = clampViewport(s.versionModalSel, s.versionModalScroll, len(items), maxVis)
		end := min(len(items), s.versionModalScroll+maxVis)

		for i := s.versionModalScroll; i < end; i++ {
			h := items[i]
			origIdx := i
			if i < len(s.versionModalIdxs) {
				origIdx = s.versionModalIdxs[i]
			}
			cur := "  "
			if i == s.versionModalSel {
				cur = "> "
			}
			activeMark := " "
			if origIdx == activeMountIdx ||
				(s.versionModalActiveBase != "" && h.Snapshot.Meta.BaseName == s.versionModalActiveBase) ||
				(!s.versionModalShowAll && activeSourceBase != "" && h.Snapshot.Meta.BaseName == activeSourceBase) {
				activeMark = "*"
			}
			idxTag := fmt.Sprintf("%s%d/%d", activeMark, origIdx+1, max(1, totalDates))
			lvlTag := fmt.Sprintf("L%d", h.Snapshot.Meta.Level)
			if h.Snapshot.Meta.Level > 0 {
				lvlTag = fmt.Sprintf("+L%d", h.Snapshot.Meta.Level)
			}

			statusTxt := "NOT INDEXED"
			sizeTxt := "—"
			mtimeTxt := "—"
			rowStyle := DIM

			if h.CatalogLoaded {
				sz := h.Entry.Size
				if h.Entry.Type == "d" {
					sz = h.SubtreeSize
				}
				switch h.State {
				case VersionBaseline:
					statusTxt = "BASELINE L0"
					sizeTxt = FormatBytes(sz)
					if h.Entry.Mtime > 0 {
						mtimeTxt = time.Unix(h.Entry.Mtime, 0).Format("2006-01-02 15:04")
					}
					rowStyle = LIME + BOLD
				case VersionCreated:
					statusTxt = "ADDED"
					sizeTxt = FormatBytes(sz)
					if h.Entry.Mtime > 0 {
						mtimeTxt = time.Unix(h.Entry.Mtime, 0).Format("2006-01-02 15:04")
					}
					rowStyle = LIME + BOLD
				case VersionModified:
					statusTxt = "MODIFIED"
					sizeTxt = FormatBytes(sz)
					if h.Entry.Mtime > 0 {
						mtimeTxt = time.Unix(h.Entry.Mtime, 0).Format("2006-01-02 15:04")
					}
					rowStyle = LIME
				case VersionInherited:
					statusTxt = fmt.Sprintf("UNCHG (L%d)", h.SourceArchive.Level)
					rowStyle = DIM
				case VersionDeleted:
					if h.FirstDeleted {
						statusTxt = "DELETED"
						rowStyle = YELLOW + BOLD
					} else {
						statusTxt = "ABSENT (DEL)"
						rowStyle = DIM + YELLOW
					}
				default:
					statusTxt = "NOT PRESENT"
					rowStyle = DIM
				}
			}
			if i == s.versionModalSel {
				rowStyle = WHITE_BG + BOLD
			}

			glacierPlain := h.Snapshot.GlacierState
			if glacierPlain == "" {
				glacierPlain = "UNKNOWN"
			}
			line := fmt.Sprintf("%s%-6s │ %-19s │ %-3s │ %-12s │ %10s │ %-16s │ %s",
				cur,
				idxTag,
				h.Snapshot.Meta.Timestamp.Format("2006-01-02 15:04:05"),
				lvlTag,
				statusTxt,
				sizeTxt,
				mtimeTxt,
				glacierPlain,
			)
			box = append(box, rowFn(line, rowStyle))
		}
	}

	box = append(box, div)
	if s.versionModalLoading {
		msg := s.versionModalLoadMsg
		if msg == "" {
			msg = "Indexing remaining mountpoint catalogs in background..."
		}
		box = append(box, rowFn("[*] "+msg, YELLOW+BOLD))
	}
	box = append(box,
		rowFn("[ ENTER: Jump Date │ a: All Dates │ ▲/▼: Move │ p: Index All │ T: Thaw │ ESC/v: Close ]", YELLOW+BOLD),
		bot,
	)
	return overlayCenteredBox(lines, box, boxW, maxCols, s.rows)
}

// --- FRAME RENDERING ---

func (s *tuiState) viewportRows() int    { return max(4, s.rows-12) }
func (s *tuiState) browserTreeRows() int { return max(4, s.rows-13) }
func (s *tuiState) settingViewRows() int { return max(6, s.rows-9) }

func formatGlacierBadge(state string) string {
	switch state {
	case GlacierReady:
		return GREEN + BOLD + "READY  " + RESET
	case GlacierThawing:
		return YELLOW + BOLD + "THAWING" + RESET
	case GlacierFrozen:
		return CYAN + "FROZEN " + RESET
	default:
		return DIM + "UNKNOWN" + RESET
	}
}

func formatProgressBar(done, total int64, width int) string {
	width = max(8, width)
	if total <= 0 {
		return DIM + strings.Repeat("░", width) + RESET
	}
	ratio := min(1.0, max(0.0, float64(done)/float64(total)))
	filled := int(ratio * float64(width))
	return fmt.Sprintf("%s%s%s%s%s %5.1f%%", CYAN, strings.Repeat("█", filled), DIM, strings.Repeat("░", width-filled), RESET, ratio*100.0)
}

func drawTUIHeader(out *strings.Builder, title string, viewIdx int, targetDisp, sslSum, keyFP string, cols int) {
	maxCols := max(20, cols-1)
	leftPlain := fmt.Sprintf("[ ◄ %s (%d/%d) ► ]", title, viewIdx+1, totalViews)
	sslText := trimDisplayWidth(sslSum, 36)
	keyText := trimDisplayWidth(keyFP, 20)
	rightPlainLen := 5 + displayWidth(sslText) + 5 + 5 + displayWidth(keyText)

	availTarget := maxCols - displayWidth(leftPlain) - 2 - rightPlainLen
	if availTarget >= 16 {
		tDisp := trimDisplayWidth(targetDisp, availTarget)
		out.WriteString(fmt.Sprintf("%s%s%s  %s%s%s  │  %s%s%s  │  %sKey:%s %s\n",
			BOLD, leftPlain, RESET, CYAN, tDisp, RESET, LIME, sslText, RESET, DIM, RESET, keyText))
	} else {
		tDisp := trimDisplayWidth(targetDisp, max(12, maxCols-displayWidth(leftPlain)-2))
		out.WriteString(fmt.Sprintf("%s%s%s  %s%s%s\n", BOLD, leftPlain, RESET, CYAN, tDisp, RESET))
	}
	out.WriteString(strings.Repeat("─", maxCols) + "\n")
}

func (s *tuiState) renderFrame(tty *os.File, force bool) {
	if s.ttyFD > 0 {
		c, r := queryWinsize(s.ttyFD)
		if c != s.cols || r != s.rows {
			s.cols, s.rows = c, r
			force = true
		}
	}

	var raw strings.Builder
	cfg := s.eng.ConfigSnapshot()
	cols := s.cols
	maxCols := max(1, cols-1)

	switch s.view {
	case viewBrowser:
		if s.timelineSubView {
			s.renderTimeline(&raw, cfg, cols)
		} else {
			s.renderBrowser(&raw, cfg, cols)
		}
	case viewJobs:
		s.renderJobs(&raw, cfg, cols)
	case viewSettings:
		s.renderSettings(&raw, cfg, cols)
	case viewPeers:
		s.peers.renderPeersView(s, &raw, cfg, cols)
	}

	raw.WriteString(strings.Repeat("─", maxCols) + "\n")
	if s.peers.promptKind != peerPromptNone {
		disp := s.peers.promptBuf
		if s.peers.promptMasked {
			disp = strings.Repeat("*", len(s.peers.promptBuf))
		}
		raw.WriteString(fmt.Sprintf("%s%s:%s %s█\n", YELLOW+BOLD, s.peers.promptTitle, RESET, sanitizeDisplay(disp)))
		raw.WriteString(DIM + "[ENTER: Confirm │ ESC: Cancel │ CTRL+U: Clear]" + RESET)
	} else if s.promptMode != promptNone {
		if s.promptMode == promptConfirmDelete {
			raw.WriteString(fmt.Sprintf("%s%s %s %s\n", RED_BG, BOLD, trimDisplayWidth(s.promptTitle, maxCols-2), RESET))
			raw.WriteString(DIM + "[y: Confirm Target Delete │ Any other key: Cancel]" + RESET)
		} else {
			disp := s.promptBuf
			if s.promptMasked {
				disp = strings.Repeat("*", len(s.promptBuf))
			}
			raw.WriteString(fmt.Sprintf("%s%s:%s %s█\n", YELLOW+BOLD, s.promptTitle, RESET, sanitizeDisplay(disp)))
			raw.WriteString(DIM + "[ENTER: Apply │ ESC: Cancel │ CTRL+U: Clear]" + RESET)
		}
	} else {
		if s.busyLabel != "" {
			raw.WriteString(fmt.Sprintf("%s[*] %s%s\n", YELLOW+BOLD, trimDisplayWidth(s.busyLabel, maxCols-4), RESET))
		} else if s.statusMsg != "" {
			col := LIME
			if s.statusIsErr {
				col = RED + BOLD
			}
			raw.WriteString(fmt.Sprintf("%s%s%s\n", col, trimDisplayWidth(s.statusMsg, maxCols), RESET))
		} else {
			raw.WriteString("\n")
		}
		hints := [totalViews]string{
			"[ [/]: Date │ v: Captures │ .: Del │ SPACE: Mark │ x: Restore (X: Raw) │ 0/1-9/M: Mount │ h/d: Peers │ m/o: Mode │ /: Filter │ r: Refresh │ i: Archives │ q: Quit ]",
			"[ ◄/►: Views │ ▲/▼: Select │ h: Host │ r: Poll Now │ C: Cancel Active │ R: Retry │ d: Remove Record │ ?: About │ q: Quit ]",
			"[ ◄/►: Views │ 1/2: Target Slot │ ▲/▼: Field │ ENTER/SPACE: Edit │ t: Self-Test │ s: Save (0600) │ ?: About │ q: Quit ]",
			"[ ◄/►: Views │ 1-4: Policy │ w: Save │ a: Add │ e: Edit │ t: Probe │ s/S: Sync │ u/U: Unseal/Wipe │ p: Passwd │ k: Key │ h: Browse │ D: Del ]",
		}
		activeHint := hints[s.view]
		if s.view == viewBrowser && s.timelineSubView {
			activeHint = "[ i/ESC: Back to Browser │ ENTER: Open Date │ ▲/▼: Select │ h: Origin │ g: Target Slot │ 1-9/0: Mount │ /: Filter │ T: Thaw │ r: Refresh │ D: Del │ q: Quit ]"
		}
		raw.WriteString(DIM + trimDisplayWidth(activeHint, maxCols) + RESET)
	}

	lines := strings.Split(raw.String(), "\n")
	if len(lines) > s.rows {
		lines = lines[:s.rows]
	}
	if s.versionModalOpen {
		lines = s.applyVersionModalOverlay(lines, maxCols)
	} else if s.peers.modal != peerModalNone {
		lines = s.peers.applyModalOverlay(s, lines, maxCols)
	}
	if s.aboutOpen {
		lines = s.applyAboutOverlay(lines, maxCols)
	}

	var clamped strings.Builder
	clamped.Grow(raw.Len() + len(lines)*8)
	for i, line := range lines {
		clamped.WriteString(clampANSILine(line, maxCols))
		clamped.WriteString(ansiClearEOL)
		if i < len(lines)-1 {
			clamped.WriteByte('\n')
		} else if len(lines) < s.rows {
			clamped.WriteByte('\n')
			clamped.WriteString(ansiClearBelow)
		}
	}

	frameBody := clamped.String()
	viewChanged := (s.view != s.lastView) || (s.timelineSubView != s.lastTimelineSub)
	if !force && !viewChanged && frameBody == s.lastFrame {
		return
	}

	s.lastView = s.view
	s.lastTimelineSub = s.timelineSubView
	s.lastFrame = frameBody

	prefix := ansiHome
	if force || viewChanged {
		prefix = ansiClearHome
	}
	_, _ = tty.WriteString(ansiSyncBegin + prefix + frameBody + ansiSyncEnd)
}

func (s *tuiState) renderTimeline(out *strings.Builder, cfg *Config, cols int) {
	maxCols := max(20, cols-1)
	drawTUIHeader(out, "SNAPSHOT BROWSER :: ARCHIVES [i/ESC]", viewBrowser, s.headerTargetDisplay(cfg), s.sslSummary, s.keyFP, cols)

	out.WriteString(fmt.Sprintf("%s[%s]%s ", CYAN+BOLD, sanitizeDisplay(s.peers.originHeaderLabel(s, cfg)), RESET))
	allCol := DIM
	if s.mountFilter == "" {
		allCol = GREEN + BOLD
	}
	out.WriteString(fmt.Sprintf("%s[0] ALL%s  ", allCol, RESET))
	for i, m := range s.mountSnaps {
		c := DIM
		if strings.EqualFold(s.mountFilter, m) {
			c = GREEN + BOLD
		}
		out.WriteString(fmt.Sprintf("%s[%d] %s%s  ", c, i+1, sanitizeDisplay(m), RESET))
	}
	if s.filterText != "" {
		out.WriteString(fmt.Sprintf("│ %s[FILTER: /%s]%s ", YELLOW, sanitizeDisplay(s.filterText), RESET))
	}
	out.WriteString(fmt.Sprintf("│ %sTier: %s%s\n%s\n", DIM, s.restoreTier, RESET, strings.Repeat("─", maxCols)))
	out.WriteString(fmt.Sprintf("%s  %-19s │ %-14s │ %-4s │ %-10s │ %-10s │ %-7s │ %s%s\n%s\n",
		BOLD, "DUMP TIMESTAMP", "MOUNT", "LVL", "ARCHIVE", "CATALOG", "STATE", "AUTH", RESET, strings.Repeat("─", maxCols)))

	list := s.filteredTimelineSnapshots()
	maxRows := s.viewportRows()
	if len(list) == 0 {
		out.WriteString(DIM + "  No snapshots matching current origin/target/filter (press 'h' to switch Origin host or 'i' to return)." + RESET + strings.Repeat("\n", maxRows+1))
		return
	}

	s.timelineSelected, s.timelineScroll = clampViewport(s.timelineSelected, s.timelineScroll, len(list), maxRows)
	end := min(len(list), s.timelineScroll+maxRows)

	for i := s.timelineScroll; i < end; i++ {
		rec := list[i]
		prefix, tsStyle := "  ", ""
		if i == s.timelineSelected {
			prefix, tsStyle = YELLOW+">"+RESET+" ", WHITE_BG+BOLD
		}
		lvlStr := CYAN + fmt.Sprintf("+L%-2d", rec.Meta.Level) + RESET
		if rec.Meta.Level == 0 {
			lvlStr = LIME + BOLD + "L0  " + RESET
		}
		catStr := RED + "MISSING   " + RESET
		if s.eng.HasCachedCatalog(rec.Meta.Client, rec.Meta.BaseName) {
			catStr = LIME + "CACHED    " + RESET
		} else if rec.HasAuthenticatedCatalog() {
			catStr = GREEN + fmt.Sprintf("%-10s", FormatBytes(rec.ListSize)) + RESET
		}
		authStr := RED + "NO-HMAC" + RESET
		if rec.IsComplete() && rec.HasAuthenticatedCatalog() {
			authStr = GREEN + "HMAC-OK" + RESET
		} else if rec.IsComplete() {
			authStr = YELLOW + "DATA-OK" + RESET
		}
		mntCell := trimDisplayWidth(rec.Meta.MountGuess, 14)
		mntPad := max(0, 14-displayWidth(mntCell))
		out.WriteString(fmt.Sprintf("%s%s%-19s%s │ %s%s │ %s │ %-10s │ %s │ %s │ %s\n",
			prefix, tsStyle, rec.Meta.Timestamp.Format("2006-01-02 15:04:05"), RESET,
			mntCell, strings.Repeat(" ", mntPad), lvlStr, FormatBytes(rec.DataSize),
			catStr, formatGlacierBadge(rec.GlacierState), authStr))
	}
	out.WriteString(strings.Repeat("\n", maxRows-(end-s.timelineScroll)))

	chain := SnapshotChainForTarget(s.snapshots, list[s.timelineSelected])
	var parts []string
	for _, c := range chain {
		parts = append(parts, fmt.Sprintf("L%d(%s)", c.Meta.Level, c.Meta.Timestamp.Format("01-02 15:04")))
	}
	out.WriteString(fmt.Sprintf("%s[ DUMP CHAIN ]%s %s\n", BOLD, RESET, trimDisplayWidth(strings.Join(parts, " -> "), max(10, maxCols-15))))
}

func summarizeSnapshotSetHeader(snap SnapshotRecord, set *PointInTimeSnapshotSet, isMultiVFS bool) (string, string) {
	chainBadge := fmt.Sprintf("L%d", snap.Meta.Level)
	glacierState := snap.GlacierState
	if set == nil {
		return chainBadge, glacierState
	}
	live := set.AllLiveSnapshots()
	if len(live) == 0 {
		return chainBadge, glacierState
	}
	minLvl, maxLvl := live[0].Meta.Level, live[0].Meta.Level
	hasFrozen, hasThawing, hasUnknown := false, false, false
	for _, sn := range live {
		if sn.Meta.Level < minLvl {
			minLvl = sn.Meta.Level
		}
		if sn.Meta.Level > maxLvl {
			maxLvl = sn.Meta.Level
		}
		switch sn.GlacierState {
		case GlacierFrozen:
			hasFrozen = true
		case GlacierThawing:
			hasThawing = true
		case GlacierReady:
		default:
			hasUnknown = true
		}
	}
	switch {
	case hasFrozen:
		glacierState = GlacierFrozen
	case hasThawing:
		glacierState = GlacierThawing
	case hasUnknown && glacierState != GlacierReady:
		glacierState = GlacierUnknown
	default:
		glacierState = GlacierReady
	}
	if isMultiVFS {
		if minLvl != maxLvl {
			chainBadge = fmt.Sprintf("L%d..L%d", minLvl, maxLvl)
		} else {
			chainBadge = fmt.Sprintf("L%d", maxLvl)
		}
	} else if len(set.LiveChain) > 1 {
		chainBadge = fmt.Sprintf("L%d..L%d", set.LiveChain[0].Meta.Level, snap.Meta.Level)
	}
	return chainBadge, glacierState
}

func (s *tuiState) renderBrowser(out *strings.Builder, cfg *Config, cols int) {
	maxCols := max(20, cols-1)
	drawTUIHeader(out, "SNAPSHOT BROWSER", viewBrowser, s.headerTargetDisplay(cfg), s.sslSummary, s.keyFP, cols)
	if s.activeSnap == nil {
		if s.busyLabel != "" {
			out.WriteString("  " + YELLOW + BOLD + "[*] " + trimDisplayWidth(s.busyLabel, maxCols-6) + RESET + strings.Repeat("\n", max(1, s.rows-7)))
			return
		}
		msg := "  No snapshots loaded yet — press 'h' to select Origin host, 'r' to refresh, or 'i' for archive inventory."
		out.WriteString(DIM + trimDisplayWidth(msg, maxCols) + RESET + strings.Repeat("\n", max(1, s.rows-7)))
		return
	}

	snap := s.activeSnap
	isMultiVFS := s.browserUnifiedVFS || (s.browserTree != nil && s.browserTree.Set != nil && s.browserTree.Set.IsMultiMount())

	markedCnt, markedBytes := 0, int64(0)
	if s.browserTree != nil {
		markedCnt, markedBytes = s.browserTree.MarkedSummary()
	}
	markedPlain := fmt.Sprintf("%d items (%s)", markedCnt, FormatBytes(markedBytes))

	destBadge := s.peers.destSummaryBadge(s, cfg)
	modeBadge := YELLOW + BOLD + "OVERWRITE" + RESET
	if s.restoreMode == RestoreModeNewPath {
		d := s.restoreDest
		if d == "" {
			d = "(prompt on restore)"
		}
		modeBadge = LIME + BOLD + "NEW_PATH -> " + trimDisplayWidth(d, 20) + RESET
	}
	srcBadge := "AUTO"
	if s.restoreSlotPin > 0 {
		srcBadge = fmt.Sprintf("T%d", s.restoreSlotPin)
	}

	var activeSet *PointInTimeSnapshotSet
	if s.browserTree != nil {
		activeSet = s.browserTree.Set
	}
	chainBadge, aggGlacier := summarizeSnapshotSetHeader(*snap, activeSet, isMultiVFS)

	mntBudget := 10
	if maxCols < 90 {
		mntBudget = 9
	}
	var mntCell, mntStyled string
	var mntPad int
	if isMultiVFS {
		mntCnt := max(1, len(s.mountSnaps))
		if activeSet != nil && activeSet.ActiveMountCount() > 0 {
			mntCnt = activeSet.ActiveMountCount()
		}
		mntCell = trimDisplayWidth(fmt.Sprintf("ALL (%d)", mntCnt), mntBudget)
		mntPad = max(0, mntBudget-displayWidth(mntCell))
		mntStyled = LIME + BOLD + mntCell + RESET
	} else {
		mntCell = trimDisplayWidth(snap.Meta.MountGuess, mntBudget)
		mntPad = max(0, mntBudget-displayWidth(mntCell))
		mntStyled = mntCell
	}

	dateIdx := s.browserSnapIdx + 1
	dateTotal := max(1, len(s.browserMountSnaps))
	dateTS := snap.Meta.Timestamp
	if isMultiVFS && len(s.unifiedCaptures) > 0 {
		dateTotal = len(s.unifiedCaptures)
		if s.unifiedCaptureIdx >= 0 && s.unifiedCaptureIdx < len(s.unifiedCaptures) {
			dateIdx = s.unifiedCaptureIdx + 1
			dateTS = s.unifiedCaptures[s.unifiedCaptureIdx].Cutoff
		} else {
			dateIdx = 1
		}
	}

	out.WriteString(fmt.Sprintf("%sOrig:%s %s │ %sMount:%s %s%s │ %sDate [%d/%d]:%s %s%s (%s)%s │ %s │ %sSrc:%s %s\n",
		BOLD, RESET, CYAN+BOLD+sanitizeDisplay(snap.Meta.Client)+RESET,
		BOLD, RESET, mntStyled, strings.Repeat(" ", mntPad), BOLD, dateIdx, dateTotal, RESET,
		CYAN+BOLD, dateTS.Format("2006-01-02 15:04:05"), chainBadge, RESET,
		formatGlacierBadge(aggGlacier), DIM, RESET, srcBadge))
	out.WriteString(fmt.Sprintf("%sDest:%s %s │ %sMode:%s %s │ %sTier:%s %s │ %sMarked:%s %s%s%s",
		BOLD, RESET, destBadge, BOLD, RESET, modeBadge, DIM, RESET, s.restoreTier, BOLD, RESET, LIME+BOLD, markedPlain, RESET))
	if s.browserShowDel {
		out.WriteString(fmt.Sprintf(" │ %s[DEL: ON]%s", YELLOW+BOLD, RESET))
	}
	if s.filterText != "" {
		out.WriteString(fmt.Sprintf(" │ %s[FILTER: /%s]%s", YELLOW, sanitizeDisplay(s.filterText), RESET))
	}
	out.WriteString("\n" + strings.Repeat("─", maxCols) + "\n")

	treeRows := s.browserTreeRows()
	if s.browserTree == nil || len(s.visibleNodes) == 0 {
		if s.browserTree == nil {
			msg := "Synthesizing merged point-in-time catalog chain..."
			if s.busyLabel != "" {
				msg = "[*] " + s.busyLabel
			}
			out.WriteString("  " + YELLOW + BOLD + trimDisplayWidth(msg, maxCols-4) + RESET + "\n")
			out.WriteString("  " + DIM + "(One-time KERRIDX1 binary index build; subsequent opens are <1ms)" + RESET + strings.Repeat("\n", max(1, treeRows-1)))
		} else {
			out.WriteString("  " + DIM + "No files match filter." + RESET + strings.Repeat("\n", treeRows))
		}
	} else {
		s.browserSelected, s.browserScroll = clampViewport(s.browserSelected, s.browserScroll, len(s.visibleNodes), treeRows)
		end := min(len(s.visibleNodes), s.browserScroll+treeRows)
		nameWidth := max(14, maxCols-52)

		rendered := 0
		for i := s.browserScroll; i < end; i++ {
			node := s.visibleNodes[i]
			cursor, rowHi := " ", ""
			if i == s.browserSelected {
				cursor, rowHi = YELLOW+">"+RESET, WHITE_BG+BOLD
			}
			markBox := DIM + "[ ]" + RESET
			if node.Marked {
				markBox = LIME + BOLD + "[✓]" + RESET
			} else if node.PartialMark {
				markBox = YELLOW + "[~]" + RESET
			}

			indent := ""
			if s.filterText == "" && node.Level > 0 {
				indent = strings.Repeat("  ", min(10, node.Level))
			}
			sym, nameCol, disp := " ", RESET, sanitizeDisplay(node.Name)
			if s.filterText != "" && node.RelPath != "" {
				disp = sanitizeDisplay(node.RelPath)
			}
			if node.IsDir {
				nameCol = BOLD + BLUE
				if !node.ChildrenLoaded || len(node.Children) > 0 {
					if node.Expanded {
						sym = "▼"
					} else {
						sym = "►"
					}
				}
				if node != s.browserTree.Root && !strings.HasSuffix(disp, "/") {
					disp += "/"
				}
			} else if node.Entry.Type == "l" {
				nameCol = CYAN
				if node.Entry.LinkTarget != "" {
					disp += " -> " + sanitizeDisplay(node.Entry.LinkTarget)
				}
			}
			if node.Deleted {
				nameCol = DIM + YELLOW
				disp += " [DEL]"
			}
			if rowHi != "" {
				nameCol = rowHi
			}

			cell := trimDisplayWidth(indent+sym+" "+disp, nameWidth)
			padSpaces := max(0, nameWidth-displayWidth(cell))

			srcPlain := fmt.Sprintf("%-4s", node.SourceBadge())
			srcStyled := DIM + srcPlain + RESET
			if node.Deleted {
				srcStyled = YELLOW + BOLD + srcPlain + RESET
			} else if node.SourceSnap.Meta.Level > 0 {
				srcStyled = CYAN + srcPlain + RESET
			} else {
				srcStyled = GREEN + srcPlain + RESET
			}

			sz := node.Entry.Size
			if node.IsDir {
				sz = node.SubtreeSize
			}
			mtimeStr := "—               "
			if node.Entry.Mtime > 0 {
				mtimeStr = time.Unix(node.Entry.Mtime, 0).Format("2006-01-02 15:04")
			}
			metaCol := DIM
			if node.Deleted {
				metaCol = DIM + YELLOW
			}
			out.WriteString(fmt.Sprintf("%s %s %s%s%s%s %s %s%10s  %10s  %s%s\n",
				cursor, markBox, nameCol, cell, RESET, strings.Repeat(" ", padSpaces),
				srcStyled, metaCol, node.Entry.ModeString(), FormatBytes(sz), mtimeStr, RESET))
			rendered++
		}

		if len(s.browserTree.Root.Children) == 0 && s.filterText == "" && rendered < treeRows {
			out.WriteString(DIM + "     (snapshot catalog has 0 file entries — run a new dump to populate)" + RESET + "\n")
			rendered++
		}
		if rendered < treeRows {
			out.WriteString(strings.Repeat("\n", treeRows-rendered))
		}
	}

	out.WriteString(strings.Repeat("─", maxCols) + "\n")
	if s.browserSelected < 0 || s.browserSelected >= len(s.visibleNodes) {
		out.WriteString("\n\n")
		return
	}

	sel := s.visibleNodes[s.browserSelected]
	provTag := fmt.Sprintf("backed up in L%d %s", sel.SourceSnap.Meta.Level, sel.SourceSnap.Meta.Timestamp.Format("2006-01-02"))
	if sel.Deleted {
		if sel.DeletedBySnap != nil {
			provTag = fmt.Sprintf("last:L%d %s, del<%s",
				sel.SourceSnap.Meta.Level,
				sel.SourceSnap.Meta.Timestamp.Format("01-02"),
				sel.DeletedBySnap.Meta.Timestamp.Format("01-02"))
		} else {
			provTag = "deleted"
		}
	}

	ownerMnt, ownerRel, _, ownerSnaps := s.resolveBrowserNodeMountHistoryTarget(sel.RelPath)
	metaSuffix := fmt.Sprintf("(ino:%d uid:%d gid:%d %s)", sel.Entry.Inode, sel.Entry.UID, sel.Entry.GID, provTag)
	fullSelPath := sanitizeDisplay(filepath.Join(snap.Meta.MountGuess, sel.RelPath))
	if isMultiVFS {
		metaSuffix = fmt.Sprintf("(mnt:%s ino:%d uid:%d gid:%d %s)", ownerMnt, sel.Entry.Inode, sel.Entry.UID, sel.Entry.GID, provTag)
		fullSelPath = sanitizeDisplay(filepath.Join("/", sel.RelPath))
	}
	pathBudget := max(12, maxCols-11-len(metaSuffix))
	out.WriteString(fmt.Sprintf("%s[ PATH ]%s %s  %s%s%s\n",
		BOLD, RESET, trimDisplayWidth(fullSelPath, pathBudget),
		DIM, metaSuffix, RESET))

	fullHistory := s.eng.FileHistory(ownerSnaps, ownerRel)
	captures, _ := selectCaptureEvents(fullHistory)
	indexedSnaps := 0
	for _, sn := range ownerSnaps {
		if s.eng.HasIndexedCatalog(sn.Meta) {
			indexedSnaps++
		}
	}

	const capturesPrefix = "[ CAPTURES (v) ]"
	const capturesPrefixCols = 17
	const maxCaptureChips = 5

	plainChips := make([]string, len(captures))
	styledChips := make([]string, len(captures))
	anchorIdx := 0

	for i, h := range captures {
		lvlStr := fmt.Sprintf("L%d", h.Snapshot.Meta.Level)
		if h.Snapshot.Meta.Level > 0 {
			lvlStr = fmt.Sprintf("+L%d", h.Snapshot.Meta.Level)
		}
		var stTag string
		if !h.Present {
			stTag = "DEL"
		} else {
			sz := h.Entry.Size
			if h.Entry.Type == "d" {
				sz = h.SubtreeSize
			}
			if h.Entry.Type == "d" && sz == 0 {
				stTag = "dir"
			} else {
				stTag = FormatBytes(sz)
			}
		}
		plain := fmt.Sprintf("[%s %s: %s]", h.Snapshot.Meta.Timestamp.Format("01-02 15:04"), lvlStr, stTag)
		plainChips[i] = plain

		isActiveCapture := (!sel.Deleted && h.Snapshot.Meta.BaseName == sel.SourceSnap.Meta.BaseName) ||
			(sel.Deleted && sel.DeletedBySnap != nil && h.Snapshot.Meta.BaseName == sel.DeletedBySnap.Meta.BaseName)
		if isActiveCapture {
			anchorIdx = i
			styledChips[i] = WHITE_BG + BOLD + plain + RESET
		} else if !h.Present {
			styledChips[i] = YELLOW + BOLD + plain + RESET
		} else {
			styledChips[i] = LIME + BOLD + plain + RESET
		}
	}

	var chips []string
	usedCols := capturesPrefixCols
	if len(captures) > 0 {
		left, right := anchorIdx, anchorIdx
		usedCols += len(plainChips[anchorIdx])

		for (right - left + 1) < maxCaptureChips {
			progressed := false
			if left > 0 && (right-left+1) < maxCaptureChips {
				w := 1 + len(plainChips[left-1])
				if usedCols+w <= maxCols {
					left--
					usedCols += w
					progressed = true
				}
			}
			if right+1 < len(captures) && (right-left+1) < maxCaptureChips {
				w := 1 + len(plainChips[right+1])
				if usedCols+w <= maxCols {
					right++
					usedCols += w
					progressed = true
				}
			}
			if !progressed {
				break
			}
		}
		chips = styledChips[left : right+1]
	}

	unindexedHint := ""
	if indexedSnaps < len(ownerSnaps) {
		hintPlain := fmt.Sprintf("  (%d/%d dates indexed — press 'v' or 'p' for full history)", indexedSnaps, len(ownerSnaps))
		if usedCols+len(hintPlain) <= maxCols {
			unindexedHint = DIM + hintPlain + RESET
		}
	}
	out.WriteString(fmt.Sprintf("%s%s%s %s%s\n", BOLD, capturesPrefix, RESET, strings.Join(chips, " "), unindexedHint))
}

func (s *tuiState) renderJobs(out *strings.Builder, cfg *Config, cols int) {
	maxCols := max(20, cols-1)
	monHost := s.peers.effectiveJobsHost(s)
	hostDisp := fmt.Sprintf("Jobs Host:%s [SELF]", monHost)
	if monHost != cfg.EffectiveClient() {
		hostDisp = fmt.Sprintf("Jobs Host:%s [REMOTE SSH]", monHost)
	}
	drawTUIHeader(out, "JOBS & GLACIER MONITOR", viewJobs, hostDisp, s.sslSummary, s.keyFP, cols)

	jobs := s.peers.activeJobsList(s)
	maxRows := s.viewportRows()

	out.WriteString(fmt.Sprintf("%s  %-18s │ %-11s │ %-9s │ %-21s │ %s%s\n%s\n",
		BOLD, "JOB ID", "STATUS", "MODE", "PROGRESS", "ARCHIVE / SPEED", RESET, strings.Repeat("─", maxCols)))
	if len(jobs) == 0 {
		emptyMsg := fmt.Sprintf("  No active or historical restore jobs on %s (press 'h' to monitor another peer).", monHost)
		if monHost != cfg.EffectiveClient() && s.peers.remoteJobsErr != "" {
			emptyMsg = "  Remote job query error (" + monHost + "): " + s.peers.remoteJobsErr
		}
		out.WriteString(DIM + trimDisplayWidth(emptyMsg, maxCols) + RESET + strings.Repeat("\n", maxRows+3))
		return
	}

	s.jobsSelected, s.jobsScroll = clampViewport(s.jobsSelected, s.jobsScroll, len(jobs), maxRows)
	end := min(len(jobs), s.jobsScroll+maxRows)
	archBudget := max(12, maxCols-76)

	for i := s.jobsScroll; i < end; i++ {
		j := jobs[i]
		prefix, idCol := "  ", ""
		if i == s.jobsSelected {
			prefix, idCol = YELLOW+">"+RESET+" ", WHITE_BG+BOLD
		}
		stCol := CYAN + BOLD
		switch j.Status {
		case JobCompleted:
			stCol = LIME + BOLD
		case JobFailed:
			stCol = RED_BG + BOLD
		case JobThawing, JobCancelled:
			stCol = YELLOW + BOLD
		}
		speed := ""
		if j.SpeedBPS > 0 {
			speed = fmt.Sprintf(" (%.2f MiB/s)", j.SpeedBPS/1048576.0)
		}
		archDisp := trimDisplayWidth(j.Archive.BaseName, max(8, archBudget-len(speed)))
		modeDisp := j.Mode
		if j.SandboxConfined {
			modeDisp = "SANDBOX"
		}
		out.WriteString(fmt.Sprintf("%s%s%-18s%s │ %s%-11s%s │ %-9s │ %s │ %s%s\n",
			prefix, idCol, trimDisplayWidth(j.ID, 18), RESET, stCol, j.Status, RESET,
			modeDisp, formatProgressBar(j.DoneBytes, j.TotalBytes, 14),
			archDisp, DIM+speed+RESET))
	}
	out.WriteString(strings.Repeat("\n", maxRows-(end-s.jobsScroll)))

	sel := jobs[s.jobsSelected]
	orig := sel.OriginClient
	if orig == "" {
		orig = sel.Client
	}
	dstHost := sel.DestClient
	if dstHost == "" {
		dstHost = monHost
	}
	dest := fmt.Sprintf("[%s->%s] %s", orig, dstHost, sel.MountPoint)
	if sel.Mode == RestoreModeNewPath {
		dest = fmt.Sprintf("[%s->%s] %s", orig, dstHost, sel.TargetDest)
	}
	if sel.SourceURI != "" {
		dest = sel.SourceURI + " -> " + dest
	}
	detail := sel.Message
	if sel.Error != "" {
		detail = sel.Error
	}
	out.WriteString(strings.Repeat("─", maxCols) + "\n")
	out.WriteString(fmt.Sprintf("%s[ ROUTE  ]%s %s │ %sTier:%s %s │ %sUpdated:%s %s\n",
		BOLD, RESET, trimDisplayWidth(dest, max(12, maxCols-44)), DIM, RESET, sel.Tier, DIM, RESET, sel.UpdatedAt.Format("15:04:05")))
	out.WriteString(fmt.Sprintf("%s[ DETAIL ]%s %s\n", BOLD, RESET, trimDisplayWidth(detail, max(12, maxCols-12))))
}

func (s *tuiState) renderSettings(out *strings.Builder, cfg *Config, cols int) {
	maxCols := max(20, cols-1)
	drawTUIHeader(out, "TARGETS & SYSTEM CONFIG", viewSettings, s.headerTargetDisplay(cfg), s.sslSummary, s.keyFP, cols)
	dirty := GREEN + "SAVED" + RESET
	if s.cfgDirty {
		dirty = YELLOW + BOLD + "UNSAVED CHANGES (press 's' to save)" + RESET
	}

	s.cfgDraft.EnsureTargetSlots()
	activeCnt := 0
	for _, t := range s.cfgDraft.Targets {
		if t.IsEnabled() {
			activeCnt++
		}
	}
	out.WriteString(fmt.Sprintf("%sPlatform:%s %s (v%s)  │  %sActive Targets:%s %d/%d  │  %sConfig:%s %s (0600)  │  %s\n\n",
		BOLD, RESET, PlatformName, Version(), BOLD, RESET, activeCnt, MaxTargets, BOLD, RESET, s.eng.ConfigPath(), dirty))

	rows := s.buildSettingRows()
	maxRows := s.settingViewRows()
	s.settingSelected, s.settingScroll = clampViewport(s.settingSelected, s.settingScroll, len(rows), maxRows)
	end := min(len(rows), s.settingScroll+maxRows)

	valBudget := max(12, maxCols-31)
	linesUsed := 0
	for i := s.settingScroll; i < end; i++ {
		r := rows[i]
		if r.gapAbove && i > s.settingScroll && linesUsed+1 < maxRows {
			out.WriteString("\n")
			linesUsed++
		}
		if linesUsed >= maxRows {
			break
		}
		prefix, lblStyle := "  ", BOLD
		if i == s.settingSelected {
			prefix, lblStyle = YELLOW+">"+RESET+" ", WHITE_BG+BOLD
		}
		if r.isAction {
			col := CYAN + BOLD
			if i == s.settingSelected {
				col = WHITE_BG + BOLD
			}
			out.WriteString(fmt.Sprintf("%s%s%s%s\n", prefix, col, trimDisplayWidth(r.label, maxCols-3), RESET))
			linesUsed++
			continue
		}
		val := r.value
		if val == "" {
			val = DIM + "(unset)" + RESET
		} else {
			val = trimDisplayWidth(val, valBudget)
		}
		out.WriteString(fmt.Sprintf("%s%s%-26s%s : %s\n", prefix, lblStyle, r.label, RESET, val))
		linesUsed++
	}
	if linesUsed < maxRows {
		out.WriteString(strings.Repeat("\n", maxRows-linesUsed))
	}
}
