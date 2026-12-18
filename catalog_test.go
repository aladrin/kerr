//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func mustBuildTestIndex(t *testing.T, dir string, meta ArchiveMeta, entries []CatalogEntry) *CatalogIndex {
	t.Helper()
	compressed, err := encodeCatalogZstd(entries)
	if err != nil {
		t.Fatalf("encodeCatalogZstd(%s): %v", meta.BaseName, err)
	}
	zstPath := filepath.Join(dir, meta.BaseName+"_list.zst")
	idxPath := filepath.Join(dir, meta.BaseName+"_list.idx")
	if err := os.WriteFile(zstPath, compressed, 0600); err != nil {
		t.Fatalf("write zst %s: %v", zstPath, err)
	}
	built, err := BuildCatalogIndexFile(compressed, zstPath, idxPath, false)
	if err != nil {
		t.Fatalf("BuildCatalogIndexFile(%s): %v", meta.BaseName, err)
	}
	reopened, err := OpenCatalogIndexFile(idxPath, zstPath)
	if err != nil {
		t.Fatalf("OpenCatalogIndexFile(%s): %v", meta.BaseName, err)
	}
	if built.EntryCount() != reopened.EntryCount() {
		t.Fatalf("EntryCount mismatch after reopen: built=%d reopened=%d", built.EntryCount(), reopened.EntryCount())
	}
	return reopened
}

func TestCatalogIndexMultiBlockLookupAndListDir(t *testing.T) {
	tmp := t.TempDir()
	ts := time.Date(2026, 12, 10, 2, 0, 0, 0, time.Local)
	meta := FormatArchiveBase(ts, "testnode", "/", 0)

	entries := []CatalogEntry{
		{Inode: 10, Type: "d", Mode: 0755, UID: 0, GID: 0, Mtime: 1700000000, Path: "etc"},
		{Inode: 11, Type: "-", Mode: 0600, UID: 0, GID: 0, Size: 512, Mtime: 1700000100, Path: "etc/pf.conf"},
		{Inode: 12, Type: "l", Mode: 0777, UID: 0, GID: 0, Mtime: 1700000200, LinkTarget: "/usr/share/zoneinfo/Australia/Brisbane", Path: "etc/localtime"},
		// Deep path without explicit parent records to exercise synthetic directory creation.
		{Inode: 99, Type: "-", Mode: 0644, UID: 1000, GID: 1000, Size: 2048, Mtime: 1700000300, Path: "home/david/.config/kerr/notes.md"},
	}
	// Add enough entries to span multiple 16 KiB KERRIDX1 blocks.
	for i := 0; i < 650; i++ {
		entries = append(entries, CatalogEntry{
			Inode: uint64(1000 + i),
			Type:  "-",
			Mode:  0644,
			Size:  100,
			Mtime: 1700000400,
			Path:  fmt.Sprintf("var/archive/batch_%02d/item_%04d.dat", i%13, i),
		})
	}

	idx := mustBuildTestIndex(t, tmp, meta, entries)
	if got := idx.EntryCount(); got != len(entries) {
		t.Fatalf("EntryCount() = %d, want %d", got, len(entries))
	}
	if len(idx.blocks) < 2 {
		t.Fatalf("expected multi-block KERRIDX1 index, got %d block(s)", len(idx.blocks))
	}

	wantRootBytes := int64(512 + 2048 + 650*100)
	gotBytes, gotCnt := idx.RootStats()
	if gotBytes != wantRootBytes || gotCnt != uint32(2+1+650) {
		t.Fatalf("RootStats() = (%d, %d), want (%d, %d)", gotBytes, gotCnt, wantRootBytes, 653)
	}

	pf, ok, err := idx.LookupPath("etc/pf.conf")
	if err != nil || !ok {
		t.Fatalf("LookupPath(etc/pf.conf) ok=%v err=%v", ok, err)
	}
	if pf.Entry.Inode != 11 || pf.Entry.Size != 512 {
		t.Fatalf("unexpected pf.conf entry: %+v", pf.Entry)
	}

	// Synthetic directory home/david/.config should exist and aggregate child size.
	syn, ok, err := idx.LookupPath("home/david/.config")
	if err != nil || !ok {
		t.Fatalf("LookupPath(home/david/.config) ok=%v err=%v", ok, err)
	}
	if !syn.IsDir() || !syn.IsSynthetic() || syn.SubtreeSize != 2048 {
		t.Fatalf("unexpected synthetic dir record: dir=%v syn=%v subtree=%d", syn.IsDir(), syn.IsSynthetic(), syn.SubtreeSize)
	}

	etcKids, err := idx.ListDir("etc")
	if err != nil {
		t.Fatalf("ListDir(etc): %v", err)
	}
	if len(etcKids) != 2 || etcKids[0].Name != "localtime" || etcKids[1].Name != "pf.conf" {
		t.Fatalf("unexpected ListDir(etc): %+v", etcKids)
	}

	if has, hErr := idx.HasPathOrDescendant("home/david"); hErr != nil || !has {
		t.Fatalf("HasPathOrDescendant(home/david) = (%v, %v), want (true, nil)", has, hErr)
	}
	if has, hErr := idx.HasPathOrDescendant("nonexistent/path"); hErr != nil || has {
		t.Fatalf("HasPathOrDescendant(nonexistent/path) = (%v, %v), want (false, nil)", has, hErr)
	}

	// Mutating the .zst file must invalidate OpenCatalogIndexFile hash check.
	zstPath := filepath.Join(tmp, meta.BaseName+"_list.zst")
	idxPath := filepath.Join(tmp, meta.BaseName+"_list.idx")
	if err := os.WriteFile(zstPath, []byte("tampered"), 0600); err != nil {
		t.Fatalf("tamper zst: %v", err)
	}
	if _, err := OpenCatalogIndexFile(idxPath, zstPath); err == nil {
		t.Fatalf("expected OpenCatalogIndexFile to reject out-of-sync .zst file")
	}
}

func TestUnifiedBrowserPointInTimeMergeDeletedTimelineAndRestorePlan(t *testing.T) {
	tmp := t.TempDir()
	mkSnap := func(day, hour, level int) SnapshotRecord {
		ts := time.Date(2026, 12, day, hour, 0, 0, 0, time.Local)
		return SnapshotRecord{
			Meta:         FormatArchiveBase(ts, "testnode", "/", level),
			HasData:      true,
			HasDataHMAC:  true,
			HasList:      true,
			HasListHMAC:  true,
			GlacierState: GlacierReady,
		}
	}

	// Prior Epoch 1: L0 (Dec 1) -> L1 (Dec 2), containing etc/legacy_vpn.conf which is deleted before Dec 10 L0.
	sOldL0 := mkSnap(1, 2, 0)
	sOldL1 := mkSnap(2, 2, 1)
	// Live Epoch 2: L0 (Dec 10) -> L1 (Dec 13) -> L2 (Dec 16).
	sCurL0 := mkSnap(10, 2, 0)
	sCurL1 := mkSnap(13, 2, 1)
	sCurL2 := mkSnap(16, 2, 2)

	// Newest-first mount snapshot order matching store.ListSnapshots.
	mountSnaps := []SnapshotRecord{sCurL2, sCurL1, sCurL0, sOldL1, sOldL0}

	idxOldL0 := mustBuildTestIndex(t, tmp, sOldL0.Meta, []CatalogEntry{
		{Inode: 100, Type: "d", Mode: 0755, Mtime: 1701000000, Path: "etc"},
		{Inode: 101, Type: "-", Mode: 0600, Size: 100, Mtime: 1701000000, Path: "etc/pf.conf"},
		{Inode: 102, Type: "-", Mode: 0600, Size: 250, Mtime: 1701000000, Path: "etc/legacy_vpn.conf"},
		{Inode: 200, Type: "-", Mode: 0644, Size: 500, Mtime: 1701000000, Path: "home/david/notes.txt"},
	})
	idxOldL1 := mustBuildTestIndex(t, tmp, sOldL1.Meta, []CatalogEntry{
		{Inode: 102, Type: "-", Mode: 0600, Size: 320, Mtime: 1701086400, Path: "etc/legacy_vpn.conf"},
	})
	idxCurL0 := mustBuildTestIndex(t, tmp, sCurL0.Meta, []CatalogEntry{
		{Inode: 100, Type: "d", Mode: 0755, Mtime: 1702000000, Path: "etc"},
		{Inode: 101, Type: "-", Mode: 0600, Size: 120, Mtime: 1702000000, Path: "etc/pf.conf"},
		{Inode: 200, Type: "-", Mode: 0644, Size: 500, Mtime: 1701000000, Path: "home/david/notes.txt"},
	})
	idxCurL1 := mustBuildTestIndex(t, tmp, sCurL1.Meta, []CatalogEntry{
		// Only pf.conf changed in L1 (no explicit 'etc' dir entry -> synthetic ancestor in L1).
		{Inode: 101, Type: "-", Mode: 0600, Size: 180, Mtime: 1702250000, Path: "etc/pf.conf"},
	})
	idxCurL2 := mustBuildTestIndex(t, tmp, sCurL2.Meta, []CatalogEntry{
		{Inode: 305, Type: "-", Mode: 0640, Size: 4096, Mtime: 1702500000, Path: "var/log/messages"},
	})

	liveChain := SnapshotChainForTarget(mountSnaps, sCurL2)
	if len(liveChain) != 3 || liveChain[0].Meta.BaseName != sCurL0.Meta.BaseName || liveChain[2].Meta.BaseName != sCurL2.Meta.BaseName {
		t.Fatalf("unexpected live chain: %+v", liveChain)
	}
	priorChains, priorDelBy := PriorEpochChainsForTarget(mountSnaps, liveChain)
	if len(priorChains) != 1 || len(priorChains[0]) != 2 || priorDelBy[0].Meta.BaseName != sCurL0.Meta.BaseName {
		t.Fatalf("unexpected prior chains: %+v deletedBy=%+v", priorChains, priorDelBy)
	}

	set := &PointInTimeSnapshotSet{
		MountPoint:     "/",
		Target:         sCurL2,
		LiveChain:      liveChain,
		LiveIndexes:    []*CatalogIndex{idxCurL0, idxCurL1, idxCurL2},
		PriorChains:    priorChains,
		PriorIndexes:   [][]*CatalogIndex{{idxOldL0, idxOldL1}},
		PriorDeletedBy: priorDelBy,
	}

	// 1. Live view (showDeleted = false) at L2 date must surface unmodified L0 files and real L0 dir metadata.
	treeLive, err := NewUnifiedBrowserTree(set, false)
	if err != nil {
		t.Fatalf("NewUnifiedBrowserTree(live): %v", err)
	}
	notesNode, err := treeLive.LocatePath("home/david/notes.txt")
	if err != nil || notesNode == nil || notesNode.RelPath != "home/david/notes.txt" {
		t.Fatalf("unmodified L0 file missing at L2 date: node=%+v err=%v", notesNode, err)
	}
	if notesNode.SourceSnap.Meta.BaseName != sCurL0.Meta.BaseName || notesNode.Entry.Size != 500 {
		t.Fatalf("unexpected notes.txt provenance: snap=%s size=%d", notesNode.SourceSnap.Meta.BaseName, notesNode.Entry.Size)
	}

	etcNode, err := treeLive.LocatePath("etc")
	if err != nil || etcNode == nil || etcNode.Entry.Inode != 100 {
		t.Fatalf("expected real L0 inode 100 on etc/ (not synthetic ino 0), got %+v", etcNode)
	}
	pfNode, err := treeLive.LocatePath("etc/pf.conf")
	if err != nil || pfNode == nil || pfNode.Entry.Size != 180 || pfNode.SourceSnap.Meta.BaseName != sCurL1.Meta.BaseName {
		t.Fatalf("expected L1 override (180B) on etc/pf.conf, got %+v", pfNode)
	}
	if legacy, _ := treeLive.LocatePath("etc/legacy_vpn.conf"); legacy != nil && legacy.RelPath == "etc/legacy_vpn.conf" {
		t.Fatalf("deleted file should be hidden when showDeleted=false")
	}

	// 2. Deleted-aware view (showDeleted = true) surfaces etc/legacy_vpn.conf at its last seen L1 size (320B).
	treeDel, err := NewUnifiedBrowserTree(set, true)
	if err != nil {
		t.Fatalf("NewUnifiedBrowserTree(showDeleted): %v", err)
	}
	delNode, err := treeDel.LocatePath("etc/legacy_vpn.conf")
	if err != nil || delNode == nil || delNode.RelPath != "etc/legacy_vpn.conf" {
		t.Fatalf("expected deleted legacy_vpn.conf when showDeleted=true, got %+v err=%v", delNode, err)
	}
	if !delNode.Deleted || delNode.Entry.Size != 320 || delNode.SourceSnap.Meta.BaseName != sOldL1.Meta.BaseName {
		t.Fatalf("unexpected deleted node state: del=%v size=%d src=%s", delNode.Deleted, delNode.Entry.Size, delNode.SourceSnap.Meta.BaseName)
	}

	// Marking live directory etc/ must mark etc/pf.conf while leaving [DEL] etc/legacy_vpn.conf unmarked.
	etcDelTree, _ := treeDel.LocatePath("etc")
	treeDel.SetMark(etcDelTree, true)
	if mk, _ := treeDel.IsPathMarked("etc/pf.conf"); !mk {
		t.Fatalf("expected etc/pf.conf to inherit directory mark")
	}
	if mk, _ := treeDel.IsPathMarked("etc/legacy_vpn.conf"); mk {
		t.Fatalf("expected [DEL] etc/legacy_vpn.conf NOT to be auto-marked with live parent directory")
	}

	// 3. Smart restore planning ('x' vs 'X'):
	// 3a. Directory 'etc' -> dispatches L0 (Dec 10) + L1 (Dec 13), skipping L2 (Dec 16, zero etc/ entries).
	steps, paths, full, err := ResolveUnifiedRestorePlan(treeDel, nil, false)
	if err != nil || full {
		t.Fatalf("ResolveUnifiedRestorePlan(dir etc): full=%v err=%v", full, err)
	}
	if !reflect.DeepEqual(paths, []string{"etc"}) || len(steps) != 2 ||
		steps[0].Snapshot.Meta.BaseName != sCurL0.Meta.BaseName ||
		steps[1].Snapshot.Meta.BaseName != sCurL1.Meta.BaseName {
		t.Fatalf("unexpected smart dir restore steps: %+v", steps)
	}

	// 3b. Unmodified L0 leaf file -> dispatches ONLY sCurL0.
	treeDel.ClearMarks()
	steps, _, _, err = ResolveUnifiedRestorePlan(treeDel, notesNode, false)
	if err != nil || len(steps) != 1 || steps[0].Snapshot.Meta.BaseName != sCurL0.Meta.BaseName {
		t.Fatalf("expected single direct L0 restore for untouched file, got steps=%+v err=%v", steps, err)
	}

	// 3c. Deleted file -> dispatches ONLY sOldL1 where it was last captured.
	steps, _, _, err = ResolveUnifiedRestorePlan(treeDel, delNode, false)
	if err != nil || len(steps) != 1 || steps[0].Snapshot.Meta.BaseName != sOldL1.Meta.BaseName {
		t.Fatalf("expected direct prior-L1 restore for deleted file, got steps=%+v err=%v", steps, err)
	}
	if _, _, _, err := ResolveUnifiedRestorePlan(treeDel, delNode, true); err == nil {
		t.Fatalf("expected raw single-archive override ('X') on deleted file to fail fast")
	}

	// 4. Chain-aware FileHistory lifecycle states & capture-only filtering.
	eng := NewEngine(DefaultConfig(), filepath.Join(tmp, "config.json"))
	defer eng.Close()
	eng.storeCatalogIndex(sOldL0.Meta.BaseName, idxOldL0)
	eng.storeCatalogIndex(sOldL1.Meta.BaseName, idxOldL1)
	eng.storeCatalogIndex(sCurL0.Meta.BaseName, idxCurL0)
	eng.storeCatalogIndex(sCurL1.Meta.BaseName, idxCurL1)
	eng.storeCatalogIndex(sCurL2.Meta.BaseName, idxCurL2)

	// 4a. Deleted file lifecycle: BASELINE L0 -> MODIFIED -> DELETED (first boundary) -> DELETED.
	histDel := eng.FileHistory(mountSnaps, "etc/legacy_vpn.conf")
	wantStates := []FileVersionState{
		VersionDeleted,  // sCurL2 (still absent)
		VersionDeleted,  // sCurL1 (still absent)
		VersionDeleted,  // sCurL0 (first deleted boundary)
		VersionModified, // sOldL1 (modified)
		VersionBaseline, // sOldL0 (oldest L0 baseline — not falsely labeled CREATED)
	}
	for i, want := range wantStates {
		if histDel[i].State != want {
			t.Fatalf("FileHistory(legacy_vpn.conf)[%d] state = %v, want %v", i, histDel[i].State, want)
		}
	}
	if !histDel[2].FirstDeleted || histDel[0].FirstDeleted || histDel[1].FirstDeleted {
		t.Fatalf("expected FirstDeleted=true only at sCurL0 boundary: %+v", histDel)
	}
	delCaptures, _ := selectCaptureEvents(histDel)
	if len(delCaptures) != 3 {
		t.Fatalf("expected 3 direct lifecycle events (sCurL0 DEL, sOldL1 MOD, sOldL0 BASE), got %d", len(delCaptures))
	}

	// 4b. File added after prior L0 baseline proved absence -> VersionCreated (ADDED).
	histAdded := eng.FileHistory(mountSnaps, "var/log/messages")
	if histAdded[0].State != VersionCreated || !histAdded[0].DirectEvent {
		t.Fatalf("expected var/log/messages added in sCurL2 to report VersionCreated, got %+v", histAdded[0])
	}
	addedCaptures, _ := selectCaptureEvents(histAdded)
	if len(addedCaptures) != 1 || addedCaptures[0].Snapshot.Meta.BaseName != sCurL2.Meta.BaseName {
		t.Fatalf("expected 1 capture event for var/log/messages, got %+v", addedCaptures)
	}

	// 4c. Untouched file in a single L0..L2 epoch (/etc/ldap/ldap.conf case) -> 1 BASELINE L0 capture only.
	singleEpoch := []SnapshotRecord{sCurL2, sCurL1, sCurL0}
	histUntouched := eng.FileHistory(singleEpoch, "home/david/notes.txt")
	if histUntouched[0].State != VersionInherited || histUntouched[1].State != VersionInherited || histUntouched[2].State != VersionBaseline {
		t.Fatalf("unexpected single-epoch untouched history: %+v", histUntouched)
	}
	untouchedCaptures, origIdxs := selectCaptureEvents(histUntouched)
	if len(untouchedCaptures) != 1 || untouchedCaptures[0].Snapshot.Meta.BaseName != sCurL0.Meta.BaseName || origIdxs[0] != 2 {
		t.Fatalf("expected untouched L0 file to report exactly 1 capture at L0 (idx 2), got items=%+v idxs=%+v", untouchedCaptures, origIdxs)
	}
}

func TestDependentRestoreJobOrderingHelpers(t *testing.T) {
	eng := NewEngine(DefaultConfig(), filepath.Join(t.TempDir(), "config.json"))
	defer eng.Close()

	t0 := time.Date(2026, 12, 10, 2, 0, 0, 0, time.Local)
	t1 := time.Date(2026, 12, 13, 2, 0, 0, 0, time.Local)
	j0 := &RestoreJob{
		ID:      "job_l0",
		Status:  JobThawing,
		Archive: FormatArchiveBase(t0, "testnode", "/", 0),
	}
	j1 := &RestoreJob{
		ID:             "job_l1",
		DependsOnJobID: "job_l0",
		Status:         JobQueued,
		Archive:        FormatArchiveBase(t1, "testnode", "/", 1),
	}
	eng.jobs[j0.ID] = j0
	eng.jobs[j1.ID] = j1

	if !eng.isJobBlockedByDependency(*j1) {
		t.Fatalf("expected job_l1 to be blocked while job_l0 is THAWING")
	}
	if next := eng.nextDependentJobToRun("job_l0"); next != "" {
		t.Fatalf("expected no runnable dependent job while job_l0 is THAWING, got %q", next)
	}

	j0.Status = JobCompleted
	if eng.isJobBlockedByDependency(*j1) {
		t.Fatalf("expected job_l1 to unblock once job_l0 is COMPLETED")
	}
	if next := eng.nextDependentJobToRun("job_l0"); next != "job_l1" {
		t.Fatalf("nextDependentJobToRun(job_l0) = %q, want job_l1", next)
	}
}

func TestBuildUnifiedCapturePointsStaggeredCronAndSkippedRoot(t *testing.T) {
	mk := func(day, hour, minPart int, mount string, level int) SnapshotRecord {
		ts := time.Date(2026, 12, day, hour, minPart, 0, 0, time.Local)
		return SnapshotRecord{
			Meta:         FormatArchiveBase(ts, "nettle", mount, level),
			HasData:      true,
			HasDataHMAC:  true,
			HasList:      true,
			HasListHMAC:  true,
			GlacierState: GlacierReady,
		}
	}

	// Day 1 staggered L0 cron batch across 4 mounts within 40m.
	d1Root := mk(1, 2, 0, "/", 0)
	d1Var := mk(1, 2, 15, "/var", 0)
	d1Home := mk(1, 2, 30, "/home", 0)
	d1EFI := mk(1, 2, 40, "/boot/efi", 0)

	// Day 2 staggered L1 cron batch where / and /boot/efi had zero changes (skipped).
	d2Var := mk(2, 4, 10, "/var", 1)
	d2Home := mk(2, 4, 20, "/home", 1)

	// Day 2 afternoon: two manual dumps of /var 30 minutes apart (must NOT coalesce together).
	d2VarManual1 := mk(2, 14, 0, "/var", 2)
	d2VarManual2 := mk(2, 14, 30, "/var", 2)

	all := []SnapshotRecord{
		d2VarManual2, d2VarManual1,
		d2Home, d2Var,
		d1EFI, d1Home, d1Var, d1Root,
	}

	pts := BuildUnifiedCapturePoints(all, DefaultUnifiedCaptureWindow)
	if len(pts) != 4 {
		t.Fatalf("len(BuildUnifiedCapturePoints) = %d, want 4", len(pts))
	}

	// Newest two points are the repeated /var manual dumps (kept separate).
	if !pts[0].Cutoff.Equal(d2VarManual2.Meta.Timestamp) || len(pts[0].BatchSnaps) != 1 {
		t.Fatalf("pts[0] unexpected: cutoff=%v batch=%d", pts[0].Cutoff, len(pts[0].BatchSnaps))
	}
	if !pts[1].Cutoff.Equal(d2VarManual1.Meta.Timestamp) || len(pts[1].BatchSnaps) != 1 {
		t.Fatalf("pts[1] unexpected: cutoff=%v batch=%d", pts[1].Cutoff, len(pts[1].BatchSnaps))
	}

	// pts[2] is the Day 2 04:10..04:20 cron batch: 2 batch snaps, all 4 mounts active (carrying Day 1 / and /boot/efi).
	if !pts[2].Cutoff.Equal(d2Home.Meta.Timestamp) || len(pts[2].BatchSnaps) != 2 {
		t.Fatalf("pts[2] unexpected: cutoff=%v batch=%d", pts[2].Cutoff, len(pts[2].BatchSnaps))
	}
	if len(pts[2].ActiveTargets) != 4 {
		t.Fatalf("pts[2].ActiveTargets len = %d, want 4", len(pts[2].ActiveTargets))
	}
	gotByMount := make(map[string]string, 4)
	for _, at := range pts[2].ActiveTargets {
		gotByMount[at.Meta.MountGuess] = at.Meta.BaseName
	}
	if gotByMount["/"] != d1Root.Meta.BaseName ||
		gotByMount["/boot/efi"] != d1EFI.Meta.BaseName ||
		gotByMount["/var"] != d2Var.Meta.BaseName ||
		gotByMount["/home"] != d2Home.Meta.BaseName {
		t.Fatalf("unexpected pts[2] active targets by mount: %+v", gotByMount)
	}

	// pts[3] is the Day 1 L0 batch coalescing all 4 mounts.
	if !pts[3].Cutoff.Equal(d1EFI.Meta.Timestamp) || len(pts[3].BatchSnaps) != 4 || len(pts[3].ActiveTargets) != 4 {
		t.Fatalf("pts[3] unexpected: cutoff=%v batch=%d active=%d", pts[3].Cutoff, len(pts[3].BatchSnaps), len(pts[3].ActiveTargets))
	}
}

func TestUnifiedHostVFSGraftingRollupFilterHistoryAndMultiMountRestorePlan(t *testing.T) {
	tmp := t.TempDir()
	mk := func(day, minPart int, mount string, level int) SnapshotRecord {
		ts := time.Date(2026, 12, day, 2, minPart, 0, 0, time.Local)
		return SnapshotRecord{
			Meta:         FormatArchiveBase(ts, "ibex", mount, level),
			HasData:      true,
			HasDataHMAC:  true,
			HasList:      true,
			HasListHMAC:  true,
			GlacierState: GlacierReady,
		}
	}

	sRootL0 := mk(10, 0, "/", 0)
	sVarL0 := mk(10, 10, "/var", 0)
	sHomeL0 := mk(10, 20, "/home", 0)
	sHomeL1 := mk(11, 20, "/home", 1)
	sEFIL0 := mk(10, 30, "/boot/efi", 0)

	// Root includes an underlying var/stale_stub.txt (999B) that must be shadowed by /var,
	// plus boot/loader.conf (100B) that coexists alongside nested /boot/efi.
	idxRootL0 := mustBuildTestIndex(t, tmp, sRootL0.Meta, []CatalogEntry{
		{Inode: 10, Type: "d", Mode: 0755, Mtime: 1702000000, Path: "etc"},
		{Inode: 11, Type: "-", Mode: 0600, Size: 200, Mtime: 1702000000, Path: "etc/pf.conf"},
		{Inode: 12, Type: "d", Mode: 0755, Mtime: 1702000000, Path: "var"},
		{Inode: 13, Type: "-", Mode: 0600, Size: 999, Mtime: 1701000000, Path: "var/stale_stub.txt"},
		{Inode: 14, Type: "d", Mode: 0755, Mtime: 1702000000, Path: "boot"},
		{Inode: 15, Type: "-", Mode: 0644, Size: 100, Mtime: 1702000000, Path: "boot/loader.conf"},
	})
	idxVarL0 := mustBuildTestIndex(t, tmp, sVarL0.Meta, []CatalogEntry{
		{Inode: 20, Type: "d", Mode: 0755, Mtime: 1702000600, Path: "log"},
		{Inode: 21, Type: "-", Mode: 0640, Size: 4000, Mtime: 1702000600, Path: "log/messages"},
	})
	idxHomeL0 := mustBuildTestIndex(t, tmp, sHomeL0.Meta, []CatalogEntry{
		{Inode: 30, Type: "d", Mode: 0700, Mtime: 1702001200, Path: "david"},
		{Inode: 31, Type: "-", Mode: 0644, Size: 300, Mtime: 1702001200, Path: "david/.profile"},
	})
	idxHomeL1 := mustBuildTestIndex(t, tmp, sHomeL1.Meta, []CatalogEntry{
		{Inode: 32, Type: "-", Mode: 0644, Size: 700, Mtime: 1702087600, Path: "david/notes.txt"},
	})
	idxEFIL0 := mustBuildTestIndex(t, tmp, sEFIL0.Meta, []CatalogEntry{
		{Inode: 40, Type: "-", Mode: 0755, Size: 1024, Mtime: 1702001800, Path: "EFI/BOOT/BOOTX64.EFI"},
	})

	set := &PointInTimeSnapshotSet{
		MountPoint: "/",
		UnifiedVFS: true,
		Target:     sHomeL1,
		Mounts: []PointInTimeMountSet{
			{
				MountPoint:  "/",
				VFSPrefix:   "",
				Target:      sRootL0,
				LiveChain:   []SnapshotRecord{sRootL0},
				LiveIndexes: []*CatalogIndex{idxRootL0},
			},
			{
				MountPoint:  "/var",
				VFSPrefix:   "var",
				Target:      sVarL0,
				LiveChain:   []SnapshotRecord{sVarL0},
				LiveIndexes: []*CatalogIndex{idxVarL0},
			},
			{
				MountPoint:  "/home",
				VFSPrefix:   "home",
				Target:      sHomeL1,
				LiveChain:   []SnapshotRecord{sHomeL0, sHomeL1},
				LiveIndexes: []*CatalogIndex{idxHomeL0, idxHomeL1},
			},
			{
				MountPoint:  "/boot/efi",
				VFSPrefix:   "boot/efi",
				Target:      sEFIL0,
				LiveChain:   []SnapshotRecord{sEFIL0},
				LiveIndexes: []*CatalogIndex{idxEFIL0},
			},
		},
	}

	tree, err := NewUnifiedBrowserTree(set, false)
	if err != nil {
		t.Fatalf("NewUnifiedBrowserTree(unified VFS): %v", err)
	}

	// 1. Shadowing & nested grafting check.
	if stub, _ := tree.LocatePath("var/stale_stub.txt"); stub != nil && stub.RelPath == "var/stale_stub.txt" {
		t.Fatalf("expected /var mount to shadow underlying / var/stale_stub.txt, got %+v", stub)
	}
	if hits := tree.Flatten("stale_stub"); len(hits) != 0 {
		t.Fatalf("expected shadowed var/stale_stub.txt excluded from Flatten filter, got %+v", hits)
	}
	tree.InvalidateFilter()

	efiNode, err := tree.LocatePath("boot/efi/EFI/BOOT/BOOTX64.EFI")
	if err != nil || efiNode == nil || efiNode.RelPath != "boot/efi/EFI/BOOT/BOOTX64.EFI" || efiNode.Entry.Size != 1024 {
		t.Fatalf("nested /boot/efi file missing: node=%+v err=%v", efiNode, err)
	}
	loaderNode, err := tree.LocatePath("boot/loader.conf")
	if err != nil || loaderNode == nil || loaderNode.RelPath != "boot/loader.conf" || loaderNode.Entry.Size != 100 {
		t.Fatalf("root /boot/loader.conf missing alongside /boot/efi: node=%+v err=%v", loaderNode, err)
	}

	// 2. Rollup byte sizes and file counts across child mounts (excluding shadowed 999B stub).
	bootDir, _ := tree.LocatePath("boot")
	if bootDir == nil || bootDir.SubtreeSize != 1124 || bootDir.SubtreeCount != 2 {
		t.Fatalf("boot/ rollup = (%d bytes, %d files), want (1124, 2)", bootDir.SubtreeSize, bootDir.SubtreeCount)
	}
	homeDir, _ := tree.LocatePath("home")
	if homeDir == nil || homeDir.SubtreeSize != 1000 || homeDir.SubtreeCount != 2 {
		t.Fatalf("home/ rollup = (%d bytes, %d files), want (1000, 2)", homeDir.SubtreeSize, homeDir.SubtreeCount)
	}
	wantTotalBytes := int64(200 + 100 + 4000 + 300 + 700 + 1024)
	if tree.Root.SubtreeSize != wantTotalBytes || tree.Root.SubtreeCount != 6 {
		t.Fatalf("root VFS rollup = (%d bytes, %d files), want (%d, 6)", tree.Root.SubtreeSize, tree.Root.SubtreeCount, wantTotalBytes)
	}

	// 3. Cross-mount regex filter.
	hits := tree.Flatten("BOOTX64|\\.profile$|log/messages")
	var hitPaths []string
	for _, h := range hits {
		hitPaths = append(hitPaths, h.RelPath)
	}
	wantHits := []string{"boot/efi/EFI/BOOT/BOOTX64.EFI", "home/david/.profile", "var/log/messages"}
	if !reflect.DeepEqual(hitPaths, wantHits) {
		t.Fatalf("cross-mount Flatten hits = %v, want %v", hitPaths, wantHits)
	}
	tree.InvalidateFilter()

	// 4. Per-mount FileHistory routing via ResolveVFSPath.
	mntSet, mntRel, ok := set.ResolveVFSPath("home/david/notes.txt")
	if !ok || mntSet.MountPoint != "/home" || mntRel != "david/notes.txt" {
		t.Fatalf("ResolveVFSPath(home/david/notes.txt) = (%s, %q, %v)", mntSet.MountPoint, mntRel, ok)
	}
	eng := NewEngine(DefaultConfig(), filepath.Join(tmp, "config.json"))
	defer eng.Close()
	eng.storeCatalogIndex(sHomeL0.Meta.BaseName, idxHomeL0)
	eng.storeCatalogIndex(sHomeL1.Meta.BaseName, idxHomeL1)
	homeHist := eng.FileHistory([]SnapshotRecord{sHomeL1, sHomeL0}, mntRel)
	if len(homeHist) != 2 || homeHist[0].State != VersionCreated || homeHist[1].State != VersionAbsent {
		t.Fatalf("unexpected /home FileHistory for david/notes.txt: %+v", homeHist)
	}

	// 5a. Multi-mount smart restore plan: 1 file on / + 1 file on /home -> mount-depth ordered, mount-relative paths.
	pfNode, _ := tree.LocatePath("etc/pf.conf")
	profNode, _ := tree.LocatePath("home/david/.profile")
	tree.SetMark(pfNode, true)
	tree.SetMark(profNode, true)

	steps, allPaths, full, err := ResolveUnifiedRestorePlan(tree, nil, false)
	if err != nil || full {
		t.Fatalf("ResolveUnifiedRestorePlan(cross-mount files): full=%v err=%v", full, err)
	}
	if !reflect.DeepEqual(allPaths, []string{"etc/pf.conf", "home/david/.profile"}) {
		t.Fatalf("allPaths = %v", allPaths)
	}
	if len(steps) != 2 ||
		steps[0].MountPoint != "/" || steps[0].VFSPrefix != "" || !reflect.DeepEqual(steps[0].MarkedPaths, []string{"etc/pf.conf"}) ||
		steps[1].MountPoint != "/home" || steps[1].VFSPrefix != "home" || !reflect.DeepEqual(steps[1].MarkedPaths, []string{"david/.profile"}) {
		t.Fatalf("unexpected cross-mount file steps: %+v", steps)
	}

	// 5b. Marking collapsed boot/ (ancestor above nested /boot/efi) includes / (boot) AND /boot/efi (FullSnapshot).
	tree2, err := NewUnifiedBrowserTree(set, false)
	if err != nil {
		t.Fatal(err)
	}
	var collapsedBoot *BrowserNode
	for _, ch := range tree2.Root.Children {
		if ch.Name == "boot" {
			collapsedBoot = ch
			break
		}
	}
	if collapsedBoot == nil || collapsedBoot.ChildrenLoaded {
		t.Fatalf("expected unexpanded top-level boot/ node, got %+v", collapsedBoot)
	}
	tree2.SetMark(collapsedBoot, true)
	stepsBoot, _, fullBoot, err := ResolveUnifiedRestorePlan(tree2, nil, false)
	if err != nil || fullBoot || len(stepsBoot) != 2 {
		t.Fatalf("ResolveUnifiedRestorePlan(collapsed boot/): len=%d full=%v err=%v steps=%+v", len(stepsBoot), fullBoot, err, stepsBoot)
	}
	if stepsBoot[0].MountPoint != "/" || !reflect.DeepEqual(stepsBoot[0].MarkedPaths, []string{"boot"}) ||
		stepsBoot[1].MountPoint != "/boot/efi" || !stepsBoot[1].FullSnapshot {
		t.Fatalf("unexpected collapsed boot/ steps: %+v", stepsBoot)
	}
}

func TestMultiMountPreserveRelPathNewPathCommit(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	storeRoot := filepath.Join(tmp, "store")
	if err := os.MkdirAll(storeRoot, 0700); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Client = "ibex"
	cfg.ConfigDir = filepath.Join(tmp, "etc")
	cfg.DBDir = filepath.Join(tmp, "db")
	cfg.LockFile = filepath.Join(tmp, "kerr.lock")
	cfg.LogFile = filepath.Join(tmp, "kerr.log")
	cfg.Targets = []TargetConfig{{Type: TargetTypeLocal, Path: storeRoot}}
	cfg.Normalize()
	if err := EnsureDirs(cfg); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(cfg, filepath.Join(cfg.ConfigDir, "config.json"))
	defer eng.Close()

	km, err := eng.EnsureKeyForClient("ibex", true)
	if err != nil {
		t.Fatal(err)
	}
	defer km.Wipe()

	stores, err := eng.SelectStores(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}

	rootSrc := filepath.Join(tmp, "src_root")
	homeSrc := filepath.Join(tmp, "src_home")
	if err := os.MkdirAll(filepath.Join(rootSrc, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(homeSrc, "david"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootSrc, "etc", "pf.conf"), []byte("block return log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeSrc, "david", ".profile"), []byte("export EDITOR=vi\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 12, 15, 2, 0, 0, 0, time.Local)
	metaRoot := FormatArchiveBase(ts, "ibex", "/", 0)
	metaHome := FormatArchiveBase(ts.Add(10*time.Minute), "ibex", "/home", 0)
	seedTestPAXSnapshot(t, ctx, stores[0], km, metaRoot, rootSrc, true, time.Time{})
	seedTestPAXSnapshot(t, ctx, stores[0], km, metaHome, homeSrc, true, time.Time{})

	salvageBase := filepath.Join(tmp, "salvage")
	if err := os.MkdirAll(salvageBase, 0755); err != nil {
		t.Fatal(err)
	}

	jRoot, err := eng.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
		OriginClient:    "ibex",
		Archive:         metaRoot,
		MountPoint:      rootSrc,
		Mode:            RestoreModeNewPath,
		TargetDest:      salvageBase,
		PreserveRelPath: true,
		MarkedPaths:     []string{"etc/pf.conf"},
	})
	if err != nil {
		t.Fatalf("EnqueuePeerRestoreJob(root): %v", err)
	}
	if !jRoot.PreserveRelPath {
		t.Fatal("expected RestoreJob.PreserveRelPath=true to be persisted")
	}
	if err := eng.stepJob(ctx, jRoot.ID, nil); err != nil {
		t.Fatalf("stepJob(root): %v", err)
	}

	jHome, err := eng.EnqueuePeerRestoreJob(PeerRestoreJobSpec{
		DependsOnJobID:  jRoot.ID,
		OriginClient:    "ibex",
		Archive:         metaHome,
		MountPoint:      homeSrc,
		Mode:            RestoreModeNewPath,
		TargetDest:      filepath.Join(salvageBase, "home"),
		PreserveRelPath: true,
		MarkedPaths:     []string{"david/.profile"},
	})
	if err != nil {
		t.Fatalf("EnqueuePeerRestoreJob(home): %v", err)
	}
	if err := eng.stepJob(ctx, jHome.ID, nil); err != nil {
		t.Fatalf("stepJob(home): %v", err)
	}

	gotPF, err := os.ReadFile(filepath.Join(salvageBase, "etc", "pf.conf"))
	if err != nil || string(gotPF) != "block return log\n" {
		t.Fatalf("expected %s/etc/pf.conf preserved, got %q err=%v", salvageBase, string(gotPF), err)
	}
	gotProf, err := os.ReadFile(filepath.Join(salvageBase, "home", "david", ".profile"))
	if err != nil || string(gotProf) != "export EDITOR=vi\n" {
		t.Fatalf("expected %s/home/david/.profile preserved, got %q err=%v", salvageBase, string(gotProf), err)
	}
}
