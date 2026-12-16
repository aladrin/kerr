//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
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
