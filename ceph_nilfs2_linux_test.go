//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLinuxNILFS2AndCephFSStreamFamilyAndStageSweepPolicy(t *testing.T) {
	for _, fs := range []string{"nilfs2", "ceph", "fuse.ceph-fuse"} {
		if got := StreamFamilyForMount("linux", fs); got != StreamPAX {
			t.Fatalf("StreamFamilyForMount(linux, %q) = %q, want %q", fs, got, StreamPAX)
		}
		if got := StreamFamilyForMount("openbsd", fs); got != StreamUnknown {
			t.Fatalf("StreamFamilyForMount(openbsd, %q) = %q, want %q", fs, got, StreamUnknown)
		}
	}

	if !isLocalStageSweepFS("nilfs2") {
		t.Fatal("expected nilfs2 to participate in local dead-PID .kerr_stage_* sweep")
	}
	for _, sharedFS := range []string{"ceph", "fuse.ceph-fuse", "nfs", "nfs4", "cifs"} {
		if isLocalStageSweepFS(sharedFS) {
			t.Fatalf("shared cluster filesystem %q must not run local PID stage sweep", sharedFS)
		}
	}
}

func TestMergeLinuxMountOptionsAndKernelVersionParser(t *testing.T) {
	if got, want := mergeLinuxMountOptions("rw,relatime", "rw,cp=42"), "rw,relatime,cp=42"; got != want {
		t.Fatalf("mergeLinuxMountOptions(cp=42) = %q, want %q", got, want)
	}
	if got, want := mergeLinuxMountOptions("ro,relatime", "rw,snapdirname=.my_snaps"), "ro,relatime,snapdirname=.my_snaps"; got != want {
		t.Fatalf("mergeLinuxMountOptions(ro+rw) = %q, want %q", got, want)
	}
	if got, want := mergeLinuxMountOptions("rw,noatime", "ro,cp=99"), "ro,noatime,cp=99"; got != want {
		t.Fatalf("mergeLinuxMountOptions(rw+ro) = %q, want %q", got, want)
	}

	cases := []struct {
		rel      string
		wantMaj  int
		wantMin  int
		wantGood bool
	}{
		{"6.8.0-49-generic", 6, 8, true},
		{"6.1.112", 6, 1, true},
		{"5.15.0-125-generic", 5, 15, true},
		{"6.12-rc4", 6, 12, true},
		{"invalid", 0, 0, false},
	}
	for _, tc := range cases {
		maj, minV, ok := parseLinuxKernelMajorMinor(tc.rel)
		if ok != tc.wantGood || maj != tc.wantMaj || minV != tc.wantMin {
			t.Fatalf("parseLinuxKernelMajorMinor(%q) = (%d, %d, %v), want (%d, %d, %v)",
				tc.rel, maj, minV, ok, tc.wantMaj, tc.wantMin, tc.wantGood)
		}
	}
}

func TestNILFS2SnapshotParsersAndValidationGuards(t *testing.T) {
	lscpOut := []byte(`                 CNO        DATE     TIME  MODE  FLG      BLKCNT       ICNT
                  12  2026-12-10 01:00:00   ss    -         2048         64
                  19  2026-12-10 02:00:00   ss    i         4096        128
                  20  2026-12-10 02:05:00   cp    -          512        129
`)
	gotCNOs := parseNILFS2SnapshotCNOs(lscpOut)
	if !slices.Equal(gotCNOs, []uint64{12, 19}) {
		t.Fatalf("parseNILFS2SnapshotCNOs = %v, want [12 19]", gotCNOs)
	}

	pid, snapShort, cno, ok := parseNILFS2LeaseName("nilfs2_4321_1733800000123_19.lease")
	if !ok || pid != 4321 || snapShort != "kerr_4321_1733800000123" || cno != 19 {
		t.Fatalf("parseNILFS2LeaseName unexpected result: pid=%d short=%q cno=%d ok=%v", pid, snapShort, cno, ok)
	}
	for _, bad := range []string{"nilfs2_0_123_19.lease", "nilfs2_4321_123_0.lease", "other.lease"} {
		if _, _, _, ok := parseNILFS2LeaseName(bad); ok {
			t.Fatalf("expected parseNILFS2LeaseName(%q) to fail", bad)
		}
	}

	snapMount := &MountInfo{
		MountPoint:      "/mnt/nilfs_snap",
		Device:          "/dev/vdb1",
		CanonicalDevice: "/dev/vdb1",
		FSType:          "nilfs2",
		SubvolRoot:      "/",
		Options:         "ro,relatime,cp=19",
	}
	if err := ValidateDumpMount(snapMount); err == nil || !strings.Contains(err.Error(), "read-only snapshot mount") {
		t.Fatalf("expected nilfs2 cp= snapshot mount rejection, got: %v", err)
	}

	bindMount := &MountInfo{
		MountPoint:      "/mnt/nilfs_bind",
		Device:          "/dev/vdb1",
		CanonicalDevice: "/dev/vdb1",
		FSType:          "nilfs2",
		SubvolRoot:      "/subdir",
		Options:         "rw,relatime",
	}
	if err := ValidateDumpMount(bindMount); err == nil || !strings.Contains(err.Error(), "directory bind mount") {
		t.Fatalf("expected nilfs2 bind mount rejection, got: %v", err)
	}

	roMount := &MountInfo{
		MountPoint:      "/mnt/nilfs_ro",
		Device:          "/dev/vdb1",
		CanonicalDevice: "/dev/vdb1",
		FSType:          "nilfs2",
		SubvolRoot:      "/",
		Options:         "ro,relatime",
	}
	if err := ValidateDumpMount(roMount); err == nil || !strings.Contains(err.Error(), "mounted read-only") {
		t.Fatalf("expected nilfs2 ro mount rejection, got: %v", err)
	}
}

func TestCephFSDumpIdentRctimeValidationAndSnapshotLifecycle(t *testing.T) {
	devCases := []struct {
		dev  string
		want string
	}{
		{"10.0.0.1:6789,10.0.0.2:6789:/", "/"},
		{"10.0.0.1:6789:/volumes/group/subvol1", "/volumes/group/subvol1"},
		{"admin@f3a2c1.cephfs=/data/team", "/data/team"},
		{"ceph-fuse", ""},
	}
	for _, tc := range devCases {
		if got := cephDeviceMountPath(tc.dev); got != tc.want {
			t.Fatalf("cephDeviceMountPath(%q) = %q, want %q", tc.dev, got, tc.want)
		}
	}

	ts, ok := parseCephRctime("1733800000.05")
	if !ok || !ts.Equal(time.Unix(1733800000, 50000000)) {
		t.Fatalf("parseCephRctime(1733800000.05) = (%v, %v)", ts, ok)
	}
	if _, ok := parseCephRctime("0.0"); ok {
		t.Fatal("expected parseCephRctime(0.0) to return false")
	}

	// Two fuse.ceph-fuse mounts on the same host must produce distinct DumpIdent keys in dumpdates.
	fuseA := MountInfo{
		MountPoint:      "/mnt/ceph_alpha",
		Device:          "ceph-fuse",
		CanonicalDevice: "ceph-fuse",
		FSType:          "fuse.ceph-fuse",
		SubvolRoot:      "/",
		Options:         "rw,nosuid,nodev",
	}
	fuseB := MountInfo{
		MountPoint:      "/mnt/ceph_beta",
		Device:          "ceph-fuse",
		CanonicalDevice: "ceph-fuse",
		FSType:          "fuse.ceph-fuse",
		SubvolRoot:      "/",
		Options:         "rw,nosuid,nodev,snapdirname=.ceph_snaps",
	}
	if fuseA.DumpIdent() == fuseB.DumpIdent() {
		t.Fatalf("expected distinct fuse.ceph-fuse DumpIdent values, both got %q", fuseA.DumpIdent())
	}
	if !fuseA.MatchesDumpIdent(fuseA.DumpIdent()) || fuseA.MatchesDumpIdent(fuseB.DumpIdent()) {
		t.Fatal("fuse.ceph-fuse MatchesDumpIdent cross-matched distinct mountpoints")
	}
	if got := fuseA.CephSnapDirName(); got != ".snap" {
		t.Fatalf("fuseA.CephSnapDirName() = %q, want .snap", got)
	}
	if got := fuseB.CephSnapDirName(); got != ".ceph_snaps" {
		t.Fatalf("fuseB.CephSnapDirName() = %q, want .ceph_snaps", got)
	}

	// Verify CephFS mount validation guards (snapshot mounts, bind mounts, ro mounts, and valid subtree mounts).
	snapMnt := &MountInfo{
		MountPoint:      "/mnt/ceph_ro_snap",
		Device:          "10.0.0.1:6789:/.snap/nightly",
		CanonicalDevice: "10.0.0.1:6789:/.snap/nightly",
		FSType:          "ceph",
		SubvolRoot:      "/.snap/nightly",
		Options:         "rw,relatime",
	}
	if err := ValidateDumpMount(snapMnt); err == nil || !strings.Contains(err.Error(), "read-only snapshot mount") {
		t.Fatalf("expected ceph .snap mount rejection, got: %v", err)
	}

	bindMnt := &MountInfo{
		MountPoint:      "/mnt/ceph_bind",
		Device:          "10.0.0.1:6789:/",
		CanonicalDevice: "10.0.0.1:6789:/",
		FSType:          "ceph",
		SubvolRoot:      "/team_sub",
		Options:         "rw,relatime",
	}
	if err := ValidateDumpMount(bindMnt); err == nil || !strings.Contains(err.Error(), "directory bind mount") {
		t.Fatalf("expected ceph bind mount rejection, got: %v", err)
	}

	if _, tarErr := resolveGNUTarBin(); tarErr != nil {
		t.Skipf("GNU tar unavailable for CephFS pipeline test: %v", tarErr)
	}

	subtreeMnt := &MountInfo{
		MountPoint:      "/mnt/ceph_subvol",
		Device:          "admin@f3a2c1.cephfs=/volumes/group/sub1",
		CanonicalDevice: "admin@f3a2c1.cephfs=/volumes/group/sub1",
		FSType:          "ceph",
		SubvolRoot:      "/volumes/group/sub1",
		Options:         "rw,relatime,snapdirname=.ceph_snaps",
	}
	if err := ValidateDumpMount(subtreeMnt); err != nil {
		t.Fatalf("ValidateDumpMount(valid ceph subtree mount) unexpected error: %v", err)
	}

	// Verify tar virtual xattr & custom snapdirname exclusions and xattr stripping for non-xattr stage dirs.
	dumpArgs := buildTarDumpArgsWithExcludes(TarGNU, "", true, 0, ".ceph_snaps")
	for _, want := range []string{"--xattrs-exclude=ceph.*", "--exclude=./.ceph_snaps", "--exclude=.ceph_snaps"} {
		if !slices.Contains(dumpArgs, want) {
			t.Fatalf("GNU tar dump args missing %q: %v", want, dumpArgs)
		}
	}
	restoreArgs := buildTarRestoreArgs(TarGNU, "/tmp/stage", []string{"--xattrs"}, false)
	stripped := stripGNUTarXattrACLArgs(restoreArgs)
	for _, forbidden := range []string{"--xattrs", "--acls", "--xattrs-include=*", "--xattrs-exclude=ceph.*"} {
		if slices.Contains(stripped[:len(stripped)-2], forbidden) {
			t.Fatalf("stripGNUTarXattrACLArgs failed to remove %q before '--': %v", forbidden, stripped)
		}
	}
	if stripped[len(stripped)-1] != "./--xattrs" {
		t.Fatalf("stripGNUTarXattrACLArgs altered path argument after '--': %v", stripped)
	}

	// Simulate CephFS VFS `.ceph_snaps` directory lifecycle, dead-PID sweep, inherited `_snap_ino` preservation,
	// TOC filtering, and baseline reconciliation.
	tmp := t.TempDir()
	mntDir := filepath.Join(tmp, "ceph_mnt")
	snapRoot := filepath.Join(mntDir, ".ceph_snaps")
	staleSnap := filepath.Join(snapRoot, "kerr_99999999_12345")
	inheritedSnap := filepath.Join(snapRoot, "_parent_1099511627776")
	for _, d := range []string{
		filepath.Join(mntDir, "archive"),
		filepath.Join(mntDir, "datasets"),
		staleSnap,
		inheritedSnap,
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	staticFile := filepath.Join(mntDir, "archive", "static.txt")
	oldFile := filepath.Join(mntDir, "datasets", "old.bin")
	newFile := filepath.Join(mntDir, "datasets", "new.bin")
	if err := os.WriteFile(staticFile, []byte("static\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldFile, []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Ensure both mtime and POSIX ctime on pre-baseline inodes strictly precede cutoff.
	time.Sleep(25 * time.Millisecond)
	cutoff := time.Now()
	time.Sleep(25 * time.Millisecond)

	if err := os.WriteFile(newFile, []byte("new\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Client = "nettle"
	cfg.ConfigDir = filepath.Join(tmp, "etc")
	cfg.DBDir = filepath.Join(tmp, "db")
	cfg.DumpDatesFile = filepath.Join(tmp, "dumpdates")

	liveCeph := &MountInfo{
		MountPoint:      mntDir,
		Device:          "10.0.0.1:6789:/",
		CanonicalDevice: "10.0.0.1:6789:/",
		FSType:          "ceph",
		SubvolRoot:      "/",
		Options:         "rw,relatime,snapdirname=.ceph_snaps",
	}
	metaL0 := FormatArchiveBase(time.Now().Truncate(time.Second), "nettle", mntDir, 0)
	pipe, err := BuildDumpPipeline(context.Background(), cfg, liveCeph, metaL0, 0, time.Time{}, true)
	if err != nil {
		t.Fatalf("BuildDumpPipeline(ceph L0): %v", err)
	}
	if pipe.DriverName != "linux-cephfs-tar" || !pipe.RecordDumpDates || pipe.Cleanup == nil {
		t.Fatalf("unexpected CephFS pipeline: driver=%q record=%v", pipe.DriverName, pipe.RecordDumpDates)
	}
	if _, err := os.Stat(staleSnap); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID snapshot %s to be reaped, err=%v", staleSnap, err)
	}
	if _, err := os.Stat(inheritedSnap); err != nil {
		t.Fatalf("expected inherited ancestor snapshot %s to remain untouched: %v", inheritedSnap, err)
	}
	if _, err := os.Stat(pipe.CatalogRoot); err != nil {
		t.Fatalf("expected active CephFS snapshot dir %s to exist: %v", pipe.CatalogRoot, err)
	}

	tocSample := "./\n./.snap/\n./.ceph_snaps/kerr_1_2/\n./datasets/\n./datasets/new.bin\n./datasets/.ceph_snaps/_p_1\n"
	parsedTOC, err := pipe.ParseTOC(strings.NewReader(tocSample), mntDir, nil)
	if err != nil {
		t.Fatalf("ParseTOC: %v", err)
	}
	if len(parsedTOC) != 2 || parsedTOC[0].Path != "datasets" || parsedTOC[1].Path != "datasets/new.bin" {
		t.Fatalf("ParseTOC leaked virtual snapshot dirs: %+v", parsedTOC)
	}

	if err := pipe.Cleanup(); err != nil {
		t.Fatalf("CephFS pipe.Cleanup(): %v", err)
	}
	if _, err := os.Stat(pipe.CatalogRoot); !os.IsNotExist(err) {
		t.Fatalf("expected active CephFS snapshot dir %s removed on Cleanup", pipe.CatalogRoot)
	}

	incListPath, err := buildCephFSIncrementalList("ceph", mntDir, cutoff, cfg.DBDir, ".ceph_snaps")
	if err != nil {
		t.Fatalf("buildCephFSIncrementalList: %v", err)
	}
	rawList, err := os.ReadFile(incListPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(incListPath)
	items := bytes.Split(bytes.TrimRight(rawList, "\x00"), []byte{0})
	var gotRel []string
	for _, it := range items {
		gotRel = append(gotRel, string(it))
	}
	if !slices.Equal(gotRel, []string{"./datasets", "./datasets/new.bin"}) {
		t.Fatalf("unexpected CephFS incremental list entries: %v", gotRel)
	}

	chain := []SnapshotRecord{
		{
			Meta:        metaL0,
			HasData:     true,
			HasDataHMAC: true,
			HasList:     true,
			HasListHMAC: true,
		},
	}
	if err := ReconcileLocalBaseline(cfg, liveCeph, chain, cutoff, false); err != nil {
		t.Fatalf("ReconcileLocalBaseline(ceph): %v", err)
	}
	if refTime, capLvl, ok := CheckLocalBaseline(cfg, liveCeph, chain); !ok || capLvl != 0 || refTime.IsZero() {
		t.Fatalf("CheckLocalBaseline(ceph) = (%v, %d, %v), want ok=true", refTime, capLvl, ok)
	}
}
