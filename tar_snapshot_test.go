//go:build openbsd || linux || freebsd

package main

import (
	"os/exec"
	"slices"
	"testing"
)

func TestBuildTarDumpArgsGNUAndBSD(t *testing.T) {
	bsdFull := buildTarDumpArgs(TarBSD, "", true, 0)
	for _, want := range []string{"pax", "--numeric-owner", "--acls", "--xattrs", "--fflags", "--one-file-system", "./.zfs", "./.snap", "."} {
		if !slices.Contains(bsdFull, want) {
			t.Fatalf("TarBSD L0 args missing %q: %v", want, bsdFull)
		}
	}

	bsdInc := buildTarDumpArgs(TarBSD, "/var/db/kerr/inc.list", false, 1)
	for _, want := range []string{"pax", "--fflags", "-n", "--null", "-T", "/var/db/kerr/inc.list"} {
		if !slices.Contains(bsdInc, want) {
			t.Fatalf("TarBSD L1 args missing %q: %v", want, bsdInc)
		}
	}
	if slices.Contains(bsdInc, ".") {
		t.Fatalf("TarBSD L1 args should not contain '.' root walk: %v", bsdInc)
	}

	gnuFull := buildTarDumpArgs(TarGNU, "", true, 0)
	for _, want := range []string{"--format=pax", "--xattrs-include=*", "--acls", "--sparse", "--exclude=./.zfs", "--exclude=./.snap"} {
		if !slices.Contains(gnuFull, want) {
			t.Fatalf("TarGNU L0 args missing %q: %v", want, gnuFull)
		}
	}

	gnuInc := buildTarDumpArgs(TarGNU, "/var/db/kerr/inc.list", false, 2)
	for _, want := range []string{"--no-recursion", "--null", "-T", "/var/db/kerr/inc.list"} {
		if !slices.Contains(gnuInc, want) {
			t.Fatalf("TarGNU L2 args missing %q: %v", want, gnuInc)
		}
	}
}

func TestBuildTarRestoreArgsAndGlobEscape(t *testing.T) {
	marked := []string{"docs/report [2026]*?.txt"}

	bsdRestore := buildTarRestoreArgs(TarBSD, "/mnt/.kerr_stage", marked, false)
	for _, want := range []string{"--numeric-owner", "--same-owner", "-p", "--acls", "--xattrs", "--fflags", "-S", "./docs/report \\[2026]\\*\\?.txt"} {
		if !slices.Contains(bsdRestore, want) {
			t.Fatalf("TarBSD selective restore args missing %q: %v", want, bsdRestore)
		}
	}

	gnuRestore := buildTarRestoreArgs(TarGNU, "/mnt/.kerr_stage", marked, false)
	for _, want := range []string{"--no-wildcards", "--no-unquote", "./docs/report [2026]*?.txt"} {
		if !slices.Contains(gnuRestore, want) {
			t.Fatalf("TarGNU selective restore args missing %q: %v", want, gnuRestore)
		}
	}
}

func TestIsTarStreamAndParseKerrSnapPID(t *testing.T) {
	hdr := make([]byte, 512)
	copy(hdr[257:262], "ustar")
	if !isTarStream(hdr) {
		t.Fatal("expected ustar magic to match isTarStream")
	}

	zeroHdr := make([]byte, 512)
	if !isTarStream(zeroHdr) {
		t.Fatal("expected empty 512B end-of-archive tar block to match isTarStream")
	}

	dumpHdr := make([]byte, 512)
	copy(dumpHdr[:8], "xFSdump0")
	if isTarStream(dumpHdr) {
		t.Fatal("expected xFSdump0 header not to match isTarStream")
	}

	pid, ok := parseKerrSnapPID("kerr_4242_1700000000", "kerr_")
	if !ok || pid != 4242 {
		t.Fatalf("parseKerrSnapPID got (%d, %v), want (4242, true)", pid, ok)
	}
	if _, ok := parseKerrSnapPID("manual_snap", "kerr_"); ok {
		t.Fatal("expected non-kerr snapshot name to fail parseKerrSnapPID")
	}
}

func TestMatchesDumpIdentZFSAndUFS(t *testing.T) {
	zfsMnt := MountInfo{
		MountPoint:      "/srv/zfsspace",
		Device:          "tank/space ds",
		CanonicalDevice: "tank/space ds",
		FSType:          "zfs",
	}
	if got := zfsMnt.DumpIdent(); got != `tank/space\040ds` {
		t.Fatalf("DumpIdent() = %q, want tank/space\\040ds", got)
	}
	if !zfsMnt.MatchesDumpIdent(`tank/space\040ds`) || !zfsMnt.MatchesDumpIdent("tank/space ds") {
		t.Fatal("expected MatchesDumpIdent to match escaped and raw ZFS dataset with space")
	}

	ufsMnt := MountInfo{
		MountPoint:      "/srv/ufsdata",
		Device:          "/dev/vtbd2p1",
		CanonicalDevice: "/dev/vtbd2p1",
		RawDevice:       "/dev/rvtbd2p1",
		DUID:            "/dev/ufsid/65432100abcdef01",
		FSType:          "ufs",
	}
	for _, id := range []string{"/dev/vtbd2p1", "/dev/rvtbd2p1", "/dev/ufsid/65432100abcdef01", "/srv/ufsdata"} {
		if !ufsMnt.MatchesDumpIdent(id) {
			t.Fatalf("expected UFS mount to match dumpdates ident %q", id)
		}
	}
}

func TestIsBenignTarRestoreExit(t *testing.T) {
	exit1Err := exec.Command("/bin/sh", "-c", "exit 1").Run()
	exit2Err := exec.Command("/bin/sh", "-c", "exit 2").Run()

	bsdCmd := &exec.Cmd{Path: "/usr/bin/bsdtar"}
	bsdStderr := "tar: ./docs/old.txt: Not found in archive\ntar: Error exit delayed from previous errors.\n"
	if !isBenignTarRestoreExit(TarBSD, bsdCmd, exit1Err, bsdStderr, []string{"docs/old.txt"}, false) {
		t.Fatal("expected bsdtar exit 1 Not found in archive to be benign during selective restore")
	}
	if isBenignTarRestoreExit(TarBSD, bsdCmd, exit2Err, bsdStderr, []string{"docs/old.txt"}, false) {
		t.Fatal("expected bsdtar exit 2 not to be treated as benign")
	}
	if isBenignTarRestoreExit(TarBSD, bsdCmd, exit1Err, "tar: Damaged tar archive\n", []string{"docs/old.txt"}, false) {
		t.Fatal("expected corrupt archive error on bsdtar to fail")
	}

	gnuCmd := &exec.Cmd{Path: "/usr/bin/tar"}
	gnuStderr := "tar: ./docs/old.txt: Not found in archive\ntar: Exiting with failure status due to previous errors\n"
	if !isBenignTarRestoreExit(TarGNU, gnuCmd, exit2Err, gnuStderr, []string{"docs/old.txt"}, false) {
		t.Fatal("expected GNU tar exit 2 Not found in archive to be benign during selective restore")
	}
	if isBenignTarRestoreExit(TarGNU, gnuCmd, exit1Err, gnuStderr, []string{"docs/old.txt"}, false) {
		t.Fatal("expected GNU tar exit 1 not to be treated as benign")
	}
}
