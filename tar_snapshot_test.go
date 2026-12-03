//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestBuildTarDumpArgsGNUAndBSD(t *testing.T) {
	bsdFull := buildTarDumpArgs(TarBSD, "", true, 0)
	for _, want := range []string{"pax", "--numeric-owner", "--acls", "--xattrs", "--fflags", "--one-file-system", "./.zfs", "./.snap", ".kerr_snaps", "."} {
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
	for _, want := range []string{"--format=pax", "--xattrs-include=*", "--acls", "--sparse", "--exclude=./.zfs", "--exclude=./.snap", "--exclude=.kerr_snaps"} {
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

func TestHAMMER2SnapshotMountSpecs(t *testing.T) {
	specs := hammer2SnapshotMountSpecs("/dev/vbd0@DATA", "kerr_99_12345")
	if len(specs) != 2 || specs[0] != "/dev/vbd0@kerr_99_12345" || specs[1] != "@kerr_99_12345" {
		t.Fatalf("unexpected hammer2 specs for /dev/vbd0@DATA: %v", specs)
	}
	pfsOnly := hammer2SnapshotMountSpecs("@LOCAL", "kerr_99_12345")
	if len(pfsOnly) != 1 || pfsOnly[0] != "@kerr_99_12345" {
		t.Fatalf("unexpected hammer2 specs for @LOCAL: %v", pfsOnly)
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

	nbMnt := MountInfo{
		MountPoint:      "/srv/nbffs",
		Device:          "/dev/dk2",
		CanonicalDevice: "/dev/dk2",
		RawDevice:       "/dev/rdk2",
		DUID:            "NAME=nbdata",
		FSType:          "ffs",
	}
	for _, id := range []string{"/dev/dk2", "/dev/rdk2", "NAME=nbdata", "/srv/nbffs"} {
		if !nbMnt.MatchesDumpIdent(id) {
			t.Fatalf("expected NetBSD FFS mount to match dumpdates ident %q", id)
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

type closeAfterEOFReader struct {
	r      *bytes.Reader
	sawEOF bool
}

func (c *closeAfterEOFReader) Read(p []byte) (int, error) {
	if c.sawEOF {
		return 0, os.ErrClosed
	}
	n, err := c.r.Read(p)
	if err == io.EOF {
		c.sawEOF = true
	}
	return n, err
}

func TestDecryptStreamStickyEOFOnVerifyComplete(t *testing.T) {
	rt, err := ResolveSSLRuntime(DefaultConfig())
	if err != nil {
		t.Skipf("SSL runtime unavailable: %v", err)
	}
	km, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "test.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer km.Wipe()

	ctx := context.Background()
	const objKey = "host/2026-12-03_00:00:00_host_mnt_0.zst.dat"
	plain := bytes.Repeat([]byte("sticky-eof-ssh-stream-check\n"), 256)

	cipher, hmacRec, err := EncryptAndSignBytes(ctx, rt, km, objKey, plain)
	if err != nil {
		t.Fatalf("EncryptAndSignBytes: %v", err)
	}
	expectedMAC, err := ParseHMACRecord(hmacRec, objKey)
	if err != nil {
		t.Fatalf("ParseHMACRecord: %v", err)
	}

	src := &closeAfterEOFReader{r: bytes.NewReader(cipher)}
	dec, err := NewDecryptStream(ctx, rt, km, objKey, expectedMAC, src)
	if err != nil {
		t.Fatalf("NewDecryptStream: %v", err)
	}
	defer dec.Close()

	// Read exact plaintext length without triggering a trailing Read(EOF) on dec,
	// reproducing zstd/restore frame-boundary completion over an SSH/FTPS pipe reader.
	got := make([]byte, len(plain))
	if _, err := io.ReadFull(dec, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("decrypted plaintext mismatch")
	}
	if err := dec.VerifyComplete(); err != nil {
		t.Fatalf("VerifyComplete failed after upstream EOF close: %v", err)
	}
	// Subsequent Read calls after VerifyComplete must also return clean EOF.
	var extra [16]byte
	if n, rErr := dec.Read(extra[:]); n != 0 || rErr != io.EOF {
		t.Fatalf("post-VerifyComplete Read = (%d, %v), want (0, io.EOF)", n, rErr)
	}
}

func TestPipeBackedSSHAndZstdStreamStickyEOF(t *testing.T) {
	rt, err := ResolveSSLRuntime(DefaultConfig())
	if err != nil {
		t.Skipf("SSL runtime unavailable: %v", err)
	}
	tmpDir := t.TempDir()
	km, err := LoadOrCreateKey(filepath.Join(tmpDir, "pipe.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	defer km.Wipe()

	ctx := context.Background()
	const objKey = "host/2026-12-03_00:00:01_host_mnt_0.zst.dat"
	rawPayload := bytes.Repeat([]byte("netbsd-ssh-pipe-zstd-frame\n"), 128)

	var zbuf bytes.Buffer
	zw, err := zstd.NewWriter(&zbuf)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	if _, err := zw.Write(rawPayload); err != nil {
		t.Fatalf("zw.Write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close: %v", err)
	}

	enc, err := NewEncryptStream(ctx, rt, km, objKey, bytes.NewReader(zbuf.Bytes()))
	if err != nil {
		t.Fatalf("NewEncryptStream: %v", err)
	}
	defer enc.Close()

	cipher, err := io.ReadAll(enc)
	if err != nil {
		t.Fatalf("ReadAll(enc): %v", err)
	}
	// Post-EOF Read on EncryptStream must return io.EOF, never os.ErrClosed.
	var tail [8]byte
	if n, rErr := enc.Read(tail[:]); n != 0 || rErr != io.EOF {
		t.Fatalf("post-EOF EncryptStream.Read = (%d, %v), want (0, io.EOF)", n, rErr)
	}
	_, hmacRec, err := enc.SumHMAC()
	if err != nil {
		t.Fatalf("SumHMAC: %v", err)
	}
	expectedMAC, err := ParseHMACRecord(hmacRec, objKey)
	if err != nil {
		t.Fatalf("ParseHMACRecord: %v", err)
	}

	cipherFile := filepath.Join(tmpDir, "archive.zst.dat")
	if err := os.WriteFile(cipherFile, cipher, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Stream ciphertext through a real os/exec StdoutPipe ("|0") wrapped in sshStreamReader.
	catCmd := exec.CommandContext(ctx, "/bin/cat", cipherFile)
	stdoutPipe, err := catCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	catCmd.Stderr = &stderrBuf
	if err := catCmd.Start(); err != nil {
		t.Fatalf("catCmd.Start: %v", err)
	}
	sshR := &sshStreamReader{
		cmd:    catCmd,
		stdout: stdoutPipe,
		stderr: &stderrBuf,
	}
	defer sshR.Close()

	dec, err := NewDecryptStream(ctx, rt, km, objKey, expectedMAC, sshR)
	if err != nil {
		t.Fatalf("NewDecryptStream: %v", err)
	}
	defer dec.Close()

	zr, err := zstd.NewReader(dec, zstd.WithDecoderConcurrency(1))
	if err != nil {
		t.Fatalf("zstd.NewReader: %v", err)
	}
	decompressed, err := io.ReadAll(zr)
	zr.Close()
	if err != nil {
		t.Fatalf("ReadAll(zstd): %v", err)
	}
	if !bytes.Equal(decompressed, rawPayload) {
		t.Fatal("decompressed payload mismatch")
	}
	if err := dec.VerifyComplete(); err != nil {
		t.Fatalf("VerifyComplete over sshStreamReader pipe failed: %v", err)
	}
	if n, rErr := sshR.Read(tail[:]); n != 0 || rErr != io.EOF {
		t.Fatalf("post-EOF sshStreamReader.Read = (%d, %v), want (0, io.EOF)", n, rErr)
	}
}
