//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLinuxVfatStreamFamilyValidationAndPipeline(t *testing.T) {
	if got := StreamFamilyForMount("linux", "vfat"); got != StreamPAX {
		t.Fatalf("StreamFamilyForMount(linux, vfat) = %q, want %q", got, StreamPAX)
	}
	if got := StreamFamilyForMount("openbsd", "vfat"); got != StreamUnknown {
		t.Fatalf("StreamFamilyForMount(openbsd, vfat) = %q, want %q", got, StreamUnknown)
	}

	efiRoot := &MountInfo{
		MountPoint:      "/boot/efi",
		Device:          "/dev/nvme0n1p1",
		CanonicalDevice: "/dev/nvme0n1p1",
		DUID:            "7BFD-3829",
		FSType:          "vfat",
		SubvolRoot:      "/",
	}
	if err := ValidateDumpMount(efiRoot); err != nil {
		t.Fatalf("ValidateDumpMount(vfat root) unexpected error: %v", err)
	}

	efiBind := &MountInfo{
		MountPoint:      "/mnt/efi_bind",
		Device:          "/dev/nvme0n1p1",
		CanonicalDevice: "/dev/nvme0n1p1",
		DUID:            "7BFD-3829",
		FSType:          "vfat",
		SubvolRoot:      "/EFI/ubuntu",
	}
	if err := ValidateDumpMount(efiBind); err == nil || !strings.Contains(err.Error(), "directory bind mount") {
		t.Fatalf("expected vfat bind mount to be rejected, got: %v", err)
	}

	tmp := t.TempDir()
	srcEFI := filepath.Join(tmp, "efi")
	if err := os.MkdirAll(filepath.Join(srcEFI, "EFI", "ubuntu"), 0700); err != nil {
		t.Fatal(err)
	}

	shimPath := filepath.Join(srcEFI, "EFI", "ubuntu", "shimx64.efi")
	grubCfg := filepath.Join(srcEFI, "EFI", "ubuntu", "grub.cfg")
	if err := os.WriteFile(shimPath, []byte("shim-binary-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grubCfg, []byte("search.fs_uuid 6c0a66b1 root\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Client = "runda"
	cfg.ConfigDir = filepath.Join(tmp, "etc")
	cfg.DBDir = filepath.Join(tmp, "db")
	cfg.DumpDatesFile = filepath.Join(tmp, "dumpdates")

	mnt := &MountInfo{
		MountPoint:      srcEFI,
		Device:          "/dev/nvme0n1p1",
		CanonicalDevice: "/dev/nvme0n1p1",
		DUID:            "7BFD-3829",
		FSType:          "vfat",
		SubvolRoot:      "/",
	}

	ctx := context.Background()
	evenStart := time.Unix((time.Now().Unix()/2)*2, 0)
	metaL0 := FormatArchiveBase(evenStart, "runda", srcEFI, 0)

	pipeL0, err := BuildDumpPipeline(ctx, cfg, mnt, metaL0, 0, time.Time{}, true)
	if err != nil {
		t.Fatalf("BuildDumpPipeline(vfat L0): %v", err)
	}
	if pipeL0.DriverName != "linux-vfat-pax" || !pipeL0.RecordDumpDates || pipeL0.StreamDump == nil {
		t.Fatalf("unexpected vfat DumpPipeline: driver=%q record=%v stream=%v",
			pipeL0.DriverName, pipeL0.RecordDumpDates, pipeL0.StreamDump != nil)
	}

	var l0Buf bytes.Buffer
	l0Entries, err := pipeL0.StreamDump(ctx, &l0Buf, nil)
	if err != nil {
		t.Fatalf("vfat L0 StreamDump: %v", err)
	}
	if !isPAXTarStream(l0Buf.Bytes()[:512]) {
		t.Fatal("expected vfat L0 archive to be a PAX tar stream")
	}
	if len(l0Entries) < 4 {
		t.Fatalf("expected >=4 L0 catalog entries (EFI, EFI/ubuntu, shimx64.efi, grub.cfg), got %d", len(l0Entries))
	}

	time.Sleep(20 * time.Millisecond)
	cutoff := time.Now()
	time.Sleep(20 * time.Millisecond)

	// Overwrite grub.cfg in place so parent dirs EFI/ and EFI/ubuntu/ and sibling shimx64.efi stay older than cutoff.
	if err := os.WriteFile(grubCfg, []byte("search.fs_uuid 6c0a66b1 root\n# updated L1\n"), 0600); err != nil {
		t.Fatal(err)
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
	if err := ReconcileLocalBaseline(cfg, mnt, chain, cutoff, false); err != nil {
		t.Fatalf("ReconcileLocalBaseline(vfat): %v", err)
	}
	ddEntries, err := ReadDumpDates(cfg.DumpDatesFile)
	if err != nil || len(ddEntries) != 1 || !mnt.MatchesDumpIdent(ddEntries[0].Ident) {
		t.Fatalf("expected reconciled vfat dumpdates entry, got (%+v, %v)", ddEntries, err)
	}
	if refTime, capLvl, ok := CheckLocalBaseline(cfg, mnt, chain); !ok || capLvl != 0 || refTime.IsZero() {
		t.Fatalf("CheckLocalBaseline(vfat) = (%v, %d, %v), want ok=true", refTime, capLvl, ok)
	}

	metaL1 := FormatArchiveBase(evenStart.Add(2*time.Second), "runda", srcEFI, 1)
	pipeL1, err := BuildDumpPipeline(ctx, cfg, mnt, metaL1, 1, cutoff, false)
	if err != nil {
		t.Fatalf("BuildDumpPipeline(vfat L1): %v", err)
	}
	var l1Buf bytes.Buffer
	l1Entries, err := pipeL1.StreamDump(ctx, &l1Buf, nil)
	if err != nil {
		t.Fatalf("vfat L1 StreamDump: %v", err)
	}
	sawGrub, sawShim := false, false
	for _, ent := range l1Entries {
		if ent.Path == "EFI/ubuntu/grub.cfg" {
			sawGrub = true
		}
		if ent.Path == "EFI/ubuntu/shimx64.efi" {
			sawShim = true
		}
	}
	if !sawGrub || sawShim {
		t.Fatalf("vfat L1 incremental entries unexpected: sawGrub=%v sawShim=%v entries=%+v", sawGrub, sawShim, l1Entries)
	}
}
