# Kerr OS & Filesystem Expansion Roadmap

This document records the architectural analysis, compatibility matrix, and prioritized implementation sequence for extending **Kerr** across Unix/BSD/illumos operating systems, enterprise/HPC distributed filesystems, macOS, Windows (via WSL2 and native `GOOS=windows`), and Plan 9 / 9front (`GOOS=plan9`).

---

## 1. Architectural Invariants

Every operating system or filesystem driver in Kerr preserves four core guarantees:

1. **Zero-CGO Static Binary (`CGO_ENABLED=0`):** Cross-compilable from a single Go source tree without linking external C shared libraries.
2. **End-to-End Authenticated Streaming (`O(1)` Local Staging on Dump):** Single-pass `DumpCmd -> zstd -> ChaCha20 (PBKDF2-100k via fd:3 or wire-compatible pure-Go) -> KERR-V2 HMAC-SHA256` fanned out concurrently to 1–2 targets (`s3`, `local`/NFS/CIFS/9P, `ssh`, `ftps`/`ftp`), with self-healing multi-target baseline convergence (`L_inc -> L0 -> promote new L0`).
3. **Zero Third-Party Packages Where Base OS Provides Primitives:** On OpenBSD, FreeBSD, NetBSD, DragonFly BSD, macOS, and 9front, Kerr operates strictly using base-system utilities or standard-library Go primitives (`openssl`, `ssh`, `dump`/`restore`, `zfs`, `hammer2`, `bsdtar`, `tmutil`, `/srv/gefs.cmd`).
4. **Emergency Bare-Metal Recoverability:** Every archive remains verifiable and extractable using standard OS CLI tools (`openssl`, `zstd`, and `restore`, `xfsrestore`, `bsdtar`, or `tar`) without requiring the `kerr` binary.

---

## 2. Current Shipped Baseline (`v0.2.x`)

| Platform (`GOOS`) | Filesystems | Snapshot / Dump Mechanism | Stream Format | Crypto Provider | Target Backends |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **OpenBSD** (`openbsd`) | `ffs` (FFS1 / FFS2) | Base `/sbin/dump` + `/sbin/restore` | BSD `dump` | Base LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **FreeBSD** (`freebsd`) | `ufs` (UFS1 / UFS2) | Base `/sbin/dump` (`-L` snapshot) + `/sbin/restore` | BSD `dump` | Base OpenSSL (`-chacha20`) or LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **FreeBSD** (`freebsd`) | `zfs` (dataset root) | Base `/sbin/zfs snapshot` (`<mnt>/.zfs/snapshot/...`) | POSIX `pax` (base `bsdtar`) | Base OpenSSL (`-chacha20`) or LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **NetBSD** (`netbsd`) | `ffs` (FFSv1 / FFSv2) | Base `/sbin/dump` (`-X` `fss(4)` snapshot) + `/sbin/restore` | BSD `dump` | Base OpenSSL (`-chacha20`) or LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **NetBSD** (`netbsd`) | `zfs` (dataset root) | Base `/sbin/zfs snapshot` + `readonly=on` ephemeral clone | POSIX `pax` (base `/bin/tar` `bsdtar`) | Base OpenSSL (`-chacha20`) or LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **DragonFly BSD** (`dragonfly`) | `hammer2` (PFS mount) | Base `/sbin/hammer2 snapshot` + `/sbin/mount_hammer2 -o ro` | POSIX `pax` (base `bsdtar`) | Base LibreSSL (`-chacha`) or OpenSSL (`-chacha20`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **DragonFly BSD** (`dragonfly`) | `ufs` (UFS1) | Base `/sbin/dump` (`-B`) + `/sbin/restore` | BSD `dump` | Base LibreSSL (`-chacha`) or OpenSSL (`-chacha20`) | `s3`, `local` (Disk/NFS), `ssh`, `ftps`/`ftp` |
| **illumos** (`illumos`) | `zfs` (dataset root) | `/sbin/zfs snapshot` (`<mnt>/.zfs/snapshot/...`) | POSIX `pax` (`bsdtar` NFSv4 ACLs or `gtar`) | OpenSSL 3.x / 1.1+ (`-chacha20`) or LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS/SMB), `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `ext2`, `ext3`, `ext4` | `dump(8)` + `restore(8)` | Linux `dump` | OpenSSL (`-chacha20`) or `/opt/kerr` LibreSSL (`-chacha`) | `s3`, `local` (Disk/NFS/CIFS), `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `xfs` | `xfsdump(8)` + `xfsrestore(8)` | `xFSdump0` | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `btrfs` (subvol root) | `btrfs subvolume snapshot -r` | POSIX `pax` (GNU `tar`) | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `zfs` (dataset root) | `zfs snapshot` (`<mnt>/.zfs/snapshot/...`) | POSIX `pax` (GNU `tar`) | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |

---

## 3. Shared Cross-Platform Plumbing (Implemented in `tar_snapshot.go` & `platform_<os>.go`)

The snapshot-plus-`pax` architecture (`ScanMountChanges` -> NUL-delimited incremental file list -> `tar` stream + frozen `CatalogRoot` stat parser) powers Btrfs, OpenZFS, and HAMMER2 today and generalizes to CephFS, GPFS, APFS, and GEFS via shared abstractions:

1. **Two-Dialect `tar` Command Builder (`TarGNU` vs. `TarBSD` — Implemented):**
  - **`TarGNU` (Linux / illumos `gtar`):** Uses `--format=pax --numeric-owner --xattrs --xattrs-include=* --acls --sparse --no-recursion --null -T <list>` and `--quoting-style=literal -tf -`; treats exit code `2` (`Not found in archive`) as benign during selective multi-level chain restores.
  - **`TarBSD` (FreeBSD / NetBSD / DragonFly BSD / illumos `libarchive` `bsdtar`):** Uses `--format pax --numeric-owner --acls --xattrs --fflags --null -n -T <list> -cf -` (substituting `--mac-metadata` on `darwin`) and `--numeric-owner --same-owner -p --acls --xattrs --fflags -S -xf - -C <stageDir>`; escapes selective glob metacharacters and treats `bsdtar` exit code `1` (`Not found in archive`) as benign during selective chain restores.
2. **`Stat_t` Timestamp & BSD `chflags` Accessors (`statTimes`, `statTimespecs`, `prepareOverwriteFlags` — Implemented):**
  - `openbsd`, `freebsd`, `netbsd`, `dragonfly`, `illumos`, and `linux` expose `Stat_t` nanosecond timestamps via `statTimes` / `statTimespecs` (ready for `darwin`), plus BSD `chflags`-aware staging and cleanup hooks for `UF_IMMUTABLE`/`SF_IMMUTABLE` (`uchg`/`schg`) files across all four BSD kernels.

---

## 4. Master OS & Filesystem Feasibility Matrix

| Priority | OS (`GOOS`) | Filesystem | Snapshot Hook | Stream & Metadata Driver | Extra Host Packages | Effort |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **Done** | **OpenBSD** (`openbsd`) | **FFS1 / FFS2** (`ffs`) | Base `/sbin/dump` | Base `/sbin/dump` + `/sbin/restore` | **Zero (100% Base OS)** | Shipped |
| **Done** | **FreeBSD 14/15** (`freebsd`) | **OpenZFS** (`zfs`) & **UFS2** (`ufs`) | `zfs snapshot` (`.zfs/snapshot`) / `dump -L` (`mksnap_ffs`) | Base `bsdtar` (`TarBSD`) & base `/sbin/dump` | **Zero (100% Base OS)** | Shipped |
| **Done** | **NetBSD 9/10/11** (`netbsd`) | **FFSv1/v2** (`ffs`) & **ZFS** (`zfs`) | `dump -X` (`fss(4)` snapshot) / `zfs snapshot` + RO clone | Base `dump`/`restore` & base `/bin/tar` (`TarBSD`) | **Zero (100% Base OS)** | Shipped |
| **Done** | **DragonFly BSD** (`dragonfly`) | **HAMMER2** (`hammer2`) & **UFS1** (`ufs`) | `hammer2 snapshot` + RO PFS mount / `dump -B` | Base `bsdtar` (`TarBSD`, `--fflags`) & base `/sbin/dump` | **Zero (100% Base OS)** | Shipped |
| **Done** | **illumos** (`illumos`) | **OpenZFS** (`zfs`) | `zfs snapshot` (`.zfs/snapshot/...`) | `bsdtar` (`TarBSD`, NFSv4 ACLs) or `gtar` (`TarGNU`) | `bsdtar` or `gtar` + OpenSSL 3 | Shipped |
| **Done** | **Linux** (`linux`) | **ext2–4**, **XFS**, **Btrfs**, **OpenZFS** | `dump`, `xfsdump`, `btrfs snapshot -r`, `zfs snapshot` | `dump`, `xfsdump`, & GNU `tar` (`TarGNU`) | `dump`/`xfsdump`/`btrfs-progs`/`zfsutils-linux` | Shipped |
| **P1** | **Linux** (`linux`) | **CephFS** (`ceph`, `ceph-fuse`) | `mkdir("<mnt>/.snap/...")` + `ceph.dir.rctime` xattr prune | `TarGNU` (`--xattrs-exclude=ceph.dir.*`) | **Zero** (kernel/FUSE + base `tar`) | Very Low |
| **P1** | **Linux** (`linux`) | **Boot / Live** (`vfat`, `/boot`, `f2fs`) | Optional LVM `lvcreate -s` or opt-in live read | `TarGNU` (`--one-file-system`) | Base `tar` (+ `lvm2` if LVM) | Very Low |
| **P1** | **Linux** (`linux`) | **Bcachefs** (`bcachefs` DKMS) | `bcachefs subvolume snapshot` | `TarGNU` (`pax`, xattrs, ACLs) | `bcachefs-tools` + DKMS (6.18+) | Low |
| **P4** | **Linux HPC** (`linux`) | **GPFS / Storage Scale** (`gpfs`) | `mmcrsnapshot` (`.snapshots`) + `mmapplypolicy` scan | `TarGNU` + HSM offline stub skip | GPFS client (`mmfs`) | Low–Med |
| **P5** | **macOS** (`darwin`) | **APFS** (`apfs` Data/User vols) | `tmutil localsnapshot` + `mount_apfs -o nobrowse,ro -s` | Base `bsdtar` (`--format pax --mac-metadata`) | **Zero** (requires TCC Full Disk Access) | Med–High |
| **P6** | **Linux HPC** (`linux`) | **Lustre** (`lustre`) | Opt-in live subtree only (snapshots require MGS access) | `TarGNU` + pre-extract `lfs setstripe` pass | `lustre-client` (`lfs`) | High |
| **P7A** | **Windows via WSL2** (`linux`) | **WSL2 `ext4` / Host `ntfs`, `refs`** | Native WSL2 VHD / Host VSS + `subst` + `mount -t drvfs -o ro` | Linux `dump` (VHD) / `TarGNU` (`drvfs` data vols) | WSL2 + base Linux `openssl`/`tar` | Low–Med |
| **P7B** | **Windows Native** (`windows`) | **NTFS / ReFS** (Data vols only) | WMI `Win32_ShadowCopy` + `GLOBALROOT` symlink | `System32\tar.exe` + pure-Go ChaCha20+PBKDF2 | **Zero** (lacks NTFS SACL/DACL/ADS) | High |
| **Watch** | **OpenBSD** (`openbsd`) | **GEFS** (`gefs` kernel port) | Native GEFS snapshot + read-only mount | Base `/bin/pax` or Go `archive/tar` (`PAX`) + LibreSSL | **Zero (once merged in base)** | Low |
| **P8** | **Plan 9 / 9front** (`plan9`) | **GEFS** (`gefs`) | `/srv/gefs.cmd` (`snap`/`delsnap`) + `%snap` mount | Go `archive/tar` (`PAX`) + pure-Go ChaCha20+PBKDF2 | **Zero (100% Base 9front)** | High |

---

## 5. Prioritized Implementation Phases

### Phase 1: Linux Storage Completion (`zfs`, `ceph`, Boot/LVM, `bcachefs`)
**Goal:** Complete Linux server, cloud, and Ceph cluster coverage inside `platform_linux.go` with zero new OS build targets.

- [x] **OpenZFS (`zfs`) — Completed:**
  - Resolve dataset name from `/proc/self/mountinfo` (`leftFields`/`rightFields` device string), rejecting snapshot mounts and subdirectory bind mounts.
  - Create atomic snapshot `zfs snapshot <dataset>@kerr_<pid>_<ns>`, trigger and read `<mount>/.zfs/snapshot/kerr_<pid>_<ns>` (distinct `st_dev` via `buildSnapshotIncrementalList` without crossing child datasets or `.zfs`), and run `zfs destroy` (with busy retry + `-d` deferred fallback and stale crash-snapshot sweep) in `Cleanup`.
- [ ] **CephFS (`ceph` & `ceph-fuse`):**
  - Create atomic subdirectory or mount snapshot via `os.Mkdir("<mount>/.snap/.kerr_snap_...")` (honoring custom `snapdirname=` mount options if present) and remove via `os.Remove` in `Cleanup`—requiring **zero** Ceph admin keys or CLI packages on the client.
  - Read `ceph.dir.rctime` via `unix.Getxattr` during `ScanMountChanges` and incremental list generation to prune unmodified directory trees in `O(changed branches)` without flooding the Ceph MDS with `readdir`/`lstat` RPCs.
  - Exclude virtual Ceph xattrs (`--xattrs-exclude=ceph.dir.*`, `--xattrs-exclude=ceph.quota.*`) so restores to staging directories succeed cleanly.
- [ ] **Boot / EFI (`vfat`, `/boot`) & LVM-Backed Live Mounts:**
  - Support opt-in live `TarGNU` (`--one-file-system`) for small non-snapshotting partitions such as `/boot/efi` (`vfat`), plus automatic read-only LVM snapshot creation (`lvcreate -s -r`) when the source block device is an LVM logical volume with free VG extents.
- [ ] **Bcachefs (`bcachefs`):**
  - Detect externally maintained DKMS `bcachefs` mounts (Linux 6.18+ moved Bcachefs out-of-tree to DKMS) and snapshot subvolumes via `bcachefs subvolume snapshot` when `bcachefs-tools` is installed.

---

### Phase 2: FreeBSD (`GOOS=freebsd` — OpenZFS + UFS2) — Completed
**Goal:** Deliver a 100% base-system, zero-package BSD port matching OpenBSD's operational simplicity.

- [x] **Base OS Capabilities (FreeBSD 14.x & 15.x) — Completed:**
  - Base `/usr/bin/openssl` (OpenSSL 3.x supporting `-chacha20 -pbkdf2 -iter 100000 -pass fd:3`, plus optional LibreSSL `-chacha` override), base `/usr/bin/ssh`, `/etc/dumpdates`, `unix.Getfsstat` kernel mount table discovery, `EMLINK` `O_NOFOLLOW` symlink keyfile protection, `TIOCGETA`/`TIOCSETA` raw terminal ioctls, and `statTimes` timestamp accessors.
- [x] **Filesystem Drivers (`platform_freebsd.go` + `tar_snapshot.go`) — Completed:**
  - **OpenZFS (`zfs`):** Shares `.zfs/snapshot` lifecycle with base `/usr/bin/bsdtar` (`TarBSD` `pax` dialect preserving NFSv4/POSIX.1e ACLs via `--acls`, user extended attributes via `--xattrs`, sparse holes via `-S`, and BSD file flags via `--fflags` with `chflags`-safe staged commit/cleanup), while rejecting `nullfs` bind mounts and `@` snapshot mounts.
  - **UFS2 (`ufs`):** Uses base `/sbin/dump` (enabling `-L` live `mksnap_ffs(8)` snapshots on non-SU+J read-write mounts and automatically falling back on `MNT_SUJ` journaled soft-updates mounts) and `/sbin/restore`, while excluding root `.snap` from incremental change scans.

---

### Phase 3: NetBSD, DragonFly BSD, & illumos — Completed
**Goal:** Extend the `TarBSD` and `statTimes` abstractions across the remaining BSD and Solaris-derived platforms.

- [x] **NetBSD (`GOOS=netbsd` — `ffs` & `zfs`) — Completed:**
  - Base `/usr/bin/openssl` (`-chacha20`) + optional LibreSSL/pkgsrc override, `EFTYPE` `O_NOFOLLOW` symlink keyfile guard, `/sbin/mount` + `/etc/fstab` `NAME=` wedge resolution, and `null`/`tmpfs` mount rejection.
  - **FFSv1 / FFSv2 (`ffs`):** Base `/sbin/dump -X` (`fss(4)` kernel filesystem snapshot when `/dev/fss*` is present) + `/sbin/restore` using `/etc/dumpdates`.
  - **ZFS (`zfs`):** Base `/sbin/zfs snapshot` + ephemeral `readonly=on` clone mounted under `/var/db/kerr/.kerr_snaps/` + base `/bin/tar` (`bsdtar` `TarBSD`), avoiding NetBSD `zfs_ctldir` `.zfs/snapshot` unmount bugs so pools unmount/destroy cleanly, with dead-PID clone/snapshot sweep on startup.
- [x] **DragonFly BSD (`GOOS=dragonfly` — `hammer2` & `ufs`) — Completed:**
  - Base LibreSSL (`/usr/bin/openssl`, `-chacha`), `unix.Getfsstat` mount table discovery, `EMLINK` `O_NOFOLLOW` symlink keyfile guard, and `null` + read-only snapshot PFS mount guards.
  - **HAMMER2 (`hammer2`):** Atomic `/sbin/hammer2 snapshot` + `/sbin/mount_hammer2 -o ro` under `/var/db/kerr/.kerr_snaps/` + base `/usr/bin/bsdtar` (`--fflags` preserving `uchg`/`schg`/`nounlink`), with automatic `pfs-delete` teardown and dead-PID sweep.
  - **UFS1 (`ufs`):** Base `/sbin/dump -B` + `/sbin/restore`.
- [x] **illumos (`GOOS=illumos` — OpenIndiana, OmniOS, SmartOS `zfs`) — Completed:**
  - Pure-Go `/etc/mnttab` parser preserving space-containing ZFS dataset names, `lofs`/`tmpfs` guards, `TCGETS`/`TCSETS` raw terminal ioctls, and automatic OpenSSL 3.x / 1.1+ discovery (`/usr/openssl/3/bin/openssl`, `/opt/ooce/bin/openssl`, `/opt/local/bin/openssl`, `/opt/kerr/bin/openssl`) skipping legacy OpenSSL 1.0.2.
  - **OpenZFS (`zfs`):** Atomic `/sbin/zfs snapshot` (`.zfs/snapshot/...`) + `bsdtar` (`TarBSD`, preserving ZFS NFSv4 ACLs, xattrs, and sparse holes) with automatic fallback to GNU `gtar` (`TarGNU`).

---

### Phase 4: Enterprise HPC — GPFS / IBM Storage Scale (`gpfs`)
**Goal:** Provide high-throughput project/home fileset backups on IBM Storage Scale clusters without triggering HSM tape storms or VFS metadata bottlenecks.

- **Snapshot Lifecycle:** Invoke `/usr/lpp/mmfs/bin/mmcrsnapshot <fs> <snap> [-j <fileset>]` (surfacing read-only trees under `.snapshots/<snap>`) and `mmdelsnapshot` during `Cleanup`.
- **Parallel Inode Scan (`mmapplypolicy`):** When `mmapplypolicy` is available, generate a temporary `LIST` policy filtering `MODIFICATION_TIME` / `CHANGE_TIME > refTime` and run `mmapplypolicy <snapDir> -P <policy> -I defer` to emit `\0`-delimited relative paths directly for `tar --null -T`, bypassing single-threaded POSIX VFS walks.
- **HSM / ILM Offline Stub Protection:** Skip migrated/offline HSM stub files (`MISC_ATTRIBUTES LIKE '%M%'` in policy rules, or `st.Blocks == 0 && st.Size > 0` during VFS fallback) by default so backups never trigger unintentional petabyte recalls from tape/cloud tiers.
- **ACL Scope:** Preserve POSIX ACLs and GPFS xattrs natively via GNU `tar`; optionally capture `/usr/lpp/mmfs/bin/mmgetacl` sidecar records if pure NFSv4 ACL restoration (`mmputacl`) is required.

---

### Phase 5: macOS (`GOOS=darwin` — Apple Silicon & Intel APFS)
**Goal:** Support macOS workstation and server data backups with zero Homebrew dependencies and OpenBSD LibreSSL stream compatibility.

- **Crypto & Terminal Compatibility:**
  - Base `/usr/bin/openssl` on macOS is **LibreSSL**, supporting `-chacha -pbkdf2 -iter 100000 -pass fd:3` out of the box (producing archives wire-compatible with OpenBSD and DragonFly BSD) while also allowing optional Homebrew OpenSSL (`-chacha20`) overrides.
  - `/dev/tty`, `TIOCGETA`/`TIOCSETA`, `flock(2)`, and `0400` keyfiles work natively.
- **APFS Volume Group & Snapshot Architecture (`platform_darwin.go`):**
  - **Sealed System Root Exclusion:** Reject `/` (the cryptographically signed, read-only macOS System volume) and target `/System/Volumes/Data`, `/Users`, or external `/Volumes/*` APFS mounts directly to avoid firmlink cycles.
  - **Snapshot Mount:** Create an atomic snapshot via `/usr/bin/tmutil localsnapshot`, mount it hidden from Finder/Spotlight via `/sbin/mount_apfs -o nobrowse,ro -s <snap_name> <mount> /var/db/kerr/snaps/<slug>`, stream via base `/usr/bin/bsdtar --format pax --mac-metadata --numeric-owner` (preserving xattrs, ACLs, BSD `chflags`, and resource forks), and unmount + `tmutil deletelocalsnapshots` on cleanup.
  - **Operational Requirement:** Document macOS TCC **Full Disk Access** setup for `/usr/local/sbin/kerr` when invoked via `launchd` or `cron`.

---

### Phase 6: Specialized HPC — Lustre (`lustre` Opt-In Subtree Tier)
**Goal:** Offer guarded, explicit subtree backups for Lustre directories where full MGS snapshot control is unavailable.

- **Architectural Constraints Documented Upfront:**
  - Lustre lacks client-side snapshots (`lctl snapshot_create` and `snapshot_mount` must run on the MGS and mount a separate target across cluster write barriers).
  - POSIX `lstat` walks incur MDT + OST glimpse RPC overhead, while `lfs changelog` requires stateful MDT user registration (`changelog_register`) that leaks MDT space if abandoned.
  - Standard `tar -xf` creates files before setting `lustre.lov` xattrs, losing custom OST stripe geometry unless target files are pre-created with `O_LOV_DELAY_CREATE` / `lfs setstripe`.
- **Scoped Implementation:** Provide an opt-in live-subtree driver for bounded Lustre project directories, recording `lfs getstripe` layout metadata in `CatalogEntry` so staged restores can optionally pre-apply `lfs setstripe` directory/file templates before extracting data.

---

### Phase 7: Windows Support (`WSL2` First, Native `GOOS=windows` Last)

#### Phase 7A: Windows via WSL2 (`GOOS=linux` — Recommended Windows Path)
Running Kerr's standard Linux binary inside **WSL2** avoids rewriting `fd:3` pipes, `flock`, `0400` keyfiles, or the raw-mode TUI, splitting Windows coverage into two clean tiers:

1. **WSL2 Linux Disks & `wsl --mount` Block Devices (Supported Today):**
  - Native WSL2 `ext4`/`btrfs` virtual disks and unmounted secondary physical disks/VHDs attached via `wsl.exe --mount` work immediately with Kerr's existing Linux drivers.
2. **Windows Host NTFS / ReFS Data Volumes via Elevated `drvfs` + VSS Bridge:**
  - Because WSL2 `mount -t drvfs` (`plan9` / `virtiofs`) cannot mount raw `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` paths directly—and direct `GLOBALROOT` symlinks fail `readlink` across 9P—Kerr on WSL2 can invoke `powershell.exe` from an **elevated** WSL2 session to create a `ClientAccessible` VSS shadow copy, map it to an ephemeral drive letter (`diskshadow expose` on Windows Server, or `mklink /D` + `subst` on Windows 10/11), mount `mount -t drvfs -o ro <letter>: /var/db/kerr/snaps/...`, and stream via GNU `tar` (`VirtioFS` recommended in `.wslconfig` for faster metadata scans).
  - **Scope Boundary:** Intended strictly for **Windows user/application data volumes** (`D:\Data`, project/database dumps). `drvfs` synthesizes POSIX permissions rather than preserving native NTFS SACLs/DACLs, Alternate Data Streams (ADS), or reparse points, and cannot perform bare-metal `C:\Windows` OS recovery.

#### Phase 7B: Native Windows Binary (`GOOS=windows` — Deferred)
Only pursue a standalone native `kerr.exe` if deployment environments forbid WSL2 entirely. A native port requires five invasive subsystem replacements while still inheriting `bsdtar`'s NTFS system-state limitations:

1. **In-Process OpenSSL-Compatible Crypto (`crypto.go`):** Windows `os/exec` rejects `ExtraFiles` (`fd:3`), and Windows ships no base `openssl.exe`. Requires an internal pure-Go `"Salted__"` + `PBKDF2-HMAC-SHA256` (100k iter) + `golang.org/x/crypto/chacha20` stream implementation wire-compatible with `openssl enc -chacha20` for emergency Linux recovery.
2. **File Locking & Keyfile ACL Enforcement (`config.go`, `crypto.go`):** Replace `unix.Flock` with Win32 `LockFileEx` and replace `mode & 0077` checks with Win32 NTFS DACL verification (`GetNamedSecurityInfo`) restricting keyfiles to `SYSTEM` / `Administrators`.
3. **VSS Snapshot Orchestration (`platform_windows.go`):** Create/delete WMI `Win32_ShadowCopy` snapshots (`ClientAccessible`), surface via temporary `GLOBALROOT` directory junctions, and stream with `C:\Windows\System32\tar.exe` (`--format pax`).
4. **Windows Console / ConPTY TUI (`tui_windows.go`):** Replace `/dev/tty` `termios` and `SIGWINCH` with `CONIN$`/`CONOUT$`, `SetConsoleMode` (`ENABLE_VIRTUAL_TERMINAL_PROCESSING`), and console buffer resize events.
5. **Mandatory File-Lock Handling (`engine.go`):** Handle `ERROR_SHARING_VIOLATION` during `commitNode` when overwriting open files on live NTFS volumes, and document that native Windows backups cover **data volumes only** (no NTFS SACLs/DACLs, ADS, EFS, or bootable `C:\Windows` system state).

---

### Phase 8: Plan 9 / 9front (`GOOS=plan9` — `gefs`) & OpenBSD `gefs`

GEFS (Good Enough File System, Ori Bernstein's copy-on-write Bε-tree filesystem with lightweight deadlist snapshots) presents two distinct integration tracks:

#### Track A: OpenBSD Kernel Port (`GOOS=openbsd` — Watch Item, Low Effort)
- **Status:** An experimental preview of GEFS for the OpenBSD kernel (`sys/gefs`) was posted to `openbsd-tech` in late 2026 and is not yet merged into base OpenBSD.
- **Integration Path:** Once `gefs` stabilizes in base OpenBSD, `platform_openbsd.go` can add `gefs` snapshot support with minimal effort—reusing OpenBSD's existing `flock(2)`, `0400` keyfiles, `TIOCGETA`/`TIOCSETA` TUI, and base LibreSSL (`-chacha`), paired with OpenBSD base `/bin/pax` or Go's in-process `archive/tar` (`FormatPAX`) so OpenBSD retains its strict **zero third-party packages** guarantee.

#### Track B: Native 9front Port (`GOOS=plan9` — `gefs(4)` / `gefs(8)`, High Effort)
Go cross-compiles static `plan9/amd64` binaries natively (`CGO_ENABLED=0`), and 9front's `gefs` snapshot semantics map cleanly onto Kerr's zero-staging architecture, provided four non-POSIX platform differences are bridged:

1. **Snapshot & Permissive Namespace Mount (`platform_plan9.go`):**
  - Issue `snap -m <base> kerr_<pid>_<ns>` to `/srv/gefs.cmd` to take an instantaneous CoW Bε-tree snapshot, mount `/srv/gefs` into Kerr's private per-process namespace via `syscall.Mount` using the `%kerr_<pid>_<ns>` permissive attach specifier (granting `adm`-group backup reads and `wstat` attribute commits across all user trees without permission failures), and issue `delsnap kerr_<pid>_<ns>` on cleanup.
2. **POSIX Syscall Decoupling (Shared with Phase 7B):**
  - Abstract `golang.org/x/sys/unix` calls across shared files behind thin `sys_unix.go` / `sys_plan9.go` adapters: use Plan 9 `DMEXCL` exclusive-open lockfiles in place of `flock(2)`, inspect `syscall.Dir` (`golang.org/x/sys/plan9`) for mtime/qid incremental scans (`ScanMountChanges`), and omit POSIX symlink/`O_NOFOLLOW`/`Setsid` assumptions.
3. **In-Process OpenSSL-Compatible Crypto & `PAX` Tar Streaming:**
  - Because 9front ships `libsec`/`factotum(4)` rather than OpenSSL/LibreSSL and base `/bin/tar` lacks `--format pax` and `--null -T`, Kerr on `plan9` will stream `/n/kerr_snap` through Go's standard library `archive/tar` (`FormatPAX`, recording Plan 9 UTF-8 `uid`/`gid`/`muid` owner strings and `DMAPPEND`/`DMEXCL`/`DMTMP` mode bits in `PAX` headers) directly into Phase 7B's pure-Go `"Salted__"` + `PBKDF2-HMAC-SHA256` (100k iter) + `golang.org/x/crypto/chacha20` cipher—requiring **zero external packages on 9front** while remaining 100% extractable on any BSD or Linux rescue host via `openssl enc -chacha20`, `zstd -d`, and `tar -xf -`.
4. **Target Backends & Console Scope:**
  - Pure-Go `s3` (using `/sys/lib/tls/ca.pem`), `local` (covering both local disks and remote 9P file servers mounted in the namespace), and `ftps`/`ftp` work natively. `SSHStore` adapts to 9front `/bin/ssh` + `factotum(4)` (`-u user`) when `GOOS=plan9`.
  - Headless CLI modes (`-d`, `-r`, `-q`, `-J`, `-P`, `-S`) run directly in `rc` under `rio`, while interactive ANSI TUI (`-u`) runs inside 9front's `vt(1)` VT100 emulator via `/dev/consctl` (`rawon`).
