# Kerr OS & Filesystem Expansion Roadmap

This document records the architectural analysis, compatibility matrix, prioritized implementation sequence, and explicit non-goals for extending **Kerr** across Unix/BSD/illumos/Solaris/AIX operating systems, enterprise/AI/HPC distributed filesystems, macOS, Windows (via WSL2 and native `GOOS=windows`), and Plan 9 / 9front (`GOOS=plan9`).

---

## 1. Architectural Invariants

Every operating system or filesystem driver in Kerr preserves four core guarantees:

1. **Zero-CGO Static Binary (`CGO_ENABLED=0`):** Cross-compilable from a single Go source tree using the upstream Go compiler without linking external C shared libraries.
2. **End-to-End Authenticated Streaming (`O(1)` Local Staging on Dump):** Single-pass `DumpCmd -> zstd -> ChaCha20 (PBKDF2-100k via fd:3 or wire-compatible pure-Go) -> KERR-V2 HMAC-SHA256` fanned out concurrently to 1–2 targets (`s3`, `local`/NFS/CIFS/9P, `ssh`, `ftps`/`ftp`), with self-healing multi-target baseline convergence (`L_inc -> L0 -> promote new L0`).
3. **Zero Third-Party Packages Where Base OS Provides Primitives:** On OpenBSD, FreeBSD, NetBSD, DragonFly BSD, Oracle Solaris 11.4, macOS, and 9front, Kerr operates strictly using base-system utilities or standard-library Go primitives (`openssl`, `ssh`, `dump`/`restore`, `zfs`, `hammer2`, `bsdtar`, `tmutil`, `gefs` `adm/ctl`, and Go `archive/tar`).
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
| **Linux** (`linux`) | `vfat` (EFI / FAT32 root) | Built-in `PAX` walk + FAT 2s boundary guard | POSIX `pax` (built-in Go `archive/tar`) | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `nilfs2` (FS root) | `mkcp -s` + RO `cp=<cno>` mount + `chcp cp` demote | POSIX `pax` (GNU `tar`) | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |
| **Linux** (`linux`) | `ceph`, `fuse.ceph-fuse` | VFS `mkdir(.snap/kerr_...)` + `ceph.dir.rctime` prune | POSIX `pax` (GNU `tar`) | OpenSSL or LibreSSL | `s3`, `local`, `ssh`, `ftps`/`ftp` |
| **Plan 9 / 9front** (`plan9`) | `gefs` (branch mount) | `gefs` `adm/ctl` (`sync` + `snap`) + RO `%snap` mount | POSIX `pax` (built-in Go `archive/tar`) | Built-in `GoChaCha20` (`-chacha20`, OpenSSL wire-compatible) | `s3`, `local` (Disk/9P/GEFS), `ssh` (`factotum`), `ftps`/`ftp` |

---

## 3. Shared Cross-Platform Plumbing (`tar_snapshot.go`, `pax_archive.go`, `chacha_stream.go`, `posix_sys.go`, & `platform_<os>.go`)

The snapshot-plus-`pax` architecture powers Btrfs, OpenZFS, HAMMER2, Linux EFI `vfat`, NILFS2, CephFS, and Plan 9 GEFS today, and generalizes to Bcachefs, Solaris ZFS, AIX JFS2, GPFS, WEKA, Enterprise NAS `.snapshot` trees, APFS, OpenBSD GEFS, and Windows via five shared abstractions:

1. **Two-Dialect External `tar` Command Builder (`TarGNU` vs. `TarBSD` — Implemented in `tar_snapshot.go`):**
  - **`TarGNU` (Linux / illumos / Solaris / AIX `gtar`):** Uses `--format=pax --numeric-owner --xattrs --xattrs-include=* --xattrs-exclude=ceph.* --acls --sparse --no-recursion --null -T <list>` and `--quoting-style=literal -tf -`; treats exit code `2` (`Not found in archive`) as benign during selective multi-level chain restores.
  - **`TarBSD` (FreeBSD / NetBSD / DragonFly BSD / illumos / Solaris `libarchive` `bsdtar`):** Uses `--format pax --numeric-owner --acls --xattrs --fflags --null -n -T <list> -cf -` (substituting `--mac-metadata` on `darwin`) and `--numeric-owner --same-owner -p --acls --xattrs --fflags -S -xf - -C <stageDir>`; escapes selective glob metacharacters and treats `bsdtar` exit code `1` (`Not found in archive`) as benign during selective chain restores.
2. **Built-In Pure-Go `PAX` Streamer & Staged Extractor (`pax_archive.go` — Implemented):**
  - `StreamPAXSnapshot` and `ExtractPAXToStage` emit and extract standard `archive/tar` `FormatPAX` archives in-process with zero external archiver binary. Used on 9front `gefs` (round-tripping `KERR.plan9.*` `mode`, `uid`, `gid`, `muid`, and `0400`/`DMAPPEND`/`DMEXCL` attributes via `Wstat`), OpenBSD cross-OS PAX restores, and Linux `vfat` EFI System Partitions (avoiding FAT32 `chown`/`chmod`/xattr `EPERM` failures during staged extraction while remaining extractable by standard GNU `tar` or `bsdtar` on rescue hosts).
3. **Built-In OpenSSL-Wire-Compatible `ChaCha20` Stream Engine (`chacha_stream.go` — Implemented):**
  - Pure-Go RFC 7539 quarter-round `EVP_chacha20` (`Salted__` + 8-byte CSPRNG salt + `PBKDF2-HMAC-SHA256` 100,000 iterations -> 32-byte key + 16-byte IV with 64-bit little-endian `iv[0:8]` counter wrap semantics), 100% bidirectional wire-compatible with `openssl enc -chacha20 -pbkdf2 -iter 100000 -salt` with zero external C or `x/crypto` dependencies.
4. **POSIX vs. Non-POSIX Syscall & Terminal Decoupling (`posix_sys.go`, `platform_plan9.go`, & `tui.go` — Implemented):**
  - `openbsd`, `freebsd`, `netbsd`, `dragonfly`, `illumos`, and `linux` share `posix_sys.go` (`unix.Flock`, `Fsync`, `Stat_t` nanosecond timestamps via `statTimes` / `statTimespecs`, BSD `chflags` `uchg`/`schg` staging hooks, `O_NOFOLLOW` symlink guards, `/dev/tty` `termios` ioctls, and `SIGWINCH`), while `platform_plan9.go` implements `DMEXCL` lockfiles, `syscall.Dir`/`Wstat`, `/proc/<pid>/ns` mount discovery, and `/dev/cons` + `/dev/consctl` (`rawon`) paired with a stateful buffered ANSI/CSI/SS3/UTF-8 console reader (`50ms` `ESC` disambiguation timer) in `tui.go`.
5. **Commercial Unix File-Locking Adapter (`flock(2)` vs. `fcntl(F_SETLK)` — Planned for Phase 4):**
  - `golang.org/x/sys/unix` exposes `unix.Flock` on Linux, BSDs, illumos, and macOS, whereas `GOOS=solaris` and `GOOS=aix` expose POSIX `unix.FcntlFlock` (`F_SETLK` / `F_WRLCK`). Adding a small `FcntlFlock` helper alongside `posix_sys.go` unlocks both commercial Unix targets cleanly.

---

## 4. Master OS & Filesystem Feasibility Matrix

| Priority | OS (`GOOS`) | Filesystem | Snapshot Hook | Stream & Metadata Driver | Extra Host Packages | Effort |
| :---: | :--- | :--- | :--- | :--- | :--- | :---: |
| **Done** | **OpenBSD** (`openbsd`) | **FFS1 / FFS2** (`ffs`) | Base `/sbin/dump` | Base `/sbin/dump` + `/sbin/restore` | **Zero (100% Base OS)** | Shipped |
| **Done** | **FreeBSD 14/15** (`freebsd`) | **OpenZFS** (`zfs`) & **UFS2** (`ufs`) | `zfs snapshot` (`.zfs/snapshot`) / `dump -L` (`mksnap_ffs`) | Base `bsdtar` (`TarBSD`) & base `/sbin/dump` | **Zero (100% Base OS)** | Shipped |
| **Done** | **NetBSD 9/10/11** (`netbsd`) | **FFSv1/v2** (`ffs`) & **ZFS** (`zfs`) | `dump -X` (`fss(4)` snapshot) / `zfs snapshot` + RO clone | Base `dump`/`restore` & base `/bin/tar` (`TarBSD`) | **Zero (100% Base OS)** | Shipped |
| **Done** | **DragonFly BSD** (`dragonfly`) | **HAMMER2** (`hammer2`) & **UFS1** (`ufs`) | `hammer2 snapshot` + RO PFS mount / `dump -B` | Base `bsdtar` (`TarBSD`, `--fflags`) & base `/sbin/dump` | **Zero (100% Base OS)** | Shipped |
| **Done** | **illumos** (`illumos`) | **OpenZFS** (`zfs`) | `zfs snapshot` (`.zfs/snapshot/...`) | `bsdtar` (`TarBSD`, NFSv4 ACLs) or `gtar` (`TarGNU`) | `bsdtar` or `gtar` + OpenSSL 3 | Shipped |
| **Done** | **Linux** (`linux`) | **ext2–4**, **XFS**, **Btrfs**, **OpenZFS**, **vfat**, **NILFS2**, **CephFS** | `dump`, `xfsdump`, `btrfs snapshot -r`, `zfs snapshot`, live EFI `PAX`, `mkcp -s`, VFS `.snap` | `dump`, `xfsdump`, GNU `tar` (`TarGNU`), & built-in `PAX` | `dump`/`xfsdump`/`btrfs-progs`/`zfsutils-linux`/`nilfs-tools` (`vfat`/`ceph`: **Zero**) | Shipped |
| **Done** | **Plan 9 / 9front** (`plan9`) | **GEFS** (`gefs`) | `adm/ctl` (`sync` + `snap`) + `%snap` RO mount | Built-in Go `archive/tar` (`PAX`) + `GoChaCha20` | **Zero (100% Base 9front)** | Shipped |
| **P1** | **Linux** (`linux`) | **Bcachefs** (`bcachefs`) | `bcachefs subvolume snapshot` | `TarGNU` (`pax`, xattrs, ACLs, sparse) | `bcachefs-tools` | Low |
| **Investigate** | **Linux** (`linux`) | **LVM2 Block Snapshots** (`dm-snapshot`, `dm-thin`, `f2fs`) | `lvcreate -s` (+ `-K` for thin LVs) vs. filesystem layer | `dump`/`xfsdump` vs. `TarGNU` (`PAX`) — requires chain/VG study | `lvm2` + `tar` | Med |
| **P4** | **Oracle Solaris 11.4** (`solaris`) | **ZFS** (`zfs`) | `/sbin/zfs snapshot` (`.zfs/snapshot/...`) | `bsdtar` (`TarBSD`) or `/usr/gnu/bin/tar` (`TarGNU`) | **Zero (Solaris 11.4 SRU 78+)** | Very Low |
| **P4** | **IBM AIX 7.2 / 7.3** (`aix`) | **JFS2** (`jfs2` `isnapshot=yes`) | `/usr/sbin/snapshot -o snapfrom=...` (`.snapshot/...`) | GNU `tar` (`TarGNU`) + OpenSSL (`-chacha20`) | AIX Toolbox `tar` + `openssl` | Low–Med |
| **P5** | **Linux HPC** (`linux`) | **GPFS / Storage Scale** (`gpfs`) | `mmcrsnapshot` (`.snapshots`) + `mmapplypolicy` scan | `TarGNU` + HSM offline stub skip | GPFS client (`mmfs`) | Low–Med |
| **P5** | **Linux AI / HPC** (`linux`) | **WEKA** (`wekafs`) | `weka fs snapshot add` (`.snapshots`) + DiffList API | `TarGNU` (`pax`, xattrs, ACLs, sparse) | WEKA client + GNU `tar` | Low |
| **P5** | **Cross-Platform NAS** (`nfs`/`nfs4`) | **Enterprise NAS `.snapshot`** (ONTAP, FSx, VAST, PowerScale) | Read pre-existing or API-created `.snapshot/<name>` | `TarGNU` or `TarBSD` (`--one-file-system` / snap root) | **Zero** (base `tar` / `bsdtar`) | Low |
| **P6** | **macOS** (`darwin`) | **APFS** (`apfs` Data/User vols) | `tmutil localsnapshot` + `mount_apfs -o nobrowse,ro -s` | Base `bsdtar` (`--format pax --mac-metadata`) | **Zero** (requires TCC Full Disk Access) | Med–High |
| **P7** | **Linux HPC** (`linux`) | **Lustre** (`lustre`) & **BeeGFS** (`beegfs`) | Opt-in live subtree only (no client-side snapshots) | `TarGNU` (+ pre-extract `lfs setstripe` on Lustre) | `lustre-client` / `beegfs-client` | High / Low |
| **P8A** | **Windows via WSL2** (`linux`) | **WSL2 `ext4` / Host `ntfs`, `refs`** | Native WSL2 VHD / Host VSS + `subst` + `mount -t drvfs -o ro` | Linux `dump` (VHD) / `TarGNU` (`drvfs` data vols) | WSL2 + base Linux `openssl`/`tar` | Low–Med |
| **P8B** | **Windows Native** (`windows`) | **NTFS / ReFS** (Data vols only) | WMI `Win32_ShadowCopy` + `GLOBALROOT` symlink | `System32\tar.exe` (or `pax_archive.go`) + `GoChaCha20` | **Zero** (lacks NTFS SACL/DACL/ADS) | Med |
| **Watch** | **OpenBSD** (`openbsd`) | **GEFS** (`gefs` kernel port) | Native GEFS snapshot + read-only mount | Base `/bin/pax` or `pax_archive.go` (`PAX`) + LibreSSL | **Zero (once merged in base)** | Low |

---

## 5. Prioritized Implementation Phases

### Phase 1: Linux Storage Completion (`zfs`, `vfat`, `nilfs2`, `ceph`, `bcachefs`, & Future LVM2 Investigation)
**Goal:** Complete Linux server, workstation/EFI, cloud, CoW, log-structured, and Ceph cluster coverage inside `platform_linux.go` with zero new OS build targets.

- [x] **OpenZFS (`zfs`) — Completed:**
  - Resolve dataset name from `/proc/self/mountinfo` (`leftFields`/`rightFields` device string), rejecting snapshot mounts and subdirectory bind mounts.
  - Create atomic snapshot `zfs snapshot <dataset>@kerr_<pid>_<ns>`, trigger and read `<mount>/.zfs/snapshot/kerr_<pid>_<ns>` (distinct `st_dev` via `buildSnapshotIncrementalList` without crossing child datasets or `.zfs`), and run `zfs destroy` (with busy retry + `-d` deferred fallback and stale crash-snapshot sweep) in `Cleanup`.
- [x] **EFI System Partition (`vfat`) — Completed:**
  - Validate `vfat` filesystem roots (rejecting subdirectory bind mounts), stream `L0..L9` full and incremental backups in-process via `StreamPAXSnapshot` (`linux-vfat-pax`, recording baselines in `/var/lib/dumpdates` and guarding FAT32 2-second write-timestamp granularity across odd-second boundaries), advertise `StreamPAX` for cross-OS peer recovery, and extract onto `MSDOS_SUPER_MAGIC` staging directories in-process via `ExtractPAXToStage` so FAT32 restores never fail on POSIX `chown`/`chmod`/xattr operations.
- [x] **NILFS2 (`nilfs2`) — Completed:**
  - Validate live read-write `nilfs2` filesystem roots (rejecting `cp=<cno>` snapshot mounts, subdirectory bind mounts, and read-only mounts), promote an instantaneous log checkpoint to a protected snapshot via `mkcp -s <dev>`, resolve the newly created snapshot `CNO` via `lscp -s <dev>`, record a `0600` crash-recovery lease (`nilfs2_<pid>_<ns>_<cno>.lease`), mount read-only (`mount -t nilfs2 -r -o cp=<cno>`) under `/var/db/kerr/.kerr_snaps/`, stream via `TarGNU` (`linux-nilfs2-tar`), and unmount + demote the snapshot back to a plain checkpoint via `chcp cp` (including the `nilfs-utils` 2.2.12–2.2.14 single-mount device-arg fallback and dead-PID sweep) on cleanup.
- [x] **CephFS (`ceph` & `fuse.ceph-fuse`) — Completed:**
  - Flush client buffers via `syncfs(2)` and create atomic VFS snapshots via `mkdir("<mount>/<snapdirname>/kerr_<pid>_<ns>")` (honoring custom `snapdirname=` mount options, qualifying multiple `fuse.ceph-fuse` mounts by `[mountpoint]` in `/var/lib/dumpdates`, preserving inherited `_<name>_<ino>` ancestor snapshots, and sweeping dead-PID `kerr_*` snapshots) and remove via `rmdir(2)` in `Cleanup`—requiring **zero** Ceph admin keys or Ceph CLI packages on the client.
  - Read `ceph.dir.rctime` via `unix.Getxattr` (with a 2s MDS skew guard on Linux 6.2+ kernel clients and `ceph-fuse`) during `ScanMountChanges` and incremental list generation to prune unmodified directory trees in `O(changed branches)` without flooding the Ceph MDS with `readdir`/`lstat` RPCs.
  - Exclude virtual Ceph xattrs (`--xattrs-exclude=ceph.*`) and strip xattr/ACL tar flags automatically when staging onto filesystems without xattr support.
- [ ] **Bcachefs (`bcachefs`):**
  - Detect DKMS `bcachefs` mounts (Linux 6.18+ moved Bcachefs out-of-tree to DKMS) and snapshot subvolumes via `bcachefs subvolume snapshot` when `bcachefs-tools` is installed.
- [ ] **LVM2 Block Snapshot Layer vs. Filesystem Layer (Future Investigation & Testing):**
  - **Scope & Risk Note:** Currently Kerr operates purely at the filesystem layer on Linux (`dump`, `xfsdump`, `btrfs snapshot`, `zfs snapshot`, `nilfs2` checkpoint snapshot, `cephfs` `.snap`, and `vfat` `PAX`), resolving `/dev/mapper/<vg>-<lv>` -> `/dev/dm-<N>` and filesystem UUIDs for `dumpdates` / `xfsdump` inventory tracking without invoking `lvcreate`. Introducing an optional LVM2 block-snapshot layer (`dm-snapshot` thick LVs and `dm-thin` thin-pool LVs) warrants dedicated investigation and isolated Vagrant testing across four design boundaries before adoption:
    1. **Layer Precedence:** Native CoW/snapshot filesystems (`btrfs`, `zfs`, `nilfs2`) sitting on LVM must always remain at the filesystem snapshot layer so mounting an LVM block snapshot never exposes duplicate `fsid` superblocks to the kernel; only non-CoW filesystems (`ext2/3/4`, `xfs`, `f2fs`) are candidates for `lvcreate -s` (`freeze_bdev()` journal quiesce).
    2. **Thick-VG Free Extents vs. `dm-thin`:** Default Ubuntu/Debian guided LVM installations typically allocate ~100% of the VG to `root` + `swap` (leaving only a few megabytes of `VFree`), where a small thick CoW store will invalidate (`EIO`) under heavy write load during a large dump, whereas `dm-thin` (`lvcreate -s` + `lvchange -ay -K -pr`) requires zero free VG extents. Policy thresholds (`auto` fallback vs. `required` vs. `off`) need careful benchmarking.
    3. **Stream Format Continuity & `xfsdump` UUID Semantics:** Streaming an LVM snapshot via `TarGNU` (`PAX`) unlocks cross-OS restores and avoids `xfsdump` duplicate-UUID inventory conflicts (`-o ro,norecovery,nouuid`), but cannot mix incremental levels mid-chain with live `linux-ext-dump` / `linux-xfsdump` fallback without auto-promoting to `L0`. Conversely, running native `dump(8)` against a read-only `ext4` LVM snapshot requires synthetic `dumpdates` mapping so ephemeral snapshot LV names never leak into `/var/lib/dumpdates`.
    4. **Crash Cleanup & Stale LV Reaping:** Dead-PID `kerr_snap_<pid>_*` unmount + `lvremove -f` recovery must be validated under forced `SIGKILL` and udev/device-mapper lock contention.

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

### Phase 4: Commercial Unix — Oracle Solaris 11.4 (`GOOS=solaris`) & IBM AIX (`GOOS=aix`)
**Goal:** Cover the remaining upstream `CGO_ENABLED=0` commercial Unix platforms (`solaris/amd64` and `aix/ppc64`).

- [ ] **Oracle Solaris 11.4 (`GOOS=solaris` — `zfs`):**
  - Because Go's `//go:build illumos` tag excludes `GOOS=solaris` and `golang.org/x/sys/unix` omits `unix.Flock` on Solaris, add a `unix.FcntlFlock` (`F_SETLK`) lock helper alongside `posix_sys.go` and share `platform_illumos.go`'s `/etc/mnttab` + ZFS `.zfs/snapshot` + `bsdtar`/`gtar` pipeline (`//go:build illumos || solaris`). Oracle Solaris 11.4 SRU 78+ ships OpenSSL 3.0 at `/usr/bin/openssl` alongside base ZFS and `/usr/gnu/bin/tar`.
- [ ] **IBM AIX 7.2 / 7.3 (`GOOS=aix`, `GOARCH=ppc64` — `jfs2`):**
  - Cross-compiles statically via `CGO_ENABLED=0 GOOS=aix GOARCH=ppc64` (POWER8+), sharing Solaris's `unix.FcntlFlock` lock helper and `TCGETS`/`TCSETS` terminal ioctls.
  - **Enhanced JFS (`jfs2` with `isnapshot=yes`):** Create instant internal read-only snapshots via `/usr/sbin/snapshot -o snapfrom=<mount> -n kerr_<pid>_<ns>` (surfaced under `<mount>/.snapshot/kerr_<pid>_<ns>`), stream via AIX Toolbox GNU `tar` (`/opt/freeware/bin/tar`, `TarGNU`) and OpenSSL (`/opt/freeware/bin/openssl`), and remove via `/usr/sbin/snapshot -d` on cleanup.

---

### Phase 5: Enterprise HPC & Scale-Out NAS (`gpfs`, `wekafs`, & Enterprise NFS `.snapshot`)
**Goal:** Provide high-throughput project/home backups across enterprise HPC filesystems and scale-out NAS appliances without VFS metadata bottlenecks or live-tree drift.

- [ ] **GPFS / IBM Storage Scale (`gpfs`):**
  - Invoke `/usr/lpp/mmfs/bin/mmcrsnapshot <fs> <snap> [-j <fileset>]` (surfacing read-only trees under `.snapshots/<snap>`) and `mmdelsnapshot` during `Cleanup`.
  - When `mmapplypolicy` is available, generate a temporary `LIST` policy filtering `MODIFICATION_TIME` / `CHANGE_TIME > refTime` and skipping migrated HSM tape/cloud stubs (`MISC_ATTRIBUTES LIKE '%M%'`, or `st.Blocks == 0 && st.Size > 0` during VFS fallback) so backups never trigger petabyte tape recalls.
- [ ] **WEKA (`wekafs` for AI / GPU Clusters):**
  - Create instant read-only snapshots via `weka fs snapshot add <fs> kerr_<pid>_<ns>` (exposed under `.snapshots/kerr_<pid>_<ns>`), optionally query WEKA's parallel **DiffList REST API** (`/snapshots/diff`) to build incremental file lists without single-threaded POSIX walks, stream via `TarGNU`, and delete via `weka fs snapshot delete` on cleanup.
- [ ] **Enterprise NAS `.snapshot` Source Mode (`nfs` / `nfs4` across Linux, BSD, illumos, & Solaris):**
  - Allow Kerr to back up mounted enterprise NFS shares (NetApp ONTAP, Amazon FSx for ONTAP, VAST Data, Dell PowerScale/Isilon) by reading directly from a designated read-only `.snapshot/<name>` or `.snapshots/<name>` directory at the mount root, guaranteeing point-in-time crash consistency when streaming off-site disaster copies to S3 `DEEP_ARCHIVE`.

---

### Phase 6: macOS (`GOOS=darwin` — Apple Silicon & Intel APFS)
**Goal:** Support macOS workstation and server data backups with zero Homebrew dependencies and OpenBSD LibreSSL stream compatibility.

- **Crypto & Terminal Compatibility:**
  - Base `/usr/bin/openssl` on macOS is **LibreSSL**, supporting `-chacha -pbkdf2 -iter 100000 -pass fd:3` out of the box (producing archives wire-compatible with OpenBSD and DragonFly BSD) while also allowing optional Homebrew OpenSSL (`-chacha20`) overrides.
  - `/dev/tty`, `TIOCGETA`/`TIOCSETA`, `flock(2)`, and `0400` keyfiles work natively via `posix_sys.go`.
- **APFS Volume Group & Snapshot Architecture (`platform_darwin.go`):**
  - **Sealed System Root Exclusion:** Reject `/` (the cryptographically signed, read-only macOS System volume) and target `/System/Volumes/Data`, `/Users`, or external `/Volumes/*` APFS mounts directly to avoid firmlink cycles.
  - **Snapshot Mount:** Create an atomic snapshot via `/usr/bin/tmutil localsnapshot`, mount it hidden from Finder/Spotlight via `/sbin/mount_apfs -o nobrowse,ro -s <snap_name> <mount> /var/db/kerr/snaps/<slug>`, stream via base `/usr/bin/bsdtar --format pax --mac-metadata --numeric-owner` (preserving xattrs, ACLs, BSD `chflags`, and resource forks), and unmount + `tmutil deletelocalsnapshots` on cleanup.
  - **Operational Requirement:** Document macOS TCC **Full Disk Access** setup for `/usr/local/sbin/kerr` when invoked via `launchd` or `cron`.

---

### Phase 7: Specialized HPC — Opt-In Live-Subtree Tier (`lustre` & `beegfs`)
**Goal:** Offer guarded, explicit subtree backups for parallel scratch/project filesystems that lack client-accessible snapshots.

- **Lustre (`lustre`):**
  - Lustre lacks client-side snapshots (`lctl snapshot_create` must run on the MGS across cluster write barriers), POSIX `lstat` walks incur MDT + OST glimpse RPC overhead, and `tar -xf` loses custom OST stripe geometry unless target files are pre-created with `O_LOV_DELAY_CREATE` / `lfs setstripe`.
  - Provide an opt-in live-subtree driver for bounded Lustre project directories, recording `lfs getstripe` layout metadata in `CatalogEntry` so staged restores can optionally pre-apply `lfs setstripe` templates before extracting data.
- **BeeGFS (`beegfs`):**
  - Like Lustre, BeeGFS provides no native filesystem snapshots. Support opt-in live-subtree `TarGNU` (`--xattrs`, preserving hardlinks and numeric UIDs/GIDs) for bounded Slurm/HPC project directories where storage-target LVM/ZFS snapshots are managed externally.

---

### Phase 8: Windows Support (`WSL2` First, Native `GOOS=windows` Deferred)

#### Phase 8A: Windows via WSL2 (`GOOS=linux` — Recommended Windows Path)
Running Kerr's standard Linux binary inside **WSL2** avoids rewriting `fd:3` pipes, `flock`, `0400` keyfiles, or the raw-mode TUI, splitting Windows coverage into two clean tiers:

1. **WSL2 Linux Disks & `wsl --mount` Block Devices (Supported Today):**
  - Native WSL2 `ext4`/`btrfs` virtual disks and unmounted secondary physical disks/VHDs attached via `wsl.exe --mount` work immediately with Kerr's existing Linux drivers.
2. **Windows Host NTFS / ReFS Data Volumes via Elevated `drvfs` + VSS Bridge:**
  - Invoke `powershell.exe` from an **elevated** WSL2 session to create a `ClientAccessible` VSS shadow copy, map it to an ephemeral drive letter (`diskshadow expose` on Windows Server, or `mklink /D` + `subst` on Windows 10/11), mount `mount -t drvfs -o ro <letter>: /var/db/kerr/snaps/...`, and stream via GNU `tar` (`VirtioFS` recommended in `.wslconfig`).
  - **Scope Boundary:** Intended strictly for **Windows user/application data volumes** (`D:\Data`, project/database dumps). `drvfs` synthesizes POSIX permissions rather than preserving native NTFS SACLs/DACLs, Alternate Data Streams (ADS), or reparse points, and cannot perform bare-metal `C:\Windows` OS recovery.

#### Phase 8B: Native Windows Binary (`GOOS=windows` — Deferred)
Only pursue a standalone native `kerr.exe` if deployment environments forbid WSL2 entirely (two of its five prerequisites are already shipped via the Plan 9 port):

1. **In-Process OpenSSL-Compatible Crypto (`chacha_stream.go` — Completed):** Windows `os/exec` rejects `ExtraFiles` (`fd:3`), and Windows ships no base `openssl.exe`. Kerr's pure-Go `GoChaCha20` (`"Salted__"` + `PBKDF2-HMAC-SHA256` 100k iter + RFC 7539 `EVP_chacha20`) already satisfies this with full `openssl enc -chacha20` wire compatibility.
2. **POSIX Syscall Isolation (`posix_sys.go` — Completed) & Win32 Locking / Keyfile ACLs:** Shared POSIX `golang.org/x/sys/unix` calls are already isolated in `posix_sys.go`; `platform_windows.go` needs Win32 `LockFileEx` and NTFS DACL verification (`GetNamedSecurityInfo`) restricting keyfiles to `SYSTEM` / `Administrators`.
3. **VSS Snapshot Orchestration (`platform_windows.go`):** Create/delete WMI `Win32_ShadowCopy` snapshots (`ClientAccessible`), surface via temporary `GLOBALROOT` directory junctions, and stream via `C:\Windows\System32\tar.exe` (`--format pax`) or Kerr's built-in `pax_archive.go` engine.
4. **Windows Console / ConPTY TUI (`platform_windows.go`):** Replace `/dev/tty` `termios` and `SIGWINCH` with `CONIN$`/`CONOUT$`, `SetConsoleMode` (`ENABLE_VIRTUAL_TERMINAL_PROCESSING`), and console buffer resize events feeding `tui.go`'s `startInputReader` state machine.
5. **Mandatory File-Lock Handling (`engine.go`):** Handle `ERROR_SHARING_VIOLATION` during `commitNode` when overwriting open files on live NTFS volumes (data volumes only).

---

### Phase 9: Plan 9 / 9front (`GOOS=plan9` — `gefs`) & OpenBSD `gefs`

GEFS (Good Enough File System, Ori Bernstein's copy-on-write Bε-tree filesystem with lightweight deadlist snapshots) spans two integration tracks:

#### Track A: OpenBSD Kernel Port (`GOOS=openbsd` — Watch Item, Low Effort)
- **Status:** An experimental preview of GEFS for the OpenBSD kernel (`sys/gefs`) was posted to `openbsd-tech` in late 2026 and is not yet merged into base OpenBSD.
- **Integration Path:** Once `gefs` stabilizes in base OpenBSD, `platform_openbsd.go` can add `gefs` snapshot support with minimal effort—reusing OpenBSD's existing `flock(2)`, `0400` keyfiles, `TIOCGETA`/`TIOCSETA` TUI, and base LibreSSL (`-chacha`), paired with either OpenBSD base `/bin/pax` or Kerr's already-shipped `pax_archive.go` (`FormatPAX`) engine so OpenBSD retains its strict **zero third-party packages** guarantee.

#### Track B: Native 9front Port (`GOOS=plan9` — `gefs(4)` / `gefs(8)`) — Completed
- [x] **Snapshot, `adm/ctl` Orchestration, & Permissive Namespace Mount (`platform_plan9.go`) — Completed:**
  - Discovers mounted `#s/gefs...` (`/srv/gefs...`) branches from `/proc/<pid>/ns`, mounts the `adm` tree into Kerr's namespace to inspect `adm/status` (automatically reaping stale `kerr_<deadpid>_*` snapshots left by interrupted runs), writes offset-0 `sync` and `snap <branch> kerr_<pid>_<ns>` commands to `adm/ctl`, mounts the read-only snapshot via the permissive `%kerr_<pid>_<ns>` attach specifier, and deletes the snapshot via `delsnap` (with retry backoff for asynchronous kernel `Tclunk` drain).
- [x] **POSIX Syscall Decoupling & Plan 9 Metadata Round-Trip (`posix_sys.go`, `platform_plan9.go`) — Completed:**
  - Isolates `golang.org/x/sys/unix` calls across shared files behind `posix_sys.go`, implements Plan 9 `DMEXCL` exclusive-open lockfiles (`/cfg/kerr/kerr.lock`), native `/cfg/kerr` and `/sys/log/kerr` paths, `mtime`-based incremental scans (`ScanMountChanges`), and `syscall.Dir` / `syscall.Wstat` preservation of `0400` read-only files, `DMAPPEND`, `DMEXCL`, `DMTMP`, `mtime`, and Plan 9 `uid`/`gid`/`muid` attributes.
- [x] **In-Process OpenSSL-Compatible `GoChaCha20` & Built-In `PAX` Tar Streaming (`chacha_stream.go`, `pax_archive.go`) — Completed:**
  - Streams `/cfg/kerr/db/.kerr_snaps/...` through Go's standard-library `archive/tar` (`FormatPAX` with `KERR.plan9.*` records) directly into pure-Go `GoChaCha20` (`"Salted__"` + `PBKDF2-HMAC-SHA256` 100k iter + `EVP_chacha20`) and `KERR-V2` `HMAC-SHA256`—requiring **zero external packages on 9front** while remaining 100% verifiable and extractable on any Linux, FreeBSD, NetBSD, or illumos rescue host via `openssl enc -chacha20 -d | zstd -d | tar -xf -`.
- [x] **Target Backends & Serial / `vt(1)` Console TUI (`tui.go`, `platform_plan9.go`, `store.go`) — Completed:**
  - Supports pure-Go `s3` (loading `/sys/lib/tls/ca.pem`), `local` (GEFS and namespace-mounted 9P shares with `/proc/<pid>/ns` `require_mount` verification), `ftps`/`ftp`, and `ssh` via 9front `/bin/ssh` (`-R -T 0`, `factotum(4)`, `-u user`, `-t thumbfile`, `tcp!host!port`), plus headless `rc` CLI execution and the 5-view interactive TUI over `/dev/cons` + `/dev/consctl` (`rawon`) with stateful multi-read ANSI/CSI/SS3/UTF-8 key decoding (`50ms` `ESC` disambiguation timer).

---

## 6. Explicit Non-Goals & Excluded Targets

The following operating systems and filesystem classes are intentionally excluded to preserve Kerr's single-tree `CGO_ENABLED=0` build, crash-consistent snapshot semantics, and bare-metal recoverability invariants:

- **QNX Neutrino / QNX SDP 8.0 (`qnx`):** Upstream Go has no `GOOS=qnx` compiler target, and QNX's Power-Safe filesystem (`fs-qnx6.so`) maintains only a single committed superblock for power-loss rollback (`chattr -snapshot` suspends live crash-recovery commits rather than exposing a mountable point-in-time snapshot directory).
- **IBM z/OS (`zos`):** Requires IBM's downstream Go toolchain with Language Environment / CGO runtime linkage on `s390x`, breaking single-tree `CGO_ENABLED=0` cross-compilation.
- **Out-of-Tree / Incomplete Go Ports (`haiku` BFS, MINIX 3, GNU Hurd):** Lack upstream Go toolchain `CGO_ENABLED=0` support or native point-in-time filesystem snapshot primitives.
- **Immutable Read-Only Image Filesystems (`squashfs`, `erofs`, `iso9660`):** Static image formats that do not mutate in place and are better backed up as ordinary image files on their host filesystem.
