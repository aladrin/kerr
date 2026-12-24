<p align="center"><img src="kerr.png" alt="Kerr" width="680"></p>

<h1 align="center">Kerr</h1>

<p align="center">
  <strong>Zero-CGO, single-binary incremental backup, PQ-hybrid peer escrow, and 4-view restore-first TUI across BSD, illumos, Linux, and Plan 9 (9front).</strong>
</p>

<p align="center"><img src="screenshot.png" alt="Kerr TUI Screenshot"></p>

---

| Capability | Status | Highlights |
| :--- | :---: | :--- |
| **Post-Quantum Hybrid P2P Escrow & RPC** | ✔ | `ML-KEM-768/X25519` HPKE + composite `ML-DSA-44/Ed25519` origin signatures + PQ-hybrid SSH KEX (`mlkem768x25519` / `sntrup761x25519`) |
| **End-to-End Authenticated Encryption** | ✔ | `ChaCha20` (`PBKDF2-HMAC-SHA256` 100k) + domain-bound `KERR-V2` `HMAC-SHA256` verified in staging before live commit |
| **Zero-CGO Single Static Binary (`CGO_ENABLED=0`)** | ✔ | Zero external C libraries or listening network daemons; cross-compiles across all 7 OSes from one checkout |
| **7 OS Families & Native Kernel Snapshots** | ✔ | OpenBSD, FreeBSD, NetBSD, DragonFly BSD, illumos, Linux, & Plan 9 (`ffs`/`ufs`, `zfs`, `hammer2`, `ext2-4`, `xfs`, `btrfs`, `vfat`, `nilfs2`, `cephfs`, `gefs`) |
| **Restore-First Unified `/` Time-Travel VFS** | ✔ | Merges `L0..Ln` incremental chains & grafts all host mounts into `/` via 16 KiB-paged `KERRIDX1` (`O(log B)` `pread`) indexes + `[DEL]` recovery |
| **Simultaneous Dual-Target Streaming** | ✔ | Single-pass `zstd` + encryption fanned out to 2 targets (`s3` `DEEP_ARCHIVE`, `local`/NFS/CIFS/9P, `ssh`, `ftps`) with self-healing `L0` sync |
| **3-Role Cross-Peer Disaster Recovery** | ✔ | `Controller -> Origin -> Destination` over on-demand SSH stdio with 3-tier `peer_access` (`escrow_only`, `sandbox`, `full`) & self-wiping Glacier `.lease` files |
| **Bare-Metal Recovery Without `kerr`** | ✔ | Standard streams recoverable on any rescue shell using stock `openssl`, `zstd`, and `restore` / `xfsrestore` / `bsdtar` / `tar` |

---

## Overview

**Kerr** is a single-binary, zero-CGO command-line utility and 4-view restore-first interactive terminal UI for incremental backups, distributed peer escrow, and selective local or cross-peer restores across BSD, illumos, Linux, and Plan 9 (9front) systems. It compresses, encrypts, and authenticates native OS filesystem dumps and atomic snapshots in a single pass—streaming simultaneously to **up to 2 targets** across Amazon S3 `DEEP_ARCHIVE`, local disks / OS-mounted NFS, CIFS, & 9P shares, remote SSH hosts, and Explicit FTPS servers. For recovery, Kerr merges each filesystem's `L0 -> L1 -> ... -> Ln` full and incremental snapshot catalogs and grafts all backed-up host mountpoints (`/`, `/var`, `/home`, `/boot/efi`, etc.) into a single unified `/` point-in-time restore tree.

### Supported Platforms & Filesystems

* **OpenBSD (`openbsd`):** `ffs` (FFS1 / FFS2 via native base `/sbin/dump` & `/sbin/restore`)
* **FreeBSD (`freebsd`):** `ufs` (UFS1 / UFS2), `zfs` (OpenZFS)
* **NetBSD (`netbsd`):** `ffs` (FFSv1 / FFSv2), `zfs` (ZFS)
* **DragonFly BSD (`dragonfly`):** `hammer2`, `ufs` (UFS1)
* **illumos (`illumos` — OpenIndiana, OmniOS, SmartOS):** `zfs` (OpenZFS)
* **Linux (`linux`):** `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs` (OpenZFS), `vfat` (EFI / FAT32), `nilfs2`, `ceph` / `fuse.ceph-fuse` (CephFS)
* **Plan 9 / 9front (`plan9`):** `gefs`

### Planned Platforms & Filesystems

* **OpenBSD (`openbsd`):** `gefs` (once upstream kernel port stabilizes)
* **Oracle Solaris (`solaris`):** `zfs`
* **IBM AIX (`aix`):** `jfs2`
* **Linux (`linux`):** `bcachefs`, LVM2 block/thin-pool (`dm-snapshot` / `dm-thin`, `f2fs`) investigation, `gpfs` (IBM Storage Scale), `wekafs` (WEKA), `lustre` & `beegfs` (opt-in live subtrees)
* **Enterprise NAS (`nfs` / `nfs4` across Linux, BSD, illumos, & Solaris):** Read-only `.snapshot` / `.snapshots` point-in-time trees (NetApp ONTAP, Amazon FSx, VAST Data, Dell PowerScale)
* **macOS (`darwin`):** `apfs` (Data & user volumes)
* **Windows:** WSL2 (`ext4` / `btrfs` + host `ntfs` / `refs` via VSS) and native Windows (`ntfs`, `refs` data volumes)

See [ROADMAP.md](ROADMAP.md) for more details (including explicit non-goals such as QNX and z/OS).

---

### Key Architecture & Features

* **Security First:** Applies end-to-end encryption using pure-Go `zstd`, `ChaCha20` (`PBKDF2-HMAC-SHA256` with 100,000 iterations via `fd:3` on POSIX SSL hosts, plus universal built-in `GoChaCha20` cross-dialect decryption across all 7 OSes), and domain-bound `HMAC-SHA256` authentication records (`KERR-V2`). Everything is encrypted and authenticated before leaving the host, and full-archive `HMAC-SHA256` is verified in staging before any restored file touches live paths.
* **Restore-First Unified Host VFS & Point-in-Time Browser (`KERRIDX1`):** Merges both incremental snapshot chains and separate host mountpoints into a single unified `/` restore tree at any chosen capture date (`Mount: ALL (N)`): within each mount, Kerr merges the `L0 -> L1 -> ... -> Ln` full and incremental catalogs so unmodified `L0` baseline files and newer incremental changes appear together; across mounts, Kerr coalesces staggered multi-mount cron dumps and grafts every active filesystem (`/`, `/var`, `/home`, `/boot/efi`, etc.) into `/`—rolling child mount byte sizes and file counts up onto mountpoint directories, tracking per-mount inode archive captures (`v`), optionally diffing prior `L0` epochs to recover deleted `[DEL]` files (`.`), and planning mount-depth-ordered minimal chronological archive restores automatically (`x`). Backed by 16 KiB-paged `KERRIDX1` (`_list.idx`) binary indexes (`O(log B)` `pread`), keeping in-RAM overhead to tens of KiB per catalog even across multi-million-inode filesystems.
* **Distributed SSH Peer Pool & PQ-Hybrid Escrow (`sealed` / `unlocked`):** Peers synchronize host capabilities, post-quantum hybrid public keys (`ML-KEM-768/X25519` + `ML-DSA-44/Ed25519`), and signed encrypted `.escrow` bundles (`{client}.key` + optional S3/FTPS target secrets) over on-demand `ssh <peer> kerr --peer-stdio` (automatically negotiating `mlkem768x25519-sha256` / `sntrup761x25519-sha512` PQ-hybrid SSH KEX when supported) with **zero listening daemons**. Each host chooses `"sealed"` (PBKDF2-100k Pool Escrow Passphrase + composite `ML-DSA-44 + Ed25519` origin signature, rotatable live via `--peer-passwd` / TUI View 4) or `"unlocked"` (per-recipient `MLKEM768-X25519` HPKE encapsulation with zero shared symmetric `pool.key`, plus configurable `X25519` / `Ed25519` fallback via `peer_pq_allow_ec_fallback`), and bounds inbound remote access via 3-tier `peer_access` (`"escrow_only"`, `"sandbox"` default, or `"full"`).
* **3-Role Cross-Peer Recovery (`Controller -> Origin -> Destination`):** Browse any online or offline Origin (`O`) from any Controller (`C`) and dispatch restores back to `O`, locally to `self`, or onto any compatible standby peer (`D`), sealing transient foreign restore credentials to `D`'s `MLKEM768-X25519` public key in transit, with automatic cross-OS extractor grouping, distro-specific missing-package hints, detached `--run-job` workers (surviving dropped SSH sessions), and self-wiping `0600` `{job_id}.lease` wrappers for multi-hour cron (`kerr -J`) Glacier thaws.
* **Simultaneous Dual-Target Fan-Out (Max 2 Targets):** Compresses and encrypts the dump stream **once**, fanning ciphertext out concurrently across up to **2 configured targets** (`s3`, `local` / NFS / CIFS / 9P, `ssh`, `ftps`/`ftp`) under a dedicated `kerr/<client>/` target namespace with strict atomic rollback so partial uploads never commit.
* **Self-Healing Multi-Target Baseline Sync:** Before any incremental dump runs, Kerr audits snapshot chains across all configured targets and silently aligns on the newest shared incremental, falls back to the newest shared `L0` full, or promotes the run to a fresh `L0` full—so adding a second target mid-month converges automatically with zero manual intervention.
* **Automatic Stale Multipart, Stage, & Lease Sweeping:** `kerr -J` automatically runs a lock-guarded sweep that aborts stranded S3 multipart uploads, removes orphaned `.tmp.kerr.*` target files, cleans crashed `.kerr_stage_*` trees, wipes completed/expired `.lease` files, and gossips peer `.escrow` updates—exiting `0` silently whenever an active backup or restore already holds `kerr.lock`.
* **Runtime Readiness-Ranked Target Selection + Deep Cloud Archival:** Pair an on-site/LAN target (`local`, NFS/CIFS/9P, `ssh`, `ftps`, or hot `STANDARD` S3/MinIO/Ceph) with off-site S3 Glacier `DEEP_ARCHIVE` in any `config.json` slot order. TUI startup, peer switching (`h`), and automatic restores dynamically probe target reachability and stream immediacy (with a bounded 3s timeout, using `config.json` array order to break ties)—automatically selecting the mounted/reachable `READY` target and failing over cleanly to browsable `DEEP_ARCHIVE` catalogs whenever a removable drive or remote host is offline, while preserving deterministic 1-based `config.json` numbering for `-g 1|2`, `-q`, and `-S`.
* **Native OS Snapshot & Dump Integration:** Uses native kernel snapshots and battle-tested OS dump/archive streams (`dump`/`restore`, `xfsdump`/`xfsrestore`, `zfs snapshot`, `hammer2 snapshot`, `btrfs subvolume snapshot`, `mkcp -s` NILFS2 checkpoints, CephFS VFS `.snap` + `ceph.dir.rctime` pruning, `gefs` `adm/ctl` snapshots, and `pax` via `bsdtar`, GNU `tar`, or Go's built-in `archive/tar`) rather than reinventing filesystem metadata traversal.
* **Zero Dependencies:** Compiles as a completely static binary (`CGO_ENABLED=0`), requiring zero CGO or external C libraries and cross-compiling cleanly across all 7 supported operating systems from a single checkout.

### Terminal Interface Layout

The interactive terminal UI is organized into four restore-focused views (plus an on-demand **Archive Inventory** sub-view via `i` and an **About Kerr** dialog via `?`):

1. **Snapshot Browser (`1/4`, Default):** Automatically selects the highest-ranked `READY` target and opens the newest unified host VFS (`Mount: ALL (N)`) grafting all active mounts' merged `L0..Ln` trees into `/` on launch and peer switches (`h`). Step across coalesced host capture dates (`[` / `]`), inspect per-mount archive capture events per inode (`v`), toggle historical deleted `[DEL]` entries (`.`), toggle between `ALL` and single-mount focus (`0` / `1`–`9` / `M`), pick any compatible Restore Destination peer (`d`) with multi-mount package-install guidance, mark files or subtrees across mounts (`Space`), dispatch mount-ordered smart minimal-chain restores (`x`), or press `i` to inspect raw archive sizes, target slots (`g`), and snapshot deletion (`D`).
2. **Jobs & Glacier Monitor (`2/4`):** Monitor local or remote peer (`h`) restore workers, dependent `L0 -> Ln` chain jobs, and thawing Glacier jobs; retry failed runs (`R`) or cancel active workers (`C`) with automatic staging and `.lease` cleanup.
3. **Targets & System Config (`3/4`):** Configure Target Slot 1 and Target Slot 2 (`s3`, `local`, `ssh`, `ftps`/`ftp`), keyfiles, and run live cryptographic and target connectivity self-tests.
4. **Peer Pool & Escrow (`4/4`):** Manage local `peer_trust_mode` (`sealed` / `unlocked`), `escrow_target_secrets`, 3-tier `peer_access` (`escrow_only` / `sandbox` / `full`), `peer_restore_root`, and `peer_pq_allow_ec_fallback` (`ALLOWED` / `STRICT-PQ`), inspect per-peer `PQ-HYBRID` / `EC-FALLBACK` posture, rotate the Pool Escrow Passphrase (`p`), generate PQ-hybrid (`ssh-mldsa44-ed25519`) + `ssh-ed25519` peer SSH keys & view `_kerr` onboarding snippets (`k`), pin SSH host-key `SHA256` fingerprints, and enroll/probe/sync/unseal pool peers.

### Emergency Recovery

Because Kerr wraps standard OS streams and ciphers, you do not need the `kerr` binary to salvage data during a bare-metal disaster—archives from any target (including Plan 9 `gefs` `PAX` archives) can be manually authenticated, decrypted, and extracted using generic `openssl`, `zstd`, and `restore`/`xfsrestore`/`bsdtar`/`tar` commands (see Section 10).

---

## 1. Platform Support & Runtime Requirements

### OpenBSD

Kerr requires **zero third-party packages or ports at runtime** on OpenBSD—only standard base utilities:

* **Supported Filesystems:** `ffs` (FFS1 / FFS2) via native base `/sbin/dump` and `/sbin/restore` (an OpenBSD host can also act as a cross-OS `NEW_PATH` / `sandbox` restore destination to salvage foreign peers' ZFS, Btrfs, HAMMER2, NILFS2, CephFS, Linux `vfat`, and Plan 9 GEFS `PAX` snapshots using Kerr's built-in pure-Go `PAX` extractor with zero extra packages)
* **SSL / Crypto Engine:** OpenBSD base **LibreSSL** (`/usr/bin/openssl`, `-chacha`), plus built-in `GoChaCha20` fallback for foreign `-chacha20` catalogs/archives
* **SSH Target & Peer Client:** OpenBSD base **OpenSSH** (`/usr/bin/ssh`, `/usr/bin/doas`)
* **Dump State:** `/etc/dumpdates`

### FreeBSD

Kerr requires **zero third-party packages or ports at runtime** on FreeBSD (14.x / 15.x)—only standard base utilities:

* **Supported Filesystems:**
  * `ufs` (UFS1 / UFS2) via base `/sbin/dump` and `/sbin/restore` (uses `-L` live `mksnap_ffs(8)` snapshots automatically on read-write non-SU+J mounts; logs a notice and runs a live dump without `-L` when `MNT_SUJ` journaled soft-updates are enabled)
  * `zfs` (OpenZFS) dataset roots via atomic base `/sbin/zfs snapshot` (`<mount>/.zfs/snapshot/...`) and base `/usr/bin/bsdtar` (`--format pax` preserving NFSv4 & POSIX.1e ACLs, user extended attributes, BSD `chflags` including `schg`/`uchg`, sparse holes via `-S`, and numeric owners without crossing child dataset boundaries)
* **SSL / Crypto Engine:** FreeBSD base **OpenSSL 3.x** (`/usr/bin/openssl`, `-chacha20`) or optional LibreSSL (`/opt/kerr/bin/openssl`, `-chacha`), plus built-in `GoChaCha20` cross-dialect decryption
* **SSH Target & Peer Client:** FreeBSD base **OpenSSH** (`/usr/bin/ssh`)
* **Dump State:** `/etc/dumpdates`

### NetBSD

Kerr requires **zero third-party packages at runtime** on NetBSD (9.x / 10.x+)—only standard base utilities:

* **Supported Filesystems:**
  * `ffs` (FFSv1 / FFSv2, including `NAME=` DK wedges) via base `/sbin/dump` (automatically enabling `-X` kernel `fss(4)` live filesystem snapshots when `/dev/fss*` is present) and `/sbin/restore`
  * `zfs` (ZFS) dataset roots via atomic base `/sbin/zfs snapshot` paired with an ephemeral `readonly=on` clone mounted under `/var/db/kerr/.kerr_snaps/` and base `/bin/tar` (`bsdtar` `--format pax` with `--acls`, `--xattrs`, `--fflags`, and `-S` sparse extraction, avoiding NetBSD `zfs_ctldir` `.zfs/snapshot` unmount bugs)
* **SSL / Crypto Engine:** NetBSD base **OpenSSL** (`/usr/bin/openssl`, `-chacha20`) or optional LibreSSL/pkgsrc override (`/opt/kerr/bin/openssl`, `/usr/pkg/bin/openssl`), plus built-in `GoChaCha20` cross-dialect decryption
* **SSH Target & Peer Client:** NetBSD base **OpenSSH** (`/usr/bin/ssh`)
* **Dump State:** `/etc/dumpdates` (hardcoded by NetBSD `/sbin/dump` on `ffs`)

### DragonFly BSD

Kerr requires **zero third-party packages at runtime** on DragonFly BSD (6.4+)—only standard base utilities:

* **Supported Filesystems:**
  * `hammer2` PFS mounts via atomic base `/sbin/hammer2 snapshot`, ephemeral read-only PFS mount (`/sbin/mount_hammer2 -o ro` under `/var/db/kerr/.kerr_snaps/`), and base `/usr/bin/bsdtar` (`--format pax` preserving `uchg`/`schg`/`nounlink` BSD `chflags`, xattrs, ACLs, and sparse holes, with automatic `pfs-delete` teardown and crash-sweep cleanup)
  * `ufs` (UFS1) partitions via base `/sbin/dump` (`-B` single-stream) and `/sbin/restore`
* **SSL / Crypto Engine:** DragonFly BSD base **LibreSSL** (`/usr/bin/openssl`, `-chacha` — wire-compatible with OpenBSD) or optional OpenSSL override (`/opt/kerr/bin/openssl`, `/usr/local/bin/openssl`), plus built-in `GoChaCha20` cross-dialect decryption
* **SSH Target & Peer Client:** DragonFly BSD base **OpenSSH** (`/usr/bin/ssh`)
* **Dump State:** `/etc/dumpdates`

### illumos (OpenIndiana, OmniOS, SmartOS)

Kerr parses `/etc/mnttab` natively in pure Go (preserving ZFS dataset names with spaces and rejecting `lofs` loopback mounts):

* **Supported Filesystems:**
  * `zfs` (OpenZFS) dataset roots via atomic `/sbin/zfs snapshot` (`<mount>/.zfs/snapshot/...`) and `libarchive` `bsdtar` (preferred; natively preserves ZFS NFSv4 ACLs, extended attributes, and `SEEK_HOLE` sparse files on illumos) or GNU `gtar` (`TarGNU` fallback)
* **SSL / Crypto Engine:** Automatically discovers **OpenSSL 3.x / 1.1+** or **LibreSSL** across `/opt/kerr/bin/openssl`, `/usr/openssl/3/bin/openssl` (OpenIndiana), `/opt/ooce/bin/openssl` (OmniOS), `/opt/local/bin/openssl` (SmartOS), and `/usr/bin/openssl`, automatically skipping legacy Solaris/illumos OpenSSL 1.0.2 binaries that lack `ChaCha20` + `PBKDF2`
* **SSH Target & Peer Client:** System **OpenSSH** (`/usr/bin/ssh`, `/usr/bin/pfexec`)
* **Dump State:** `/etc/dumpdates`

```sh
# OpenIndiana Hipster (ensure libarchive bsdtar is present alongside base OpenSSL 3 & ZFS)
pfexec pkg install archiver/libarchive

# OmniOS (base OpenSSL 3 + ZFS included; install bsdtar from extra.omnios or GNU tar)
pfexec pkg install gnu-tar
```

### Linux

Kerr automatically detects filesystem types from `/proc/self/mountinfo` and selects the matching dump/restore driver and SSL provider:

* **Supported Filesystems:**
  * `ext2`, `ext3`, `ext4` via `dump(8)` and `restore(8)`
  * `xfs` via `xfsdump(8)` and `xfsrestore(8)` (auto-detected on restore via the `xFSdump0` stream magic header)
  * `btrfs` subvolume roots via atomic read-only `btrfs subvolume snapshot -r` and GNU `tar(1)` (`--format=pax` with xattrs, ACLs, numeric owners, and automatic snapshot cleanup; auto-detected on restore via the `ustar` header without crossing child subvolume boundaries)
  * `zfs` (OpenZFS) dataset roots via atomic `zfs snapshot` (`<mount>/.zfs/snapshot/...`) and GNU `tar(1)` (`--format=pax` with xattrs, POSIX ACLs, sparse files, numeric owners, and automatic snapshot cleanup without crossing child dataset boundaries)
  * `vfat` (EFI System Partitions / FAT32 filesystem roots) via Kerr's built-in pure-Go `PAX` engine (**zero extra host packages**, guarding FAT32 2-second write-timestamp boundaries on dump and extracting onto `vfat` staging directories in-process without POSIX `chown`/`chmod`/xattr `EPERM` failures)
  * `nilfs2` filesystem roots via atomic checkpoint-to-snapshot promotion (`mkcp -s` + `lscp -s`), ephemeral read-only `mount -t nilfs2 -r -o cp=<cno>` under `/var/db/kerr/.kerr_snaps/`, GNU `tar(1)` (`--format=pax`), crash-safe `.lease` tracking, and `chcp cp` demotion on cleanup
  * `ceph` and `fuse.ceph-fuse` (CephFS root or subtree mounts) via `syncfs(2)` + atomic VFS `mkdir("<mount>/.snap/kerr_...")` (**zero Ceph admin keys or Ceph CLI packages required on the client**, honoring custom `snapdirname=` mount options, pruning unmodified subtrees via `ceph.dir.rctime` on Linux 6.2+ kernel clients and `ceph-fuse`, excluding virtual `ceph.*` xattrs, and removing the snapshot via `rmdir(2)` on cleanup)
* **SSL / Crypto Engine:** Works with either system **OpenSSL** (`-chacha20`) or **LibreSSL** (`-chacha`, including automatic detection of `/opt/kerr/bin/openssl` + `/opt/kerr/lib`), plus built-in `GoChaCha20` cross-dialect decryption
* **Dump State:** `/var/lib/dumpdates` (including subvolume-qualified `/dev/sdXN[/subvol]` entries for `btrfs`, mount-qualified `ceph-fuse[/mount]` entries for `fuse.ceph-fuse`, and dataset/device/UUID entries for `zfs`, `nilfs2`, `ceph`, and `vfat`) and `/var/lib/xfsdump/inventory`

#### Installing Runtime Tools on Linux

Install `openssl` plus the tools matching your mounted filesystems—`dump` (for `ext2`/`ext3`/`ext4`), `xfsdump` (for `xfs`), `btrfs-progs` + GNU `tar` (for `btrfs`), `zfsutils-linux` / `zfs` + GNU `tar` (for `zfs`), `nilfs-tools` / `nilfs-utils` + GNU `tar` (for `nilfs2`), GNU `tar` alone (for `ceph` / `fuse.ceph-fuse`; `vfat` requires zero archiver packages), and `openssh-client` (if using `ssh` targets or peer pool RPC):

```sh
# Debian / Ubuntu (append zfsutils-linux for ZFS or nilfs-tools for NILFS2)
sudo apt update && sudo apt install -y openssl openssh-client dump xfsdump btrfs-progs tar

# RHEL / Rocky / AlmaLinux / Fedora (append nilfs-utils for NILFS2)
sudo dnf install -y openssl openssh-clients dump xfsdump btrfs-progs tar

# Arch Linux (append nilfs-utils for NILFS2)
sudo pacman -S --needed openssl openssh dump xfsdump btrfs-progs tar

# Alpine Linux
sudo apk add openssl openssh-client dump xfsdump btrfs-progs tar
```

### Plan 9 / 9front (`plan9`)

Kerr requires **zero third-party packages at runtime** on 9front (`amd64`):

* **Supported Filesystems:**
  * `gefs` (`gefs(4)` / `gefs(8)`) branches discovered from `/proc/<pid>/ns` (`#s/gefs...` / `/srv/gefs...`). Kerr temporarily mounts the `adm` tree to inspect `adm/status` (reaping any stale `kerr_<deadpid>_*` snapshots left by an interrupted run), writes `sync` and `snap <branch> kerr_<pid>_<ns>` at offset 0 to `adm/ctl`, mounts the read-only snapshot via the permissive `%kerr_<pid>_<ns>` attach specifier, streams via Kerr's built-in Go `archive/tar` (`FormatPAX`) engine (preserving `0400` read-only permissions, `DMAPPEND`, `DMEXCL`, `DMTMP`, `mtime`, and Plan 9 `uid`/`gid`/`muid` metadata via `syscall.Dir` / `Wstat`), and deletes the snapshot via `delsnap` (with retry backoff for async kernel `Tclunk` drain)
* **SSL / Crypto Engine:** Built-in pure-Go **`GoChaCha20`** (`stdlib PBKDF2-SHA256 + EVP_chacha20`, `-chacha20`), 100% wire-compatible with `openssl enc -chacha20 -pbkdf2 -iter 100000 -salt` on Linux, FreeBSD, NetBSD, and illumos; loads `/sys/lib/tls/ca.pem` automatically for `s3` and verified `ftps` targets
* **SSH Target & Outbound Peer Client:** 9front base `/bin/ssh` (`-R -T 0`, authenticating via `factotum(4)` with optional `-u user`, `-t thumbfile` via `ssh_key`, and `tcp!host!port` dial strings when `port` is non-22) streaming to POSIX SSH backup hosts and syncing PQ-hybrid peer escrow bundles
* **Console & TUI:** Headless CLI flags run directly in `rc`; the interactive 4-view TUI runs over `/dev/cons` + `/dev/consctl` (`rawon`) inside `vt(1)` or serial/SSH ANSI consoles (launch with `kerr -u`, or set `TERM=xterm-256color` for bare `kerr`)
* **Dump State & Lock:** `/cfg/kerr/dumpdates` and `/cfg/kerr/kerr.lock` (`DMEXCL`)

> **Note on OpenSSL / LibreSSL / `GoChaCha20` Interoperability:**
>
> Inside the `kerr` binary itself, built-in `GoChaCha20` automatically handles both 16-byte `EVP_chacha20` (`-chacha20`) and LibreSSL (`-chacha`) streams—allowing any peer across all 7 OSes to verify and decrypt any peer's catalogs and `PAX` archives out of the box. For emergency bare-metal recovery using raw shell `openssl` pipelines without the `kerr` binary (Section 10), OpenSSL uses `-chacha20` while LibreSSL uses `-chacha` (see Section 4 if you wish to install standalone LibreSSL under `/opt/kerr`).

---

## 2. Building from Source & Automatic Versioning

### Build Requirements

* **Go 1.27 or newer** (or Go 1.22+ with `GOTOOLCHAIN=auto`)
* **POSIX `make`** (BSD `/usr/bin/make` or GNU `make`)
* **Git**

```sh
# OpenBSD
doas pkg_add go git

# FreeBSD / DragonFly BSD
sudo pkg install -y go git

# NetBSD
sudo pkgin -y install go git
```

### Native Build

The committed POSIX `Makefile` embeds the semantic version from `VERSION` via `//go:embed`, configures `core.hooksPath = .githooks` when building inside a Git checkout (so `.githooks/pre-commit` auto-increments the patch version on every commit unless `VERSION` was manually bumped), and compiles a reproducible static `CGO_ENABLED=0` binary without mutating `go.mod` or `go.sum`:

```sh
git clone https://github.com/aladrin/kerr.git
cd kerr
make check
make
./kerr --version
```

Use `make tidy` explicitly when updating Go module dependencies.

### Cross-Compilation Matrix

Because Kerr uses `CGO_ENABLED=0`, pure-Go `zstd`, `PAX`, `ML-KEM-768` / `ML-DSA-44` PQ-hybrid P2P cryptography, and FTPS, `golang.org/x/sys/unix` on POSIX, and Go's standard-library `syscall` on Plan 9, you can cross-compile release binaries across all 7 operating systems from any workstation:

```sh
# OpenBSD (amd64, arm64, mips64)
make GOOS=openbsd GOARCH=amd64
make GOOS=openbsd GOARCH=arm64
make GOOS=openbsd GOARCH=mips64

# FreeBSD (amd64, arm64)
make GOOS=freebsd GOARCH=amd64
make GOOS=freebsd GOARCH=arm64

# NetBSD (amd64, arm64)
make GOOS=netbsd GOARCH=amd64
make GOOS=netbsd GOARCH=arm64

# DragonFly BSD (amd64)
make GOOS=dragonfly GOARCH=amd64

# illumos (amd64)
make GOOS=illumos GOARCH=amd64

# Linux (amd64, arm64)
make GOOS=linux GOARCH=amd64
make GOOS=linux GOARCH=arm64

# Plan 9 / 9front (amd64)
make GOOS=plan9 GOARCH=amd64
```

---

## 3. System Installation & Directory Layout

### OpenBSD Installation

```sh
make
doas make install
doas mkdir -p -m 0700 /etc/kerr.d /var/db/kerr /var/db/kerr/jobs /var/db/kerr/peers
```

### FreeBSD, NetBSD, DragonFly BSD, illumos, & Linux Installation

```sh
make
sudo make install
sudo mkdir -p -m 0700 /etc/kerr.d /var/db/kerr /var/db/kerr/jobs /var/db/kerr/peers
```

Package maintainers can override `PREFIX` (default `/usr/local`), `SBINDIR` (default `$(PREFIX)/sbin`), and `DESTDIR` (for example, `make DESTDIR=/tmp/pkg PREFIX=/usr install`).

### Plan 9 / 9front Installation

Copy the cross-compiled `plan9/amd64` binary to `/amd64/bin/kerr` and create `/cfg/kerr` as the `gefs` administrative user (for example, `glenda` or a member of `adm` on the file server):

```sh
cp kerr /amd64/bin/kerr
chmod +x /amd64/bin/kerr
mkdir -p /cfg/kerr /cfg/kerr/db /cfg/kerr/db/jobs /cfg/kerr/db/peers
chmod 700 /cfg/kerr /cfg/kerr/db /cfg/kerr/db/jobs /cfg/kerr/db/peers
```

### Filesystem Paths Used by Kerr (POSIX)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/usr/local/sbin/kerr` | `0755` | Main CLI, 4-view restore-first TUI, `--peer-stdio`, & `--peer-priv` binary |
| `/etc/kerr.d/config.json` | `0600` | Target slots (max 2), credentials, peer policy, SSL paths, & default tier |
| `/etc/kerr.d/{client}.key` | `0400` | 128-hex-char master keyfile (256-bit encryption secret + 256-bit MAC key) |
| `/etc/kerr.d/{client}.p2p.key` | `0400` | Host P2P private keyset (`ML-KEM-768` + `X25519` KEM & `ML-DSA-44` + `Ed25519` signing seeds) |
| `/etc/kerr.d/id_mldsa44_ed25519_peer` | `0400` | PQ-hybrid SSH client key for outbound `--peer-stdio` RPC when local OpenSSH supports `ssh-mldsa44-ed25519` |
| `/etc/kerr.d/id_ed25519_peer` | `0400` | Classical Ed25519 SSH client key (or fallback identity alongside `id_mldsa44_ed25519_peer`) |
| `/etc/kerr.d/peer_known_hosts` | `0600` | Pinned `SHA256` SSH host keys for enrolled pool peers |
| `/etc/kerr.d/pool.key` | `0400` | Legacy V1 symmetric pool key (read-only rolling-upgrade fallback; never created for new V2 pools) |
| `/var/db/kerr/{client}/` | `0700` | Local `zstd` cache (`*_list.zst`) & `KERRIDX1` binary indexes (`*_list.idx`) of verified catalogs |
| `/var/db/kerr/peers/` | `0700` | Peer registry (`peers.json`), `self.p2p.pub` (`0600`), & signed `{peer}.escrow` bundles (`_kerr` owned if `_kerr` exists) |
| `/var/db/kerr/restores/` | `0700` | Default confined destination root (`peer_restore_root`) when `peer_access` is `"sandbox"` |
| `/var/db/kerr/jobs/` | `0700` | Persistent JSON job state + self-wiping `0600` `{job_id}.lease` Glacier wrappers |
| `/var/db/kerr/.kerr_snaps/` | `0700` | Ephemeral read-only snapshot/clone mountpoints (NetBSD ZFS, DragonFly HAMMER2, & Linux NILFS2) |
| `/var/db/kerr/.gc_last` | `0600` | Timestamp stampfile throttling automatic `-J` orphan sweeps to once per 24h |
| `/var/db/kerr/.peer_sync_last` | `0600` | Timestamp stampfile throttling automatic `-J` peer gossip to once per 6h |
| `/var/run/kerr.lock` | `0600` | Mode-aware kernel `flock(2)` lockfile (`-m` bounded 2h wait, `-J` silent skip, TUI/CLI fail-fast) |
| `/var/log/kerr` | `0600` | Operational and cryptographic verification audit log |
| `/etc/dumpdates` | `0664` | OpenBSD, FreeBSD, NetBSD, DragonFly BSD, & illumos incremental level timestamps |
| `/var/lib/dumpdates` | `0664` | Linux `dump(8)`, `xfsdump(8)`, `btrfs`, `zfs`, `vfat`, `nilfs2`, & `cephfs` incremental level timestamps |
| `/var/lib/xfsdump/inventory` | `0755` | Linux `xfsdump(8)` session/media inventory |

### Filesystem Paths Used by Kerr (Plan 9 / 9front)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/amd64/bin/kerr` | `0755` | Main CLI and 4-view interactive terminal UI binary (`plan9/amd64`) |
| `/cfg/kerr/config.json` | `0600` | Target slots (max 2), credentials, peer policy, and default Glacier tier |
| `/cfg/kerr/{client}.key` | `0400` | 128-hex-char master keyfile (256-bit encryption secret + 256-bit MAC key) |
| `/cfg/kerr/{client}.p2p.key` | `0400` | Host P2P private keyset (`ML-KEM-768` + `X25519` KEM & `ML-DSA-44` + `Ed25519` signing seeds) |
| `/cfg/kerr/pool.key` | `0400` | Legacy V1 symmetric pool key (read-only rolling-upgrade fallback) |
| `/cfg/kerr/db/{client}/` | `0700` | Local `zstd` cache (`*_list.zst`) & `KERRIDX1` binary indexes (`*_list.idx`) of verified catalogs |
| `/cfg/kerr/db/peers/` | `0700` | Peer registry (`peers.json`), `self.p2p.pub` (`0600`), & signed `{peer}.escrow` bundles |
| `/cfg/kerr/db/restores/` | `0700` | Default confined destination root for cross-peer restores |
| `/cfg/kerr/db/jobs/` | `0700` | Persistent JSON state & self-wiping `{job_id}.lease` wrappers |
| `/cfg/kerr/db/.gc_last` | `0600` | Timestamp stampfile throttling automatic `-J` orphan sweeps to once per 24h |
| `/cfg/kerr/kerr.lock` | `DMEXCL` | Mode-aware Plan 9 exclusive-open lockfile (`-m` bounded 2h wait, `-J` silent skip, TUI/CLI fail-fast) |
| `/cfg/kerr/dumpdates` | `0664` | Plan 9 `gefs` incremental level timestamps (`#s/gefs...:/mount`) |
| `/sys/log/kerr` | `0600` | Operational and cryptographic verification audit log |

---

## 4. Optional: Building LibreSSL into `/opt/kerr`

On FreeBSD, NetBSD, illumos, and Linux, Kerr works immediately with system OpenSSL (`-chacha20`). If you prefer standalone LibreSSL—for example, so bare-metal shell recovery commands (`openssl enc -chacha`) use the exact same CLI flag as OpenBSD and DragonFly BSD—compile LibreSSL into `/opt/kerr`:

```sh
LIBRESSL_VER="4.4.0"
curl -LO "https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-${LIBRESSL_VER}.tar.gz"
tar xzf "libressl-${LIBRESSL_VER}.tar.gz"
cd "libressl-${LIBRESSL_VER}"

./configure --prefix=/opt/kerr --libdir=/opt/kerr/lib
make -j4
sudo make install
```

Kerr automatically probes `/opt/kerr/bin/openssl` and injects `LD_LIBRARY_PATH=/opt/kerr/lib` exclusively into the `openssl` subprocess environment. You can also override `openssl_bin` and `ld_library_path` explicitly in `/etc/kerr.d/config.json` or TUI View 3.

---

## 5. Backup Target Drivers & Multi-Target Baseline Sync

Every snapshot writes four identical files inside the canonical `kerr/{client}/` namespace on each configured target (while domain-binding `KERR-V2` `HMAC-SHA256` records to the logical `{client}/{filename}` key):

* `{timestamp}_{client}{mount}_{level}.zst.dat` — Compressed, encrypted `dump` / `xfsdump` / `pax` (`bsdtar`, GNU `tar`, or built-in `PAX`) stream
* `{timestamp}_{client}{mount}_{level}.hmac` — Domain-bound `HMAC-SHA256` authentication record for the archive
* `{timestamp}_{client}{mount}_{level}_list.zst.dat` — Compressed, encrypted JSONL file/inode catalog
* `{timestamp}_{client}{mount}_{level}_list.hmac` — Domain-bound `HMAC-SHA256` authentication record for the catalog

### Automatic Multi-Target Baseline Sync & Fallback

For an incremental archive to restore cleanly on any target independently, every configured target must share the exact same `L0 -> ... -> L_parent` baseline chain. Before scanning inodes or launching a dump subprocess, Kerr inspects snapshot inventories across all active targets and silently enforces a four-tier convergence policy:

1. **Explicit Full (`-d 0`):** Always writes a fresh `L0` baseline to all active targets and resets local baseline state.
2. **Last Matching Incremental (`-d 1..9`):** Anchors to the newest incremental (`1 <= level < requested`) that is complete (`Data` + `DataHMAC` + `Catalog` + `CatalogHMAC`) on **every** active target, traces back to a matching `L0` on every active target, and matches local driver state (`dumpdates` / `xfsdump` inventory).
3. **Fallback to Last Matching Full (`L0`):** If matching incrementals are absent or exhausted on any target, falls back to the newest shared `L0` present on all active targets and steps down the effective dump level so any orphaned single-target incremental is cleanly superseded.
4. **Automatic Promotion to New Full (`L0`):** If no shared `L0` exists across all active targets (for example, right after adding a second target or deleting old baselines), Kerr automatically promotes the run to `-d 0` and establishes a synchronized `L0` baseline across all targets.

### Supported Target Types

1. **`s3` (Amazon S3 `DEEP_ARCHIVE` + `STANDARD`):**
   * Streams `.zst.dat` archives directly to S3 Glacier `DEEP_ARCHIVE` and stores `.hmac` + `_list.zst.dat` catalogs in S3 `STANDARD` under `s3://<bucket>/kerr/<client>/`.
   * Automatically aborts failed multipart streams in-process and sweeps crash-orphaned multipart uploads older than 24 hours under `kerr/<client>/` during daily `kerr -J` maintenance (with `s3://<bucket>/kerr/` stale-upload warnings in `kerr -S`).
   * Supports dedicated or shared buckets and prefix-jailed IAM credentials across peers via encrypted target credential escrow (Section 7).

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "KerrListNamespaceOnly",
         "Effect": "Allow",
         "Action": "s3:ListBucket",
         "Resource": "arn:aws:s3:::YOUR-BUCKET-NAME",
         "Condition": {
           "StringLike": {
             "s3:prefix": [
               "kerr",
               "kerr/",
               "kerr/*"
             ]
           }
         }
       },
       {
         "Sid": "KerrBucketMetadataAndMultipartList",
         "Effect": "Allow",
         "Action": [
           "s3:GetBucketLocation",
           "s3:ListBucketMultipartUploads"
         ],
         "Resource": "arn:aws:s3:::YOUR-BUCKET-NAME"
       },
       {
         "Sid": "KerrNamespaceObjectOperations",
         "Effect": "Allow",
         "Action": [
           "s3:GetObject",
           "s3:PutObject",
           "s3:DeleteObject",
           "s3:RestoreObject",
           "s3:AbortMultipartUpload",
           "s3:ListMultipartUploadParts"
         ],
         "Resource": "arn:aws:s3:::YOUR-BUCKET-NAME/kerr/*"
       }
     ]
   }
   ```

2. **`local` (Local Disk, USB, or OS-Mounted NFS / CIFS / 9P):**
   * Writes atomically via same-directory `.tmp` + `fsync` + `rename` under `<path>/kerr/<client>/` (isolating Kerr archives from `lost+found` or other directories at the mount root).
   * Set `"require_mount": true` when pointing `<path>` at an **NFS**, **CIFS/SMB**, **9P**, or removable disk mountpoint so Kerr verifies `<path>` in the live OS mount table and aborts immediately if unmounted instead of filling `/`.
   * Set `"shared_mount": true` when `<path>` is a cluster-shared NFS/CIFS/9P mount accessible across multiple pool peers for cross-peer restores.

3. **`ssh` (Remote POSIX SSH Host):**
   * Streams over system `/usr/bin/ssh` (`-o BatchMode=yes`, TCP keepalives, optional `user`, `port`, and `ssh_key`) on POSIX—or 9front `/bin/ssh` (`-R -T 0`, authenticating via `factotum(4)` with optional `-u user`, `tcp!host!port`, and `-t thumbfile` via `ssh_key`) on Plan 9—into a `0600` `.tmp` file under `<path>/kerr/<client>/` on the remote POSIX host, verifies exact byte count, and commits atomically via `mv -f`.

4. **`ftps` / `ftp` (Pure-Go Explicit FTPS Default):**
   * Connects via Explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P` with TLS 1.2+ session reuse across control and passive `EPSV`/`PASV` data channels), streams `STOR` under `<path>/kerr/<client>/` to a `.tmp` file, verifies `SIZE`, and commits via `RNFR`/`RNTO`.
   * `"tls"` defaults to **`true`** (`ftps`); set `"tls": false` (`ftp`) only if unencrypted FTP transport on an isolated LAN is explicitly desired.

---

## 6. Configuration & Cryptographic Self-Test

### Option A: Interactive Terminal UI Setup (Recommended)

Launch Kerr as `root` on POSIX (`doas` on OpenBSD, `sudo` or `pfexec` on BSD/illumos/Linux), or as the `gefs` admin user inside `vt(1)` / an ANSI SSH console on Plan 9:

```sh
# OpenBSD
doas /usr/local/sbin/kerr

# FreeBSD / NetBSD / DragonFly BSD / illumos / Linux
sudo /usr/local/sbin/kerr

# Plan 9 / 9front (inside vt(1) or serial/SSH ANSI console)
kerr -u
```

Open **View 3 (`TARGETS & SYSTEM CONFIG`)**:

1. Press **`1`** or **`2`** to select **Target Slot 1** or **Target Slot 2**, then press `Enter`/`Space` on **Target Driver** to choose `S3`, `LOCAL`, `SSH`, `FTPS`, `FTP`, or `NONE` (Slot 2).
2. Fill in the target fields and **Client Identifier**.
3. Select **`[ Generate / Verify Client 0400 Keyfile ]`** to atomically create `/etc/kerr.d/{client}.key` (or `/cfg/kerr/{client}.key` on Plan 9) with `0400` permissions from OS CSPRNG.
4. Press **`t`** to run the live `ChaCha20+PBKDF2+HMAC-SHA256` round-trip and test connectivity to all enabled targets.
5. Press **`s`** to atomically write `config.json` (`0600`).

### Option B: Manual `config.json` (Dual-Target + Peer Policy Example)

```json
{
  "targets": [
    {
      "type": "ssh",
      "host": "nas.example.lan",
      "port": 22,
      "user": "backup",
      "path": "/srv/backups",
      "ssh_key": "/root/.ssh/id_ed25519_kerr"
    },
    {
      "type": "s3",
      "bucket": "your-kerr-backup-bucket",
      "region": "ap-southeast-2",
      "access_key_id": "AKIA...",
      "secret_access_key": "YOUR_SECRET_ACCESS_KEY"
    }
  ],
  "client": "myhost",
  "key_path": "/etc/kerr.d/myhost.key",
  "default_tier": "Bulk",
  "peer_trust_mode": "sealed",
  "escrow_target_secrets": true,
  "peer_access": "sandbox",
  "peer_restore_root": "/var/db/kerr/restores",
  "peer_pq_allow_ec_fallback": true
}
```

### Verify Platform Drivers, Crypto, & Targets (`-S`)

```sh
sudo /usr/local/sbin/kerr -S   # OpenBSD: doas /usr/local/sbin/kerr -S | Plan 9: kerr -S
```

**CRITICAL — OFFLINE KEY BACKUP:** Even when replicating encrypted `.escrow` bundles across peers, always keep an offline copy of `/etc/kerr.d/{client}.key` (and your Pool Escrow Passphrase) in an encrypted vault or hardware token.

---

## 7. Distributed Peer Pool, PQ-Hybrid Escrow, & `_kerr` SSH Security

Kerr decouples multi-host recovery into **three roles**—**Controller (`C`)**, **Snapshot Origin (`O`)**, and **Restore Destination (`D`)**—using on-demand SSH stdio RPC (`kerr --peer-stdio`) with **zero network daemons**. On POSIX hosts whose OpenSSH client supports post-quantum hybrid KEX, Kerr automatically prioritizes `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` (with `curve25519-sha256` fallback when `"peer_pq_allow_ec_fallback": true`).

### PQ-Hybrid Key & Target Credential Escrow

Each host maintains a `0400` host P2P private keyset (`/etc/kerr.d/{client}.p2p.key`, `/cfg/kerr/{client}.p2p.key` on Plan 9) containing `ML-KEM-768` + `X25519` key-encapsulation keys and `ML-DSA-44` + `Ed25519` signing keys, and exports two layers into the distributed pool (`/var/db/kerr/peers/`):

1. **Cleartext Operational Metadata (`peers.json` & `self.p2p.pub`):** Hostname, OS/distro/arch, cipher flag (`-chacha` vs `-chacha20`), P2P public keys (`ML-KEM-768`, `X25519`, `ML-DSA-44`, `Ed25519`), live extractor inventory (`bsd-restore`, `ext-restore`, `xfsrestore`, `bsdtar`, `gtar`, `builtin-pax`), mount stream families, and sanitized target URIs.
2. **Signed & Authenticated `.escrow` Envelope (`{client}.escrow`):** Contains `{client}.key` plus (when `"escrow_target_secrets": true`) static S3/FTPS target secrets, authenticated with domain-bound `KERR-V2` `HMAC-SHA256` and a composite **`ML-DSA-44 + Ed25519`** origin signature (protecting against tampered or unsigned downgrade envelopes during unprivileged peer gossip):
   * **`"sealed"` (Default):** Encrypted via `PBKDF2-HMAC-SHA256` (100,000 iterations) + `GoChaCha20` under your **Pool Escrow Passphrase** and signed with Origin's `ML-DSA-44 + Ed25519` identity. While Origin `O` is **online** and `D == O`, Controller `C` delegates catalog decryption and restores directly to `O` over SSH **without ever prompting for the passphrase**. Passphrase unsealing is only requested when `O` is dead/offline or when restoring `O` onto another host (`D != O`), keeping the unsealed key in `C`'s RAM only for that session (and encapsulating transient restore credentials directly to `D`'s `MLKEM768-X25519` public key over `--peer-stdio`). Rotate the passphrase across all cached `.escrow` bundles at any time via `kerr --peer-passwd` or TUI **View 4 (`p`)**.
   * **`"unlocked"`:** Generates a fresh random 512-bit Data Encryption Key per `.escrow` revision and encapsulates it individually to each enrolled peer's **`MLKEM768-X25519`** public key (`HKDF-SHA256` combiner + `ChaCha20-Poly1305` stanza wrapping)—requiring **zero shared symmetric `pool.key`** and allowing compromise-isolated, zero-prompt cross-peer disaster recovery in trusted internal fleets.
   * **Classical Elliptic-Curve Fallback (`peer_pq_allow_ec_fallback`):** Defaults to `true`, permitting `X25519` / `Ed25519` fallback when interoperating with older classical-EC peers (and read-only unsealing of pre-existing V1 `pool.key` envelopes during rolling upgrades). Set `"peer_pq_allow_ec_fallback": false` (or press **`5`** in TUI View 4) to enforce strict PQ-hybrid-only encapsulation, signature verification, and SSH KEX.

### Inbound SSH Privilege Model (`_kerr` Recommended, Not Mandated)

Local CLI, TUI, and `cron` backups run as **`root`** (`glenda`/hostowner on 9front) because OS snapshot mounts, raw `0700` inode walks, and `lchown`/`chflags` commits require kernel privilege. For **inbound peer SSH**, Kerr splits execution into two planes:

* **Plane 1 (Unprivileged Registry & Escrow):** Reads/writes `/var/db/kerr/peers/` (`0700` `_kerr`) with zero privilege escalation.
* **Plane 2 (`kerr --peer-priv` Gate):** Invoked solely for live snapshot delegation and restore job management, governed by root-owned `0600` `/etc/kerr.d/config.json`'s **`peer_access`** tier:
  1. **`"escrow_only"`:** Blocks all `--peer-priv` calls (no `doas`/`sudo` rule even needed). Ideal for internet-facing DMZ hosts that replicate sealed `.escrow` backups with zero inbound root surface.
  2. **`"sandbox"` (Default):** Permits remote catalog browsing and `NEW_PATH` restores confined strictly beneath `peer_restore_root` (`/var/db/kerr/restores/<origin>/`), automatically stripping `setuid`/`setgid` bits and device nodes on commit.
  3. **`"full"`:** Mutual-root cluster mode allowing arbitrary `NEW_PATH` paths and `D == O` `OVERWRITE` restores.

#### Recommended Hardened POSIX Setup (`_kerr` Transport Account)

Generate dedicated peer SSH key(s) (`kerr` View 4 -> **`k`**, creating `/etc/kerr.d/id_mldsa44_ed25519_peer` when local `ssh-keygen` supports PQ-hybrid user keys alongside `/etc/kerr.d/id_ed25519_peer`), then on each POSIX peer:

```sh
# 1. Create unprivileged _kerr transport user (/bin/sh required for sshd forced command)
# OpenBSD:
doas useradd -m -d /var/db/kerr/home -s /bin/sh _kerr
# Linux:
sudo useradd -r -m -d /var/lib/kerr-ssh -s /bin/sh _kerr
# FreeBSD:
sudo pw useradd _kerr -d /var/db/kerr/home -m -s /bin/sh

# 2. Initialize /var/db/kerr/peers ownership & local P2P PQ-hybrid keyset
doas /usr/local/sbin/kerr -S   # or sudo /usr/local/sbin/kerr -S

# 3. Lock ~_kerr/.ssh/authorized_keys (0600) to --peer-stdio only (add id_mldsa44_ed25519_peer.pub if present + id_ed25519_peer.pub):
# restrict,command="/usr/local/sbin/kerr --peer-stdio --peer-caller=workstation" ssh-ed25519 AAAA...

# 4. Add Plane 2 escalation ONLY on hosts using peer_access "sandbox" or "full":
# OpenBSD (/etc/doas.conf):
#   permit nopass _kerr as root cmd /usr/local/sbin/kerr args --peer-priv
# Linux (/etc/sudoers.d/kerr, mode 0440):
#   _kerr ALL=(root) NOPASSWD: /usr/local/sbin/kerr --peer-priv
# illumos (/etc/security/exec_attr):
#   Maintenance and Repair:solaris:cmd:::/usr/local/sbin/kerr:uid=0
```

#### Optional Root Forced-Command Setup (Base BSDs Without `doas` / `sudo`)

`_kerr` is recommended, not mandated. On minimal base installations without `doas` or `sudo`, enroll the peer as `root@host` (`PermitRootLogin forced-commands-only` in `sshd_config`) with the same `restrict,command="/usr/local/sbin/kerr --peer-stdio --peer-caller=..."` restriction in `/root/.ssh/authorized_keys`; `peer_access` (`escrow_only` / `sandbox` / `full`) is still enforced identically in-process.

### Cross-OS Restore Compatibility & Interrupted Restore Cleanup

* **Destination Compatibility Grouping (`d` in View 1):** Automatically classifies every peer into `ORIGIN HOST`, `READY — NATIVE` (strict same-OS matching for BSD `ffs`/`ufs` `dump`/`restore`), `READY — CROSS-OS PAX` (extracting ZFS, Btrfs, HAMMER2, NILFS2, CephFS, Linux `vfat`, and Plan 9 GEFS `PAX` streams on any of the 7 OSes in `NEW_PATH` mode), `NEEDS PACKAGE` (displaying exact `apt`/`dnf`/`pacman`/`apk`/`pkg` commands + `r` re-probe), and `UNSUPPORTED OS`.
* **Detached Workers & Self-Wiping Glacier Leases:** Restores run in detached `--run-job` worker sessions so dropped SSH controller links never abort extraction or strand `.kerr_stage_*` directories. Foreign Glacier jobs wrap origin credentials under `D`'s local `0400` key in `/var/db/kerr/jobs/{job_id}.lease`, wiping with zeros and unlinking automatically on completion, cancellation (`C`), or stale expiry.

---

## 8. Automated Backups & Glacier / Peer Maintenance (`cron`)

Inspect supported filesystems on your host before scheduling backups:

```sh
mount -t ffs                                                     # OpenBSD
mount -t ufs,zfs                                                 # FreeBSD
mount -t ffs,zfs                                                 # NetBSD
mount -t hammer2,ufs                                             # DragonFly BSD
zfs list -o name,mountpoint,mounted                              # illumos
findmnt -t ext2,ext3,ext4,xfs,btrfs,zfs,vfat,nilfs2,ceph,fuse.ceph-fuse  # Linux
ns | grep gefs                                                   # Plan 9 / 9front
```

Kerr coordinates concurrent local runs natively via `/var/run/kerr.lock` (`/cfg/kerr/kerr.lock` on Plan 9), requiring **zero external `flock(1)` wrappers**:

* **Scheduled Dumps (`-m <mount> -d <0..9>`):** Wait up to **2 hours** by default (`"lock_wait_seconds": 7200` in `config.json`) for an active `kerr -J` poll or prior sequential mount dump to complete, failing non-zero to `stderr` only if the lock remains stuck past the wait window.
* **Periodic Maintenance (`kerr -J`):** Treats an already-held lock as a **clean, silent no-op** (`exit 0`, zero `stderr` output), preventing cron alert spam during multi-hour Level 0 dumps or restores.
* **Interactive TUI & Explicit CLI Commands (`kerr`, `-u`, `-r`, `-P`, `-D`):** Fail fast immediately (`kerr: already running (pid X)`) when another local job holds `kerr.lock` (while still permitting TUI launch to monitor or cancel a detached `--run-job` restore worker in View 2).

Add tiered backup schedules and staggered periodic restore/escrow maintenance to `root`'s crontab (`doas crontab -e` or `sudo crontab -e`, or `/cron/$user/cron` via `auth/cron` on 9front using `/amd64/bin/kerr`):

```sh
# Monthly Level 0 full dumps on the 1st of the month (streams to all configured targets)
0  2  1  *  *   /usr/local/sbin/kerr -m / -d 0
15 2  1  *  *   /usr/local/sbin/kerr -m /var -d 0
30 2  1  *  *   /usr/local/sbin/kerr -m /srv/data -d 0

# Weekly Level 1 dumps every Sunday (2nd-31st)
0  3  2-31 * 0  /usr/local/sbin/kerr -m / -d 1
15 3  2-31 * 0  /usr/local/sbin/kerr -m /var -d 1
30 3  2-31 * 0  /usr/local/sbin/kerr -m /srv/data -d 1

# Daily Level 2 incremental dumps Monday-Saturday (exits cleanly if no inodes changed)
0  4  *  * 1-6  /usr/local/sbin/kerr -m / -d 2
10 4  *  * 1-6  /usr/local/sbin/kerr -m /var -d 2
20 4  *  * 1-6  /usr/local/sbin/kerr -m /srv/data -d 2

# Poll queued/thawing restore jobs every 30m (+ daily orphan sweep & 6h peer escrow sync)
25,55 * * * *   /usr/local/sbin/kerr -J
```

---

## 9. Interactive UI & CLI Reference

### Interactive Terminal UI (`kerr` or `kerr -u`)

* **Global Keys**: `Left` / `Right` arrows (or `Tab`) switch across the **4 views**; `?` opens **About Kerr**; `q` or `Ctrl+C` exits cleanly (wiping any unsealed foreign peer keys from RAM).
* **View 1 — Snapshot Browser & Point-in-Time Time-Travel (`1/4`, Default Startup View)**: Renders all backed-up host mountpoints and each mount's merged `L0 -> L1 -> ... -> Ln` full + incremental snapshot chain as a single unified `/` restore tree by default (`Mount: ALL (N)`):
  * `[` and `]` (or `<` / `>`): Step **older** (`[`) or **newer** (`]`) across coalesced host capture dates in `ALL` mode (or single-mount dates when focused on one mount) while preserving expanded directories, marks, and path anchor across merged `L0..Ln` trees.
  * `v`: Open the **Inode Capture History & Date Picker** modal routed automatically to the selected node's owning mount (defaults to **`CAPTURES ONLY`** listing only archives on that mount that actually backed up or deleted the selected path; press **`a`** inside the modal to toggle all mountpoint dates, or `Enter` to jump the browser to that date).
  * `.`: Toggle historical **`[DEL]`** entries diffed from prior `L0` baselines (marking a live directory deliberately leaves `[DEL]` children unmarked unless marked explicitly).
  * `0` / `1`–`9` / `M`: Return to `ALL` unified host VFS (`0`), toggle focus onto a specific backed-up mountpoint (`1`–`9`; pressing the active digit again returns to `ALL`), or cycle `ALL -> mount 1 -> ... -> ALL` (`M`).
  * `h` / `d`: Switch **Origin (`O`)** (`h`, auto-selecting the highest-ranked `READY` target) or open the **Restore Destination (`D`) Picker** (`d`) with multi-mount compatibility badges and package-install hints (`r` re-probes a peer after package install).
  * `Space` / `Enter` / `u`: Expand/collapse directories (`Enter`), mark/unmark files or directory subtrees across grafted mounts (`Space`, or `Enter` on a file), and clear all marks (`u`).
  * `/`: Regex or substring stream-filter across all active mounts in the merged `L0..Ln` VFS (`Enter` expands and jumps to the selected match in the directory tree; `Esc` clears).
  * `m` / `o`: Switch **OVERWRITE** / **NEW_PATH** mode (automatically locked to `NEW_PATH` when `D != O` or `D` uses `sandbox` mode; `o` sets destination path/suffix).
  * `g`: Cycle restore source preference between **`AUTO`** (highest-ranked `READY` target, `config.json` order breaks ties), **`T1`**, and **`T2`**.
  * `t` / `T`: Toggle default Glacier tier (`Bulk` / `Standard`) or submit thaw requests for any frozen archive across all active mounts' `L0..Ln` chains (`T`).
  * `p` / `r`: Pre-index and verify all catalogs across active mountpoints (`p`) or refresh the Origin snapshot inventory (`r`).
  * `x` / `X`: Dispatch detached, HMAC-verified **smart restore** (`x` — plans mount-depth-ordered chronological jobs across all marked mounts, extracting untouched baseline files directly from `L0`, deleted `[DEL]` files from their last surviving archive, or directories across only the `L0..Lk` chain archives containing matching paths, preserving per-mount subpaths in `NEW_PATH` / `SANDBOX` directories and staging inside each mount on `OVERWRITE` so atomic renames never cross `EXDEV` boundaries) or **raw single-archive override** (`X` — extracts strictly from each selected mount's active target archive without baseline synthesis).
  * `i`: Toggle the **Archive Inventory (`SNAPSHOT BROWSER :: ARCHIVES`)** sub-view (`i` or `Esc` returns to the file tree; inside `i`: `g` cycles Target Slot 1 / Slot 2 inventory, `1`–`9`/`0` filters mounts, `T` thaws a single archive, `D` deletes a snapshot bundle with `y` confirmation, and `Enter` opens that date in the browser).
* **View 2 — Jobs & Glacier Monitor (`2/4`)**:
  * `h`: Switch monitored job queue between `self` and any remote Destination peer.
  * `r` / `R` / `C` / `d`: Poll jobs now (`r`), retry failed (`R`), **cancel an active restore worker** (`C`), or remove a finished record (`d`).
* **View 3 — Targets & System Config (`3/4`)**:
  * `1` / `2`: Select **Target Slot 1** or **Target Slot 2**; `Enter`/`Space` edits fields; `t` runs self-tests; `s` saves `0600` `config.json`.
* **View 4 — Peer Pool & Escrow (`4/4`)**:
  * `1`–`5` / `w`: Toggle `peer_trust_mode` (`1`), `escrow_target_secrets` (`2`), `peer_access` (`3`), edit `peer_restore_root` (`4`), toggle `peer_pq_allow_ec_fallback` (`5`), and save config (`w`).
  * `a` / `e` / `D`: Enroll new peer with SSH host-key fingerprint pinning (`a`), edit peer SSH endpoint (`e`), or remove peer (`D`).
  * `t` / `s` / `S`: Probe `--peer-stdio` + `--peer-priv` latency/policy (`t`), sync all peers (`s`), or sync highlighted peer (`S`).
  * `u` / `U`: Unseal highlighted peer's `.escrow` in RAM (`u`) or wipe all unsealed foreign keys from RAM (`U`).
  * `p` / `k` / `h`: Set/rotate Pool Escrow Passphrase (`p`), generate PQ-hybrid + Ed25519 peer SSH keys & view `_kerr` setup guide (`k`), or jump directly to browsing highlighted peer's snapshots in View 1 (`h`).

### Headless CLI Commands

```sh
# Print embedded version and target OS/architecture
kerr --version

# Enroll a peer, list peer pool & P2P PQ posture, sync escrows, or rotate passphrase
kerr --peer-add _kerr@ibex.example.lan
kerr --peer-list
kerr --peer-sync
kerr --peer-passwd

# Dump / simultaneously to all configured targets (max 2)
kerr -m / -d 0

# Restore local archive, full L0..Ln incremental chain (-X), or selective subtrees (-p)
kerr -m /srv/xfsdata -r 2026-11-14_02:30:00_myhost_srv_xfsdata_0.zst.dat -o /srv/xfsdata/restore_test
kerr -m / -r 2026-12-08_02:00:00_nettle__2.zst.dat -X -p home -p root/docker -p root/.ssh

# Cross-peer restore dead peer 'ibex' onto standby OpenBSD peer 'lorax'
kerr -H ibex -R lorax -r 2026-12-05_02:00:00_ibex__var_2.zst.dat -X -o /var/db/kerr/restores/ibex_var

# Cancel an active local or remote (-R peer) restore worker & clean staging
kerr --cancel-job job_20261205_031500_a1b2c3
kerr -R lorax --cancel-job job_20261205_031500_a1b2c3

# Query objects or prune stale incomplete uploads (>1h old)
kerr -q ALL
kerr -c ALL -q MULTIPART
kerr -c ALL -P
```

---

## 10. Emergency Bare-Metal Recovery (Without `kerr` Binary)

Every archive on S3, local disk / NFS / CIFS / 9P, SSH, or FTPS can be manually authenticated and extracted using standard OS utilities (`openssl`, `zstd`, and `restore`, `xfsrestore`, `bsdtar`, or `tar`).

### Step 1: Stage & Verify Domain-Bound `HMAC-SHA256` Before Touching Disk

Copy `.zst.dat` and `.hmac` from `kerr/${CLIENT}/` on your local/NFS/CIFS/9P path (`<path>/kerr/${CLIENT}/`), SSH host (`scp`), FTPS server (`curl --ssl-reqd`), or S3 bucket (`s3://<bucket>/kerr/${CLIENT}/`) into `/tmp`, then verify `KERR-V2` `HMAC-SHA256` (note that `OBJ_KEY` is the logical `${CLIENT}/${ARCHIVE}` key without the outer `kerr/` storage prefix):

```sh
CLIENT="myhost"
ARCHIVE="2026-11-14_02:30:00_myhost_home_0.zst.dat"
OBJ_KEY="${CLIENT}/${ARCHIVE}"
KEYFILE="/etc/kerr.d/${CLIENT}.key"

MAC_HEX=$(tail -c 65 "$KEYFILE" | tr -d '\r\n')
( printf 'KERR-V2\0%s\0' "$OBJ_KEY"; cat "/tmp/${ARCHIVE}" ) | \
  openssl dgst -sha256 -mac HMAC -macopt hexkey:"$MAC_HEX"
```

Confirm the resulting hex digest matches `/tmp/${ARCHIVE%.zst.dat}.hmac` **before** extracting.

### Step 2A: Decrypt & Extract on OpenBSD or DragonFly BSD (Base LibreSSL `-chacha`)

```sh
mkdir -p /mnt/recovery

# For OpenBSD ffs or DragonFly ufs dump archives:
cd /mnt/recovery
head -c 64 "$KEYFILE" | \
  /usr/bin/openssl enc -chacha -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | /sbin/restore -rf -

# For DragonFly HAMMER2 bsdtar pax archives:
head -c 64 "$KEYFILE" | \
  /usr/bin/openssl enc -chacha -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  /usr/bin/zstd -d | /usr/bin/bsdtar --numeric-owner --same-owner -p --acls --xattrs --fflags -S -xf - -C /mnt/recovery
```

### Step 2B: Decrypt & Extract on FreeBSD or NetBSD (Base OpenSSL `-chacha20`)

```sh
CIPHER="-chacha20"   # use "-chacha" if encrypted with LibreSSL
mkdir -p /mnt/recovery

# For FreeBSD ufs or NetBSD ffs dump archives (use -rf - on a fresh partition, or -xyf - into an existing directory):
cd /mnt/recovery
head -c 64 "$KEYFILE" | \
  /usr/bin/openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -dc | /sbin/restore -rf -

# For FreeBSD or NetBSD ZFS bsdtar (/usr/bin/bsdtar or /bin/tar) pax archives:
head -c 64 "$KEYFILE" | \
  /usr/bin/openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -dc | tar --numeric-owner --same-owner -p --acls --xattrs --fflags -S -xf - -C /mnt/recovery
```

### Step 2C: Decrypt & Extract on illumos (`zfs` + OpenSSL 3 `-chacha20`)

```sh
OPENSSL_BIN="/usr/openssl/3/bin/openssl"   # or /usr/bin/openssl on OmniOS
mkdir -p /mnt/recovery

head -c 64 "$KEYFILE" | \
  "$OPENSSL_BIN" enc -chacha20 -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | /bin/bsdtar --numeric-owner --same-owner -p --acls --xattrs -S -xf - -C /mnt/recovery
```

### Step 2D: Decrypt & Extract on Linux (`ext2/3/4`, `xfs`, `btrfs`, `zfs`, `nilfs2`, `cephfs`, or `vfat`)

Set `CIPHER="-chacha20"` when decrypting with OpenSSL, or `CIPHER="-chacha"` when decrypting with LibreSSL:

```sh
CIPHER="-chacha20"   # use "-chacha" if encrypted with LibreSSL
mkdir -p /mnt/recovery

# For ext2 / ext3 / ext4 dump archives:
cd /mnt/recovery
head -c 64 "$KEYFILE" | \
  openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | restore -rf -

# For XFS xfsdump archives:
head -c 64 "$KEYFILE" | \
  openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | xfsrestore -F -J - /mnt/recovery

# For Btrfs, OpenZFS (zfs), NILFS2, CephFS, and vfat PAX tar archives:
head -c 64 "$KEYFILE" | \
  openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | tar --numeric-owner --xattrs --xattrs-include='*' --acls -xpf - -C /mnt/recovery
```

### Step 2E: Cross-Extract Plan 9 (`gefs`) Archives on Any Linux, FreeBSD, NetBSD, or illumos Rescue Host

```sh
mkdir -p /mnt/recovery

# Apply L0 first, then any incremental L1..Ln archives in chronological order:
head -c 64 "$KEYFILE" | \
  openssl enc -chacha20 -pbkdf2 -iter 100000 -salt -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | tar --unlink-first -xf - -C /mnt/recovery
```