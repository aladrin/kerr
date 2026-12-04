![kerr](screenshot.png)
# Kerr

**Kerr** is a single-binary, zero-CGO command-line utility and interactive terminal UI for incremental backups and selective restores across BSD, illumos, Linux, and Plan 9 (9front) systems. It compresses, encrypts, and authenticates native OS filesystem dumps and atomic snapshots in a single pass—streaming simultaneously to **up to 2 targets** across Amazon S3 `DEEP_ARCHIVE`, local disks / OS-mounted NFS, CIFS, & 9P shares, remote SSH hosts, and Explicit FTPS servers.

### Supported Platforms & Filesystems

- **OpenBSD (`openbsd`):** `ffs` (FFS1 / FFS2)
- **FreeBSD (`freebsd`):** `ufs` (UFS1 / UFS2), `zfs` (OpenZFS)
- **NetBSD (`netbsd`):** `ffs` (FFSv1 / FFSv2), `zfs` (ZFS)
- **DragonFly BSD (`dragonfly`):** `hammer2`, `ufs` (UFS1)
- **illumos (`illumos` — OpenIndiana, OmniOS, SmartOS):** `zfs` (OpenZFS)
- **Linux (`linux`):** `ext2`, `ext3`, `ext4`, `xfs`, `btrfs`, `zfs` (OpenZFS)
- **Plan 9 / 9front (`plan9`):** `gefs`

### Planned Platforms & Filesystems

- **OpenBSD (`openbsd`):** `gefs` (once upstream kernel port stabilizes)
- **Oracle Solaris (`solaris`):** `zfs`
- **IBM AIX (`aix`):** `jfs2`
- **Linux (`linux`):** `ceph` / `ceph-fuse` (CephFS), `/boot` & EFI live/LVM2 thin-pool (`dm-thin`) mounts (`vfat`, `f2fs`), `bcachefs`, `nilfs2`, `gpfs` (IBM Storage Scale), `wekafs` (WEKA), `lustre` & `beegfs` (opt-in live subtrees)
- **Enterprise NAS (`nfs` / `nfs4` across Linux, BSD, illumos, & Solaris):** Read-only `.snapshot` / `.snapshots` point-in-time trees (NetApp ONTAP, Amazon FSx, VAST Data, Dell PowerScale)
- **macOS (`darwin`):** `apfs` (Data & user volumes)
- **Windows:** WSL2 (`ext4` / `btrfs` + host `ntfs` / `refs` via VSS) and native Windows (`ntfs`, `refs` data volumes)

See [ROADMAP.md](ROADMAP.md) for more details (including explicit non-goals such as QNX and z/OS).

---

### Key Architecture & Features

- **Security First:** Applies end-to-end encryption using pure-Go `zstd`, `ChaCha20` (`PBKDF2-HMAC-SHA256` with 100,000 iterations via `fd:3` on POSIX SSL hosts, or built-in OpenSSL-wire-compatible `GoChaCha20` on Plan 9), and domain-bound `HMAC-SHA256` authentication records (`KERR-V2`). Everything is encrypted and authenticated before leaving the host, and full-archive `HMAC-SHA256` is verified in staging before any restored file touches live paths.
- **Simultaneous Dual-Target Fan-Out (Max 2 Targets):** Compresses and encrypts the dump stream **once**, fanning ciphertext out concurrently across up to **2 configured targets** (`s3`, `local` / NFS / CIFS / 9P, `ssh`, `ftps`/`ftp`) with strict atomic rollback so partial uploads never commit.
- **Self-Healing Multi-Target Baseline Sync:** Before any incremental dump runs, Kerr audits snapshot chains across all configured targets and silently aligns on the newest shared incremental, falls back to the newest shared `L0` full, or promotes the run to a fresh `L0` full—so adding a second target mid-month converges automatically with zero manual intervention.
- **Automatic Stale Multipart & Temp-File Sweeping:** `kerr -J` automatically runs a lock-guarded once-daily sweep that aborts stranded S3 multipart uploads and removes orphaned `.tmp.kerr.*` files older than 24 hours under `<client>/`, while `kerr -S`, `kerr -q MULTIPART`, and `kerr -P` expose full bucket-wide and on-demand visibility and cleanup.
- **Fast Restores + Deep Cloud Archival:** Pair a fast on-site/LAN target (`local`, NFS/CIFS/9P, `ssh`, or `ftps`) with off-site S3 Glacier `DEEP_ARCHIVE`. Restores automatically pull from the fastest `READY` target with zero thaw wait while keeping encrypted off-site disaster copies in Glacier.
- **Native OS Snapshot & Dump Integration:** Uses native kernel snapshots and battle-tested OS dump/archive streams (`dump`/`restore`, `xfsdump`/`xfsrestore`, `zfs snapshot`, `hammer2 snapshot`, `btrfs subvolume snapshot`, `gefs` `adm/ctl` snapshots, and `pax` via `bsdtar`, GNU `tar`, or Go's built-in `archive/tar`) rather than reinventing filesystem metadata traversal.
- **Zero Dependencies:** Compiles as a completely static binary (`CGO_ENABLED=0`), requiring zero CGO or external C libraries and cross-compiling cleanly across all 7 supported operating systems from a single checkout.

### Terminal Interface Layout

The interactive terminal UI is organized into four main views (plus an **About Kerr** dialog via `a` or `?`):
1. **Dump Timeline:** View and manage historical snapshot chains across mountpoints, client hosts, and Target Slots (`g` switches between Target 1 and Target 2).
2. **Snapshot Browser:** Interactively browse directory trees, compare file versions across dates, and mark individual files or folders for restore.
3. **Jobs & Glacier Monitor:** Track and execute queued restore jobs across local, SSH, FTPS, and thawing Glacier targets.
4. **Targets & System Config:** Configure Target Slot 1 and Target Slot 2 (`s3`, `local`, `ssh`, `ftps`/`ftp`), keyfiles, and run live cryptographic and target connectivity self-tests.

### Emergency Recovery

Because Kerr wraps standard OS streams and ciphers, you do not need the `kerr` binary to salvage data during a bare-metal disaster—archives from any target (including Plan 9 `gefs` `PAX` archives) can be manually authenticated, decrypted, and extracted using generic `openssl`, `zstd`, and `restore`/`xfsrestore`/`bsdtar`/`tar` commands (see Section 9).

---

## 1. Platform Support & Runtime Requirements

### OpenBSD
Kerr requires **zero third-party packages or ports at runtime** on OpenBSD—only standard base utilities:
- **Supported Filesystems:** `ffs` (FFS1 / FFS2) via base `/sbin/dump` and `/sbin/restore`
- **SSL / Crypto Engine:** OpenBSD base **LibreSSL** (`/usr/bin/openssl`, `-chacha`)
- **SSH Target Client:** OpenBSD base **OpenSSH** (`/usr/bin/ssh`)
- **Dump State:** `/etc/dumpdates`

### FreeBSD
Kerr requires **zero third-party packages or ports at runtime** on FreeBSD (14.x / 15.x)—only standard base utilities:
- **Supported Filesystems:**
  - `ufs` (UFS1 / UFS2) via base `/sbin/dump` and `/sbin/restore` (uses `-L` live `mksnap_ffs(8)` snapshots automatically on read-write non-SU+J mounts; logs a notice and runs a live dump without `-L` when `MNT_SUJ` journaled soft-updates are enabled)
  - `zfs` (OpenZFS) dataset roots via atomic base `/sbin/zfs snapshot` (`<mount>/.zfs/snapshot/...`) and base `/usr/bin/bsdtar` (`--format pax` preserving NFSv4 & POSIX.1e ACLs, user extended attributes, BSD `chflags` including `schg`/`uchg`, sparse holes via `-S`, and numeric owners without crossing child dataset boundaries)
- **SSL / Crypto Engine:** FreeBSD base **OpenSSL 3.x** (`/usr/bin/openssl`, `-chacha20`) or optional LibreSSL (`/opt/kerr/bin/openssl`, `-chacha`)
- **SSH Target Client:** FreeBSD base **OpenSSH** (`/usr/bin/ssh`)
- **Dump State:** `/etc/dumpdates`

### NetBSD
Kerr requires **zero third-party packages at runtime** on NetBSD (9.x / 10.x+)—only standard base utilities:
- **Supported Filesystems:**
  - `ffs` (FFSv1 / FFSv2, including `NAME=` DK wedges) via base `/sbin/dump` (automatically enabling `-X` kernel `fss(4)` live filesystem snapshots when `/dev/fss*` is present) and `/sbin/restore`
  - `zfs` (ZFS) dataset roots via atomic base `/sbin/zfs snapshot` paired with an ephemeral `readonly=on` clone mounted under `/var/db/kerr/.kerr_snaps/` and base `/bin/tar` (`bsdtar` `--format pax` with `--acls`, `--xattrs`, `--fflags`, and `-S` sparse extraction, avoiding NetBSD `zfs_ctldir` `.zfs/snapshot` unmount bugs)
- **SSL / Crypto Engine:** NetBSD base **OpenSSL** (`/usr/bin/openssl`, `-chacha20`) or optional LibreSSL/pkgsrc override (`/opt/kerr/bin/openssl`, `/usr/pkg/bin/openssl`)
- **SSH Target Client:** NetBSD base **OpenSSH** (`/usr/bin/ssh`)
- **Dump State:** `/etc/dumpdates` (hardcoded by NetBSD `/sbin/dump` on `ffs`)

### DragonFly BSD
Kerr requires **zero third-party packages at runtime** on DragonFly BSD (6.4+)—only standard base utilities:
- **Supported Filesystems:**
  - `hammer2` PFS mounts via atomic base `/sbin/hammer2 snapshot`, ephemeral read-only PFS mount (`/sbin/mount_hammer2 -o ro` under `/var/db/kerr/.kerr_snaps/`), and base `/usr/bin/bsdtar` (`--format pax` preserving `uchg`/`schg`/`nounlink` BSD `chflags`, xattrs, ACLs, and sparse holes, with automatic `pfs-delete` teardown and crash-sweep cleanup)
  - `ufs` (UFS1) partitions via base `/sbin/dump` (`-B` single-stream) and `/sbin/restore`
- **SSL / Crypto Engine:** DragonFly BSD base **LibreSSL** (`/usr/bin/openssl`, `-chacha` — wire-compatible with OpenBSD) or optional OpenSSL override (`/opt/kerr/bin/openssl`, `/usr/local/bin/openssl`)
- **SSH Target Client:** DragonFly BSD base **OpenSSH** (`/usr/bin/ssh`)
- **Dump State:** `/etc/dumpdates`

### illumos (OpenIndiana, OmniOS, SmartOS)
Kerr parses `/etc/mnttab` natively in pure Go (preserving ZFS dataset names with spaces and rejecting `lofs` loopback mounts):
- **Supported Filesystems:**
  - `zfs` (OpenZFS) dataset roots via atomic `/sbin/zfs snapshot` (`<mount>/.zfs/snapshot/...`) and `libarchive` `bsdtar` (preferred; natively preserves ZFS NFSv4 ACLs, extended attributes, and `SEEK_HOLE` sparse files on illumos) or GNU `gtar` (`TarGNU` fallback)
- **SSL / Crypto Engine:** Automatically discovers **OpenSSL 3.x / 1.1+** or **LibreSSL** across `/opt/kerr/bin/openssl`, `/usr/openssl/3/bin/openssl` (OpenIndiana), `/opt/ooce/bin/openssl` (OmniOS), `/opt/local/bin/openssl` (SmartOS), and `/usr/bin/openssl`, automatically skipping legacy Solaris/illumos OpenSSL 1.0.2 binaries that lack `ChaCha20` + `PBKDF2`
- **SSH Target Client:** System **OpenSSH** (`/usr/bin/ssh`)
- **Dump State:** `/etc/dumpdates`

```sh
# OpenIndiana Hipster (ensure libarchive bsdtar is present alongside base OpenSSL 3 & ZFS)
pfexec pkg install archiver/libarchive

# OmniOS (base OpenSSL 3 + ZFS included; install bsdtar from extra.omnios or GNU tar)
pfexec pkg install gnu-tar
```

### Linux
Kerr automatically detects filesystem types from `/proc/self/mountinfo` and selects the matching dump/restore driver and SSL provider:
- **Supported Filesystems:**
  - `ext2`, `ext3`, `ext4` via `dump(8)` and `restore(8)`
  - `xfs` via `xfsdump(8)` and `xfsrestore(8)` (auto-detected on restore via the `xFSdump0` stream magic header)
  - `btrfs` subvolume roots via atomic read-only `btrfs subvolume snapshot -r` and GNU `tar(1)` (`--format=pax` with xattrs, ACLs, numeric owners, and automatic snapshot cleanup; auto-detected on restore via the `ustar` header without crossing child subvolume boundaries)
  - `zfs` (OpenZFS) dataset roots via atomic `zfs snapshot` (`<mount>/.zfs/snapshot/...`) and GNU `tar(1)` (`--format=pax` with xattrs, POSIX ACLs, sparse files, numeric owners, and automatic snapshot cleanup without crossing child dataset boundaries)
- **SSL / Crypto Engine:** Works with either system **OpenSSL** (`-chacha20`) or **LibreSSL** (`-chacha`, including automatic detection of `/opt/kerr/bin/openssl` + `/opt/kerr/lib`)
- **Dump State:** `/var/lib/dumpdates` (including subvolume-qualified `/dev/sdXN[/subvol]` entries for `btrfs` and dataset entries for `zfs`) and `/var/lib/xfsdump/inventory`

#### Installing Runtime Tools on Linux

Install `openssl` plus `dump` (for `ext2`/`ext3`/`ext4`), `xfsdump` (for `xfs`), `btrfs-progs` + GNU `tar` (for `btrfs`), `zfsutils-linux` / `zfs` + GNU `tar` (for `zfs`), and `openssh-client` (if using `ssh` targets):

```sh
# Debian / Ubuntu (append zfsutils-linux if backing up ZFS datasets)
sudo apt update && sudo apt install -y openssl openssh-client dump xfsdump btrfs-progs tar

# RHEL / Rocky / AlmaLinux / Fedora
sudo dnf install -y openssl openssh-clients dump xfsdump btrfs-progs tar

# Arch Linux
sudo pacman -S --needed openssl openssh dump xfsdump btrfs-progs tar

# Alpine Linux
sudo apk add openssl openssh-client dump xfsdump btrfs-progs tar
```

### Plan 9 / 9front (`plan9`)
Kerr requires **zero third-party packages at runtime** on 9front (`amd64`):
- **Supported Filesystems:**
  - `gefs` (`gefs(4)` / `gefs(8)`) branches discovered from `/proc/<pid>/ns` (`#s/gefs...` / `/srv/gefs...`). Kerr temporarily mounts the `adm` tree to inspect `adm/status` (reaping any stale `kerr_<deadpid>_*` snapshots left by an interrupted run), writes `sync` and `snap <branch> kerr_<pid>_<ns>` at offset 0 to `adm/ctl`, mounts the read-only snapshot via the permissive `%kerr_<pid>_<ns>` attach specifier, streams via Kerr's built-in Go `archive/tar` (`FormatPAX`) engine (preserving `0400` read-only permissions, `DMAPPEND`, `DMEXCL`, `DMTMP`, `mtime`, and Plan 9 `uid`/`gid`/`muid` metadata via `syscall.Dir` / `Wstat`), and deletes the snapshot via `delsnap` (with retry backoff for async kernel `Tclunk` drain)
- **SSL / Crypto Engine:** Built-in pure-Go **`GoChaCha20`** (`stdlib PBKDF2-SHA256 + EVP_chacha20`, `-chacha20`), 100% wire-compatible with `openssl enc -chacha20 -pbkdf2 -iter 100000 -salt` on Linux, FreeBSD, NetBSD, and illumos; loads `/sys/lib/tls/ca.pem` automatically for `s3` and verified `ftps` targets
- **SSH Target Client:** 9front base `/bin/ssh` (`-R -T 0`, authenticating via `factotum(4)` with optional `-u user`, `-t thumbfile` via `ssh_key`, and `tcp!host!port` dial strings when `port` is non-22) streaming to POSIX SSH backup hosts
- **Console & TUI:** Headless CLI flags run directly in `rc`; the interactive 4-view TUI runs over `/dev/cons` + `/dev/consctl` (`rawon`) inside `vt(1)` or serial/SSH ANSI consoles (launch with `kerr -u`, or set `TERM=xterm-256color` for bare `kerr`)
- **Dump State & Lock:** `/cfg/kerr/dumpdates` and `/cfg/kerr/kerr.lock` (`DMEXCL`)

> **Note on OpenSSL / `GoChaCha20` vs. LibreSSL Stream Interoperability:**  
> OpenSSL (`enc -chacha20`, default on FreeBSD, NetBSD, illumos, and Linux) and Plan 9's built-in `GoChaCha20` (`-chacha20`) share the exact same `Salted__` + PBKDF2-100k + `EVP_chacha20` wire layout—archives written on 9front decrypt directly with OpenSSL on Linux/BSD/illumos and vice versa. LibreSSL (`enc -chacha`, base on OpenBSD and DragonFly BSD) uses a different internal IV/counter layout in `openssl enc`. If you intend to browse or decrypt POSIX backups interchangeably with OpenBSD/DragonFly hosts using LibreSSL, install LibreSSL into `/opt/kerr` (see Section 4); Kerr automatically prefers `/opt/kerr/bin/openssl` when present.

---

## 2. Building from Source & Automatic Versioning

### Build Requirements
- **Go 1.25 or newer** (or Go 1.22+ with `GOTOOLCHAIN=auto`)
- **POSIX `make`** (BSD `/usr/bin/make` or GNU `make`)
- **Git**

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

Because Kerr uses `CGO_ENABLED=0`, pure-Go `zstd`, `PAX`, and FTPS, `golang.org/x/sys/unix` on POSIX, and Go's standard-library `syscall` on Plan 9, you can cross-compile release binaries across all 7 operating systems from any workstation:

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
doas mkdir -p -m 0700 /etc/kerr.d /var/db/kerr /var/db/kerr/jobs
```

### FreeBSD, NetBSD, DragonFly BSD, illumos, & Linux Installation

```sh
make
sudo make install
sudo mkdir -p -m 0700 /etc/kerr.d /var/db/kerr /var/db/kerr/jobs
```

Package maintainers can override `PREFIX` (default `/usr/local`), `SBINDIR` (default `$(PREFIX)/sbin`), and `DESTDIR` (for example, `make DESTDIR=/tmp/pkg PREFIX=/usr install`).

### Plan 9 / 9front Installation

Copy the cross-compiled `plan9/amd64` binary to `/amd64/bin/kerr` and create `/cfg/kerr` as the `gefs` administrative user (for example, `glenda` or a member of `adm` on the file server):

```rc
cp kerr /amd64/bin/kerr
chmod +x /amd64/bin/kerr
mkdir -p /cfg/kerr /cfg/kerr/db /cfg/kerr/db/jobs
chmod 700 /cfg/kerr /cfg/kerr/db /cfg/kerr/db/jobs
```

### Filesystem Paths Used by Kerr (POSIX)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/usr/local/sbin/kerr` | `0755` | Main CLI and interactive terminal UI binary |
| `/etc/kerr.d/config.json` | `0600` | Target slots (max 2), credentials, SSL paths, and default Glacier tier |
| `/etc/kerr.d/{client}.key` | `0400` | 128-hex-char master keyfile (256-bit encryption secret + 256-bit MAC key) |
| `/var/db/kerr/{client}/` | `0700` | Local `zstd` cache of HMAC-verified snapshot catalogs |
| `/var/db/kerr/jobs/` | `0700` | Persistent JSON state for queued and thawing restore jobs |
| `/var/db/kerr/.kerr_snaps/` | `0700` | Ephemeral read-only snapshot/clone mountpoints (NetBSD ZFS & DragonFly HAMMER2) |
| `/var/db/kerr/.gc_last` | `0600` | Timestamp stampfile throttling automatic `-J` orphan sweeps to once per 24h |
| `/var/run/kerr.lock` | `0600` | Kernel `flock(2)` lockfile preventing concurrent local dump/restore/prune runs |
| `/var/log/kerr` | `0600` | Operational and cryptographic verification audit log |
| `/etc/dumpdates` | `0664` | OpenBSD, FreeBSD, NetBSD, DragonFly BSD, & illumos incremental level timestamps |
| `/var/lib/dumpdates` | `0664` | Linux `dump(8)`, `xfsdump(8)`, `btrfs`, & `zfs` incremental level timestamps |
| `/var/lib/xfsdump/inventory` | `0755` | Linux `xfsdump(8)` session/media inventory |

### Filesystem Paths Used by Kerr (Plan 9 / 9front)

| Path | Mode | Purpose |
| :--- | :--- | :--- |
| `/amd64/bin/kerr` | `0755` | Main CLI and interactive terminal UI binary (`plan9/amd64`) |
| `/cfg/kerr/config.json` | `0600` | Target slots (max 2), credentials, and default Glacier tier |
| `/cfg/kerr/{client}.key` | `0400` | 128-hex-char master keyfile (256-bit encryption secret + 256-bit MAC key) |
| `/cfg/kerr/db/{client}/` | `0700` | Local `zstd` cache of HMAC-verified snapshot catalogs |
| `/cfg/kerr/db/jobs/` | `0700` | Persistent JSON state for queued and thawing restore jobs |
| `/cfg/kerr/db/.gc_last` | `0600` | Timestamp stampfile throttling automatic `-J` orphan sweeps to once per 24h |
| `/cfg/kerr/kerr.lock` | `DMEXCL` | Plan 9 exclusive-open lockfile preventing concurrent local runs |
| `/cfg/kerr/dumpdates` | `0664` | Plan 9 `gefs` incremental level timestamps (`#s/gefs...:/mount`) |
| `/sys/log/kerr` | `0600` | Operational and cryptographic verification audit log |

---

## 4. Optional: Building LibreSSL into `/opt/kerr`

On FreeBSD, NetBSD, illumos, and Linux, Kerr works immediately with system OpenSSL (`-chacha20`). If you prefer LibreSSL—for example, to maintain 100% cipher stream compatibility with OpenBSD and DragonFly BSD hosts—compile LibreSSL into `/opt/kerr`:

```sh
LIBRESSL_VER="4.4.0"
curl -LO "[https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-$](https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/libressl-$){LIBRESSL_VER}.tar.gz"
tar xzf "libressl-${LIBRESSL_VER}.tar.gz"
cd "libressl-${LIBRESSL_VER}"

./configure --prefix=/opt/kerr --libdir=/opt/kerr/lib
make -j4
sudo make install
```

Kerr automatically probes `/opt/kerr/bin/openssl` and injects `LD_LIBRARY_PATH=/opt/kerr/lib` exclusively into the `openssl` subprocess environment. You can also override `openssl_bin` and `ld_library_path` explicitly in `/etc/kerr.d/config.json` or TUI View 4.

---

## 5. Backup Target Drivers & Multi-Target Baseline Sync

Every snapshot writes four identical files under `{client}/` on each configured target:
- `{timestamp}_{client}{mount}_{level}.zst.dat` — Compressed, encrypted `dump` / `xfsdump` / `pax` (`bsdtar`, GNU `tar`, or Plan 9 built-in `PAX`) stream
- `{timestamp}_{client}{mount}_{level}.hmac` — Domain-bound `HMAC-SHA256` authentication record for the archive
- `{timestamp}_{client}{mount}_{level}_list.zst.dat` — Compressed, encrypted JSONL file/inode catalog
- `{timestamp}_{client}{mount}_{level}_list.hmac` — Domain-bound `HMAC-SHA256` authentication record for the catalog

### Automatic Multi-Target Baseline Sync & Fallback

For an incremental archive to restore cleanly on any target independently, every configured target must share the exact same `L0 -> ... -> L_parent` baseline chain. Before scanning inodes or launching a dump subprocess, Kerr inspects snapshot inventories across all active targets and silently enforces a four-tier convergence policy:

1. **Explicit Full (`-d 0`):** Always writes a fresh `L0` baseline to all active targets and resets local baseline state.
2. **Last Matching Incremental (`-d 1..9`):** Anchors to the newest incremental (`1 <= level < requested`) that is complete (`Data` + `DataHMAC` + `Catalog` + `CatalogHMAC`) on **every** active target, traces back to a matching `L0` on every active target, and matches local driver state (`dumpdates` / `xfsdump` inventory).
3. **Fallback to Last Matching Full (`L0`):** If matching incrementals are absent or exhausted on any target, falls back to the newest shared `L0` present on all active targets and steps down the effective dump level so any orphaned single-target incremental is cleanly superseded.
4. **Automatic Promotion to New Full (`L0`):** If no shared `L0` exists across all active targets (for example, right after adding a second target or deleting old baselines), Kerr automatically promotes the run to `-d 0` and establishes a synchronized `L0` baseline across all targets.

### Supported Target Types

1. **`s3` (Amazon S3 `DEEP_ARCHIVE` + `STANDARD`):**
  - Streams `.zst.dat` archives directly to S3 Glacier `DEEP_ARCHIVE` and stores `.hmac` + `_list.zst.dat` catalogs in S3 `STANDARD`.
  - Automatically aborts failed multipart streams in-process and sweeps crash-orphaned multipart uploads older than 24 hours under `<client>/` during daily `kerr -J` maintenance (with bucket-wide stale-upload warnings in `kerr -S`). For shared buckets that may also hold retired host prefixes, an optional 7-day `AbortIncompleteMultipartUpload` S3 Bucket Lifecycle rule provides an additional account-level backstop.
  - Attach the following least-privilege IAM policy to the backup user or instance role (replace `YOUR-BUCKET-NAME`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KerrBucketList",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:ListBucketMultipartUploads",
        "s3:GetBucketLocation"
      ],
      "Resource": "arn:aws:s3:::YOUR-BUCKET-NAME"
    },
    {
      "Sid": "KerrObjectOperations",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:RestoreObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": "arn:aws:s3:::YOUR-BUCKET-NAME/*"
    }
  ]
}
```

2. **`local` (Local Disk, USB, or OS-Mounted NFS / CIFS / 9P):**
  - Writes atomically via same-directory `.tmp` + `fsync` + `rename` under `<path>/<client>/`.
  - Set `"require_mount": true` when pointing `<path>` at an **NFS**, **CIFS/SMB**, **9P**, or removable/secondary `gefs` mountpoint so Kerr verifies the live OS mount table (`/proc/self/mountinfo` on Linux, `/etc/mnttab` on illumos, `getfsstat(2)` on FreeBSD & DragonFly BSD, `/sbin/mount` on OpenBSD & NetBSD, `/proc/<pid>/ns` on Plan 9) and aborts immediately if the share is unmounted instead of filling `/`.

3. **`ssh` (Remote POSIX SSH Host):**
  - Streams over system `/usr/bin/ssh` (`-o BatchMode=yes`, optional `user`, `port`, and `ssh_key`) on POSIX—or 9front `/bin/ssh` (`-R -T 0`, authenticating via `factotum(4)` with optional `-u user`, `tcp!host!port`, and `-t thumbfile` via `ssh_key`) on Plan 9—into a `0600` `.tmp` file on the remote POSIX host, verifies exact byte count, and commits atomically via `mv -f`.

4. **`ftps` / `ftp` (Pure-Go Explicit FTPS Default):**
  - Connects via Explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P` with TLS 1.2+ session reuse across control and passive `EPSV`/`PASV` data channels), streams `STOR` to a `.tmp` file, verifies `SIZE`, and commits via `RNFR`/`RNTO`.
  - `"tls"` defaults to **`true`** (`ftps`); set `"tls": false` (`ftp`) only if unencrypted FTP transport on an isolated LAN is explicitly desired.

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

Open **View 4 (`TARGETS & SYSTEM CONFIG`)**:
1. Press **`1`** or **`2`** to select **Target Slot 1** or **Target Slot 2**, then press `Enter`/`Space` on **Target Driver** to choose `S3`, `LOCAL`, `SSH`, `FTPS`, `FTP`, or `NONE` (Slot 2).
2. Fill in the target fields and **Client Identifier**.
3. Select **`[ Generate / Verify Client 0400 Keyfile ]`** to atomically create `/etc/kerr.d/{client}.key` (or `/cfg/kerr/{client}.key` on Plan 9) with `0400` permissions from OS CSPRNG.
4. Press **`t`** to run the live `ChaCha20+PBKDF2+HMAC-SHA256` round-trip and test connectivity to all enabled targets.
5. Press **`s`** to atomically write `config.json` (`0600`).

### Option B: Manual `config.json` (Dual-Target Example)

Kerr supports up to **2 targets** in `"targets"` inside `/etc/kerr.d/config.json` on POSIX or `/cfg/kerr/config.json` on Plan 9 (existing single-target configs using top-level `"bucket"` / `"region"` remain 100% backward-compatible):

```json
{
  "targets": [
    {
      "type": "ssh",
      "host": "nas.example.lan",
      "port": 22,
      "user": "backup",
      "path": "/srv/backups/kerr",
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
  "default_tier": "Bulk"
}
```

Additional target object examples for `"targets"`:

```json
{
  "type": "local",
  "path": "/mnt/nfs_backups/kerr",
  "require_mount": true
}
```

```json
{
  "type": "ftps",
  "host": "ftps.example.lan",
  "port": 21,
  "user": "kerrbackup",
  "password": "YOUR_FTPS_PASSWORD",
  "path": "/backups/kerr",
  "tls": true,
  "insecure_skip_verify": false
}
```

### Verify Platform Drivers, Crypto, & Targets (`-S`)

Run `-S` on each host after installation:

```sh
sudo /usr/local/sbin/kerr -S   # OpenBSD: doas /usr/local/sbin/kerr -S | Plan 9: kerr -S
```

Example output with dual targets (`SSH` + `S3`):

```text
version    : 0.2.16 (freebsd/amd64)
platform   : FreeBSD (dumpdates=/etc/dumpdates)
crypto     : PASS — OpenSSL 3.0.12 24 Oct 2023 (/usr/bin/openssl, -chacha20 + PBKDF2-100k + HMAC-SHA256)
keyfile    : /etc/kerr.d/myhost.key [verified, id=4d91bc07a213]
ufs dump   : READY — /sbin/dump
ufs restore: READY — /sbin/restore
zfs        : READY — /sbin/zfs
bsdtar     : READY — /usr/bin/bsdtar (bsdtar)
target 1   : PASS — ssh://backup@nas.example.lan/srv/backups/kerr/myhost/ (SSH reachable)
target 2   : PASS — s3://your-kerr-backup-bucket/myhost/ (S3 reachable)
multipart  : PASS — 0 incomplete multipart uploads in s3://your-kerr-backup-bucket/
```

**CRITICAL — OFFLINE KEY BACKUP:** Copy `/etc/kerr.d/{client}.key` (or `/cfg/kerr/{client}.key` on Plan 9) to secure offline storage (such as an encrypted vault or hardware token). Without this 128-character hex keyfile, archives cannot be decrypted or authenticated.

---

## 7. Automated Backups & Glacier Thaw Polling (`cron`)

Inspect supported filesystems on your host before scheduling backups:

```sh
# OpenBSD (FFS)
mount -t ffs

# FreeBSD (UFS & OpenZFS)
mount -t ufs,zfs

# NetBSD (FFSv1/FFSv2 & ZFS)
mount -t ffs,zfs

# DragonFly BSD (HAMMER2 & UFS1)
mount -t hammer2,ufs

# illumos (OpenZFS datasets)
zfs list -o name,mountpoint,mounted

# Linux (ext2/ext3/ext4, XFS, Btrfs subvolumes, & OpenZFS datasets)
findmnt -t ext2,ext3,ext4,xfs,btrfs,zfs

# Plan 9 / 9front (mounted GEFS branches in current namespace)
ns | grep gefs
```

Add tiered backup schedules and periodic restore job polling to `root`'s crontab (`doas crontab -e` or `sudo crontab -e`, or `/cron/$user/cron` via `auth/cron` on 9front using `/amd64/bin/kerr`):

```cron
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

# Poll queued/thawing restore jobs every 30 minutes (+ automatic once-daily stale orphan sweep)
*/30 * * * *    /usr/local/sbin/kerr -J
```

---

## 8. Interactive UI & CLI Reference

### Interactive Terminal UI (`kerr` or `kerr -u`)

- **Global Keys**: `Left` / `Right` arrows (or `Tab`) switch across the 4 views; `a` or `?` opens the **About Kerr** version dialog; `q` or `Ctrl+C` exits cleanly.
- **View 1 — Dump Timeline**:
  - `g`: Switch active timeline between **Target Slot 1** and **Target Slot 2**.
  - `1`–`9`: Quick-filter by mountpoint (`0` shows `ALL`).
  - `/`: Regex or substring filter across snapshots.
  - `c`: Cycle or enter another client hostname prefix on the active target.
  - `t` / `T`: Toggle default Glacier tier (`Bulk` / `Standard`) or submit a thaw request (`T`) for the highlighted archive.
  - `D`: Delete the highlighted snapshot bundle from the active target (requires `y` confirmation).
  - `Enter`: Load the snapshot's catalog into the Snapshot Browser.
- **View 2 — Snapshot Browser & Time-Travel**:
  - `[` and `]`: Step **older** (`[`) or **newer** (`]`) across dump dates for the active mountpoint while keeping your cursor anchored on the current file/folder and updating the `[ VERSIONS ]` strip.
  - `p`: Preload and verify all catalogs for the active mountpoint so `[ VERSIONS ]` populates across all dates.
  - `g`: Cycle restore source preference between **`AUTO`** (fastest `READY` target: `local` -> `ssh` -> `ftps` -> `s3`), **`T1`**, and **`T2`**.
  - `Enter`: Expand/collapse directories (or jump to the highlighted item inside the tree when a `/` filter is active).
  - `Space` / `u`: Toggle `[✓]` restore marks on individual files or entire directory subtrees (`u` clears all marks).
  - `m` / `o`: Switch between **OVERWRITE** and **NEW_PATH** restore modes (`o` sets the alternate filename, target directory, or suffix such as `.restored`).
  - `x` / `X`: Queue and start a staged, HMAC-verified restore (`restore`, `xfsrestore`, `tar` / `bsdtar`, or built-in Plan 9 `PAX`) for the active snapshot (`x`) or the full chronological `L0 -> Ln` dump chain (`X`).
- **View 3 — Jobs & Glacier Monitor**:
  - `r`: Poll target status and run ready jobs immediately.
  - `R` / `d`: Retry a failed job (`R`) or remove a finished job record (`d`).
- **View 4 — Targets & System Config**:
  - `1` / `2`: Select **Target Slot 1** or **Target Slot 2** for editing.
  - `Enter` / `Space`: Cycle target driver (`s3`, `local`, `ssh`, `ftps`, `ftp`, `none`), edit target/system fields, or open **About Kerr**; `t` runs crypto + multi-target self-tests; `s` saves `config.json` (`0600`).

### Headless CLI Commands

```sh
# Print embedded version and target OS/architecture
kerr --version

# Dump / (or /n/gefsdata on Plan 9; simultaneously streams to all configured targets, max 2)
kerr -m / -d 0

# Query objects across all configured targets (or restrict to Target Slot 2 with -g 2)
kerr -q ALL
kerr -g 2 -q DEEP_ARCHIVE

# Inspect incomplete S3 multipart uploads & stranded temp files (for local client or ALL prefixes)
kerr -q MULTIPART
kerr -c ALL -q MULTIPART

# Abort/remove stale incomplete uploads & temp files older than 1h (when local kerr.lock is idle)
kerr -P
kerr -c ALL -P

# Restore a full archive (auto-selects fastest READY target, or pin Target Slot 2 with -g 2)
kerr -m /srv/xfsdata -r 2026-11-14_02:30:00_myhost_srv_xfsdata_0.zst.dat -o /srv/xfsdata/restore_test
kerr -g 2 -m /srv/xfsdata -r 2026-11-14_02:30:00_myhost_srv_xfsdata_0.zst.dat -t Standard -o /srv/xfsdata/restore_test

# Delete an obsolete snapshot bundle from all configured targets (or single slot via -g 1|2)
kerr -D 2026-11-14_02:30:00_myhost_srv_xfsdata_0
```

---

## 9. Emergency Bare-Metal Recovery (Without `kerr` Binary)

Every archive on S3, local disk / NFS / CIFS / 9P, SSH, or FTPS can be manually authenticated and extracted using standard OS utilities (`openssl`, `zstd`, and `restore`, `xfsrestore`, `bsdtar`, or `tar`).

### Step 1: Stage & Verify Domain-Bound `HMAC-SHA256` Before Touching Disk

Copy `.zst.dat` and `.hmac` from your local/NFS/CIFS/9P path, SSH host (`scp`), FTPS server (`curl --ssl-reqd`), or S3 bucket into `/tmp`, then verify `KERR-V2` `HMAC-SHA256`:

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

### Step 2D: Decrypt & Extract on Linux (`ext2/3/4`, `xfs`, `btrfs`, or `zfs`)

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

# For Btrfs and OpenZFS (zfs) tar archives:
head -c 64 "$KEYFILE" | \
  openssl enc "$CIPHER" -pbkdf2 -iter 100000 -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | tar --numeric-owner --xattrs --xattrs-include='*' --acls -xpf - -C /mnt/recovery
```

### Step 2E: Cross-Extract Plan 9 (`gefs`) Archives on Any Linux, FreeBSD, NetBSD, or illumos Rescue Host

Because Plan 9's built-in `GoChaCha20` and `PAX` engines emit standard OpenSSL `EVP_chacha20` (`-chacha20`) ciphertext around a POSIX `PAX` tar stream, any `gefs` backup chain (`L0` followed by `L1..Ln`) can be verified via Step 1 and extracted on any OpenSSL-equipped rescue host without a 9front machine:

```sh
mkdir -p /mnt/recovery

# Apply L0 first, then any incremental L1..Ln archives in chronological order:
head -c 64 "$KEYFILE" | \
  openssl enc -chacha20 -pbkdf2 -iter 100000 -salt -d -pass stdin -in "/tmp/${ARCHIVE}" | \
  zstd -d | tar --unlink-first -xf - -C /mnt/recovery
```
