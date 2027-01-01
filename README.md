# dgfs — Distributed Global File System

**A 100% POSIX-compliant, globally searchable, data-in-place Distributed Global File System for Linux — built from scratch in pure Zig 0.17+.**

`dgfs` unifies **Local Disk**, **NFS (v3/v4.2)**, **SMB (3.1.1)**, and **S3-compatible Object Storage** under a single Linux POSIX namespace backed by **TiKV + PD** for linearizable, horizontally scalable metadata and stock Linux ≥ 7.4 **FUSE-over-`io_uring`** buffer pools for zero-copy, high-throughput I/O.

---

## Purpose: Why `dgfs` Exists

Modern infrastructure rarely lives on a single storage tier. A single organization, lab, or AI cluster routinely spans **silos of incompatible storage**:

- **Local NVMe / DAS** on compute nodes for low-latency scratch and active working sets,
- **Shared NFS & SMB filers** for team directories, curated datasets, and legacy enterprise applications,
- **S3-compatible Object Storage** (RustFS, MinIO, Garage, Ceph RGW, cloud S3) for petabyte-scale data lakes, model checkpoints, and long-term archives.

Historically, bridging these tiers forced an unacceptable trade-off: either **migrate petabytes into a proprietary chunked format** (breaking native tools and locking data inside one vendor's storage engine), or **stitch together glue scripts and weak FUSE adapters** (losing POSIX semantics, locking, atomic renames, permissions, and global discoverability).

**`dgfs` exists to eliminate that trade-off.** Its purpose is to provide a **universal, data-in-place POSIX federation layer** that turns heterogeneous storage into one coherent, searchable, high-performance global filesystem — without migrating data or hiding it inside a proprietary container format:

1. **One Global POSIX Namespace, Data-in-Place (Zero Lock-In):**
   Local disks, NFS exports, SMB shares, and S3 buckets appear under one directory tree (`/mnt/dgfs/{local,nfs,s3,...}`), while every file remains a **real, natively readable and writable file or object** on its backing storage. Unmount `dgfs` at any time and your data stays 100% intact and directly usable.
2. **True 100% POSIX Semantics — Even Over Object Storage:**
   Object stores lack atomic renames, byte-range writes, sub-millisecond `fsync`, hard links, ACLs, and distributed locks. `dgfs` delivers full POSIX compliance over S3 by pairing TiKV's linearizable metadata plane with a checksummed `O_DIRECT` Local NVMe write-ahead log (WAL), asynchronous server-side S3 `UploadPartCopy` materialization, GPFS-style coherence tokens, and cross-node `fcntl`/`flock`/OFD locks.
3. **Global Data Discovery via Unlimited `key:value` Metadata & Boolean Search:**
   Directory trees alone break down at millions of files across multiple storage tiers. Every file and directory in `dgfs` supports **unlimited `key:value` metadata attributes** (with native Linux `getfattr`/`setfattr` interoperability) backed by an atomic TiKV inverted index — making the entire federated namespace searchable in milliseconds with full boolean expressions (`AND`, `OR`, `NOT`/`!`, parentheses, wildcards, numeric/date ranges, and key existence).
4. **Transparent Tiering & Zero-Copy Snapshots:**
   Move files across storage tiers with standard `mv`, branch multi-gigabyte datasets or AI checkpoints in microseconds via O(1) Copy-on-Write cloning (`dgfs clone`), and bypass FUSE altogether from C/C++/Python/PyTorch workloads using the Direct-Bypass C SDK (`libdgfs.so`).
5. **Zero-Trust Multi-Client Federation:**
   Different nodes mount the exact same global namespace while seeing only the backends they are cryptographically authorized and physically verified to access (Ed25519 RBAC + 128-bit `.dgfs-backend-id` volume pinning + `/proc/self/mountinfo` source verification). A stateless compute node automatically sees shared `/nfs` and `/s3` without risking access to or accidental mounting of another host's `/local` disk.

### Why Not Just Use Raw Mountpoints?

If a single host is reading a known file off one local NVMe drive, raw ext4/XFS will always have lower per-op overhead than a federated FUSE layer — `dgfs` does not pretend otherwise. `dgfs` is built for the real bottleneck of large-scale technical computing, where **data lives across tiers, fleets, and millions of files**:

- **Discovery beats raw micro-latency at scale:** Finding the right 400 files out of 100 million across local NVMe, NFS, and S3 with `find` or external SQL catalogs is slow and brittle — external catalogs drift out of sync the instant files move or disappear. In `dgfs`, unlimited `key:value` metadata is **atomically transaction-coupled** to every file and directory in TiKV, so boolean queries (`AND`/`OR`/`NOT`/ranges/globs) stay 100% accurate and return in milliseconds.
- **Lineage & reproducibility are built into the filesystem:** Tag inputs and outputs with provenance (`cohort`, `ref_genome`, `solver_ver`, `git_sha`, `qc_pass`, `epoch`, `score`) and branch multi-terabyte inputs or checkpoints instantaneously via O(1) CoW cloning (`dgfs clone`) without duplicating storage.
- **Data-in-place preserves raw-speed escape hatches:** Because `dgfs` never locks data inside proprietary chunks, workloads use the global POSIX namespace for orchestration, discovery, locking, quotas, and S3 POSIX writes — while latency-critical inner loops can still bypass FUSE directly via `libdgfs.so` (`dgfs_pread`/`dgfs_fiemap`) or read native backing files in place.

### Ideal Workloads

| Workload | How `dgfs` Helps |
|---|---|
| **AI / ML Training & Inference** | Keep hot working sets on local NVMe, shared corpora on NFS, and checkpoints on S3/RustFS under one namespace; tag runs with `model`, `epoch`, `dataset`, `eval_score`; query training slices (`dataset:web_v4 AND quality>=0.9 AND !pii:true`); branch checkpoints in microseconds via O(1) CoW `dgfs clone`; stream directly via `libdgfs.so`. |
| **Genomics & Bioinformatics** | Organize millions of FASTQ, BAM/CRAM, and VCF files across hot NVMe scratch, shared NFS sequencers, and S3 archives without brittle folder-naming conventions; instantly locate cohorts (`cohort:oncology AND ref_genome:GRCh38 AND qc_pass:true AND !contaminated`) while keeping native files readable by standard `samtools`/`bcftools` pipelines. |
| **Scientific Simulations (CFD / FEA / Climate / Physics)** | Span local burst scratch, shared cluster storage, and cold object archives across hundreds of parameter sweeps; index outputs by `solver`, `reynolds`, `mesh_res`, `timestep`, and `converged:true` while preserving strict distributed POSIX locks, quotas, and `open_by_handle_at` semantics. |
| **Multi-Tier Enterprise Consolidation** | Federate existing NFS exports, SMB shares, and S3 buckets into one RBAC-governed POSIX namespace with zero migration downtime, real-time external-change reconciliation, and an embedded TLS 1.3 Web File Manager. |
| **Heterogeneous Compute Fleets** | Mix local-NVMe nodes and diskless/stateless nodes in one peer-coherent namespace where each client automatically attaches only its cryptographically verified, RBAC-permitted backends. |

---

## Four Core Philosophies

Every design decision in `dgfs` is governed by four philosophies, in strict priority order:

1. **KISS (Keep It Stupid Simple)** — One self-contained static binary (`dgfs`), zero Rust/Go/C++/OpenSSL/Node runtimes, zero separate MDS tier, unified `MountedBackend` delegating NFS/SMB wire complexity to battle-tested Linux kernel drivers, derived defaults instead of knob sprawl.
2. **Performant** — Stock Linux ≥ 7.4 FUSE-over-`io_uring` buffer pools (`DEFER_TASKRUN | SINGLE_ISSUER`), pure-Zig `std.Io` fiber executor, zero per-op hot-path allocations, TiKV 1PC slot colocation, GPFS-style coherence tokens, sub-ms `O_DIRECT` Local NVMe WAL + server-side S3 `UploadPartCopy`, instant O(1) CoW cloning, and Direct-Bypass C SDK (`libdgfs.so`).
3. **Beautiful** — High-craft single-binary `@embedFile` Obsidian Dark/Light Web Management Console & Dual-Pane Global POSIX File Manager (`-o webui`), crisp aligned CLI output, and idiomatic zero-dead-code Zig.
4. **Secure** — Fail-closed by default, `ReleaseSafe` armed in production, `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`, Ed25519-signed RBAC & backend registry, ChaCha20-Poly1305 peer mesh, pure-Zig RFC 8446 TLS 1.3 HTTPS, `0600`/`O_NOFOLLOW`/zeroized credentials, strict POSIX `(uid, gid, groups)` DAC in the Web UI, and fuzz-tested decoders for every wire/query/on-disk format.

---

## Architecture

```
   Linux Apps (POSIX) ──► /mnt/dgfs (FUSE-over-io_uring buffer pools, read-only virtual root /)
   CLI / Automation   ──► dgfs meta | search | clone | backend | fsck | status (auto-discovers <mount>/.config)
   Web Browser        ──► https://<node>:9443 (opt-in pure-Zig TLS 1.3 Web UI & POSIX File Manager)
   HPC / PyTorch      ──► libdgfs.so (Direct-Bypass C SDK)
                                         │
                  ┌──────────────────────▼──────────────────────┐
                  │         dgfs Client Daemon (Pure Zig)       │
                  │  • Per-core std.Io fiber lanes & caches     │
                  │  • GPFS coherence tokens + fcntl/flock/OFD  │
                  │  • R5 memory budget & Local NVMe O_DIRECT   │
                  │    WAL + Async S3 UploadPartCopy Materializer│
                  │  • Recursive Linux inotify drift watcher    │
                  └──┬───────────────────┬───────────────────┬──┘
       pure-Zig HTTP/2 gRPC     ChaCha20-Poly1305      Data-in-Place Drivers
        (TiKV 1PC / Async)       Ed25519 Peer Mesh      (Verified Volume IDs)
             │                           │                       │
             ▼                           ▼                       ▼
   ┌───────────────────┐     ┌─────────────────────┐   ┌──────────────────────────┐
   │  TiKV + PD (HA)   │     │  Peer dgfs Clients  │   │  Federated Backends      │
   │  65,536-slot 1PC  │     │  • Token grant/rec  │   │  • Local Disk (ext4/XFS) │
   │  inodes, dentries │     │  • Distributed locks│   │  • Kernel NFS v3 / v4.2  │
   │  xattrs, ACLs,    │     │  • Peer WAL reads   │   │  • Kernel SMB 3.1.1      │
   │  inverted meta idx│     │  • Zero MDS tier    │   │  • S3 / RustFS / MinIO   │
   │  Ed25519 RBAC     │     └─────────────────────┘   └──────────────────────────┘
   └───────────────────┘
```

### Core Capabilities

- **Read-Only Virtual Namespace Root (`/`):** The federated root `/` stays `dr-xr-xr-x` (`0555`, `EROFS` on mutations) so files can only be written inside backed storage mounts (`/local`, `/nfs`, `/s3`, …).
- **Authentic Initial Permissions & S3 POSIX Metadata:** POSIX backends inherit their native `(mode, uid, gid)` on initial mount; S3 buckets and untagged objects fail closed to `root:root` (`0700`/`0600`) and persist POSIX metadata in `x-amz-meta-dgfs-{mode,uid,gid}`.
- **Unlimited Metadata & Indexed Boolean Search:** Store unlimited `key:value` attributes on files and directories (`user.dgfs.meta.<key>`), queried in O(matches) via TiKV inverted indices (`meta_key_idx` / `meta_kv_idx`) with exact De Morgan set algebra (`AND`/`&&`, `OR`/`||`, `NOT`/`!`, `(...)`, `!=`, `*`/`?` globs, numeric/lexicographic `<`/`<=`/`>`/`>=`, and existence checks).
- **Zero-Flag Ergonomics:** Every mount exposes public cluster connection info read-only at `<mount>/.config`, so `dgfs meta`, `dgfs search`, `dgfs clone`, `dgfs status`, `dgfs backend list/scan`, and `dgfs fsck` work with zero cluster flags inside any mounted directory.
- **Configurable Orphan Policies (`prune` | `tombstone` | `keep`):** Control per-backend behavior when files or directories vanish directly from backing storage — automatically prune stale entries (`prune`), preserve all `key:value` provenance metadata under `_orphaned:true` with `ESTALE` on read and automatic self-healing if the backing file returns (`tombstone`), or alert-only without mutating TiKV (`keep`), paired with recursive local `inotify` watching and explicit `dgfs fsck --prune-orphans`.
- **Online `fsck` & Distributed Quotas:** Non-disruptive integrity checker verifying inodes, dentries, `nlink`, orphan queues, backend bindings, materialization queues, user/group/project quotas, and metadata inverted indices — with `--repair` and `--prune-orphans` recovery.

### Orphan & External-Delete Policies

Because `dgfs` keeps files native data-in-place, external tools may delete files or directories directly on Local Disk, NFS, SMB, or S3. Each backend carries an Ed25519-signed `--orphan-policy` (changeable live via `dgfs backend policy`):

| Policy | Behavior When Backing File/Dir Vanishes | Best For |
|---|---|---|
| **`prune`** *(default)* | Atomically unlinks vanished clean files and empty vanished subdirectories from TiKV (cleaning dentries, bindings, xattrs, and search indices). Local mounts detect nested deletes automatically via recursive `inotify`; remote mounts reconcile on `dgfs backend scan` or `GFS_WATCH_INTERVAL_MS`. | Scratch tiers and active dual-RW NFS/Local/S3 volumes where native deletes should mirror into `dgfs`. |
| **`tombstone`** | Preserves the inode and **all `key:value` metadata**, flags `BINDING_FLAG_ORPHANED` + indexed `_orphaned:true` (`dgfs search '_orphaned:true'`), fails `open()`/`read()`/`write()` loudly with `ESTALE`, and **auto-heals** if the backing file reappears. Reap on demand via `rm` or `dgfs fsck --prune-orphans`. | AI, genomics, simulation, and compliance catalogs where provenance metadata must survive accidental backend deletions. |
| **`keep`** | Never auto-mutates TiKV on external deletes; logs and counts `external_orphaned` alerts until an operator explicitly reaps confirmed-missing files via `dgfs fsck --prune-orphans`. | High-safety production mounts where transient backend/mount glitches must never trigger automatic metadata removal. |

> **Fail-Safe Guarantee:** `Reconciler` and `dgfs fsck --prune-orphans` never reap files with dirty WAL overlays, pending moves, or transient I/O/network errors — only confirmed `FileNotFound` (`ENOENT`) responses from the backend.

---

## Verified Conformance & Test Gate

All integration conformance suites run against **real backends (zero mocks)** — real local ext4, real `nfsd` NFSv4.2, real RustFS S3 + Local NVMe WAL, and a real 3-node TiKV + PD cluster:

| Verification Suite | Local Disk | NFSv4.2 | S3 / RustFS | Result |
|---|---:|---:|---:|---|
| **`pjdfstest`** (POSIX.1-2008) | 8,798 / 8,798 | 8,798 / 8,798 | 8,798 / 8,798 | **100% PASS** (`0` exceptions) |
| **`LTP fs`** (73 tests) | 73 / 73 | 73 / 73 | 73 / 73 | **100% PASS** (`0` exceptions) |
| **`LTP syscalls`** (591 FS tests) | 591 / 591 | 591 / 591 | 591 / 591 | **100% PASS** (`0` product failures) |
| **`xfstests -g quick`** (`generic/001`–`809`) | 100% PASS | 100% PASS | 100% PASS | **100% PASS** (`fsck clean=true` per test) |
| **Per-Commit Release Gate** (`zig build gate -Drelease-gate=true`) | — | — | — | **515 / 515 PASS** (unit + model + fuzz + static rails, 0 leaks) |

See [docs/gates/posix-ledger.md](docs/gates/posix-ledger.md) and [docs/evidence/rung-10-posix-crucible.md](docs/evidence/rung-10-posix-crucible.md) for the full adjudicated ledger.

---

## Quick Taste

See **[QUICKSTART.md](QUICKSTART.md)** for the full step-by-step setup guide (keys, RBAC, multi-client mounts, S3, Web UI, systemd, and C SDK).

```bash
# Build & verify the full release gate
zig build gate -Drelease-gate=true --summary all
zig build -Doptimize=ReleaseSafe

# Once mounted at /mnt/dgfs, tag files & directories and search with zero cluster flags
cd /mnt/dgfs
dgfs meta set /mnt/dgfs/nfs/datasets project:apollo tier:warm owner:alice
dgfs meta set /mnt/dgfs/s3/ckpt_01.bin project:apollo tier:hot score:98 format:safetensors

dgfs search 'project:apollo AND (tier:hot OR tier:warm) AND !archived:true' --show-meta
dgfs find   'score>=90 format:*tensors' --type file
dgfs clone  /mnt/dgfs/s3/ckpt_01.bin /mnt/dgfs/s3/ckpt_01_branch.bin
dgfs fsck
```

---

## Requirements

- **OS / Kernel:** Stock Linux **≥ 7.4** with `CONFIG_FUSE_IO_URING=y` (`fuse.enable_uring=Y`). No kernel patches required.
- **Compiler (build from source):** **Zig 0.17.0+** (no C/Rust/Go/Node toolchains needed).
- **Metadata Cluster:** **TiKV + PD** (single node for dev/lab, 3+ nodes for production HA).
- **Storage Backends (any combination):** Local Linux filesystems (ext4/XFS/btrfs/NVMe), kernel-mounted NFSv3/v4.2, kernel-mounted SMB 3.1.1, and/or S3-compatible object storage (RustFS, MinIO, Garage, Ceph RGW, AWS S3).

---

## Documentation

- **Getting Started:** [QUICKSTART.md](QUICKSTART.md)
- **Engineering Specification:** [docs/charter.md](docs/charter.md)
- **Architectural Decisions:** [docs/decisions/](docs/decisions/)
- **Delivery Rung Evidence Notes (Rungs 1–10):** [docs/evidence/](docs/evidence/)
- **POSIX Conformance Ledgers:** [docs/gates/posix-ledger.md](docs/gates/posix-ledger.md)
- **Production systemd Unit:** [packaging/dgfs@.service](packaging/dgfs@.service) & [packaging/dgfs.env.example](packaging/dgfs.env.example)
- **Direct-Bypass C SDK Header:** [sdk/dgfs.h](sdk/dgfs.h)
