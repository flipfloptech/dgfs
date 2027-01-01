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

### Ideal Workloads

| Workload | How `dgfs` Helps |
|---|---|
| **AI / ML Training & Inference** | Keep hot working sets on local NVMe, shared corpora on NFS, and checkpoints on S3/RustFS under one path; tag artifacts with `model`, `epoch`, `dataset`, `score`; branch checkpoints instantly with O(1) CoW `dgfs clone`; stream via `libdgfs.so`. |
| **Multi-Tier Enterprise Consolidation** | Federate existing NFS exports, SMB shares, and S3 buckets into a single RBAC-governed POSIX namespace with zero migration downtime and native dual-access reconciliation. |
| **HPC & Scientific Data Lakes** | Discover experimental outputs across scratch, shared cluster storage, and object archives using sub-millisecond boolean metadata queries while preserving strict POSIX locks, ACLs, quotas, and `open_by_handle_at` semantics. |
| **Heterogeneous Compute Fleets** | Mix local-NVMe nodes and diskless/stateless nodes in one peer-coherent namespace where each client automatically attaches only its verified, RBAC-permitted backends. |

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
   CLI / Automation   ──► dgfs meta | search | clone | fsck | status (auto-discovers <mount>/.config)
   Web Browser        ──► https://<node>:9443 (opt-in pure-Zig TLS 1.3 Web UI & POSIX File Manager)
   HPC / PyTorch      ──► libdgfs.so (Direct-Bypass C SDK)
                                         │
                  ┌──────────────────────▼──────────────────────┐
                  │         dgfs Client Daemon (Pure Zig)       │
                  │  • Per-core std.Io fiber lanes & caches     │
                  │  • GPFS coherence tokens + fcntl/flock/OFD  │
                  │  • R5 memory budget & Local NVMe O_DIRECT   │
                  │    WAL + Async S3 UploadPartCopy Materializer│
                  │  • Real-time Linux inotify drift watcher    │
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
- **Zero-Flag Ergonomics:** Every mount exposes public cluster connection info read-only at `<mount>/.config`, so `dgfs meta`, `dgfs search`, `dgfs clone`, `dgfs status`, and `dgfs fsck` work with zero cluster flags inside any mounted directory.
- **Online `fsck` & Distributed Quotas:** Non-disruptive integrity checker verifying inodes, dentries, `nlink`, orphan queues, backend bindings, materialization queues, user/group/project quotas, and metadata inverted indices — with `--repair` recovery.

---

## Verified Conformance & Test Gate

All integration conformance suites run against **real backends (zero mocks)** — real local ext4, real `nfsd` NFSv4.2, real RustFS S3 + Local NVMe WAL, and a real 3-node TiKV + PD cluster:

| Verification Suite | Local Disk | NFSv4.2 | S3 / RustFS | Result |
|---|---:|---:|---:|---|
| **`pjdfstest`** (POSIX.1-2008) | 8,798 / 8,798 | 8,798 / 8,798 | 8,798 / 8,798 | **100% PASS** (`0` exceptions) |
| **`LTP fs`** (73 tests) | 73 / 73 | 73 / 73 | 73 / 73 | **100% PASS** (`0` exceptions) |
| **`LTP syscalls`** (591 FS tests) | 591 / 591 | 591 / 591 | 591 / 591 | **100% PASS** (`0` product failures) |
| **`xfstests -g quick`** (`generic/001`–`809`) | 100% PASS | 100% PASS | 100% PASS | **100% PASS** (`fsck clean=true` per test) |
| **Per-Commit Release Gate** (`zig build gate -Drelease-gate=true`) | — | — | — | **514 / 514 PASS** (unit + model + fuzz + static rails, 0 leaks) |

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
