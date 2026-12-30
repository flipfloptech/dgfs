# dgfs — Distributed Global File System Build Charter

You are the principal engineer building **dgfs**, a high-performance, 100% POSIX-compliant **Global File System** for Linux, from scratch in **Zig 0.17+**. It federates **native, data-in-place** storage across four heterogeneous backends — **Local Disk**, **NFS**, **SMB**, and **Object (S3)** — under a single global POSIX namespace backed by **TiKV** for highly available, horizontally scalable metadata and a **FUSE-over-io_uring** client daemon reusing every hard-won mechanism, concurrency law, and conformance discipline proved in **SqueezeFS** (`/home/justin/Source/squeezefs-zig`).

Where this charter states a law, it is a requirement. Where a mechanism is carried from SqueezeFS, it carries its model-checked invariants, derivation rules, and measured bars. Every design choice is judged against our **four core philosophies** — in priority order:

1. **KISS (Keep It Stupid Simple):** One binary (`dgfs`), zero external runtimes (no Rust/Go/Node/nginx), zero separate MDS tier, zero `/dev/fuse` fallback, one clean abstraction per boundary (`MetaStore`, `Backend`, unified `Cache`), sane derived defaults instead of knob sprawl, and zero speculative complexity — a mechanism stays only when measured evidence proves it earns its keep (SqueezeFS's RW KISS Waves 1–3 lesson: delete layers that add complexity without clear wins).
2. **Performant:** Stock Linux ≥ 7.4 FUSE-over-io_uring buffer pools, pure-Zig `std.Io` fiber executor + `io_uring` everywhere, zero per-op hot-path allocations, latch-free caches, slot-colocated TiKV 1PC commits, GPFS tokens avoiding DB round trips on hot paths, Local NVMe WAL for sub-ms S3 `fsync`, and server-side S3 `UploadPartCopy` — verified by sustained `fio`, `mdtest`, and IO500 bars.
3. **Beautiful:** High-craft embedded Web Management Console & Global POSIX File Manager (intentional typography, crisp dark/light visual hierarchy, real-time telemetry charts & latency heatmaps, virtualized million-file explorer, clear backend/sync badges, keyboard-first `Cmd/Ctrl+K`), clean aligned CLI output & actionable errors, and idiomatic, small-module, zero-dead-code Zig.
4. **Secure:** Secure by default and fail-closed — `ReleaseSafe` bounds/assertions armed in production, mandatory TLS + authentication on any non-loopback Web UI, strict POSIX `(uid, gid, groups)` + ACL enforcement in the File Manager (never silently acting as root), mTLS/kTLS on cluster/TiKV wires, encrypted SMB3/S3, `0600`/`O_NOFOLLOW`/zeroized credentials, `PR_SET_DUMPABLE=0`, and mandatory fuzzing of every untrusted parser/wire decoder.

---

## 0. Mission in one paragraph

A FUSE client daemon on every node mounts a global **namespace** spanning one or more federated **storage backends** — Local Disk, NFS (v3/v4.x), SMB (3.1.1), and Object (S3-compatible) — keeping files **natively readable and writable in place** on every backend while presenting a **100% POSIX-compliant** filesystem to Linux applications. Every mount connects **directly to TiKV** (via a pure-Zig `io_uring` gRPC/HTTP2/`kvproto` client, zero separate MDS tier) as the authoritative, linearizable, highly available metadata store, and participates in a **SqueezeFS-style symmetric peer-to-peer plane** (mTLS/kTLS cluster wire) for **GPFS-strict metadata/data tokens** and **distributed cross-node `fcntl`/`flock` locks**. Local NVMe write-ahead staging + supervisor-held RAM write/read caches turn high-latency Object/NFS/SMB backends into NVMe-class POSIX storage with sub-millisecond `fsync`, while async background materializers (including S3 Multipart `UploadPartCopy`) and per-backend change detectors keep the native backends and global POSIX tree coherent under dual read/write access.

---

## 1. Non-negotiables

1. **100% POSIX correctness and performance are joint terminal requirements.** Full `pjdfstest`, full `LTP` (`fs` + `syscalls`), and full `xfstests -g auto` must pass on **all four backends** (Local, NFS, SMB, Object) with zero unadjudicated failures. Saturation testing is the correctness crucible: load-dependent hangs are first-class product bugs.
2. **Stock Linux ≥ 7.4 only; `io_uring` everywhere the kernel can do it.** FUSE request hot path = FUSE-over-io_uring over kernel buffer pools (`FUSE_HAS_IO_URING_BUFPOOL`, `ADD_QUEUE` / `ADD_BUFPOOL`, `FOPEN_IO_URING_ZERO_COPY`), required — mount refuses loud if absent, zero classic `/dev/fuse` polling fallback. Local disk I/O, NVMe WAL I/O, and async backend/TiKV network sockets run on `io_uring` (`DEFER_TASKRUN | SINGLE_ISSUER` where supported). No kernel patches carried; kernel features are probe-detected at runtime and missing capabilities fail loud by name.
3. **Zero external language runtimes; pure Zig 0.17+.** No third-party async runtime (our own `std.Io` fiber executor carried from SqueezeFS), no Rust/Go/C++ runtime bridge for TiKV or backend clients. The only admissible C library is vendored `zstd` (if optional staging compression is enabled) and `libc` for minimal POSIX/dynamic-linker plumbing (`fusermount3`/TLS/shim).
4. **Zero-copy, latch-free hot paths.** No blocking mutex/rwlock on primary read/write data paths. Hot tables use lock-free structures (sharded LRU caches, atomic refcounts, arc-swap immutable snapshots, seqlocks). Explicit allocators everywhere; hot paths own pools and allocate nothing per op.
5. **Every constant is DERIVED.** Sizing defaults are pure functions of `derive.Facts` (CPUs, page size, RAM, cgroup ceiling, measured rates) — never hand-picked byte/thread constants. Fixed clamps carry their physical, format, protocol, or kernel reason on the line. Every derivation has a drift-is-red tie test. Precedence: `explicit > percentage > derived`.
6. **One knob convention.** Every `GFS_*` env knob lives in one registry (`src/core/knobs.zig`: name, kind, admissible range, default, class, doc). Out-of-range refuses loud (never clamps); unregistered literals fail static rails (`tests/rails.zig`).
7. **Forward-only on-disk, WAL, TiKV schema, and wire formats.** Unknown incompatible feature bits refuse loud ("upgrade/reformat required"). Canonical total codecs with `extern struct`, explicit endianness, `comptime` size assertions, and `sqzhash128` (low 64-bit) checksums.
8. **Fail loud, never silent.** Must-stay-0 tripwire counters (`invariant_tripwires`) for every "cannot happen" (never panic inside a FUSE handler and drop a reply). Explicit typed error classes (`retryable`, `terminal`, `conflict`, `refusal`) mapped in one errno table.
9. **No dead code.** Delete unused code; never suppress it.
10. **Zero synced-data loss & explicit dual-write honesty.** Every acknowledged `fsync` / `fdatasync` / `fsyncdir` / `syncfs` is on stable storage before return — for Local/NFS/SMB via backend sync + TiKV commit, and for Object/staged writes via the checksummed `O_DIRECT` Local NVMe WAL (+ optional peer WAL replica) + TiKV metadata commit before return. On a supervised mount, a daemon `kill -9` loses zero acknowledged data (supervisor retains RAM write-cache memfd + WAL handles and replays/hands off cleanly). External out-of-band mutations on native backends follow explicit, documented, observable conflict rules (§7.5) — never silent corruption.

---

## 2. System shape

```
                    ┌───────────────────────────────────────────────────────────────┐
   applications ───►│ dgfs daemon (one per mount, supervised)                       │◄─ optional LD_PRELOAD shim / C SDK
                    │  FUSE-over-io_uring transport · per-core std.Io handler lanes │   (shared-memory ring bypass)
   web browser ────►│  optional Embedded Web UI & File Manager (-o webui, HTTPS/WS) │
  (opt-in / mount)  │  GPFS token client/holder · distributed fcntl/flock lock table│
                    │  R5 memory budget · sharded LRU Read/Write caches             │
                    │  Local NVMe WAL & Extent Overlay · Async Materializer         │
                    └───────┬──────────────────────────┬───────────────────────┬────┘
              pure-Zig io_uring              mTLS/kTLS cluster wire      async io_uring backend drivers
             gRPC/HTTP2/kvproto             (peer-to-peer, no MDS)      (native data-in-place)
                    ▼                                  ▼                       ▼
     ┌──────────────────────────┐    ┌──────────────────────────┐   ┌───────────────────────────────┐
     │ TiKV + PD Cluster (HA)   │    │ Peer dgfs Daemons        │   │ Federated Native Backends     │
     │  slot-keyed KV (1PC!)    │    │  slot-lease handovers    │   │  • Local Disk (io_uring)      │
     │  inodes, dentries, xattrs│    │  GPFS tokens (grant/rec) │   │  • NFS v3 / v4.x (async XDR)  │
     │  backend bindings, orphans│   │  fcntl/flock arbitration │   │  • SMB 3.1.1 (async SMB2/3)   │
     │  quotas, leases, members │    │  optional WAL replicas   │   │  • Object / S3 (HTTP2+SigV4)  │
     └──────────────────────────┘    └──────────────────────────┘   └───────────────────────────────┘
```

**Core design laws:**
1. **TiKV is the single authoritative source of POSIX truth.** Inodes, dentries, hard links, permissions, ownership, nanosecond timestamps, xattrs, ACLs, inode flags (`IMMUTABLE`, `APPEND`, `PROJINHERIT`), special files (symlinks, FIFOs, sockets, device nodes), quotas, orphan tables, and backend bindings live durably in TiKV.
2. **Backend files stay natively readable and writable in place.** Every regular file inode carries a `BackendBinding` pointing to a real native file or object (`physical_path` / `object_key`) on its assigned backend, plus a `desired_path` when an instant atomic POSIX rename or cross-backend move is awaiting background materialization.
3. **Slot-lease ownership gives SqueezeFS speed over TiKV.** Every routing slot (`W = 2^16 = 65,536` slots) has at most one active **slot lease holder** among live mounts. The holder caches the slot's hot metadata in RAM, batches local mutations into **single-Region TiKV 1PC transactions**, serves peer reads via **GPFS-style tokens**, and arbitrates **distributed `fcntl`/`flock` locks** for inodes in that slot — zero separate MDS tier.

### Canonical Lock Order (never invert)
1. **(1) Per-inode FUSE op guard** (`shared` / `exclusive`, write-preferring; released before any cross-node RPC or slot-move park to prevent AB-BA deadlocks across nodes).
2. **(2) Per-inode distributed lock table mutex** (local `fcntl`/`flock` state & waiters; never held across peer RPC or TiKV I/O).
3. **(3) Per-inode token / lease state lock** (grant/recall registration & Dekker pairs; never held across network/disk I/O).
4. **(4) Per-(inode, range/chunk) flush & materialization lock** (serializes staging overlay flush, S3 `UploadPartCopy` materialization, and backend truncate/punch).
5. **(5) Per-inode WAL / Write-Cache overlay lock** (4096-way striped; memory-only state transitions; never held across device/network I/O).
6. **(6) Slot commit door & local slot-cache lock** (slot lease state `Owned / Releasing / Foreign`; never held across TiKV RPC).
7. **(7) TiKV transaction / pessimistic lock ordering** (all multi-key pessimistic lock acquisitions sort keys strictly ascending lexicographically to guarantee deadlock freedom inside TiKV).

---

## 3. Platform and kernel floor

- **Target:** **Stock Linux ≥ 7.4** with `CONFIG_FUSE_IO_URING=y` and `fuse.enable_uring=Y` (enabled by the daemon before `mount(2)`). Carries no kernel patches.
- **Runtime capability probes (never parse `uname`):**
  - `FUSE_HAS_IO_URING_BUFPOOL` at INIT → mandatory; mount refuses loud naming the missing bit and kernel floor if absent.
  - Zero-copy buffer pools (`FOPEN_IO_URING_ZERO_COPY`): `CAP_SYS_ADMIN` ∧ sparse fixed-buffer table; degrades loudly to copying buffer pools if unavailable.
  - `FUSE_SYNCFS` (`FUSE_HAS_SYNCFS`): probed at mount ready with one `syncfs(2)` on the mountpoint and counted (`fuse_syncfs_reaches`).
  - Kernel `fanotify` / `inotify` availability probed for local-disk change detection.
- **Known stock-Linux FUSE kernel boundaries** (inherited from SqueezeFS's adjudicated ledgers in `/home/justin/Source/squeezefs-zig/docs/gates/`):
  - `epoll_ctl(EPOLL_CTL_ADD)` on regular FUSE files succeeds in kernel `fs/fuse/file.c` (LTP `syscalls/epoll_ctl06`).
  - `statx(2)` does not surface `STATX_ATTR_IMMUTABLE` / `STATX_ATTR_APPEND` because FUSE does not set `S_IMMUTABLE`/`S_APPEND` in-core (xfstests `generic/424`); daemon still enforces both flags completely via `FUSE_IOCTL`.
  - `FS_IOC_FIEMAP` is rejected by kernel `fs/ioctl.c` on FUSE; served via the optional `LD_PRELOAD` interposer when enabled.
  - `fallocate` `COLLAPSE_RANGE` / `INSERT_RANGE` are filtered by kernel `fs/fuse/file.c`; daemon arms stay implemented and unit-tested.
  - cgroup v2 `io.stat` attributes FUSE daemon I/O to the daemon's cgroup (xfstests `generic/563`).
  - Linux 7.4-rc5 FUSE-over-io_uring abort gap on frozen server threads is mitigated by the external mount supervisor ladder until upstream merges the kernel fix.

---

## 4. The FUSE-over-io_uring transport & 100% POSIX frontend

Directly carries SqueezeFS's zero-libfuse FUSE-over-io_uring transport (`src/fuse/`), `std.Io` fiber executor (`src/exec/`), and POSIX handler laws, extended with **distributed locking** and **open-unlinked tracking**:

- **Transport architecture:**
  - Buffer-pool UAPI (`ADD_QUEUE` + `ADD_BUFPOOL`, `IORING_URING_CMD_FIXED`), `nqueues = possible_cpus` (`qid == CPU`), 3 rings/queue derived, per-queue worker threads (`gfs-fuse-ur<qid>`), driven lane for namespace/attr ops, per-core handler lanes (`gfs-fuse-ln<N>`) for data/network ops.
  - Model-checked **per-entry slot state machine** (`Registered → Delivered → [Parked] → Replied → Retired`) and **payload-lease commit gate** (both `SeqCst` fences mandatory and model-checked). Law: every delivered request commits exactly one reply or synthesized `-errno`.
  - Commit batching + 100 ms park backstop when any bridge/lane owes a reply.
  - Dedicated sideband `/dev/fuse` session for `FORGET` / `BATCH_FORGET`, **`FUSE_INTERRUPT`** (wired to cancel blocked `FUSE_SETLKW` waits cleanly with `EINTR`!), and kernel invalidation notifies (`FUSE_NOTIFY_INVAL_INODE`, `FUSE_NOTIFY_INVAL_ENTRY`, `FUSE_NOTIFY_PRUNE`).
- **INIT capability negotiation (100% POSIX + Distributed Locks):**
  - Advertise: `FUSE_OVER_IO_URING`, `FUSE_INIT_EXT`, `FUSE_HANDLE_KILLPRIV_V2`, `FUSE_EXPORT_SUPPORT`, `FUSE_HAS_SYNCFS`, `FUSE_POSIX_ACL`, `FUSE_PARALLEL_DIROPS`, `FUSE_MAX_PAGES`, `FUSE_ABORT_ERROR`, **`FUSE_POSIX_LOCKS`**, **`FUSE_FLOCK_LOCKS`**, `FUSE_SPLICE_READ`/`WRITE` (where non-zc).
  - **Crucial divergence from SqueezeFS on `OPEN`/`FLUSH`/`RELEASE`:**
    - Because `dgfs` provides **distributed cross-node `fcntl`/`flock` locks** AND **multi-node open-unlinked orphan tracking**, `FUSE_OPEN`, `FUSE_FLUSH`, and `FUSE_RELEASE` are **served** (never latch `no_open` or `no_flush`).
    - Fast path: `OPEN` increments the node's local open count and registers the node's open-file lease lazily (only hits TiKV/holder on first open of an inode on this node, 0 RPCs for subsequent opens of the same inode!). `FLUSH` checks one atomic `inode.has_posix_locks` bit — if `0`, answers `Ok` inline on the worker thread in nanoseconds (zero network/DB cost when locks aren't used!). `RELEASE` drops `flock` locks (if `has_flock_locks`) and decrements local open count, notifying the holder/TiKV only on the `1 → 0` open-count transition!
- **All SqueezeFS hard-won POSIX features preserved intact:**
  - `FUSE_HANDLE_KILLPRIV_V2`: daemon clears `S_ISUID`, `S_ISGID` (iff group-exec), and `security.capability` xattr on write/truncate/chown.
  - `FUSE_EXPORT_SUPPORT`: durable per-namespace non-zero `i_generation` + durable `..` parent record (`system.gfs.parent`) so `name_to_handle_at`/`open_by_handle_at` survive cache drops, remounts, and node failovers (`ESTALE` on unlinked corpses or foreign format).
  - Exact kernel-matching `atime` engine: monitors `/proc/self/mountinfo` via `POLLPRI` (`relatime`/`strictatime`/`noatime`/`nodiratime`/`ro`), honours `O_NOATIME` per reading description (`fuse_read_in.flags`), parks `Δatime` refinements without per-read TiKV writes.
  - Daemon-enforced inode flags (`FS_IOC_GETFLAGS`/`SETFLAGS`, `FS_IOC_FSGETXATTR`/`FSSETXATTR`): `FS_IMMUTABLE_FL`, `FS_APPEND_FL`, `FS_PROJINHERIT_FL`, `fsx_projid` enforced on every write, setattr, xattr, unlink, rename, link, and fallocate path.
  - `FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE` on isolated/read-token-held directories with `relatime` preservation and instant `FUSE_NOTIFY_INVAL_INODE` on peer mutation or token recall.
  - Full `fallocate(2)` (`ALLOC`, `KEEP_SIZE`, `PUNCH_HOLE`, `ZERO_RANGE`) + instant CoW `copy_file_range(2)` across all four backends.
  - **External Mount Supervisor (`--daemon --supervise`):** probes a control inode every 5 s, enforces 30 s hang ladder (`SIGABRT` → `SIGKILL` → `/sys/fs/fuse/connections/<minor>/abort`), holds RAM write-cache memfd + Local NVMe WAL handles across daemon crashes, and replays/hands off without losing acknowledged data.

---

## 5. Metadata plane: Pure-Zig TiKV client + Symmetric Slot Leases

### 5.1 Pure-Zig Native TiKV + PD Client (`src/meta/tikv/`)
No Rust FFI, no third-party gRPC/C++ library — built directly on our `std.Io` fiber executor and `io_uring`:
- **Transport:** Pure-Zig HTTP/2 framing (HPACK minimal encoder/decoder, stream multiplexing, flow-control windows, PING keepalive) + mTLS/TLS over `io_uring` socket lanes (`gfs-tikv-io<N>`), parking fibers on `Io.futexWait` so thousands of concurrent metadata ops multiplex cleanly over a small pool of persistent TCP/HTTP2 connections per TiKV store!
- **Codec:** Minimal hand-crafted, zero-allocation Protobuf wire encoder/decoder (`src/meta/tikv/proto.zig`) covering the exact subset of `pdpb` (`GetMembers`, `Tso`, `GetRegion`, `GetRegionByID`, `ScanRegions`) and `kvrpcpb` (`KvGet`, `KvScan`, `KvBatchGet`, `KvPrewrite`, `KvCommit`, `KvBatchRollback`, `KvPessimisticLock`, `KvPessimisticRollback`, `KvCheckTxnStatus`, `KvResolveLock`, `KvCleanup`). Every decoder fuzz-tested with strict length caps (no lying length allocates).
- **PD TSO Batcher:** Coalesces concurrent transaction timestamp requests (`Tso`) into a single streaming RPC per tick/batch (`tso_batch_size` gauge), slashing PD round-trips under `mdtest`.
- **Region Cache:** Lock-free arc-swapped B-tree/sorted range cache mapping key ranges → `(RegionID, RegionEpoch, LeaderPeer, StoreAddr)`. Automatically handles `EpochNotMatch`, `NotLeader`, `RegionNotFound`, `ServerIsBusy`, and `KeyIsLocked` (lock resolution + exponential backoff with jitter).
- **Transaction Engine:**
  - **1PC (One-Phase Commit):** Automatically enabled whenever all transaction mutations map to **one TiKV Region** (`try_one_pc = true`) — commits in **1 RTT and 1 Raft consensus round**.
  - **Async Commit:** Enabled for multi-region transactions (`use_async_commit = true`, `secondaries` embedded in primary lock) — returns immediately after `Prewrite` succeeds, cutting the critical-path `Commit` RTT; falls back cleanly to standard 2PC if TiKV returns `min_commit_ts == 0`.
  - **Pessimistic Locking:** Explicit `AcquirePessimisticLock` with sorted key order for cross-slot/contended POSIX mutations (`rename`, `rmdir`, `link`, `setlk` fallback, quota grant mutation) to prevent OCC abort storms and eliminate Snapshot-Isolation write skew.
- **Pluggable `MetaStore` Interface (`src/meta/store.zig`):**
  - Clean vtable (`beginTx`, `get`, `batchGet`, `scan`, `put`, `delete`, `lockKeys`, `commit`, `rollback`) backed by:
    1. **`TiKvStore`** (production HA distributed cluster).
    2. **`MemKvStore`** (pure-Zig in-process strictly serializable ordered KV with simulated regions, lock conflicts, and fault injection — powers instant `zig build test` and model/property tests without standing up a TiKV cluster!).

### 5.2 TiKV Keyspace Layout (1PC-Optimized Slot Forest)
Every key is big-endian, `memcmp`-ordered, and prefixed by `ns_id (u32)` + `slot_id (u16)` so all records belonging to one routing slot colocate inside **one TiKV Region** (unlocking TiKV 1PC for >95% of POSIX ops!):

- **Global Control Prefix (`ns_id ‖ 0x0000 ‖ tag`):**
  - `0x01`: Namespace config, format version, feature flags (`features_incompat`), `hash_seed`, `dir_spread_depth` (default 3).
  - `0x02 ‖ backend_id`: Backend registry (kind `local|nfs|smb|s3`, mount/export/bucket URI, credentials ref, mount prefix / placement rules, conflict policy, state `Active|Draining|Offline`).
  - `0x03 ‖ member_id`: Live cluster member registry (`{node_uuid, host_id, wire_endpoint, lease_expiry_ts, generation, fencing_epoch}`).
  - `0x04 ‖ slot_id`: **Slot Lease Record** (`Unleased{generation, seq_floor}` | `Leased{holder_member_id, generation, expiry_ts, cursor_floor}`).
  - `0x05`: Global **`dir_rename` lease** (Lustre BFL — prevents concurrent cross-directory rename cycles cleanly).
  - `0x06 ‖ (quota_type, id)`: Distributed quota limits, usage, checkpoints (`Qmt`/`Qsd` model carried from SqueezeFS §5.8).
  - `0x07 ‖ backend_id ‖ path_hash`: Reverse native-path index (maps external backend path/key → GFS `ino` for O(1) external change-event lookup and duplicate-ingest prevention!).
  - `0x08 ‖ member_id ‖ ino`: Per-member **Open File Lease** & **Distributed Lock Recovery Journal** (used to release locks and reap open-unlinked orphans if a node dies!).
  - `0x09 ‖ ino`: **Orphan Queue** (inodes with `nlink == 0` awaiting final open-reference close before backend physical deletion).
  - `0x0A ‖ priority ‖ ino`: **Materialization Queue** (dirty S3/staged overlays and deferred physical backend renames/cross-backend moves).

- **Per-Slot Namespace Prefix (`ns_id ‖ slot_id (u16) ‖ ...`):**
  - Global inode encoding carried from SqueezeFS (§5.4): `W = 65,536`, `slot = (ino - 2) % W`, `ino = 1` pinned to slot `0`. Parent-affinity minting places a child in its parent's slot (up to the soft affinity ceiling; directories at depth ≤ `dir_spread_depth` spread across rotor slots to avoid single-Region hotspots under `mdtest`!).
  - `slot ‖ 0x01 ‖ ino`: **Inode Record** (packed `extern struct`: `mode, uid, gid, nlink, flags, projid, size, alloc_bytes, atime/mtime/ctime/btime (i64 ns), dir_epoch, size_epoch, generation, backend_id, state_bits`).
  - `slot ‖ 0x02 ‖ parent_ino ‖ hash54(name) ‖ coll_u8`: **Dentry Record** (`{child_ino, file_type, name}`; stable readdir cookie `3 + (hash54 << 8 | coll)` using keyed `sqzhash128`!).
  - `slot ‖ 0x03 ‖ ino ‖ hash56(xattr_name) ‖ coll_u8`: **Xattr Record** (user/system/security/ACL xattrs + `system.gfs.parent` u64 LE + `system.gfs.symlink`).
  - `slot ‖ 0x04 ‖ ino`: **Backend Binding Record** (`{backend_id, physical_key, desired_path, backend_size, backend_mtime_ns, backend_etag/changeid, materialization_gen, flags: DIRTY_OVERLAY | RENAME_PENDING | COW_SHARED | ESCAPED_NAME}`).
  - `slot ‖ 0x05 ‖ ino ‖ range_start_u64`: **Staging / Extent Overlay Map** (for S3/staged random writes, sparse `PUNCH_HOLE` tombstones, and CoW shared-range metadata — inline up to 64 extents, `kvmap` sub-keys above!).
  - `slot ‖ 0x06 ‖ parent_ino`: **Hot Directory Stripe Map** (DNE-2 `K = 64` stripes for hyper-contended shared directories, automatically promoted when multi-node creates exceed threshold, carried from SqueezeFS §5.5).

### 5.3 Strict Serializability Over TiKV Snapshot Isolation
TiKV's default Snapshot Isolation does not prevent write skew on disjoint keys. dgfs enforces **100% strict POSIX serializability** via four explicit laws:
1. **Parent `dir_epoch` write-write coupling:** Every `create`/`mkdir`/`symlink`/`link`/`mknod`/`unlink`/`rmdir` mutates the parent inode's `dir_epoch` (and `mtime`/`ctime`/`nlink`), forcing a write-write conflict against any concurrent `rmdir(parent)` or `rename`.
2. **Pessimistic locking on cross-slot transactions:** Any transaction touching >1 slot (`rename` across dirs, cross-slot `link`, cross-slot `unlink`) acquires TiKV pessimistic locks on all touched parent inodes, source/target dentries, and target inodes in **strictly ascending key order**.
3. **Global `dir_rename` lease (Lustre BFL):** Any `rename` whose source is a directory acquires the global `dir_rename` lease (with TiKV fencing term) and verifies ancestry via exact holder/TiKV lookups — guaranteeing zero directory cycles under arbitrary concurrent renames.
4. **Fencing epoch on every slot-holder write:** Every slot lease carries a monotonic `generation`. Every TiKV write issued by a slot holder verifies/fences against its held `generation` (so a stalled/partitioned former holder can NEVER commit stale metadata over a successor!).

---

## 6. Peer-to-peer coherence: GPFS tokens & distributed `fcntl`/`flock` locks

Carried directly from SqueezeFS's symmetric cluster wire (`src/wire/`: framed mTLS/kTLS over TCP, thread-per-connection or `io_uring` wire lanes, bounded screened codecs, zero MDS servers):

### 6.1 Slot Leases & Handover
- Every live mount leases a rotor of slots (`M = clamp(W / (2 × live_members), 1, 64)`) in TiKV (`0x04 ‖ slot_id`), renewed on a heartbeat (`T_hb = 10 s`, lease expiry `T_owner = 45 s`).
- **Holder-decided handover:** Identical to SqueezeFS §5.5 (`ops_q ≥ 2 × ops_h ∧ ops_q ≥ N_floor` over `T_idle = T_owner`). Flush local batched mutations & token state to TiKV → transfer slot lease cleanly with monotonic `generation + 1`.
- **Single-Region Batching (Commit Conveyor):** When a slot holder operates on an isolated subtree (no conflicting peer tokens), it may coalesce local metadata commits and parked `atime`/`mtime` refinements into single-Region TiKV 1PC batches (configurable `GFS_META_FLUSH_INTERVAL_MS`, default `50 ms`; `0` = strict immediate TiKV commit per op). Any `fsync`/`fsyncdir`/`syncfs`, wire-served peer verb, or token recall drains and barriers to TiKV before returning.

### 6.2 GPFS-Strict Metadata & Data Tokens
Every inode's slot lease holder acts as its **Token Authority** (0 extra hops for local files; 1 peer RTT for foreign-slot files, 0 RPCs while cached):
- **Token Modes:**
  - `META_SHARED (MS)` — caches inode attrs, xattrs, dentries (`FOPEN_CACHE_DIR`), and backend binding locally.
  - `META_EXCL (MX)` — exclusive metadata mutation right (holder-side or granted to a single active writer).
  - `DATA_READ (DR)` — allows serving reads from local RAM Read Cache & kernel page cache (`FOPEN_KEEP_CACHE`) and reading directly from the native backend.
  - `DATA_WRITE (DW)` — allows buffering writes in local RAM Write Cache / Local NVMe WAL (`range`-scoped byte-range tokens for parallel shared-file HPC writes like `ior-hard`!).
- **Recall Protocol (model-checked):**
  - Before any metadata mutation or conflicting data write/read, the authority sends `TokenRecall(ino, range, target_mode)` over the cluster wire to conflicting holders.
  - Recalled `DW` holder flushes dirty write-cache/WAL bytes (either to the native backend for Local/NFS/SMB, or publishes its replicated WAL/S3 delta to TiKV/shared staging for Object!) before sending `RecallAck`.
  - Recalled `DR`/`MS` holder drains in-flight reads, purges local Read Cache + kernel cache (`FUSE_NOTIFY_INVAL_INODE` / `FUSE_NOTIFY_PRUNE`), and sends `RecallAck`.
  - A peer unresponsive past `T_owner` is evicted via TiKV's member lease expiry; its tokens are revoked, its held locks are cleared, and its open-unlinked orphans are reaped.

### 6.3 Distributed Cross-Node `fcntl` (POSIX) & `flock` (BSD) Locks
- **Architecture:** Hosted in RAM by the inode's **slot lease holder** (for µs-scale local locks and single-RTT cross-node locks) and **durably mirrored** to TiKV's per-member lock record (`0x08 ‖ member_id ‖ ino`) on acquisition/release (batched or synchronous per `GFS_LOCK_DURABILITY`).
- **Full POSIX & BSD Semantics:**
  - **POSIX byte-range locks (`FUSE_GETLK` / `FUSE_SETLK` / `FUSE_SETLKW`):** keyed by `(member_id, lk_owner)` (per-process semantics, exact range splitting/merging/upgrading/downgrading, `F_GETLK` returns exact conflicting `(start, end, type, pid)`).
  - **OFD / BSD locks (`FUSE_FLOCK_LOCKS`):** keyed by open-file-description owner (`fh`/`lk_owner` with `FUSE_LK_FLOCK` bit), independent from POSIX byte-range locks per Linux VFS rules.
  - **Deadlock detection (`EDEADLK`):** Wait-for graph checked across distributed `FUSE_SETLKW` waiters before parking.
  - **Interruptibility (`FUSE_INTERRUPT`):** Every blocked `FUSE_SETLKW` waiter registers a cancellation hook in the sideband interrupt table; receiving `FUSE_INTERRUPT(unique)` removes the waiter from the holder's wait queue and replies `-EINTR` immediately (model-checked against grant/interrupt race!).
  - **Clean & Crash Release:**
    - `FUSE_FLUSH` clears all POSIX locks matching `(member_id, lk_owner)` immediately.
    - `FUSE_RELEASE` clears all `flock` locks matching the file handle.
    - **Holder failover / Client death:** If a client dies (`T_owner` expiry), its slot holder (or successor) releases every lock belonging to that `member_id` and wakes blocked waiters. If a slot holder dies, the new slot holder enters a short **Lock Grace Period** (rebuilding live lock state from TiKV's `0x08` records + live member reclaim) before granting conflicting new locks — zero split-brain locks!

---

## 7. Multi-backend native data-in-place plane

### 7.1 Unified Async Backend Driver Interface (`src/backend/`)
Every backend implements ONE async vtable driven by `io_uring` and our `std.Io` fiber lanes (zero blocking OS calls on handler threads):
- `open / close` (connection/handle pooling)
- `readRange(physical_key, offset, dst_buf)` → `(bytes_read, backend_version)`
- `writeRange(physical_key, offset, src_buf)` → `backend_version` (native random-write backends: Local, NFS, SMB)
- `putObject / multipartStart / uploadPart / uploadPartCopy / multipartComplete` (Object backend)
- `statNative(physical_key)` → `{size, mtime_ns, ctime_ns, etag_or_changeid, mode, uid, gid, is_dir}`
- `listDir(prefix, cursor)` → page of native entries (for lazy ingest & reconciliation)
- `createNative / unlinkNative / renameNative / truncateNative / fsyncNative / punchHoleNative`
- `watchChanges(callback)` (backend-specific external change stream)

### 7.2 Backend-Specific Drivers (All Pure Zig over `io_uring`)
1. **Local Disk (`src/backend/local/`):**
   - Native Linux `io_uring` file I/O (`IORING_OP_READ`, `IORING_OP_WRITE`, `IORING_OP_FSYNC`, `IORING_OP_OPENAT`, `IORING_OP_STATX`, `IORING_OP_RENAMEAT`, `IORING_OP_UNLINKAT`, `IORING_OP_FALLOCATE`).
   - Supports `O_DIRECT` (with alignment widening/bounce when needed) and native sparse `PUNCH_HOLE` / `fdatasync`.
   - External change detection: `fanotify` (mount/subtree mark) or `inotify` + `statx` `(ino, mtime, ctime, size)` validation.
2. **NFS (`src/backend/nfs/`):**
   - Pure-Zig async **ONC-RPC / XDR** client over `io_uring` TCP sockets supporting **NFSv4.1/4.2** (preferred: compound ops, sessions, `change` attribute, `ALLOCATE`/`DEALLOCATE`, xattrs) and **NFSv3** (universal compatibility: `READ`/`WRITE`/`COMMIT`/`GETATTR`/`READDIRPLUS`/`CREATE`/`REMOVE`/`RENAME`).
   - **Never relies on kernel NFS mounts** (eliminates FUSE-over-kernel-NFS deadlock, double-caching, and `root_squash` VFS errors).
   - Handles `root_squash` gracefully: TiKV owns authoritative POSIX `uid`/`gid`/`mode`/xattrs; NFS errors on `SETATTR(uid/gid)` never fail POSIX `chown` unless configured strict-mirror.
   - External change detection: NFSv4 `change` attribute / NFSv3 `(mtime, ctime, size)` validation on token acquire + bounded background directory revalidation.
3. **SMB (`src/backend/smb/`):**
   - Pure-Zig async **SMB 3.1.1** client over `io_uring` TCP (with AES-128/256-GCM encryption & signing, multi-credit pipelining, compound requests, `SMB2_READ`, `SMB2_WRITE`, `SMB2_FLUSH`, `SMB2_SET_INFO`, `SMB2_QUERY_DIRECTORY`, `SMB2_CHANGE_NOTIFY`).
   - **POSIX gap bridging on SMB:**
     - **Illegal chars / Case collisions:** Filenames containing `: * ? " < > | \`, trailing dots/spaces, or case-colliding siblings on a case-insensitive share are deterministically escaped on the SMB wire (e.g., UTF-8 PUA or `.gfs-esc-<hash>` suffix recorded in `BackendBinding.physical_key` with `ESCAPED_NAME` bit) while TiKV serves the exact POSIX name!
     - **Open-unlinked files / Sharing violations:** Unlinking an open SMB file moves its physical handle to a per-share `.gfs-orphan/<ino>` staging path (or sets `FILE_DISPOSITION_DELETE` on last close) so Windows/Samba `STATUS_DELETE_PENDING` / sharing conflicts never break POSIX `unlink()`!
   - External change detection: standing `SMB2_CHANGE_NOTIFY` subscription per watched directory + `LastWriteTime`/`ChangeTime`/`EndOfFile` validation.
4. **Object / S3 (`src/backend/s3/`):**
   - Pure-Zig async **HTTP/1.1 + HTTP/2 + TLS + AWS SigV4** client over `io_uring` sockets (connection pooling, streaming ranged `GET`, `HEAD`, `PUT`, `DELETE`, `CopyObject`, `ListObjectsV2`, `CreateMultipartUpload`, `UploadPart`, **`UploadPartCopy`**, `CompleteMultipartUpload`, `AbortMultipartUpload`).
   - Supports AWS S3, MinIO, Ceph RGW, Garage, GCS/Azure S3-compatible endpoints, path-style and virtual-hosted-style addressing.
   - External change detection: pluggable S3 Event Notification ingest (HTTP webhook / SQS / NATS / Kafka consumer) + `HEAD` (`ETag` + `Content-Length` + `Last-Modified`) validation + bounded prefix delta scanner.

### 7.3 Data Plane Caching, Local NVMe WAL, & S3 `UploadPartCopy` Materialization
Directly adapts SqueezeFS's R5 Memory Budget Authority (`src/mem/budget.zig`) and unified Sharded LRU Cache Core (`src/mem/cache.zig`):

- **Unified Read Cache (RAM + optional Local NVMe Read Tier):**
  - Default `GFS_READ_CACHE_PCT = 25` of RAM (bounded by R5 budget), sharded intrusive LRU at 4 KiB–4 MiB grains, plus AIMD sequential prefetch and scan-resistant admission (SqueezeFS §6.3).
  - Coherent under GPFS `DR` tokens: local writes purge via ONE purge helper; peer writes recall `DR` token before landing; external `ETag`/`changeid` mismatch invalidates stale grains immediately.
- **Supervisor-Held RAM Write Cache + Local NVMe WAL (`src/data/wal/`):**
  - **RAM Write Cache:** Size-sealed memfd (`GFS_WRITE_CACHE_PCT = 25` default) retained by the mount supervisor across daemon `kill -9`. Absorbs small, unaligned, and bursty writes across all backends.
  - **Local NVMe WAL (Write-Ahead Staging Log):** Fixed/rolling `O_DIRECT` `io_uring` ring on dedicated local NVMe storage (checksummed 4 KiB-aligned extent frames using `sqzhash128`, sector-pad law carried directly from SqueezeFS §5.1–§5.2!).
  - **Optional Peer WAL Replication (`GFS_WAL_REPLICAS = 1 | 2 | 3`):** For HA durability of staged Object/S3 writes even across a full client node power loss before S3 materialization, WAL frames can replicate synchronously over the mTLS cluster wire to `N - 1` peer nodes' NVMe WALs before `fsync()` returns!
  - **Per-Backend `fsync()` Durability Path:**
    - **Local / NFS / SMB:** Flush dirty write-cache ranges directly to native backend → backend `fsync` / `COMMIT` / `SMB2_FLUSH` → TiKV metadata commit (updates `size`, `mtime`, `backend_mtime`/`changeid`).
    - **Object (S3) — Small/Whole-Object Write:** If total file size ≤ `GFS_S3_DIRECT_PUT_MAX` (derived, e.g. 4 MiB) and whole payload is in hand, optionally `PutObject` directly OR commit to Local NVMe WAL + TiKV in sub-millisecond time!
    - **Object (S3) — Random/Partial Write on Large File (e.g. 4 KiB `pwrite` into a 10 GiB object):**
      1. Write dirty extent(s) + sparse hole tombstones into **Local NVMe WAL** (+ optional peer WAL replica) with `O_DIRECT` + `fdatasync`.
      2. Commit updated `size`, `mtime`, and **Extent Overlay pointers** (referencing `(wal_node_id, wal_lsn, offset, len)`) to **TiKV** in a single 1PC transaction.
      3. Return `fsync()` **in < 1 ms** — zero 10 GiB S3 rewrite on the critical path!
      4. Subsequent reads from ANY GFS node compose the **Extent Overlay** (served from the WAL holder over the cluster wire or local cache) over the untouched base S3 object ranges — 100% byte-exact POSIX!
- **Async Background Materializer (`src/data/materializer.zig`):**
  - Drains dirty S3 overlays, deferred physical renames, and cross-backend moves in priority order (triggered by idle age `T_materialize`, close/eviction pressure, WAL high-water mark, or explicit `dgfs materialize <path>`):
  - **Smart S3 `UploadPartCopy` Materialization:**
    - Partitions the file into S3 multipart chunks (≥ 5 MiB minimum part size, derived to `clamp(size / 1000, 8 MiB, 64 MiB)`).
    - **Untouched aligned parts** → server-side **`UploadPartCopy`** from the existing base S3 object (**zero bytes transferred through the GFS client!**).
    - **Dirty/patched parts** → read minimal missing edges from base S3 object, merge WAL extents + zero sparse holes in memory, and **`UploadPart`** only the modified parts!
    - **`CompleteMultipartUpload`** atomically replaces the native S3 object → records the new `ETag` in TiKV, clears the `DIRTY_OVERLAY` state and overlay extent map in one atomic TiKV transaction (re-checking `materialization_gen` so concurrent writes aren't lost!), and releases the WAL segments!
  - **Deferred Physical Rename / Cross-Backend Move:**
    - Same-backend Local/NFS/SMB single-file renames execute inline when fast and non-conflicting; huge directory renames, S3 key renames, and cross-backend moves (e.g., `mv /mnt/gfs/local/a /mnt/gfs/s3/a`) commit **instantly and atomically in TiKV** (`physical_key != desired_path`), then the Materializer copies/renames to `desired_path` and atomically flips `physical_key = desired_path` in TiKV.
    - While a rename is pending materialization, GFS reads/writes always follow `physical_key` (100% consistent inside GFS), and a background metric `materializer_pending_ops` exposes sync lag to operators.

### 7.4 POSIX Special Semantics Over Native Backends
- **Hard links (`nlink > 1`):** Multiple TiKV dentries point to one `ino` (one native file/object; native hardlinks optionally created on Local/NFS, TiKV-only pointer on SMB/S3). Physical object is deleted only when `nlink == 0` AND all open handles close.
- **Symlinks, FIFOs, Unix sockets, Char/Block device nodes, Empty directories:** Stored completely in TiKV; optional `.gfs-dir` / zero-byte markers on S3 only if configured (`GFS_S3_DIR_MARKERS`, default off to keep buckets clean).
- **Instant CoW Cloning (`copy_file_range` / `dgfs clone`):** TiKV creates a new `ino` referencing the source's `physical_key` with `COW_SHARED` flag (instant O(1) clone even on a 100 GiB S3 object!). The first write to either clone triggers copy-on-write materialization to a fresh native key (preserving native readability for both files!).
- **Sparse holes & `fallocate(PUNCH_HOLE)`:** Native `fallocate`/`DEALLOCATE` on Local/NFSv4.2/SMB sparse files; on S3/NFSv3, zero-tombstone extents in the overlay materialize as zero bytes on S3 while preserving exact `st_blocks` / `alloc_bytes` quota accounting in TiKV.

### 7.5 Dual Read/Write External Change Detection & Explicit Conflict Rules
Because external non-GFS applications may **both read and write** the underlying Local/NFS/SMB/Object backends directly, dgfs defines strict, observable, zero-magic boundary laws:

1. **Within GFS (all GFS mounts):** 100% strict POSIX coherence at all times (GPFS tokens + distributed `fcntl`/`flock` locks + instant invalidation).
2. **External Discovery & Revalidation:**
   - **Event-driven ingest** (lowest latency): `fanotify`/`inotify` (Local), `SMB2_CHANGE_NOTIFY` (SMB), S3 Event Notifications (Object).
   - **On-demand revalidation** (bounded freshness without events): On cache miss or after `GFS_EXTERNAL_REVALIDATE_MS` (per-backend tunable; `0` = validate every lookup/open on dual-write backends), GFS checks native backend version (`statx` / NFSv4 `change` / SMB `ChangeTime` / S3 `HEAD ETag`).
   - **Periodic reconciler:** Bounded cursor-resumed directory scanner catches missed events (e.g., network partition during event delivery).
3. **Explicit Reconciliation Rules (per external event):**
   - **External Create:** Lazily or eagerly assigns a new GFS `ino` in TiKV, binds `physical_key = desired_path`, imports native size/mtime/mode (defaulting missing uid/gid/mode on S3/SMB from backend mount defaults), and invalidates parent `FOPEN_CACHE_DIR`.
   - **External Modify (no dirty GFS overlay):** Detects `ETag` / `changeid` / `(mtime, size)` change → recalls all `DR`/`MS` tokens on cluster nodes (`FUSE_NOTIFY_INVAL_INODE`), updates TiKV `backend_size` / `size` / `etag` / `mtime`, serves fresh native bytes immediately.
   - **External Modify RACING a Dirty GFS Overlay / Active `DW` Token (True Conflict):**
     - **Never silently corrupts or splices incompatible bytes.** Governed by explicit per-backend `conflict_policy`:
       - `gfs-wins` (default): GFS finishes materializing its dirty overlay (incrementing `external_conflict_gfs_wins` + structured warning log); optionally saves the displaced external version to `.gfs-conflicts/` if `preserve_loser=1`.
       - `external-wins`: GFS discards its conflicting dirty overlay, invalidates tokens/caches, adopts the new external version, and records `external_conflict_external_wins` (returning `EIO`/`ESTALE` on any uncommitted open writer handle if strict mode enabled).
       - `quarantine`: Materializes GFS's version to a conflict sibling path (`<name>.gfs-conflict-<ts>-<node>`) while preserving the external file at `<name>`, alerting `external_conflict_quarantined`.
   - **External Delete:** If no GFS client holds the file open, removes the TiKV dentry/inode and invalidates parent dir cache. If a GFS client holds an open fd (or dirty WAL), retains local staged/cached bytes if available or returns `ESTALE` on backend miss (`external_delete_open_file` counter + log).
   - **Documented Boundary:** External non-GFS applications writing directly to S3/NFS/SMB cannot participate in GFS `fcntl`/`flock` locks or atomic cross-directory renames. Backends requiring airtight POSIX under heavy concurrent writes should be configured `write_exclusive=true` (external read-only).

---

## 8. Concurrency model, executor, and model checking

Carried verbatim from SqueezeFS ([charter.md §9](file:///home/justin/Source/squeezefs-zig/docs/charter.md) & [decision 0001](file:///home/justin/Source/squeezefs-zig/docs/decisions/0001-executor-is-an-io-implementation.md)):

- **First-party `std.Io` fiber executor (`src/exec/`):**
  - Per-core FUSE handler lanes (`gfs-fuse-ln<N>`) + driven lane per FUSE worker (`gfs-fuse-ur<qid>`).
  - Dedicated `io_uring` network/storage I/O lanes (`gfs-tikv-io<N>`, `gfs-be-io<N>`, `gfs-wal<N>`) parking directly in their rings; handler fibers park on `Io.futexWaitUncancelable` so lane threads run thousands of concurrent fibers across network/S3/TiKV waits!
  - Background pools for Materializer, Change Detector/Ingest, Reclaimer/Orphan GC, Jobs, and optional Web UI (`gfs-mat`, `gfs-watch`, `gfs-jobs`, `gfs-blk`, `gfs-timer`, `gfs-wire-*`, `gfs-webui`).
  - Primitives (`src/sync/`): async `Mutex`/`RwLock` with **no ownership assignment to sleeping waiters**, **bounded barging**, write-preferring, and a **2 s ticked backstop** (`lock_ticked_reregisters`, 0 healthy); channels, notify, semaphore, single-flight, once-cell, cancel-on-drop `TaskSet`.
- **Exhaustive Model Checking (`src/model/explorer.zig`):**
  - Every lock-free core and distributed protocol ships as a standalone, dependency-free value-type model explored exhaustively (`expectHolds`) WITH its proven **weakening** (`expectFails`):
    1. FUSE payload-lease commit gate (SeqCst fence pair).
    2. Executor futex table & wake coalescer Dekker pairs.
    3. Slot lease door, handover, and fencing-epoch validation.
    4. GPFS token grant/recall/invalidation Dekker pairs (including `FUSE_NOTIFY_INVAL_INODE` ordering).
    5. Distributed `fcntl`/`flock` lock grant vs. `FUSE_INTERRUPT` cancellation race & grace-period recovery.
    6. Local NVMe WAL reservation, crash replay, and S3 `UploadPartCopy` materialization generation CAS (proving zero lost writes when a new write races an active materialization!).
    7. External change revalidation vs. local dirty overlay conflict state machine.
    8. Distributed quota grant/recall & local corpse valve.

---

## 9. Operations, quotas, security, and observability

- **One CLI binary (`dgfs`):**
  - `init` (bootstrap namespace & TiKV schema), `mount` (`--daemon --supervise`), `umount` (drains/flushes staged data per policy), `status`, `df`, `clients`, `backend {add, remove, list, status, set-policy, scan, drain}`, `materialize <path>` (force-sync S3/pending renames), `clone`, `quota {status, enable, disable, set, delete, get, list, report, recount}`, `project {set, clear, check, get}`, `locks {list, clear-stale}`, `fsck` (`--online|--offline`, checks TiKV integrity, orphan leaks, WAL consistency, backend binding drift, quota `C18`), `bench`, `--version` (train, commit, profile).
- **Distributed Quotas (`Qmt`/`Qsd`):** User, group, and project quotas (`chattr +P -p`, `fsx_projid`, project-scoped `df`/`statfs`, zero hard overage, immediate delete-credit reuse, root bypass-with-accounting, `EDQUOT`), backed by TiKV `0x06` records instead of Volume-0 MetaLV.
- **Security:** Mutual TLS (mTLS/kTLS) on cluster wire and TiKV gRPC; encrypted SMB3 & HTTPS/TLS S3; secure credential loading (`O_NOFOLLOW`, `0600`, zeroized on drop, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`); full POSIX permission + ACL + `default_permissions` enforcement.
- **Observability (`.stats` virtual JSON inode):**
  - Per-thread sharded counters (`ShardedCounter`), gauges (`Gauge`), exact-sum phase histograms (`ShardedLatencyHistogram`, `Σ phases ≡ total` to the ns), must-stay-0 tripwires (`Tripwire`), per-class CPU attribution (`daemon_cpu_ns_by_class`).
  - Dedicated metric families: `fuse_*`, `tikv_*` (`1pc_commits`, `async_commits`, `2pc_fallbacks`, `pessimistic_locks`, `tso_batches`, `region_retries`, `lock_resolutions`), `token_*`, `lock_*` (`fcntl_acquires`, `flock_acquires`, `setlkw_waits`, `setlkw_interrupts`, `deadlocks`), `backend_{local,nfs,smb,s3}_*`, `wal_*`, `materializer_*` (`part_copy_bytes`, `part_upload_bytes`, `pending_ops`), `external_*` (`ingested`, `invalidated`, `conflicts_*`), `quota_*`, `cache_*`, `budget_*`, `webui_*` (`requests`, `ws_clients`, `upload_bytes`, `download_bytes`, `auth_failures`, `shed_throttles`).

---

## 10. Embedded Web Management Interface & POSIX File Manager

Each `dgfs` client mount optionally embeds a **high-craft, single-binary Web Management Console and Global POSIX File Manager** (`src/webui/` + `web/`), enabled explicitly per mount via mount options.

### 10.1 Mount Options & Zero-Cost-When-Off Law
- **Disabled by default:** When `-o webui` is absent, zero sockets open, zero `gfs-webui` threads spawn, and zero runtime RAM is allocated.
- **Mount options** (with matching `GFS_WEBUI_*` knobs in `src/core/knobs.zig`):
  - `-o webui` — enable the embedded web server on default loopback `127.0.0.1:9443`.
  - `-o webui_bind=<ip:port>` — explicit listen address (e.g., `127.0.0.1:9443`, `0.0.0.0:9443`, or `[::1]:9443`).
  - `-o webui_tls_cert=<path>,webui_tls_key=<path>` — TLS certificate/key (`0600`, `O_NOFOLLOW`, zeroized on drop); optional `webui_tls_client_ca=<path>` for mutual TLS. Loopback may auto-generate an ephemeral self-signed cert (or plain HTTP only when explicitly opted into with `webui_insecure_loopback`); **binding to any non-loopback address REFUSES startup loud unless both TLS and authentication are configured**.
  - `-o webui_auth=<token|pam|oidc|mtls>` & `-o webui_token_file=<path>` — authentication posture. Loopback default generates a cryptographically random one-time bootstrap bearer token (printed to mount log / stored `0600` in runtime dir); PAM/OIDC/mTLS map authenticated sessions to explicit POSIX `(uid, gid, supplementary_groups)` and separate **Cluster Admin** vs. **File User** roles.
  - `-o webui_ro` — read-only posture: full observability, diagnostics, browsing, preview, and file download allowed; all mutating filesystem and admin operations return `403 Forbidden`.

### 10.2 Architecture, Isolation, & Single-Binary Embedding
- **Pure-Zig HTTP/1.1 + HTTP/2 + WebSocket server (`src/webui/`):** Reuses our pure-Zig `io_uring` socket/HTTP2/TLS engine — zero nginx, zero Node.js, zero external runtime at deployment.
- **Compile-time embedded assets:** The frontend SPA (`web/`, built with modern TypeScript + crisp custom design system + zero bloat) is minified, pre-compressed (`zstd`/`gzip`), and embedded directly into the `dgfs` binary via `@embedFile` (`zig build -Dwebui=true`, on by default in `dist`).
- **Strict Hot-Path Isolation:**
  - Runs strictly on dedicated low-priority `gfs-webui` worker(s), accounted as its own CPU class in `daemon_cpu_ns_by_class`.
  - Never executes on `gfs-fuse-ur<qid>` or `gfs-fuse-ln<N>` queues and never holds any FUSE/inode/slot lock across HTTP/WebSocket network I/O.
  - Registered under the **R5 Memory Budget Authority** as a **sheddable** component (`webui_buffers`): file uploads/downloads stream in bounded fixed-size chunks (never buffering whole multi-GiB files in RAM), and under `Red` memory pressure streaming and WebSocket telemetry throttle gracefully before touching FUSE or WAL budgets.
- **Security & POSIX Fidelity Law:**
  - Because `dgfs` runs privileged, the File Manager **NEVER bypasses POSIX permissions as `root`**. Every file API call executes through the exact same POSIX permission, ACL, `IMMUTABLE`/`APPEND`, `PROJINHERIT`, and quota checks as FUSE using the authenticated session's `Ctx{ .uid, .gid, .groups }`.
  - Canonical inode/path resolution (zero `..` path traversal), strict `Content-Security-Policy`, CSRF protection, `SameSite=Strict` HttpOnly session cookies or Bearer tokens, rate-limited auth endpoints, and structured audit logging for every admin and mutating file operation.

### 10.3 Management Console Capabilities
Designed as a dark/light, responsive, keyboard-first (`Cmd/Ctrl+K` command palette) real-time storage operations interface covering both **this client mount** and the **global cluster**:
- **Live Telemetry & Performance Studio (WebSocket / SSE stream from `.stats`):**
  - Real-time cluster topology map (all live client mounts, TiKV stores/PD, federated Local/NFS/SMB/S3 backends), throughput (GiB/s), IOPS, `mdtest`-class ops/s, and **exact-sum phase latency waterfalls & heatmaps** (`fuse_op_ns`, `fsync_phase_ns`, `tikv_tx_ns`, `backend_io_ns`, `token_recall_rtt_ns`).
  - **Must-stay-0 Tripwire & Alert Bar:** Instant high-contrast diagnostic banner when any `invariant_tripwires > 0`, external conflict triggers, WAL replication degrades, or a backend enters degraded/offline state.
  - Per-thread-class CPU attribution (`gfs-fuse-ur*`, `gfs-fuse-ln*`, `gfs-tikv-io*`, `gfs-wal*`, `gfs-mat`, `gfs-webui`).
- **TiKV, Slot Leases, & Coherence Inspector:**
  - Live TiKV 1PC / Async Commit / 2PC breakdown, Pessimistic lock contention, PD TSO batch sizes, Region Cache hit/retry counters, slot-lease ownership & handover heatmap, and hot-directory stripe inspector.
  - Live **GPFS Token** (`MS`/`MX`/`DR`/`DW` counts, recall RTTs) and **Distributed `fcntl`/`flock` Lock Table** viewer (holder node, pid, byte range, blocked waiters, admin stale-lock clear).
- **Memory Budget (R5), Caches, WAL & Materializer:**
  - Live Green/Yellow/Red R5 budget breakdown (Read Cache RAM/NVMe, Supervisor Write Cache, Local NVMe WAL occupancy + peer replica health).
  - Live **Materializer Queue** monitor (pending S3 `UploadPartCopy` bytes vs. `UploadPart` bytes, deferred physical renames, cross-backend moves, pause/resume/throttle controls).
- **Federated Backends & Dual-Write Conflict Center:**
  - Per-backend cards for Local Disk, NFS, SMB, and Object/S3 (latency, throughput, free/used capacity, `write_exclusive` vs. `dual-rw`, event-watcher health, `add`/`drain`/`scan`/`policy` controls).
  - **Conflict Resolution Workbench:** Inspect dual-write conflicts, compare GFS vs. external metadata/ETags, resolve or clean `.gfs-conflicts/` entries.
- **Quotas, Online `fsck`, & Configuration:**
  - Visual User / Group / Project quota usage bars, live soft/hard limit editing, one-click `quota recount`.
  - Trigger/monitor online `fsck`, view live `GFS_*` knob table (derived vs. explicit non-default values), and export a sanitized JSON diagnostics bundle.

### 10.4 Full POSIX Global File Manager
A fast, modern, multi-pane file explorer operating directly over the global federated namespace:
- **Scalable Navigation:** Virtualized tree + table/grid views backed by cursor-paginated `readdir` (handles million-file directories smoothly without loading full listings into DOM or daemon RAM), breadcrumbs, path autocomplete, sort/filter, keyboard navigation, and **dual-pane mode** for drag-and-drop across backends.
- **Backend Locality & State Badges:** Every file/folder clearly displays its hosting backend (`Local`, `NFS`, `SMB`, `S3`), materialization state (`Synced`, `WAL Staged`, `Materializing`, `Rename Pending`, `CoW Shared`, `Conflict`), cache warmth, and active lock/token indicators.
- **Complete General Filesystem Operations:**
  - **Upload & Download:** Drag-and-drop multi-file and folder uploads (chunked, resumable streaming straight into the write path), HTTP `Range`-capable downloads, and streaming multi-file `.tar`/`.zip` archive download.
  - **Rich In-Browser Previews & Editing:** Streaming previews for code/text (syntax-highlighted), JSON/YAML/CSV/Parquet headers, images, PDFs, audio/video (HTTP `Range` streaming), plus an inline text/config file editor with atomic save.
  - **All POSIX File Operations:** Create file/folder, rename/move (including **instant atomic cross-backend moves**, e.g., dragging from Local to S3), copy & **instant O(1) CoW Clone** (`copy_file_range`), delete / recursive remove (with confirmation & progress), create symlinks and hard links.
  - **Deep POSIX & Federation Inspector Drawer:** Visual `chmod` (rwx + suid/sgid/sticky), `chown`/`chgrp`, POSIX ACL editor, `chattr` flags (`IMMUTABLE`, `APPEND`, `PROJINHERIT`) + `projid`, full **Extended Attributes (`xattr`)** editor, physical backend path + `ETag`/version inspector, per-directory backend placement policy editor, and one-click **Materialize Now**!

---

## 11. Engineering discipline & conformance gates

Carried directly from SqueezeFS ([charter.md §11](file:///home/justin/Source/squeezefs-zig/docs/charter.md) & [AGENTS.md](file:///home/justin/Source/squeezefs-zig/AGENTS.md)):

- **Build profiles:** `gate` (default: `ReleaseSafe` + thin LTO, all assertions/tripwires armed) and `dist` (`ReleaseSafe` + fat LTO + split `.debug` with `.gnu_debuglink`). Tests default to `Debug` (lock-order rail + fiber-stack canary armed).
- **Red-first TDD & Static Rails:** Every feature and externally found failure lands with a red repro test first. No sleeps for synchronization (`GFS_TEST_*` fault/pause seams). Static rails (`tests/rails.zig`) verify knob registration, derivation tie tests, lock-order discipline, and zero dead code. Sharded test runner with cost tables and hang watchdog (`exit 124` + full thread stacks).
- **Fuzzing:** Every untrusted parser/decoder (FUSE ABI, Protobuf/HTTP2/`kvproto`, ONC-RPC/XDR/NFS, SMB3 wire, HTTP/S3 XML, WAL frames, cluster wire, IPC ring, **Web UI HTTP/WebSocket/multipart/JSON request decoders**) has a fuzz target + property-test round-trip mirror.
- **Multi-Backend Conformance Venue (Zero Mocks!):**
  - Local venue stands up real backend targets locally for automated gate runs:
    - **Local Disk:** loopback/zram/NVMe ext4/xfs directory.
    - **NFS:** real Linux kernel `nfsd` (v3 & v4.2 exports) or Ganesha.
    - **SMB:** real `smbd` (Samba SMB 3.1.1 share, testing both case-sensitive and case-insensitive configurations!).
    - **Object (S3):** real local S3 server (`garage` or `minio` or `versitygw` on loopback/zram).
    - **TiKV:** real local 3-node TiKV + PD cluster (`tiup playground` or local `pd-server`/`tikv-server` rig) for integration/release gates, plus `MemKvStore` for fast unit/smoke shards!
- **Release Gate:**
  - Full `pjdfstest` (8,798 subtests), full `LTP` (`fs` + `syscalls`), full `xfstests -g auto`, cross-node distributed lock & coherence suite (multi-mount `fcntl`/`flock`, shared-file read/write, kill -9 crash matrix), dual read/write external mutation & conflict suite, **Web UI API security/permission matrix + headless-browser E2E suite** (verifying auth/TLS enforcement, POSIX uid/gid isolation, zero FUSE throughput regression with `-o webui`, and full File Manager + management flows), and `fsck --offline` clean across **ALL FOUR backends** (adjudicated stock-FUSE kernel exceptions ONLY, enforced by non-rotting ledgers in `docs/gates/`).

---

## 12. Delivery order (each rung red-first, gated, with an evidence note in `docs/evidence/`)

1. **Rung 1 — Core Foundation, Executor & Model Checker:**
   `core/` (knobs registry, `sqzhash128`, sharded counters/histograms/tripwires, errors, clocks, logging), `model/explorer.zig`, `sync/` primitives, `exec/` (`std.Io` fiber executor + `io_uring` ring park), `mem/` (R5 memory budget authority + unified sharded LRU `cache.zig`), `tests/rails.zig` + sharded hang-watchdog `test_runner.zig`.
2. **Rung 2 — Pure-Zig TiKV + PD Client & `MetaStore` Layer:**
   `MetaStore` vtable + `MemKvStore` (in-process simulator with region splits/conflicts) → pure-Zig `io_uring` HTTP/2 + Protobuf (`pdpb`/`kvrpcpb`) client → PD TSO batcher + lock-free Region Cache → 1PC, Async Commit, 2PC fallback, and sorted Pessimistic Locking → live 3-node TiKV integration & fault-injection suite.
3. **Rung 3 — FUSE-over-io_uring Transport & Local-Disk POSIX Engine:**
   Port/adapt SqueezeFS's buffer-pool FUSE-over-io_uring transport (`src/fuse/`), mount supervisor, `.stats` inode, `atime`/`inode_flags`/`FUSE_EXPORT_SUPPORT`/`FUSE_SYNCFS`, TiKV slot-keyed POSIX metadata engine (strict serializability rules, orphan table, `OPEN`/`FLUSH`/`RELEASE`), and **Backend 1: Local Disk (`io_uring`)**. **Gate bar:** full `pjdfstest` + `LTP` + `xfstests -g auto` green on Local Disk!
4. **Rung 4 — Peer-to-Peer Cluster Wire, GPFS Tokens, & Distributed `fcntl`/`flock` Locks:**
   mTLS/kTLS cluster wire (`src/wire/`), member leases & fencing epochs in TiKV, slot leases & handover, GPFS-strict `MS`/`MX`/`DR`/`DW` tokens + `FUSE_NOTIFY_INVAL_INODE`, distributed `fcntl`/`flock` lock server + `FUSE_INTERRUPT` (`EINTR`) + deadlock detection + grace-period recovery. **Gate bar:** multi-node coherence, shared-file IOR/mdtest, distributed lock tests, and kill -9 recovery green!
5. **Rung 5 — Local NVMe WAL, Write Cache, Materializer, & Object (S3) Backend:**
   `O_DIRECT` checksummed Local NVMe WAL (+ optional peer WAL replication), extent overlay composition, pure-Zig async S3 client (HTTP/2 + SigV4 + `UploadPartCopy`), async Background Materializer (partial writes + deferred renames + CoW clones). **Gate bar:** full `pjdfstest` + `LTP` + `xfstests -g auto` + `dm-flakey`/kill -9 crash consistency green on **Object (S3)**!
6. **Rung 6 — NFS (v3/v4.x) & SMB (3.1.1) Native Backends:**
   Pure-Zig async ONC-RPC/XDR NFSv3/v4.2 driver + pure-Zig async SMB 3.1.1 driver (name escaping, case-collision map, open-unlink orphan handling). **Gate bar:** full `pjdfstest` + `LTP` + `xfstests -g auto` green on **NFS** and **SMB**!
7. **Rung 7 — Global Namespace Federation & Dual Read/Write External Change Detection:**
   Multi-backend unified namespace mount table, cross-backend atomic `rename()` + async physical migration, per-backend Change Detectors (`fanotify`/`inotify`, `SMB2_CHANGE_NOTIFY`, NFS revalidator, S3 event ingest + scanner), conflict policies (`gfs-wins` / `external-wins` / `quarantine`), and dual read/write torture suite.
8. **Rung 8 — Distributed Quotas & Online/Offline `fsck`:**
   Distributed `Qmt`/`Qsd` user/group/project quotas (`chattr +P -p`, project-scoped `statfs`, `EDQUOT`), online `quota recount`, and `fsck` (TiKV structural integrity, orphan verification, WAL consistency, backend binding reconciliation, C18 quota integrity).
9. **Rung 9 — Embedded Web Management Console & Global POSIX File Manager:**
   Per-mount `-o webui` pure-Zig HTTP/1.1+HTTP/2+WebSocket server on isolated `gfs-webui` lane, TLS/auth/POSIX `(uid, gid, groups)` enforcement, compile-time `@embedFile` modern dark/light SPA (`web/`), live `.stats` telemetry charts & latency heatmaps, TiKV/slot/token/lock/backend/WAL/materializer/conflict/quota/fsck management consoles, and full virtualized multi-pane POSIX File Manager (chunked streaming upload/download, `Range` previews, inline editor, CoW clone, cross-backend drag-and-drop, `chmod`/`chown`/ACL/xattr/`chattr` inspector). **Gate bar:** security/permission matrix, fuzz targets, zero FUSE hot-path regression, and headless-browser E2E green!
10. **Rung 10 — Optional Client Bypass (`LD_PRELOAD`/C SDK) & Release Benchmarks:**
    Shared-memory ring `LD_PRELOAD` interposer + C SDK (including `FIEMAP`), nightly fuzz campaign, and full multi-node IO500 / `mdtest` / `fio` baselines across all four backends.
