# 0001 — Core Architecture: TiKV Direct, Native Data-in-Place Federation, Linux ≥ 7.4 FUSE-over-io_uring, and Distributed POSIX Coherence

Status: accepted 2026-12-30. Scope: charter §§0–7.

## Context

`dgfs` is a new global POSIX filesystem built in Zig 0.17+ that leverages everything proven in SqueezeFS (`/home/justin/Source/squeezefs-zig`) while shifting from SqueezeFS's raw shared-block NVMe substrate to four heterogeneous backends (**Local Disk**, **NFS**, **SMB**, and **Object/S3**) under a single 100% POSIX-compliant global namespace.

Seven foundational architectural forks had to be resolved before implementation begins.

## Decisions

### 1. Backend Data Layout: Native Data-in-Place Federation
- Files remain **natively readable and writable** on Local Disk, NFS, SMB, and Object (S3) in their standard paths/keys so existing petabyte datasets can be federated without migration and external tools can access data directly.
- **100% POSIX bridge:** TiKV is authoritative for all POSIX metadata (inodes, dentries, hard links, permissions, `uid`/`gid`, nanosecond timestamps, xattrs, ACLs, `IMMUTABLE`/`APPEND`/`PROJINHERIT`, special files, quotas, orphans). Backend gaps (S3 immutability/lack of directory rename, SMB case-insensitivity/forbidden characters/sharing violations, NFS `root_squash`/NFSv3 missing xattrs) are bridged transparently by TiKV + staging overlays + deterministic SMB name escaping + background materialization.

### 2. Metadata Engine: Direct FUSE Client → TiKV (No MDS Tier), Pure-Zig `io_uring` Client
- **Why TiKV over FoundationDB / SQL / NoSQL:**
  - Proven at 7–10B+ files in distributed filesystems (e.g., JuiceFS); strong Multi-Raft + RocksDB horizontal scaling; native **1PC (One-Phase Commit)** and **Async Commit**; first-class **Pessimistic Locking** (superior to pure OCC under hot directory contention); no 5 s / 10 MB hard transaction cap.
  - JuiceFS benchmarks show TiKV leading FDB on direct-client `mdtest` file creates (~4,053 vs ~2,908 ops/s) and dir/file stats (~49.5k / 7.8k vs ~17.7k / 3.4k ops/s), while FDB holds an edge on multi-shard commit tail latency (~1.7–2.9 ms vs ~3.8 ms classic 2PC). Colocating SqueezeFS-style slot trees (`slot_id ‖ kind ‖ ...`) in single TiKV Regions unlocks **TiKV 1PC** (1 RTT + 1 Raft round) for >95% of POSIX mutations, and slot-lease caching/batching removes per-op DB round trips on hot paths.
  - **Closing Snapshot Isolation write skew:** Because TiKV defaults to Snapshot Isolation (unlike FDB's Strict Serializability), `dgfs` enforces strict POSIX serializability via parent `dir_epoch` write-write coupling, lexicographically ordered pessimistic locks on cross-slot ops, a global `dir_rename` lease (Lustre BFL), and monotonic slot-lease fencing generations.
- **Pure-Zig client (`src/meta/tikv/`):** Native HTTP/2 + minimal Protobuf (`pdpb`/`kvrpcpb`) over `io_uring` sockets directly on our `std.Io` fiber executor — zero Rust/Go/C++ toolchain dependency and full latency/allocation control. Abstracted behind a `MetaStore` vtable paired with an in-process `MemKvStore` for instant red-first TDD.

### 3. Kernel & FUSE Transport Floor: Stock Linux ≥ 7.4 FUSE-over-io_uring Only
- Direct reuse of SqueezeFS's zero-libfuse FUSE-over-io_uring buffer-pool transport, `std.Io` fiber executor, payload-lease commit gate, sideband notify/interrupt channel, and mount supervisor. No classic `/dev/fuse` polling fallback code is carried.

### 4. Multi-Node Coherence & Locking: Peer-to-Peer GPFS Tokens + Distributed `fcntl`/`flock`
- Reuses SqueezeFS's symmetric peer-to-peer cluster wire (mTLS/kTLS) with TiKV as the durable control plane (member registry, slot leases, endpoints, lock recovery journal).
- Slot lease holders grant/recall GPFS-strict metadata & data tokens (`MS`/`MX`/`DR`/`DW`) and arbitrate distributed cross-node `fcntl` byte-range and `flock` locks (including `FUSE_INTERRUPT` → `EINTR`, deadlock detection, and grace-period failover recovery).
- Unlike SqueezeFS (which latched `no_open`/`no_flush` with kernel-local locks), `dgfs` serves `OPEN`/`FLUSH`/`RELEASE` with a zero-RPC lock-free fast path when no locks are held on the inode.

### 5. Dual Read/Write External Access with Change Detection & Explicit Conflict Policy
- External applications may both read and write underlying Local/NFS/SMB/S3 backends directly.
- Change detection combines native push notifications (`fanotify`/`inotify`, `SMB2_CHANGE_NOTIFY`, S3 event ingest) with bounded revalidation (`statx` / NFSv4 `change` / SMB `ChangeTime` / S3 `ETag`) and periodic scanning.
- True conflicts (external overwrite racing a dirty GFS overlay) follow an explicit per-backend policy (`gfs-wins`, `external-wins`, or `quarantine`) and always increment alert counters — never silent byte splicing.

### 6. Object (S3) Random/Partial Writes & `fsync`: Local NVMe WAL + Async `UploadPartCopy` Materialization
- Random/partial writes to large S3 objects write dirty extents to a checksummed `O_DIRECT` Local NVMe WAL (+ optional synchronous peer WAL replication over the cluster wire for node-loss HA) and commit overlay pointers to TiKV, giving sub-millisecond durable `fsync`.
- An async Background Materializer reconstructs clean native S3 objects using **`MultipartUpload` + server-side `UploadPartCopy`** for untouched ≥5 MiB ranges, avoiding redundant full-object re-uploads while keeping S3 natively readable.

### 7. Direct Reuse of SqueezeFS Engineering Discipline
- Zig 0.17 `ReleaseSafe` production builds, exhaustive model checking (`src/model/explorer.zig`) with proven weakenings, single knob registry + static rails, virtual `.stats` JSON inode with sharded counters and must-stay-0 tripwires, fuzzing of every untrusted wire/format decoder, and non-rotting adjudicated conformance ledgers (`pjdfstest`, `LTP`, `xfstests -g auto`) across all four backends.

## Consequences

- Upfront investment in pure-Zig protocol engines (TiKV HTTP/2+Protobuf, NFSv3/v4 XDR, SMB 3.1.1, S3 HTTP/2+SigV4) is higher than wrapping C/Rust libraries, but yields a single static `ReleaseSafe` Zig binary with unified `io_uring` fiber scheduling, zero foreign runtimes, and end-to-end observability/fuzzability.
- Keeping `MetaStore` cleanly abstracted guarantees fast unit/model/smoke iteration (`MemKvStore`) and preserves future flexibility (e.g., adding an optional stateless proxy tier if deployments exceed direct-to-TiKV client connection limits, or plugging an alternative KV backend for A/B comparison).
