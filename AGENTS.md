# AGENTS.md — dgfs working conventions

**Four Core Philosophies (in order):**
1. **KISS (Keep It Stupid Simple)** — one binary, minimal clean abstractions, derived defaults, delete any layer that does not earn its keep on measured evidence.
2. **Performant** — `io_uring` everywhere, zero per-op hot-path allocations, latch-free hot paths, TiKV 1PC colocation, GPFS tokens, sub-ms WAL `fsync`, measured bars.
3. **Beautiful** — high-craft embedded Web UI & File Manager, crisp aligned CLI & diagnostics, idiomatic readable Zig with zero dead code.
4. **Secure** — fail-closed by default, `ReleaseSafe` in production, mandatory TLS+auth off-loopback, strict POSIX `(uid, gid, groups)` in the File Manager, mTLS/kTLS, zeroized `0600` credentials, fuzz every untrusted decoder.

**`docs/charter.md` is the specification.** Read it before touching core logic. Architectural decisions live in `docs/decisions/`, delivery rung evidence notes in `docs/evidence/`, and adjudicated conformance ledgers in `docs/gates/`.

Reference heritage: SqueezeFS (`/home/justin/Source/squeezefs-zig`) is our engineering precedent for the FUSE-over-io_uring transport, `std.Io` fiber executor, sharded LRU cache core, R5 memory budget authority, model checker, observability contract, and POSIX conformance discipline. Reuse proven patterns cleanly; never carry raw-block/MetaLV assumptions that do not apply to TiKV or federated native backends.

## Target Venue

- **Stock Linux ≥ 7.4** with `CONFIG_FUSE_IO_URING=y` and `fuse.enable_uring=Y`. No kernel patches.
- **Zig 0.17.0+**. No third-party async runtimes; no Rust/Go/C++ FFI bridges.
- **Multi-backend conformance rig (zero mocks for integration/release gates):**
  - Local Disk (loopback/zram/NVMe)
  - NFS (real `nfsd` v3/v4.2 or Ganesha)
  - SMB (real Samba `smbd` SMB 3.1.1, both case-sensitive and case-insensitive shares)
  - Object/S3 (real local S3 target such as Garage/MinIO)
  - TiKV + PD (real local 3-node cluster for integration/release gates; in-process `MemKvStore` for fast unit/smoke shards)

## Conventions (Zig 0.17+)

- **Explicit allocators everywhere**; hot paths own pools and allocate nothing per op.
- **Knobs (`src/core/knobs.zig`):** Single registry and parser for every `GFS_*` env var. Out-of-range refuses loud (never clamps); unregistered literals fail `zig build rails`.
- **Derivations:** Every sizing default is a pure function of `derive.Facts` + budget with a drift-is-red tie test. Fixed clamps carry their reason on the line.
- **Observability:** `ShardedCounter` (never shared-line RMW on hot paths), `Gauge`, exact-sum `ShardedLatencyHistogram`, and must-stay-0 `Tripwire` for every "cannot happen" (never panic inside a FUSE handler).
- **On-disk / WAL / wire codecs:** `extern struct`, explicit endianness, `comptime` size assertions, canonical total decoders, `sqzhash128` (low 64-bit) checksums, and fuzz targets for every untrusted decoder.
- **Atomics:** Explicit orderings with a comment naming the paired fence.
- **Executor (`src/exec/`):** Blocking/waiting code takes `io: std.Io`; hot paths never take `Io`. Device and network waits park fibers via `Io.futexWaitUncancelable`, never OS lane threads. Optional `-o webui` runs strictly on isolated `gfs-webui` workers under a sheddable R5 memory budget component and enforces session POSIX `(uid, gid, groups)` on all File Manager ops.
- **Model checks (`src/model/explorer.zig`):** Every lock-free core and distributed protocol ships as a standalone model (`expectHolds`) paired with a proven weakening (`expectFails`).
- **Red-first TDD:** Tests define the contract; every bug lands with a red repro first. No sleeps for synchronization (`GFS_TEST_*` seams only).
- **No dead code.** Delete it; never suppress it.
- Each delivery rung lands with a ≤1-page evidence note in `docs/evidence/`.
