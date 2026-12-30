# Rung 2 Evidence Note — Pure-Zig TiKV + PD Client, `MetaStore`, & Cryptographic RBAC

- **Date:** 2026-12-30
- **Branch:** `dev`
- **Gate command:** `zig fmt build.zig src tests && zig build gate -Drelease-gate=true --summary all && zig build`
- **Result:** **9/9 steps succeeded; 358/358 tests passed** (`353/353` `dgfs-unit`, `5/5` `dgfs-rails`, `0` skipped, `0` failed; `MaxRSS: 84 MiB`).

## Delivered Components

1. **1PC Slot Forest Keyspace & Canonical Wire Codecs ([keyspace.zig](../../src/meta/keyspace.zig)):**
   - Big-endian `memcmp`-ordered domain-separated keyspace (`DOMAIN_CONTROL = 0x01`, `DOMAIN_SLOT = 0x02`, `W = 65,536` slots) colocating parent inodes, dentries, xattrs, backend bindings, overlays, and parent-affinity children in one TiKV Region.
   - `extern struct` explicit-endianness codecs with `comptime` size assertions and `sqzhash128` checksums (`InodeRecord`, `DentryRecord`, `BackendBinding`, `SlotLeaseRecord`) + `fuzzkit.fuzz` total-decoder target.
2. **Pluggable `MetaStore` VTable & `MemKvStore` Simulator ([store.zig](../../src/meta/store.zig), [mem_kv.zig](../../src/meta/mem_kv.zig)):**
   - Unified RAII `Tx` contract (`begin`, `get`, `scan`, `put`, `delete`, `lockKeys`, `commit`, `rollback`) enforcing Charter §2 Level 7 ascending pessimistic lock order (`tikv_unsorted_pessimistic_locks` must-stay-0 tripwire).
   - In-process MVCC `MemKvStore` simulator with configurable Region split boundaries proving 1PC vs. Async Commit vs. 2PC fallback, snapshot isolation, pessimistic lock contention, and ordered prefix scans.
3. **Pure-Zig Native TiKV + PD Client ([src/meta/tikv/](../../src/meta/tikv/tikv.zig)):**
   - Zero Rust/Go/C++ FFI bridges.
   - [proto.zig](../../src/meta/tikv/proto.zig): Zero-allocation Protobuf wire codec covering upstream `metapb`, `pdpb`, `errorpb`, `kvrpcpb`, plus TiKV memcomparable key codec (`encodeComparableKey`/`decodeComparableKey`) + `fuzzkit.fuzz`.
   - [http2.zig](../../src/meta/tikv/http2.zig): RFC 7540 HTTP/2 framing, RFC 7541 HPACK static/dynamic + Huffman decoder, and 5-byte gRPC envelope framing + `fuzzkit.fuzz`.
   - [region_cache.zig](../../src/meta/tikv/region_cache.zig): Lock-free `sync.ArcSwap`-published sorted Region Range Table with binary search, 1PC eligibility check, split replacement, and monotonic epoch guarding.
   - [tso.zig](../../src/meta/tikv/tso.zig) + [tso_model.zig](../../src/meta/tikv/tso_model.zig): Leader-follower PD TSO batcher coalescing concurrent callers into single `TsoRequest{count = N}` RPCs. Exhaustively model-checked with `model/explorer.zig` (`expectHolds`) alongside two proven weakenings (`drop_handoff` → `StuckViolated`; `duplicate_ts` → `InvariantViolated`).
   - [client.zig](../../src/meta/tikv/client.zig): Full `TiKvStore` implementing `MetaStore`, verified end-to-end over a real loopback TCP HTTP/2 gRPC PD+TiKV server for: single-region **1PC**, live Region split + `EpochNotMatch` PD cache refresh retry, multi-region **Async Commit**, multi-region ordered `Scan`, `min_commit_ts == 0` **2PC fallback**, `KeyIsLocked` → `KvCheckTxnStatus` + `KvResolveLock` retry, and sorted `KvPessimisticLock` + `KVPessimisticRollback`.
4. **Cryptographic RBAC & Signed Control Plane ([rbac.zig](../../src/core/rbac.zig), [0003-rbac-and-mount-path-backends.md](../../docs/decisions/0003-rbac-and-mount-path-backends.md)):**
   - Pure-Zig `std.crypto.sign.Ed25519` (`verifyStrict`) `SignedControlEnvelope` + canonical `PolicyTable` codec + `fuzzkit.fuzz`.
   - Built-in roles (`cluster-admin`, `storage-operator`, `client-rw`, `client-ro`, `auditor`), 10 fine-grained capability bits (`PERM_BACKEND_ADMIN`, `PERM_QUOTA_ADMIN`, `PERM_RBAC_ADMIN`, etc.), `/` boundary-aware namespace prefix scoping, and backend allow-lists.
   - Proven by tests: delegated `cluster-admin` can sign backend additions; `storage-operator` and `client-rw` cannot; single-byte payload tampering fails `verifyStrict`; key revocation + epoch bump rejects revoked signers and blocks rollback replay, firing `security_unauthorized_control_record`.

## Next Rung
- **Rung 3 + Incus Real-World Lab:** Unified Mounted-Filesystem backend (`src/backend/mounted/` covering Local Disk + kernel-mounted NFS/CIFS), TiKV-backed POSIX filesystem engine + FUSE-over-io_uring transport, RBAC-gated `dgfs` CLI commands (`init`, `rbac`, `backend add/list`, `mount`), and reproducible Incus lab (`TiKV + RustFS + NFS server + client`)!
