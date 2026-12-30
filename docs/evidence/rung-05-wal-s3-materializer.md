# Rung 5 Evidence Note — Local NVMe `O_DIRECT` WAL, Extent Overlay & S3 `UploadPartCopy` Materializer

**Status:** Complete & Verified (Unit + Model Check + Fuzz + Static Rails + Live 5-VM Incus Cluster against Real RustFS 1.1.0)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **Local NVMe `O_DIRECT` WAL (`src/data/wal.zig`, `wal_model.zig`):**
   - Checksummed 4 KiB sector-aligned `WalFrameHeaderWire` (`extern struct`, 64 B, `sqzhash128` header & payload checksums, `WAL_OP_WRITE` / `WAL_OP_PUNCH_HOLE` / `WAL_OP_TRUNCATE`, monotonic LSN).
   - `O_DIRECT` + `fdatasync` append (graceful buffered+`fdatasync` fallback on filesystems without `O_DIRECT`), deterministic crash replay stopping cleanly at any torn/truncated tail, and `fuzzkit.fuzz` total header decoder.
   - Exhaustive `wal_model.zig` proof of WAL reservation + `materialization_gen` CAS (`drop_gen_check` weakening -> `InvariantViolated`).
2. **TiKV Extent Overlay & Composed Reader (`src/data/overlay.zig`):**
   - Canonical `OverlayExtentWire` (56 B, `sqzhash128` + `fuzzkit.fuzz`) stored at `keyspace.overlayKey(ns_id, ino, range_start)`.
   - Exact interval-splitting `applyOverlay` / `truncateOverlays` keeping extents strictly disjoint & sorted, plus `composeRead` composing base S3 reads, WAL extents (local or remote peer), and sparse `PUNCH_HOLE` zero tombstones.
3. **Encrypted Cross-Peer WAL Fetch (`src/wire/cluster.zig`, `src/coherence/peer.zig`):**
   - Added `Verb.wal_read` / `Verb.wal_read_reply` over ChaCha20-Poly1305 `PeerConn` so any client immediately reads unmaterialized WAL extents written on another node BEFORE materialization.
4. **S3 Multipart Upload & Server-Side `UploadPartCopy` (`src/backend/s3.zig`):**
   - Multi-header canonical AWS SigV4 + `createMultipartUpload`, `uploadPart`, `uploadPartCopy` (`x-amz-copy-source` + `x-amz-copy-source-range`), `completeMultipartUpload`, `abortMultipartUpload`, XML parsers + fuzz, and loopback multipart wire test.
5. **Async Background Materializer & Cross-Backend Migrator (`src/data/materializer.zig`, `src/fs/posix.zig`, `src/main.zig`):**
   - Partitions dirty S3 objects ≥ 5 MiB into aligned parts: untouched parts use server-side **`UploadPartCopy`** (zero client upload bandwidth), dirty parts compose base + WAL + holes via `UploadPart`, committed atomically in TiKV under `materialization_gen` CAS.
   - Drains deferred cross-backend `BINDING_FLAG_RENAME_PENDING` moves (`mv /local/x /s3/x`).
   - Added registered knobs `GFS_WAL_DIR` and `GFS_MATERIALIZE_INTERVAL_MS`, `--wal-dir` on `dgfs mount`, and `dgfs materialize` CLI subcommand.

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 440/440 tests passed** (`435/435 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips, 0 failures).
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh` against real TiKV v8.5.1 + RustFS 1.1.0 + Linux NFSv4):**
  - Created 12 MiB `/mnt/dgfs/s3/big.bin`, base-materialized to RustFS, then executed a 4 KiB random `pwrite` + `fsync` at offset 6 MiB into Local NVMe WAL.
  - Verified `dgfs-client2` immediately read the unmaterialized 4 KiB WAL patch at offset 6 MiB over encrypted peer wire BEFORE materialization.
  - Ran `dgfs materialize` -> `Materialized inodes=1 cross_moves=0 part_copy=2 (7340032 B) part_upload=1 (5242880 B)` (7 MiB copied server-side on RustFS via `UploadPartCopy`, only dirty 5 MiB part uploaded).
  - Verified SHA-256 (`45802d1aa200960a14c859e687d6b63d118545c8b80f196cd5bb479f2cb6e6e3`) matched identically across `dgfs-client` FUSE, `dgfs-client2` FUSE, and direct native RustFS HTTP GET.
  - Verified deferred cross-backend move (`mv /mnt/dgfs/local/migrate.txt /mnt/dgfs/s3/migrate.txt` -> `cross_moves=1`, readable on `dgfs-client2`, old local file removed).
