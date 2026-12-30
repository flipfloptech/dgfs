# Rung 7 Evidence Note — Dual-RW External Drift Reconciliation, Distributed Quotas & Online `fsck`

**Status:** Complete & Verified (Unit + Exhaustive Model Checks + Fuzz + Static Rails + Live 5-VM Incus Cluster)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **Dual Read/Write External Drift Reconciler & Conflict Policies (`src/data/reconcile.zig`, `src/data/reconcile_model.zig`):**
   - Scans mounted (`Local`/`NFS`/`SMB`) and `S3` backends against TiKV metadata: ingests externally born native files (with reverse-path index `0x07`), invalidates clean inodes modified externally (using `AT_STATX_FORCE_SYNC` on remote NFS/CIFS mounts to bypass kernel `acregmin` caching), removes vanished clean bindings, and enforces explicit `gfs_wins`, `external_wins`, and `quarantine` (`.gfs-conflict-<ts>`) policies on dirty-overlay dual-write collisions.
   - Wired live `POST /api/v1/reconcile` in the mounted daemon to recall peer GPFS `.mx`/`.dw` tokens and emit immediate local + remote `FUSE_NOTIFY_INVAL_INODE`.
   - Shipped exhaustive `reconcile_model.zig` (`expectHolds` + proven `splice_bug` weakening → `InvariantViolated`).
2. **Distributed User/Group/Project Quotas (`src/fs/quota.zig`, `src/fs/quota_model.zig`, `src/meta/keyspace.zig`):**
   - Persisted in TiKV `DOMAIN_QUOTA` (`0x06`) with Ed25519 `PERM_QUOTA_ADMIN` signed limit updates, canonical `QuotaRecordWire` codec (`fuzzkit.fuzz` total decoder), atomic `checkAndChargeInTx` wired into `PosixFs` (`create`, `mkdir`, `write`, `setattr`, `unlink`, `rmdir`), exact `EDQUOT` enforcement with root bypass-with-accounting, immediate delete-credit reuse, and online `recount`.
   - Shipped exhaustive `quota_model.zig` (`expectHolds` + proven `check_without_lock` weakening → `InvariantViolated`).
3. **Online Cluster `fsck` (`src/fs/fsck.zig`) & CLI / Web UI Integration (`src/main.zig`, `src/webui/`):**
   - Verifies 7 cross-plane invariants (root inode, dangling dentries, exact `C2` `nlink`, orphan queue, backend binding + native existence, dirty-overlay / materialize queue, and `C18` quota accuracy) with `--repair` remediation.
   - Added CLI commands `dgfs backend scan`, `dgfs quota <set|list|recount>`, `dgfs fsck [--repair]`, REST endpoints (`GET /api/v1/quotas`, `POST /api/v1/reconcile`, `POST /api/v1/fsck`), and Web UI live controls & Quotas view.

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 455/455 tests passed** (`450/450 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips, 0 failures).
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh`, isolated TiKV namespace):**
  - Direct native write on `dgfs-nfs:/export/dgfs/external-nfs.txt` → `dgfs backend scan --backend 2` (`ingested=1`) → read on both `dgfs-client` and `dgfs-client2`.
  - Direct native overwrite on `dgfs-nfs` → `POST /api/v1/reconcile?backend=2` (`updated=1`, `AT_STATX_FORCE_SYNC` + GPFS peer recall) → `dgfs-client2` read updated content immediately with zero wait.
  - Distributed hard quota (`uid=2000`, `1024 B`): 600 B write OK, second 600 B write refused with exact `EDQUOT (122)`, immediate delete-credit reuse succeeded after `unlink`, `dgfs quota list` reported exact `600/1024 B, 1/10 inodes`.
  - Online `dgfs fsck` across 16 inodes, 15 dentries, 12 bindings, and 1 quota reported `fsck clean=true issues(dangling=0 nlink=0 orphan=0 binding=0 mat_q=0 quota=0) repairs=0`.
