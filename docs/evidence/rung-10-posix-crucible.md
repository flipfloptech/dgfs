# Rung 10 Evidence — Multi-Backend POSIX Crucible (`pjdfstest` + `LTP` + `xfstests`)

**Date:** 2027-01-01  
**Train:** `dgfs` (`Distributed Global File System`, Zig `0.17.1`, `ReleaseSafe`)  
**Gate Verdict:** **PASS — 507/507 tests passed** (`502` unit/model/fuzz + `5` static rails, `0` leaks, `0` skips, `zig fmt --check` clean)

## Real-Backend Conformance Matrix (Zero Mocks)

| Suite | `/local` (ext4) | `/nfs` (NFSv4.2) | `/s3` (RustFS + NVMe WAL) | `dgfs fsck` | Ledger |
|---|---|---|---|---|---|
| **`pjdfstest`** (POSIX.1-2008) | **8,798 / 8,798 PASS** | **8,798 / 8,798 PASS** | **8,798 / 8,798 PASS** | `clean=true` | [pjdfstest-exceptions.md](../gates/pjdfstest-exceptions.md) (`0`) |
| **`LTP fs`** (73 tests) | **73 / 73 PASS** | **73 / 73 PASS** | **73 / 73 PASS** | `clean=true` | [ltp-exceptions.md](../gates/ltp-exceptions.md) (`0`) |
| **`LTP syscalls`** (591 FS tests) | **591 / 591 PASS** | **591 / 591 PASS** | **591 / 591 PASS** | `clean=true` | [ltp-exceptions.md](../gates/ltp-exceptions.md) (`ours=0`, `1` venue) |
| **`xfstests -g quick`** (`generic/001`–`809`) | **100% PASS** (`0` fail) | **100% PASS** (`0` fail) | **100% PASS** (`0` fail) | `clean=true` per test | [fstests-exceptions.md](../gates/fstests-exceptions.md) (`4` venue/kernel + `128` dm/blk N/A) |

## Key Engineering Landings (All Strict Red → Green TDD)

1. **Initial Mount Permissions & S3 Object Metadata ([reconcile.zig](../../src/data/reconcile.zig), [s3.zig](../../src/backend/s3.zig), [materializer.zig](../../src/data/materializer.zig)):**
   - POSIX backends (`local`, `nfs`, `smb`) inherit authentic backing `(mode, uid, gid)` on initial mount; Object/S3 roots and untagged objects default fail-closed to `root:root` (`0:0`, `0700`/`0600`) and honor/persist `x-amz-meta-dgfs-{mode,uid,gid}` (stripping `S_ISUID|S_ISGID` on untrusted external ingest).
2. **POSIX.1e ACLs, `FUSE_STATX`, `FUSE_STATFS` & `KILLPRIV_V2` ([acl.zig](../../src/fs/acl.zig), [abi.zig](../../src/fuse/abi.zig), [session.zig](../../src/fuse/session.zig), [posix.zig](../../src/fs/posix.zig), [mounted.zig](../../src/backend/mounted.zig)):**
   - Full `FUSE_POSIX_ACL` support (access/default ACL inheritance, mask, `umask` override, `chmod` sync); full `FUSE_STATX` (opcode 52 with `btime` + `STATX_ATTR_{IMMUTABLE,APPEND}` + `EOPNOTSUPP` on unsupported `chattr` bits); real backing `fstatfs(2)` capacity in `FUSE_STATFS`; `fallocate` `ENOSPC` & quota checks plus Linux 7.4 `clearKillPriv` across `write`/`truncate`/`fallocate`.
3. **Linux OFD Locks & Async `FUSE_RELEASE` Linearization ([session.zig](../../src/fuse/session.zig)):**
   - Per-open monotonic `fh` + `FhLockTracker` (zero-mutex `active == 0` fast path) releases OFD locks on bare `FUSE_RELEASE(fh)` without clobbering sibling POSIX locks, and linearizes cross-lane `FUSE_GETLK`/`FUSE_SETLK` against stock Linux's async `fuse_file_put` release.
4. **O(1) Metadata-Only S3 Renames, Striped Unlink Serialization & Reconciler Safety ([posix.zig](../../src/fs/posix.zig), [reconcile.zig](../../src/data/reconcile.zig)):**
   - Eliminated non-atomic post-commit S3 `CopyObject`+`DeleteObject` races: S3 file, directory, and `RENAME_EXCHANGE` renames keep `physical_key` and `revPathIdx` intact in O(1), update only `desired_path`, serialize post-commit `unlinkNative` vs `createInner` via `phys_key_locks`, and prevent `Reconciler` from resurrecting phantom renamed S3 prefixes or cross-contaminating recreated keys.
5. **TiKV Lock Resolution, Prompt Materializer Shutdown & Batched `readdir` ([client.zig](../../src/meta/tikv/client.zig), [materializer.zig](../../src/data/materializer.zig), [posix.zig](../../src/fs/posix.zig)):**
   - `TiKvStore.resolveLock` waits with bounded backoff across full 30s lock TTLs and resolves all locked keys per batch without burning region-epoch retries; `Materializer.materializeQueue` checks `stop` between inodes for prompt clean `FUSE_DESTROY` exit; `PosixFs.readdir` uses a single `tx.batchGet` (~10x faster large-dir scans); nanosecond `nowNs()` + real backing `st_mtim` tracking preserves explicit `utimensat` mtimes across remounts; root `<mountpoint>/.config` enables zero-flag `dgfs clone src dst`.

## Verification Summary
- `zig build gate -Drelease-gate=true --summary all`: **9/9 steps succeeded; 507/507 tests passed** (`502` unit/model/fuzz + `5` static rails, `0` leaks).
- `zig build sdk -Doptimize=ReleaseSafe` + `zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe`: exit 0.
- Post-fix `pjdfstest` regression pass: **8,798 / 8,798 PASS**, `dgfs fsck clean=true`.
