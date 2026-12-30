# Rung 9 Evidence — O(1) CoW Cloning, Real-Time `inotify` Watcher, C Client SDK (`libdgfs.so`) & Production Packaging

**Date:** 2026-12-30  
**Train:** `dgfs` (`Distributed Global File System`, Zig `0.17.1`, `ReleaseSafe`)  
**Gate Verdict:** **PASS — 467/467 tests passed** (462 unit/model/fuzz + 5 static rails, 0 leaks, 0 skips)

## Delivered Scope

1. **Instant O(1) Copy-on-Write (CoW) Cloning & Refcounted Reap ([keyspace.zig](../../src/meta/keyspace.zig), [posix.zig](../../src/fs/posix.zig), [session.zig](../../src/fuse/session.zig), [cow_model.zig](../../src/fs/cow_model.zig)):**
   - Added TiKV `ControlTag.cow_ref` (`0x0C`) shared-object reference counts keyed by `(ns_id, backend_id, sqzhash64(physical_key))`.
   - `PosixFs.cloneFile` clones clean same-backend regular files in O(1) via one pessimistic TiKV transaction bumping `cowRefKey` and marking both bindings `BINDING_FLAG_COW_SHARED` (transparently falling back to byte-range streaming across backends or dirty overlays).
   - `breakCowIfNeeded` automatically copies shared objects to private native keys on `write`, `setattr(FATTR_SIZE)`, and `fallocate` before mutating, decrementing `cowRefKey` and reaping when the last reference drops; `unlink` and orphan `release` respect `releaseCowRefInTx` so shared native data is never prematurely deleted.
   - Wired `tryCowCopyFileRange` into `FUSE_COPY_FILE_RANGE`, exposed `dgfs clone` CLI, and added `POST /api/v1/fs/clone` + **"CoW Clone"** button in the Web UI Inspector with strict POSIX `(uid, gid, groups)` DAC checks.
   - **Exhaustive Model Check (`src/fs/cow_model.zig`):** 3-thread concurrent `CowModel(.none)` passes `model/explorer.zig` (`>= 20` collapsed states, quiescence + cycle checks), while all three weakenings fail loudly:
     - `.unlink_without_refcount` → `error.InvariantViolated` (dangling shared physical object)
     - `.mutate_without_cow_break` → `error.InvariantViolated` (cross-clone corruption)
     - `.leak_on_cow_break` → `error.FinalViolated` (leaked native object)

2. **Real-Time Linux `inotify` External Drift Watcher ([watcher.zig](../../src/data/watcher.zig), [knobs.zig](../../src/core/knobs.zig), [main.zig](../../src/main.zig)):**
   - Dedicated `gfs-watch` background thread subscribes to `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` on every attached local `MountedBackend` root (`IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_CREATE`), skipping `.dgfs-backend-id` and `.gfs-conflict-*`.
   - Immediately ingests external native mutations via `Reconciler.scanAll(io, backend_id)` and triggers GPFS peer token recalls + `FUSE_NOTIFY_INVAL_INODE`.
   - Registered `GFS_WATCH_INTERVAL_MS` (default `0`, `0..=MS_MAX`) for optional periodic remote sweeps (NFS/SMB/S3) with zero idle remote network traffic by default.

3. **Direct-Bypass C Client SDK ([dgfs.h](../../sdk/dgfs.h), [c_api.zig](../../src/sdk/c_api.zig), [sdk_lib.zig](../../src/sdk_lib.zig)) & Packaging ([packaging/](../../packaging/), [README.md](../../README.md)):**
   - `zig build sdk` builds `libdgfs.so` (`6.0 MiB`) and installs `dgfs.h` (`2.8 KiB`), exporting all 8 C ABI symbols (`dgfs_version`, `dgfs_connect`, `dgfs_close`, `dgfs_stat`, `dgfs_pread`, `dgfs_pwrite`, `dgfs_clone`, `dgfs_fiemap`).
   - `zig build -Dprofile=dist dist` builds the fat-LTO stripped `ReleaseSafe` `dgfs` binary (`2.4 MiB`) + split `dgfs.debug` (`9.1 MiB`, `.gnu_debuglink`).
   - Added hardened `packaging/dgfs@.service` (`LimitCORE=0`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectControlGroups=yes`) and `packaging/dgfs.env.example`.

## Verification Summary
- `zig build gate -Drelease-gate=true --summary all`: **9/9 steps succeeded; 467/467 tests passed** (462 unit/model/fuzz/inotify/CoW/C-ABI/WebUI-clone tests + 5 static rails).
- `zig build sdk`: `libdgfs.so` (`6.0 MiB`) exports all 8 `dgfs_*` symbols (`nm -D` verified).
- `zig build -Dprofile=dist dist`: `dgfs` (`2.4 MiB`) + `dgfs.debug` (`9.1 MiB`) built cleanly.
- `node --check src/webui/assets/app.js`: exit 0.
