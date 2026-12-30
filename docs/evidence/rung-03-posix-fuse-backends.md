# Rung 3 Evidence Note — Federated Backends (`mounted` + `s3`/RustFS), POSIX Engine, Linux ≥ 7.4 FUSE-over-io_uring, & RBAC CLI

- **Date:** 2026-12-30
- **Branch:** `dev`
- **Binary:** `dgfs 0.1.0` (`gate` profile: `ReleaseSafe` + thin LTO, Zig 0.17.1)
- **Venue:** Linux `7.4.0-rc5-1-mainline-sqz-rc` x86_64

## Delivered Components

1. **Unified Backend Abstraction & Drivers ([src/backend/](../../src/backend/backend.zig)):**
   - [backend.zig](../../src/backend/backend.zig): Unified `Backend` vtable + canonical `BackendConfig` wire codec (`extern struct`, `sqzhash128`, `fuzzkit.fuzz`) stored in TiKV inside `rbac.SignedControlEnvelope(PERM_BACKEND_ADMIN)`.
   - [mounted.zig](../../src/backend/mounted.zig): Unified Mounted-Filesystem backend serving **any locally mounted Linux filesystem** (ext4, XFS, ZFS, NVMe, kernel-mounted NFSv3/v4.x, kernel-mounted SMB/CIFS, virtiofs) via `dirfd`-pinned `*at` syscalls, strict path-escape refusal (`..`, leading `/`, NUL), `fstatfs` magic capability probing, and graceful `fallocate(PUNCH_HOLE)` fallback for NFSv3/older mounts.
   - [s3.zig](../../src/backend/s3.zig): Pure-Zig HTTP/1.1 + AWS Signature V4 S3 driver for **RustFS**, MinIO, Garage, and AWS S3 (ranged `GET`, `HEAD`, `PUT`, `DELETE`, `CopyObject` rename, `ListObjectsV2` XML parser, `0600`/`O_NOFOLLOW`/zeroized credential loading, `fuzzkit.fuzz` on HTTP/XML parsers, and end-to-end loopback HTTP/1.1 SigV4 wire test).
2. **RBAC-Enforced Control Plane & 100% POSIX Engine ([src/fs/](../../src/fs/fs.zig)):**
   - [control.zig](../../src/fs/control.zig): Cryptographically verifies every `PolicyTable` and `BackendConfig` read from TiKV (`Ed25519.verifyStrict` + monotonic `policy_epoch` + `PERM_BACKEND_ADMIN`), rejecting unauthorized/forged backend registrations loud; longest-prefix `/` boundary-aware backend router (`/local`, `/nfs`, `/s3`).
   - [posix.zig](../../src/fs/posix.zig): Full POSIX namespace & data engine over `MetaStore` + federated backend router — 1PC Slot Forest colocation, parent `dir_epoch` write-write coupling, sorted pessimistic locks on cross-slot `rename`/`link`, native data-in-place file creation across multiple backends, open-unlinked TiKV Orphan Queue preservation, `FUSE_HANDLE_KILLPRIV_V2` (`SUID`/`SGID`/`security.capability` clearing), `IMMUTABLE`/`APPEND`/`PROJINHERIT` flag enforcement, xattrs, symlinks, `fallocate`, stable-cookie `readdir`, and RBAC mount capability/prefix/backend guards.
3. **Stock Linux ≥ 7.4 FUSE-over-io_uring Buffer-Pool Transport ([src/io/uring128.zig](../../src/io/uring128.zig), [src/fuse/](../../src/fuse/fuse.zig)):**
   - `Ring128` SQE128/CQE32 binding, exact Linux uapi 7.46 `abi.zig` + fuzz target, all 5 exhaustive `slot_model.zig` payload-lease/coalescer model checks + weakenings, and `session.zig` buffer-pool FUSE-over-io_uring mount (`ADD_QUEUE`, `ADD_BUFPOOL`, `REGISTER`, `COMMIT_AND_FETCH`, `FUSE_HAS_IO_URING_BUFPOOL` mandatory gate, sideband `/dev/fuse`, zero `/dev/fuse` polling fallback).
4. **RBAC-Gated `dgfs` CLI ([src/main.zig](../../src/main.zig)) & Real-World Incus Lab ([scripts/incus-lab/](../../scripts/incus-lab/README.md)):**
   - `dgfs keygen`, `init`, `rbac {grant,revoke,list}`, `backend {add,remove,list}`, and `mount`.
   - Reproducible 4-instance Incus lab (`dgfs-tikv` + `dgfs-rustfs` + `dgfs-nfs` + `dgfs-client`) wiring Local FS (`/local`) + mounted NFS (`/nfs`) + RustFS S3 (`/s3`) into one live `dgfs` mount.

## Verification

- `zig build gate -Drelease-gate=true --summary all`: **9/9 steps succeeded; 408/408 tests passed** (`403/403` `dgfs-unit`, `5/5` `dgfs-rails`, `0` skipped, `0` failed; `MaxRSS: 85M`).
- `zig build -Dtarget=x86_64-linux-musl`: produces statically linked zero-dependency `zig-out/bin/dgfs` (`ReleaseSafe` + thin LTO).
- **Live 5-VM Real-World Incus Cluster (`./scripts/incus-lab/up.sh && ./scripts/incus-lab/verify.sh`):**
  - Real `pd-server` + `tikv-server` v8.5.1 (`dgfs-tikv`, `10.60.0.10`), real **RustFS 1.1.0** (`dgfs-rustfs`, `10.60.0.11`), real Linux kernel NFSv4 server (`dgfs-nfs`, `10.60.0.12`), Client 1 (`dgfs-client`, `10.60.0.13`, Local FS + mounted NFS + RustFS), and Client 2 (`dgfs-client2`, `10.60.0.14`, **no local disk**, RBAC scoped to `--backend 2,3 --prefix /nfs,/s3`).
  - Proven live over Linux `7.4.0-rc5` FUSE-over-io_uring buffer pools (`32 queues x depth 8` on both clients):
    - Non-admin `client1` (`client-rw`) refused from `dgfs backend add`.
    - Admin registered signed Local FS (`/local`), mounted NFS (`/nfs`), and RustFS S3 (`/s3`) backends; verified on both mounts.
    - Client 1 read/wrote across `/local`, `/nfs`, and `/s3` (native files verified on `/var/lib/dgfs-local`, `/mnt/nfs-backend`, and `dgfs-nfs:/export/dgfs`).
    - Client 2 mounted cleanly with `backends=2`, did **not** see `/mnt/dgfs/local` in `ls` or `stat`, read Client 1's files from `/nfs` and `/s3`, and wrote new files to `/nfs` and `/s3` that Client 1 immediately read back.
  - Real-world bugs caught & fixed during live cluster bring-up: `kvrpcpb.ScanRequest.end_key` wire tag (`7` vs `10`), `FUSE_INIT` `/dev/fuse` read buffer floor (`>= FUSE_MIN_READ_BUFFER`), `IOSQE_IO_LINK` ordering on `ADD_QUEUE` → `ADD_BUFPOOL`, and per-client inode minting partition.
