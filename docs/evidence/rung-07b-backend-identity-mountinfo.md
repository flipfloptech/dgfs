# Rung 7b Evidence Note — Cryptographic Backend Identity (`.dgfs-backend-id`), `/proc/self/mountinfo` Auto-Discovery & `--map` Verifier

**Status:** Complete & Verified (Unit + 3-Client Matrix + Fuzz + Static Rails + Live 5-VM Incus Cluster)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **Cryptographic 128-Bit Volume Identity & Canonical Network Source (`src/backend/identity.zig`, `src/backend/backend.zig`):**
   - Upgraded canonical `BackendConfigWire` to v2 (`56 B` fixed header, `comptime` size/offset assertions, `sqzhash128` checksum, `fuzzkit.fuzz` total decoder) storing `backend_uuid: [16]u8` and canonical shared `mount_source` inside the Ed25519-signed TiKV `BackendConfig`.
   - `dgfs backend add` authorizes `PERM_BACKEND_ADMIN` first (before touching disk), atomically mints or adopts `<root>/.dgfs-backend-id` (`dgfs-backend-id v1\nuuid=<rfc4122-v4>` via temp file + `fsync` + `renameat2`), and records canonical shared network source from `/proc/self/mountinfo` ONLY for cluster-shared filesystems (`nfs`, `nfs4`, `cifs`, `smb3`, `ceph`, `lustre`, `gpfs`, `glusterfs`, `9p`, `virtiofs`) — local block devices (`/dev/sda`) leave `mount_source` empty so distinct local disks at `/mnt/local` can never false-match.
   - `MountedBackend` (`src/backend/mounted.zig`) and `Reconciler` (`src/data/reconcile.zig`) hide `.dgfs-backend-id` from `listDir`/scans and refuse all FUSE/backend reads, writes, or unlinks against it (`PermissionDenied`).
2. **Linux `/proc/self/mountinfo` Parser & Fail-Closed Multi-Client Resolver (`src/backend/identity.zig`, `src/main.zig`):**
   - Unescapes octal mount fields (`\040`), resolves mount stacking and subpaths, skips pseudo-filesystems and `fuse.dgfs`, and ships a total `fuzzkit.fuzz` parser target.
   - Unified `attachVerifiedBackends` shared across `dgfs mount`, `dgfs backend scan`, `dgfs materialize`, and `dgfs fsck`: enforces (1) explicit `--map <id|name>=<local_path>` (failing loud on UUID or source mismatch), (2) default `target` (only if UUID + source verify), (3) automatic discovery across `/proc/self/mountinfo` by canonical network source + `.dgfs-backend-id` UUID, and (4) fail-closed refusal (never attaching a colliding foreign volume).
   - Fixed `src/main.zig` to use `writerStreaming()` + `stderr.flush()` so redirected daemon logs (`>log 2>&1`) never interleave/overwrite at offset 0.
   - Exposed `uuid`, `mount_source`, and `identity.{auto_discovered,mismatches}` in Web UI `/api/v1/stats` and Backends cards.

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 459/459 tests passed** (`454/454 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips, 0 failures), including the full 3-client overlapping mountpoint matrix test and total fuzz targets.
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh` Step 14):**
  - Exported a second real NFSv4 share (`dgfs-nfs:/export/dgfs2`) and configured `dgfs-client2` with a colliding local disk at `/var/lib/dgfs-local` (different UUID), swapped `/mnt/nfs-backend` → `10.60.0.12:/export/dgfs2`, and mounted `10.60.0.12:/export/dgfs` at `/mnt/old_nfs`.
  - Proved `--map 2=/mnt/nfs-backend` (pointing at `export2`) **refused loud**; mounting as full-access `principal=100` **refused** colliding `/var/lib/dgfs-local`, **refused** `/mnt/nfs-backend` (`export2`), **auto-discovered** `/mnt/old_nfs` (`auto_discovered_source`), and proved live reads/writes on `/mnt/dgfs/nfs` hit `dgfs-nfs:/export/dgfs` and never touched `/export/dgfs2`.
