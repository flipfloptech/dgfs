# Decision 0003 — Cryptographic RBAC, Unified Mount-Path Backends, & Incus Real-World Lab

- **Status:** Accepted
- **Date:** 2026-12-30
- **Philosophies served:** 1. KISS · 2. Performant · 3. Beautiful · 4. Secure

---

## 1. Problem Statements

1. **Authorization in a TiKV-direct (no MDS) global filesystem:**
   Because every `dgfs` client connects directly to TiKV without an intermediate MDS gatekeeper, we need a strong, simple mechanism limiting **who can do what** across the filesystem — for example, preventing standard compute mounts or regular users from adding/removing backends, altering conflict policies, modifying quotas, or tampering with security rules, while preserving zero-overhead POSIX hot paths.
2. **Unified local & mounted-NFS backend access (KISS):**
   Rather than forcing every NFS deployment to wait for a custom userspace ONC-RPC/XDR stack before real-world testing, any locally mounted Linux filesystem (ext4, XFS, ZFS, NVMe, kernel-mounted NFSv3/v4.x, kernel-mounted SMB/CIFS) can be served cleanly through **one unified `io_uring` mount-path backend** with per-mountpoint capability probing.
3. **Real-world multi-backend test venue:**
   We need a fast, reproducible, zero-mock multi-node integration cluster on this host using **Incus** combining real **TiKV + PD**, **RustFS** (S3 object storage), a real **NFS server**, and a **client** mapping its Local FS + mounted NFS + RustFS simultaneously under one `dgfs` mount.

---

## 2. Decision A — Cryptographic RBAC & Signed Control Plane (`src/core/rbac.zig`)

### 2.1 Principals, Capabilities, and Built-In Roles
Every client daemon, admin operator, and Web UI account authenticates as a named **Principal** holding a 64-bit capability bitmask (`Perm`) and optional namespace/backend scope restrictions:

| Bit | Capability | Grants |
|---:|---|---|
| 0 | `MOUNT_RO` | Mount and read the global namespace |
| 1 | `MOUNT_RW` | Mutate POSIX files/dirs and acquire `MX`/`DW` tokens |
| 2 | `BACKEND_ADMIN` | Add, edit, drain, or remove storage backends & placement rules |
| 3 | `POLICY_ADMIN` | Edit conflict policies, external revalidation intervals, namespace config |
| 4 | `QUOTA_ADMIN` | Set, delete, enable/disable, or recount user/group/project quotas |
| 5 | `RBAC_ADMIN` | Create/revoke principals, assign roles/scopes, rotate admin keys |
| 6 | `OPS_ADMIN` | Run `fsck` repair, force-evict stale members, clear stale locks, force materialization |
| 7 | `WEBUI_VIEW` | Access `-o webui` telemetry, cluster status, and audit logs |
| 8 | `WEBUI_FILES` | Use `-o webui` File Manager (strictly enforced under session POSIX `uid/gid/groups`) |
| 9 | `WEBUI_ADMIN` | Invoke admin/operator actions from `-o webui` (still gated by specific `*_ADMIN` bits) |

Built-in presets (KISS defaults):
- **`cluster-admin`**: All bits (`0x3FF`).
- **`storage-operator`**: `MOUNT_RO | MOUNT_RW | POLICY_ADMIN | QUOTA_ADMIN | OPS_ADMIN | WEBUI_VIEW | WEBUI_FILES | WEBUI_ADMIN` (explicitly **lacks** `BACKEND_ADMIN` and `RBAC_ADMIN`).
- **`client-rw`** *(default for normal compute mounts)*: `MOUNT_RO | MOUNT_RW | WEBUI_VIEW | WEBUI_FILES` (**cannot** add/remove backends, edit policies/quotas/RBAC, or run cluster ops).
- **`client-ro`**: `MOUNT_RO | WEBUI_VIEW` (enforced both locally and in token/TiKV layers).
- **`auditor`**: `WEBUI_VIEW` (observability-only).

Every principal may additionally carry:
- `allowed_prefixes`: optional list of namespace path prefixes (e.g. `/datasets/team-a`); empty = unrestricted.
- `allowed_backends`: optional bitmask/list of `backend_id`s the principal may read/write; empty = unrestricted.
- `not_after_ns`: optional expiry timestamp for ephemeral / CI / tenant credentials.
- `revoked`: boolean tombstone (propagated immediately via `policy_epoch` bump).

### 2.2 Fail-Closed Cryptographic Enforcement (Pure-Zig Ed25519)
Client-side checks alone are insufficient when clients talk directly to TiKV. Therefore:
1. **Cluster Root-of-Trust:** `dgfs init` mints an **Ed25519 Cluster Root Keypair** (`std.crypto.sign.Ed25519`, zero external deps). The private key is written `0600` (kept on the admin host/HSM); the 32-byte public key is pinned in the cluster bootstrap config passed to every mount (`--cluster-pubkey` / mTLS bundle).
2. **Signed Control-Plane Envelopes:** Every control-plane record stored in TiKV — `ns_config` (`0x01`), `backend` (`0x02`), `quota` (`0x06`), and `rbac_policy` (`0x0B`) — MUST be wrapped in a canonical `SignedControlEnvelope`:
   - `version (u8)`, `required_perm (u64 LE)`, `policy_epoch (u64 LE)`, `signer_id (u64 LE)`, `signed_at_ns (i64 LE)`, `payload_len (u32 LE)`, `signature ([64]u8 Ed25519)`, `csum ([8]u8 sqzhash128)`, followed by `payload`.
3. **Verification on Every Mount (Zero Hot-Path Cost):**
   - `RbacPolicyRecord` is verified directly against the pinned Cluster Root Public Key (or a delegated key authorized with `PERM_RBAC_ADMIN` in an earlier verified epoch) and checked for **strict monotonic `policy_epoch`** (defeating replay/rollback of revoked admins!).
   - Every `BackendRecord`, `NsConfigRecord`, and `QuotaRecord` loaded from TiKV is verified against the active verified `RbacPolicyRecord` snapshot (`ArcSwap`-published, **0 ns on POSIX read/write/stat**): the signer must be non-revoked, unexpired, hold the record's `required_perm` bit (e.g. `PERM_BACKEND_ADMIN` for backends!), and have a valid Ed25519 signature over the exact canonical bytes.
   - Any unsigned, forged, rolled-back, or insufficiently privileged control record in TiKV is **rejected loud** and fires the must-stay-0 tripwire `security_unauthorized_control_record`.
4. **Defense-in-Depth on CLI, Cluster Wire, & Web UI:**
   - CLI `dgfs backend add` requires an authorized signer key (`--admin-key <0600-path>`). A normal `client-rw` mount simply does not possess an admin key and cannot forge a valid `SignedControlEnvelope` even if it has direct network access to TiKV!
   - Cluster wire mTLS certificates carry the node's `principal_id`; peer token/lock authorities refuse `MX`/`DW` grants to `client-ro` principals or out-of-scope `backend_id`s.
   - Web UI (`-o webui`) gates management routes by BOTH the authenticated user's GFS `Perm` mask AND POSIX `(uid, gid, groups)` for every File Manager action.

---

## 3. Decision B — Unified Mounted-Filesystem Backend (`mounted` / `local`)

**Any locally mounted filesystem path** — local NVMe/ext4/XFS/ZFS, **kernel-mounted NFS (v3/v4.x)**, **kernel-mounted SMB/CIFS**, or virtiofs — is accessed through ONE clean `io_uring` path backend (`src/backend/mounted/`):
- **Single codepath (KISS):** Uses `openat` relative to an opened root `dirfd` (preventing path-escape traversal), `io_uring` `READ`/`WRITE`/`FSYNC`, `statx`, `renameat2`, `unlinkat`, `ftruncate`, `fallocate`.
- **Automatic runtime capability probing (`statfs` + syscall probes):**
  - Identifies mount kind via `fstatfs(root_fd)` magic (`NFS_SUPER_MAGIC = 0x6969`, `SMB2_SUPER_MAGIC = 0xFE534D42`, `CIFS_SUPER_MAGIC = 0xFF534D4D`, `EXT4_SUPER_MAGIC`, `XFS_SUPER_MAGIC`, etc.).
  - Automatically selects **change detection mode**: `fanotify`/`inotify` on local block filesystems; `statx` `(mtime, ctime, size, ino)` + bounded directory revalidation on remote mounts (NFS/CIFS) where remote edits bypass local kernel `inotify`.
  - Automatically degrades optional kernel calls (`O_DIRECT` → buffered on filesystems refusing `O_DIRECT`; `fallocate(PUNCH_HOLE)` → zero-write fallback on `EOPNOTSUPP`; `fchown` `EPERM` under NFS `root_squash` logged without failing TiKV-authoritative POSIX `chown`).
- **Direct userspace wire drivers remain pluggable:** Direct pure-Zig S3 (`src/backend/s3/`, for RustFS/MinIO/Garage/AWS) ships in Rung 5; optional direct userspace ONC-RPC/NFS and SMB 3.1.1 drivers remain behind the identical `Backend` vtable for deployments that want kernel-mount-free operation.

---

## 4. Decision C — Real-World Incus Integration Cluster (`scripts/incus-lab/`)

For real-world zero-mock integration testing on this workstation (Incus 7.7 verified available), we maintain a reproducible 4-instance Incus lab on an isolated bridge (`dgfs-lab0`):
1. **`dgfs-tikv`**: Real `pd-server` + `tikv-server` providing real HTTP/2 gRPC `pdpb`/`kvrpcpb`.
2. **`dgfs-rustfs`**: Real **RustFS** S3-compatible object storage server exposing bucket `dgfs-s3`.
3. **`dgfs-nfs`**: Real Linux kernel `nfs-kernel-server` exporting `/export/dgfs` (NFSv4.2 + v3).
4. **`dgfs-client`**: Runs `dgfs` with three live federated backends mapped simultaneously under one POSIX mount (`/mnt/dgfs`):
   - `/local` → container local filesystem (`/var/lib/dgfs-local`, ext4) via unified `mounted` backend
   - `/nfs` → kernel-mounted NFS (`/mnt/nfs-backend` from `dgfs-nfs:/export/dgfs`) via the **same unified `mounted` backend**
   - `/s3` → **RustFS** bucket (`http://dgfs-rustfs:9000/dgfs-s3`) via pure-Zig S3 + Local NVMe WAL + `UploadPartCopy` Materializer
