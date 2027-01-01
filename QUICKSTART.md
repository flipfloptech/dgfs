# dgfs Quickstart Guide

Go from zero to a live, multi-backend, peer-coherent **dgfs** mount with **Local Disk + NFS + S3**, **Ed25519 RBAC**, **unlimited searchable `key:value` metadata**, **O(1) CoW cloning**, and the **embedded TLS 1.3 Web Management Console** in minutes.

---

## Prerequisites

1. **Linux ≥ 7.4** with FUSE-over-`io_uring` enabled:
   ```bash
   # Verify kernel support (must print Y or 1)
   cat /sys/module/fuse/parameters/enable_uring

   # If not enabled yet (requires root):
   echo Y | sudo tee /sys/module/fuse/parameters/enable_uring
   ```
2. **Zig 0.17.0+** (to build from source — zero other toolchains required).
3. **A running TiKV + PD cluster** (e.g., PD reachable at `10.60.0.10:2379`).
4. **One or more storage backends** (any combination):
   - A local directory on NVMe/ext4/XFS (e.g., `/var/lib/dgfs-local`),
   - A kernel-mounted NFSv3/v4.2 or SMB 3.1.1 share (e.g., `/mnt/nfs-backend`),
   - An S3-compatible bucket (e.g., RustFS/MinIO at `http://10.60.0.11:9000/dgfs-s3`).

---

## Step 1: Build & Verify `dgfs`

```bash
# Run the full verification gate (zig fmt + 515 unit/model/fuzz/rail tests)
zig build gate -Drelease-gate=true --summary all

# Build the production ReleaseSafe binary -> zig-out/bin/dgfs
zig build -Doptimize=ReleaseSafe

# (Optional) Build a portable static musl binary for deployment across Linux hosts
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-musl

# (Optional) Build the Direct-Bypass C Client SDK -> zig-out/lib/libdgfs.so + zig-out/include/dgfs.h
zig build sdk -Doptimize=ReleaseSafe

# Install binary
sudo install -m 0755 zig-out/bin/dgfs /usr/local/bin/dgfs
dgfs --version
```

---

## Step 2: Generate Ed25519 Keys & Initialize the Cluster Namespace

`dgfs` secures its control plane with **Ed25519 signatures** (fail-closed `0600` key files, `O_NOFOLLOW`, memory-zeroized after load).

```bash
sudo mkdir -p /etc/dgfs
sudo chmod 0700 /etc/dgfs

# 1. Generate the Cluster Root Admin keypair (save the printed 64-hex public key!)
sudo dgfs keygen --out /etc/dgfs/admin.key

# 2. Initialize namespace 1 on TiKV via PD
sudo dgfs init \
  --pd 10.60.0.10:2379 \
  --ns 1 \
  --admin-key /etc/dgfs/admin.key
```

Export the printed cluster public key for convenience in the steps below:

```bash
export PD="10.60.0.10:2379"
export NS="1"
export CLUSTER_PUBKEY="<64-hex-char-root-public-key>"
```

---

## Step 3: Create Least-Privilege Client Principals (RBAC)

Not every node should see every backend or administer the cluster. Generate per-client Ed25519 keys and grant scoped roles (`cluster-admin`, `storage-operator`, `client-rw`, `client-ro`, `auditor`):

```bash
# Generate keys for two clients (note each printed public key)
sudo dgfs keygen --out /etc/dgfs/client1.key
sudo dgfs keygen --out /etc/dgfs/client2.key

# Client 1 (principal 100): read/write access to ALL backends (local=1, nfs=2, s3=3)
sudo dgfs rbac grant \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 100 --name client1 --role client-rw \
  --pubkey "<client1-pubkey-hex>" \
  --backend 1,2,3

# Client 2 (principal 101): read/write access ONLY to shared NFS (2) and S3 (3) — NO local disk!
sudo dgfs rbac grant \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 101 --name client2 --role client-rw \
  --pubkey "<client2-pubkey-hex>" \
  --backend 2,3

# Verify RBAC policy
dgfs rbac list --pd "$PD" --ns "$NS" --cluster-pubkey "$CLUSTER_PUBKEY"
```

---

## Step 4: Register Federated Storage Backends

Prepare the backing directories / S3 credentials file (`0600`, `access_key:secret_key` format):

```bash
sudo mkdir -p /var/lib/dgfs-local /var/lib/dgfs-wal /mnt/dgfs

# Create 0600 S3 credentials file (format: access_key:secret_key)
printf 'rustfsadmin:rustfsadmin\n' | sudo tee /etc/dgfs/rustfs.cred >/dev/null
sudo chmod 0600 /etc/dgfs/rustfs.cred
```

Register each backend into the signed TiKV control plane. For local/NFS/SMB mounts (`--kind local|nfs|smb|mounted`), `dgfs` automatically stamps a 128-bit `.dgfs-backend-id` volume UUID and records the canonical NFS/SMB mount source from `/proc/self/mountinfo` so clients can never accidentally cross-mount the wrong volume:

```bash
# Backend #1: Local NVMe / ext4 mounted at /local
sudo dgfs backend add \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 1 --name local-nvme --kind local \
  --prefix /local --target /var/lib/dgfs-local

# Backend #2: Kernel-mounted NFSv3/v4.2 (or SMB 3.1.1) mounted at /nfs
sudo dgfs backend add \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 2 --name nfs-shared --kind nfs \
  --prefix /nfs --target /mnt/nfs-backend

# Backend #3: S3 / RustFS bucket mounted at /s3 (with optional --orphan-policy prune|tombstone|keep)
sudo dgfs backend add \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 3 --name rustfs-s3 --kind s3 \
  --prefix /s3 --target http://10.60.0.11:9000/dgfs-s3 \
  --cred /etc/dgfs/rustfs.cred \
  --orphan-policy tombstone

# Update a backend's orphan or conflict policy at any time (Ed25519-signed):
sudo dgfs backend policy \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --id 2 --orphan-policy tombstone --conflict quarantine

# List verified backends (or run `dgfs backend list` with zero flags inside /mnt/dgfs)
dgfs backend list --pd "$PD" --ns "$NS" --cluster-pubkey "$CLUSTER_PUBKEY"
```

### Ingesting Pre-Existing Files (Optional)

If your Local, NFS, SMB, or S3 backends already contain data, scan them into the global namespace **in place** without copying a single byte:

```bash
sudo dgfs backend scan \
  --pd "$PD" --ns "$NS" --cluster-pubkey "$CLUSTER_PUBKEY"
```

> **Initial Permission Defaults:** POSIX backends (`local`, `nfs`, `smb`) preserve their authentic backing `(mode, uid, gid)`. Because S3 has no native POSIX permissions, untagged S3 roots/objects default fail-closed to `root:root` (`0700`/`0600`) and store `chmod`/`chown` updates in `x-amz-meta-dgfs-{mode,uid,gid}`.

---

## Step 5: Mount `dgfs` (Single & Multi-Client)

### Optional: Configure Web UI Tokens

Non-loopback Web UI binds **require TLS and authentication** (fail-closed). Create a `0600` token file with format `token:username:uid:gid:extra_groups:role`:

```bash
# Token must be >= 16 characters; File Manager enforces exact POSIX (uid, gid, groups)!
cat <<'EOF' | sudo tee /etc/dgfs/webui.tokens >/dev/null
replace-with-a-long-random-admin-token:admin:0:0::admin
replace-with-a-long-random-user-token:alice:1000:1000:1000:user
EOF
sudo chmod 0600 /etc/dgfs/webui.tokens
```

### Mount on Client 1 (Local + NFS + S3 + Peer Mesh + NVMe WAL + HTTPS Web UI)

```bash
sudo dgfs mount \
  --pd "$PD" \
  --ns "$NS" \
  --cluster-pubkey "$CLUSTER_PUBKEY" \
  --principal-id 100 \
  --peer-listen 10.60.0.13:7400 \
  --member-key /etc/dgfs/client1.key \
  --wal-dir /var/lib/dgfs-wal \
  -o webui,webui_bind=10.60.0.13:9443,webui_tls=auto,webui_token_file=/etc/dgfs/webui.tokens \
  /mnt/dgfs
```

### Mount on Client 2 (Shared NFS + S3 Only, No Local Disk)

Copy `/etc/dgfs/client2.key` and `/etc/dgfs/rustfs.cred` (`0600`) to Client 2 and mount. Even if Client 2 mounts the same NFS export at a different local path (e.g., `/data/shared-nfs`), `dgfs` discovers it automatically via `/proc/self/mountinfo` + `.dgfs-backend-id` (or accepts explicit `--map nfs-shared=/data/shared-nfs`):

```bash
sudo dgfs mount \
  --pd "$PD" \
  --ns "$NS" \
  --cluster-pubkey "$CLUSTER_PUBKEY" \
  --principal-id 101 \
  --peer-listen 10.60.0.14:7400 \
  --member-key /etc/dgfs/client2.key \
  --wal-dir /var/lib/dgfs-wal \
  /mnt/dgfs
```

Verify both views:

```bash
# On Client 1 -> sees local, nfs, s3 (root / is read-only dr-xr-xr-x)
ls -la /mnt/dgfs

# On Client 2 -> sees ONLY nfs and s3 (local is hidden by RBAC & volume verification)
ls -la /mnt/dgfs
```

> **Zero-Flag Magic (`<mount>/.config`):** Every mount exposes non-secret cluster connection settings read-only at `/mnt/dgfs/.config`. Whenever you run `dgfs meta`, `dgfs search`, `dgfs clone`, `dgfs status`, `dgfs backend list/scan`, or `dgfs fsck` inside `/mnt/dgfs`, you don't need to pass `--pd`, `--ns`, `--cluster-pubkey`, or `--principal-id`.

---

## Step 6: Everyday Operations

### 1. Standard POSIX I/O & Cross-Tier Moves

```bash
cd /mnt/dgfs

# Write natively to Local NVMe, NFS, and S3
mkdir -p /mnt/dgfs/local/runs /mnt/dgfs/nfs/datasets /mnt/dgfs/s3/checkpoints
echo "weights-v1" > /mnt/dgfs/local/runs/model.safetensors
echo "rows"       > /mnt/dgfs/nfs/datasets/train.parquet
echo "ckpt-bytes" > /mnt/dgfs/s3/checkpoints/step_1000.bin

# Move transparently across storage backends (Local NVMe -> NFS or S3)
mv /mnt/dgfs/local/runs/model.safetensors /mnt/dgfs/nfs/datasets/model.safetensors
```

> Note: The virtual namespace root `/mnt/dgfs` itself is read-only (`EROFS`) to prevent unbacked orphan files; always write inside mounted backend prefixes (`/local`, `/nfs`, `/s3`, …).

### 2. Unlimited `key:value` Metadata Attributes

Attach any number of `key:value` metadata attributes to **any file or directory**:

```bash
# Tag directories and files (multiple k:v pairs set atomically)
dgfs meta set /mnt/dgfs/nfs/datasets project:apollo kind:dataset tier:warm owner:alice
dgfs meta set /mnt/dgfs/nfs/datasets/train.parquet project:apollo tier:hot score:95 format:parquet
dgfs meta set /mnt/dgfs/s3/checkpoints/step_1000.bin project:apollo tier:warm score:98 format:bin

# List all attributes (human-aligned or JSON)
dgfs meta list /mnt/dgfs/nfs/datasets/train.parquet
dgfs meta list /mnt/dgfs/nfs/datasets/train.parquet --json

# Read a single value (script-friendly)
dgfs meta get /mnt/dgfs/nfs/datasets/train.parquet score

# Native Linux xattr interop works out of the box!
getfattr -d -m 'user.dgfs.meta.*' /mnt/dgfs/nfs/datasets/train.parquet

# Remove specific keys or clear all metadata on an entry
dgfs meta rm /mnt/dgfs/nfs/datasets/train.parquet tier
dgfs meta rm /mnt/dgfs/nfs/datasets/train.parquet --all
```

### 3. Indexed Boolean Search (`dgfs search` / `dgfs find`)

Search across all authorized backends in milliseconds using the TiKV inverted index:

```bash
# Full boolean logic: AND / && / implicit space, OR / ||, NOT / !, parentheses (...)
dgfs search 'project:apollo AND (tier:hot OR tier:warm) AND !archived:true' --show-meta

# Numeric comparisons (>, >=, <, <=), wildcards (* and ?), implicit AND, and type filter
dgfs find 'score>=90 format:*quet' --type file

# Search directories only
dgfs search 'project:apollo AND kind:dataset' --type dir

# Negated equality (!= / !:) and bare key existence checks
dgfs search 'project:apollo AND owner AND tier!=cold'

# Top-level negation scoped to a subtree
dgfs search '!archived' --path /mnt/dgfs/nfs/datasets

# Pipe-friendly paths-only (-q) or machine-readable JSON (--json)
dgfs search 'project:apollo' -q | xargs -r ls -lh
dgfs search 'project:apollo && score>=90' --json
```

> **RBAC & Visibility Isolation:** On Client 2, `dgfs search` only returns matches from `/nfs` and `/s3` — files under `/local` are never leaked, even on negated queries.

### 4. Instant O(1) Copy-on-Write Cloning

Clone multi-gigabyte files on the same backend in microseconds without copying data (copy-on-write breaks automatically on subsequent writes, keeping both clones natively readable):

```bash
dgfs clone /mnt/dgfs/s3/checkpoints/step_1000.bin /mnt/dgfs/s3/checkpoints/step_1000_eval.bin
```

### 5. Distributed Quotas

```bash
# Enforce 100 GiB hard byte limit & 100,000 inode limit for UID 1000
sudo dgfs quota set \
  --pd "$PD" --ns "$NS" --admin-key /etc/dgfs/admin.key \
  --type user --id 1000 \
  --bytes-hard 107374182400 --inodes-hard 100000

dgfs quota list --pd "$PD" --ns "$NS"
```

### 6. Managing Orphaned Backing Files (`prune` | `tombstone` | `keep`)

When files or directories are deleted directly on a backing filesystem outside `dgfs`:

- **Local disk backends** detect nested deletes automatically via recursive Linux `inotify` (`gfs-watch`).
- **Remote backends (NFS, SMB, S3)** reconcile on demand via `dgfs backend scan`, via Web UI **Reconcile**, or periodically when mounted with `GFS_WATCH_INTERVAL_MS=<ms>` (e.g., `GFS_WATCH_INTERVAL_MS=30000`).

Each backend enforces its own signed `--orphan-policy`:

| Policy | Effect on External Delete | Recovery / Cleanup |
|---|---|---|
| `prune` *(default)* | Atomically unlinks vanished clean files & empty vanished dirs (including search indices) | Automatic on `inotify` / `dgfs backend scan` |
| `tombstone` | Keeps inode & all `key:value` metadata, tags `_orphaned:true`, returns `ESTALE` on `open`/`read`/`write` | Auto-heals if backing file returns; or reap with `rm` / `dgfs fsck --prune-orphans` |
| `keep` | Never mutates TiKV; logs warning & increments `external_orphaned` | Explicitly reap confirmed-missing files via `dgfs fsck --prune-orphans` |

```bash
cd /mnt/dgfs

# Switch backend #2 (/nfs) to tombstone mode so metadata survives accidental backing deletions
sudo dgfs backend policy --admin-key /etc/dgfs/admin.key --id 2 --orphan-policy tombstone

# Scan backend #2 (zero cluster flags inside /mnt/dgfs!)
dgfs backend scan --backend 2

# Find every orphaned tombstone along with its preserved metadata
dgfs search '_orphaned:true' --show-meta
dgfs search 'project:apollo AND _orphaned:true' --show-meta

# If the backing file is restored on NFS/S3, a rescan auto-heals it and clears _orphaned:
dgfs backend scan --backend 2

# Or explicitly purge confirmed-missing orphans and tombstones via fsck:
dgfs fsck --prune-orphans
```

### 7. Cluster Health, Online `fsck` & Benchmarking

```bash
cd /mnt/dgfs

# Cluster overview (principals, backends, UUIDs, orphan policies, quotas)
dgfs status
dgfs backend list

# Online non-disruptive integrity check (inodes, dentries, nlinks, bindings, queues, quotas, meta_idx)
dgfs fsck
# Auto-repair quota drift or stale/missing metadata index entries:
dgfs fsck --repair
# Explicitly reap confirmed-missing orphaned backing files & tombstones:
dgfs fsck --prune-orphans

# Quick metadata + sequential throughput sanity benchmark
dgfs bench /mnt/dgfs/local --files 200 --size-mb 32
```

---

## Step 7: Embedded Web Console & Search API

When mounted with `-o webui,...`:

1. Open **`https://10.60.0.13:9443`** in your browser (accept the auto-generated ECDSA P-256 certificate, or supply your own PEM cert/key via `webui_tls=pem,webui_tls_cert=...,webui_tls_key=...`).
2. Sign in using a token from `/etc/dgfs/webui.tokens` (or the one-time bootstrap token printed at mount time if no token file was given).
3. Browse, upload, download (with HTTP `Range`), clone, inspect xattrs/bindings, monitor live telemetry/peer mesh, or query metadata over HTTPS:

```bash
# Boolean metadata search over HTTPS (strict POSIX uid/gid/groups traverse isolation)
curl -sk -H "Authorization: Bearer <your-token>" \
  "https://10.60.0.13:9443/api/v1/meta/search?q=project%3Aapollo%20AND%20!archived%3Atrue"

# Admin-only online fsck (with optional ?repair=1&prune_orphans=1)
curl -sk -X POST -H "Authorization: Bearer <admin-token>" \
  "https://10.60.0.13:9443/api/v1/fsck?prune_orphans=1"
```

> Every File Manager and `/api/v1/meta/search` request enforces the authenticated session's exact POSIX `(uid, gid, groups)` permissions — restricted directories are never leaked.

---

## Step 8: Production Deployment with `systemd`

Ready-to-use hardened systemd templates ship in [`packaging/`](packaging/):

```bash
sudo cp packaging/dgfs@.service /etc/systemd/system/
sudo cp packaging/dgfs.env.example /etc/dgfs/prod.env
sudo chmod 0600 /etc/dgfs/prod.env
sudo $EDITOR /etc/dgfs/prod.env

sudo systemctl daemon-reload
sudo systemctl enable --now dgfs@prod.service
sudo systemctl status dgfs@prod.service
```

---

## Step 9: Direct-Bypass C Client SDK (`libdgfs.so`)

For HPC, MPI-IO, or AI training loaders that want direct TiKV + native backend I/O without kernel FUSE hops:

```c
// Build: cc -O2 example.c -Izig-out/include -Lzig-out/lib -ldgfs -Wl,-rpath,zig-out/lib -o example
#include <dgfs.h>
#include <stdio.h>

int main(void) {
    dgfs_client_t* c = dgfs_connect("10.60.0.10:2379", "<cluster-pubkey-hex>", 1, 100);
    if (!c) return 1;

    dgfs_binding_info_t info;
    if (dgfs_fiemap(c, "/s3/checkpoints/step_1000.bin", &info) == 0) {
        printf("backend=%u key=%s size=%lu\n", info.backend_id, info.physical_key, info.backend_size);
    }
    dgfs_clone(c, "/s3/checkpoints/step_1000.bin", "/s3/checkpoints/step_1000_sdk.bin");
    dgfs_close(c);
    return 0;
}
```

---

## Troubleshooting & Fail-Closed Guardrails

| Symptom | Cause & Fix |
|---|---|
| `FUSE_HAS_IO_URING_BUFPOOL` missing on mount | Kernel is `< 7.4` or `fuse.enable_uring` is off. Run `echo Y \| sudo tee /sys/module/fuse/parameters/enable_uring`. |
| `PermissionDenied` loading key or S3 cred file | `dgfs` refuses group/world-readable secrets. Run `chmod 0600 /etc/dgfs/*.key /etc/dgfs/rustfs.cred`. |
| `AuthRequired` starting Web UI on non-loopback IP | Plain HTTP off-loopback is refused fail-closed. Add `webui_tls=auto` (or `webui_tls=pem,webui_tls_cert=...,webui_tls_key=...`). |
| `ReadOnlyFileSystem` creating a file in `/mnt/dgfs` | The virtual namespace root `/` is intentionally `0555` (`EROFS`). Write inside a mounted backend directory (e.g. `/mnt/dgfs/local`, `/mnt/dgfs/nfs`, `/mnt/dgfs/s3`). |
| `InvalidArgument` on `dgfs meta` / `dgfs search` | Run inside a mounted `dgfs` directory (so `<mount>/.config` is auto-discovered), or pass `--pd <ip:port> --cluster-pubkey <hex>`. |
| `Stale file handle` (`ESTALE`) reading a file | The file was flagged as an orphaned tombstone under `--orphan-policy tombstone` because its native backing file was deleted externally. Inspect its metadata with `dgfs meta list`, restore the backing file and run `dgfs backend scan` to auto-heal, or purge via `rm` / `dgfs fsck --prune-orphans`. |
| Mounted backend skipped on another client | Either the principal's RBAC scope excludes that backend ID, or no local mount matched its `.dgfs-backend-id` UUID / NFS source. Pass `--map <name>=<local_path>` if mounted elsewhere. |
