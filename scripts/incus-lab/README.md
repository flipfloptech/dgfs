# dgfs — Distributed Global File System Real-World Incus Lab

Spins up a zero-mock 5-VM integration cluster on an isolated Incus bridge (`dgfs-lab0`, `10.60.0.0/24`):

| Instance | Type | IP | Role |
|---|---|---|---|
| `dgfs-tikv` | VM (`sqz-y-guest`) | `10.60.0.10` | Real `pd-server` (`:2379`) + `tikv-server` (`:20160`) |
| `dgfs-rustfs` | VM (`sqz-y-guest`) | `10.60.0.11` | Real **RustFS** S3-compatible object storage (`:9000`, bucket `dgfs-s3`) |
| `dgfs-nfs` | VM (`sqz-y-guest`) | `10.60.0.12` | Real Linux kernel NFSv4/v3 server exporting `/export/dgfs` |
| `dgfs-client` | VM (`sqz-y-guest`, Linux 7.4rc5) | `10.60.0.13` | Client 1: mounts `/local` (local FS) + `/nfs` (mounted NFS) + `/s3` (RustFS) |
| `dgfs-client2` | VM (`sqz-y-guest`, Linux 7.4rc5) | `10.60.0.14` | Client 2: **no local disk** — sees ONLY shared `/nfs` + `/s3` (enforced by RBAC + local availability) |

## Usage

```bash
# 1. Build dgfs
zig build

# 2. Bring up all 4 instances & install TiKV, RustFS, NFS, and dgfs
./scripts/incus-lab/up.sh

# 3. Run live RBAC + TiKV + Local/NFS/RustFS FUSE-over-io_uring verification
./scripts/incus-lab/verify.sh

# 4. Tear down cleanly
./scripts/incus-lab/down.sh
```
