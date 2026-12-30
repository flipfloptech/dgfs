# ADR 0004 — Kernel-Mounted NFS & SMB via Unified `MountedBackend` (No Userspace Wire Drivers)

**Date:** 2026-12-30
**Status:** Accepted
**Aligns with:** Philosophy #1 (KISS), Philosophy #2 (Performant), Philosophy #4 (Secure), ADR 0003

## Context
The initial charter considered building bespoke userspace ONC-RPC/XDR (NFSv3/v4.2) and SMB 3.1.1 protocol clients in Zig alongside our locally mounted filesystem driver (`src/backend/mounted.zig`) and S3 object driver (`src/backend/s3.zig`).

In practice, every Linux ≥ 7.4 host running `dgfs` already ships the upstream Linux kernel NFSv3/v4.2 (`fs/nfs`) and SMB 3.1.1 (`fs/smb/client`) drivers — complete with Kerberos (`krb5i`/`krb5p`), NFS-over-TLS, pNFS, RDMA, SMB3 multichannel, SMB3 AES-GCM encryption, and decades of interoperability hardening across NetApp, Isilon/PowerScale, Samba, Windows Server, and Linux `nfsd`.

## Decision
1. **Rely strictly on stock Linux kernel mounts for Local Disk, NFS (v3/v4.2), and SMB/CIFS (3.1.1)** through the single unified `MountedBackend` (`src/backend/mounted.zig`).
2. **Delete dead userspace `.nfs` and `.smb` `BackendKind` stubs.** `BackendKind` has two concrete, fully implemented drivers:
   - `mounted` (`1`): Local NVMe/ext4/XFS/Btrfs/ZFS, kernel-mounted NFSv3/v4.2, kernel-mounted SMB/CIFS, virtiofs — automatically classified via `fstatfs(2)` (`local_block`, `nfs`, `smb_cifs`, `tmpfs`) with `AT_STATX_FORCE_SYNC` enabled on remote mounts to bypass kernel `acregmin` attribute caching.
   - `s3` (`2`): Pure-Zig HTTP/1.1 + SigV4 + multipart `UploadPartCopy` object storage driver (RustFS, MinIO, Garage, AWS S3).
3. **CLI Ergonomics:** `--kind nfs`, `--kind smb`, `--kind cifs`, `--kind local`, and `--kind mounted` all parse cleanly to `.mounted`.
4. **Multi-Client Safety:** Overlapping mountpoints and differing local paths across clients are solved fail-closed via cryptographic `.dgfs-backend-id` 128-bit UUID stamps, `/proc/self/mountinfo` canonical network source auto-discovery, and explicit `--map <id|name>=<local_path>` verification (`src/backend/identity.zig`).

## Consequences
- Eliminates ~15,000+ lines of redundant, high-attack-surface userspace RPC/SMB protocol code and duplicate auth/encryption stacks.
- Preserves a single lean static `dgfs` binary with full native NFSv3/v4.2 and SMB 3.1.1 support on stock Linux 7.4.
