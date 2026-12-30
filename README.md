# dgfs — Distributed Global File System

**100% POSIX-compliant Distributed Global File System in pure Zig 0.17+** — stock Linux ≥ 7.4 FUSE-over-`io_uring` buffer pools, TiKV + PD metadata engine, native data-in-place storage across Local Disk, kernel-mounted NFSv3/v4.2 & SMB 3.1.1, and S3/RustFS object storage.

### Four Core Philosophies
1. **KISS** — one `12 MiB` static binary (`dgfs`), zero C/Rust/Go/OpenSSL/Node FFI, kernel-mounted Local/NFS/SMB via unified `MountedBackend` + pure-Zig S3/TiKV/TLS 1.3.
2. **Performant** — Linux 7.4 FUSE-over-`io_uring`, TiKV 1PC colocation, GPFS tokens, `TCP_NODELAY` + coalesced HTTP/2, sub-5 ms Local NVMe `O_DIRECT` WAL + S3 `UploadPartCopy`, instant O(1) CoW cloning, direct-bypass C SDK (`libdgfs.so`).
3. **Beautiful** — single-binary `@embedFile` Obsidian Dark/Light Web Management Console & Dual-Pane Global POSIX File Manager (`-o webui`), aligned CLI diagnostics.
4. **Secure** — fail-closed by default, `ReleaseSafe`, `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`, Ed25519 RBAC control plane, ChaCha20-Poly1305 peer mesh, pure-Zig RFC 8446 TLS 1.3 HTTPS, `.dgfs-backend-id` 128-bit volume identity + `/proc/self/mountinfo` verification, strict POSIX `(uid, gid, groups)` DAC, fuzz-tested decoders.

### Quickstart
```bash
# Build & run full release gate (fmt + 465+ unit/model/fuzz tests + static rails)
zig build gate -Drelease-gate=true --summary all

# Build static Linux musl binary, C Client SDK (libdgfs.so + dgfs.h), or dist release
zig build -Dtarget=x86_64-linux-musl
zig build sdk
zig build -Dprofile=dist dist
```

### Cluster Bootstrap & Mount
```bash
# 1. Generate 0600 Ed25519 keys & initialize TiKV namespace
dgfs keygen --out /etc/dgfs/admin.key
dgfs init   --pd 10.60.0.10:2379 --admin-key /etc/dgfs/admin.key

# 2. Register signed backends (automatically stamps .dgfs-backend-id + detects NFS/SMB source)
dgfs backend add --pd 10.60.0.10:2379 --admin-key /etc/dgfs/admin.key --id 1 --name local-nvme --kind local --prefix /local --target /var/lib/dgfs-local
dgfs backend add --pd 10.60.0.10:2379 --admin-key /etc/dgfs/admin.key --id 2 --name nfs-shared --kind nfs   --prefix /nfs   --target /mnt/nfs-backend
dgfs backend add --pd 10.60.0.10:2379 --admin-key /etc/dgfs/admin.key --id 3 --name rustfs-s3  --kind s3    --prefix /s3    --target http://10.60.0.11:9000/dgfs-s3 --cred /etc/dgfs/rustfs.cred

# 3. Mount with peer coherence, NVMe WAL, real-time inotify watcher & native TLS 1.3 Web UI
dgfs mount --pd 10.60.0.10:2379 --cluster-pubkey <hex> --principal-id 100 \
  --peer-listen 10.60.0.13:7400 --member-key /etc/dgfs/client1.key --wal-dir /var/lib/dgfs-wal \
  -o webui,webui_bind=10.60.0.13:9443,webui_tls=auto /mnt/dgfs

# Operational commands
dgfs status  --pd 10.60.0.10:2379 --cluster-pubkey <hex>
dgfs clone   --pd 10.60.0.10:2379 --cluster-pubkey <hex> /s3/model.bin /s3/model-snap.bin
dgfs fsck    --pd 10.60.0.10:2379 --cluster-pubkey <hex> [--repair]
dgfs bench   /mnt/dgfs/local
```

### Documentation
- Specification: [docs/charter.md](docs/charter.md)
- Architectural Decisions: [docs/decisions/](docs/decisions/)
- Delivery Evidence Notes (Rungs 1–9): [docs/evidence/](docs/evidence/)
- POSIX Conformance Ledger: [docs/gates/posix-ledger.md](docs/gates/posix-ledger.md)
- Hardened Systemd Unit: [packaging/dgfs@.service](packaging/dgfs@.service) & [packaging/dgfs.env.example](packaging/dgfs.env.example)
- Direct-Bypass C SDK Header: [sdk/dgfs.h](sdk/dgfs.h)
