# dgfs — Distributed Global File System

**dgfs** is a high-performance, 100% POSIX-compliant **Global File System** for Linux, written from scratch in **Zig 0.17+**. It federates **native, data-in-place** storage across **Local Disk**, **NFS (v3/v4.x)**, **SMB (3.1.1)**, and **Object (S3)** under a single global POSIX namespace backed by **TiKV** (via a pure-Zig `io_uring` client, zero separate MDS tier), **GPFS-strict peer-to-peer tokens**, **distributed cross-node `fcntl`/`flock` locks**, a **stock Linux ≥ 7.4 FUSE-over-io_uring** frontend, and an opt-in per-mount **embedded Web Management Console & Global POSIX File Manager** (`-o webui`).

### Four Core Philosophies
1. **KISS (Keep It Stupid Simple)** — one binary (`dgfs`), zero external runtimes, minimal clean abstractions (`MetaStore`, `Backend`, unified `Cache`), derived defaults, delete any layer that does not earn its keep on measured evidence.
2. **Performant** — `io_uring` everywhere, zero per-op hot-path allocations, latch-free hot paths, TiKV 1PC slot colocation, GPFS tokens, sub-ms NVMe WAL `fsync`, server-side S3 `UploadPartCopy`.
3. **Beautiful** — high-craft embedded Web Management Console & POSIX File Manager, crisp aligned CLI & diagnostics, idiomatic zero-dead-code Zig.
4. **Secure** — fail-closed by default, `ReleaseSafe` in production, mandatory TLS + auth off-loopback, strict POSIX `(uid, gid, groups)` + ACL enforcement in the File Manager, mTLS/kTLS, zeroized `0600` credentials, fuzz every untrusted decoder.

## Build & Gate

```sh
zig build                # ReleaseSafe + thin LTO → zig-out/bin/dgfs
zig build test           # unit, model-check, and fuzz-mirror tests
zig build rails          # static-rail convention checks
zig build fmt            # zig fmt --check
zig build gate           # fmt + test + rails (per-commit gate)
zig build -Dprofile=dist dist  # ReleaseSafe + fat LTO + split .debug
```

## Documentation

- [docs/charter.md](docs/charter.md) — The complete Build Charter and 10-rung delivery plan.
- [docs/decisions/](docs/decisions/) — Architecture Decision Records (`0001` TiKV/Native Federation/Coherence, `0002` Embedded Web UI & File Manager).
- [docs/evidence/](docs/evidence/) — Per-rung verification and evidence notes.
- [AGENTS.md](AGENTS.md) — Engineering conventions and target venue rules.
