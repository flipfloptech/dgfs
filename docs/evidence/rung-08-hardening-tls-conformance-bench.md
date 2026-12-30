# Rung 8 Evidence Note — KISS Hardening, Pure-Zig TLS 1.3 Web UI, POSIX Conformance & Live Benchmarks

**Status:** Complete & Verified (Unit + Fuzz + Static Rails + OpenSSL 4.1.0 TLS 1.3 + 31/31 Multi-Backend POSIX + Live `dgfs bench` & `fio`)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **KISS Backend Architecture Cleanup & Process Hardening (`docs/decisions/0004-kernel-mounted-nfs-smb-only.md`, `src/core/harden.zig`):**
   - Formalized ADR 0004 relying strictly on stock Linux kernel NFSv3/v4.2 and SMB 3.1.1/CIFS mounts via `MountedBackend` + `.dgfs-backend-id` + `/proc/self/mountinfo`; deleted dead userspace `.nfs`/`.smb` `BackendKind` stubs (`--kind nfs|smb|cifs|local|mounted` map cleanly to `.mounted`).
   - Added `hardenDaemonProcess()` (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`) at daemon startup so cryptographic keys/tokens can never leak into core dumps or non-root `ptrace`.
2. **Pure-Zig Native RFC 8446 TLS 1.3 Server (`src/webui/tls.zig`, `src/webui/http.zig`, `src/webui/server.zig`):**
   - Zero OpenSSL / zero C FFI: X25519 (supporting hybrid ClientHellos), `TLS_AES_128_GCM_SHA256` & `TLS_CHACHA20_POLY1305_SHA256`, HKDF-SHA256, auto-generated self-signed ECDSA P-256 X.509 v3 DER certificate with SAN (`DNS:localhost`, `IP:127.0.0.1`, bind IPv4), plus `0600` (`O_NOFOLLOW`, zeroized) PEM certificate/key loader (ECDSA P-256 & Ed25519 PKCS#8) and `fuzzkit.fuzz` total parsers.
   - Registered `GFS_WEBUI_TLS`, `GFS_WEBUI_TLS_CERT`, `GFS_WEBUI_TLS_KEY` in `src/core/knobs.zig`; emits `Strict-Transport-Security` and `Secure` cookie attributes automatically over HTTPS.
3. **POSIX Completeness, `TCP_NODELAY` & Coalesced HTTP/2 Performance, and Operational CLI (`src/fuse/session.zig`, `src/meta/tikv/http2.zig`, `src/main.zig`):**
   - Implemented `FUSE_LSEEK` (`SEEK_DATA`/`SEEK_HOLE`/`ENXIO`), `FUSE_COPY_FILE_RANGE` (including cross-backend `/local -> /s3`), and atomic `O_TRUNC` inside `FUSE_OPEN` (`FUSE_ATOMIC_O_TRUNC` bug caught by live conformance and covered by unit test).
   - Enabled `TCP_NODELAY` across TiKV/PD, peer wire, S3, and Web UI sockets, coalesced HTTP/2 `HEADERS`+`DATA` into a single segment, and batched `WINDOW_UPDATE` every 1 MiB — eliminating 40 ms Nagle/Delayed-ACK stalls (237× metadata latency drop, 58× S3 WAL `fsync` speedup).
   - Added `dgfs status` and `dgfs bench` CLI subcommands. Single static `x86_64-linux-musl` binary: `12 MiB`.

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 463/463 tests passed** (`458/458 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips).
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh` — 32 s total end-to-end across Rungs 3..8):**
  - **OpenSSL 4.1.0 + Python 3.14 TLS 1.3 HTTPS (`https://10.60.0.13:9443`):** Negotiated `TLSv1.3 / TLS_CHACHA20_POLY1305_SHA256 / ecdsa_secp256r1_sha256 / X25519`, verified HSTS, `Secure` cookies, CSRF, HTTPS File Manager, and live HTTPS `/api/v1/reconcile`.
  - **POSIX Conformance (`tests/posix_conformance.py`, `docs/gates/posix-ledger.md`):** **31/31 PASSED, 0 FAILED** across `/local` (`1.62 s`), `/nfs` (`3.16 s`), `/s3` (`5.27 s`), and cross-backend `copy_file_range`.
  - **Measured Benchmarks:** 4 KiB S3 WAL `pwrite+fsync` **`4.93 ms`**; `dgfs bench` create/stat/unlink/seq-write: `/local` `255 ops/s (p50=3.68 ms) / 1.49M / 355 / 244 MiB/s`, `/nfs` `169 ops/s (p50=5.67 ms) / 1.14M / 197 / 122 MiB/s`, `/s3` `115 ops/s (p50=8.51 ms) / 794K / 82 / 119 MiB/s`; `fio` 4 KiB `randrw`: `/local` `177/166`, `/nfs` `301/283`, `/s3` `172/162` R/W IOPS.
