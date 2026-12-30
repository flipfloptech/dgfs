# 0002 — Embedded Per-Mount Web Management Interface & Global POSIX File Manager

Status: accepted 2026-12-30. Scope: charter §10.

## Context

Operators and users of `dgfs` need an advanced, visually refined web management console and general-purpose file manager that can be enabled per client mount via mount options — without introducing a separate web-server deployment tier, degrading FUSE-over-io_uring hot-path latency, or creating a root privilege-escalation hole.

## Decisions

1. **Opt-In Per Mount, Zero Cost When Off:**
   - Disabled by default (zero open sockets, zero threads, zero memory).
   - Enabled via `-o webui` (default loopback `127.0.0.1:9443`) with explicit options `webui_bind`, `webui_tls_cert`, `webui_tls_key`, `webui_tls_client_ca`, `webui_auth` (`token|pam|oidc|mtls`), `webui_token_file`, and `webui_ro`.
   - Binding to any non-loopback address refuses mount startup loudly unless both TLS and authentication are enabled.
2. **Pure-Zig Embedded Server + Compile-Time `@embedFile` SPA:**
   - Reuses our pure-Zig `io_uring` HTTP/1.1 + HTTP/2 + WebSocket + TLS transport (`src/webui/`).
   - Frontend (`web/`) compiles to minified, pre-compressed static assets embedded straight into the single `dgfs` binary via `@embedFile` — zero external Node.js, nginx, or runtime asset files required on client hosts.
3. **Strict Isolation from FUSE Hot Paths:**
   - Runs solely on dedicated low-priority `gfs-webui` worker(s), separately accounted in `daemon_cpu_ns_by_class`.
   - Streaming buffers are registered under the R5 memory budget authority as a **sheddable** component (`webui_buffers`); multi-GiB uploads/downloads stream in fixed chunks and gracefully throttle under `Red` memory pressure rather than starving FUSE or WAL flushes.
4. **Strict POSIX Identity Enforcement in the File Manager:**
   - Even though the daemon runs privileged, every File Manager operation executes through the exact same POSIX permission, ACL, `IMMUTABLE`/`APPEND`, `PROJINHERIT`, and quota checks using the authenticated session's mapped `Ctx{ .uid, .gid, .groups }` — never silently bypassing POSIX as `uid=0`.
   - Role separation distinguishes **Cluster Admin** (backend/quota/lock/conflict/fsck management) from **File User** (POSIX file operations within their Unix permissions).
5. **Dual Scope: Storage Operations Console + Full Global File Manager:**
   - **Management Console:** Live WebSocket/SSE telemetry from `.stats` (throughput, IOPS, exact-sum latency waterfalls/heatmaps, tripwire alert banner), TiKV 1PC/Async/2PC + slot-lease/token/distributed-lock inspectors, R5 cache/WAL/Materializer monitors, Local/NFS/SMB/S3 backend cards, Dual-Write Conflict Workbench, Quotas, online `fsck`, and live knob viewer.
   - **POSIX File Manager:** Virtualized cursor-paginated tree/list/grid explorer (handles million-file dirs cleanly), dual-pane cross-backend drag-and-drop, backend locality & materialization badges, chunked resumable upload/download + streaming `.tar`/`.zip`, HTTP `Range` media/code/tabular previews, inline editor, instant O(1) CoW clone, symlinks/hardlinks, and full `chmod`/`chown`/ACL/xattr/`chattr`/materialize inspector.

## Consequences

- Every subsystem built from Rung 1 onward exposes clean JSON-serializable state and typed admin verbs so both CLI and Web UI share one authoritative internal API with zero duplicated business logic.
- Web UI HTTP/WebSocket/multipart decoders join the mandatory fuzz suite, and Rung 9 gates on a security/permission matrix, FUSE hot-path non-regression bracket, and headless-browser E2E suite.
