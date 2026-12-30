# Rung 6 Evidence Note — Embedded Web Management Console & Global POSIX File Manager (`-o webui`)

**Status:** Complete & Verified (Unit + Security/POSIX DAC Matrix + Fuzz + Static Rails + Live 5-VM Incus Cluster)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **Bounded HTTP/1.1, Path Canonicalizer, Range & JSON Layer (`src/webui/http.zig`):**
   - Hard caps (`16 KiB` header block, `256 KiB` JSON body, `256 KiB` streaming chunk), RFC 7233 `Range` parser (`206 Partial Content`), strict canonical path resolver refusing NUL bytes and `..` traversal, security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), and `fuzzkit.fuzz` total parser targets.
2. **Authentication, CSRF, Rate Limiter & Strict POSIX `(uid, gid, groups)` Engine (`src/webui/auth.zig`):**
   - Fail-closed bind check: non-loopback plain HTTP refuses startup loud unless explicitly opted in (`GFS_WEBUI_INSECURE_NONLOOPBACK=1` / `--webui-insecure-nonloopback`).
   - 256-bit cryptographically random bootstrap bearer token or `0600` (`O_NOFOLLOW`, zeroized) multi-user token file mapping `<token>:<user>:<uid>:<gid>:<groups>:<admin|user>`.
   - Constant-time token matching, `HttpOnly; SameSite=Strict` cookie sessions with mandatory `X-CSRF-Token` on all mutating verbs, sliding-window auth rate limiter (`429`), and exact POSIX owner/group/supplementary-groups/other + sticky-bit + `IMMUTABLE` DAC enforcement.
3. **Isolated Pure-Zig Web Server, SSE Telemetry & Full File Manager REST API (`src/webui/server.zig`):**
   - Zero-cost-when-off (`GFS_WEBUI`, `GFS_WEBUI_BIND`, `GFS_WEBUI_RO`, `GFS_WEBUI_INSECURE_NONLOOPBACK`, `-o webui,...`): zero sockets/threads/RAM when disabled.
   - Runs strictly on dedicated `gfs-webui` worker threads under a 16 MiB sheddable R5 streaming buffer cap (`webui_mem_bytes`, `webui_shed_throttles`).
   - Full REST API + live 1 s Server-Sent Events (`/api/v1/events`) + complete File Manager ops (`list`, `stat`, `download` with `Range`, chunked `upload`, `mkdir`, `rename` including cross-backend moves, `copy`, `symlink`, `link`, `remove`, `attrs` `chmod`/`chown`/`chattr`, `xattr`, one-click `materialize`).
4. **High-Craft Single-Binary Embedded SPA (`src/webui/assets/{index.html,style.css,app.js}`):**
   - Embedded via `@embedFile` with zero external CDN requests; Obsidian Dark + Crisp Light themes, `Cmd/Ctrl+K` Command Palette, High-DPI live canvas throughput chart, interactive SVG cluster topology, Dual-Pane drag-and-drop cross-backend File Manager, slide-over Deep POSIX Inspector with 3×3 visual `chmod` matrix, `chattr` toggles, xattr editor, media previews, and `Cmd+S` inline code editor.

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 445/445 tests passed** (`440/440 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips, 0 failures).
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh` on `http://10.60.0.13:9443`):**
  - Verified embedded single-binary SPA served with strict CSP & `X-Frame-Options: DENY`, `webui=off` on `dgfs-client2`.
  - Verified `401 Unauthorized` on unauthenticated `/api/v1/stats`, `403 Forbidden` on cookie mutation without `X-CSRF-Token`, live `/api/v1/stats` (`tripwires=0`, `backends=3`), Web UI upload to `/s3/webui-note.txt` -> xattr edit -> `Range` `206 Partial Content` -> WAL sync badge -> immediately readable over FUSE on `dgfs-client2`.
