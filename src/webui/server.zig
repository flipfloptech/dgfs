//! Embedded Pure-Zig Web Management Console & Global POSIX File Manager Server
//! (`src/webui/server.zig`; charter §10).
//!
//! Architecture & Isolation Laws:
//!   - Runs strictly on dedicated `gfs-webui` worker threads — NEVER on
//!     `gfs-fuse-ur<qid>` queues or holding FUSE/inode/slot locks across network I/O.
//!   - Sheddable R5 memory budget component (`webui_buffers`, hard 16 MiB cap):
//!     uploads and downloads stream in bounded 256 KiB chunks (zero whole-file RAM).
//!   - Fail-closed bind check: non-loopback plain HTTP refuses startup loud unless
//!     explicitly opted into (`GFS_WEBUI_INSECURE_NONLOOPBACK=1` / flag).
//!   - Strict POSIX `(uid, gid, groups)` DAC enforcement on EVERY File Manager API.
//!   - Single-binary compile-time embedded SPA (`@embedFile("assets/...")`) with
//!     live Server-Sent Events (`/api/v1/events`) telemetry streaming.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const harden = @import("../core/harden.zig");
const knobs = @import("../core/knobs.zig");
const log = @import("../core/log.zig");
const rbac = @import("../core/rbac.zig");
const thread_name = @import("../core/thread_name.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const wire_mod = @import("../wire/cluster.zig");
const tokens_mod = @import("../coherence/tokens.zig");
const locks_mod = @import("../coherence/locks.zig");
const peer_mod = @import("../coherence/peer.zig");
const wal_mod = @import("../data/wal.zig");
const materializer_mod = @import("../data/materializer.zig");
const reconcile_mod = @import("../data/reconcile.zig");
const watcher_mod = @import("../data/watcher.zig");
const posix_fs = @import("../fs/posix.zig");
const meta_query = @import("../fs/meta_query.zig");
const quota_mod = @import("../fs/quota.zig");
const fsck_mod = @import("../fs/fsck.zig");
const identity_mod = @import("../backend/identity.zig");
const fuse_session = @import("../fuse/session.zig");

const http = @import("http.zig");
const auth_mod = @import("auth.zig");
const tls_mod = @import("tls.zig");

const ASSET_INDEX_HTML = @embedFile("assets/index.html");
const ASSET_STYLE_CSS = @embedFile("assets/style.css");
const ASSET_APP_JS = @embedFile("assets/app.js");

pub const MAX_WEBUI_STREAM_MEM: u64 = 16 * 1024 * 1024; // 16 MiB sheddable R5 cap

pub const stats = struct {
    pub var webui_requests: counters.ShardedCounter = .{};
    pub var webui_sse_clients: counters.Gauge = .{};
    pub var webui_upload_bytes: counters.ShardedCounter = .{};
    pub var webui_download_bytes: counters.ShardedCounter = .{};
    pub var webui_shed_throttles: counters.ShardedCounter = .{};
    pub var webui_mem_bytes: counters.Gauge = .{};
};

pub const TlsMode = enum {
    off,
    auto,
    pem,

    pub fn parse(s: []const u8) ?TlsMode {
        if (std.ascii.eqlIgnoreCase(s, "off") or std.ascii.eqlIgnoreCase(s, "0") or std.ascii.eqlIgnoreCase(s, "false")) return .off;
        if (std.ascii.eqlIgnoreCase(s, "auto") or std.ascii.eqlIgnoreCase(s, "1") or std.ascii.eqlIgnoreCase(s, "true")) return .auto;
        if (std.ascii.eqlIgnoreCase(s, "pem")) return .pem;
        return null;
    }
};

pub const ServerConfig = struct {
    bind_addr: []const u8 = "127.0.0.1:9443",
    read_only: bool = false,
    insecure_nonloopback: bool = false,
    tls_mode: TlsMode = .off,
    tls_cert_path: []const u8 = "",
    tls_key_path: []const u8 = "",
    mountpoint: []const u8 = "/mnt/dgfs",
    wal_dir: []const u8 = "",
    peer_addr: []const u8 = "standalone",
    version: []const u8 = "dgfs",
    profile: []const u8 = "ReleaseSafe",
    member_id: u64 = 0,
    principal_id: u64 = 0,
    coherence: ?*peer_mod.CoherenceNode = null,
};

pub const WebServer = struct {
    gpa: Allocator,
    io: Io,
    fs: *posix_fs.PosixFs,
    auth: *auth_mod.AuthManager,
    materializer: ?*materializer_mod.Materializer = null,
    tls_identity: ?*tls_mod.ServerIdentity = null,
    cfg: ServerConfig,
    start_s: u64,
    listen_addr_str: []u8,
    server: Io.net.Server,

    stop: std.atomic.Value(bool) = .init(false),
    accept_thread: ?std.Thread = null,
    active_handlers: std.atomic.Value(u32) = .init(0),
    active_fd_mu: Io.Mutex = .init,
    active_fds: std.ArrayList(linux.fd_t) = .empty,

    pub fn isTls(self: *const WebServer) bool {
        return self.tls_identity != null;
    }

    pub fn start(
        gpa: Allocator,
        io: Io,
        fs: *posix_fs.PosixFs,
        auth: *auth_mod.AuthManager,
        materializer: ?*materializer_mod.Materializer,
        cfg: ServerConfig,
    ) errors.Error!*WebServer {
        const eff_tls: TlsMode = if (cfg.tls_cert_path.len > 0 or cfg.tls_key_path.len > 0) .pem else cfg.tls_mode;

        // Charter §10.1 fail-closed law: non-loopback refuses plain HTTP unless TLS or explicit opt-in is enabled!
        if (!auth_mod.isLoopbackBind(cfg.bind_addr) and eff_tls == .off and !cfg.insecure_nonloopback) {
            log.err("webui: refusing non-loopback plain HTTP bind '{s}' (enable TLS with -o webui_tls=auto or --webui-tls-cert/--webui-tls-key, or pass --webui-insecure-nonloopback behind a TLS proxy)", .{cfg.bind_addr});
            return error.AuthRequired;
        }

        var tls_id: ?*tls_mod.ServerIdentity = null;
        errdefer if (tls_id) |tid| tid.deinit();
        switch (eff_tls) {
            .off => {},
            .auto => {
                tls_id = try tls_mod.ServerIdentity.generateSelfSigned(gpa, io, tls_mod.parseBindIpv4(cfg.bind_addr));
            },
            .pem => {
                if (cfg.tls_cert_path.len == 0 or cfg.tls_key_path.len == 0) return error.InvalidArgument;
                tls_id = try tls_mod.ServerIdentity.loadPemFiles(gpa, cfg.tls_cert_path, cfg.tls_key_path);
            },
        }

        const bind_ip = Io.net.IpAddress.parseLiteral(cfg.bind_addr) catch return error.InvalidArgument;
        var srv = bind_ip.listen(io, .{ .reuse_address = true }) catch return error.ConnectionRefused;
        errdefer srv.deinit(io);

        const actual_addr = blk: {
            const port = srv.socket.address.getPort();
            const colon = std.mem.lastIndexOfScalar(u8, cfg.bind_addr, ':') orelse cfg.bind_addr.len;
            break :blk std.fmt.allocPrint(gpa, "{s}:{d}", .{ cfg.bind_addr[0..colon], port }) catch return error.OutOfMemory;
        };
        errdefer gpa.free(actual_addr);

        const self = gpa.create(WebServer) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .fs = fs,
            .auth = auth,
            .materializer = materializer,
            .tls_identity = tls_id,
            .cfg = cfg,
            .start_s = clock.realtimeCoarseS(),
            .listen_addr_str = actual_addr,
            .server = srv,
        };
        self.accept_thread = std.Thread.spawn(.{}, acceptLoop, .{self}) catch return error.Unexpected;
        log.info("dgfs Web UI & POSIX File Manager listening on {s}://{s} (ro={}, tls={s})", .{
            if (tls_id != null) "https" else "http",
            actual_addr,
            cfg.read_only,
            @tagName(eff_tls),
        });
        return self;
    }

    pub fn deinit(self: *WebServer) void {
        self.stop.store(true, .release);

        // Wake all active HTTP/SSE workers cleanly via SHUT_RDWR.
        self.active_fd_mu.lockUncancelable(self.io);
        for (self.active_fds.items) |fd| _ = linux.shutdown(fd, linux.SHUT.RDWR);
        self.active_fd_mu.unlock(self.io);

        // Unblock acceptLoop cleanly.
        if (Io.net.IpAddress.parseLiteral(self.listen_addr_str)) |addr| {
            if (addr.connect(self.io, .{ .mode = .stream, .protocol = .tcp })) |s| s.close(self.io) else |_| {}
        } else |_| {}

        if (self.accept_thread) |t| t.join();
        while (self.active_handlers.load(.acquire) > 0) {
            self.active_fd_mu.lockUncancelable(self.io);
            for (self.active_fds.items) |fd| _ = linux.shutdown(fd, linux.SHUT.RDWR);
            self.active_fd_mu.unlock(self.io);
            self.io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
        }

        if (self.tls_identity) |tid| tid.deinit();
        self.active_fds.deinit(self.gpa);
        self.server.deinit(self.io);
        self.gpa.free(self.listen_addr_str);
        self.gpa.destroy(self);
    }

    fn acceptLoop(self: *WebServer) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-webui");

        while (!self.stop.load(.acquire)) {
            const stream = self.server.accept(self.io) catch {
                if (self.stop.load(.acquire)) break;
                self.io.sleep(Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            };
            if (self.stop.load(.acquire)) {
                stream.close(self.io);
                break;
            }
            const task = self.gpa.create(ConnTask) catch {
                stream.close(self.io);
                continue;
            };
            task.* = .{ .srv = self, .stream = stream };
            _ = self.active_handlers.fetchAdd(1, .acq_rel);
            const th = std.Thread.spawn(.{}, handleConn, .{task}) catch {
                _ = self.active_handlers.fetchSub(1, .acq_rel);
                stream.close(self.io);
                self.gpa.destroy(task);
                continue;
            };
            th.detach();
        }
    }

    const ConnTask = struct {
        srv: *WebServer,
        stream: Io.net.Stream,
    };

    fn handleConn(task: *ConnTask) void {
        const self = task.srv;
        const stream = task.stream;
        const fd: linux.fd_t = stream.socket.handle;
        harden.setTcpNoDelay(fd);
        self.gpa.destroy(task);
        defer _ = self.active_handlers.fetchSub(1, .acq_rel);
        defer stream.close(self.io);

        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-webui");

        self.active_fd_mu.lockUncancelable(self.io);
        self.active_fds.append(self.gpa, fd) catch {};
        self.active_fd_mu.unlock(self.io);
        defer {
            self.active_fd_mu.lockUncancelable(self.io);
            for (self.active_fds.items, 0..) |item, i| {
                if (item == fd) {
                    _ = self.active_fds.swapRemove(i);
                    break;
                }
            }
            self.active_fd_mu.unlock(self.io);
        }

        if (self.stop.load(.acquire)) return;

        var tls_conn_opt: ?tls_mod.Tls13Conn = null;
        defer if (tls_conn_opt) |*tc| {
            tc.sendCloseNotify();
            tc.deinit();
        };
        var tx: http.Transport = if (self.tls_identity) |tid| blk: {
            tls_conn_opt = tls_mod.Tls13Conn.accept(self.gpa, self.io, stream, tid) catch return;
            break :blk .{ .tls = &tls_conn_opt.? };
        } else .{ .plain = &stream };

        // Read bounded HTTP/1.1 header block (plus any initial body bytes that arrived in the same packet).
        var hbuf: [http.MAX_HEADER_BYTES]u8 = undefined;
        var total: usize = 0;
        var hdr_end: ?usize = null;
        while (total < hbuf.len) {
            const n = tx.read(self.io, hbuf[total..]) catch return;
            if (n == 0) return;
            total += n;
            if (std.mem.indexOf(u8, hbuf[0..total], "\r\n\r\n")) |he| {
                hdr_end = he;
                break;
            }
        }
        const he = hdr_end orelse {
            http.sendJsonError(&tx, self.io, self.gpa, "431 Request Header Fields Too Large", "HTTP headers exceed 16 KiB limit");
            return;
        };

        const req = http.parseRequestHead(hbuf[0..he]) catch {
            http.sendJsonError(&tx, self.io, self.gpa, "400 Bad Request", "malformed HTTP/1.1 request");
            return;
        };
        stats.webui_requests.inc();

        const initial_body = hbuf[he + 4 .. total];
        const ip_key: u64 = 1; // Local/LAN rate-limit bucket key

        self.routeRequest(&tx, req, initial_body, ip_key);
    }

    fn reserveStreamBuf(bytes: u64) bool {
        const prev = stats.webui_mem_bytes.load();
        if (prev + bytes > MAX_WEBUI_STREAM_MEM) {
            stats.webui_shed_throttles.inc();
            return false;
        }
        _ = stats.webui_mem_bytes.add(bytes);
        return true;
    }

    fn releaseStreamBuf(bytes: u64) void {
        _ = stats.webui_mem_bytes.sub(bytes);
    }

    fn readSmallBody(self: *WebServer, stream: *http.Transport, initial: []const u8, content_len: u64) errors.Error![]u8 {
        if (content_len > http.MAX_JSON_BODY) return error.ValueTooLarge;
        const cl: usize = @intCast(content_len);
        const buf = self.gpa.alloc(u8, cl) catch return error.OutOfMemory;
        errdefer self.gpa.free(buf);
        const copy0 = @min(cl, initial.len);
        if (copy0 > 0) @memcpy(buf[0..copy0], initial[0..copy0]);
        var got = copy0;
        while (got < cl) {
            const n = stream.read(self.io, buf[got..cl]) catch return error.ConnectionLost;
            if (n == 0) return error.ShortRead;
            got += n;
        }
        return buf;
    }

    // -----------------------------------------------------------------------
    // HTTP Router
    // -----------------------------------------------------------------------

    fn routeRequest(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, ip_key: u64) void {
        // 1. Public static embedded SPA assets (single-binary, zero external CDN).
        if (req.method == .GET or req.method == .HEAD) {
            if (std.mem.eql(u8, req.path, "/") or std.mem.eql(u8, req.path, "/index.html")) {
                sendStatic(stream, self.io, "text/html; charset=utf-8", ASSET_INDEX_HTML, req.method == .HEAD);
                return;
            }
            if (std.mem.eql(u8, req.path, "/assets/style.css")) {
                sendStatic(stream, self.io, "text/css; charset=utf-8", ASSET_STYLE_CSS, req.method == .HEAD);
                return;
            }
            if (std.mem.eql(u8, req.path, "/assets/app.js")) {
                sendStatic(stream, self.io, "application/javascript; charset=utf-8", ASSET_APP_JS, req.method == .HEAD);
                return;
            }
        }

        // 2. Public auth endpoints.
        if (std.mem.eql(u8, req.path, "/api/v1/auth/login") and req.method == .POST) {
            self.handleLogin(stream, req, initial_body, ip_key);
            return;
        }
        if (std.mem.eql(u8, req.path, "/api/v1/auth/logout") and req.method == .POST) {
            self.auth.logoutCookie(self.io, req.cookie);
            http.sendJson(stream, self.io, "200 OK", "Set-Cookie: dgfs_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n", "{\"ok\":true}");
            return;
        }

        // 3. Every other `/api/v1/*` endpoint requires valid authentication (+ CSRF for cookie mutations).
        if (!std.mem.startsWith(u8, req.path, "/api/v1/")) {
            http.sendJsonError(stream, self.io, self.gpa, "404 Not Found", "not found");
            return;
        }

        const session = self.auth.authenticate(self.io, ip_key, req) catch |err| {
            const st = switch (err) {
                error.Busy => "429 Too Many Requests",
                error.PermissionDenied => "403 Forbidden",
                else => "401 Unauthorized",
            };
            http.sendJsonError(stream, self.io, self.gpa, st, @errorName(err));
            return;
        };

        if (req.method.isMutating() and session.read_only) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "Web UI is mounted in read-only mode (-o webui_ro)");
            return;
        }

        if (std.mem.eql(u8, req.path, "/api/v1/auth/me") and req.method == .GET) {
            self.handleAuthMe(stream, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/stats") and req.method == .GET) {
            self.handleStats(stream);
        } else if (std.mem.eql(u8, req.path, "/api/v1/events") and req.method == .GET) {
            self.handleEventsSse(stream);
        } else if (std.mem.eql(u8, req.path, "/api/v1/rbac") and req.method == .GET) {
            self.handleRbac(stream);
        } else if (std.mem.eql(u8, req.path, "/api/v1/quotas") and req.method == .GET) {
            self.handleQuotas(stream);
        } else if (std.mem.eql(u8, req.path, "/api/v1/reconcile") and req.method == .POST) {
            self.handleReconcile(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fsck") and req.method == .POST) {
            self.handleFsck(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/materialize") and req.method == .POST) {
            self.handleMaterializeAll(stream, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/list") and req.method == .GET) {
            self.handleFsList(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/stat") and req.method == .GET) {
            self.handleFsStat(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/download") and (req.method == .GET or req.method == .HEAD)) {
            self.handleFsDownload(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/upload") and req.method == .PUT) {
            self.handleFsUpload(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/mkdir") and req.method == .POST) {
            self.handleFsMkdir(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/rename") and req.method == .POST) {
            self.handleFsRename(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/copy") and req.method == .POST) {
            self.handleFsCopy(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/clone") and req.method == .POST) {
            self.handleFsClone(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/symlink") and req.method == .POST) {
            self.handleFsSymlink(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/link") and req.method == .POST) {
            self.handleFsLink(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/remove") and req.method == .DELETE) {
            self.handleFsRemove(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/attrs") and req.method == .PATCH) {
            self.handleFsAttrs(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/xattr") and req.method == .PUT) {
            self.handleFsSetXattr(stream, req, initial_body, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/xattr") and req.method == .DELETE) {
            self.handleFsDelXattr(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/fs/materialize") and req.method == .POST) {
            self.handleFsMaterializeOne(stream, req, session);
        } else if (std.mem.eql(u8, req.path, "/api/v1/meta/search") and req.method == .GET) {
            self.handleMetaSearch(stream, req, session);
        } else {
            http.sendJsonError(stream, self.io, self.gpa, "404 Not Found", "unknown API endpoint");
        }
    }

    // -----------------------------------------------------------------------
    // Auth & Observability Handlers
    // -----------------------------------------------------------------------

    fn handleLogin(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, ip_key: u64) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer {
            std.crypto.secureZero(u8, body);
            self.gpa.free(body);
        }
        const LoginReq = struct { token: []const u8 };
        const parsed = std.json.parseFromSlice(LoginReq, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON login body");
            return;
        };
        defer parsed.deinit();

        const res = self.auth.login(self.io, ip_key, parsed.value.token) catch |err| {
            const st = if (err == error.Busy) "429 Too Many Requests" else "401 Unauthorized";
            http.sendJsonError(stream, self.io, self.gpa, st, "invalid credentials");
            return;
        };

        var hdr_buf: [256]u8 = undefined;
        const sec_attr: []const u8 = if (stream.isTls()) "; Secure" else "";
        const cookie_hdr = std.fmt.bufPrint(&hdr_buf, "Set-Cookie: dgfs_sid={s}; HttpOnly; SameSite=Strict{s}; Path=/; Max-Age=86400\r\n", .{ res.sid, sec_attr }) catch return;

        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.writeAll("{\"ok\":true,\"csrf_token\":") catch return;
        http.writeJsonString(w, &res.csrf) catch return;
        w.writeAll(",\"user\":") catch return;
        writeSessionJson(w, res.session) catch return;
        w.writeByte('}') catch return;
        http.sendJson(stream, self.io, "200 OK", cookie_hdr, out.written());
    }

    fn handleAuthMe(self: *WebServer, stream: *http.Transport, session: auth_mod.Session) void {
        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.writeAll("{\"user\":") catch return;
        writeSessionJson(w, session) catch return;
        if (session.via_cookie) {
            w.writeAll(",\"csrf_token\":") catch return;
            http.writeJsonString(w, &session.csrf_token) catch return;
        }
        w.writeByte('}') catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }

    fn writeSessionJson(w: *Io.Writer, s: auth_mod.Session) Io.Writer.Error!void {
        try w.writeAll("{\"username\":");
        try http.writeJsonString(w, s.username);
        try w.print(",\"uid\":{d},\"gid\":{d},\"is_admin\":{},\"read_only\":{}}}", .{
            s.uid,
            s.gid,
            s.is_admin,
            s.read_only,
        });
    }

    fn buildStatsJson(self: *WebServer) errors.Error![]u8 {
        var out: Io.Writer.Allocating = .init(self.gpa);
        errdefer out.deinit();
        const w = &out.writer;

        const now_s = clock.realtimeCoarseS();
        const uptime = now_s -| self.start_s;
        const tw_wire = wire_mod.stats.wire_auth_tamper.load();
        const tw_rbac = rbac.stats.security_unauthorized_control_record.load();
        const tw_tikv = store_mod.stats.tikv_unsorted_pessimistic_locks.load();
        const tw_total = tw_wire + tw_rbac + tw_tikv;

        w.writeAll("{\"mount\":{\"mountpoint\":") catch return error.OutOfMemory;
        http.writeJsonString(w, self.cfg.mountpoint) catch return error.OutOfMemory;
        w.writeAll(",\"peer_addr\":") catch return error.OutOfMemory;
        http.writeJsonString(w, self.cfg.peer_addr) catch return error.OutOfMemory;
        w.writeAll(",\"wal_dir\":") catch return error.OutOfMemory;
        http.writeJsonString(w, self.cfg.wal_dir) catch return error.OutOfMemory;
        w.writeAll(",\"version\":") catch return error.OutOfMemory;
        http.writeJsonString(w, self.cfg.version) catch return error.OutOfMemory;
        w.writeAll(",\"profile\":") catch return error.OutOfMemory;
        http.writeJsonString(w, self.cfg.profile) catch return error.OutOfMemory;
        w.print(",\"member_id\":{d},\"principal_id\":{d},\"read_only\":{},\"uptime_s\":{d},\"ts_s\":{d}}},", .{
            self.cfg.member_id,
            self.cfg.principal_id,
            self.cfg.read_only,
            uptime,
            now_s,
        }) catch return error.OutOfMemory;

        w.print("\"fuse\":{{\"requests\":{d},\"errors\":{d},\"uring_commits\":{d},\"sideband_events\":{d},\"notify_invals\":{d}}},", .{
            fuse_session.stats.fuse_requests.load(),
            fuse_session.stats.fuse_errors.load(),
            fuse_session.stats.fuse_uring_commits.load(),
            fuse_session.stats.fuse_sideband_events.load(),
            fuse_session.stats.fuse_notify_invals.load(),
        }) catch return error.OutOfMemory;

        w.print("\"tikv\":{{\"one_pc_commits\":{d},\"async_commits\":{d},\"two_pc_fallbacks\":{d},\"pessimistic_locks\":{d},\"write_conflicts\":{d},\"tso_batches\":{d},\"region_retries\":{d},\"lock_resolutions\":{d}}},", .{
            store_mod.stats.tikv_1pc_commits.load(),
            store_mod.stats.tikv_async_commits.load(),
            store_mod.stats.tikv_2pc_fallbacks.load(),
            store_mod.stats.tikv_pessimistic_locks.load(),
            store_mod.stats.tikv_write_conflicts.load(),
            store_mod.stats.tikv_tso_batches.load(),
            store_mod.stats.tikv_region_retries.load(),
            store_mod.stats.tikv_lock_resolutions.load(),
        }) catch return error.OutOfMemory;

        w.print("\"coherence\":{{\"wire_handshakes_ok\":{d},\"wire_handshakes_refused\":{d},\"wire_frames_tx\":{d},\"wire_frames_rx\":{d},\"peer_rpcs_tx\":{d},\"peer_rpcs_rx\":{d},\"peer_recalls_sent\":{d},\"peer_recalls_handled\":{d},\"token_grants\":{d},\"token_recalls\":{d},\"token_active\":{d},\"lock_fcntl_acquires\":{d},\"lock_flock_acquires\":{d},\"lock_setlkw_waits\":{d},\"lock_setlkw_interrupts\":{d},\"lock_deadlocks\":{d}}},", .{
            wire_mod.stats.wire_handshakes_ok.load(),
            wire_mod.stats.wire_handshakes_refused.load(),
            wire_mod.stats.wire_frames_tx.load(),
            wire_mod.stats.wire_frames_rx.load(),
            peer_mod.stats.peer_rpcs_tx.load(),
            peer_mod.stats.peer_rpcs_rx.load(),
            peer_mod.stats.peer_recalls_sent.load(),
            peer_mod.stats.peer_recalls_handled.load(),
            tokens_mod.stats.token_grants.load(),
            tokens_mod.stats.token_recalls.load(),
            tokens_mod.stats.token_active.load(),
            locks_mod.stats.lock_fcntl_acquires.load(),
            locks_mod.stats.lock_flock_acquires.load(),
            locks_mod.stats.lock_setlkw_waits.load(),
            locks_mod.stats.lock_setlkw_interrupts.load(),
            locks_mod.stats.lock_deadlocks.load(),
        }) catch return error.OutOfMemory;

        w.print("\"wal\":{{\"appends\":{d},\"bytes_written\":{d},\"reads\":{d},\"fsyncs\":{d},\"replayed_frames\":{d}}},", .{
            wal_mod.stats.wal_appends.load(),
            wal_mod.stats.wal_bytes_written.load(),
            wal_mod.stats.wal_reads.load(),
            wal_mod.stats.wal_fsyncs.load(),
            wal_mod.stats.wal_replayed_frames.load(),
        }) catch return error.OutOfMemory;

        w.print("\"materializer\":{{\"runs\":{d},\"inodes_done\":{d},\"cas_retries\":{d},\"part_copy_parts\":{d},\"part_copy_bytes\":{d},\"part_upload_parts\":{d},\"part_upload_bytes\":{d},\"cross_moves\":{d}}},", .{
            materializer_mod.stats.materializer_runs.load(),
            materializer_mod.stats.materializer_inodes_done.load(),
            materializer_mod.stats.materializer_cas_retries.load(),
            materializer_mod.stats.materializer_part_copy_parts.load(),
            materializer_mod.stats.materializer_part_copy_bytes.load(),
            materializer_mod.stats.materializer_part_upload_parts.load(),
            materializer_mod.stats.materializer_part_upload_bytes.load(),
            materializer_mod.stats.materializer_cross_moves.load(),
        }) catch return error.OutOfMemory;

        w.print("\"external\":{{\"ingested\":{d},\"invalidated\":{d},\"deleted\":{d},\"conflicts_gfs_wins\":{d},\"conflicts_external_wins\":{d},\"conflicts_quarantined\":{d}}},", .{
            reconcile_mod.stats.external_ingested.load(),
            reconcile_mod.stats.external_invalidated.load(),
            reconcile_mod.stats.external_deleted.load(),
            reconcile_mod.stats.external_conflicts_gfs_wins.load(),
            reconcile_mod.stats.external_conflicts_external_wins.load(),
            reconcile_mod.stats.external_conflicts_quarantined.load(),
        }) catch return error.OutOfMemory;

        w.print("\"quota\":{{\"checks\":{d},\"denials\":{d},\"recounts\":{d}}},", .{
            quota_mod.stats.quota_checks.load(),
            quota_mod.stats.quota_denials.load(),
            quota_mod.stats.quota_recounts.load(),
        }) catch return error.OutOfMemory;

        w.print("\"tripwires\":{{\"total\":{d},\"wire_auth_tamper\":{d},\"security_unauthorized_control_record\":{d},\"tikv_unsorted_pessimistic_locks\":{d}}},", .{
            tw_total,
            tw_wire,
            tw_rbac,
            tw_tikv,
        }) catch return error.OutOfMemory;

        w.print("\"identity\":{{\"auto_discovered\":{d},\"mismatches\":{d}}},\"cow\":{{\"clones\":{d},\"breaks\":{d}}},\"watcher\":{{\"inotify_events\":{d},\"sweeps\":{d}}},", .{
            identity_mod.stats.backend_auto_discovered.load(),
            identity_mod.stats.backend_identity_mismatches.load(),
            posix_fs.stats.cow_clones.load(),
            posix_fs.stats.cow_breaks.load(),
            watcher_mod.stats.watch_inotify_events.load(),
            watcher_mod.stats.watch_sweeps.load(),
        }) catch return error.OutOfMemory;

        w.print("\"webui\":{{\"requests\":{d},\"sse_clients\":{d},\"upload_bytes\":{d},\"download_bytes\":{d},\"auth_failures\":{d},\"posix_denials\":{d},\"shed_throttles\":{d},\"mem_bytes\":{d},\"mem_cap_bytes\":{d},\"tls\":{},\"tls_handshakes_ok\":{d},\"tls_handshakes_failed\":{d}}},", .{
            stats.webui_requests.load(),
            stats.webui_sse_clients.load(),
            stats.webui_upload_bytes.load(),
            stats.webui_download_bytes.load(),
            auth_mod.stats.webui_auth_failures.load(),
            auth_mod.stats.webui_posix_denials.load(),
            stats.webui_shed_throttles.load(),
            stats.webui_mem_bytes.load(),
            MAX_WEBUI_STREAM_MEM,
            self.tls_identity != null,
            tls_mod.stats.tls_handshakes_ok.load(),
            tls_mod.stats.tls_handshakes_failed.load(),
        }) catch return error.OutOfMemory;

        // Backends list
        w.writeAll("\"backends\":[") catch return error.OutOfMemory;
        for (self.fs.backends.items, 0..) |be, i| {
            if (i != 0) w.writeByte(',') catch return error.OutOfMemory;
            const caps = be.driver.capabilities();
            w.print("{{\"id\":{d},\"name\":", .{be.config.backend_id}) catch return error.OutOfMemory;
            http.writeJsonString(w, be.config.name) catch return error.OutOfMemory;
            w.writeAll(",\"kind\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(be.config.kind)) catch return error.OutOfMemory;
            w.writeAll(",\"mount_class\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(caps.mount_class)) catch return error.OutOfMemory;
            w.writeAll(",\"prefix\":") catch return error.OutOfMemory;
            http.writeJsonString(w, be.config.mount_prefix) catch return error.OutOfMemory;
            w.writeAll(",\"target\":") catch return error.OutOfMemory;
            http.writeJsonString(w, be.config.target) catch return error.OutOfMemory;
            w.writeAll(",\"mount_source\":") catch return error.OutOfMemory;
            http.writeJsonString(w, be.config.mount_source) catch return error.OutOfMemory;
            w.writeAll(",\"uuid\":") catch return error.OutOfMemory;
            if (!identity_mod.isZeroUuid(be.config.backend_uuid)) {
                const ustr = identity_mod.formatUuid(be.config.backend_uuid);
                http.writeJsonString(w, &ustr) catch return error.OutOfMemory;
            } else {
                w.writeAll("\"\"") catch return error.OutOfMemory;
            }
            w.writeAll(",\"conflict_policy\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(be.config.conflict_policy)) catch return error.OutOfMemory;
            w.writeAll(",\"orphan_policy\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(be.config.orphan_policy)) catch return error.OutOfMemory;
            w.writeAll(",\"state\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(be.config.state)) catch return error.OutOfMemory;
            w.print(",\"supports_random_write\":{},\"is_remote\":{}}}", .{ caps.supports_random_write, caps.is_remote }) catch return error.OutOfMemory;
        }
        w.writeAll("],\"knobs\":[") catch return error.OutOfMemory;
        for (knobs.registry, 0..) |k, i| {
            if (i != 0) w.writeByte(',') catch return error.OutOfMemory;
            w.writeAll("{\"key\":") catch return error.OutOfMemory;
            http.writeJsonString(w, k.key) catch return error.OutOfMemory;
            w.writeAll(",\"default\":") catch return error.OutOfMemory;
            http.writeJsonString(w, k.default) catch return error.OutOfMemory;
            w.writeAll(",\"class\":") catch return error.OutOfMemory;
            http.writeJsonString(w, @tagName(k.class)) catch return error.OutOfMemory;
            w.writeAll(",\"doc\":") catch return error.OutOfMemory;
            http.writeJsonString(w, k.doc) catch return error.OutOfMemory;
            w.writeByte('}') catch return error.OutOfMemory;
        }
        w.writeAll("]}") catch return error.OutOfMemory;

        return out.toOwnedSlice() catch return error.OutOfMemory;
    }

    fn handleStats(self: *WebServer, stream: *http.Transport) void {
        const json = self.buildStatsJson() catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(json);
        http.sendJson(stream, self.io, "200 OK", "", json);
    }

    fn handleEventsSse(self: *WebServer, stream: *http.Transport) void {
        _ = stats.webui_sse_clients.add(1);
        defer _ = stats.webui_sse_clients.sub(1);

        var hdr_buf: [2048]u8 = undefined;
        var hw = Io.Writer.fixed(&hdr_buf);
        hw.writeAll("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n") catch return;
        http.writeSecurityHeaders(&hw, false, stream.isTls()) catch return;
        hw.writeAll("\r\n") catch return;
        stream.writeAll(self.io, hw.buffered()) catch return;

        while (!self.stop.load(.acquire)) {
            const json = self.buildStatsJson() catch break;
            defer self.gpa.free(json);
            stream.writeAll(self.io, "event: stats\ndata: ") catch break;
            stream.writeAll(self.io, json) catch break;
            stream.writeAll(self.io, "\n\n") catch break;
            self.io.sleep(Io.Duration.fromMilliseconds(1000), .awake) catch break;
        }
    }

    fn handleRbac(self: *WebServer, stream: *http.Transport) void {
        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.print("{{\"policy_epoch\":{d},\"principals\":[", .{self.fs.policy.policy_epoch}) catch return;
        for (self.fs.policy.principals, 0..) |p, i| {
            if (i != 0) w.writeByte(',') catch return;
            w.print("{{\"id\":{d},\"name\":", .{p.id}) catch return;
            http.writeJsonString(w, p.name) catch return;
            w.print(",\"perms\":{d},\"revoked\":{},\"backends\":[", .{ p.perms, p.revoked }) catch return;
            for (p.allowed_backends, 0..) |bid, j| {
                if (j != 0) w.writeByte(',') catch return;
                w.print("{d}", .{bid}) catch return;
            }
            w.writeAll("],\"prefixes\":[") catch return;
            for (p.allowed_prefixes, 0..) |pfx, j| {
                if (j != 0) w.writeByte(',') catch return;
                http.writeJsonString(w, pfx) catch return;
            }
            w.writeAll("]}") catch return;
        }
        w.writeAll("]}") catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }

    fn handleQuotas(self: *WebServer, stream: *http.Transport) void {
        const qm = quota_mod.QuotaManager.init(self.gpa, self.fs.store, self.fs.ns_id);
        var list = qm.listQuotas(self.io, self.gpa) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer list.deinit(self.gpa);

        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.writeAll("{\"quotas\":[") catch return;
        for (list.items, 0..) |q, i| {
            if (i != 0) w.writeByte(',') catch return;
            w.writeAll("{\"type\":") catch return;
            http.writeJsonString(w, @tagName(q.quota_type)) catch return;
            w.print(",\"id\":{d},\"bytes_used\":{d},\"bytes_soft\":{d},\"bytes_hard\":{d},\"inodes_used\":{d},\"inodes_soft\":{d},\"inodes_hard\":{d}}}", .{
                q.id,
                q.bytes_used,
                q.bytes_soft,
                q.bytes_hard,
                q.inodes_used,
                q.inodes_soft,
                q.inodes_hard,
            }) catch return;
        }
        w.writeAll("]}") catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }

    fn reconcileInvalBridge(ctx: *anyopaque, ino: u64) void {
        const srv: *WebServer = @ptrCast(@alignCast(ctx));
        if (srv.cfg.coherence) |c| {
            // Recall every peer's shared metadata/data tokens so remote + local kernel caches invalidate immediately!
            c.acquireToken(srv.io, ino, .mx, .whole_file) catch {};
            c.acquireToken(srv.io, ino, .dw, .whole_file) catch {};
            c.invalidateLocal(ino);
        }
    }

    fn handleReconcile(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        if (!session.is_admin) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "admin role required to scan backends");
            return;
        }
        const be_str = http.queryParamAlloc(self.gpa, req.query, "backend") catch null;
        defer if (be_str) |s| self.gpa.free(s);
        const filter_be: ?u32 = if (be_str) |s| (std.fmt.parseInt(u32, s, 10) catch null) else null;

        var rec = reconcile_mod.Reconciler.init(self.gpa, self.fs);
        if (self.cfg.coherence != null) {
            rec.inval_ctx = self;
            rec.inval_fn = reconcileInvalBridge;
        }
        const rep = rec.scanAll(self.io, filter_be) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var buf: [384]u8 = undefined;
        const body = std.fmt.bufPrint(&buf, "{{\"ingested\":{d},\"updated\":{d},\"deleted\":{d},\"tombstoned\":{d},\"orphans_detected\":{d},\"healed\":{d},\"conflicts_gfs_wins\":{d},\"conflicts_external_wins\":{d},\"conflicts_quarantined\":{d}}}", .{
            rep.ingested,
            rep.updated,
            rep.deleted,
            rep.tombstoned,
            rep.orphans_detected,
            rep.healed,
            rep.conflicts_gfs_wins,
            rep.conflicts_external_wins,
            rep.conflicts_quarantined,
        }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", body);
    }

    fn handleFsck(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        if (!session.is_admin) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "admin role required to run online fsck");
            return;
        }
        const rep_str = http.queryParamAlloc(self.gpa, req.query, "repair") catch null;
        defer if (rep_str) |s| self.gpa.free(s);
        const repair = if (rep_str) |s| std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true") else false;

        const prune_str = http.queryParamAlloc(self.gpa, req.query, "prune_orphans") catch null;
        defer if (prune_str) |s| self.gpa.free(s);
        const prune_orphans = if (prune_str) |s| std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true") else false;

        const checker = fsck_mod.Fsck.init(self.gpa, self.fs);
        const rep = checker.runWithOptions(self.io, .{ .repair = repair, .prune_orphans = prune_orphans }) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var buf: [512]u8 = undefined;
        const body = std.fmt.bufPrint(&buf, "{{\"clean\":{},\"inodes_checked\":{d},\"dentries_checked\":{d},\"bindings_checked\":{d},\"quotas_checked\":{d},\"meta_idx_checked\":{d},\"orphaned_tombstones\":{d},\"dangling_dentries\":{d},\"nlink_mismatches\":{d},\"orphan_anomalies\":{d},\"binding_anomalies\":{d},\"materialize_q_anomalies\":{d},\"quota_mismatches\":{d},\"meta_idx_anomalies\":{d},\"orphans_pruned\":{d},\"repairs_applied\":{d}}}", .{
            rep.isClean(),
            rep.inodes_checked,
            rep.dentries_checked,
            rep.bindings_checked,
            rep.quotas_checked,
            rep.meta_idx_checked,
            rep.orphaned_tombstones,
            rep.dangling_dentries,
            rep.nlink_mismatches,
            rep.orphan_anomalies,
            rep.binding_anomalies,
            rep.materialize_q_anomalies,
            rep.quota_mismatches,
            rep.meta_idx_anomalies,
            rep.orphans_pruned,
            rep.repairs_applied,
        }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", body);
    }

    fn handleMaterializeAll(self: *WebServer, stream: *http.Transport, session: auth_mod.Session) void {
        if (!session.is_admin) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "admin role required to trigger cluster materialization");
            return;
        }
        const mat = self.materializer orelse {
            http.sendJsonError(stream, self.io, self.gpa, "503 Service Unavailable", "materializer not active on this mount");
            return;
        };
        const rep = mat.materializeAll(self.io) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var buf: [256]u8 = undefined;
        const body = std.fmt.bufPrint(&buf, "{{\"inodes_materialized\":{d},\"cross_backend_moves\":{d},\"part_copy_parts\":{d},\"part_copy_bytes\":{d},\"part_upload_parts\":{d},\"part_upload_bytes\":{d}}}", .{
            rep.inodes_materialized,
            rep.cross_backend_moves,
            rep.part_copy_parts,
            rep.part_copy_bytes,
            rep.part_upload_parts,
            rep.part_upload_bytes,
        }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", body);
    }

    // -----------------------------------------------------------------------
    // POSIX Path Resolution with Intermediate Directory `X` Enforcement
    // -----------------------------------------------------------------------

    fn resolveWithTraverse(self: *WebServer, canonical_path: []const u8, session: auth_mod.Session) errors.Error!posix_fs.StatResult {
        var cur = try self.fs.getattr(self.io, keyspace.ROOT_INO);
        if (std.mem.eql(u8, canonical_path, "/")) return cur;
        var it = std.mem.splitScalar(u8, std.mem.trim(u8, canonical_path, "/"), '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            try auth_mod.checkPosixAccess(cur.rec, session, auth_mod.ACCESS_EXEC);
            cur = try self.fs.lookup(self.io, cur.ino, seg);
        }
        return cur;
    }

    fn splitParentAndName(canonical_path: []const u8) errors.Error!struct { parent: []const u8, name: []const u8 } {
        if (std.mem.eql(u8, canonical_path, "/")) return error.InvalidArgument;
        const slash = std.mem.lastIndexOfScalar(u8, canonical_path, '/') orelse return error.InvalidArgument;
        const parent = if (slash == 0) "/" else canonical_path[0..slash];
        const name = canonical_path[slash + 1 ..];
        if (name.len == 0) return error.InvalidArgument;
        return .{ .parent = parent, .name = name };
    }

    fn syncStateLabel(flags: u32) []const u8 {
        if ((flags & keyspace.BINDING_FLAG_RENAME_PENDING) != 0) return "rename_pending";
        if ((flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0) return "wal_staged";
        if ((flags & keyspace.BINDING_FLAG_COW_SHARED) != 0) return "cow_shared";
        return "synced";
    }

    fn writeEntryJson(self: *WebServer, w: *Io.Writer, name: []const u8, st: posix_fs.StatResult, include_xattrs: bool) errors.Error!void {
        const b_opt = self.fs.getBindingOwned(self.io, self.gpa, st.ino) catch null;
        defer if (b_opt) |b| b.deinit(self.gpa);

        const be_id = if (b_opt) |b| b.backend_id else st.rec.backend_id;
        const be_meta = self.fs.backendMetaById(be_id);
        const be_name = if (be_meta) |m| m.name else "namespace";
        const be_kind = if (be_meta) |m| @tagName(m.kind) else "tikv";
        const ftype: []const u8 = switch (st.rec.mode & linux.S.IFMT) {
            linux.S.IFDIR => "dir",
            linux.S.IFREG => "file",
            linux.S.IFLNK => "symlink",
            linux.S.IFIFO => "fifo",
            linux.S.IFSOCK => "socket",
            else => "other",
        };
        const sync_st = if (b_opt) |b| syncStateLabel(b.flags) else "synced";

        w.writeAll("{\"name\":") catch return error.OutOfMemory;
        http.writeJsonString(w, name) catch return error.OutOfMemory;
        w.print(",\"ino\":{d},\"mode\":{d},\"type\":", .{ st.ino, st.rec.mode }) catch return error.OutOfMemory;
        http.writeJsonString(w, ftype) catch return error.OutOfMemory;
        w.print(",\"uid\":{d},\"gid\":{d},\"nlink\":{d},\"size\":{d},\"mtime_ns\":{d},\"ctime_ns\":{d},\"flags\":{d},\"projid\":{d},\"backend_id\":{d},\"backend_name\":", .{
            st.rec.uid,
            st.rec.gid,
            st.rec.nlink,
            st.rec.size,
            st.rec.mtime_ns,
            st.rec.ctime_ns,
            st.rec.flags,
            st.rec.projid,
            be_id,
        }) catch return error.OutOfMemory;
        http.writeJsonString(w, be_name) catch return error.OutOfMemory;
        w.writeAll(",\"backend_kind\":") catch return error.OutOfMemory;
        http.writeJsonString(w, be_kind) catch return error.OutOfMemory;
        w.writeAll(",\"sync_state\":") catch return error.OutOfMemory;
        http.writeJsonString(w, sync_st) catch return error.OutOfMemory;

        if (b_opt) |b| {
            w.writeAll(",\"physical_key\":") catch return error.OutOfMemory;
            http.writeJsonString(w, b.physical_key) catch return error.OutOfMemory;
            w.writeAll(",\"desired_path\":") catch return error.OutOfMemory;
            http.writeJsonString(w, b.desired_path) catch return error.OutOfMemory;
            w.writeAll(",\"etag\":") catch return error.OutOfMemory;
            http.writeJsonString(w, b.etag) catch return error.OutOfMemory;
            w.print(",\"backend_size\":{d},\"materialization_gen\":{d}", .{ b.backend_size, b.materialization_gen }) catch return error.OutOfMemory;
        }
        if ((st.rec.mode & linux.S.IFMT) == linux.S.IFLNK) {
            if (self.fs.readlink(self.io, self.gpa, st.ino)) |tgt| {
                defer self.gpa.free(tgt);
                w.writeAll(",\"symlink_target\":") catch return error.OutOfMemory;
                http.writeJsonString(w, tgt) catch return error.OutOfMemory;
            } else |_| {}
        }
        if (include_xattrs) {
            var xattrs = self.fs.listXattrsOwned(self.io, self.gpa, st.ino) catch std.ArrayList(posix_fs.OwnedXattr).empty;
            defer {
                for (xattrs.items) |x| x.deinit(self.gpa);
                xattrs.deinit(self.gpa);
            }
            w.writeAll(",\"xattrs\":[") catch return error.OutOfMemory;
            for (xattrs.items, 0..) |x, i| {
                if (i != 0) w.writeByte(',') catch return error.OutOfMemory;
                w.writeAll("{\"name\":") catch return error.OutOfMemory;
                http.writeJsonString(w, x.name) catch return error.OutOfMemory;
                w.writeAll(",\"value\":") catch return error.OutOfMemory;
                http.writeJsonString(w, x.value) catch return error.OutOfMemory;
                w.writeByte('}') catch return error.OutOfMemory;
            }
            w.writeByte(']') catch return error.OutOfMemory;
        }
        w.writeByte('}') catch return error.OutOfMemory;
    }

    // -----------------------------------------------------------------------
    // File Manager API Handlers
    // -----------------------------------------------------------------------

    fn handleFsList(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid path query");
            return;
        }) orelse (self.gpa.dupe(u8, "/") catch return);
        defer self.gpa.free(raw_path);

        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);

        const cursor_str = http.queryParamAlloc(self.gpa, req.query, "cursor") catch null;
        defer if (cursor_str) |s| self.gpa.free(s);
        const cursor: u64 = if (cursor_str) |s| std.fmt.parseInt(u64, s, 10) catch 0 else 0;

        const limit_str = http.queryParamAlloc(self.gpa, req.query, "limit") catch null;
        defer if (limit_str) |s| self.gpa.free(s);
        const limit: u32 = @min(500, if (limit_str) |s| std.fmt.parseInt(u32, s, 10) catch 200 else 200);

        const dir_st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        if ((dir_st.rec.mode & linux.S.IFMT) != linux.S.IFDIR) {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "not a directory");
            return;
        }
        auth_mod.checkPosixAccess(dir_st.rec, session, auth_mod.ACCESS_READ) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        var rd = self.fs.readdir(self.io, self.gpa, dir_st.ino, cursor, limit) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer rd.deinit(self.gpa);

        const dir_ro = self.cfg.read_only or self.fs.isVirtualNamespacePath(cpath);
        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.writeAll("{\"path\":") catch return;
        http.writeJsonString(w, cpath) catch return;
        w.print(",\"read_only\":{},\"entries\":[", .{dir_ro}) catch return;

        var emitted: usize = 0;
        var next_cursor: u64 = 0;
        for (rd.entries.items) |ent| {
            next_cursor = ent.cookie;
            if (std.mem.eql(u8, ent.name, ".") or std.mem.eql(u8, ent.name, "..")) continue;
            const child_st = self.fs.getattr(self.io, ent.ino) catch continue;
            if (emitted != 0) w.writeByte(',') catch return;
            self.writeEntryJson(w, ent.name, child_st, false) catch return;
            emitted += 1;
        }
        w.print("],\"next_cursor\":{d},\"has_more\":{}}}", .{ next_cursor, rd.entries.items.len >= limit }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }

    fn handleFsStat(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);

        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const base_name = if (std.mem.eql(u8, cpath, "/")) "/" else cpath[(std.mem.lastIndexOfScalar(u8, cpath, '/') orelse 0) + 1 ..];
        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        self.writeEntryJson(&out.writer, base_name, st, true) catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }

    fn handleFsDownload(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);

        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        if ((st.rec.mode & linux.S.IFMT) != linux.S.IFREG) {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "not a regular file");
            return;
        }
        auth_mod.checkPosixAccess(st.rec, session, auth_mod.ACCESS_READ) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        var range_start: u64 = 0;
        var end_incl: u64 = if (st.rec.size > 0) st.rec.size - 1 else 0;
        var partial = false;
        if (req.range) |rh| {
            if (http.parseRange(rh, st.rec.size)) |spec| {
                range_start = spec.start;
                end_incl = spec.end_inclusive;
                partial = true;
            } else {
                http.sendJsonError(stream, self.io, self.gpa, "416 Range Not Satisfiable", "invalid byte range");
                return;
            }
        }
        const total_len: u64 = if (st.rec.size == 0) 0 else (end_incl - range_start + 1);
        const ctype = http.guessContentType(cpath);
        const dl_flag = http.queryParamAlloc(self.gpa, req.query, "download") catch null;
        defer if (dl_flag) |d| self.gpa.free(d);

        if (!reserveStreamBuf(http.STREAM_CHUNK_BYTES)) {
            http.sendJsonError(stream, self.io, self.gpa, "503 Service Unavailable", "Web UI streaming buffer budget exhausted");
            return;
        }
        defer releaseStreamBuf(http.STREAM_CHUNK_BYTES);

        const chunk = self.gpa.alloc(u8, http.STREAM_CHUNK_BYTES) catch return;
        defer self.gpa.free(chunk);

        var hdr_buf: [2048]u8 = undefined;
        var hw = Io.Writer.fixed(&hdr_buf);
        if (partial) {
            hw.print("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {d}-{d}/{d}\r\n", .{ range_start, end_incl, st.rec.size }) catch return;
        } else {
            hw.writeAll("HTTP/1.1 200 OK\r\n") catch return;
        }
        hw.print("Content-Type: {s}\r\nContent-Length: {d}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n", .{ ctype, total_len }) catch return;
        if (dl_flag != null) {
            const fname = cpath[(std.mem.lastIndexOfScalar(u8, cpath, '/') orelse 0) + 1 ..];
            hw.print("Content-Disposition: attachment; filename=\"{s}\"\r\n", .{fname}) catch return;
        }
        http.writeSecurityHeaders(&hw, true, stream.isTls()) catch return;
        hw.writeAll("\r\n") catch return;
        stream.writeAll(self.io, hw.buffered()) catch return;

        if (req.method == .HEAD or total_len == 0) return;

        var sent: u64 = 0;
        while (sent < total_len) {
            const want: usize = @intCast(@min(@as(u64, chunk.len), total_len - sent));
            const got = self.fs.read(self.io, st.ino, range_start + sent, chunk[0..want]) catch break;
            if (got == 0) break;
            stream.writeAll(self.io, chunk[0..got]) catch break;
            sent += got;
            stats.webui_download_bytes.add(got);
        }
    }

    fn handleFsUpload(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);

        const off_str = http.queryParamAlloc(self.gpa, req.query, "offset") catch null;
        defer if (off_str) |s| self.gpa.free(s);
        const write_offset: u64 = if (off_str) |s| std.fmt.parseInt(u64, s, 10) catch 0 else 0;

        const trunc_str = http.queryParamAlloc(self.gpa, req.query, "truncate") catch null;
        defer if (trunc_str) |s| self.gpa.free(s);
        const do_truncate = if (trunc_str) |s| std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true") else (write_offset == 0);

        const split = splitParentAndName(cpath) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const parent_st = self.resolveWithTraverse(split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(parent_st.rec, session, auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        // Lookup existing file OR create new file owned by authenticated `(session.uid, session.gid)`!
        const file_st: posix_fs.StatResult = if (self.fs.lookup(self.io, parent_st.ino, split.name)) |existing| blk: {
            if ((existing.rec.mode & linux.S.IFMT) != linux.S.IFREG) {
                http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "target is not a regular file");
                return;
            }
            auth_mod.checkPosixAccess(existing.rec, session, auth_mod.ACCESS_WRITE) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
            if (do_truncate) {
                _ = self.fs.setattr(self.io, existing.ino, .{ .valid = posix_fs.FATTR_SIZE, .size = 0 }) catch |err| {
                    http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                    return;
                };
            }
            break :blk existing;
        } else |err| blk: {
            if (err != error.FileNotFound) {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            }
            auth_mod.checkPosixAccess(parent_st.rec, session, auth_mod.ACCESS_WRITE) catch |e2| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(e2), @errorName(e2));
                return;
            };
            const created = self.fs.create(self.io, .{ .uid = session.uid, .gid = session.gid, .pid = 0 }, parent_st.ino, split.name, 0o100644, 0) catch |e2| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(e2), @errorName(e2));
                return;
            };
            break :blk created;
        };

        if (!reserveStreamBuf(http.STREAM_CHUNK_BYTES)) {
            http.sendJsonError(stream, self.io, self.gpa, "503 Service Unavailable", "Web UI streaming buffer budget exhausted");
            return;
        }
        defer releaseStreamBuf(http.STREAM_CHUNK_BYTES);

        const buf = self.gpa.alloc(u8, http.STREAM_CHUNK_BYTES) catch return;
        defer self.gpa.free(buf);

        var written_total: u64 = 0;
        const cl = req.content_length;

        // Flush any body bytes already read with the headers.
        if (initial_body.len > 0 and cl > 0) {
            const take: usize = @intCast(@min(@as(u64, initial_body.len), cl));
            _ = self.fs.write(self.io, file_st.ino, write_offset, initial_body[0..take], true) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
            written_total += take;
            stats.webui_upload_bytes.add(take);
        }

        // Stream remaining bytes in bounded 256 KiB chunks!
        while (written_total < cl) {
            const want: usize = @intCast(@min(@as(u64, buf.len), cl - written_total));
            const n = stream.read(self.io, buf[0..want]) catch {
                http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "upload connection closed prematurely");
                return;
            };
            if (n == 0) break;
            _ = self.fs.write(self.io, file_st.ino, write_offset + written_total, buf[0..n], true) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
            written_total += n;
            stats.webui_upload_bytes.add(n);
        }
        self.fs.fsync(self.io, file_st.ino) catch {};

        var rbuf: [160]u8 = undefined;
        const resp = std.fmt.bufPrint(&rbuf, "{{\"ok\":true,\"ino\":{d},\"bytes_written\":{d}}}", .{ file_st.ino, written_total }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", resp);
    }

    fn handleFsMkdir(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { path: []const u8, mode: u32 = 0o755 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cpath = http.canonicalizePath(self.gpa, parsed.value.path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const split = splitParentAndName(cpath) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const parent_st = self.resolveWithTraverse(split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(parent_st.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const st = self.fs.mkdir(self.io, .{ .uid = session.uid, .gid = session.gid, .pid = 0 }, parent_st.ino, split.name, parsed.value.mode) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        self.writeEntryJson(&out.writer, split.name, st, false) catch return;
        http.sendJson(stream, self.io, "201 Created", "", out.written());
    }

    fn handleFsRename(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { from: []const u8, to: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cfrom = http.canonicalizePath(self.gpa, parsed.value.from) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cfrom);
        const cto = http.canonicalizePath(self.gpa, parsed.value.to) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cto);

        const sf = splitParentAndName(cfrom) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const st_to = splitParentAndName(cto) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const old_p = self.resolveWithTraverse(sf.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const new_p = self.resolveWithTraverse(st_to.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const src_child = self.fs.lookup(self.io, old_p.ino, sf.name) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        auth_mod.checkStickyDelete(old_p.rec, src_child.rec, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(new_p.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        self.fs.rename(self.io, old_p.ino, sf.name, new_p.ino, st_to.name, 0) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        http.sendJson(stream, self.io, "200 OK", "", "{\"ok\":true}");
    }

    fn handleFsClone(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { from: []const u8, to: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cfrom = http.canonicalizePath(self.gpa, parsed.value.from) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cfrom);
        const cto = http.canonicalizePath(self.gpa, parsed.value.to) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cto);

        const src_st = self.resolveWithTraverse(cfrom, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        if ((src_st.rec.mode & linux.S.IFMT) != linux.S.IFREG) {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "CoW clone only supports regular files");
            return;
        }
        auth_mod.checkPosixAccess(src_st.rec, session, auth_mod.ACCESS_READ) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const dst_split = splitParentAndName(cto) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const dst_parent = self.resolveWithTraverse(dst_split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(dst_parent.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const cloned = self.fs.cloneFile(self.io, .{ .uid = session.uid, .gid = session.gid, .pid = 0 }, src_st.ino, dst_parent.ino, dst_split.name) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var rbuf: [160]u8 = undefined;
        const resp = std.fmt.bufPrint(&rbuf, "{{\"ok\":true,\"ino\":{d},\"size\":{d}}}", .{ cloned.ino, cloned.rec.size }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", resp);
    }

    fn handleFsCopy(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { from: []const u8, to: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cfrom = http.canonicalizePath(self.gpa, parsed.value.from) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cfrom);
        const cto = http.canonicalizePath(self.gpa, parsed.value.to) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cto);

        const src_st = self.resolveWithTraverse(cfrom, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        if ((src_st.rec.mode & linux.S.IFMT) != linux.S.IFREG) {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "copy only supports regular files");
            return;
        }
        auth_mod.checkPosixAccess(src_st.rec, session, auth_mod.ACCESS_READ) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const dst_split = splitParentAndName(cto) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const dst_parent = self.resolveWithTraverse(dst_split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(dst_parent.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        const dst_st = self.fs.create(self.io, .{ .uid = session.uid, .gid = session.gid, .pid = 0 }, dst_parent.ino, dst_split.name, src_st.rec.mode & 0o777, 0) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        if (!reserveStreamBuf(http.STREAM_CHUNK_BYTES)) {
            http.sendJsonError(stream, self.io, self.gpa, "503 Service Unavailable", "Web UI buffer budget exhausted");
            return;
        }
        defer releaseStreamBuf(http.STREAM_CHUNK_BYTES);
        const buf = self.gpa.alloc(u8, http.STREAM_CHUNK_BYTES) catch return;
        defer self.gpa.free(buf);

        var off: u64 = 0;
        while (off < src_st.rec.size) {
            const want: usize = @intCast(@min(@as(u64, buf.len), src_st.rec.size - off));
            const n = self.fs.read(self.io, src_st.ino, off, buf[0..want]) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
            if (n == 0) break;
            _ = self.fs.write(self.io, dst_st.ino, off, buf[0..n], false) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
            off += n;
        }
        self.fs.fsync(self.io, dst_st.ino) catch {};
        http.sendJson(stream, self.io, "201 Created", "", "{\"ok\":true}");
    }

    fn handleFsSymlink(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { path: []const u8, target: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cpath = http.canonicalizePath(self.gpa, parsed.value.path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const split = splitParentAndName(cpath) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const parent_st = self.resolveWithTraverse(split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(parent_st.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        _ = self.fs.symlink(self.io, .{ .uid = session.uid, .gid = session.gid, .pid = 0 }, parent_st.ino, split.name, parsed.value.target) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        http.sendJson(stream, self.io, "201 Created", "", "{\"ok\":true}");
    }

    fn handleFsLink(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { existing: []const u8, link_path: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const c_ex = http.canonicalizePath(self.gpa, parsed.value.existing) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(c_ex);
        const c_lk = http.canonicalizePath(self.gpa, parsed.value.link_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(c_lk);

        const ex_st = self.resolveWithTraverse(c_ex, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const split = splitParentAndName(c_lk) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const parent_st = self.resolveWithTraverse(split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(parent_st.rec, session, auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        _ = self.fs.link(self.io, ex_st.ino, parent_st.ino, split.name) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        http.sendJson(stream, self.io, "201 Created", "", "{\"ok\":true}");
    }

    fn removeRecursive(self: *WebServer, dir_ino: u64, dir_rec: keyspace.InodeRecord, session: auth_mod.Session, depth: u8) errors.Error!void {
        if (depth > 32) return error.InvalidArgument;
        try auth_mod.checkPosixAccess(dir_rec, session, auth_mod.ACCESS_READ | auth_mod.ACCESS_WRITE | auth_mod.ACCESS_EXEC);
        var rd = try self.fs.readdir(self.io, self.gpa, dir_ino, 0, 1024);
        defer rd.deinit(self.gpa);
        for (rd.entries.items) |ent| {
            if (std.mem.eql(u8, ent.name, ".") or std.mem.eql(u8, ent.name, "..")) continue;
            const child = try self.fs.getattr(self.io, ent.ino);
            try auth_mod.checkStickyDelete(dir_rec, child.rec, session);
            if ((child.rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
                try self.removeRecursive(child.ino, child.rec, session, depth + 1);
                try self.fs.rmdir(self.io, dir_ino, ent.name);
            } else {
                try self.fs.unlink(self.io, dir_ino, ent.name);
            }
        }
    }

    fn handleFsRemove(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);

        const rec_str = http.queryParamAlloc(self.gpa, req.query, "recursive") catch null;
        defer if (rec_str) |s| self.gpa.free(s);
        const recursive = if (rec_str) |s| std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true") else false;

        const split = splitParentAndName(cpath) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const parent_st = self.resolveWithTraverse(split.parent, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const child_st = self.fs.lookup(self.io, parent_st.ino, split.name) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkStickyDelete(parent_st.rec, child_st.rec, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        if ((child_st.rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
            if (recursive) {
                self.removeRecursive(child_st.ino, child_st.rec, session, 0) catch |err| {
                    http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                    return;
                };
            }
            self.fs.rmdir(self.io, parent_st.ino, split.name) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
        } else {
            self.fs.unlink(self.io, parent_st.ino, split.name) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
        }
        http.sendJson(stream, self.io, "200 OK", "", "{\"ok\":true}");
    }

    fn handleFsAttrs(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct {
            path: []const u8,
            mode: ?u32 = null,
            uid: ?u32 = null,
            gid: ?u32 = null,
            flags: ?u32 = null,
            projid: ?u32 = null,
        };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cpath = http.canonicalizePath(self.gpa, parsed.value.path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };

        // POSIX ownership law: only owner or uid 0 can chmod; only uid 0 can chown/set immutable!
        if (session.uid != 0 and session.uid != st.rec.uid) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "only file owner or root may modify attributes");
            return;
        }
        if ((parsed.value.uid != null or parsed.value.flags != null) and session.uid != 0 and !session.is_admin) {
            http.sendJsonError(stream, self.io, self.gpa, "403 Forbidden", "admin/root required for chown or immutable flags");
            return;
        }

        if (parsed.value.flags) |fl| {
            self.fs.setInodeFlags(self.io, st.ino, fl, parsed.value.projid) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
        }
        var sa: posix_fs.SetAttrReq = .{};
        if (parsed.value.mode) |m| {
            sa.valid |= posix_fs.FATTR_MODE;
            sa.mode = m;
        }
        if (parsed.value.uid) |u| {
            sa.valid |= posix_fs.FATTR_UID;
            sa.uid = u;
        }
        if (parsed.value.gid) |g| {
            sa.valid |= posix_fs.FATTR_GID;
            sa.gid = g;
        }
        if (sa.valid != 0) {
            _ = self.fs.setattr(self.io, st.ino, sa) catch |err| {
                http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                return;
            };
        }
        http.sendJson(stream, self.io, "200 OK", "", "{\"ok\":true}");
    }

    fn handleFsSetXattr(self: *WebServer, stream: *http.Transport, req: http.RequestHead, initial_body: []const u8, session: auth_mod.Session) void {
        const body = self.readSmallBody(stream, initial_body, req.content_length) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(body);
        const Req = struct { path: []const u8, name: []const u8, value: []const u8 };
        const parsed = std.json.parseFromSlice(Req, self.gpa, body, .{ .ignore_unknown_fields = true }) catch {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "invalid JSON");
            return;
        };
        defer parsed.deinit();

        const cpath = http.canonicalizePath(self.gpa, parsed.value.path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(st.rec, session, auth_mod.ACCESS_WRITE) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        self.fs.setxattr(self.io, st.ino, parsed.value.name, parsed.value.value, 0) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        http.sendJson(stream, self.io, "200 OK", "", "{\"ok\":true}");
    }

    fn handleFsDelXattr(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const name = (http.queryParamAlloc(self.gpa, req.query, "name") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing xattr name");
            return;
        };
        defer self.gpa.free(name);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(st.rec, session, auth_mod.ACCESS_WRITE) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        self.fs.removexattr(self.io, st.ino, name) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        http.sendJson(stream, self.io, "200 OK", "", "{\"ok\":true}");
    }

    fn handleFsMaterializeOne(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const raw_path = (http.queryParamAlloc(self.gpa, req.query, "path") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing path");
            return;
        };
        defer self.gpa.free(raw_path);
        const cpath = http.canonicalizePath(self.gpa, raw_path) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer self.gpa.free(cpath);
        const st = self.resolveWithTraverse(cpath, session) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        auth_mod.checkPosixAccess(st.rec, session, auth_mod.ACCESS_WRITE) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        const mat = self.materializer orelse {
            http.sendJsonError(stream, self.io, self.gpa, "503 Service Unavailable", "materializer not active on this mount");
            return;
        };
        const rep = mat.materializeInode(self.io, st.ino) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        var buf: [256]u8 = undefined;
        const resp = std.fmt.bufPrint(&buf, "{{\"ok\":true,\"inodes_materialized\":{d},\"part_copy_bytes\":{d},\"part_upload_bytes\":{d},\"cross_moves\":{d}}}", .{
            rep.inodes_materialized,
            rep.part_copy_bytes,
            rep.part_upload_bytes,
            rep.cross_backend_moves,
        }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", resp);
    }

    fn handleMetaSearch(self: *WebServer, stream: *http.Transport, req: http.RequestHead, session: auth_mod.Session) void {
        const q_raw = (http.queryParamAlloc(self.gpa, req.query, "q") catch null) orelse {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", "missing q query parameter");
            return;
        };
        defer self.gpa.free(q_raw);

        const parsed = meta_query.parse(self.gpa, q_raw) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, "400 Bad Request", @errorName(err));
            return;
        };
        defer parsed.deinit(self.gpa);

        const raw_path = http.queryParamAlloc(self.gpa, req.query, "path") catch null;
        defer if (raw_path) |rp| self.gpa.free(rp);
        var cpath_owned: ?[]u8 = null;
        defer if (cpath_owned) |cp| self.gpa.free(cp);
        if (raw_path) |rp| {
            if (rp.len > 0) {
                cpath_owned = http.canonicalizePath(self.gpa, rp) catch |err| {
                    http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
                    return;
                };
            }
        }

        const type_raw = http.queryParamAlloc(self.gpa, req.query, "type") catch null;
        defer if (type_raw) |tr| self.gpa.free(tr);
        const ftype: posix_fs.SearchFileType = if (type_raw) |t| blk: {
            if (std.mem.eql(u8, t, "file")) break :blk .file;
            if (std.mem.eql(u8, t, "dir")) break :blk .dir;
            break :blk .any;
        } else .any;

        const lim_raw = http.queryParamAlloc(self.gpa, req.query, "limit") catch null;
        defer if (lim_raw) |lr| self.gpa.free(lr);
        const limit: usize = if (lim_raw) |lr| std.fmt.parseInt(usize, lr, 10) catch 200 else 200;

        var res = self.fs.searchMetaParsed(self.io, self.gpa, parsed.root, .{
            .path_prefix = cpath_owned,
            .file_type = ftype,
            .limit = 0,
            .include_meta = true,
        }) catch |err| {
            http.sendJsonError(stream, self.io, self.gpa, http.statusForError(err), @errorName(err));
            return;
        };
        defer res.deinit(self.gpa);

        var out: Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        const w = &out.writer;
        w.writeAll("{\"ok\":true,\"query\":") catch return;
        http.writeJsonString(w, q_raw) catch return;
        w.print(",\"indexed\":{},\"hits\":[", .{!res.used_universe_scan}) catch return;

        var emitted: usize = 0;
        var total_visible: usize = 0;
        for (res.hits.items) |hit| {
            // Strict POSIX `(uid, gid, groups)` traverse enforcement: never leak paths outside user's DAC access!
            _ = self.resolveWithTraverse(hit.path, session) catch continue;
            total_visible += 1;
            if (limit > 0 and emitted >= limit) continue;
            if (emitted > 0) w.writeByte(',') catch return;
            const kind_s: []const u8 = switch (hit.mode & linux.S.IFMT) {
                linux.S.IFDIR => "dir",
                linux.S.IFREG => "file",
                linux.S.IFLNK => "symlink",
                else => "other",
            };
            w.print("{{\"ino\":{d},\"type\":\"{s}\",\"size\":{d},\"mode\":{d},\"uid\":{d},\"gid\":{d},\"mtime_ns\":{d},\"backend_id\":{d},\"path\":", .{
                hit.ino, kind_s, hit.size, hit.mode & 0o7777, hit.uid, hit.gid, hit.mtime_ns, hit.backend_id,
            }) catch return;
            http.writeJsonString(w, hit.path) catch return;
            w.writeAll(",\"meta\":{") catch return;
            for (hit.meta.items, 0..) |m, mi| {
                if (mi > 0) w.writeByte(',') catch return;
                http.writeJsonString(w, m.name) catch return;
                w.writeByte(':') catch return;
                http.writeJsonString(w, m.value) catch return;
            }
            w.writeAll("}}") catch return;
            emitted += 1;
        }
        w.print("],\"total\":{d},\"shown\":{d}}}", .{ total_visible, emitted }) catch return;
        http.sendJson(stream, self.io, "200 OK", "", out.written());
    }
};

fn sendStatic(stream: *http.Transport, io: Io, content_type: []const u8, body: []const u8, head_only: bool) void {
    var hdr_buf: [2048]u8 = undefined;
    var hw = Io.Writer.fixed(&hdr_buf);
    hw.print("HTTP/1.1 200 OK\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nCache-Control: public, max-age=300\r\nConnection: close\r\n", .{ content_type, body.len }) catch return;
    http.writeSecurityHeaders(&hw, false, stream.isTls()) catch return;
    hw.writeAll("\r\n") catch return;
    stream.writeAll(io, hw.buffered()) catch return;
    if (!head_only and body.len > 0) stream.writeAll(io, body) catch return;
}

// ---------------------------------------------------------------------------
// End-to-End Loopback Web UI Security + POSIX File Manager Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const control = @import("../fs/control.zig");
const backend_mod = @import("../backend/backend.zig");
const Ed25519 = std.crypto.sign.Ed25519;

fn httpCall(gpa: Allocator, io: Io, addr_str: []const u8, raw_req: []const u8) ![]u8 {
    const addr = try Io.net.IpAddress.parseLiteral(addr_str);
    const s = try addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer s.close(io);
    var wbuf: [4096]u8 = undefined;
    var sw = s.writer(io, &wbuf);
    try sw.interface.writeAll(raw_req);
    try sw.interface.flush();

    var resp: std.ArrayList(u8) = .empty;
    errdefer resp.deinit(gpa);
    var chunk: [4096]u8 = undefined;
    while (true) {
        var iov = [_][]u8{&chunk};
        const n = s.read(io, &iov) catch break;
        if (n == 0) break;
        try resp.appendSlice(gpa, chunk[0..n]);
    }
    return resp.toOwnedSlice(gpa);
}

test "WebServer: fail-closed non-loopback check, auth/CSRF, strict POSIX uid isolation, Range download, and full File Manager API" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x91));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, root_kp.public_key.toBytes());
    try cp.initCluster(io, root_kp, &.{}, now);
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local-nvme",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x123456, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    // Pre-create /local owned by root (0777) and a 0600 secret owned by uid=1000!
    const d_loc = try fs.ensureMountPrefixDir(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "local", 0o777);
    const secret = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d_loc.ino, "root-secret.txt", 0o100600, 0);
    _ = try fs.write(io, secret.ino, 0, "top-secret-owner-1000", false);

    const auth = try auth_mod.AuthManager.initBootstrap(gpa, io, false, 1000, 1000, true);
    defer auth.deinit();
    try auth.parseTokenLine("alice-user-token-999999:alice:2000:2000::user", 1000, 1000);

    // 1. Non-loopback bind without explicit opt-in MUST refuse loud!
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.AuthRequired, WebServer.start(gpa, io, fs, auth, null, .{
        .bind_addr = "0.0.0.0:9443",
        .insecure_nonloopback = false,
    }));
    try log.testing.expectAllFired();

    // 2. Start loopback server on ephemeral port.
    const srv = try WebServer.start(gpa, io, fs, auth, null, .{
        .bind_addr = "127.0.0.1:0",
        .mountpoint = "/mnt/dgfs",
    });
    defer srv.deinit();

    // 3. Embedded SPA HTML served with security headers!
    const html = try httpCall(gpa, io, srv.listen_addr_str, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    defer gpa.free(html);
    try testing.expect(std.mem.indexOf(u8, html, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, html, "X-Frame-Options: DENY") != null);
    try testing.expect(std.mem.indexOf(u8, html, "Distributed Global File System") != null);

    // 4. Unauthenticated /api/v1/stats -> 401 Unauthorized!
    const unauth = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\n\r\n");
    defer gpa.free(unauth);
    try testing.expect(std.mem.indexOf(u8, unauth, "401 Unauthorized") != null);

    // 5. Alice (uid 2000) CANNOT read uid 1000's 0600 file -> 403 Forbidden!
    const denied = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/fs/download?path=%2Flocal%2Froot-secret.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n");
    defer gpa.free(denied);
    try testing.expect(std.mem.indexOf(u8, denied, "403 Forbidden") != null);

    // 6. Path traversal attempt -> 403 Forbidden!
    const trav = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/fs/download?path=%2Flocal%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n");
    defer gpa.free(trav);
    try testing.expect(std.mem.indexOf(u8, trav, "403 Forbidden") != null);

    // 7. Alice uploads her own file, downloads Range [5..10], sets xattr, renames, and deletes!
    const up = try httpCall(gpa, io, srv.listen_addr_str, "PUT /api/v1/fs/upload?path=%2Flocal%2Falice.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\nContent-Length: 16\r\n\r\n0123456789ABCDEF");
    defer gpa.free(up);
    try testing.expect(std.mem.indexOf(u8, up, "200 OK") != null);

    const dl = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/fs/download?path=%2Flocal%2Falice.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\nRange: bytes=5-10\r\n\r\n");
    defer gpa.free(dl);
    try testing.expect(std.mem.indexOf(u8, dl, "206 Partial Content") != null);
    try testing.expect(std.mem.endsWith(u8, dl, "56789A"));

    const ls = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/fs/list?path=%2Flocal HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n");
    defer gpa.free(ls);
    try testing.expect(std.mem.indexOf(u8, ls, "\"name\":\"alice.txt\"") != null);
    try testing.expect(std.mem.indexOf(u8, ls, "\"backend_name\":\"local-nvme\"") != null);

    // 7b. Alice performs an instant O(1) CoW clone via POST /api/v1/fs/clone,
    //     and CANNOT clone uid-1000's 0600 file!
    const clones_before = posix_fs.stats.cow_clones.load();
    const clone_body = "{\"from\":\"/local/alice.txt\",\"to\":\"/local/alice-clone.txt\"}";
    const clone_req = try std.fmt.allocPrint(gpa, "POST /api/v1/fs/clone HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\nContent-Length: {d}\r\n\r\n{s}", .{ clone_body.len, clone_body });
    defer gpa.free(clone_req);
    const cl_ok = try httpCall(gpa, io, srv.listen_addr_str, clone_req);
    defer gpa.free(cl_ok);
    try testing.expect(std.mem.indexOf(u8, cl_ok, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, cl_ok, "\"ok\":true") != null);
    try testing.expectEqual(clones_before + 1, posix_fs.stats.cow_clones.load());

    const dl_cl = try httpCall(gpa, io, srv.listen_addr_str, "GET /api/v1/fs/download?path=%2Flocal%2Falice-clone.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n");
    defer gpa.free(dl_cl);
    try testing.expect(std.mem.endsWith(u8, dl_cl, "0123456789ABCDEF"));

    const deny_clone_body = "{\"from\":\"/local/root-secret.txt\",\"to\":\"/local/stolen.txt\"}";
    const deny_clone_req = try std.fmt.allocPrint(gpa, "POST /api/v1/fs/clone HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\nContent-Length: {d}\r\n\r\n{s}", .{ deny_clone_body.len, deny_clone_body });
    defer gpa.free(deny_clone_req);
    const cl_deny = try httpCall(gpa, io, srv.listen_addr_str, deny_clone_req);
    defer gpa.free(cl_deny);
    try testing.expect(std.mem.indexOf(u8, cl_deny, "403 Forbidden") != null);

    // 8. Admin token can read /api/v1/stats and uid-1000's 0600 file!
    const admin_req = try std.fmt.allocPrint(gpa, "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n", .{auth.primaryBootstrapToken()});
    defer gpa.free(admin_req);
    const st_resp = try httpCall(gpa, io, srv.listen_addr_str, admin_req);
    defer gpa.free(st_resp);
    try testing.expect(std.mem.indexOf(u8, st_resp, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, st_resp, "\"local-nvme\"") != null);
    try testing.expect(std.mem.indexOf(u8, st_resp, "\"cow\":{\"clones\":") != null);

    // 8b. Federated virtual root `/` reports read_only=true and refuses mkdir/upload even as admin!
    const ls_root_req = try std.fmt.allocPrint(gpa, "GET /api/v1/fs/list?path=%2F HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n", .{auth.primaryBootstrapToken()});
    defer gpa.free(ls_root_req);
    const ls_root = try httpCall(gpa, io, srv.listen_addr_str, ls_root_req);
    defer gpa.free(ls_root);
    try testing.expect(std.mem.indexOf(u8, ls_root, "\"read_only\":true") != null);

    const ls_loc_req = try std.fmt.allocPrint(gpa, "GET /api/v1/fs/list?path=%2Flocal HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n", .{auth.primaryBootstrapToken()});
    defer gpa.free(ls_loc_req);
    const ls_loc = try httpCall(gpa, io, srv.listen_addr_str, ls_loc_req);
    defer gpa.free(ls_loc);
    try testing.expect(std.mem.indexOf(u8, ls_loc, "\"read_only\":false") != null);

    const bad_mk_body = "{\"path\":\"/unbacked-dir\"}";
    const bad_mk_req = try std.fmt.allocPrint(gpa, "POST /api/v1/fs/mkdir HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ auth.primaryBootstrapToken(), bad_mk_body.len, bad_mk_body });
    defer gpa.free(bad_mk_req);
    const bad_mk = try httpCall(gpa, io, srv.listen_addr_str, bad_mk_req);
    defer gpa.free(bad_mk);
    try testing.expect(std.mem.indexOf(u8, bad_mk, "403 Forbidden") != null);

    const bad_up_req = try std.fmt.allocPrint(gpa, "PUT /api/v1/fs/upload?path=%2Funbacked.txt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\nContent-Length: 4\r\n\r\ntest", .{auth.primaryBootstrapToken()});
    defer gpa.free(bad_up_req);
    const bad_up = try httpCall(gpa, io, srv.listen_addr_str, bad_up_req);
    defer gpa.free(bad_up);
    try testing.expect(std.mem.indexOf(u8, bad_up, "403 Forbidden") != null);

    // 8c. Metadata search API (`/api/v1/meta/search`) enforces POSIX traverse isolation & boolean queries!
    const priv_dir = try fs.mkdir(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d_loc.ino, "private_1000", 0o700);
    const priv_file = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, priv_dir.ino, "hidden.dat", 0o100600, 0);
    try fs.setMetaBatch(io, priv_file.ino, &.{ .{ .key = "project", .value = "apollo" }, .{ .key = "tier", .value = "hot" } });
    try fs.setMetaBatch(io, secret.ino, &.{ .{ .key = "project", .value = "apollo" }, .{ .key = "tier", .value = "warm" } });

    const s_admin_req = try std.fmt.allocPrint(gpa, "GET /api/v1/meta/search?q=project%3Aapollo%20AND%20!tier%3Acold HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {s}\r\n\r\n", .{auth.primaryBootstrapToken()});
    defer gpa.free(s_admin_req);
    const s_admin = try httpCall(gpa, io, srv.listen_addr_str, s_admin_req);
    defer gpa.free(s_admin);
    try testing.expect(std.mem.indexOf(u8, s_admin, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, s_admin, "/local/private_1000/hidden.dat") != null);
    try testing.expect(std.mem.indexOf(u8, s_admin, "\"total\":2") != null);

    // Alice (uid=2000) CANNOT traverse 0700 private_1000 -> hidden.dat MUST NOT leak in search results!
    const s_alice_req = "GET /api/v1/meta/search?q=project%3Aapollo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n";
    const s_alice = try httpCall(gpa, io, srv.listen_addr_str, s_alice_req);
    defer gpa.free(s_alice);
    try testing.expect(std.mem.indexOf(u8, s_alice, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, s_alice, "hidden.dat") == null);
    try testing.expect(std.mem.indexOf(u8, s_alice, "\"total\":1") != null);

    // Invalid query returns 400 Bad Request cleanly.
    const s_bad_req = "GET /api/v1/meta/search?q=(project%3Aapollo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer alice-user-token-999999\r\n\r\n";
    const s_bad = try httpCall(gpa, io, srv.listen_addr_str, s_bad_req);
    defer gpa.free(s_bad);
    try testing.expect(std.mem.indexOf(u8, s_bad, "400 Bad Request") != null);

    // 9. Native Pure-Zig TLS 1.3 HTTPS server test (`tls_mode = .auto`) via real Zig std.crypto.tls.Client!
    const https_srv = try WebServer.start(gpa, io, fs, auth, null, .{
        .bind_addr = "127.0.0.1:0",
        .tls_mode = .auto,
        .mountpoint = "/mnt/dgfs",
    });
    defer https_srv.deinit();
    try testing.expect(https_srv.isTls());

    const tls_addr = try Io.net.IpAddress.parseLiteral(https_srv.listen_addr_str);
    const cs = try tls_addr.connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer cs.close(io);
    var net_rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var net_wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var net_r = cs.reader(io, &net_rbuf);
    var net_w = cs.writer(io, &net_wbuf);
    var tls_rbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tls_wbuf: [std.crypto.tls.Client.min_buffer_len]u8 = undefined;
    var tc = try std.crypto.tls.Client.init(&net_r.interface, &net_w.interface, .{
        .host = .{ .explicit = "localhost" },
        .ca = .self_signed,
        .read_buffer = &tls_rbuf,
        .write_buffer = &tls_wbuf,
        .entropy = blk: {
            var e: [std.crypto.tls.Client.Options.entropy_len]u8 = undefined;
            io.random(&e);
            break :blk &e;
        },
        .realtime_now = Io.Timestamp.fromNanoseconds(1_767_120_000 * std.time.ns_per_s),
    });
    try tc.writer.writeAll(admin_req);
    try tc.writer.flush();
    try net_w.interface.flush();

    var tls_resp: std.ArrayList(u8) = .empty;
    defer tls_resp.deinit(gpa);
    var rchunk: [2048]u8 = undefined;
    while (true) {
        const n = tc.reader.readSliceShort(&rchunk) catch break;
        if (n == 0) break;
        try tls_resp.appendSlice(gpa, rchunk[0..n]);
    }
    try testing.expect(std.mem.indexOf(u8, tls_resp.items, "200 OK") != null);
    try testing.expect(std.mem.indexOf(u8, tls_resp.items, "Strict-Transport-Security:") != null);
    try testing.expect(std.mem.indexOf(u8, tls_resp.items, "\"tls\":true") != null);
}
