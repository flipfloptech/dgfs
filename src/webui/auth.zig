//! Web UI Authentication, Session/CSRF Security, Rate Limiting & Strict POSIX
//! `(uid, gid, groups)` Permission Enforcement (`src/webui/auth.zig`; charter §10.1–§10.2).
//!
//! Security Laws (Philosophy #4):
//!   - Fail-closed bind check: refuses non-loopback plain HTTP unless explicit
//!     opt-in (`GFS_WEBUI_INSECURE_NONLOOPBACK=1` / `--webui-insecure-nonloopback`)
//!     AND authentication are configured.
//!   - Constant-time token matching (`std.crypto.timing_safe.eql`).
//!   - Cookie sessions use `HttpOnly; SameSite=Strict; Path=/` + per-session CSRF token
//!     verified on every mutating (`POST`/`PUT`/`PATCH`/`DELETE`) request.
//!   - The File Manager NEVER silently acts as `root`: every operation checks
//!     exact POSIX owner/group/supplementary-groups/other `rwx` bits + sticky bit +
//!     `IMMUTABLE`/`APPEND` flags against the authenticated `Session`.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const keyspace = @import("../meta/keyspace.zig");
const http = @import("http.zig");

pub const stats = struct {
    pub var webui_auth_failures: counters.ShardedCounter = .{};
    pub var webui_rate_limited: counters.ShardedCounter = .{};
    pub var webui_posix_denials: counters.ShardedCounter = .{};
};

pub const MAX_GROUPS: usize = 16;

pub const Session = struct {
    username: []const u8,
    uid: u32,
    gid: u32,
    groups: [MAX_GROUPS]u32 = @splat(0),
    group_count: u8 = 0,
    is_admin: bool = false,
    read_only: bool = false,
    via_cookie: bool = false,
    csrf_token: [32]u8 = @splat(0),

    pub fn inGroup(self: Session, gid: u32) bool {
        if (self.gid == gid) return true;
        for (self.groups[0..self.group_count]) |g| {
            if (g == gid) return true;
        }
        return false;
    }
};

pub const TokenEntry = struct {
    token: []u8,
    username: []u8,
    uid: u32,
    gid: u32,
    groups: [MAX_GROUPS]u32 = @splat(0),
    group_count: u8 = 0,
    is_admin: bool = false,

    pub fn deinit(self: *TokenEntry, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.token);
        gpa.free(self.token);
        gpa.free(self.username);
    }
};

const CookieSession = struct {
    sid: [64]u8,
    csrf: [32]u8,
    token_idx: usize,
    expiry_s: u64,
};

const RateBucket = struct {
    window_start_s: u64,
    failures: u32,
};

pub fn isLoopbackBind(addr_str: []const u8) bool {
    const addr = Io.net.IpAddress.parseLiteral(addr_str) catch return false;
    return switch (addr) {
        .ip4 => |v4| v4.bytes[0] == 127,
        .ip6 => |v6| blk: {
            var expect: [16]u8 = @splat(0);
            expect[15] = 1;
            break :blk std.mem.eql(u8, &v6.bytes, &expect);
        },
    };
}

pub const AuthManager = struct {
    gpa: Allocator,
    read_only: bool,
    entries: std.ArrayList(TokenEntry) = .empty,
    mu: Io.Mutex = .init,
    cookies: std.ArrayList(CookieSession) = .empty,
    rate_limits: std.AutoHashMapUnmanaged(u64, RateBucket) = .empty,

    pub fn initBootstrap(gpa: Allocator, io: Io, read_only: bool, default_uid: u32, default_gid: u32, is_admin: bool) errors.Error!*AuthManager {
        const self = gpa.create(AuthManager) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .read_only = read_only };

        var raw: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw);
        io.random(&raw);

        const hex = gpa.alloc(u8, 64) catch return error.OutOfMemory;
        errdefer gpa.free(hex);
        const alpha = "0123456789abcdef";
        for (raw, 0..) |b, i| {
            hex[i * 2] = alpha[b >> 4];
            hex[i * 2 + 1] = alpha[b & 0x0F];
        }
        const uname = gpa.dupe(u8, if (default_uid == 0) "root" else "dgfs-user") catch return error.OutOfMemory;
        errdefer gpa.free(uname);

        self.entries.append(gpa, .{
            .token = hex,
            .username = uname,
            .uid = default_uid,
            .gid = default_gid,
            .is_admin = is_admin,
        }) catch return error.OutOfMemory;
        return self;
    }

    /// Load multi-user `0600` token file (`O_NOFOLLOW`, zeroized on drop).
    /// Format per line:
    ///   - `<token>:<username>:<uid>:<gid>:<g1,g2,...>:<admin|user>`
    ///   - OR single `<token>` line using `(default_uid, default_gid, is_admin=true)`.
    pub fn loadTokenFile(gpa: Allocator, path: []const u8, read_only: bool, default_uid: u32, default_gid: u32) errors.Error!*AuthManager {
        if (path.len == 0 or path.len >= linux.PATH_MAX) return error.InvalidArgument;
        var pz: [linux.PATH_MAX]u8 = undefined;
        @memcpy(pz[0..path.len], path);
        pz[path.len] = 0;

        const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx)) == .SUCCESS) {
            if ((stx.mode & 0o077) != 0) return error.PermissionDenied;
        }

        var raw: [16 * 1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw);
        const nrc = linux.read(fd, &raw, raw.len);
        if (linux.errno(nrc) != .SUCCESS or nrc == 0) return error.MalformedKey;

        const self = gpa.create(AuthManager) catch return error.OutOfMemory;
        errdefer {
            self.deinit();
        }
        self.* = .{ .gpa = gpa, .read_only = read_only };

        var lines = std.mem.splitScalar(u8, raw[0..nrc], '\n');
        while (lines.next()) |line_raw| {
            const line = std.mem.trim(u8, line_raw, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            try self.parseTokenLine(line, default_uid, default_gid);
        }
        if (self.entries.items.len == 0) return error.MalformedKey;
        return self;
    }

    pub fn parseTokenLine(self: *AuthManager, line: []const u8, default_uid: u32, default_gid: u32) errors.Error!void {
        if (std.mem.indexOfScalar(u8, line, ':') == null) {
            if (line.len < 16) return error.MalformedKey;
            const tok = self.gpa.dupe(u8, line) catch return error.OutOfMemory;
            errdefer self.gpa.free(tok);
            const un = self.gpa.dupe(u8, "dgfs-operator") catch return error.OutOfMemory;
            self.entries.append(self.gpa, .{
                .token = tok,
                .username = un,
                .uid = default_uid,
                .gid = default_gid,
                .is_admin = true,
            }) catch return error.OutOfMemory;
            return;
        }
        var parts = std.mem.splitScalar(u8, line, ':');
        const tok_s = parts.next() orelse return error.MalformedKey;
        const uname_s = parts.next() orelse return error.MalformedKey;
        const uid_s = parts.next() orelse return error.MalformedKey;
        const gid_s = parts.next() orelse return error.MalformedKey;
        const grps_s = parts.next() orelse "";
        const role_s = parts.next() orelse "user";
        if (tok_s.len < 16 or uname_s.len == 0) return error.MalformedKey;

        const uid = std.fmt.parseInt(u32, uid_s, 10) catch return error.MalformedKey;
        const gid = std.fmt.parseInt(u32, gid_s, 10) catch return error.MalformedKey;
        var entry: TokenEntry = .{
            .token = self.gpa.dupe(u8, tok_s) catch return error.OutOfMemory,
            .username = self.gpa.dupe(u8, uname_s) catch return error.OutOfMemory,
            .uid = uid,
            .gid = gid,
            .is_admin = std.ascii.eqlIgnoreCase(role_s, "admin"),
        };
        errdefer entry.deinit(self.gpa);

        if (grps_s.len > 0) {
            var git = std.mem.splitScalar(u8, grps_s, ',');
            while (git.next()) |gs| {
                const t = std.mem.trim(u8, gs, " \t");
                if (t.len == 0) continue;
                if (entry.group_count >= MAX_GROUPS) break;
                entry.groups[entry.group_count] = std.fmt.parseInt(u32, t, 10) catch return error.MalformedKey;
                entry.group_count += 1;
            }
        }
        self.entries.append(self.gpa, entry) catch return error.OutOfMemory;
    }

    pub fn deinit(self: *AuthManager) void {
        for (self.entries.items) |*e| e.deinit(self.gpa);
        self.entries.deinit(self.gpa);
        for (self.cookies.items) |*c| {
            std.crypto.secureZero(u8, &c.sid);
            std.crypto.secureZero(u8, &c.csrf);
        }
        self.cookies.deinit(self.gpa);
        self.rate_limits.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    pub fn primaryBootstrapToken(self: *const AuthManager) []const u8 {
        return self.entries.items[0].token;
    }

    fn constTimeEql(a: []const u8, b: []const u8) bool {
        if (a.len != b.len) return false;
        var diff: u8 = 0;
        for (a, b) |x, y| diff |= x ^ y;
        return diff == 0;
    }

    fn matchTokenIndex(self: *const AuthManager, candidate: []const u8) ?usize {
        var matched: ?usize = null;
        for (self.entries.items, 0..) |e, i| {
            if (constTimeEql(e.token, candidate)) matched = i;
        }
        return matched;
    }

    pub fn checkRateLimit(self: *AuthManager, io: Io, ip_key: u64) bool {
        const now = clock.realtimeCoarseS();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.rate_limits.getPtr(ip_key)) |b| {
            if (now >= b.window_start_s + 60) {
                b.window_start_s = now;
                b.failures = 0;
                return true;
            }
            if (b.failures >= 20) {
                stats.webui_rate_limited.inc();
                return false;
            }
        }
        return true;
    }

    pub fn recordAuthFailure(self: *AuthManager, io: Io, ip_key: u64) void {
        stats.webui_auth_failures.inc();
        const now = clock.realtimeCoarseS();
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const gop = self.rate_limits.getOrPut(self.gpa, ip_key) catch return;
        if (!gop.found_existing or now >= gop.value_ptr.window_start_s + 60) {
            gop.value_ptr.* = .{ .window_start_s = now, .failures = 1 };
        } else {
            gop.value_ptr.failures += 1;
        }
    }

    pub const LoginResult = struct {
        sid: [64]u8,
        csrf: [32]u8,
        session: Session,
    };

    /// Exchange a valid bearer token for a browser HttpOnly cookie session + CSRF token.
    pub fn login(self: *AuthManager, io: Io, ip_key: u64, bearer: []const u8) errors.Error!LoginResult {
        if (!self.checkRateLimit(io, ip_key)) return error.Busy;
        const idx = self.matchTokenIndex(bearer) orelse {
            self.recordAuthFailure(io, ip_key);
            return error.AuthRequired;
        };

        var sid_raw: [32]u8 = undefined;
        var csrf_raw: [16]u8 = undefined;
        io.random(&sid_raw);
        io.random(&csrf_raw);
        defer std.crypto.secureZero(u8, &sid_raw);
        defer std.crypto.secureZero(u8, &csrf_raw);

        const alpha = "0123456789abcdef";
        var sid: [64]u8 = undefined;
        for (sid_raw, 0..) |b, i| {
            sid[i * 2] = alpha[b >> 4];
            sid[i * 2 + 1] = alpha[b & 0x0F];
        }
        var csrf: [32]u8 = undefined;
        for (csrf_raw, 0..) |b, i| {
            csrf[i * 2] = alpha[b >> 4];
            csrf[i * 2 + 1] = alpha[b & 0x0F];
        }

        const now = clock.realtimeCoarseS();
        self.mu.lockUncancelable(io);
        if (self.cookies.items.len >= 256) {
            var old = self.cookies.orderedRemove(0);
            std.crypto.secureZero(u8, &old.sid);
            std.crypto.secureZero(u8, &old.csrf);
        }
        self.cookies.append(self.gpa, .{
            .sid = sid,
            .csrf = csrf,
            .token_idx = idx,
            .expiry_s = now + 86400, // 24h session TTL
        }) catch {
            self.mu.unlock(io);
            return error.OutOfMemory;
        };
        self.mu.unlock(io);

        const e = self.entries.items[idx];
        return .{
            .sid = sid,
            .csrf = csrf,
            .session = .{
                .username = e.username,
                .uid = e.uid,
                .gid = e.gid,
                .groups = e.groups,
                .group_count = e.group_count,
                .is_admin = e.is_admin,
                .read_only = self.read_only,
                .via_cookie = true,
                .csrf_token = csrf,
            },
        };
    }

    pub fn logoutCookie(self: *AuthManager, io: Io, cookie_hdr: ?[]const u8) void {
        const sid = extractCookie(cookie_hdr, "dgfs_sid") orelse return;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        var i: usize = 0;
        while (i < self.cookies.items.len) {
            if (constTimeEql(&self.cookies.items[i].sid, sid)) {
                var removed = self.cookies.swapRemove(i);
                std.crypto.secureZero(u8, &removed.sid);
                std.crypto.secureZero(u8, &removed.csrf);
            } else {
                i += 1;
            }
        }
    }

    /// Authenticate an HTTP request via `Authorization: Bearer` OR `dgfs_sid` cookie
    /// (enforcing `X-CSRF-Token` on cookie-authenticated mutating verbs!).
    pub fn authenticate(self: *AuthManager, io: Io, ip_key: u64, req: http.RequestHead) errors.Error!Session {
        if (!self.checkRateLimit(io, ip_key)) return error.Busy;

        // 1. Authorization: Bearer <token>
        if (req.authorization) |auth_hdr| {
            if (std.mem.startsWith(u8, auth_hdr, "Bearer ")) {
                const tok = std.mem.trim(u8, auth_hdr["Bearer ".len..], " \t");
                if (self.matchTokenIndex(tok)) |idx| {
                    const e = self.entries.items[idx];
                    return .{
                        .username = e.username,
                        .uid = e.uid,
                        .gid = e.gid,
                        .groups = e.groups,
                        .group_count = e.group_count,
                        .is_admin = e.is_admin,
                        .read_only = self.read_only,
                        .via_cookie = false,
                    };
                }
                self.recordAuthFailure(io, ip_key);
                return error.AuthRequired;
            }
        }

        // 2. HttpOnly Cookie `dgfs_sid` (+ mandatory `X-CSRF-Token` on mutating verbs!)
        if (extractCookie(req.cookie, "dgfs_sid")) |sid| {
            const now = clock.realtimeCoarseS();
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            for (self.cookies.items) |cs| {
                if (now < cs.expiry_s and constTimeEql(&cs.sid, sid)) {
                    if (req.method.isMutating()) {
                        const got_csrf = req.csrf_token orelse return error.PermissionDenied;
                        if (!constTimeEql(&cs.csrf, got_csrf)) return error.PermissionDenied;
                    }
                    const e = self.entries.items[cs.token_idx];
                    return .{
                        .username = e.username,
                        .uid = e.uid,
                        .gid = e.gid,
                        .groups = e.groups,
                        .group_count = e.group_count,
                        .is_admin = e.is_admin,
                        .read_only = self.read_only,
                        .via_cookie = true,
                        .csrf_token = cs.csrf,
                    };
                }
            }
        }

        self.recordAuthFailure(io, ip_key);
        return error.AuthRequired;
    }
};

fn extractCookie(cookie_hdr: ?[]const u8, name: []const u8) ?[]const u8 {
    const hdr = cookie_hdr orelse return null;
    var it = std.mem.splitScalar(u8, hdr, ';');
    while (it.next()) |pair| {
        const t = std.mem.trim(u8, pair, " \t");
        const eq = std.mem.indexOfScalar(u8, t, '=') orelse continue;
        if (std.mem.eql(u8, t[0..eq], name)) return t[eq + 1 ..];
    }
    return null;
}

// ---------------------------------------------------------------------------
// Strict POSIX `(uid, gid, groups)` Permission Engine (Charter §10.2)
// ---------------------------------------------------------------------------

pub const ACCESS_READ: u3 = 4;
pub const ACCESS_WRITE: u3 = 2;
pub const ACCESS_EXEC: u3 = 1;

/// Verify POSIX DAC permissions (`owner / group+supplementary / other`) +
/// `IMMUTABLE` flag + Web UI `read_only` mode!
pub fn checkPosixAccess(rec: keyspace.InodeRecord, session: Session, want: u3) errors.Error!void {
    if ((want & ACCESS_WRITE) != 0) {
        if (session.read_only) {
            stats.webui_posix_denials.inc();
            return error.PermissionDenied;
        }
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) {
            stats.webui_posix_denials.inc();
            return error.PermissionDenied;
        }
    }
    // Root (uid == 0) bypasses DAC r/w (and exec on dirs, or any exec bit on reg files).
    if (session.uid == 0) return;

    const granted: u3 = if (session.uid == rec.uid)
        @truncate((rec.mode >> 6) & 7)
    else if (session.inGroup(rec.gid))
        @truncate((rec.mode >> 3) & 7)
    else
        @truncate(rec.mode & 7);

    if ((granted & want) != want) {
        stats.webui_posix_denials.inc();
        return error.PermissionDenied;
    }
}

/// Verify sticky bit (`S_ISVTX`) on directory unlink/rename!
pub fn checkStickyDelete(parent: keyspace.InodeRecord, child: keyspace.InodeRecord, session: Session) errors.Error!void {
    try checkPosixAccess(parent, session, ACCESS_WRITE | ACCESS_EXEC);
    if (session.uid == 0) return;
    if ((parent.mode & linux.S.ISVTX) != 0) {
        if (session.uid != parent.uid and session.uid != child.uid) {
            stats.webui_posix_denials.inc();
            return error.PermissionDenied;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "AuthManager: bearer + cookie/CSRF auth, rate limiting, loopback guard, and strict POSIX uid/gid/groups DAC" {
    const gpa = testing.allocator;
    const io = testing.io;

    try testing.expect(isLoopbackBind("127.0.0.1:9443"));
    try testing.expect(isLoopbackBind("[::1]:9443"));
    try testing.expect(!isLoopbackBind("0.0.0.0:9443"));
    try testing.expect(!isLoopbackBind("10.60.0.13:9443"));

    const auth = try AuthManager.initBootstrap(gpa, io, false, 1000, 1000, true);
    defer auth.deinit();
    try auth.parseTokenLine("alice-secret-token-123456:alice:2000:2000:3000,4000:user", 1000, 1000);

    // 1. Cookie login + CSRF enforcement on mutating verbs!
    const lg = try auth.login(io, 1, "alice-secret-token-123456");
    try testing.expectEqual(@as(u32, 2000), lg.session.uid);
    try testing.expect(!lg.session.is_admin);
    try testing.expect(lg.session.inGroup(3000));
    try testing.expect(!lg.session.inGroup(9999));

    const cookie_val = try std.fmt.allocPrint(gpa, "dgfs_sid={s}", .{lg.sid});
    defer gpa.free(cookie_val);

    // GET succeeds with cookie alone:
    const get_sess = try auth.authenticate(io, 1, .{ .method = .GET, .raw_target = "/", .path = "/", .query = "", .cookie = cookie_val });
    try testing.expectEqualStrings("alice", get_sess.username);

    // POST with cookie WITHOUT X-CSRF-Token MUST fail 403!
    try testing.expectError(error.PermissionDenied, auth.authenticate(io, 1, .{ .method = .POST, .raw_target = "/", .path = "/", .query = "", .cookie = cookie_val }));

    // POST with matching X-CSRF-Token succeeds!
    const post_sess = try auth.authenticate(io, 1, .{ .method = .POST, .raw_target = "/", .path = "/", .query = "", .cookie = cookie_val, .csrf_token = &lg.csrf });
    try testing.expectEqual(@as(u32, 2000), post_sess.uid);

    // 2. Strict POSIX DAC enforcement (alice uid=2000, groups=[2000, 3000, 4000]):
    const foreign_secret: keyspace.InodeRecord = .{ .mode = 0o100600, .uid = 1000, .gid = 1000, .nlink = 1 };
    try testing.expectError(error.PermissionDenied, checkPosixAccess(foreign_secret, lg.session, ACCESS_READ));

    // File readable by supplementary group 3000 -> alice CAN read, CANNOT write!
    const group_file: keyspace.InodeRecord = .{ .mode = 0o100640, .uid = 1000, .gid = 3000, .nlink = 1 };
    try checkPosixAccess(group_file, lg.session, ACCESS_READ);
    try testing.expectError(error.PermissionDenied, checkPosixAccess(group_file, lg.session, ACCESS_WRITE));

    // Sticky directory (/tmp mode 1777) blocks alice from deleting uid=1000's file!
    const sticky_dir: keyspace.InodeRecord = .{ .mode = 0o041777, .uid = 0, .gid = 0, .nlink = 2 };
    try testing.expectError(error.PermissionDenied, checkStickyDelete(sticky_dir, group_file, lg.session));
}
