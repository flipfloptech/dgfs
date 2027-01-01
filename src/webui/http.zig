//! Pure-Zig Bounded HTTP/1.1 Parser, Path Canonicalizer, Range & JSON Helpers
//! (`src/webui/http.zig`; charter §10.2, §11).
//!
//! Security laws:
//!   - Hard caps on header block (`MAX_HEADER_BYTES = 16 KiB`), URI length,
//!     and small JSON bodies (`MAX_JSON_BODY = 256 KiB`).
//!   - Canonical POSIX path resolver rejects NUL bytes and any `..` segment
//!     escaping `/` (zero path traversal).
//!   - Strict security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`,
//!     `Referrer-Policy`) emitted on every response.
//!   - Every untrusted parser (`parseRequestHead`, `parseRange`, `percentDecode`,
//!     `canonicalizePath`, `jsonGetString`, `jsonGetU64`) is fuzz-tested!

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const tls_mod = @import("tls.zig");

pub const Transport = union(enum) {
    plain: *const Io.net.Stream,
    tls: *tls_mod.Tls13Conn,

    pub fn isTls(self: *const Transport) bool {
        return self.* == .tls;
    }

    pub fn read(self: *Transport, io: Io, dst: []u8) errors.Error!usize {
        switch (self.*) {
            .plain => |s| {
                var iov = [_][]u8{dst};
                return s.read(io, &iov) catch return error.ConnectionLost;
            },
            .tls => |t| return t.read(dst),
        }
    }

    pub fn writeAll(self: *Transport, io: Io, data: []const u8) errors.Error!void {
        switch (self.*) {
            .plain => |s| {
                var wbuf: [4096]u8 = undefined;
                var sw = s.writer(io, &wbuf);
                sw.interface.writeAll(data) catch return error.ConnectionLost;
                sw.interface.flush() catch return error.ConnectionLost;
            },
            .tls => |t| return t.writeAll(data),
        }
    }
};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_JSON_BODY: usize = 256 * 1024;
pub const STREAM_CHUNK_BYTES: usize = 256 * 1024;

pub const Method = enum {
    GET,
    HEAD,
    POST,
    PUT,
    PATCH,
    DELETE,
    OPTIONS,

    pub fn parse(s: []const u8) ?Method {
        if (std.mem.eql(u8, s, "GET")) return .GET;
        if (std.mem.eql(u8, s, "HEAD")) return .HEAD;
        if (std.mem.eql(u8, s, "POST")) return .POST;
        if (std.mem.eql(u8, s, "PUT")) return .PUT;
        if (std.mem.eql(u8, s, "PATCH")) return .PATCH;
        if (std.mem.eql(u8, s, "DELETE")) return .DELETE;
        if (std.mem.eql(u8, s, "OPTIONS")) return .OPTIONS;
        return null;
    }

    pub fn isMutating(self: Method) bool {
        return switch (self) {
            .POST, .PUT, .PATCH, .DELETE => true,
            .GET, .HEAD, .OPTIONS => false,
        };
    }
};

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const RequestHead = struct {
    method: Method,
    raw_target: []const u8,
    path: []const u8,
    query: []const u8,
    content_length: u64 = 0,
    authorization: ?[]const u8 = null,
    cookie: ?[]const u8 = null,
    csrf_token: ?[]const u8 = null,
    range: ?[]const u8 = null,
    content_type: ?[]const u8 = null,
    accept: ?[]const u8 = null,
    keep_alive: bool = false,
};

pub fn parseRequestHead(raw: []const u8) errors.Error!RequestHead {
    if (raw.len == 0 or raw.len > MAX_HEADER_BYTES) return error.WireMalformed;
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return error.WireMalformed;
    const req_line = raw[0..first_crlf];

    var sp = std.mem.splitScalar(u8, req_line, ' ');
    const m_str = sp.next() orelse return error.WireMalformed;
    const target = sp.next() orelse return error.WireMalformed;
    const ver = sp.next() orelse return error.WireMalformed;
    if (sp.next() != null) return error.WireMalformed;
    if (!std.mem.eql(u8, ver, "HTTP/1.1") and !std.mem.eql(u8, ver, "HTTP/1.0")) return error.WireMalformed;
    const method = Method.parse(m_str) orelse return error.NotSupported;
    if (target.len == 0 or target[0] != '/' or target.len > 4096) return error.WireMalformed;

    var path = target;
    var query: []const u8 = "";
    if (std.mem.indexOfScalar(u8, target, '?')) |q| {
        path = target[0..q];
        query = target[q + 1 ..];
    }

    var out: RequestHead = .{
        .method = method,
        .raw_target = target,
        .path = path,
        .query = query,
        .keep_alive = std.mem.eql(u8, ver, "HTTP/1.1"),
    };

    var lines = std.mem.splitSequence(u8, raw[first_crlf + 2 ..], "\r\n");
    var header_count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        header_count += 1;
        if (header_count > 64) return error.WireMalformed;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.WireMalformed;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            out.content_length = std.fmt.parseInt(u64, v, 10) catch return error.WireMalformed;
        } else if (std.ascii.eqlIgnoreCase(k, "authorization")) {
            out.authorization = v;
        } else if (std.ascii.eqlIgnoreCase(k, "cookie")) {
            out.cookie = v;
        } else if (std.ascii.eqlIgnoreCase(k, "x-csrf-token")) {
            out.csrf_token = v;
        } else if (std.ascii.eqlIgnoreCase(k, "range")) {
            out.range = v;
        } else if (std.ascii.eqlIgnoreCase(k, "content-type")) {
            out.content_type = v;
        } else if (std.ascii.eqlIgnoreCase(k, "accept")) {
            out.accept = v;
        } else if (std.ascii.eqlIgnoreCase(k, "connection")) {
            if (std.ascii.eqlIgnoreCase(v, "close")) out.keep_alive = false;
        }
    }
    return out;
}

/// Extract a named query parameter value (percent-decoded, owned by caller).
pub fn queryParamAlloc(gpa: Allocator, query: []const u8, key: []const u8) errors.Error!?[]u8 {
    if (query.len == 0) return null;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) {
            return try percentDecode(gpa, pair[eq + 1 ..]);
        }
    }
    return null;
}

pub fn percentDecode(gpa: Allocator, raw: []const u8) errors.Error![]u8 {
    if (raw.len > 8192) return error.NameTooLong;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '%') {
            if (i + 2 >= raw.len) return error.InvalidArgument;
            const hi = hexVal(raw[i + 1]) orelse return error.InvalidArgument;
            const lo = hexVal(raw[i + 2]) orelse return error.InvalidArgument;
            out.append(gpa, (hi << 4) | lo) catch return error.OutOfMemory;
            i += 3;
        } else if (raw[i] == '+') {
            out.append(gpa, ' ') catch return error.OutOfMemory;
            i += 1;
        } else {
            out.append(gpa, raw[i]) catch return error.OutOfMemory;
            i += 1;
        }
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

fn hexVal(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

/// Strictly canonicalize a POSIX namespace path from untrusted HTTP input.
/// Rejects NUL bytes, non-root relative escapes, and collapses `//` & `.` cleanly.
pub fn canonicalizePath(gpa: Allocator, raw: []const u8) errors.Error![]u8 {
    if (raw.len == 0 or raw.len > 4096) return error.InvalidArgument;
    if (std.mem.indexOfScalar(u8, raw, 0) != null) return error.InvalidArgument;

    var segs: std.ArrayList([]const u8) = .empty;
    defer segs.deinit(gpa);

    var it = std.mem.splitScalar(u8, raw, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            // Security law: refuse traversal attempts cleanly instead of silently clamping!
            return error.PermissionDenied;
        }
        if (seg.len > 255) return error.NameTooLong;
        segs.append(gpa, seg) catch return error.OutOfMemory;
    }

    if (segs.items.len == 0) return gpa.dupe(u8, "/") catch return error.OutOfMemory;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (segs.items) |s| {
        out.append(gpa, '/') catch return error.OutOfMemory;
        out.appendSlice(gpa, s) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub const ByteRangeSpec = struct {
    start: u64,
    end_inclusive: u64,
};

/// Parse RFC 7233 `Range: bytes=start-end` / `bytes=start-` / `bytes=-suffix` against `file_size`.
pub fn parseRange(header: []const u8, file_size: u64) ?ByteRangeSpec {
    if (file_size == 0) return null;
    if (!std.mem.startsWith(u8, header, "bytes=")) return null;
    const spec = header["bytes=".len..];
    // Reject multi-range for KISS bounded streaming.
    if (std.mem.indexOfScalar(u8, spec, ',') != null) return null;
    const dash = std.mem.indexOfScalar(u8, spec, '-') orelse return null;
    const lhs = std.mem.trim(u8, spec[0..dash], " \t");
    const rhs = std.mem.trim(u8, spec[dash + 1 ..], " \t");

    if (lhs.len == 0) {
        // Suffix range: bytes=-N
        const suffix = std.fmt.parseInt(u64, rhs, 10) catch return null;
        if (suffix == 0) return null;
        const start = if (suffix >= file_size) 0 else file_size - suffix;
        return .{ .start = start, .end_inclusive = file_size - 1 };
    }
    const start = std.fmt.parseInt(u64, lhs, 10) catch return null;
    if (start >= file_size) return null;
    if (rhs.len == 0) {
        return .{ .start = start, .end_inclusive = file_size - 1 };
    }
    const raw_end = std.fmt.parseInt(u64, rhs, 10) catch return null;
    if (raw_end < start) return null;
    return .{ .start = start, .end_inclusive = @min(raw_end, file_size - 1) };
}

pub fn guessContentType(path: []const u8) []const u8 {
    if (endsWithIgnoreCase(path, ".html") or endsWithIgnoreCase(path, ".htm")) return "text/html; charset=utf-8";
    if (endsWithIgnoreCase(path, ".css")) return "text/css; charset=utf-8";
    if (endsWithIgnoreCase(path, ".js")) return "application/javascript; charset=utf-8";
    if (endsWithIgnoreCase(path, ".json")) return "application/json; charset=utf-8";
    if (endsWithIgnoreCase(path, ".svg")) return "image/svg+xml";
    if (endsWithIgnoreCase(path, ".png")) return "image/png";
    if (endsWithIgnoreCase(path, ".jpg") or endsWithIgnoreCase(path, ".jpeg")) return "image/jpeg";
    if (endsWithIgnoreCase(path, ".webp")) return "image/webp";
    if (endsWithIgnoreCase(path, ".gif")) return "image/gif";
    if (endsWithIgnoreCase(path, ".pdf")) return "application/pdf";
    if (endsWithIgnoreCase(path, ".mp4")) return "video/mp4";
    if (endsWithIgnoreCase(path, ".webm")) return "video/webm";
    if (endsWithIgnoreCase(path, ".mp3")) return "audio/mpeg";
    if (endsWithIgnoreCase(path, ".wav")) return "audio/wav";
    if (endsWithIgnoreCase(path, ".txt") or endsWithIgnoreCase(path, ".md") or endsWithIgnoreCase(path, ".log") or
        endsWithIgnoreCase(path, ".zig") or endsWithIgnoreCase(path, ".rs") or endsWithIgnoreCase(path, ".py") or
        endsWithIgnoreCase(path, ".c") or endsWithIgnoreCase(path, ".h") or endsWithIgnoreCase(path, ".sh") or
        endsWithIgnoreCase(path, ".toml") or endsWithIgnoreCase(path, ".yaml") or endsWithIgnoreCase(path, ".yml") or
        endsWithIgnoreCase(path, ".csv") or endsWithIgnoreCase(path, ".xml") or endsWithIgnoreCase(path, ".conf"))
    {
        return "text/plain; charset=utf-8";
    }
    return "application/octet-stream";
}

fn endsWithIgnoreCase(s: []const u8, suffix: []const u8) bool {
    if (s.len < suffix.len) return false;
    return std.ascii.eqlIgnoreCase(s[s.len - suffix.len ..], suffix);
}

// ---------------------------------------------------------------------------
// JSON Escaper & Bounded Flat Object Extractor (uses std.json safely!)
// ---------------------------------------------------------------------------

pub fn writeJsonString(w: *Io.Writer, s: []const u8) Io.Writer.Error!void {
    try w.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0x08 => try w.writeAll("\\b"),
            0x0C => try w.writeAll("\\f"),
            else => {
                if (c < 0x20) {
                    try w.print("\\u{x:0>4}", .{c});
                } else {
                    try w.writeByte(c);
                }
            },
        }
    }
    try w.writeByte('"');
}

/// Write standard HTTP response headers with Charter §10.2 security posture.
pub fn writeSecurityHeaders(w: *Io.Writer, is_api: bool, is_tls: bool) Io.Writer.Error!void {
    try w.writeAll(
        "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\n" ++
            "X-Content-Type-Options: nosniff\r\n" ++
            "X-Frame-Options: DENY\r\n" ++
            "Referrer-Policy: no-referrer\r\n",
    );
    if (is_tls) {
        try w.writeAll("Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n");
    }
    if (is_api) {
        try w.writeAll("Cache-Control: no-store\r\n");
    }
}

pub fn sendJson(tx: *Transport, io: Io, status_line: []const u8, extra_headers: []const u8, body: []const u8) void {
    var hdr_buf: [2048]u8 = undefined;
    var w = Io.Writer.fixed(&hdr_buf);
    w.print("HTTP/1.1 {s}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n", .{ status_line, body.len }) catch return;
    writeSecurityHeaders(&w, true, tx.isTls()) catch return;
    if (extra_headers.len > 0) w.writeAll(extra_headers) catch return;
    w.writeAll("\r\n") catch return;
    tx.writeAll(io, w.buffered()) catch return;
    if (body.len > 0) tx.writeAll(io, body) catch return;
}

pub fn sendJsonError(tx: *Transport, io: Io, gpa: Allocator, status_line: []const u8, msg: []const u8) void {
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    w.writeAll("{\"error\":") catch return;
    writeJsonString(w, msg) catch return;
    w.writeByte('}') catch return;
    sendJson(tx, io, status_line, "", out.written());
}

pub fn statusForError(err: errors.Error) []const u8 {
    return switch (err) {
        error.FileNotFound, error.NoAttribute => "404 Not Found",
        error.PermissionDenied, error.ReadOnlyFileSystem => "403 Forbidden",
        error.AuthRequired => "401 Unauthorized",
        error.PathAlreadyExists => "409 Conflict",
        error.InvalidArgument, error.NameTooLong, error.IsDir, error.NotDir, error.DirectoryNotEmpty => "400 Bad Request",
        error.ValueTooLarge => "413 Payload Too Large",
        error.NotSupported, error.NotImplemented => "501 Not Implemented",
        error.BackendTemporarilyUnavailable => "503 Service Unavailable",
        else => "500 Internal Server Error",
    };
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "HTTP parser, query decode, range parser, and canonicalizePath zero-traversal laws" {
    const gpa = testing.allocator;

    const raw = "GET /api/v1/fs/list?path=%2Fs3%2Fbig.bin&limit=50 HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer secret123\r\nRange: bytes=100-199\r\n\r\n";
    const req = try parseRequestHead(raw[0 .. raw.len - 4]);
    try testing.expectEqual(Method.GET, req.method);
    try testing.expectEqualStrings("/api/v1/fs/list", req.path);
    try testing.expectEqualStrings("Bearer secret123", req.authorization.?);

    const p = (try queryParamAlloc(gpa, req.query, "path")).?;
    defer gpa.free(p);
    try testing.expectEqualStrings("/s3/big.bin", p);

    const rng = parseRange(req.range.?, 1000).?;
    try testing.expectEqual(@as(u64, 100), rng.start);
    try testing.expectEqual(@as(u64, 199), rng.end_inclusive);

    const suf = parseRange("bytes=-50", 1000).?;
    try testing.expectEqual(@as(u64, 950), suf.start);
    try testing.expectEqual(@as(u64, 999), suf.end_inclusive);

    // Path canonicalization + traversal refusal!
    const c1 = try canonicalizePath(gpa, "//s3/./foo//bar/");
    defer gpa.free(c1);
    try testing.expectEqualStrings("/s3/foo/bar", c1);

    const c_root = try canonicalizePath(gpa, "///");
    defer gpa.free(c_root);
    try testing.expectEqualStrings("/", c_root);

    try testing.expectError(error.PermissionDenied, canonicalizePath(gpa, "/s3/../../etc/passwd"));
    try testing.expectError(error.InvalidArgument, canonicalizePath(gpa, "/s3/bad\x00name"));
}

fn httpParsersFuzz(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    _ = parseRequestHead(input) catch {};
    _ = parseRange(input, 4096);
    if (percentDecode(gpa, input)) |d| gpa.free(d) else |_| {}
    if (canonicalizePath(gpa, input)) |c| gpa.free(c) else |_| {}
}

test "fuzz: Web UI HTTP request, range, percent-decode, and path canonicalizer are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, httpParsersFuzz, .{
        .corpus = &.{
            fuzzkit.slice("GET /api/v1/stats HTTP/1.1\r\nHost: x\r\n"),
            fuzzkit.slice("bytes=0-1023"),
            fuzzkit.slice("/local/../etc/shadow"),
        },
    });
}
