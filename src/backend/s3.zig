//! Pure-Zig Native S3 / RustFS Object Storage Backend (`src/backend/s3.zig`;
//! charter §7.2–§7.3, decision 0003).
//!
//! Zero external HTTP/TLS/SDK dependencies — pure Zig HTTP/1.1 + AWS Signature V4
//! (`SHA256` + `HMAC-SHA256`) over `std.Io.net.Stream`. Compatible with **RustFS**,
//! MinIO, Garage, Ceph RGW, and AWS S3 (path-style URLs:
//! `http://<host>:<port>/<bucket>`).
//!
//! Security laws (Philosophy #4):
//!   - Credentials loaded from `0600` file opened with `O_NOFOLLOW` and zeroized
//!     in memory on `deinit` (`std.crypto.secureZero`).
//!   - HTTP response & S3 XML parsers are bounded and fuzz-tested (`fuzzkit.fuzz`).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const backend_mod = @import("backend.zig");
const errors = @import("../core/errors.zig");
const harden = @import("../core/harden.zig");
const clock = @import("../core/clock.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

const MAX_RESPONSE_BODY: usize = 32 * 1024 * 1024; // 32 MiB safety cap

pub const S3Endpoint = struct {
    host: []const u8,
    port: u16,
    bucket: []const u8,
    region: []const u8 = "us-east-1",
};

/// Parse path-style S3 target URL: `http://<host>:<port>/<bucket>` (or `http://<host>/<bucket>`).
pub fn parseEndpoint(url: []const u8) errors.Error!S3Endpoint {
    const rest = if (std.mem.startsWith(u8, url, "http://"))
        url["http://".len..]
    else if (std.mem.startsWith(u8, url, "https://"))
        url["https://".len..]
    else
        return error.InvalidArgument;

    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return error.InvalidArgument;
    const host_port = rest[0..slash];
    const bucket = std.mem.trim(u8, rest[slash + 1 ..], "/");
    if (host_port.len == 0 or bucket.len == 0) return error.InvalidArgument;

    var host = host_port;
    var port: u16 = if (std.mem.startsWith(u8, url, "https://")) 443 else 80;
    if (std.mem.lastIndexOfScalar(u8, host_port, ':')) |colon| {
        host = host_port[0..colon];
        port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return error.InvalidArgument;
    }
    if (host.len == 0) return error.InvalidArgument;
    return .{ .host = host, .port = port, .bucket = bucket };
}

pub const Credentials = struct {
    access_key: []u8,
    secret_key: []u8,

    pub fn loadFile(gpa: Allocator, path: []const u8) errors.Error!Credentials {
        if (path.len == 0 or path.len >= linux.PATH_MAX) return error.InvalidArgument;
        var pz: [linux.PATH_MAX]u8 = undefined;
        @memcpy(pz[0..path.len], path);
        pz[path.len] = 0;

        // Security: O_NOFOLLOW prevents symlink substitution; refuse world/group-readable files!
        const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx)) == .SUCCESS) {
            if ((stx.mode & 0o077) != 0) return error.PermissionDenied;
        }

        var raw: [512]u8 = undefined;
        const nrc = linux.read(fd, &raw, raw.len);
        defer std.crypto.secureZero(u8, &raw);
        if (linux.errno(nrc) != .SUCCESS or nrc == 0) return error.InputOutput;
        const trimmed = std.mem.trim(u8, raw[0..nrc], " \t\r\n");
        const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse return error.MalformedKey;
        const ak = gpa.dupe(u8, trimmed[0..colon]) catch return error.OutOfMemory;
        errdefer gpa.free(ak);
        const sk = gpa.dupe(u8, trimmed[colon + 1 ..]) catch return error.OutOfMemory;
        return .{ .access_key = ak, .secret_key = sk };
    }

    pub fn fromLiteral(gpa: Allocator, access_key: []const u8, secret_key: []const u8) errors.Error!Credentials {
        const ak = gpa.dupe(u8, access_key) catch return error.OutOfMemory;
        errdefer gpa.free(ak);
        const sk = gpa.dupe(u8, secret_key) catch return error.OutOfMemory;
        return .{ .access_key = ak, .secret_key = sk };
    }

    pub fn deinit(self: *Credentials, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.access_key);
        std.crypto.secureZero(u8, self.secret_key);
        gpa.free(self.access_key);
        gpa.free(self.secret_key);
    }
};

// ---------------------------------------------------------------------------
// AWS Signature V4 (pure Zig SHA256 + HMAC-SHA256)
// ---------------------------------------------------------------------------

fn hexLower(bytes: []const u8, out: []u8) []const u8 {
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0F];
    }
    return out[0 .. bytes.len * 2];
}

pub const AmzDate = struct {
    date_stamp: [8]u8, // YYYYMMDD
    amz_date: [16]u8, // YYYYMMDDTHHMMSSZ
};

/// Convert UNIX seconds to UTC `YYYYMMDD` and `YYYYMMDDTHHMMSSZ` (Howard Hinnant civil algorithm).
pub fn formatAmzDate(unix_sec: u64) AmzDate {
    const secs_per_day: u64 = 86400;
    const z: i64 = @as(i64, @intCast(unix_sec / secs_per_day)) + 719468;
    const era: i64 = @divFloor(if (z >= 0) z else z - 146096, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const d: u64 = doy - (153 * mp + 2) / 5 + 1;
    const m: u64 = if (mp < 10) mp + 3 else mp - 9;
    const year: u64 = @intCast(y + @as(i64, if (m <= 2) 1 else 0));

    const rem = unix_sec % secs_per_day;
    const hour = rem / 3600;
    const min = (rem % 3600) / 60;
    const sec = rem % 60;

    var out: AmzDate = undefined;
    _ = std.fmt.bufPrint(&out.date_stamp, "{d:0>4}{d:0>2}{d:0>2}", .{ year, m, d }) catch unreachable;
    _ = std.fmt.bufPrint(&out.amz_date, "{s}T{d:0>2}{d:0>2}{d:0>2}Z", .{ out.date_stamp, hour, min, sec }) catch unreachable;
    return out;
}

pub const HeaderKV = struct {
    name: []const u8, // MUST be lowercase for SigV4 canonical headers
    value: []const u8,
};

pub fn sigV4AuthHeader(
    gpa: Allocator,
    method: []const u8,
    canonical_uri: []const u8,
    canonical_query: []const u8,
    host_header: []const u8,
    payload_sha256_hex: []const u8,
    extra_headers: []const HeaderKV,
    amz_date: AmzDate,
    region: []const u8,
    creds: Credentials,
) Allocator.Error![]u8 {
    // Combine base + extra headers and sort strictly alphabetically for AWS SigV4.
    var all_hdrs: std.ArrayList(HeaderKV) = .empty;
    defer all_hdrs.deinit(gpa);
    try all_hdrs.append(gpa, .{ .name = "host", .value = host_header });
    try all_hdrs.append(gpa, .{ .name = "x-amz-content-sha256", .value = payload_sha256_hex });
    try all_hdrs.append(gpa, .{ .name = "x-amz-date", .value = &amz_date.amz_date });
    for (extra_headers) |eh| try all_hdrs.append(gpa, eh);

    std.mem.sort(HeaderKV, all_hdrs.items, {}, struct {
        fn lessThan(_: void, a: HeaderKV, b: HeaderKV) bool {
            return std.mem.lessThan(u8, a.name, b.name);
        }
    }.lessThan);

    var canon_hdrs: std.ArrayList(u8) = .empty;
    defer canon_hdrs.deinit(gpa);
    var signed_hdrs: std.ArrayList(u8) = .empty;
    defer signed_hdrs.deinit(gpa);

    for (all_hdrs.items, 0..) |h, i| {
        if (i != 0) try signed_hdrs.append(gpa, ';');
        try signed_hdrs.appendSlice(gpa, h.name);
        try canon_hdrs.appendSlice(gpa, h.name);
        try canon_hdrs.append(gpa, ':');
        try canon_hdrs.appendSlice(gpa, h.value);
        try canon_hdrs.append(gpa, '\n');
    }

    const canon_req = try std.fmt.allocPrint(gpa, "{s}\n{s}\n{s}\n{s}\n{s}\n{s}", .{
        method,
        canonical_uri,
        canonical_query,
        canon_hdrs.items,
        signed_hdrs.items,
        payload_sha256_hex,
    });
    defer gpa.free(canon_req);

    var canon_hash: [32]u8 = undefined;
    Sha256.hash(canon_req, &canon_hash, .{});
    var canon_hex_buf: [64]u8 = undefined;
    const canon_hex = hexLower(&canon_hash, &canon_hex_buf);

    const scope = try std.fmt.allocPrint(gpa, "{s}/{s}/s3/aws4_request", .{ amz_date.date_stamp, region });
    defer gpa.free(scope);
    const string_to_sign = try std.fmt.allocPrint(gpa, "AWS4-HMAC-SHA256\n{s}\n{s}\n{s}", .{
        amz_date.amz_date,
        scope,
        canon_hex,
    });
    defer gpa.free(string_to_sign);

    // Derive signing key: HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), "s3"), "aws4_request")
    const k_secret = try std.fmt.allocPrint(gpa, "AWS4{s}", .{creds.secret_key});
    defer {
        std.crypto.secureZero(u8, k_secret);
        gpa.free(k_secret);
    }
    var k_date: [32]u8 = undefined;
    HmacSha256.create(&k_date, &amz_date.date_stamp, k_secret);
    var k_region: [32]u8 = undefined;
    HmacSha256.create(&k_region, region, &k_date);
    var k_service: [32]u8 = undefined;
    HmacSha256.create(&k_service, "s3", &k_region);
    var k_signing: [32]u8 = undefined;
    HmacSha256.create(&k_signing, "aws4_request", &k_service);

    var sig: [32]u8 = undefined;
    HmacSha256.create(&sig, string_to_sign, &k_signing);
    var sig_hex_buf: [64]u8 = undefined;
    const sig_hex = hexLower(&sig, &sig_hex_buf);

    return std.fmt.allocPrint(gpa, "AWS4-HMAC-SHA256 Credential={s}/{s}, SignedHeaders={s}, Signature={s}", .{
        creds.access_key,
        scope,
        signed_hdrs.items,
        sig_hex,
    });
}

pub fn uriEncodeQueryValue(gpa: Allocator, raw: []const u8) Allocator.Error![]u8 {
    return uriEncode(gpa, raw, false);
}

/// AWS SigV4 URI path encoder: encodes every byte except unreserved RFC 3986
/// characters (`A-Z a-z 0-9 - _ . ~`) and `'/'` (preserving path hierarchy).
pub fn uriEncodePath(gpa: Allocator, raw: []const u8) Allocator.Error![]u8 {
    return uriEncode(gpa, raw, true);
}

fn uriEncode(gpa: Allocator, raw: []const u8, keep_slash: bool) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const hex = "0123456789ABCDEF";
    for (raw) |c| {
        const unreserved = (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or
            c == '-' or c == '_' or c == '.' or c == '~' or (keep_slash and c == '/');
        if (unreserved) {
            try out.append(gpa, c);
        } else {
            try out.append(gpa, '%');
            try out.append(gpa, hex[c >> 4]);
            try out.append(gpa, hex[c & 0x0F]);
        }
    }
    return out.toOwnedSlice(gpa);
}

pub fn parseXmlTag(xml: []const u8, open_tag: []const u8, close_tag: []const u8) ?[]const u8 {
    const s = std.mem.indexOf(u8, xml, open_tag) orelse return null;
    const vs = s + open_tag.len;
    const e = std.mem.indexOfPos(u8, xml, vs, close_tag) orelse return null;
    return xml[vs..e];
}

pub fn parseUploadIdXml(xml: []const u8) errors.Error![]const u8 {
    const id = parseXmlTag(xml, "<UploadId>", "</UploadId>") orelse return error.WireMalformed;
    if (id.len == 0 or id.len > 512) return error.WireMalformed;
    return id;
}

pub fn parseEtagXml(gpa: Allocator, xml: []const u8) errors.Error![]u8 {
    const raw = parseXmlTag(xml, "<ETag>", "</ETag>") orelse return error.WireMalformed;
    if (raw.len == 0 or raw.len > 256) return error.WireMalformed;
    // Unescape XML `&quot;` if returned by S3 server.
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < raw.len) {
        if (std.mem.startsWith(u8, raw[i..], "&quot;")) {
            out.append(gpa, '"') catch return error.OutOfMemory;
            i += 6;
        } else {
            out.append(gpa, raw[i]) catch return error.OutOfMemory;
            i += 1;
        }
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub const CompletedPart = struct {
    part_number: u32,
    etag: []const u8,
};

// ---------------------------------------------------------------------------
// Minimal Bounded HTTP/1.1 Response & S3 XML Parser (fuzz-tested)
// ---------------------------------------------------------------------------

pub const HttpResponse = struct {
    status: u16,
    content_length: ?usize = null,
    etag: []u8,
    posix_meta: ?backend_mod.PosixMeta = null,
    body: []u8,

    pub fn deinit(self: HttpResponse, gpa: Allocator) void {
        gpa.free(self.etag);
        gpa.free(self.body);
    }
};

pub const ParsedHead = struct {
    status: u16,
    content_length: ?usize = null,
    chunked: bool = false,
    etag: []const u8 = "",
    posix_meta: ?backend_mod.PosixMeta = null,
};

fn parseOctalMode(v: []const u8) ?u32 {
    const trimmed = std.mem.trim(u8, v, " \t\"");
    if (trimmed.len == 0 or trimmed.len > 12) return null;
    const raw = std.fmt.parseInt(u32, trimmed, 8) catch return null;
    return raw & 0o7777;
}

fn parseDecimalU32(v: []const u8) ?u32 {
    const trimmed = std.mem.trim(u8, v, " \t\"");
    if (trimmed.len == 0 or trimmed.len > 12) return null;
    return std.fmt.parseInt(u32, trimmed, 10) catch null;
}

pub fn parseHttpHead(head: []const u8) errors.Error!ParsedHead {
    const first_crlf = std.mem.indexOf(u8, head, "\r\n") orelse return error.WireMalformed;
    const status_line = head[0..first_crlf];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.WireMalformed;
    const sp1 = std.mem.indexOfScalar(u8, status_line, ' ') orelse return error.WireMalformed;
    const after_sp1 = status_line[sp1 + 1 ..];
    if (after_sp1.len < 3) return error.WireMalformed;
    const status = std.fmt.parseInt(u16, after_sp1[0..3], 10) catch return error.WireMalformed;

    var out: ParsedHead = .{ .status = status };
    var dgfs_mode: ?u32 = null;
    var dgfs_uid: ?u32 = null;
    var dgfs_gid: ?u32 = null;
    var fallback_mode: ?u32 = null;
    var fallback_uid: ?u32 = null;
    var fallback_gid: ?u32 = null;

    var it = std.mem.splitSequence(u8, head[first_crlf + 2 ..], "\r\n");
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = std.mem.trim(u8, line[0..colon], " \t");
        const v = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(k, "content-length")) {
            out.content_length = std.fmt.parseInt(usize, v, 10) catch return error.WireMalformed;
        } else if (std.ascii.eqlIgnoreCase(k, "transfer-encoding")) {
            if (containsIgnoreCase(v, "chunked")) out.chunked = true;
        } else if (std.ascii.eqlIgnoreCase(k, "etag")) {
            out.etag = v;
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-dgfs-mode")) {
            dgfs_mode = parseOctalMode(v);
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-dgfs-uid")) {
            dgfs_uid = parseDecimalU32(v);
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-dgfs-gid")) {
            dgfs_gid = parseDecimalU32(v);
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-mode")) {
            fallback_mode = parseOctalMode(v);
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-uid")) {
            fallback_uid = parseDecimalU32(v);
        } else if (std.ascii.eqlIgnoreCase(k, "x-amz-meta-gid")) {
            fallback_gid = parseDecimalU32(v);
        }
    }

    const mode_opt = dgfs_mode orelse fallback_mode;
    const uid_opt = dgfs_uid orelse fallback_uid;
    const gid_opt = dgfs_gid orelse fallback_gid;
    if (mode_opt != null or uid_opt != null or gid_opt != null) {
        out.posix_meta = .{
            .mode = mode_opt orelse 0o600,
            .uid = uid_opt orelse 0,
            .gid = gid_opt orelse 0,
        };
    }
    return out;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    for (0..haystack.len - needle.len + 1) |i| {
        if (std.ascii.eqlIgnoreCase(haystack[i..][0..needle.len], needle)) return true;
    }
    return false;
}

pub fn decodeChunkedBody(gpa: Allocator, raw: []const u8) errors.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var pos: usize = 0;
    while (pos < raw.len) {
        const crlf = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse return error.WireMalformed;
        const line = std.mem.trim(u8, raw[pos..crlf], " \t");
        const semi = std.mem.indexOfScalar(u8, line, ';') orelse line.len;
        const chunk_sz = std.fmt.parseInt(usize, line[0..semi], 16) catch return error.WireMalformed;
        pos = crlf + 2;
        if (chunk_sz == 0) break;
        if (chunk_sz > MAX_RESPONSE_BODY or out.items.len + chunk_sz > MAX_RESPONSE_BODY) return error.ValueTooLarge;
        if (raw.len - pos < chunk_sz + 2) return error.ShortRead;
        out.appendSlice(gpa, raw[pos..][0..chunk_sz]) catch return error.OutOfMemory;
        pos += chunk_sz + 2;
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

/// Extract `<Key>...</Key>` and `<Prefix>...</Prefix>` entries from S3 ListObjectsV2 XML.
pub fn parseListObjectsXml(gpa: Allocator, xml: []const u8, strip_prefix: []const u8) errors.Error!backend_mod.ListDirResult {
    var out: backend_mod.ListDirResult = .{};
    errdefer out.deinit(gpa);

    // Parse object `<Key>...</Key>` entries.
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, xml, pos, "<Key>")) |start_tag| {
        const val_start = start_tag + "<Key>".len;
        const end_tag = std.mem.indexOfPos(u8, xml, val_start, "</Key>") orelse break;
        pos = end_tag + "</Key>".len;
        const key = xml[val_start..end_tag];
        const rel = if (std.mem.startsWith(u8, key, strip_prefix)) key[strip_prefix.len..] else key;
        const trimmed = std.mem.trim(u8, rel, "/");
        if (trimmed.len == 0) continue;
        const dup = gpa.dupe(u8, trimmed) catch return error.OutOfMemory;
        out.entries.append(gpa, .{ .name = dup, .is_dir = false }) catch {
            gpa.free(dup);
            return error.OutOfMemory;
        };
    }

    // Parse `<CommonPrefixes><Prefix>...</Prefix></CommonPrefixes>` subdirectories.
    pos = 0;
    while (std.mem.indexOfPos(u8, xml, pos, "<CommonPrefixes>")) |cp_start| {
        const cp_end = std.mem.indexOfPos(u8, xml, cp_start, "</CommonPrefixes>") orelse break;
        const slice = xml[cp_start..cp_end];
        pos = cp_end + "</CommonPrefixes>".len;
        if (std.mem.indexOf(u8, slice, "<Prefix>")) |ps| {
            const vs = ps + "<Prefix>".len;
            if (std.mem.indexOfPos(u8, slice, vs, "</Prefix>")) |pe| {
                const pfx = slice[vs..pe];
                const rel = if (std.mem.startsWith(u8, pfx, strip_prefix)) pfx[strip_prefix.len..] else pfx;
                const trimmed = std.mem.trim(u8, rel, "/");
                if (trimmed.len > 0) {
                    const dup = gpa.dupe(u8, trimmed) catch return error.OutOfMemory;
                    out.entries.append(gpa, .{ .name = dup, .is_dir = true }) catch {
                        gpa.free(dup);
                        return error.OutOfMemory;
                    };
                }
            }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// S3Backend implementing unified `backend.Backend`
// ---------------------------------------------------------------------------

pub const S3Backend = struct {
    gpa: Allocator,
    host: []u8,
    port: u16,
    bucket: []u8,
    region: []u8,
    creds: Credentials,

    pub fn open(gpa: Allocator, target_url: []const u8, creds: Credentials) errors.Error!*S3Backend {
        const ep = try parseEndpoint(target_url);
        const self = gpa.create(S3Backend) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        const h = gpa.dupe(u8, ep.host) catch return error.OutOfMemory;
        errdefer gpa.free(h);
        const b = gpa.dupe(u8, ep.bucket) catch return error.OutOfMemory;
        errdefer gpa.free(b);
        const r = gpa.dupe(u8, ep.region) catch return error.OutOfMemory;
        self.* = .{
            .gpa = gpa,
            .host = h,
            .port = ep.port,
            .bucket = b,
            .region = r,
            .creds = creds,
        };
        return self;
    }

    pub fn backend(self: *S3Backend) backend_mod.Backend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: backend_mod.Backend.VTable = .{
        .capabilities = capabilities,
        .readRange = readRange,
        .writeRange = writeRange,
        .statNative = statNative,
        .createNative = createNative,
        .mkdirNative = mkdirNative,
        .unlinkNative = unlinkNative,
        .rmdirNative = rmdirNative,
        .renameNative = renameNative,
        .truncateNative = truncateNative,
        .fsyncNative = fsyncNative,
        .punchHoleNative = punchHoleNative,
        .listDir = listDir,
        .setMetaNative = setMetaNative,
        .deinit = deinitErased,
    };

    fn of(ptr: *anyopaque) *S3Backend {
        return @ptrCast(@alignCast(ptr));
    }

    fn deinitErased(ptr: *anyopaque) void {
        const self = of(ptr);
        self.creds.deinit(self.gpa);
        self.gpa.free(self.host);
        self.gpa.free(self.bucket);
        self.gpa.free(self.region);
        self.gpa.destroy(self);
    }

    fn capabilities(_: *anyopaque) backend_mod.BackendCaps {
        return .{
            .kind = .s3,
            .mount_class = .object_s3,
            .supports_random_write = false,
            .supports_punch_hole = false,
            .supports_local_inotify = false,
            .is_remote = true,
            .has_native_posix_perms = false,
        };
    }

    fn doRequest(
        self: *S3Backend,
        io: Io,
        method: []const u8,
        canonical_uri: []const u8,
        canonical_query: []const u8,
        extra_headers: []const HeaderKV,
        body: []const u8,
    ) errors.Error!HttpResponse {
        const addr = Io.net.IpAddress.resolve(io, self.host, self.port) catch return error.HostUnreachable;
        const stream = addr.connect(io, .{ .mode = .stream, .protocol = .tcp }) catch return error.ConnectionRefused;
        defer stream.close(io);
        harden.setTcpNoDelay(stream.socket.handle);

        var payload_hash: [32]u8 = undefined;
        Sha256.hash(body, &payload_hash, .{});
        var payload_hex_buf: [64]u8 = undefined;
        const payload_hex = hexLower(&payload_hash, &payload_hex_buf);

        const host_hdr = std.fmt.allocPrint(self.gpa, "{s}:{d}", .{ self.host, self.port }) catch return error.OutOfMemory;
        defer self.gpa.free(host_hdr);

        const amz_date = formatAmzDate(clock.realtimeCoarseS());
        const auth = sigV4AuthHeader(
            self.gpa,
            method,
            canonical_uri,
            canonical_query,
            host_hdr,
            payload_hex,
            extra_headers,
            amz_date,
            self.region,
            self.creds,
        ) catch return error.OutOfMemory;
        defer self.gpa.free(auth);

        var req_buf: std.ArrayList(u8) = .empty;
        defer req_buf.deinit(self.gpa);
        const w = struct {
            fn append(list: *std.ArrayList(u8), gpa: Allocator, s: []const u8) errors.Error!void {
                list.appendSlice(gpa, s) catch return error.OutOfMemory;
            }
        };

        try w.append(&req_buf, self.gpa, method);
        try w.append(&req_buf, self.gpa, " ");
        try w.append(&req_buf, self.gpa, canonical_uri);
        if (canonical_query.len > 0) {
            try w.append(&req_buf, self.gpa, "?");
            try w.append(&req_buf, self.gpa, canonical_query);
        }
        try w.append(&req_buf, self.gpa, " HTTP/1.1\r\nHost: ");
        try w.append(&req_buf, self.gpa, host_hdr);
        try w.append(&req_buf, self.gpa, "\r\nConnection: close\r\nx-amz-date: ");
        try w.append(&req_buf, self.gpa, &amz_date.amz_date);
        try w.append(&req_buf, self.gpa, "\r\nx-amz-content-sha256: ");
        try w.append(&req_buf, self.gpa, payload_hex);
        for (extra_headers) |eh| {
            try w.append(&req_buf, self.gpa, "\r\n");
            try w.append(&req_buf, self.gpa, eh.name);
            try w.append(&req_buf, self.gpa, ": ");
            try w.append(&req_buf, self.gpa, eh.value);
        }
        var cl_buf: [32]u8 = undefined;
        const cl_str = std.fmt.bufPrint(&cl_buf, "{d}", .{body.len}) catch unreachable;
        try w.append(&req_buf, self.gpa, "\r\nContent-Length: ");
        try w.append(&req_buf, self.gpa, cl_str);
        try w.append(&req_buf, self.gpa, "\r\nAuthorization: ");
        try w.append(&req_buf, self.gpa, auth);
        try w.append(&req_buf, self.gpa, "\r\n\r\n");

        var wbuf: [4096]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        sw.interface.writeAll(req_buf.items) catch return error.ConnectionLost;
        if (body.len > 0) sw.interface.writeAll(body) catch return error.ConnectionLost;
        sw.interface.flush() catch return error.ConnectionLost;

        // Read response until EOF (Connection: close).
        var raw_resp: std.ArrayList(u8) = .empty;
        defer raw_resp.deinit(self.gpa);
        var chunk: [8192]u8 = undefined;
        while (true) {
            var iov = [_][]u8{&chunk};
            const n = stream.read(io, &iov) catch return error.ConnectionLost;
            if (n == 0) break;
            if (raw_resp.items.len + n > MAX_RESPONSE_BODY) return error.ValueTooLarge;
            raw_resp.appendSlice(self.gpa, chunk[0..n]) catch return error.OutOfMemory;
        }

        const hdr_end = std.mem.indexOf(u8, raw_resp.items, "\r\n\r\n") orelse return error.WireMalformed;
        const head = try parseHttpHead(raw_resp.items[0..hdr_end]);
        const raw_body = raw_resp.items[hdr_end + 4 ..];

        const decoded_body: []u8 = if (std.mem.eql(u8, method, "HEAD"))
            self.gpa.alloc(u8, 0) catch return error.OutOfMemory
        else if (head.chunked)
            try decodeChunkedBody(self.gpa, raw_body)
        else if (head.content_length) |cl| blk: {
            const take = @min(cl, raw_body.len);
            break :blk self.gpa.dupe(u8, raw_body[0..take]) catch return error.OutOfMemory;
        } else self.gpa.dupe(u8, raw_body) catch return error.OutOfMemory;
        errdefer self.gpa.free(decoded_body);

        const etag_dup = self.gpa.dupe(u8, head.etag) catch return error.OutOfMemory;
        return .{
            .status = head.status,
            .content_length = head.content_length,
            .etag = etag_dup,
            .posix_meta = head.posix_meta,
            .body = decoded_body,
        };
    }

    // -----------------------------------------------------------------------
    // S3 Multipart Upload & Server-Side `UploadPartCopy` API (charter §7.3)
    // -----------------------------------------------------------------------

    const PosixMetaHdrBufs = struct {
        mode_buf: [16]u8 = undefined,
        uid_buf: [16]u8 = undefined,
        gid_buf: [16]u8 = undefined,
        kvs: [3]HeaderKV = undefined,

        fn format(self: *@This(), meta: backend_mod.PosixMeta) []const HeaderKV {
            const m = std.fmt.bufPrint(&self.mode_buf, "{o:0>4}", .{meta.mode & 0o7777}) catch unreachable;
            const u = std.fmt.bufPrint(&self.uid_buf, "{d}", .{meta.uid}) catch unreachable;
            const g = std.fmt.bufPrint(&self.gid_buf, "{d}", .{meta.gid}) catch unreachable;
            self.kvs = .{
                .{ .name = "x-amz-meta-dgfs-gid", .value = g },
                .{ .name = "x-amz-meta-dgfs-mode", .value = m },
                .{ .name = "x-amz-meta-dgfs-uid", .value = u },
            };
            return &self.kvs;
        }
    };

    /// `POST /<bucket>/<key>?uploads=` -> returns owned `upload_id`.
    pub fn createMultipartUpload(self: *S3Backend, io: Io, rel_path: []const u8) errors.Error![]u8 {
        return self.createMultipartUploadWithMeta(io, rel_path, null);
    }

    pub fn createMultipartUploadWithMeta(self: *S3Backend, io: Io, rel_path: []const u8, meta: ?backend_mod.PosixMeta) errors.Error![]u8 {
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        var mbufs: PosixMetaHdrBufs = .{};
        const hdrs: []const HeaderKV = if (meta) |m| mbufs.format(m) else &.{};
        const resp = try self.doRequest(io, "POST", uri, "uploads=", hdrs, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        const uid = try parseUploadIdXml(resp.body);
        return self.gpa.dupe(u8, uid) catch return error.OutOfMemory;
    }

    /// `PUT /<bucket>/<key>?partNumber=N&uploadId=ID` -> returns owned `ETag`.
    pub fn uploadPart(self: *S3Backend, io: Io, rel_path: []const u8, upload_id: []const u8, part_number: u32, data: []const u8) errors.Error![]u8 {
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        const enc_uid = uriEncodeQueryValue(self.gpa, upload_id) catch return error.OutOfMemory;
        defer self.gpa.free(enc_uid);
        const query = std.fmt.allocPrint(self.gpa, "partNumber={d}&uploadId={s}", .{ part_number, enc_uid }) catch return error.OutOfMemory;
        defer self.gpa.free(query);

        const resp = try self.doRequest(io, "PUT", uri, query, &.{}, data);
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        return self.gpa.dupe(u8, resp.etag) catch return error.OutOfMemory;
    }

    /// Server-side `UploadPartCopy`: zero client data transfer for untouched 5+ MiB S3 parts!
    /// `range_start` and `range_end_inclusive` follow RFC 7233 `bytes=start-end`.
    pub fn uploadPartCopy(
        self: *S3Backend,
        io: Io,
        dst_rel: []const u8,
        upload_id: []const u8,
        part_number: u32,
        src_rel: []const u8,
        range_start: u64,
        range_end_inclusive: u64,
    ) errors.Error![]u8 {
        const dst_uri = try self.objectUri(dst_rel);
        defer self.gpa.free(dst_uri);
        const src_uri = try self.objectUri(src_rel);
        defer self.gpa.free(src_uri);
        const enc_uid = uriEncodeQueryValue(self.gpa, upload_id) catch return error.OutOfMemory;
        defer self.gpa.free(enc_uid);
        const query = std.fmt.allocPrint(self.gpa, "partNumber={d}&uploadId={s}", .{ part_number, enc_uid }) catch return error.OutOfMemory;
        defer self.gpa.free(query);

        var rbuf: [64]u8 = undefined;
        const range_val = std.fmt.bufPrint(&rbuf, "bytes={d}-{d}", .{ range_start, range_end_inclusive }) catch unreachable;
        const hdrs = [_]HeaderKV{
            .{ .name = "x-amz-copy-source", .value = src_uri },
            .{ .name = "x-amz-copy-source-range", .value = range_val },
        };
        const resp = try self.doRequest(io, "PUT", dst_uri, query, &hdrs, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        if (parseEtagXml(self.gpa, resp.body)) |etag| return etag else |_| {}
        return self.gpa.dupe(u8, resp.etag) catch return error.OutOfMemory;
    }

    /// `POST /<bucket>/<key>?uploadId=ID` with `<CompleteMultipartUpload>` XML -> returns final `ETag`.
    pub fn completeMultipartUpload(self: *S3Backend, io: Io, rel_path: []const u8, upload_id: []const u8, parts: []const CompletedPart) errors.Error![]u8 {
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        const enc_uid = uriEncodeQueryValue(self.gpa, upload_id) catch return error.OutOfMemory;
        defer self.gpa.free(enc_uid);
        const query = std.fmt.allocPrint(self.gpa, "uploadId={s}", .{enc_uid}) catch return error.OutOfMemory;
        defer self.gpa.free(query);

        var xml: std.ArrayList(u8) = .empty;
        defer xml.deinit(self.gpa);
        xml.appendSlice(self.gpa, "<CompleteMultipartUpload>") catch return error.OutOfMemory;
        for (parts) |p| {
            var line_buf: [320]u8 = undefined;
            const line = std.fmt.bufPrint(&line_buf, "<Part><PartNumber>{d}</PartNumber><ETag>{s}</ETag></Part>", .{ p.part_number, p.etag }) catch return error.ValueTooLarge;
            xml.appendSlice(self.gpa, line) catch return error.OutOfMemory;
        }
        xml.appendSlice(self.gpa, "</CompleteMultipartUpload>") catch return error.OutOfMemory;

        const resp = try self.doRequest(io, "POST", uri, query, &.{}, xml.items);
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        if (parseEtagXml(self.gpa, resp.body)) |etag| return etag else |_| {}
        return self.gpa.dupe(u8, resp.etag) catch return error.OutOfMemory;
    }

    /// `DELETE /<bucket>/<key>?uploadId=ID` (cleanup on error/abort).
    pub fn abortMultipartUpload(self: *S3Backend, io: Io, rel_path: []const u8, upload_id: []const u8) void {
        const uri = self.objectUri(rel_path) catch return;
        defer self.gpa.free(uri);
        const enc_uid = uriEncodeQueryValue(self.gpa, upload_id) catch return;
        defer self.gpa.free(enc_uid);
        const query = std.fmt.allocPrint(self.gpa, "uploadId={s}", .{enc_uid}) catch return;
        defer self.gpa.free(query);
        if (self.doRequest(io, "DELETE", uri, query, &.{}, "")) |resp| {
            resp.deinit(self.gpa);
        } else |_| {}
    }

    /// Direct full-object PUT returning owned new `ETag`.
    pub fn putObject(self: *S3Backend, io: Io, rel_path: []const u8, body: []const u8) errors.Error![]u8 {
        return self.putObjectWithMeta(io, rel_path, body, null);
    }

    pub fn putObjectWithMeta(self: *S3Backend, io: Io, rel_path: []const u8, body: []const u8, meta: ?backend_mod.PosixMeta) errors.Error![]u8 {
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        var mbufs: PosixMetaHdrBufs = .{};
        const hdrs: []const HeaderKV = if (meta) |m| mbufs.format(m) else &.{};
        const resp = try self.doRequest(io, "PUT", uri, "", hdrs, body);
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        return self.gpa.dupe(u8, resp.etag) catch return error.OutOfMemory;
    }

    /// Server-side self-`CopyObject` with `x-amz-metadata-directive: REPLACE`
    /// to persist POSIX `(mode, uid, gid)` onto an existing clean S3 object.
    pub fn copyObjectReplaceMeta(self: *S3Backend, io: Io, rel_path: []const u8, meta: backend_mod.PosixMeta) errors.Error![]u8 {
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        var mbufs: PosixMetaHdrBufs = .{};
        const meta_kvs = mbufs.format(meta);
        const hdrs = [_]HeaderKV{
            .{ .name = "x-amz-copy-source", .value = uri },
            meta_kvs[0],
            meta_kvs[1],
            meta_kvs[2],
            .{ .name = "x-amz-metadata-directive", .value = "REPLACE" },
        };
        const resp = try self.doRequest(io, "PUT", uri, "", &hdrs, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        if (parseEtagXml(self.gpa, resp.body)) |etag| return etag else |_| {}
        return self.gpa.dupe(u8, resp.etag) catch return error.OutOfMemory;
    }

    fn objectUri(self: *const S3Backend, rel_path: []const u8) errors.Error![]u8 {
        const clean = std.mem.trimStart(u8, rel_path, "/");
        const enc_bucket = uriEncodeQueryValue(self.gpa, self.bucket) catch return error.OutOfMemory;
        defer self.gpa.free(enc_bucket);
        const enc_key = uriEncodePath(self.gpa, clean) catch return error.OutOfMemory;
        defer self.gpa.free(enc_key);
        return std.fmt.allocPrint(self.gpa, "/{s}/{s}", .{ enc_bucket, enc_key }) catch return error.OutOfMemory;
    }

    fn mapHttpStatus(status: u16) errors.Error {
        return switch (status) {
            404 => error.FileNotFound,
            403 => error.PermissionDenied,
            416 => error.InvalidArgument,
            400 => error.InvalidArgument,
            500, 502, 503, 504 => error.BackendTemporarilyUnavailable,
            else => error.InputOutput,
        };
    }

    fn readRange(ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, dst: []u8) errors.Error!usize {
        if (dst.len == 0) return 0;
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);

        var rbuf: [64]u8 = undefined;
        const range_val = std.fmt.bufPrint(&rbuf, "bytes={d}-{d}", .{ offset, offset + dst.len - 1 }) catch unreachable;
        const resp = try self.doRequest(io, "GET", uri, "", &.{.{ .name = "range", .value = range_val }}, "");
        defer resp.deinit(self.gpa);

        if (resp.status == 416) return 0; // EOF past object size
        if (resp.status != 200 and resp.status != 206) return mapHttpStatus(resp.status);
        const take = @min(dst.len, resp.body.len);
        @memcpy(dst[0..take], resp.body[0..take]);
        return take;
    }

    fn writeRange(ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, src: []const u8) errors.Error!usize {
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);

        // Read-modify-write for partial/non-zero offsets (Rung 5 WAL+UploadPartCopy accelerates multi-GiB objects!).
        var payload_to_put: []const u8 = src;
        var merged_buf: ?[]u8 = null;
        defer if (merged_buf) |mb| self.gpa.free(mb);

        if (offset > 0) {
            const get_resp = try self.doRequest(io, "GET", uri, "", &.{}, "");
            defer get_resp.deinit(self.gpa);
            const cur_len: usize = if (get_resp.status == 200) get_resp.body.len else 0;
            const new_len: usize = @max(cur_len, @as(usize, @intCast(offset)) + src.len);
            const buf = self.gpa.alloc(u8, new_len) catch return error.OutOfMemory;
            @memset(buf, 0);
            if (cur_len > 0) @memcpy(buf[0..cur_len], get_resp.body[0..cur_len]);
            @memcpy(buf[@intCast(offset)..][0..src.len], src);
            merged_buf = buf;
            payload_to_put = buf;
        }

        const resp = try self.doRequest(io, "PUT", uri, "", &.{}, payload_to_put);
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        return src.len;
    }

    fn statNative(ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!backend_mod.NativeStat {
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);

        const resp = try self.doRequest(io, "HEAD", uri, "", &.{}, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);

        // Fail-closed default for untagged S3 objects: root:root (0:0) 0600 so ONLY
        // root can read/write/chmod/chown until explicitly opened up. Once
        // `x-amz-meta-dgfs-*` (or `x-amz-meta-*`) exists, always honor it!
        var out: backend_mod.NativeStat = if (resp.posix_meta) |pm| .{
            .size = resp.content_length orelse 0,
            .mode = linux.S.IFREG | (pm.mode & 0o7777),
            .uid = pm.uid,
            .gid = pm.gid,
            .is_dir = false,
            .has_explicit_meta = true,
        } else .{
            .size = resp.content_length orelse 0,
            .mode = linux.S.IFREG | 0o600,
            .uid = 0,
            .gid = 0,
            .is_dir = false,
            .has_explicit_meta = false,
        };
        const take = @min(resp.etag.len, out.etag_buf.len);
        @memcpy(out.etag_buf[0..take], resp.etag[0..take]);
        out.etag_len = @intCast(take);
        return out;
    }

    fn setMetaNative(ptr: *anyopaque, io: Io, rel_path: []const u8, meta: backend_mod.PosixMeta) errors.Error!void {
        if (rel_path.len == 0) return;
        const self = of(ptr);
        const etag = try self.copyObjectReplaceMeta(io, rel_path, meta);
        self.gpa.free(etag);
    }

    fn createNative(ptr: *anyopaque, io: Io, rel_path: []const u8, mode: u32) errors.Error!void {
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        var mbufs: PosixMetaHdrBufs = .{};
        const hdrs = mbufs.format(.{ .mode = mode & 0o7777, .uid = 0, .gid = 0 });
        const resp = try self.doRequest(io, "PUT", uri, "", hdrs, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
    }

    fn mkdirNative(_: *anyopaque, _: Io, _: []const u8, _: u32) errors.Error!void {
        // Charter §7.4: directories live authoritatively in TiKV without polluting S3 buckets with marker objects.
    }

    fn unlinkNative(ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!void {
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        const resp = try self.doRequest(io, "DELETE", uri, "", &.{}, "");
        defer resp.deinit(self.gpa);
        if (resp.status != 204 and resp.status != 200 and resp.status != 404) return mapHttpStatus(resp.status);
    }

    fn rmdirNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}

    fn renameNative(ptr: *anyopaque, io: Io, old_rel: []const u8, new_rel: []const u8) errors.Error!void {
        const self = of(ptr);
        const new_uri = try self.objectUri(new_rel);
        defer self.gpa.free(new_uri);
        const copy_src = try self.objectUri(old_rel);
        defer self.gpa.free(copy_src);

        const resp = try self.doRequest(io, "PUT", new_uri, "", &.{.{ .name = "x-amz-copy-source", .value = copy_src }}, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        try unlinkNative(ptr, io, old_rel);
    }

    fn truncateNative(ptr: *anyopaque, io: Io, rel_path: []const u8, size: u64) errors.Error!void {
        const self = of(ptr);
        const uri = try self.objectUri(rel_path);
        defer self.gpa.free(uri);
        if (size == 0) {
            const resp = try self.doRequest(io, "PUT", uri, "", &.{}, "");
            defer resp.deinit(self.gpa);
            if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
            return;
        }
        const get_resp = try self.doRequest(io, "GET", uri, "", &.{}, "");
        defer get_resp.deinit(self.gpa);
        const buf = self.gpa.alloc(u8, @intCast(size)) catch return error.OutOfMemory;
        defer self.gpa.free(buf);
        @memset(buf, 0);
        if (get_resp.status == 200) {
            const keep = @min(get_resp.body.len, buf.len);
            @memcpy(buf[0..keep], get_resp.body[0..keep]);
        }
        const put_resp = try self.doRequest(io, "PUT", uri, "", &.{}, buf);
        defer put_resp.deinit(self.gpa);
        if (put_resp.status < 200 or put_resp.status >= 300) return mapHttpStatus(put_resp.status);
    }

    fn fsyncNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}

    fn punchHoleNative(ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, len: u64) errors.Error!void {
        const self = of(ptr);
        const zeros = self.gpa.alloc(u8, @intCast(len)) catch return error.OutOfMemory;
        defer self.gpa.free(zeros);
        @memset(zeros, 0);
        _ = try writeRange(ptr, io, rel_path, offset, zeros);
    }

    fn listDir(ptr: *anyopaque, io: Io, gpa: Allocator, rel_dir: []const u8) errors.Error!backend_mod.ListDirResult {
        const self = of(ptr);
        const bucket_uri = std.fmt.allocPrint(self.gpa, "/{s}", .{self.bucket}) catch return error.OutOfMemory;
        defer self.gpa.free(bucket_uri);
        const prefix = if (rel_dir.len == 0)
            self.gpa.alloc(u8, 0) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.gpa, "{s}/", .{std.mem.trim(u8, rel_dir, "/")}) catch return error.OutOfMemory;
        defer self.gpa.free(prefix);

        const enc_prefix = uriEncodeQueryValue(self.gpa, prefix) catch return error.OutOfMemory;
        defer self.gpa.free(enc_prefix);
        const query = std.fmt.allocPrint(self.gpa, "delimiter=%2F&list-type=2&prefix={s}", .{enc_prefix}) catch return error.OutOfMemory;
        defer self.gpa.free(query);

        const resp = try self.doRequest(io, "GET", bucket_uri, query, &.{}, "");
        defer resp.deinit(self.gpa);
        if (resp.status < 200 or resp.status >= 300) return mapHttpStatus(resp.status);
        return parseListObjectsXml(gpa, resp.body, prefix);
    }
};

// ---------------------------------------------------------------------------
// Tests & Fuzz (including real loopback HTTP/1.1 S3 / RustFS wire test!)
// ---------------------------------------------------------------------------

const testing = std.testing;

test "AWS SigV4 date formatting, endpoint parsing, and XML ListObjectsV2 parser" {
    const dt = formatAmzDate(1700000000);
    try testing.expectEqualStrings("20231114", &dt.date_stamp);
    try testing.expectEqualStrings("20231114T221320Z", &dt.amz_date);

    const ep = try parseEndpoint("http://10.60.0.12:9000/dgfs-s3");
    try testing.expectEqualStrings("10.60.0.12", ep.host);
    try testing.expectEqual(@as(u16, 9000), ep.port);
    try testing.expectEqualStrings("dgfs-s3", ep.bucket);

    const xml =
        \\<ListBucketResult><Contents><Key>dir/a.bin</Key></Contents><CommonPrefixes><Prefix>dir/sub/</Prefix></CommonPrefixes></ListBucketResult>
    ;
    var ls = try parseListObjectsXml(testing.allocator, xml, "dir/");
    defer ls.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), ls.entries.items.len);
    try testing.expectEqualStrings("a.bin", ls.entries.items[0].name);
    try testing.expect(!ls.entries.items[0].is_dir);
    try testing.expectEqualStrings("sub", ls.entries.items[1].name);
    try testing.expect(ls.entries.items[1].is_dir);
}

test "S3Backend end-to-end loopback HTTP/1.1 SigV4 wire test (PUT, HEAD, Ranged GET, CopyObject rename, DELETE)" {
    const gpa = testing.allocator;
    const io = testing.io;

    const bind_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const MiniS3 = struct {
        srv: *Io.net.Server,
        stop: std.atomic.Value(bool) = .init(false),
        saw_sigv4: std.atomic.Value(u32) = .init(0),
        stored_key: ?[]u8 = null,
        stored_val: ?[]u8 = null,

        fn run(self: *@This()) void {
            const alloc = testing.allocator;
            defer {
                if (self.stored_key) |k| alloc.free(k);
                if (self.stored_val) |v| alloc.free(v);
            }
            var handled: usize = 0;
            while (handled < 6 and !self.stop.load(.acquire)) : (handled += 1) {
                const conn = self.srv.accept(testing.io) catch return;
                defer conn.close(testing.io);
                var buf: [8192]u8 = undefined;
                var total: usize = 0;
                var hdr_end: ?usize = null;
                var content_len: usize = 0;
                while (total < buf.len) {
                    var iov = [_][]u8{buf[total..]};
                    const n = conn.read(testing.io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (hdr_end == null) {
                        if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |he| {
                            hdr_end = he;
                            var hit = std.mem.splitSequence(u8, buf[0..he], "\r\n");
                            _ = hit.next(); // request line
                            while (hit.next()) |line| {
                                if (std.mem.indexOfScalar(u8, line, ':')) |c| {
                                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..c], " \t"), "content-length")) {
                                        content_len = std.fmt.parseInt(usize, std.mem.trim(u8, line[c + 1 ..], " \t"), 10) catch 0;
                                    }
                                }
                            }
                        }
                    }
                    if (hdr_end) |he| {
                        if (total >= he + 4 + content_len) break;
                    }
                }
                const he = hdr_end orelse continue;
                const req_head = buf[0..he];
                const req_body = buf[he + 4 ..][0..content_len];
                if (std.mem.indexOf(u8, req_head, "Authorization: AWS4-HMAC-SHA256") != null) {
                    _ = self.saw_sigv4.fetchAdd(1, .monotonic);
                }
                const line_end = std.mem.indexOf(u8, req_head, "\r\n") orelse continue;
                var tok = std.mem.splitScalar(u8, req_head[0..line_end], ' ');
                const method = tok.next() orelse continue;
                const path = tok.next() orelse continue;

                var wbuf: [4096]u8 = undefined;
                var sw = conn.writer(testing.io, &wbuf);
                if (std.mem.eql(u8, method, "PUT")) {
                    if (std.mem.indexOf(u8, req_head, "x-amz-copy-source:") != null) {
                        if (self.stored_key) |old| alloc.free(old);
                        self.stored_key = alloc.dupe(u8, path) catch null;
                    } else {
                        if (self.stored_key) |old| alloc.free(old);
                        if (self.stored_val) |old| alloc.free(old);
                        self.stored_key = alloc.dupe(u8, path) catch null;
                        self.stored_val = alloc.dupe(u8, req_body) catch null;
                    }
                    sw.interface.writeAll("HTTP/1.1 200 OK\r\nETag: \"rustfs-etag-1\"\r\nContent-Length: 0\r\n\r\n") catch {};
                } else if (std.mem.eql(u8, method, "HEAD")) {
                    const sz = if (self.stored_val) |v| v.len else 0;
                    sw.interface.print("HTTP/1.1 200 OK\r\nETag: \"rustfs-etag-1\"\r\nContent-Length: {d}\r\n\r\n", .{sz}) catch {};
                } else if (std.mem.eql(u8, method, "GET")) {
                    const val = self.stored_val orelse "";
                    // Support simple Range: bytes=start-end
                    var slice = val;
                    if (std.mem.indexOf(u8, req_head, "range: bytes=")) |rp| {
                        const rstart = rp + "range: bytes=".len;
                        const rend = std.mem.indexOfPos(u8, req_head, rstart, "\r\n") orelse req_head.len;
                        const spec = req_head[rstart..rend];
                        if (std.mem.indexOfScalar(u8, spec, '-')) |dash| {
                            const s = std.fmt.parseInt(usize, spec[0..dash], 10) catch 0;
                            const e = std.fmt.parseInt(usize, spec[dash + 1 ..], 10) catch val.len;
                            if (s < val.len) slice = val[s..@min(e + 1, val.len)];
                        }
                    }
                    sw.interface.print("HTTP/1.1 206 Partial Content\r\nETag: \"rustfs-etag-1\"\r\nContent-Length: {d}\r\n\r\n", .{slice.len}) catch {};
                    sw.interface.writeAll(slice) catch {};
                } else if (std.mem.eql(u8, method, "DELETE")) {
                    sw.interface.writeAll("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n") catch {};
                }
                sw.interface.flush() catch {};
            }
        }
    };

    var mini: MiniS3 = .{ .srv = &srv };
    const th = try std.Thread.spawn(.{}, MiniS3.run, .{&mini});

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/dgfs-s3", .{port});
    defer gpa.free(url);
    const creds = try Credentials.fromLiteral(gpa, "rustfsadmin", "rustfsadmin");
    const s3 = try S3Backend.open(gpa, url, creds);
    const be = s3.backend();
    defer be.deinit();

    // 1. PUT
    try testing.expectEqual(@as(usize, 12), try be.writeRange(io, "ckpt.bin", 0, "rustfs-data!"));
    // 2. HEAD
    const st = try be.statNative(io, "ckpt.bin");
    try testing.expectEqual(@as(u64, 12), st.size);
    try testing.expectEqualStrings("\"rustfs-etag-1\"", st.etag());
    // 3. Ranged GET [7..12)
    var rbuf: [5]u8 = undefined;
    const n = try be.readRange(io, "ckpt.bin", 7, &rbuf);
    try testing.expectEqualStrings("data!", rbuf[0..n]);
    // 4. Rename (CopyObject + DELETE)
    try be.renameNative(io, "ckpt.bin", "ckpt-v2.bin");
    // 5. Final DELETE
    try be.unlinkNative(io, "ckpt-v2.bin");

    th.join();
    try testing.expectEqual(@as(u32, 6), mini.saw_sigv4.load(.monotonic));
}

fn s3ParsersFuzz(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    _ = parseEndpoint(input) catch {};
    _ = parseHttpHead(input) catch {};
    _ = parseUploadIdXml(input) catch {};
    if (parseEtagXml(gpa, input)) |e| gpa.free(e) else |_| {}
    if (decodeChunkedBody(gpa, input)) |b| gpa.free(b) else |_| {}
    if (parseListObjectsXml(gpa, input, "dir/")) |*ls| {
        var mut = ls.*;
        mut.deinit(gpa);
    } else |_| {}
}

test "S3Backend multipart UploadPartCopy + UploadPart + CompleteMultipartUpload loopback wire test" {
    const gpa = testing.allocator;
    const io = testing.io;

    const bind_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const MiniMpu = struct {
        srv: *Io.net.Server,
        saw_copy_range: std.atomic.Value(bool) = .init(false),
        saw_complete: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var handled: usize = 0;
            while (handled < 4) : (handled += 1) {
                const conn = self.srv.accept(testing.io) catch return;
                defer conn.close(testing.io);
                var buf: [8192]u8 = undefined;
                var total: usize = 0;
                var hdr_end: ?usize = null;
                var content_len: usize = 0;
                while (total < buf.len) {
                    var iov = [_][]u8{buf[total..]};
                    const n = conn.read(testing.io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (hdr_end == null) {
                        if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |he| {
                            hdr_end = he;
                            var hit = std.mem.splitSequence(u8, buf[0..he], "\r\n");
                            _ = hit.next();
                            while (hit.next()) |line| {
                                if (std.mem.indexOfScalar(u8, line, ':')) |c| {
                                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..c], " \t"), "content-length")) {
                                        content_len = std.fmt.parseInt(usize, std.mem.trim(u8, line[c + 1 ..], " \t"), 10) catch 0;
                                    }
                                }
                            }
                        }
                    }
                    if (hdr_end) |he| {
                        if (total >= he + 4 + content_len) break;
                    }
                }
                const he = hdr_end orelse continue;
                const req_head = buf[0..he];
                const line_end = std.mem.indexOf(u8, req_head, "\r\n") orelse continue;
                const req_line = req_head[0..line_end];

                var wbuf: [4096]u8 = undefined;
                var sw = conn.writer(testing.io, &wbuf);
                if (std.mem.startsWith(u8, req_line, "POST ") and std.mem.indexOf(u8, req_line, "?uploads=") != null) {
                    const body = "<InitiateMultipartUploadResult><UploadId>up-42</UploadId></InitiateMultipartUploadResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                } else if (std.mem.startsWith(u8, req_line, "PUT ") and std.mem.indexOf(u8, req_head, "x-amz-copy-source-range: bytes=0-4095") != null) {
                    self.saw_copy_range.store(true, .release);
                    const body = "<CopyPartResult><ETag>&quot;copy-part-1&quot;</ETag></CopyPartResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                } else if (std.mem.startsWith(u8, req_line, "PUT ") and std.mem.indexOf(u8, req_line, "partNumber=2") != null) {
                    sw.interface.writeAll("HTTP/1.1 200 OK\r\nETag: \"upload-part-2\"\r\nContent-Length: 0\r\n\r\n") catch {};
                } else if (std.mem.startsWith(u8, req_line, "POST ") and std.mem.indexOf(u8, req_line, "uploadId=up-42") != null) {
                    self.saw_complete.store(true, .release);
                    const body = "<CompleteMultipartUploadResult><ETag>\"final-mpu-etag\"</ETag></CompleteMultipartUploadResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                }
                sw.interface.flush() catch {};
            }
        }
    };

    var mini: MiniMpu = .{ .srv = &srv };
    const th = try std.Thread.spawn(.{}, MiniMpu.run, .{&mini});

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/dgfs-s3", .{port});
    defer gpa.free(url);
    const creds = try Credentials.fromLiteral(gpa, "rustfsadmin", "rustfsadmin");
    const s3 = try S3Backend.open(gpa, url, creds);
    defer s3.backend().deinit();

    const uid = try s3.createMultipartUpload(io, "big.bin");
    defer gpa.free(uid);
    try testing.expectEqualStrings("up-42", uid);

    const e1 = try s3.uploadPartCopy(io, "big.bin", uid, 1, "big.bin", 0, 4095);
    defer gpa.free(e1);
    try testing.expectEqualStrings("\"copy-part-1\"", e1);

    const e2 = try s3.uploadPart(io, "big.bin", uid, 2, "patched-bytes");
    defer gpa.free(e2);
    try testing.expectEqualStrings("\"upload-part-2\"", e2);

    const final_etag = try s3.completeMultipartUpload(io, "big.bin", uid, &.{
        .{ .part_number = 1, .etag = e1 },
        .{ .part_number = 2, .etag = e2 },
    });
    defer gpa.free(final_etag);
    try testing.expectEqualStrings("\"final-mpu-etag\"", final_etag);

    th.join();
    try testing.expect(mini.saw_copy_range.load(.acquire));
    try testing.expect(mini.saw_complete.load(.acquire));
}

test "S3Backend: RFC 3986 path percent-encoding and x-amz-meta-dgfs POSIX permission headers" {
    const gpa = testing.allocator;
    const enc = try uriEncodePath(gpa, "dir/rwtest01%f+a b#1");
    defer gpa.free(enc);
    try testing.expectEqualStrings("dir/rwtest01%25f%2Ba%20b%231", enc);

    // 1. Untagged object -> posix_meta is null (statNative defaults fail-closed to root:root 0600!)
    const h_untagged = try parseHttpHead("HTTP/1.1 200 OK\r\nContent-Length: 42\r\nETag: \"e1\"\r\n");
    try testing.expect(h_untagged.posix_meta == null);

    // 2. Explicit x-amz-meta-dgfs-* headers take precedence over fallback x-amz-meta-*
    const h_dgfs = try parseHttpHead(
        "HTTP/1.1 200 OK\r\nContent-Length: 42\r\n" ++
            "x-amz-meta-mode: 0777\r\n" ++
            "x-amz-meta-dgfs-mode: 0640\r\n" ++
            "x-amz-meta-dgfs-uid: 1000\r\n" ++
            "x-amz-meta-dgfs-gid: 2000\r\n",
    );
    try testing.expect(h_dgfs.posix_meta != null);
    try testing.expectEqual(@as(u32, 0o640), h_dgfs.posix_meta.?.mode);
    try testing.expectEqual(@as(u32, 1000), h_dgfs.posix_meta.?.uid);
    try testing.expectEqual(@as(u32, 2000), h_dgfs.posix_meta.?.gid);

    // 3. Fallback standard x-amz-meta-{mode,uid,gid} headers work too
    const h_fb = try parseHttpHead(
        "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n" ++
            "x-amz-meta-mode: 0100755\r\n" ++
            "x-amz-meta-uid: 500\r\n" ++
            "x-amz-meta-gid: 501\r\n",
    );
    try testing.expect(h_fb.posix_meta != null);
    try testing.expectEqual(@as(u32, 0o755), h_fb.posix_meta.?.mode);
    try testing.expectEqual(@as(u32, 500), h_fb.posix_meta.?.uid);
    try testing.expectEqual(@as(u32, 501), h_fb.posix_meta.?.gid);
}

test "fuzz: S3 HTTP head, chunked body, endpoint, and ListObjectsV2 XML parsers are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, s3ParsersFuzz, .{
        .corpus = &.{
            fuzzkit.slice("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nETag: \"abc\"\r\n"),
            fuzzkit.slice("<Key>foo/bar</Key>"),
        },
    });
}
