//! Pure-Zig HTTP/2 framing (RFC 7540), minimal HPACK encoder/decoder
//! (RFC 7541), and gRPC 5-byte message envelope codec for TiKV + PD (charter §5.1).
//!
//! Designed strictly KISS and Performant:
//!   - Direct framing over any `std.Io.net.Stream` (no third-party runtime/FFI).
//!   - Strict frame length bounds (`MAX_FRAME_PAYLOAD = 16 MiB` capped by gRPC
//!     limit) so a lying frame header never allocates unbounded memory.
//!   - Complete static HPACK table + literal headers + RFC 7541 Huffman decoder
//!     so we interoperate cleanly with real Go `grpc-go` (PD) and Rust `grpcio`
//!     (TiKV) as well as our loopback test servers.
//!   - Fuzz targets on frame header, gRPC envelope, and HPACK decoders.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const fuzzkit = @import("../../core/fuzzkit.zig");
const harden = @import("../../core/harden.zig");

pub const CLIENT_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const FRAME_HEADER_LEN: usize = 9;
pub const GRPC_PREFIX_LEN: usize = 5;
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;
pub const MAX_SAFE_FRAME_LEN: usize = 8 * 1024 * 1024; // 8 MiB hard wire safety cap

pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    _,
};

pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

pub const H2Error = error{
    Truncated,
    FrameTooLarge,
    ProtocolError,
    InvalidPreface,
    HpackMalformed,
    GrpcCompressedUnsupported,
    GrpcError,
    StreamReset,
    GoAway,
    EndOfStream,
    IoFailed,
    OutOfMemory,
};

pub const FrameHeader = struct {
    length: u24,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,

    pub fn encode(self: FrameHeader) [FRAME_HEADER_LEN]u8 {
        var out: [FRAME_HEADER_LEN]u8 = undefined;
        out[0] = @truncate(self.length >> 16);
        out[1] = @truncate(self.length >> 8);
        out[2] = @truncate(self.length);
        out[3] = @backingInt(self.frame_type);
        out[4] = self.flags;
        std.mem.writeInt(u32, out[5..9], @as(u32, self.stream_id), .big);
        return out;
    }

    pub fn decode(raw: *const [FRAME_HEADER_LEN]u8) FrameHeader {
        const len: u24 = (@as(u24, raw[0]) << 16) | (@as(u24, raw[1]) << 8) | @as(u24, raw[2]);
        const sid_u32 = std.mem.readInt(u32, raw[5..9], .big) & 0x7FFF_FFFF;
        return .{
            .length = len,
            .frame_type = @fromBackingInt(raw[3]),
            .flags = raw[4],
            .stream_id = @intCast(sid_u32),
        };
    }
};

// ---------------------------------------------------------------------------
// gRPC 5-byte message framing: `compressed (1 byte) || length (u32 BE) || payload`
// ---------------------------------------------------------------------------

pub fn encodeGrpcMessage(gpa: Allocator, payload: []const u8) Allocator.Error![]u8 {
    var out = try gpa.alloc(u8, GRPC_PREFIX_LEN + payload.len);
    out[0] = 0; // uncompressed
    std.mem.writeInt(u32, out[1..5], @intCast(payload.len), .big);
    @memcpy(out[5..], payload);
    return out;
}

pub const GrpcDecodeResult = struct {
    payload: []const u8,
    consumed: usize,
};

pub fn decodeGrpcMessage(data: []const u8) H2Error!GrpcDecodeResult {
    if (data.len < GRPC_PREFIX_LEN) return error.Truncated;
    if (data[0] != 0) return error.GrpcCompressedUnsupported;
    const msg_len = std.mem.readInt(u32, data[1..5], .big);
    if (msg_len > MAX_SAFE_FRAME_LEN) return error.FrameTooLarge;
    if (data.len - GRPC_PREFIX_LEN < msg_len) return error.Truncated;
    return .{
        .payload = data[GRPC_PREFIX_LEN..][0..msg_len],
        .consumed = GRPC_PREFIX_LEN + msg_len,
    };
}

// ---------------------------------------------------------------------------
// Minimal HPACK encoder/decoder (RFC 7541 static table + literal without indexing)
// ---------------------------------------------------------------------------

pub const HeaderField = struct {
    name: []const u8,
    value: []const u8,
};

const StaticEntry = struct { name: []const u8, value: []const u8 };

/// RFC 7541 Appendix A static table (1-indexed; slot 0 unused).
const static_table = [_]StaticEntry{
    .{ .name = "", .value = "" },
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

fn encodeHpackInt(buf: *std.ArrayList(u8), gpa: Allocator, prefix_bits: u4, prefix_mask: u8, value: usize) Allocator.Error!void {
    const max_prefix: usize = (@as(usize, 1) << @intCast(prefix_bits)) - 1;
    if (value < max_prefix) {
        try buf.append(gpa, prefix_mask | @as(u8, @intCast(value)));
        return;
    }
    try buf.append(gpa, prefix_mask | @as(u8, @intCast(max_prefix)));
    var rem = value - max_prefix;
    while (rem >= 128) {
        try buf.append(gpa, @as(u8, @truncate(rem & 0x7F)) | 0x80);
        rem >>= 7;
    }
    try buf.append(gpa, @truncate(rem));
}

fn encodeHpackString(buf: *std.ArrayList(u8), gpa: Allocator, s: []const u8) Allocator.Error!void {
    try encodeHpackInt(buf, gpa, 7, 0x00, s.len); // H=0 raw string
    try buf.appendSlice(gpa, s);
}

fn encodeLiteralHeader(buf: *std.ArrayList(u8), gpa: Allocator, name_idx: usize, name: []const u8, value: []const u8) Allocator.Error!void {
    // Literal Header Field without Indexing (0000xxxx): never mutates dynamic table!
    if (name_idx > 0) {
        try encodeHpackInt(buf, gpa, 4, 0x00, name_idx);
    } else {
        try buf.append(gpa, 0x00);
        try encodeHpackString(buf, gpa, name);
    }
    try encodeHpackString(buf, gpa, value);
}

/// Encode standard gRPC POST request headers using HPACK static table + literal
/// non-indexed fields (zero dynamic table drift).
pub fn encodeGrpcRequestHeaders(gpa: Allocator, scheme: []const u8, authority: []const u8, path: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    // :method = POST (static index 3 -> indexed 0x83)
    try buf.append(gpa, 0x80 | 3);
    // :scheme = http (6) or https (7)
    if (std.mem.eql(u8, scheme, "https")) {
        try buf.append(gpa, 0x80 | 7);
    } else {
        try buf.append(gpa, 0x80 | 6);
    }
    // :path = <path> (static name index 4)
    try encodeLiteralHeader(&buf, gpa, 4, "", path);
    // :authority = <authority> (static name index 1)
    try encodeLiteralHeader(&buf, gpa, 1, "", authority);
    // content-type = application/grpc (static name index 31)
    try encodeLiteralHeader(&buf, gpa, 31, "", "application/grpc");
    // te = trailers (literal)
    try encodeLiteralHeader(&buf, gpa, 0, "te", "trailers");
    return buf.toOwnedSlice(gpa);
}

/// Encode gRPC response headers (`:status 200`, `content-type: application/grpc`).
pub fn encodeGrpcResponseHeaders(gpa: Allocator) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.append(gpa, 0x80 | 8); // :status 200
    try encodeLiteralHeader(&buf, gpa, 31, "", "application/grpc");
    return buf.toOwnedSlice(gpa);
}

/// Encode gRPC response trailers (`grpc-status`, optional `grpc-message`).
pub fn encodeGrpcTrailers(gpa: Allocator, grpc_status: u32, grpc_message: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    var num_buf: [16]u8 = undefined;
    const status_str = std.fmt.bufPrint(&num_buf, "{d}", .{grpc_status}) catch unreachable;
    try encodeLiteralHeader(&buf, gpa, 0, "grpc-status", status_str);
    if (grpc_message.len > 0) {
        try encodeLiteralHeader(&buf, gpa, 0, "grpc-message", grpc_message);
    }
    return buf.toOwnedSlice(gpa);
}

pub const OwnedHeader = struct {
    name: []u8,
    value: []u8,

    pub fn deinit(self: OwnedHeader, gpa: Allocator) void {
        gpa.free(self.name);
        gpa.free(self.value);
    }
};

/// Minimal HPACK dynamic table (FIFO ring) for decoding responses from real
/// `grpc-go` (PD) / `grpcio` (TiKV) servers.
pub const HpackDecoder = struct {
    gpa: Allocator,
    dynamic: std.ArrayList(OwnedHeader) = .empty,
    max_table_size: usize = 4096,
    current_size: usize = 0,

    pub fn init(gpa: Allocator) HpackDecoder {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *HpackDecoder) void {
        for (self.dynamic.items) |h| h.deinit(self.gpa);
        self.dynamic.deinit(self.gpa);
    }

    fn lookup(self: *const HpackDecoder, idx: usize) H2Error!HeaderField {
        if (idx == 0) return error.HpackMalformed;
        if (idx < static_table.len) {
            return .{ .name = static_table[idx].name, .value = static_table[idx].value };
        }
        const dyn_idx = idx - static_table.len;
        if (dyn_idx >= self.dynamic.items.len) return error.HpackMalformed;
        const h = self.dynamic.items[dyn_idx];
        return .{ .name = h.name, .value = h.value };
    }

    fn insertDynamic(self: *HpackDecoder, name: []const u8, value: []const u8) Allocator.Error!void {
        const entry_size = name.len + value.len + 32;
        while (self.current_size + entry_size > self.max_table_size and self.dynamic.items.len > 0) {
            const old = self.dynamic.pop().?;
            self.current_size -= (old.name.len + old.value.len + 32);
            old.deinit(self.gpa);
        }
        if (entry_size > self.max_table_size) return;
        const nd = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(nd);
        const vd = try self.gpa.dupe(u8, value);
        errdefer self.gpa.free(vd);
        try self.dynamic.insert(self.gpa, 0, .{ .name = nd, .value = vd });
        self.current_size += entry_size;
    }

    pub fn decodeBlock(self: *HpackDecoder, gpa: Allocator, block: []const u8) H2Error!std.ArrayList(OwnedHeader) {
        var out: std.ArrayList(OwnedHeader) = .empty;
        errdefer {
            for (out.items) |h| h.deinit(gpa);
            out.deinit(gpa);
        }
        var pos: usize = 0;
        while (pos < block.len) {
            const b = block[pos];
            if ((b & 0x80) != 0) {
                // Indexed Header Field (1xxxxxxx)
                const idx = try decodeHpackInt(block, &pos, 7);
                const f = try self.lookup(idx);
                try appendOwned(&out, gpa, f.name, f.value);
            } else if ((b & 0x40) != 0) {
                // Literal Header Field with Incremental Indexing (01xxxxxx)
                const idx = try decodeHpackInt(block, &pos, 6);
                const name = if (idx > 0) try gpa.dupe(u8, (try self.lookup(idx)).name) else try decodeHpackString(gpa, block, &pos);
                defer gpa.free(name);
                const val = try decodeHpackString(gpa, block, &pos);
                defer gpa.free(val);
                try self.insertDynamic(name, val);
                try appendOwned(&out, gpa, name, val);
            } else if ((b & 0x20) != 0) {
                // Dynamic Table Size Update (001xxxxx)
                const new_sz = try decodeHpackInt(block, &pos, 5);
                if (new_sz > 65536) return error.HpackMalformed;
                self.max_table_size = new_sz;
                while (self.current_size > self.max_table_size and self.dynamic.items.len > 0) {
                    const old = self.dynamic.pop().?;
                    self.current_size -= (old.name.len + old.value.len + 32);
                    old.deinit(self.gpa);
                }
            } else {
                // Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                const idx = try decodeHpackInt(block, &pos, 4);
                const name = if (idx > 0) try gpa.dupe(u8, (try self.lookup(idx)).name) else try decodeHpackString(gpa, block, &pos);
                defer gpa.free(name);
                const val = try decodeHpackString(gpa, block, &pos);
                defer gpa.free(val);
                try appendOwned(&out, gpa, name, val);
            }
        }
        return out;
    }
};

fn appendOwned(list: *std.ArrayList(OwnedHeader), gpa: Allocator, name: []const u8, value: []const u8) Allocator.Error!void {
    const nd = try gpa.dupe(u8, name);
    errdefer gpa.free(nd);
    const vd = try gpa.dupe(u8, value);
    errdefer gpa.free(vd);
    try list.append(gpa, .{ .name = nd, .value = vd });
}

fn decodeHpackInt(data: []const u8, pos: *usize, prefix_bits: u4) H2Error!usize {
    if (pos.* >= data.len) return error.HpackMalformed;
    const mask: u8 = @intCast((@as(u16, 1) << @intCast(prefix_bits)) - 1);
    var val: usize = data[pos.*] & mask;
    pos.* += 1;
    if (val < mask) return val;
    var m: u6 = 0;
    while (true) {
        if (pos.* >= data.len) return error.HpackMalformed;
        const b = data[pos.*];
        pos.* += 1;
        if (m >= 28) return error.HpackMalformed;
        val += (@as(usize, b & 0x7F) << m);
        if ((b & 0x80) == 0) return val;
        m += 7;
    }
}

fn decodeHpackString(gpa: Allocator, data: []const u8, pos: *usize) H2Error![]u8 {
    if (pos.* >= data.len) return error.HpackMalformed;
    const is_huffman = (data[pos.*] & 0x80) != 0;
    const len = try decodeHpackInt(data, pos, 7);
    if (len > data.len - pos.*) return error.HpackMalformed;
    const raw = data[pos.*..][0..len];
    pos.* += len;
    if (!is_huffman) return gpa.dupe(u8, raw);
    return decodeHuffman(gpa, raw);
}

// RFC 7541 Appendix B Huffman codes for ASCII bytes (0..127) + EOS check.
const HuffSym = struct { code: u32, bits: u5 };

// Compact exact RFC 7541 Appendix B code table for printable/control ASCII 0..127.
const huff_ascii = [128]HuffSym{
    .{ .code = 0x1ff8, .bits = 13 },    .{ .code = 0x7fffd8, .bits = 23 },   .{ .code = 0xfffffe2, .bits = 28 },  .{ .code = 0xfffffe3, .bits = 28 },
    .{ .code = 0xfffffe4, .bits = 28 }, .{ .code = 0xfffffe5, .bits = 28 },  .{ .code = 0xfffffe6, .bits = 28 },  .{ .code = 0xfffffe7, .bits = 28 },
    .{ .code = 0xfffffe8, .bits = 28 }, .{ .code = 0xffffea, .bits = 24 },   .{ .code = 0x3ffffffc, .bits = 30 }, .{ .code = 0xfffffe9, .bits = 28 },
    .{ .code = 0xfffffea, .bits = 28 }, .{ .code = 0x3ffffffd, .bits = 30 }, .{ .code = 0xfffffeb, .bits = 28 },  .{ .code = 0xfffffec, .bits = 28 },
    .{ .code = 0xfffffed, .bits = 28 }, .{ .code = 0xfffffee, .bits = 28 },  .{ .code = 0xfffffef, .bits = 28 },  .{ .code = 0xffffff0, .bits = 28 },
    .{ .code = 0xffffff1, .bits = 28 }, .{ .code = 0xffffff2, .bits = 28 },  .{ .code = 0x3ffffffe, .bits = 30 }, .{ .code = 0xffffff3, .bits = 28 },
    .{ .code = 0xffffff4, .bits = 28 }, .{ .code = 0xffffff5, .bits = 28 },  .{ .code = 0xffffff6, .bits = 28 },  .{ .code = 0xffffff7, .bits = 28 },
    .{ .code = 0xffffff8, .bits = 28 }, .{ .code = 0xffffff9, .bits = 28 },  .{ .code = 0xffffffa, .bits = 28 },  .{ .code = 0xffffffb, .bits = 28 },
    .{ .code = 0x14, .bits = 6 },       .{ .code = 0x3f8, .bits = 10 },      .{ .code = 0x3f9, .bits = 10 },      .{ .code = 0xffa, .bits = 12 },
    .{ .code = 0x1ff9, .bits = 13 },    .{ .code = 0x15, .bits = 6 },        .{ .code = 0xf8, .bits = 8 },        .{ .code = 0x7fa, .bits = 11 },
    .{ .code = 0x3fa, .bits = 10 },     .{ .code = 0x3fb, .bits = 10 },      .{ .code = 0xf9, .bits = 8 },        .{ .code = 0x7fb, .bits = 11 },
    .{ .code = 0xfa, .bits = 8 },       .{ .code = 0x16, .bits = 6 },        .{ .code = 0x17, .bits = 6 },        .{ .code = 0x18, .bits = 6 },
    .{ .code = 0x0, .bits = 5 },        .{ .code = 0x1, .bits = 5 },         .{ .code = 0x2, .bits = 5 },         .{ .code = 0x19, .bits = 6 },
    .{ .code = 0x1a, .bits = 6 },       .{ .code = 0x1b, .bits = 6 },        .{ .code = 0x1c, .bits = 6 },        .{ .code = 0x1d, .bits = 6 },
    .{ .code = 0x1e, .bits = 6 },       .{ .code = 0x1f, .bits = 6 },        .{ .code = 0x5c, .bits = 7 },        .{ .code = 0xfb, .bits = 8 },
    .{ .code = 0x7ffc, .bits = 15 },    .{ .code = 0x20, .bits = 6 },        .{ .code = 0xffb, .bits = 12 },      .{ .code = 0x3fc, .bits = 10 },
    .{ .code = 0x1ffa, .bits = 13 },    .{ .code = 0x21, .bits = 6 },        .{ .code = 0x5d, .bits = 7 },        .{ .code = 0x5e, .bits = 7 },
    .{ .code = 0x5f, .bits = 7 },       .{ .code = 0x60, .bits = 7 },        .{ .code = 0x61, .bits = 7 },        .{ .code = 0x62, .bits = 7 },
    .{ .code = 0x63, .bits = 7 },       .{ .code = 0x64, .bits = 7 },        .{ .code = 0x65, .bits = 7 },        .{ .code = 0x66, .bits = 7 },
    .{ .code = 0x67, .bits = 7 },       .{ .code = 0x68, .bits = 7 },        .{ .code = 0x69, .bits = 7 },        .{ .code = 0x6a, .bits = 7 },
    .{ .code = 0x6b, .bits = 7 },       .{ .code = 0x6c, .bits = 7 },        .{ .code = 0x6d, .bits = 7 },        .{ .code = 0x6e, .bits = 7 },
    .{ .code = 0x6f, .bits = 7 },       .{ .code = 0x70, .bits = 7 },        .{ .code = 0x71, .bits = 7 },        .{ .code = 0x72, .bits = 7 },
    .{ .code = 0xfc, .bits = 8 },       .{ .code = 0x73, .bits = 7 },        .{ .code = 0xfd, .bits = 8 },        .{ .code = 0x1ffb, .bits = 13 },
    .{ .code = 0x7fff0, .bits = 19 },   .{ .code = 0x1ffc, .bits = 13 },     .{ .code = 0x3ffc, .bits = 14 },     .{ .code = 0x22, .bits = 6 },
    .{ .code = 0x7ffd, .bits = 15 },    .{ .code = 0x3, .bits = 5 },         .{ .code = 0x23, .bits = 6 },        .{ .code = 0x4, .bits = 5 },
    .{ .code = 0x24, .bits = 6 },       .{ .code = 0x5, .bits = 5 },         .{ .code = 0x25, .bits = 6 },        .{ .code = 0x26, .bits = 6 },
    .{ .code = 0x27, .bits = 6 },       .{ .code = 0x6, .bits = 5 },         .{ .code = 0x74, .bits = 7 },        .{ .code = 0x75, .bits = 7 },
    .{ .code = 0x28, .bits = 6 },       .{ .code = 0x29, .bits = 6 },        .{ .code = 0x2a, .bits = 6 },        .{ .code = 0x7, .bits = 5 },
    .{ .code = 0x2b, .bits = 6 },       .{ .code = 0x76, .bits = 7 },        .{ .code = 0x2c, .bits = 6 },        .{ .code = 0x8, .bits = 5 },
    .{ .code = 0x9, .bits = 5 },        .{ .code = 0x2d, .bits = 6 },        .{ .code = 0x77, .bits = 7 },        .{ .code = 0x78, .bits = 7 },
    .{ .code = 0x79, .bits = 7 },       .{ .code = 0x7a, .bits = 7 },        .{ .code = 0x7b, .bits = 7 },        .{ .code = 0x7ffe, .bits = 15 },
    .{ .code = 0x7fc, .bits = 11 },     .{ .code = 0x3ffd, .bits = 14 },     .{ .code = 0x1ffd, .bits = 13 },     .{ .code = 0xffffffc, .bits = 28 },
};

fn decodeHuffman(gpa: Allocator, raw: []const u8) H2Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var acc: u64 = 0;
    var nbits: u6 = 0;
    for (raw) |byte| {
        acc = (acc << 8) | byte;
        nbits += 8;
        while (nbits >= 5) {
            var matched = false;
            for (huff_ascii, 0..) |sym, ch| {
                if (nbits >= sym.bits) {
                    const shift: u6 = nbits - sym.bits;
                    const cand = (acc >> shift) & ((@as(u64, 1) << sym.bits) - 1);
                    if (cand == sym.code) {
                        try out.append(gpa, @intCast(ch));
                        nbits -= sym.bits;
                        acc &= (@as(u64, 1) << nbits) - 1;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                if (nbits > 30) return error.HpackMalformed;
                break;
            }
        }
    }
    if (nbits > 7) return error.HpackMalformed;
    const pad_mask: u64 = (@as(u64, 1) << nbits) - 1;
    if ((acc & pad_mask) != pad_mask) return error.HpackMalformed;
    return out.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Stream helpers & HTTP/2 Connection (client + server frame I/O)
// ---------------------------------------------------------------------------

pub fn writeAllStream(stream: *const Io.net.Stream, io: Io, data: []const u8) H2Error!void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    w.interface.writeAll(data) catch return error.IoFailed;
    w.interface.flush() catch return error.IoFailed;
}

pub fn readExactStream(stream: *const Io.net.Stream, io: Io, dst: []u8) H2Error!void {
    var got: usize = 0;
    while (got < dst.len) {
        var iov = [_][]u8{dst[got..]};
        const n = stream.read(io, &iov) catch return error.IoFailed;
        if (n == 0) return error.EndOfStream;
        got += n;
    }
}

pub const Frame = struct {
    header: FrameHeader,
    payload: []u8,

    pub fn deinit(self: Frame, gpa: Allocator) void {
        gpa.free(self.payload);
    }
};

pub fn writeFrame(stream: *const Io.net.Stream, io: Io, header: FrameHeader, payload: []const u8) H2Error!void {
    std.debug.assert(payload.len == header.length);
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    const hdr_bytes = header.encode();
    w.interface.writeAll(&hdr_bytes) catch return error.IoFailed;
    if (payload.len > 0) w.interface.writeAll(payload) catch return error.IoFailed;
    w.interface.flush() catch return error.IoFailed;
}

pub fn readFrame(stream: *const Io.net.Stream, io: Io, gpa: Allocator) H2Error!Frame {
    var hdr_raw: [FRAME_HEADER_LEN]u8 = undefined;
    try readExactStream(stream, io, &hdr_raw);
    const hdr = FrameHeader.decode(&hdr_raw);
    if (hdr.length > MAX_SAFE_FRAME_LEN) return error.FrameTooLarge;
    const payload = try gpa.alloc(u8, hdr.length);
    errdefer gpa.free(payload);
    if (hdr.length > 0) try readExactStream(stream, io, payload);
    return .{ .header = hdr, .payload = payload };
}

pub const GrpcCallResult = struct {
    payload: []u8,
    grpc_status: u32,

    pub fn deinit(self: GrpcCallResult, gpa: Allocator) void {
        gpa.free(self.payload);
    }
};

/// Persistent HTTP/2 client connection supporting unary and streaming gRPC calls.
pub const H2ClientConn = struct {
    gpa: Allocator,
    stream: Io.net.Stream,
    authority: []u8,
    mutex: Io.Mutex = .init,
    next_stream_id: u31 = 1,
    rx_window_consumed: u32 = 0,
    hpack: HpackDecoder,

    pub fn connect(gpa: Allocator, io: Io, addr_str: []const u8) H2Error!*H2ClientConn {
        const addr = Io.net.IpAddress.parseLiteral(addr_str) catch return error.IoFailed;
        const tcp = addr.connect(io, .{ .mode = .stream, .protocol = .tcp }) catch return error.IoFailed;
        errdefer tcp.close(io);
        harden.setTcpNoDelay(tcp.socket.handle);

        const self = try gpa.create(H2ClientConn);
        errdefer gpa.destroy(self);
        const auth_dup = try gpa.dupe(u8, addr_str);
        errdefer gpa.free(auth_dup);
        self.* = .{
            .gpa = gpa,
            .stream = tcp,
            .authority = auth_dup,
            .hpack = HpackDecoder.init(gpa),
        };
        errdefer self.hpack.deinit();

        // Send HTTP/2 client connection preface + initial SETTINGS (16 MiB window).
        try writeAllStream(&self.stream, io, CLIENT_PREFACE);
        var settings: [12]u8 = undefined;
        // SETTINGS_INITIAL_WINDOW_SIZE (0x4) = 4 MiB
        std.mem.writeInt(u16, settings[0..2], 0x0004, .big);
        std.mem.writeInt(u32, settings[2..6], 4 * 1024 * 1024, .big);
        // SETTINGS_MAX_FRAME_SIZE (0x5) = 1 MiB
        std.mem.writeInt(u16, settings[6..8], 0x0005, .big);
        std.mem.writeInt(u32, settings[8..12], 1024 * 1024, .big);
        try writeFrame(&self.stream, io, .{
            .length = settings.len,
            .frame_type = .settings,
            .flags = 0,
            .stream_id = 0,
        }, &settings);
        // Connection-level WINDOW_UPDATE (+4 MiB) so large Scan responses never stall.
        var wu: [4]u8 = undefined;
        std.mem.writeInt(u32, &wu, 4 * 1024 * 1024, .big);
        try writeFrame(&self.stream, io, .{
            .length = 4,
            .frame_type = .window_update,
            .flags = 0,
            .stream_id = 0,
        }, &wu);
        return self;
    }

    pub fn close(self: *H2ClientConn, io: Io) void {
        self.stream.close(io);
        self.hpack.deinit();
        self.gpa.free(self.authority);
        self.gpa.destroy(self);
    }

    /// Execute one unary gRPC RPC (`path` e.g. `/tikvpb.Tikv/KvGet`) over HTTP/2.
    pub fn unaryCall(self: *H2ClientConn, io: Io, gpa: Allocator, path: []const u8, req_proto: []const u8) H2Error!GrpcCallResult {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const sid = self.next_stream_id;
        self.next_stream_id += 2;

        // 1+2. Coalesce HEADERS + DATA into a SINGLE TCP write for small unary RPCs
        //      so request dispatch never splits across 2 syscalls/packets!
        const hdr_block = try encodeGrpcRequestHeaders(gpa, "http", self.authority, path);
        defer gpa.free(hdr_block);
        const grpc_req = try encodeGrpcMessage(gpa, req_proto);
        defer gpa.free(grpc_req);

        if (grpc_req.len <= DEFAULT_MAX_FRAME_SIZE) {
            const total = FRAME_HEADER_LEN + hdr_block.len + FRAME_HEADER_LEN + grpc_req.len;
            const coalesced = try gpa.alloc(u8, total);
            defer gpa.free(coalesced);
            const h1 = (FrameHeader{
                .length = @intCast(hdr_block.len),
                .frame_type = .headers,
                .flags = FLAG_END_HEADERS,
                .stream_id = sid,
            }).encode();
            const h2 = (FrameHeader{
                .length = @intCast(grpc_req.len),
                .frame_type = .data,
                .flags = FLAG_END_STREAM,
                .stream_id = sid,
            }).encode();
            var p: usize = 0;
            @memcpy(coalesced[p..][0..FRAME_HEADER_LEN], &h1);
            p += FRAME_HEADER_LEN;
            @memcpy(coalesced[p..][0..hdr_block.len], hdr_block);
            p += hdr_block.len;
            @memcpy(coalesced[p..][0..FRAME_HEADER_LEN], &h2);
            p += FRAME_HEADER_LEN;
            @memcpy(coalesced[p..][0..grpc_req.len], grpc_req);
            try writeAllStream(&self.stream, io, coalesced);
        } else {
            try writeFrame(&self.stream, io, .{
                .length = @intCast(hdr_block.len),
                .frame_type = .headers,
                .flags = FLAG_END_HEADERS,
                .stream_id = sid,
            }, hdr_block);
            try self.sendDataChunked(io, sid, grpc_req, true);
        }

        // 3. Read frames until END_STREAM on `sid`, servicing control frames
        //    (SETTINGS, PING, WINDOW_UPDATE) seamlessly inline.
        var data_buf: std.ArrayList(u8) = .empty;
        defer data_buf.deinit(gpa);
        var grpc_status: u32 = 0;
        var stream_rx_consumed: u32 = 0;

        while (true) {
            const frame = try readFrame(&self.stream, io, gpa);
            defer frame.deinit(gpa);

            switch (frame.header.frame_type) {
                .settings => {
                    if ((frame.header.flags & FLAG_ACK) == 0) {
                        try writeFrame(&self.stream, io, .{
                            .length = 0,
                            .frame_type = .settings,
                            .flags = FLAG_ACK,
                            .stream_id = 0,
                        }, &.{});
                    }
                },
                .ping => {
                    if ((frame.header.flags & FLAG_ACK) == 0 and frame.payload.len == 8) {
                        try writeFrame(&self.stream, io, .{
                            .length = 8,
                            .frame_type = .ping,
                            .flags = FLAG_ACK,
                            .stream_id = 0,
                        }, frame.payload);
                    }
                },
                .window_update => {},
                .goaway => return error.GoAway,
                .rst_stream => {
                    if (frame.header.stream_id == sid) return error.StreamReset;
                },
                .headers => {
                    if (frame.header.stream_id != sid) continue;
                    const block = stripHeaderPaddingAndPriority(frame.header.flags, frame.payload) catch return error.ProtocolError;
                    var hdrs = try self.hpack.decodeBlock(gpa, block);
                    defer {
                        for (hdrs.items) |h| h.deinit(gpa);
                        hdrs.deinit(gpa);
                    }
                    for (hdrs.items) |h| {
                        if (std.mem.eql(u8, h.name, "grpc-status")) {
                            grpc_status = std.fmt.parseInt(u32, h.value, 10) catch 2;
                        }
                    }
                    if ((frame.header.flags & FLAG_END_STREAM) != 0) break;
                },
                .data => {
                    if (frame.header.stream_id != sid) continue;
                    const chunk = stripDataPadding(frame.header.flags, frame.payload) catch return error.ProtocolError;
                    try data_buf.appendSlice(gpa, chunk);
                    const flen: u32 = @intCast(frame.payload.len);
                    self.rx_window_consumed +|= flen;
                    stream_rx_consumed +|= flen;
                    // Batch connection WINDOW_UPDATE every 1 MiB (out of 4 MiB window) instead of per-frame!
                    if (self.rx_window_consumed >= 1024 * 1024) {
                        var wu: [4]u8 = undefined;
                        std.mem.writeInt(u32, &wu, self.rx_window_consumed, .big);
                        self.rx_window_consumed = 0;
                        try writeFrame(&self.stream, io, .{
                            .length = 4,
                            .frame_type = .window_update,
                            .flags = 0,
                            .stream_id = 0,
                        }, &wu);
                    }
                    // RFC 7540 §6.9: MUST also replenish per-stream window on large responses (> 4 MiB)!
                    if ((frame.header.flags & FLAG_END_STREAM) == 0 and stream_rx_consumed >= 1024 * 1024) {
                        var swu: [4]u8 = undefined;
                        std.mem.writeInt(u32, &swu, stream_rx_consumed, .big);
                        stream_rx_consumed = 0;
                        try writeFrame(&self.stream, io, .{
                            .length = 4,
                            .frame_type = .window_update,
                            .flags = 0,
                            .stream_id = sid,
                        }, &swu);
                    }
                    if ((frame.header.flags & FLAG_END_STREAM) != 0) break;
                },
                else => {},
            }
        }

        if (grpc_status != 0) {
            return .{ .payload = try gpa.alloc(u8, 0), .grpc_status = grpc_status };
        }
        if (data_buf.items.len == 0) {
            return .{ .payload = try gpa.alloc(u8, 0), .grpc_status = 0 };
        }
        const dec = try decodeGrpcMessage(data_buf.items);
        return .{
            .payload = try gpa.dupe(u8, dec.payload),
            .grpc_status = 0,
        };
    }

    fn sendDataChunked(self: *H2ClientConn, io: Io, sid: u31, payload: []const u8, end_stream: bool) H2Error!void {
        var pos: usize = 0;
        while (true) {
            const rem = payload.len - pos;
            const take = @min(rem, DEFAULT_MAX_FRAME_SIZE);
            const is_last = (pos + take == payload.len);
            const flags: u8 = if (is_last and end_stream) FLAG_END_STREAM else 0;
            try writeFrame(&self.stream, io, .{
                .length = @intCast(take),
                .frame_type = .data,
                .flags = flags,
                .stream_id = sid,
            }, payload[pos..][0..take]);
            pos += take;
            if (is_last) break;
        }
    }
};

pub fn stripDataPadding(flags: u8, payload: []const u8) H2Error![]const u8 {
    if ((flags & FLAG_PADDED) == 0) return payload;
    if (payload.len == 0) return error.ProtocolError;
    const pad = payload[0];
    if (1 + @as(usize, pad) > payload.len) return error.ProtocolError;
    return payload[1 .. payload.len - pad];
}

pub fn stripHeaderPaddingAndPriority(flags: u8, payload: []const u8) H2Error![]const u8 {
    var start: usize = 0;
    var end: usize = payload.len;
    if ((flags & FLAG_PADDED) != 0) {
        if (payload.len == 0) return error.ProtocolError;
        const pad = payload[0];
        start = 1;
        if (start + @as(usize, pad) > end) return error.ProtocolError;
        end -= pad;
    }
    if ((flags & FLAG_PRIORITY) != 0) {
        if (end - start < 5) return error.ProtocolError;
        start += 5;
    }
    return payload[start..end];
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "HTTP/2 FrameHeader, gRPC envelope, and HPACK round-trip cleanly" {
    const gpa = testing.allocator;

    const hdr: FrameHeader = .{ .length = 12345, .frame_type = .headers, .flags = FLAG_END_HEADERS | FLAG_END_STREAM, .stream_id = 7 };
    const raw = hdr.encode();
    try testing.expectEqual(hdr, FrameHeader.decode(&raw));

    const env = try encodeGrpcMessage(gpa, "hello-tikv");
    defer gpa.free(env);
    const dec = try decodeGrpcMessage(env);
    try testing.expectEqualStrings("hello-tikv", dec.payload);
    try testing.expectEqual(env.len, dec.consumed);

    const hblock = try encodeGrpcRequestHeaders(gpa, "http", "127.0.0.1:20160", "/tikvpb.Tikv/KvPrewrite");
    defer gpa.free(hblock);
    var decoder = HpackDecoder.init(gpa);
    defer decoder.deinit();
    var decoded = try decoder.decodeBlock(gpa, hblock);
    defer {
        for (decoded.items) |h| h.deinit(gpa);
        decoded.deinit(gpa);
    }
    try testing.expectEqual(@as(usize, 6), decoded.items.len);
    try testing.expectEqualStrings(":method", decoded.items[0].name);
    try testing.expectEqualStrings("POST", decoded.items[0].value);
    try testing.expectEqualStrings(":path", decoded.items[2].name);
    try testing.expectEqualStrings("/tikvpb.Tikv/KvPrewrite", decoded.items[2].value);
    try testing.expectEqualStrings("content-type", decoded.items[4].name);
    try testing.expectEqualStrings("application/grpc", decoded.items[4].value);

    // Verify RFC 7541 Appendix C.4 Huffman decoding ("www.example.com" = f1e3 c2e5 f23a 6ba0 ab90 f4ff).
    const huff_www = try decodeHuffman(gpa, &.{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff });
    defer gpa.free(huff_www);
    try testing.expectEqualStrings("www.example.com", huff_www);
}

test "H2ClientConn: large >4 MiB unary response sends per-stream WINDOW_UPDATE and never deadlocks" {
    const gpa = testing.allocator;
    const io = testing.io;
    const linux = std.os.linux;

    const bind_addr = try Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const PAYLOAD_LEN: usize = 5 * 1024 * 1024; // > 4 MiB SETTINGS_INITIAL_WINDOW_SIZE

    const ServerCtx = struct {
        srv: *Io.net.Server,
        gpa: Allocator,
        saw_stream_wu: std.atomic.Value(bool) = .init(false),

        fn run(ctx: *@This()) void {
            const sio = testing.io;
            var stream = ctx.srv.accept(sio) catch return;
            defer stream.close(sio);

            // 1. Read client HTTP/2 preface.
            var pre: [CLIENT_PREFACE.len]u8 = undefined;
            readExactStream(&stream, sio, &pre) catch return;

            // 2. Read client SETTINGS, initial conn WINDOW_UPDATE, HEADERS, DATA.
            var conn_win: i64 = 65535;
            var init_stream_win: i64 = 65535;
            var req_sid: u31 = 0;
            while (true) {
                const f = readFrame(&stream, sio, ctx.gpa) catch return;
                defer f.deinit(ctx.gpa);
                switch (f.header.frame_type) {
                    .settings => {
                        if ((f.header.flags & FLAG_ACK) == 0) {
                            var off: usize = 0;
                            while (off + 6 <= f.payload.len) : (off += 6) {
                                const id = std.mem.readInt(u16, f.payload[off..][0..2], .big);
                                const val = std.mem.readInt(u32, f.payload[off + 2 ..][0..4], .big);
                                if (id == 0x0004) init_stream_win = @intCast(val);
                            }
                            writeFrame(&stream, sio, .{ .length = 0, .frame_type = .settings, .flags = FLAG_ACK, .stream_id = 0 }, &.{}) catch return;
                        }
                    },
                    .window_update => {
                        if (f.payload.len == 4) {
                            const inc = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7FFF_FFFF;
                            if (f.header.stream_id == 0) conn_win += @intCast(inc);
                        }
                    },
                    .headers => {
                        req_sid = f.header.stream_id;
                        if ((f.header.flags & FLAG_END_STREAM) != 0) break;
                    },
                    .data => {
                        if ((f.header.flags & FLAG_END_STREAM) != 0) break;
                    },
                    else => {},
                }
            }

            // 3. Send response HEADERS, then stream 5 MiB gRPC message enforcing BOTH conn & stream flow control!
            const rh = encodeGrpcResponseHeaders(ctx.gpa) catch return;
            defer ctx.gpa.free(rh);
            writeFrame(&stream, sio, .{ .length = @intCast(rh.len), .frame_type = .headers, .flags = FLAG_END_HEADERS, .stream_id = req_sid }, rh) catch return;

            const body = ctx.gpa.alloc(u8, PAYLOAD_LEN) catch return;
            defer ctx.gpa.free(body);
            @memset(body, 0xAB);
            const grpc_msg = encodeGrpcMessage(ctx.gpa, body) catch return;
            defer ctx.gpa.free(grpc_msg);

            var stream_win: i64 = init_stream_win;
            var pos: usize = 0;
            while (pos < grpc_msg.len) {
                const take = @min(grpc_msg.len - pos, 64 * 1024);
                while (stream_win < @as(i64, @intCast(take)) or conn_win < @as(i64, @intCast(take))) {
                    var pfd = [_]linux.pollfd{.{ .fd = stream.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
                    const prc = linux.poll(&pfd, 1, 250);
                    if (prc <= 0) {
                        // Timed out waiting for client WINDOW_UPDATE -> send RST_STREAM so client fails cleanly!
                        var rst: [4]u8 = undefined;
                        std.mem.writeInt(u32, &rst, 3, .big); // FLOW_CONTROL_ERROR
                        writeFrame(&stream, sio, .{ .length = 4, .frame_type = .rst_stream, .flags = 0, .stream_id = req_sid }, &rst) catch {};
                        return;
                    }
                    const f = readFrame(&stream, sio, ctx.gpa) catch return;
                    defer f.deinit(ctx.gpa);
                    if (f.header.frame_type == .window_update and f.payload.len == 4) {
                        const inc = std.mem.readInt(u32, f.payload[0..4], .big) & 0x7FFF_FFFF;
                        if (f.header.stream_id == 0) {
                            conn_win += @intCast(inc);
                        } else if (f.header.stream_id == req_sid) {
                            stream_win += @intCast(inc);
                            ctx.saw_stream_wu.store(true, .release);
                        }
                    }
                }
                writeFrame(&stream, sio, .{
                    .length = @intCast(take),
                    .frame_type = .data,
                    .flags = 0,
                    .stream_id = req_sid,
                }, grpc_msg[pos..][0..take]) catch return;
                stream_win -= @intCast(take);
                conn_win -= @intCast(take);
                pos += take;
            }
            const tr = encodeGrpcTrailers(ctx.gpa, 0, "") catch return;
            defer ctx.gpa.free(tr);
            writeFrame(&stream, sio, .{ .length = @intCast(tr.len), .frame_type = .headers, .flags = FLAG_END_HEADERS | FLAG_END_STREAM, .stream_id = req_sid }, tr) catch return;
            // Drain client WINDOW_UPDATEs until client closes cleanly (avoid TCP RST mid-read!).
            while (true) {
                var pfd = [_]linux.pollfd{.{ .fd = stream.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
                if (linux.poll(&pfd, 1, 2000) <= 0) break;
                const f = readFrame(&stream, sio, ctx.gpa) catch break;
                f.deinit(ctx.gpa);
            }
        }
    };

    var sctx: ServerCtx = .{ .srv = &server, .gpa = gpa };
    const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});
    defer th.join();

    var addr_buf: [64]u8 = undefined;
    const addr_str = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{port});
    const conn = try H2ClientConn.connect(gpa, io, addr_str);
    defer conn.close(io);

    const res = try conn.unaryCall(io, gpa, "/tikvpb.Tikv/KvScan", "req");
    defer res.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), res.grpc_status);
    try testing.expectEqual(PAYLOAD_LEN, res.payload.len);
    try testing.expect(sctx.saw_stream_wu.load(.acquire));
}

fn h2DecodersFuzz(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    if (input.len >= FRAME_HEADER_LEN) {
        _ = FrameHeader.decode(input[0..FRAME_HEADER_LEN]);
    }
    _ = decodeGrpcMessage(input) catch {};
    var dec = HpackDecoder.init(gpa);
    defer dec.deinit();
    if (dec.decodeBlock(gpa, input)) |*hdrs| {
        var m = hdrs.*;
        for (m.items) |h| h.deinit(gpa);
        m.deinit(gpa);
    } else |_| {}
    if (decodeHuffman(gpa, input)) |h| gpa.free(h) else |_| {}
}

test "fuzz: HTTP/2 frame, gRPC envelope, HPACK, and Huffman decoders are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, h2DecodersFuzz, .{
        .corpus = &.{
            fuzzkit.slice(&.{ 0x83, 0x86, 0x04, 0x04, '/', 'p', 'd', '!' }),
            fuzzkit.slice(&.{ 0x00, 0x00, 0x00, 0x00, 0x02, 'o', 'k' }),
        },
    });
}
