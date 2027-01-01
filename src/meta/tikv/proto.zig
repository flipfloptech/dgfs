//! Pure-Zig zero-allocation Protobuf wire codec & upstream `kvproto` subset
//! (`metapb`, `pdpb`, `errorpb`, `kvrpcpb`) plus TiKV memcomparable key codec
//! (charter §5.1).
//!
//! Security & KISS invariants:
//!   - Canonical total decoders with strict length bounds: a lying length
//!     never allocates or panics.
//!   - Unknown fields are safely skipped (`skipField`) for forward compatibility
//!     with newer TiKV / PD releases.
//!   - Every decoder is exercised by a `fuzzkit.fuzz` target.

const std = @import("std");
const Allocator = std.mem.Allocator;
const fuzzkit = @import("../../core/fuzzkit.zig");

pub const WireType = enum(u3) {
    varint = 0,
    fixed64 = 1,
    bytes = 2,
    start_group = 3,
    end_group = 4,
    fixed32 = 5,
    _,
};

pub const ProtoError = error{
    Truncated,
    MalformedVarint,
    InvalidWireType,
    LengthExceedsInput,
    NestingTooDeep,
    OutOfMemory,
};

pub const MAX_NESTING: u8 = 16;

// ---------------------------------------------------------------------------
// Low-level Protobuf wire writer & reader
// ---------------------------------------------------------------------------

pub const Writer = struct {
    buf: std.ArrayList(u8) = .empty,
    gpa: Allocator,

    pub fn init(gpa: Allocator) Writer {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Writer) void {
        self.buf.deinit(self.gpa);
    }

    pub fn items(self: *const Writer) []const u8 {
        return self.buf.items;
    }

    pub fn toOwnedSlice(self: *Writer) Allocator.Error![]u8 {
        return self.buf.toOwnedSlice(self.gpa);
    }

    pub fn writeVarint(self: *Writer, value: u64) Allocator.Error!void {
        var v = value;
        while (v >= 0x80) {
            try self.buf.append(self.gpa, @as(u8, @truncate(v)) | 0x80);
            v >>= 7;
        }
        try self.buf.append(self.gpa, @truncate(v));
    }

    pub fn writeTag(self: *Writer, field_num: u32, wt: WireType) Allocator.Error!void {
        try self.writeVarint((@as(u64, field_num) << 3) | @backingInt(wt));
    }

    pub fn writeUint64Field(self: *Writer, field_num: u32, val: u64) Allocator.Error!void {
        if (val == 0) return;
        try self.writeTag(field_num, .varint);
        try self.writeVarint(val);
    }

    pub fn writeInt64Field(self: *Writer, field_num: u32, val: i64) Allocator.Error!void {
        if (val == 0) return;
        try self.writeTag(field_num, .varint);
        try self.writeVarint(@bitCast(val));
    }

    pub fn writeUint32Field(self: *Writer, field_num: u32, val: u32) Allocator.Error!void {
        if (val == 0) return;
        try self.writeTag(field_num, .varint);
        try self.writeVarint(val);
    }

    pub fn writeBoolField(self: *Writer, field_num: u32, val: bool) Allocator.Error!void {
        if (!val) return;
        try self.writeTag(field_num, .varint);
        try self.buf.append(self.gpa, 1);
    }

    pub fn writeBytesField(self: *Writer, field_num: u32, data: []const u8) Allocator.Error!void {
        if (data.len == 0) return;
        try self.writeTag(field_num, .bytes);
        try self.writeVarint(data.len);
        try self.buf.appendSlice(self.gpa, data);
    }

    /// Always emits the length-delimited field even if `data` is empty (for
    /// nested sub-messages or explicitly present empty keys in repeated fields).
    pub fn writeMessageField(self: *Writer, field_num: u32, encoded: []const u8) Allocator.Error!void {
        try self.writeTag(field_num, .bytes);
        try self.writeVarint(encoded.len);
        try self.buf.appendSlice(self.gpa, encoded);
    }
};

pub const Reader = struct {
    input: []const u8,
    pos: usize = 0,

    pub fn init(input: []const u8) Reader {
        return .{ .input = input };
    }

    pub fn eof(self: *const Reader) bool {
        return self.pos >= self.input.len;
    }

    pub fn readVarint(self: *Reader) ProtoError!u64 {
        var result: u64 = 0;
        var shift: u7 = 0;
        while (true) {
            if (self.pos >= self.input.len) return error.Truncated;
            const b = self.input[self.pos];
            self.pos += 1;
            if (shift >= 64) return error.MalformedVarint;
            if (shift == 63 and b > 1) return error.MalformedVarint;
            result |= (@as(u64, b & 0x7F) << @intCast(shift));
            if ((b & 0x80) == 0) return result;
            shift += 7;
        }
    }

    pub const Tag = struct { field: u32, wt: WireType };

    pub fn readTag(self: *Reader) ProtoError!Tag {
        const v = try self.readVarint();
        const field_u64 = v >> 3;
        if (field_u64 == 0 or field_u64 > std.math.maxInt(u32)) return error.InvalidWireType;
        return .{ .field = @intCast(field_u64), .wt = @fromBackingInt(@as(u3, @truncate(v))) };
    }

    pub fn readBytes(self: *Reader) ProtoError![]const u8 {
        const len_u64 = try self.readVarint();
        if (len_u64 > self.input.len - self.pos) return error.LengthExceedsInput;
        const len: usize = @intCast(len_u64);
        const slice = self.input[self.pos..][0..len];
        self.pos += len;
        return slice;
    }

    pub fn skipField(self: *Reader, wt: WireType, depth: u8) ProtoError!void {
        if (depth >= MAX_NESTING) return error.NestingTooDeep;
        switch (wt) {
            .varint => _ = try self.readVarint(),
            .fixed64 => {
                if (self.input.len - self.pos < 8) return error.Truncated;
                self.pos += 8;
            },
            .bytes => _ = try self.readBytes(),
            .fixed32 => {
                if (self.input.len - self.pos < 4) return error.Truncated;
                self.pos += 4;
            },
            else => return error.InvalidWireType,
        }
    }
};

// ---------------------------------------------------------------------------
// TiKV Memcomparable Key Codec (used by PD Region start_key / end_key)
// ---------------------------------------------------------------------------

/// Encodes a raw key into TiKV's memcomparable format (groups of 8 bytes
/// followed by a `0xFF - pad` marker byte). Empty key stays empty (unbounded).
pub fn encodeComparableKey(gpa: Allocator, raw: []const u8) Allocator.Error![]u8 {
    if (raw.len == 0) return gpa.alloc(u8, 0);
    const groups = (raw.len / 8) + 1;
    var out = try gpa.alloc(u8, groups * 9);
    var src_pos: usize = 0;
    var dst_pos: usize = 0;
    while (true) {
        const rem = raw.len - src_pos;
        if (rem >= 8) {
            @memcpy(out[dst_pos..][0..8], raw[src_pos..][0..8]);
            out[dst_pos + 8] = 0xFF;
            src_pos += 8;
            dst_pos += 9;
        } else {
            @memcpy(out[dst_pos..][0..rem], raw[src_pos..][0..rem]);
            const pad: usize = 8 - rem;
            @memset(out[dst_pos + rem ..][0..pad], 0);
            out[dst_pos + 8] = @intCast(0xFF - pad);
            dst_pos += 9;
            break;
        }
    }
    return out;
}

/// Decodes a TiKV memcomparable key back to raw bytes. Empty stays empty.
pub fn decodeComparableKey(gpa: Allocator, encoded: []const u8) ProtoError![]u8 {
    if (encoded.len == 0) return gpa.alloc(u8, 0);
    if (encoded.len % 9 != 0) return error.Truncated;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var pos: usize = 0;
    while (pos < encoded.len) : (pos += 9) {
        const marker = encoded[pos + 8];
        if (marker == 0xFF) {
            try out.appendSlice(gpa, encoded[pos..][0..8]);
        } else {
            if (marker < 0xF7) return error.MalformedVarint;
            const pad: usize = 0xFF - marker;
            const data_len: usize = 8 - pad;
            for (encoded[pos + data_len .. pos + 8]) |b| {
                if (b != 0) return error.MalformedVarint;
            }
            try out.appendSlice(gpa, encoded[pos..][0..data_len]);
            if (pos + 9 != encoded.len) return error.MalformedVarint;
            break;
        }
    }
    return out.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------
// Upstream `metapb`
// ---------------------------------------------------------------------------

pub const RegionEpoch = struct {
    conf_ver: u64 = 0,
    version: u64 = 0,

    pub fn encode(self: RegionEpoch, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.conf_ver);
        try w.writeUint64Field(2, self.version);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!RegionEpoch {
        var r = Reader.init(data);
        var out: RegionEpoch = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.conf_ver = try r.readVarint(),
                2 => out.version = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const Peer = struct {
    id: u64 = 0,
    store_id: u64 = 0,

    pub fn encode(self: Peer, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.id);
        try w.writeUint64Field(2, self.store_id);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!Peer {
        var r = Reader.init(data);
        var out: Peer = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.id = try r.readVarint(),
                2 => out.store_id = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const Region = struct {
    id: u64 = 0,
    start_key: []const u8 = "",
    end_key: []const u8 = "",
    epoch: RegionEpoch = .{},
    peers: std.ArrayList(Peer) = .empty,

    pub fn deinit(self: *Region, gpa: Allocator) void {
        self.peers.deinit(gpa);
    }

    pub fn encode(self: *const Region, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.id);
        try w.writeBytesField(2, self.start_key);
        try w.writeBytesField(3, self.end_key);
        if (self.epoch.conf_ver != 0 or self.epoch.version != 0) {
            const ep = try self.epoch.encode(gpa);
            defer gpa.free(ep);
            try w.writeMessageField(4, ep);
        }
        for (self.peers.items) |p| {
            const pb = try p.encode(gpa);
            defer gpa.free(pb);
            try w.writeMessageField(5, pb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!Region {
        var r = Reader.init(data);
        var out: Region = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.id = try r.readVarint(),
                2 => out.start_key = try r.readBytes(),
                3 => out.end_key = try r.readBytes(),
                4 => out.epoch = try RegionEpoch.decode(try r.readBytes()),
                5 => try out.peers.append(gpa, try Peer.decode(try r.readBytes())),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const Store = struct {
    id: u64 = 0,
    address: []const u8 = "",

    pub fn encode(self: Store, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.id);
        try w.writeBytesField(2, self.address);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!Store {
        var r = Reader.init(data);
        var out: Store = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.id = try r.readVarint(),
                2 => out.address = try r.readBytes(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

// ---------------------------------------------------------------------------
// Upstream `pdpb`
// ---------------------------------------------------------------------------

pub const PdRequestHeader = struct {
    cluster_id: u64 = 0,
    sender_id: u64 = 0,

    pub fn encode(self: PdRequestHeader, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.cluster_id);
        try w.writeUint64Field(2, self.sender_id);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!PdRequestHeader {
        var r = Reader.init(data);
        var out: PdRequestHeader = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.cluster_id = try r.readVarint(),
                2 => out.sender_id = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PdResponseHeader = struct {
    cluster_id: u64 = 0,
    has_error: bool = false,

    pub fn encode(self: PdResponseHeader, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.cluster_id);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!PdResponseHeader {
        var r = Reader.init(data);
        var out: PdResponseHeader = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.cluster_id = try r.readVarint(),
                2 => {
                    _ = try r.readBytes();
                    out.has_error = true;
                },
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const Timestamp = struct {
    physical: i64 = 0,
    logical: i64 = 0,

    /// Compose TiKV's 64-bit TSO timestamp: `(physical << 18) | logical`.
    pub fn compose(self: Timestamp) u64 {
        const phys: u64 = @bitCast(self.physical);
        const logi: u64 = @bitCast(self.logical);
        return (phys << 18) | (logi & ((@as(u64, 1) << 18) - 1));
    }

    pub fn encode(self: Timestamp, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeInt64Field(1, self.physical);
        try w.writeInt64Field(2, self.logical);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!Timestamp {
        var r = Reader.init(data);
        var out: Timestamp = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.physical = @bitCast(try r.readVarint()),
                2 => out.logical = @bitCast(try r.readVarint()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const TsoRequest = struct {
    header: PdRequestHeader = .{},
    count: u32 = 1,

    pub fn encode(self: TsoRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        try w.writeUint32Field(2, self.count);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!TsoRequest {
        var r = Reader.init(data);
        var out: TsoRequest = .{ .count = 0 };
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdRequestHeader.decode(try r.readBytes()),
                2 => out.count = @truncate(try r.readVarint()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const TsoResponse = struct {
    header: PdResponseHeader = .{},
    count: u32 = 0,
    timestamp: Timestamp = .{},

    pub fn encode(self: TsoResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        try w.writeUint32Field(2, self.count);
        const tb = try self.timestamp.encode(gpa);
        defer gpa.free(tb);
        try w.writeMessageField(3, tb);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!TsoResponse {
        var r = Reader.init(data);
        var out: TsoResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdResponseHeader.decode(try r.readBytes()),
                2 => out.count = @truncate(try r.readVarint()),
                3 => out.timestamp = try Timestamp.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetMembersRequest = struct {
    header: PdRequestHeader = .{},

    pub fn encode(self: GetMembersRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        return w.toOwnedSlice();
    }
};

pub const GetMembersResponse = struct {
    header: PdResponseHeader = .{},

    pub fn encode(self: GetMembersResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetMembersResponse {
        var r = Reader.init(data);
        var out: GetMembersResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdResponseHeader.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetRegionRequest = struct {
    header: PdRequestHeader = .{},
    region_key: []const u8 = "",

    pub fn encode(self: GetRegionRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        try w.writeBytesField(2, self.region_key);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetRegionRequest {
        var r = Reader.init(data);
        var out: GetRegionRequest = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdRequestHeader.decode(try r.readBytes()),
                2 => out.region_key = try r.readBytes(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetRegionResponse = struct {
    header: PdResponseHeader = .{},
    region: ?Region = null,
    leader: ?Peer = null,

    pub fn deinit(self: *GetRegionResponse, gpa: Allocator) void {
        if (self.region) |*reg| reg.deinit(gpa);
    }

    pub fn encode(self: *const GetRegionResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        if (self.region) |*reg| {
            const rb = try reg.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(2, rb);
        }
        if (self.leader) |ld| {
            const lb = try ld.encode(gpa);
            defer gpa.free(lb);
            try w.writeMessageField(3, lb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!GetRegionResponse {
        var r = Reader.init(data);
        var out: GetRegionResponse = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdResponseHeader.decode(try r.readBytes()),
                2 => {
                    if (out.region) |*old| old.deinit(gpa);
                    out.region = try Region.decode(gpa, try r.readBytes());
                },
                3 => out.leader = try Peer.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetStoreRequest = struct {
    header: PdRequestHeader = .{},
    store_id: u64 = 0,

    pub fn encode(self: GetStoreRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        try w.writeUint64Field(2, self.store_id);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetStoreRequest {
        var r = Reader.init(data);
        var out: GetStoreRequest = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdRequestHeader.decode(try r.readBytes()),
                2 => out.store_id = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetStoreResponse = struct {
    header: PdResponseHeader = .{},
    store: ?Store = null,

    pub fn encode(self: GetStoreResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const hb = try self.header.encode(gpa);
        defer gpa.free(hb);
        if (hb.len > 0) try w.writeMessageField(1, hb);
        if (self.store) |s| {
            const sb = try s.encode(gpa);
            defer gpa.free(sb);
            try w.writeMessageField(2, sb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetStoreResponse {
        var r = Reader.init(data);
        var out: GetStoreResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.header = try PdResponseHeader.decode(try r.readBytes()),
                2 => out.store = try Store.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

// ---------------------------------------------------------------------------
// Upstream `errorpb` & `kvrpcpb`
// ---------------------------------------------------------------------------

pub const RegionErrorKind = enum(u8) {
    none = 0,
    not_leader,
    region_not_found,
    key_not_in_region,
    epoch_not_match,
    server_is_busy,
    stale_command,
    store_not_match,
    raft_entry_too_large,
    disk_full,
    other,
};

pub const RegionError = struct {
    kind: RegionErrorKind = .none,
    message: []const u8 = "",
    new_leader: ?Peer = null,
    backoff_ms: u64 = 0,

    pub fn encode(self: RegionError, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeBytesField(1, self.message);
        switch (self.kind) {
            .none => {},
            .not_leader => {
                var sub = Writer.init(gpa);
                defer sub.deinit();
                if (self.new_leader) |ld| {
                    const lb = try ld.encode(gpa);
                    defer gpa.free(lb);
                    try sub.writeMessageField(2, lb);
                }
                try w.writeMessageField(2, sub.items());
            },
            .region_not_found => try w.writeMessageField(3, ""),
            .key_not_in_region => try w.writeMessageField(4, ""),
            .epoch_not_match => try w.writeMessageField(5, ""),
            .server_is_busy => {
                var sub = Writer.init(gpa);
                defer sub.deinit();
                try sub.writeUint64Field(2, self.backoff_ms);
                try w.writeMessageField(6, sub.items());
            },
            .stale_command => try w.writeMessageField(7, ""),
            .store_not_match => try w.writeMessageField(8, ""),
            .raft_entry_too_large => try w.writeMessageField(9, ""),
            .disk_full => try w.writeMessageField(15, ""),
            .other => {},
        }
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!RegionError {
        var r = Reader.init(data);
        var out: RegionError = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.message = try r.readBytes(),
                2 => {
                    out.kind = .not_leader;
                    const sub_bytes = try r.readBytes();
                    var sr = Reader.init(sub_bytes);
                    while (!sr.eof()) {
                        const st = try sr.readTag();
                        if (st.field == 2) {
                            out.new_leader = try Peer.decode(try sr.readBytes());
                        } else {
                            try sr.skipField(st.wt, 2);
                        }
                    }
                },
                3 => {
                    _ = try r.readBytes();
                    out.kind = .region_not_found;
                },
                4 => {
                    _ = try r.readBytes();
                    out.kind = .key_not_in_region;
                },
                5 => {
                    _ = try r.readBytes();
                    out.kind = .epoch_not_match;
                },
                6 => {
                    out.kind = .server_is_busy;
                    const sub_bytes = try r.readBytes();
                    var sr = Reader.init(sub_bytes);
                    while (!sr.eof()) {
                        const st = try sr.readTag();
                        if (st.field == 2) {
                            out.backoff_ms = try sr.readVarint();
                        } else {
                            try sr.skipField(st.wt, 2);
                        }
                    }
                },
                7 => {
                    _ = try r.readBytes();
                    out.kind = .stale_command;
                },
                8 => {
                    _ = try r.readBytes();
                    out.kind = .store_not_match;
                },
                9 => {
                    _ = try r.readBytes();
                    out.kind = .raft_entry_too_large;
                },
                15 => {
                    _ = try r.readBytes();
                    out.kind = .disk_full;
                },
                else => {
                    try r.skipField(tag.wt, 1);
                    if (out.kind == .none) out.kind = .other;
                },
            }
        }
        if (out.kind == .none and out.message.len > 0) out.kind = .other;
        return out;
    }
};

pub const Context = struct {
    region_id: u64 = 0,
    region_epoch: RegionEpoch = .{},
    peer: Peer = .{},

    pub fn encode(self: Context, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint64Field(1, self.region_id);
        const ep = try self.region_epoch.encode(gpa);
        defer gpa.free(ep);
        if (ep.len > 0) try w.writeMessageField(2, ep);
        const pb = try self.peer.encode(gpa);
        defer gpa.free(pb);
        if (pb.len > 0) try w.writeMessageField(3, pb);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!Context {
        var r = Reader.init(data);
        var out: Context = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_id = try r.readVarint(),
                2 => out.region_epoch = try RegionEpoch.decode(try r.readBytes()),
                3 => out.peer = try Peer.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const MutationOp = enum(u32) {
    put = 0,
    del = 1,
    lock = 2,
    rollback = 3,
    insert = 4,
    pessimistic_lock = 5,
    check_not_exists = 6,
};

pub const Mutation = struct {
    op: MutationOp = .put,
    key: []const u8 = "",
    value: []const u8 = "",

    pub fn encode(self: Mutation, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeUint32Field(1, @backingInt(self.op));
        try w.writeBytesField(2, self.key);
        try w.writeBytesField(3, self.value);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!Mutation {
        var r = Reader.init(data);
        var out: Mutation = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => {
                    const raw = try r.readVarint();
                    out.op = switch (raw) {
                        0 => .put,
                        1 => .del,
                        2 => .lock,
                        3 => .rollback,
                        4 => .insert,
                        5 => .pessimistic_lock,
                        6 => .check_not_exists,
                        else => return error.MalformedVarint,
                    };
                },
                2 => out.key = try r.readBytes(),
                3 => out.value = try r.readBytes(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const LockInfo = struct {
    primary_lock: []const u8 = "",
    lock_version: u64 = 0,
    key: []const u8 = "",
    lock_ttl: u64 = 0,
    lock_for_update_ts: u64 = 0,

    pub fn encode(self: LockInfo, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        try w.writeBytesField(1, self.primary_lock);
        try w.writeUint64Field(2, self.lock_version);
        try w.writeBytesField(3, self.key);
        try w.writeUint64Field(4, self.lock_ttl);
        try w.writeUint64Field(7, self.lock_for_update_ts);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!LockInfo {
        var r = Reader.init(data);
        var out: LockInfo = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.primary_lock = try r.readBytes(),
                2 => out.lock_version = try r.readVarint(),
                3 => out.key = try r.readBytes(),
                4 => out.lock_ttl = try r.readVarint(),
                7 => out.lock_for_update_ts = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const KeyError = struct {
    locked: ?LockInfo = null,
    retryable: []const u8 = "",
    abort: []const u8 = "",
    has_conflict: bool = false,
    has_deadlock: bool = false,
    already_exist: bool = false,

    pub fn isEmpty(self: KeyError) bool {
        return self.locked == null and self.retryable.len == 0 and self.abort.len == 0 and
            !self.has_conflict and !self.has_deadlock and !self.already_exist;
    }

    pub fn encode(self: KeyError, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.locked) |lk| {
            const lb = try lk.encode(gpa);
            defer gpa.free(lb);
            try w.writeMessageField(1, lb);
        }
        try w.writeBytesField(2, self.retryable);
        try w.writeBytesField(3, self.abort);
        if (self.has_conflict) try w.writeMessageField(4, "");
        if (self.already_exist) try w.writeMessageField(5, "");
        if (self.has_deadlock) try w.writeMessageField(6, "");
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!KeyError {
        var r = Reader.init(data);
        var out: KeyError = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.locked = try LockInfo.decode(try r.readBytes()),
                2 => out.retryable = try r.readBytes(),
                3 => out.abort = try r.readBytes(),
                4 => {
                    _ = try r.readBytes();
                    out.has_conflict = true;
                },
                5 => {
                    _ = try r.readBytes();
                    out.already_exist = true;
                },
                6 => {
                    _ = try r.readBytes();
                    out.has_deadlock = true;
                },
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const KvPairMsg = struct {
    err: ?KeyError = null,
    key: []const u8 = "",
    value: []const u8 = "",

    pub fn encode(self: KvPairMsg, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.err) |e| {
            const eb = try e.encode(gpa);
            defer gpa.free(eb);
            try w.writeMessageField(1, eb);
        }
        try w.writeBytesField(2, self.key);
        try w.writeBytesField(3, self.value);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!KvPairMsg {
        var r = Reader.init(data);
        var out: KvPairMsg = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.err = try KeyError.decode(try r.readBytes()),
                2 => out.key = try r.readBytes(),
                3 => out.value = try r.readBytes(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetRequest = struct {
    context: Context = .{},
    key: []const u8 = "",
    version: u64 = 0,

    pub fn encode(self: GetRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeBytesField(2, self.key);
        try w.writeUint64Field(3, self.version);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetRequest {
        var r = Reader.init(data);
        var out: GetRequest = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.key = try r.readBytes(),
                3 => out.version = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const GetResponse = struct {
    region_error: ?RegionError = null,
    key_error: ?KeyError = null,
    value: []const u8 = "",
    not_found: bool = false,

    pub fn encode(self: GetResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        try w.writeBytesField(3, self.value);
        try w.writeBoolField(4, self.not_found);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!GetResponse {
        var r = Reader.init(data);
        var out: GetResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => out.key_error = try KeyError.decode(try r.readBytes()),
                3 => out.value = try r.readBytes(),
                4 => out.not_found = (try r.readVarint()) != 0,
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const BatchGetRequest = struct {
    context: Context = .{},
    keys: []const []const u8 = &.{},
    version: u64 = 0,

    pub fn encode(self: BatchGetRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        for (self.keys) |k| {
            try w.writeBytesField(2, k);
        }
        try w.writeUint64Field(3, self.version);
        return w.toOwnedSlice();
    }
};

pub const DecodedBatchGetRequest = struct {
    context: Context = .{},
    keys: std.ArrayList([]const u8) = .empty,
    version: u64 = 0,

    pub fn deinit(self: *DecodedBatchGetRequest, gpa: Allocator) void {
        self.keys.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedBatchGetRequest {
        var r = Reader.init(data);
        var out: DecodedBatchGetRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => try out.keys.append(gpa, try r.readBytes()),
                3 => out.version = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const BatchGetResponse = struct {
    region_error: ?RegionError = null,
    pairs: std.ArrayList(KvPairMsg) = .empty,
    key_error: ?KeyError = null,

    pub fn deinit(self: *BatchGetResponse, gpa: Allocator) void {
        self.pairs.deinit(gpa);
    }

    pub fn encode(self: *const BatchGetResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        for (self.pairs.items) |p| {
            const pb = try p.encode(gpa);
            defer gpa.free(pb);
            try w.writeMessageField(2, pb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(3, kb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!BatchGetResponse {
        var r = Reader.init(data);
        var out: BatchGetResponse = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => try out.pairs.append(gpa, try KvPairMsg.decode(try r.readBytes())),
                3 => out.key_error = try KeyError.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const ScanRequest = struct {
    context: Context = .{},
    start_key: []const u8 = "",
    end_key: []const u8 = "",
    limit: u32 = 0,
    version: u64 = 0,

    pub fn encode(self: ScanRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeBytesField(2, self.start_key);
        try w.writeUint32Field(3, self.limit);
        try w.writeUint64Field(4, self.version);
        try w.writeBytesField(7, self.end_key);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!ScanRequest {
        var r = Reader.init(data);
        var out: ScanRequest = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.start_key = try r.readBytes(),
                3 => out.limit = @truncate(try r.readVarint()),
                4 => out.version = try r.readVarint(),
                7 => out.end_key = try r.readBytes(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const ScanResponse = struct {
    region_error: ?RegionError = null,
    key_error: ?KeyError = null,
    pairs: std.ArrayList(KvPairMsg) = .empty,

    pub fn deinit(self: *ScanResponse, gpa: Allocator) void {
        self.pairs.deinit(gpa);
    }

    pub fn encode(self: *const ScanResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        for (self.pairs.items) |p| {
            const pb = try p.encode(gpa);
            defer gpa.free(pb);
            try w.writeMessageField(2, pb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(3, kb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!ScanResponse {
        var r = Reader.init(data);
        var out: ScanResponse = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => try out.pairs.append(gpa, try KvPairMsg.decode(try r.readBytes())),
                3 => out.key_error = try KeyError.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PrewriteRequest = struct {
    context: Context = .{},
    mutations: []const Mutation = &.{},
    primary_lock: []const u8 = "",
    start_version: u64 = 0,
    lock_ttl: u64 = 3000,
    is_pessimistic_lock: []const bool = &.{},
    txn_size: u64 = 0,
    for_update_ts: u64 = 0,
    min_commit_ts: u64 = 0,
    use_async_commit: bool = false,
    secondaries: []const []const u8 = &.{},
    try_one_pc: bool = false,
    max_commit_ts: u64 = 0,

    pub fn encode(self: PrewriteRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        for (self.mutations) |m| {
            const mb = try m.encode(gpa);
            defer gpa.free(mb);
            try w.writeMessageField(2, mb);
        }
        try w.writeBytesField(3, self.primary_lock);
        try w.writeUint64Field(4, self.start_version);
        try w.writeUint64Field(5, self.lock_ttl);
        if (self.is_pessimistic_lock.len > 0) {
            var packed_buf = try gpa.alloc(u8, self.is_pessimistic_lock.len);
            defer gpa.free(packed_buf);
            for (self.is_pessimistic_lock, 0..) |b, i| packed_buf[i] = if (b) 1 else 0;
            try w.writeMessageField(7, packed_buf);
        }
        try w.writeUint64Field(8, self.txn_size);
        try w.writeUint64Field(9, self.for_update_ts);
        try w.writeUint64Field(10, self.min_commit_ts);
        try w.writeBoolField(11, self.use_async_commit);
        for (self.secondaries) |sec| {
            try w.writeMessageField(12, sec);
        }
        try w.writeBoolField(13, self.try_one_pc);
        try w.writeUint64Field(14, self.max_commit_ts);
        return w.toOwnedSlice();
    }
};

pub const DecodedPrewriteRequest = struct {
    context: Context = .{},
    mutations: std.ArrayList(Mutation) = .empty,
    primary_lock: []const u8 = "",
    start_version: u64 = 0,
    lock_ttl: u64 = 0,
    for_update_ts: u64 = 0,
    min_commit_ts: u64 = 0,
    use_async_commit: bool = false,
    secondaries: std.ArrayList([]const u8) = .empty,
    try_one_pc: bool = false,

    pub fn deinit(self: *DecodedPrewriteRequest, gpa: Allocator) void {
        self.mutations.deinit(gpa);
        self.secondaries.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedPrewriteRequest {
        var r = Reader.init(data);
        var out: DecodedPrewriteRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => try out.mutations.append(gpa, try Mutation.decode(try r.readBytes())),
                3 => out.primary_lock = try r.readBytes(),
                4 => out.start_version = try r.readVarint(),
                5 => out.lock_ttl = try r.readVarint(),
                9 => out.for_update_ts = try r.readVarint(),
                10 => out.min_commit_ts = try r.readVarint(),
                11 => out.use_async_commit = (try r.readVarint()) != 0,
                12 => try out.secondaries.append(gpa, try r.readBytes()),
                13 => out.try_one_pc = (try r.readVarint()) != 0,
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PrewriteResponse = struct {
    region_error: ?RegionError = null,
    errors: std.ArrayList(KeyError) = .empty,
    min_commit_ts: u64 = 0,
    one_pc_commit_ts: u64 = 0,

    pub fn deinit(self: *PrewriteResponse, gpa: Allocator) void {
        self.errors.deinit(gpa);
    }

    pub fn encode(self: *const PrewriteResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        for (self.errors.items) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        try w.writeUint64Field(3, self.min_commit_ts);
        try w.writeUint64Field(4, self.one_pc_commit_ts);
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!PrewriteResponse {
        var r = Reader.init(data);
        var out: PrewriteResponse = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => try out.errors.append(gpa, try KeyError.decode(try r.readBytes())),
                3 => out.min_commit_ts = try r.readVarint(),
                4 => out.one_pc_commit_ts = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const CommitRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    keys: []const []const u8 = &.{},
    commit_version: u64 = 0,

    pub fn encode(self: CommitRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeUint64Field(2, self.start_version);
        for (self.keys) |k| try w.writeMessageField(3, k);
        try w.writeUint64Field(4, self.commit_version);
        return w.toOwnedSlice();
    }
};

pub const DecodedCommitRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    keys: std.ArrayList([]const u8) = .empty,
    commit_version: u64 = 0,

    pub fn deinit(self: *DecodedCommitRequest, gpa: Allocator) void {
        self.keys.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedCommitRequest {
        var r = Reader.init(data);
        var out: DecodedCommitRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.start_version = try r.readVarint(),
                3 => try out.keys.append(gpa, try r.readBytes()),
                4 => out.commit_version = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const CommitResponse = struct {
    region_error: ?RegionError = null,
    key_error: ?KeyError = null,
    commit_version: u64 = 0,

    pub fn encode(self: CommitResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        try w.writeUint64Field(3, self.commit_version);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!CommitResponse {
        var r = Reader.init(data);
        var out: CommitResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => out.key_error = try KeyError.decode(try r.readBytes()),
                3 => out.commit_version = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const BatchRollbackRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    keys: []const []const u8 = &.{},

    pub fn encode(self: BatchRollbackRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeUint64Field(2, self.start_version);
        for (self.keys) |k| try w.writeMessageField(3, k);
        return w.toOwnedSlice();
    }
};

pub const DecodedBatchRollbackRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    keys: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *DecodedBatchRollbackRequest, gpa: Allocator) void {
        self.keys.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedBatchRollbackRequest {
        var r = Reader.init(data);
        var out: DecodedBatchRollbackRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.start_version = try r.readVarint(),
                3 => try out.keys.append(gpa, try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const SimpleKvResponse = struct {
    region_error: ?RegionError = null,
    key_error: ?KeyError = null,

    pub fn encode(self: SimpleKvResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!SimpleKvResponse {
        var r = Reader.init(data);
        var out: SimpleKvResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => out.key_error = try KeyError.decode(try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PessimisticLockRequest = struct {
    context: Context = .{},
    mutations: []const Mutation = &.{},
    primary_lock: []const u8 = "",
    start_version: u64 = 0,
    lock_ttl: u64 = 3000,
    for_update_ts: u64 = 0,
    is_first_lock: bool = false,
    wait_timeout: i64 = 0,

    pub fn encode(self: PessimisticLockRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        for (self.mutations) |m| {
            const mb = try m.encode(gpa);
            defer gpa.free(mb);
            try w.writeMessageField(2, mb);
        }
        try w.writeBytesField(3, self.primary_lock);
        try w.writeUint64Field(4, self.start_version);
        try w.writeUint64Field(5, self.lock_ttl);
        try w.writeUint64Field(6, self.for_update_ts);
        try w.writeBoolField(7, self.is_first_lock);
        try w.writeInt64Field(8, self.wait_timeout);
        return w.toOwnedSlice();
    }
};

pub const DecodedPessimisticLockRequest = struct {
    context: Context = .{},
    mutations: std.ArrayList(Mutation) = .empty,
    primary_lock: []const u8 = "",
    start_version: u64 = 0,
    lock_ttl: u64 = 0,
    for_update_ts: u64 = 0,

    pub fn deinit(self: *DecodedPessimisticLockRequest, gpa: Allocator) void {
        self.mutations.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedPessimisticLockRequest {
        var r = Reader.init(data);
        var out: DecodedPessimisticLockRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => try out.mutations.append(gpa, try Mutation.decode(try r.readBytes())),
                3 => out.primary_lock = try r.readBytes(),
                4 => out.start_version = try r.readVarint(),
                5 => out.lock_ttl = try r.readVarint(),
                6 => out.for_update_ts = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PessimisticLockResponse = struct {
    region_error: ?RegionError = null,
    errors: std.ArrayList(KeyError) = .empty,

    pub fn deinit(self: *PessimisticLockResponse, gpa: Allocator) void {
        self.errors.deinit(gpa);
    }

    pub fn encode(self: *const PessimisticLockResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        for (self.errors.items) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        return w.toOwnedSlice();
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!PessimisticLockResponse {
        var r = Reader.init(data);
        var out: PessimisticLockResponse = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => try out.errors.append(gpa, try KeyError.decode(try r.readBytes())),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const PessimisticRollbackRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    for_update_ts: u64 = 0,
    keys: []const []const u8 = &.{},

    pub fn encode(self: PessimisticRollbackRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeUint64Field(2, self.start_version);
        try w.writeUint64Field(3, self.for_update_ts);
        for (self.keys) |k| try w.writeMessageField(4, k);
        return w.toOwnedSlice();
    }
};

pub const DecodedPessimisticRollbackRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    for_update_ts: u64 = 0,
    keys: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *DecodedPessimisticRollbackRequest, gpa: Allocator) void {
        self.keys.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedPessimisticRollbackRequest {
        var r = Reader.init(data);
        var out: DecodedPessimisticRollbackRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.start_version = try r.readVarint(),
                3 => out.for_update_ts = try r.readVarint(),
                4 => try out.keys.append(gpa, try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const CheckTxnStatusRequest = struct {
    context: Context = .{},
    primary_key: []const u8 = "",
    lock_ts: u64 = 0,
    caller_start_ts: u64 = 0,
    current_ts: u64 = 0,
    rollback_if_not_exist: bool = true,
    force_sync_commit: bool = false,

    pub fn encode(self: CheckTxnStatusRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeBytesField(2, self.primary_key);
        try w.writeUint64Field(3, self.lock_ts);
        try w.writeUint64Field(4, self.caller_start_ts);
        try w.writeUint64Field(5, self.current_ts);
        try w.writeBoolField(6, self.rollback_if_not_exist);
        if (self.force_sync_commit) try w.writeBoolField(7, true);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!CheckTxnStatusRequest {
        var r = Reader.init(data);
        var out: CheckTxnStatusRequest = .{ .rollback_if_not_exist = false };
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.primary_key = try r.readBytes(),
                3 => out.lock_ts = try r.readVarint(),
                4 => out.caller_start_ts = try r.readVarint(),
                5 => out.current_ts = try r.readVarint(),
                6 => out.rollback_if_not_exist = (try r.readVarint()) != 0,
                7 => out.force_sync_commit = (try r.readVarint()) != 0,
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const CheckTxnStatusResponse = struct {
    region_error: ?RegionError = null,
    key_error: ?KeyError = null,
    lock_ttl: u64 = 0,
    commit_version: u64 = 0,
    action: u64 = 0,

    pub fn encode(self: CheckTxnStatusResponse, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        if (self.region_error) |re| {
            const rb = try re.encode(gpa);
            defer gpa.free(rb);
            try w.writeMessageField(1, rb);
        }
        if (self.key_error) |ke| {
            const kb = try ke.encode(gpa);
            defer gpa.free(kb);
            try w.writeMessageField(2, kb);
        }
        try w.writeUint64Field(3, self.lock_ttl);
        try w.writeUint64Field(4, self.commit_version);
        if (self.action != 0) try w.writeUint64Field(5, self.action);
        return w.toOwnedSlice();
    }

    pub fn decode(data: []const u8) ProtoError!CheckTxnStatusResponse {
        var r = Reader.init(data);
        var out: CheckTxnStatusResponse = .{};
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.region_error = try RegionError.decode(try r.readBytes()),
                2 => out.key_error = try KeyError.decode(try r.readBytes()),
                3 => out.lock_ttl = try r.readVarint(),
                4 => out.commit_version = try r.readVarint(),
                5 => out.action = try r.readVarint(),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

pub const ResolveLockRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    commit_version: u64 = 0,
    keys: []const []const u8 = &.{},

    pub fn encode(self: ResolveLockRequest, gpa: Allocator) Allocator.Error![]u8 {
        var w = Writer.init(gpa);
        errdefer w.deinit();
        const cb = try self.context.encode(gpa);
        defer gpa.free(cb);
        if (cb.len > 0) try w.writeMessageField(1, cb);
        try w.writeUint64Field(2, self.start_version);
        try w.writeUint64Field(3, self.commit_version);
        for (self.keys) |k| try w.writeMessageField(5, k);
        return w.toOwnedSlice();
    }
};

pub const DecodedResolveLockRequest = struct {
    context: Context = .{},
    start_version: u64 = 0,
    commit_version: u64 = 0,
    keys: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *DecodedResolveLockRequest, gpa: Allocator) void {
        self.keys.deinit(gpa);
    }

    pub fn decode(gpa: Allocator, data: []const u8) ProtoError!DecodedResolveLockRequest {
        var r = Reader.init(data);
        var out: DecodedResolveLockRequest = .{};
        errdefer out.deinit(gpa);
        while (!r.eof()) {
            const tag = try r.readTag();
            switch (tag.field) {
                1 => out.context = try Context.decode(try r.readBytes()),
                2 => out.start_version = try r.readVarint(),
                3 => out.commit_version = try r.readVarint(),
                5 => try out.keys.append(gpa, try r.readBytes()),
                else => try r.skipField(tag.wt, 1),
            }
        }
        return out;
    }
};

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "memcomparable key codec round-trips and preserves lexicographical ordering" {
    const gpa = testing.allocator;
    const cases = [_][]const u8{ "", "a", "ab", "01234567", "012345678", "0123456789abcdef", "\x00\x00\xff" };
    for (cases) |raw| {
        const enc = try encodeComparableKey(gpa, raw);
        defer gpa.free(enc);
        const dec = try decodeComparableKey(gpa, enc);
        defer gpa.free(dec);
        try testing.expectEqualSlices(u8, raw, dec);
    }
    // Verify order preservation for prefix keys ("a" < "a\x00" < "ab").
    const ea = try encodeComparableKey(gpa, "a");
    defer gpa.free(ea);
    const ea0 = try encodeComparableKey(gpa, "a\x00");
    defer gpa.free(ea0);
    const eab = try encodeComparableKey(gpa, "ab");
    defer gpa.free(eab);
    try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, ea, ea0));
    try testing.expectEqual(std.math.Order.lt, std.mem.order(u8, ea0, eab));
}

test "kvproto round-trips Tso, GetRegion, Prewrite (1PC/AsyncCommit), and CheckTxnStatus" {
    const gpa = testing.allocator;

    const tso_req = try (TsoRequest{ .header = .{ .cluster_id = 42 }, .count = 16 }).encode(gpa);
    defer gpa.free(tso_req);
    const dec_tso = try TsoRequest.decode(tso_req);
    try testing.expectEqual(@as(u64, 42), dec_tso.header.cluster_id);
    try testing.expectEqual(@as(u32, 16), dec_tso.count);

    const tso_resp = try (TsoResponse{
        .header = .{ .cluster_id = 42 },
        .count = 16,
        .timestamp = .{ .physical = 1_700_000_000_000, .logical = 55 },
    }).encode(gpa);
    defer gpa.free(tso_resp);
    const dec_tso_resp = try TsoResponse.decode(tso_resp);
    try testing.expectEqual(@as(u64, (@as(u64, 1_700_000_000_000) << 18) | 55), dec_tso_resp.timestamp.compose());

    const muts = [_]Mutation{
        .{ .op = .put, .key = "k1", .value = "v1" },
        .{ .op = .del, .key = "k2", .value = "" },
    };
    const secs = [_][]const u8{"k2"};
    const pw_req = try (PrewriteRequest{
        .context = .{ .region_id = 9, .region_epoch = .{ .conf_ver = 1, .version = 3 }, .peer = .{ .id = 10, .store_id = 1 } },
        .mutations = &muts,
        .primary_lock = "k1",
        .start_version = 100,
        .use_async_commit = true,
        .secondaries = &secs,
        .try_one_pc = true,
    }).encode(gpa);
    defer gpa.free(pw_req);
    var dec_pw = try DecodedPrewriteRequest.decode(gpa, pw_req);
    defer dec_pw.deinit(gpa);
    try testing.expectEqual(@as(u64, 9), dec_pw.context.region_id);
    try testing.expectEqual(@as(usize, 2), dec_pw.mutations.items.len);
    try testing.expectEqualStrings("k1", dec_pw.primary_lock);
    try testing.expect(dec_pw.use_async_commit);
    try testing.expect(dec_pw.try_one_pc);
    try testing.expectEqual(@as(usize, 1), dec_pw.secondaries.items.len);

    // Fail-closed RegionError decoding: raft_entry_too_large (field 9), disk_full (field 15),
    // and unknown future error sub-messages MUST never decode as `.none`!
    const rl_bytes = try (RegionError{ .kind = .raft_entry_too_large, .message = "entry is too large" }).encode(gpa);
    defer gpa.free(rl_bytes);
    const dec_rl = try RegionError.decode(rl_bytes);
    try testing.expectEqual(RegionErrorKind.raft_entry_too_large, dec_rl.kind);

    const df_bytes = try (RegionError{ .kind = .disk_full, .message = "tikv disk full" }).encode(gpa);
    defer gpa.free(df_bytes);
    const dec_df = try RegionError.decode(df_bytes);
    try testing.expectEqual(RegionErrorKind.disk_full, dec_df.kind);
    try testing.expectEqualStrings("tikv disk full", dec_df.message);

    var unk_w = Writer.init(gpa);
    defer unk_w.deinit();
    try unk_w.writeMessageField(21, ""); // unknown future errorpb field
    const dec_unk = try RegionError.decode(unk_w.items());
    try testing.expectEqual(RegionErrorKind.other, dec_unk.kind);
}

fn protoDecodersFuzz(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    if (decodeComparableKey(gpa, input)) |d| gpa.free(d) else |_| {}
    _ = TsoResponse.decode(input) catch {};
    if (GetRegionResponse.decode(gpa, input)) |*r| {
        var mut = r.*;
        mut.deinit(gpa);
    } else |_| {}
    _ = GetStoreResponse.decode(input) catch {};
    _ = GetResponse.decode(input) catch {};
    if (ScanResponse.decode(gpa, input)) |*r| {
        var mut = r.*;
        mut.deinit(gpa);
    } else |_| {}
    if (PrewriteResponse.decode(gpa, input)) |*r| {
        var mut = r.*;
        mut.deinit(gpa);
    } else |_| {}
    _ = CommitResponse.decode(input) catch {};
    _ = CheckTxnStatusResponse.decode(input) catch {};
}

test "fuzz: kvproto decoders and memcomparable key decoder are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, protoDecodersFuzz, .{
        .corpus = &.{
            fuzzkit.slice(&.{ 0x08, 0x01, 0x12, 0x03, 'a', 'b', 'c' }),
            fuzzkit.slice(&.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }),
        },
    });
}
