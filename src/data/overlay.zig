//! TiKV Extent Overlay Codec, Interval Splitting & POSIX Composed Reader
//! (`src/data/overlay.zig`; charter §5.2, §7.3).
//!
//! Each dirty inode on an object/S3 backend stores disjoint, non-overlapping
//! `OverlayExtent` records in TiKV at `keyspace.overlayKey(ns_id, ino, range_start)`.
//!   - `.wal_data`: byte range `[range_start, range_end)` lives in a node's Local NVMe WAL.
//!   - `.zero_hole`: byte range `[range_start, range_end)` was punched with `FALLOC_FL_PUNCH_HOLE`
//!     or zeroed and reads back as NUL bytes regardless of underlying S3 base data.
//!
//! `applyOverlay` splits/trims any existing overlapping extents inside the same TiKV
//! transaction so the stored overlay table ALWAYS remains strictly disjoint & sorted.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const checksum = @import("../core/checksum.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");

pub const ExtentKind = enum(u8) {
    wal_data = 1,
    zero_hole = 2,

    pub fn fromByte(b: u8) ?ExtentKind {
        return switch (b) {
            1 => .wal_data,
            2 => .zero_hole,
            else => null,
        };
    }
};

pub const OverlayExtentWire = extern struct {
    version: u8,
    kind: u8,
    reserved0: [6]u8,
    range_start_le: [8]u8,
    range_end_le: [8]u8,
    wal_node_id_le: [8]u8,
    wal_data_offset_le: [8]u8,
    lsn_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(OverlayExtentWire) == 56);
    std.debug.assert(@offsetOf(OverlayExtentWire, "csum_le") == 48);
}

pub const OverlayExtent = struct {
    kind: ExtentKind,
    range_start: u64,
    range_end: u64, // exclusive
    wal_node_id: u64 = 0,
    wal_data_offset: u64 = 0,
    lsn: u64 = 0,

    pub const wire_len = @sizeOf(OverlayExtentWire);

    pub fn encode(self: OverlayExtent, out: *[wire_len]u8) void {
        var w: OverlayExtentWire = .{
            .version = keyspace.RECORD_VERSION,
            .kind = @backingInt(self.kind),
            .reserved0 = @splat(0),
            .range_start_le = intToLe(u64, self.range_start),
            .range_end_le = intToLe(u64, self.range_end),
            .wal_node_id_le = intToLe(u64, self.wal_node_id),
            .wal_data_offset_le = intToLe(u64, self.wal_data_offset),
            .lsn_le = intToLe(u64, self.lsn),
            .csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(OverlayExtentWire, "csum_le"));
    }

    pub fn decode(bytes: []const u8) errors.Error!OverlayExtent {
        if (bytes.len != wire_len) return error.Corrupt;
        if (!checksum.verify(bytes, @offsetOf(OverlayExtentWire, "csum_le"))) return error.Corrupt;
        var w: OverlayExtentWire = undefined;
        @memcpy(std.mem.asBytes(&w), bytes);
        if (w.version != keyspace.RECORD_VERSION) return error.Corrupt;
        for (w.reserved0) |b| if (b != 0) return error.Corrupt;
        const kind = ExtentKind.fromByte(w.kind) orelse return error.Corrupt;
        const rs = std.mem.readInt(u64, &w.range_start_le, .little);
        const re = std.mem.readInt(u64, &w.range_end_le, .little);
        if (re <= rs) return error.Corrupt;
        return .{
            .kind = kind,
            .range_start = rs,
            .range_end = re,
            .wal_node_id = std.mem.readInt(u64, &w.wal_node_id_le, .little),
            .wal_data_offset = std.mem.readInt(u64, &w.wal_data_offset_le, .little),
            .lsn = std.mem.readInt(u64, &w.lsn_le, .little),
        };
    }

    pub fn overlaps(self: OverlayExtent, start: u64, end: u64) bool {
        return self.range_start < end and start < self.range_end;
    }
};

const OVERLAY_SCAN_BATCH: u32 = 4096;
/// Maximum byte span of any single stored `OverlayExtent` (matches `LocalWal.MAX_FRAME_DATA`).
/// Capping extent span at 4 MiB guarantees any extent overlapping `[s, e)` has
/// `range_start in [s -| MAX_EXTENT_LEN, e)`, turning `applyOverlayBatch` and
/// `truncateOverlays` from O(N) full-inode scans into O(1) range-scoped scans!
pub const MAX_EXTENT_LEN: u64 = 4 * 1024 * 1024;

/// Scan sorted disjoint overlay extents whose `range_start` lies in `[start_off, end_off_opt)`.
fn loadExtentsRange(
    tx: *store_mod.Tx,
    gpa: Allocator,
    ns_id: u32,
    ino: u64,
    start_off: u64,
    end_off_opt: ?u64,
    out: *std.ArrayList(OverlayExtent),
) errors.Error!void {
    const pfx = keyspace.overlayPrefix(ns_id, ino);
    var pfx_end_buf: [16]u8 = undefined;
    const pfx_end = keyspace.prefixEnd(&pfx, &pfx_end_buf).?;

    var end_key_buf: keyspace.OverlayKeyBuf = undefined;
    const end_slice: []const u8 = if (end_off_opt) |eo| blk: {
        end_key_buf = keyspace.overlayKey(ns_id, ino, eo);
        break :blk &end_key_buf;
    } else pfx_end;

    var cur_key: keyspace.OverlayKeyBuf = keyspace.overlayKey(ns_id, ino, start_off);
    while (true) {
        if (std.mem.order(u8, &cur_key, end_slice) != .lt) break;
        var scan = try tx.scan(gpa, &cur_key, end_slice, OVERLAY_SCAN_BATCH);
        defer scan.deinit(gpa);

        var last_start: u64 = 0;
        for (scan.items.items) |kv| {
            const ext = try OverlayExtent.decode(kv.value);
            out.append(gpa, ext) catch return error.OutOfMemory;
            last_start = ext.range_start;
        }
        if (scan.items.items.len < OVERLAY_SCAN_BATCH) break;
        if (last_start == std.math.maxInt(u64)) break;
        cur_key = keyspace.overlayKey(ns_id, ino, last_start + 1);
    }
}

/// Scan ALL sorted disjoint overlay extents for `(ns_id, ino)` in `tx` using
/// key-cursor pagination so arbitrarily large files NEVER truncate extents!
pub fn loadExtents(tx: *store_mod.Tx, gpa: Allocator, ns_id: u32, ino: u64) errors.Error!std.ArrayList(OverlayExtent) {
    var out: std.ArrayList(OverlayExtent) = .empty;
    errdefer out.deinit(gpa);
    try loadExtentsRange(tx, gpa, ns_id, ino, 0, null, &out);
    return out;
}

/// Binary search for the first sorted disjoint extent whose `range_end > pos`.
pub fn lowerBoundEnd(extents: []const OverlayExtent, pos: u64) usize {
    var lo: usize = 0;
    var hi: usize = extents.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (extents[mid].range_end <= pos) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/// Splice `new_ext` into an in-memory sorted disjoint extent list in O(log N) lookup,
/// trimming/splitting overlapping extents with exact same semantics as `applyOverlay`.
pub fn spliceExtent(gpa: Allocator, list: *std.ArrayList(OverlayExtent), new_ext: OverlayExtent) errors.Error!void {
    if (new_ext.range_end <= new_ext.range_start) return;

    const first = lowerBoundEnd(list.items, new_ext.range_start);
    var last = first;
    while (last < list.items.len and list.items[last].range_start < new_ext.range_end) : (last += 1) {}

    // O(1) zero-shift fast path for exact-range overwrite!
    if (first + 1 == last and
        list.items[first].range_start == new_ext.range_start and
        list.items[first].range_end == new_ext.range_end)
    {
        list.items[first] = new_ext;
        return;
    }

    var repl: [3]OverlayExtent = undefined;
    var n_repl: usize = 0;

    if (first < last and list.items[first].range_start < new_ext.range_start) {
        var left = list.items[first];
        left.range_end = new_ext.range_start;
        repl[n_repl] = left;
        n_repl += 1;
    }

    repl[n_repl] = new_ext;
    n_repl += 1;

    if (first < last and list.items[last - 1].range_end > new_ext.range_end) {
        var right = list.items[last - 1];
        const delta = new_ext.range_end - right.range_start;
        right.range_start = new_ext.range_end;
        if (right.kind == .wal_data) right.wal_data_offset += delta;
        repl[n_repl] = right;
        n_repl += 1;
    }

    list.replaceRange(gpa, first, last - first, repl[0..n_repl]) catch return error.OutOfMemory;
}

/// Apply a chronological batch of extents to TiKV using O(1) bounded range scans
/// (scanning ONLY `[start -| MAX_EXTENT_LEN, end)` windows around `batch` instead
/// of scanning unrelated extents across the whole inode!) and minimal sorted merge-diff!
pub fn applyOverlayBatch(tx: *store_mod.Tx, gpa: Allocator, ns_id: u32, ino: u64, batch: []const OverlayExtent) errors.Error!void {
    if (batch.len == 0) return;

    // 1. Normalize `batch` so every stored extent strictly obeys `len <= MAX_EXTENT_LEN`.
    var norm: std.ArrayList(OverlayExtent) = .empty;
    defer norm.deinit(gpa);
    for (batch) |ext| {
        if (ext.range_end <= ext.range_start) continue;
        var pos = ext.range_start;
        while (pos < ext.range_end) {
            const chunk_end = @min(pos +| MAX_EXTENT_LEN, ext.range_end);
            var sub = ext;
            sub.range_start = pos;
            sub.range_end = chunk_end;
            if (sub.kind == .wal_data) sub.wal_data_offset += (pos - ext.range_start);
            norm.append(gpa, sub) catch return error.OutOfMemory;
            pos = chunk_end;
        }
    }
    if (norm.items.len == 0) return;

    // 2. Build sorted, disjoint scan windows `[range_start -| MAX_EXTENT_LEN, range_end)`
    //    merging windows within `MAX_EXTENT_LEN` to minimize TiKV RPC count.
    const Win = struct { start: u64, end: u64 };
    var wins: std.ArrayList(Win) = .empty;
    defer wins.deinit(gpa);
    for (norm.items) |ext| {
        wins.append(gpa, .{ .start = ext.range_start -| MAX_EXTENT_LEN, .end = ext.range_end }) catch return error.OutOfMemory;
    }
    std.mem.sort(Win, wins.items, {}, struct {
        fn lessThan(_: void, a: Win, b: Win) bool {
            return a.start < b.start;
        }
    }.lessThan);
    var merged_n: usize = 0;
    for (wins.items) |w| {
        if (merged_n == 0 or w.start > wins.items[merged_n - 1].end +| MAX_EXTENT_LEN) {
            wins.items[merged_n] = w;
            merged_n += 1;
        } else if (w.end > wins.items[merged_n - 1].end) {
            wins.items[merged_n - 1].end = w.end;
        }
    }
    wins.items.len = merged_n;

    // 3. Load ONLY existing extents inside the merged windows (strictly ascending & disjoint!).
    var cur: std.ArrayList(OverlayExtent) = .empty;
    defer cur.deinit(gpa);
    for (wins.items) |w| {
        const end_opt: ?u64 = if (w.end == std.math.maxInt(u64)) null else w.end;
        try loadExtentsRange(tx, gpa, ns_id, ino, w.start, end_opt, &cur);
    }

    const orig = gpa.dupe(OverlayExtent, cur.items) catch return error.OutOfMemory;
    defer gpa.free(orig);

    for (norm.items) |ext| try spliceExtent(gpa, &cur, ext);

    var i: usize = 0;
    var j: usize = 0;
    while (i < orig.len and j < cur.items.len) {
        if (orig[i].range_start < cur.items[j].range_start) {
            const k = keyspace.overlayKey(ns_id, ino, orig[i].range_start);
            try tx.delete(&k);
            i += 1;
        } else if (cur.items[j].range_start < orig[i].range_start) {
            var buf: [OverlayExtent.wire_len]u8 = undefined;
            cur.items[j].encode(&buf);
            const k = keyspace.overlayKey(ns_id, ino, cur.items[j].range_start);
            try tx.put(&k, &buf);
            j += 1;
        } else {
            if (!std.meta.eql(orig[i], cur.items[j])) {
                var buf: [OverlayExtent.wire_len]u8 = undefined;
                cur.items[j].encode(&buf);
                const k = keyspace.overlayKey(ns_id, ino, cur.items[j].range_start);
                try tx.put(&k, &buf);
            }
            i += 1;
            j += 1;
        }
    }
    while (i < orig.len) : (i += 1) {
        const k = keyspace.overlayKey(ns_id, ino, orig[i].range_start);
        try tx.delete(&k);
    }
    while (j < cur.items.len) : (j += 1) {
        var buf: [OverlayExtent.wire_len]u8 = undefined;
        cur.items[j].encode(&buf);
        const k = keyspace.overlayKey(ns_id, ino, cur.items[j].range_start);
        try tx.put(&k, &buf);
    }
}

/// Insert `new_ext` into the TiKV overlay table for `(ns_id, ino)`, splitting
/// or trimming any overlapping older extents so invariants stay strictly disjoint!
pub fn applyOverlay(tx: *store_mod.Tx, gpa: Allocator, ns_id: u32, ino: u64, new_ext: OverlayExtent) errors.Error!void {
    try applyOverlayBatch(tx, gpa, ns_id, ino, &.{new_ext});
}

/// Truncate overlay extents to `new_size` (range-scoped from `new_size -| MAX_EXTENT_LEN`).
pub fn truncateOverlays(tx: *store_mod.Tx, gpa: Allocator, ns_id: u32, ino: u64, new_size: u64) errors.Error!void {
    var cur: std.ArrayList(OverlayExtent) = .empty;
    defer cur.deinit(gpa);
    try loadExtentsRange(tx, gpa, ns_id, ino, new_size -| MAX_EXTENT_LEN, null, &cur);

    for (cur.items) |old| {
        if (old.range_end <= new_size) continue;
        const old_k = keyspace.overlayKey(ns_id, ino, old.range_start);
        try tx.delete(&old_k);
        if (old.range_start < new_size) {
            var trimmed = old;
            trimmed.range_end = new_size;
            var buf: [OverlayExtent.wire_len]u8 = undefined;
            trimmed.encode(&buf);
            try tx.put(&old_k, &buf);
        }
    }
}

/// Delete ALL overlay extents for `(ns_id, ino)` using key-cursor pagination
/// (called by Materializer on CAS commit and on unlink/orphan reap).
pub fn clearOverlays(tx: *store_mod.Tx, gpa: Allocator, ns_id: u32, ino: u64) errors.Error!void {
    const pfx = keyspace.overlayPrefix(ns_id, ino);
    var end_buf: [16]u8 = undefined;
    const end = keyspace.prefixEnd(&pfx, &end_buf).?;

    var cur_key: keyspace.OverlayKeyBuf = undefined;
    var start_slice: []const u8 = &pfx;
    while (true) {
        var scan = try tx.scan(gpa, start_slice, end, OVERLAY_SCAN_BATCH);
        defer scan.deinit(gpa);

        for (scan.items.items) |kv| try tx.delete(kv.key);
        if (scan.items.items.len < OVERLAY_SCAN_BATCH) break;
        const last_kv = scan.items.items[scan.items.items.len - 1];
        if (last_kv.key.len != @sizeOf(keyspace.OverlayKeyBuf)) break;
        const last_start = std.mem.readInt(u64, last_kv.key[16..24], .big);
        if (last_start == std.math.maxInt(u64)) break;
        cur_key = keyspace.overlayKey(ns_id, ino, last_start + 1);
        start_slice = &cur_key;
    }
}

/// Check if any extent in `extents` intersects `[start, end)`.
pub fn hasOverlap(extents: []const OverlayExtent, start: u64, end: u64) bool {
    for (extents) |e| {
        if (e.range_start >= end) break;
        if (e.overlaps(start, end)) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Composed POSIX Reader (Base Object + Disjoint WAL Extents + Zero Holes)
// ---------------------------------------------------------------------------

pub const BaseReadFn = *const fn (ctx: *anyopaque, io: Io, offset: u64, dst: []u8) errors.Error!usize;
pub const WalReadFn = *const fn (ctx: *anyopaque, io: Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) errors.Error!usize;

/// Compose `[req_offset, min(req_offset + dst.len, file_size))` across base object
/// storage and sorted disjoint `extents` with 100% POSIX byte exactness!
pub fn composeRead(
    io: Io,
    base_ctx: *anyopaque,
    base_read: BaseReadFn,
    wal_ctx: *anyopaque,
    wal_read: WalReadFn,
    extents: []const OverlayExtent,
    base_size: u64,
    file_size: u64,
    req_offset: u64,
    dst: []u8,
) errors.Error!usize {
    if (dst.len == 0 or req_offset >= file_size) return 0;
    const want: usize = @intCast(@min(@as(u64, dst.len), file_size - req_offset));
    const req_end = req_offset + want;

    var cursor = req_offset;
    var out_pos: usize = 0;

    const start_idx = lowerBoundEnd(extents, cursor);
    for (extents[start_idx..]) |ext| {
        if (ext.range_end <= cursor) continue;
        if (ext.range_start >= req_end) break;

        // 1. Gap before this extent -> read from base object (zero-filling past base_size).
        if (cursor < ext.range_start) {
            const gap_end = @min(ext.range_start, req_end);
            const gap_len: usize = @intCast(gap_end - cursor);
            try readBaseSegment(io, base_ctx, base_read, base_size, cursor, dst[out_pos..][0..gap_len]);
            cursor = gap_end;
            out_pos += gap_len;
        }

        // 2. Overlap with this extent -> zero-fill or read from WAL!
        const ov_end = @min(ext.range_end, req_end);
        const ov_len: usize = @intCast(ov_end - cursor);
        if (ov_len > 0) {
            switch (ext.kind) {
                .zero_hole => @memset(dst[out_pos..][0..ov_len], 0),
                .wal_data => {
                    const delta = cursor - ext.range_start;
                    const got = try wal_read(wal_ctx, io, ext.wal_node_id, ext.wal_data_offset + delta, dst[out_pos..][0..ov_len]);
                    if (got < ov_len) @memset(dst[out_pos + got ..][0 .. ov_len - got], 0);
                },
            }
            cursor = ov_end;
            out_pos += ov_len;
        }
    }

    // 3. Trailing gap after last extent -> read from base object.
    if (cursor < req_end) {
        const tail_len: usize = @intCast(req_end - cursor);
        try readBaseSegment(io, base_ctx, base_read, base_size, cursor, dst[out_pos..][0..tail_len]);
    }
    return want;
}

fn readBaseSegment(
    io: Io,
    base_ctx: *anyopaque,
    base_read: BaseReadFn,
    base_size: u64,
    offset: u64,
    dst: []u8,
) errors.Error!void {
    if (offset >= base_size) {
        @memset(dst, 0);
        return;
    }
    const readable: usize = @intCast(@min(@as(u64, dst.len), base_size - offset));
    const got = try base_read(base_ctx, io, offset, dst[0..readable]);
    if (got < dst.len) @memset(dst[got..], 0);
}

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");

test "OverlayMap: overlapping partial writes, middle splits, PUNCH_HOLE tombstones, and composeRead exactness" {
    const gpa = testing.allocator;
    const io = testing.io;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const base_data = "0123456789ABCDEF"; // 16 bytes
    var wal_blob: [64]u8 = @splat(0);
    // Write 1: [2..12) = "aaaaaaaaaa" at wal offset 0
    @memcpy(wal_blob[0..10], "aaaaaaaaaa");
    // Write 2: [4..8) = "BBBB" at wal offset 16 (splits Write 1 into [2..4), [4..8), [8..12)!)
    @memcpy(wal_blob[16..20], "BBBB");
    // Write 3: [14..20) = "ZZZZZZ" at wal offset 32 (extends past base EOF!)
    @memcpy(wal_blob[32..38], "ZZZZZZ");

    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try applyOverlay(&tx, gpa, 1, 99, .{ .kind = .wal_data, .range_start = 2, .range_end = 12, .wal_node_id = 1, .wal_data_offset = 0, .lsn = 1 });
        try applyOverlay(&tx, gpa, 1, 99, .{ .kind = .wal_data, .range_start = 4, .range_end = 8, .wal_node_id = 1, .wal_data_offset = 16, .lsn = 2 });
        try applyOverlay(&tx, gpa, 1, 99, .{ .kind = .zero_hole, .range_start = 9, .range_end = 11, .lsn = 3 });
        try applyOverlay(&tx, gpa, 1, 99, .{ .kind = .wal_data, .range_start = 14, .range_end = 20, .wal_node_id = 1, .wal_data_offset = 32, .lsn = 4 });
        _ = try tx.commit();
    }

    var tx = try kv.metaStore().begin(io, .{});
    defer tx.deinit();
    var exts = try loadExtents(&tx, gpa, 1, 99);
    defer exts.deinit(gpa);

    // Expected 20-byte composed view:
    // [0..2)   = "01"   (base)
    // [2..4)   = "aa"   (Write 1 left fragment)
    // [4..8)   = "BBBB" (Write 2)
    // [8..9)   = "a"    (Write 1 right-left fragment)
    // [9..11)  = "\0\0" (PUNCH_HOLE tombstone!)
    // [11..12) = "a"    (Write 1 tail fragment)
    // [12..14) = "CD"   (base)
    // [14..20) = "ZZZZZZ" (Write 3 past base EOF!)
    const Ctx = struct {
        base: []const u8,
        wal: []const u8,
        fn rBase(p: *anyopaque, _: Io, off: u64, dst: []u8) errors.Error!usize {
            const c: *@This() = @ptrCast(@alignCast(p));
            if (off >= c.base.len) return 0;
            const n = @min(dst.len, c.base.len - @as(usize, @intCast(off)));
            @memcpy(dst[0..n], c.base[@intCast(off)..][0..n]);
            return n;
        }
        fn rWal(p: *anyopaque, _: Io, _: u64, off: u64, dst: []u8) errors.Error!usize {
            const c: *@This() = @ptrCast(@alignCast(p));
            const n = @min(dst.len, c.wal.len - @as(usize, @intCast(off)));
            @memcpy(dst[0..n], c.wal[@intCast(off)..][0..n]);
            return n;
        }
    };
    var ctx: Ctx = .{ .base = base_data, .wal = &wal_blob };

    var out: [24]u8 = undefined;
    const got = try composeRead(io, &ctx, Ctx.rBase, &ctx, Ctx.rWal, exts.items, base_data.len, 20, 0, &out);
    try testing.expectEqual(@as(usize, 20), got);
    try testing.expectEqualSlices(u8, "01aaBBBBa\x00\x00aCDZZZZZZ", out[0..20]);

    // Sub-range read starting mid-extent [5..15):
    var sub: [10]u8 = undefined;
    const got2 = try composeRead(io, &ctx, Ctx.rBase, &ctx, Ctx.rWal, exts.items, base_data.len, 20, 5, &sub);
    try testing.expectEqual(@as(usize, 10), got2);
    try testing.expectEqualSlices(u8, "BBBa\x00\x00aCDZ", &sub);
}

test "OverlayMap: applyOverlayBatch merges, overwrites, and splits disjoint extents in one scan" {
    const gpa = testing.allocator;
    const io = testing.io;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try applyOverlayBatch(&tx, gpa, 1, 77, &.{
            .{ .kind = .wal_data, .range_start = 0, .range_end = 10, .wal_node_id = 1, .wal_data_offset = 0, .lsn = 1 },
            .{ .kind = .wal_data, .range_start = 0, .range_end = 10, .wal_node_id = 1, .wal_data_offset = 100, .lsn = 2 },
            .{ .kind = .zero_hole, .range_start = 3, .range_end = 7, .lsn = 3 },
            .{ .kind = .wal_data, .range_start = 20, .range_end = 30, .wal_node_id = 1, .wal_data_offset = 200, .lsn = 4 },
        });
        _ = try tx.commit();
    }

    var tx = try kv.metaStore().begin(io, .{});
    defer tx.deinit();
    var exts = try loadExtents(&tx, gpa, 1, 77);
    defer exts.deinit(gpa);

    try testing.expectEqual(@as(usize, 4), exts.items.len);
    try testing.expectEqual(@as(u64, 0), exts.items[0].range_start);
    try testing.expectEqual(@as(u64, 3), exts.items[0].range_end);
    try testing.expectEqual(@as(u64, 100), exts.items[0].wal_data_offset);
    try testing.expectEqual(ExtentKind.zero_hole, exts.items[1].kind);
    try testing.expectEqual(@as(u64, 3), exts.items[1].range_start);
    try testing.expectEqual(@as(u64, 7), exts.items[1].range_end);
    try testing.expectEqual(@as(u64, 7), exts.items[2].range_start);
    try testing.expectEqual(@as(u64, 10), exts.items[2].range_end);
    try testing.expectEqual(@as(u64, 107), exts.items[2].wal_data_offset);
    try testing.expectEqual(@as(u64, 20), exts.items[3].range_start);
    try testing.expectEqual(@as(u64, 30), exts.items[3].range_end);
}

test "OverlayMap: loadExtents and clearOverlays paginate cleanly past 4096 extents without truncation" {
    const gpa = testing.allocator;
    const io = testing.io;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const total: usize = 4500;
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        for (0..total) |i| {
            const off: u64 = @as(u64, i) * 4096;
            var buf: [OverlayExtent.wire_len]u8 = undefined;
            (OverlayExtent{
                .kind = .wal_data,
                .range_start = off,
                .range_end = off + 4096,
                .wal_node_id = 1,
                .wal_data_offset = off,
                .lsn = i + 1,
            }).encode(&buf);
            const k = keyspace.overlayKey(1, 555, off);
            try tx.put(&k, &buf);
        }
        _ = try tx.commit();
    }

    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        var exts = try loadExtents(&tx, gpa, 1, 555);
        defer exts.deinit(gpa);
        try testing.expectEqual(total, exts.items.len);
        try testing.expectEqual(@as(u64, (total - 1) * 4096), exts.items[total - 1].range_start);
        try clearOverlays(&tx, gpa, 1, 555);
        _ = try tx.commit();
    }

    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        var exts = try loadExtents(&tx, gpa, 1, 555);
        defer exts.deinit(gpa);
        try testing.expectEqual(@as(usize, 0), exts.items.len);
    }
}

test "OverlayMap: range-scoped applyOverlayBatch splits >4MiB extents and trims crossing predecessors accurately" {
    const gpa = testing.allocator;
    const io = testing.io;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const MB: u64 = 1024 * 1024;
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        // 10 MiB zero_hole at 96 MiB -> splits into [96..100), [100..104), [104..106)
        // Plus distant extents at 0 and 200 MiB that must stay completely untouched!
        try applyOverlayBatch(&tx, gpa, 1, 888, &.{
            .{ .kind = .wal_data, .range_start = 0, .range_end = 4096, .wal_node_id = 1, .wal_data_offset = 0, .lsn = 1 },
            .{ .kind = .zero_hole, .range_start = 96 * MB, .range_end = 106 * MB, .lsn = 2 },
            .{ .kind = .wal_data, .range_start = 200 * MB, .range_end = 200 * MB + 4096, .wal_node_id = 1, .wal_data_offset = 4096, .lsn = 3 },
        });
        _ = try tx.commit();
    }
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        // Patch [99 MiB .. 101 MiB) crossing boundary between [96..100) and [100..104)!
        try applyOverlayBatch(&tx, gpa, 1, 888, &.{
            .{ .kind = .wal_data, .range_start = 99 * MB, .range_end = 101 * MB, .wal_node_id = 1, .wal_data_offset = 8192, .lsn = 4 },
        });
        _ = try tx.commit();
    }

    var tx = try kv.metaStore().begin(io, .{});
    defer tx.deinit();
    var exts = try loadExtents(&tx, gpa, 1, 888);
    defer exts.deinit(gpa);
    try testing.expectEqual(@as(usize, 6), exts.items.len);
    try testing.expectEqual(@as(u64, 0), exts.items[0].range_start);
    try testing.expectEqual(@as(u64, 96 * MB), exts.items[1].range_start);
    try testing.expectEqual(@as(u64, 99 * MB), exts.items[1].range_end);
    try testing.expectEqual(ExtentKind.wal_data, exts.items[2].kind);
    try testing.expectEqual(@as(u64, 99 * MB), exts.items[2].range_start);
    try testing.expectEqual(@as(u64, 101 * MB), exts.items[2].range_end);
    try testing.expectEqual(@as(u64, 101 * MB), exts.items[3].range_start);
    try testing.expectEqual(@as(u64, 104 * MB), exts.items[3].range_end);
    try testing.expectEqual(@as(u64, 104 * MB), exts.items[4].range_start);
    try testing.expectEqual(@as(u64, 106 * MB), exts.items[4].range_end);
    try testing.expectEqual(@as(u64, 200 * MB), exts.items[5].range_start);
}

fn overlayFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    _ = OverlayExtent.decode(buf[0..len]) catch {};
}

test "fuzz: OverlayExtent decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, overlayFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 1, 1, 0, 0 }), fuzzkit.slice("corrupt-overlay-extent") },
    });
}
