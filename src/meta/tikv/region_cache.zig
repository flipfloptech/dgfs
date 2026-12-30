//! Lock-free `ArcSwap`-published TiKV Region Range Cache (charter §5.1).
//!
//! Maps raw key ranges `[start_key, end_key)` (empty `end_key` = `+infinity`)
//! to `(RegionID, RegionEpoch, LeaderPeer, StoreAddr)` so:
//!   - Every metadata read/write resolves its target TiKV store with ZERO locks
//!     on the hot path (single `ArcSwap.load` + binary search).
//!   - `allKeysInOneRegion(keys)` decides TiKV 1PC vs Async Commit in O(k log R).
//!   - `upsertRegion` and `invalidateRegion` publish immutable snapshots under
//!     an updater mutex while concurrent readers continue uninterrupted, guarding
//!     against stale updates by checking `RegionEpoch` monotonicity.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const arc_swap = @import("../../sync/arc_swap.zig");
const proto = @import("proto.zig");

pub const RegionEntry = struct {
    id: u64,
    start_key: []u8, // raw user key (inclusive)
    end_key: []u8, // raw user key (exclusive; empty = unbounded +inf)
    epoch: proto.RegionEpoch,
    leader: proto.Peer,
    store_addr: []u8,

    pub fn clone(self: RegionEntry, gpa: Allocator) Allocator.Error!RegionEntry {
        const sk = try gpa.dupe(u8, self.start_key);
        errdefer gpa.free(sk);
        const ek = try gpa.dupe(u8, self.end_key);
        errdefer gpa.free(ek);
        const addr = try gpa.dupe(u8, self.store_addr);
        errdefer gpa.free(addr);
        return .{
            .id = self.id,
            .start_key = sk,
            .end_key = ek,
            .epoch = self.epoch,
            .leader = self.leader,
            .store_addr = addr,
        };
    }

    pub fn deinit(self: RegionEntry, gpa: Allocator) void {
        gpa.free(self.start_key);
        gpa.free(self.end_key);
        gpa.free(self.store_addr);
    }

    pub fn containsKey(self: RegionEntry, key: []const u8) bool {
        if (std.mem.order(u8, key, self.start_key) == .lt) return false;
        if (self.end_key.len > 0 and std.mem.order(u8, key, self.end_key) != .lt) return false;
        return true;
    }

    pub fn overlaps(self: RegionEntry, other: RegionEntry) bool {
        if (other.end_key.len > 0 and std.mem.order(u8, self.start_key, other.end_key) != .lt) return false;
        if (self.end_key.len > 0 and std.mem.order(u8, other.start_key, self.end_key) != .lt) return false;
        return true;
    }

    pub fn context(self: RegionEntry) proto.Context {
        return .{
            .region_id = self.id,
            .region_epoch = self.epoch,
            .peer = self.leader,
        };
    }
};

pub const RegionTable = struct {
    /// Sorted ascending by `start_key`, non-overlapping.
    regions: []RegionEntry,

    pub fn deinit(self: *RegionTable, gpa: Allocator) void {
        for (self.regions) |r| r.deinit(gpa);
        gpa.free(self.regions);
    }

    /// Binary search for the cached Region containing `key`.
    pub fn find(self: *const RegionTable, key: []const u8) ?RegionEntry {
        if (self.regions.len == 0) return null;
        var lo: usize = 0;
        var hi: usize = self.regions.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, self.regions[mid].start_key, key) != .gt) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if (lo == 0) return null;
        const cand = self.regions[lo - 1];
        return if (cand.containsKey(key)) cand else null;
    }

    /// True iff all `keys` are cached and map to the exact same Region ID
    /// (the prerequisite for TiKV 1PC single-RTT commit).
    pub fn allKeysInOneRegion(self: *const RegionTable, keys: []const []const u8) bool {
        if (keys.len == 0) return true;
        const first = self.find(keys[0]) orelse return false;
        for (keys[1..]) |k| {
            if (!first.containsKey(k)) return false;
        }
        return true;
    }
};

const TableArc = arc_swap.Arc(RegionTable);
const TableSwap = arc_swap.ArcSwap(RegionTable);

pub const RegionCache = struct {
    gpa: Allocator,
    write_mu: Io.Mutex = .init,
    slot: TableSwap,

    pub fn init(gpa: Allocator) Allocator.Error!RegionCache {
        const empty = try gpa.alloc(RegionEntry, 0);
        errdefer gpa.free(empty);
        const arc = try TableArc.create(gpa, .{ .regions = empty });
        return .{
            .gpa = gpa,
            .slot = .init(arc),
        };
    }

    pub fn deinit(self: *RegionCache) void {
        self.slot.deinit();
    }

    /// Latch-free snapshot handle. Caller calls `.release()` when done.
    pub fn loadSnapshot(self: *RegionCache) *TableArc {
        return self.slot.load();
    }

    /// Publish a fresh/updated Region metadata record, evicting any superseded
    /// overlapping ranges (e.g. parent region after a TiKV split/merge).
    /// Stale updates (`same id` with older epoch) are safely ignored.
    pub fn upsert(
        self: *RegionCache,
        io: Io,
        id: u64,
        start_key: []const u8,
        end_key: []const u8,
        epoch: proto.RegionEpoch,
        leader: proto.Peer,
        store_addr: []const u8,
    ) Allocator.Error!void {
        self.write_mu.lockUncancelable(io);
        defer self.write_mu.unlock(io);

        const cur = self.slot.load();
        defer cur.release();

        // Reject stale epoch for an already-cached region id.
        for (cur.value.regions) |r| {
            if (r.id == id) {
                if (epoch.version < r.epoch.version or
                    (epoch.version == r.epoch.version and epoch.conf_ver < r.epoch.conf_ver))
                {
                    return;
                }
            }
        }

        const incoming: RegionEntry = .{
            .id = id,
            .start_key = @constCast(start_key),
            .end_key = @constCast(end_key),
            .epoch = epoch,
            .leader = leader,
            .store_addr = @constCast(store_addr),
        };

        var next: std.ArrayList(RegionEntry) = .empty;
        errdefer {
            for (next.items) |r| r.deinit(self.gpa);
            next.deinit(self.gpa);
        }

        for (cur.value.regions) |r| {
            if (r.id == id or r.overlaps(incoming)) continue;
            try next.append(self.gpa, try r.clone(self.gpa));
        }
        try next.append(self.gpa, try incoming.clone(self.gpa));

        std.mem.sort(RegionEntry, next.items, {}, struct {
            fn lessThan(_: void, a: RegionEntry, b: RegionEntry) bool {
                return std.mem.order(u8, a.start_key, b.start_key) == .lt;
            }
        }.lessThan);

        const slice = try next.toOwnedSlice(self.gpa);
        errdefer {
            for (slice) |r| r.deinit(self.gpa);
            self.gpa.free(slice);
        }
        const arc = try TableArc.create(self.gpa, .{ .regions = slice });
        self.slot.store(arc);
    }

    /// Evict a cached Region (on `EpochNotMatch`, `RegionNotFound`, `NotLeader`).
    pub fn invalidate(self: *RegionCache, io: Io, region_id: u64) Allocator.Error!void {
        self.write_mu.lockUncancelable(io);
        defer self.write_mu.unlock(io);

        const cur = self.slot.load();
        defer cur.release();

        var found = false;
        for (cur.value.regions) |r| if (r.id == region_id) {
            found = true;
            break;
        };
        if (!found) return;

        var next: std.ArrayList(RegionEntry) = .empty;
        errdefer {
            for (next.items) |r| r.deinit(self.gpa);
            next.deinit(self.gpa);
        }
        for (cur.value.regions) |r| {
            if (r.id == region_id) continue;
            try next.append(self.gpa, try r.clone(self.gpa));
        }
        const slice = try next.toOwnedSlice(self.gpa);
        errdefer {
            for (slice) |r| r.deinit(self.gpa);
            self.gpa.free(slice);
        }
        const arc = try TableArc.create(self.gpa, .{ .regions = slice });
        self.slot.store(arc);
    }
};

const testing = std.testing;

test "RegionCache: latch-free lookup, 1PC predicate, split replacement, and stale-epoch refusal" {
    var cache = try RegionCache.init(testing.allocator);
    defer cache.deinit();
    const io = testing.io;

    // Initial full-keyspace Region 1 covering ["", +inf).
    try cache.upsert(io, 1, "", "", .{ .conf_ver = 1, .version = 1 }, .{ .id = 11, .store_id = 1 }, "127.0.0.1:20160");
    {
        const snap = cache.loadSnapshot();
        defer snap.release();
        try testing.expect(snap.value.allKeysInOneRegion(&.{ "a", "m", "z" }));
        try testing.expectEqual(@as(u64, 1), snap.value.find("m").?.id);
    }

    // Region 1 splits at "m" into Region 1 ["", "m") v2 and Region 2 ["m", +inf) v2.
    try cache.upsert(io, 1, "", "m", .{ .conf_ver = 1, .version = 2 }, .{ .id = 11, .store_id = 1 }, "127.0.0.1:20160");
    try cache.upsert(io, 2, "m", "", .{ .conf_ver = 1, .version = 2 }, .{ .id = 21, .store_id = 2 }, "127.0.0.1:20161");

    // Stale v1 update for Region 1 must be ignored.
    try cache.upsert(io, 1, "", "", .{ .conf_ver = 1, .version = 1 }, .{ .id = 11, .store_id = 1 }, "127.0.0.1:20160");

    {
        const snap = cache.loadSnapshot();
        defer snap.release();
        try testing.expectEqual(@as(u64, 1), snap.value.find("a").?.id);
        try testing.expectEqual(@as(u64, 2), snap.value.find("m").?.id);
        try testing.expectEqual(@as(u64, 2), snap.value.find("z").?.id);
        try testing.expect(snap.value.allKeysInOneRegion(&.{ "a", "b", "l" }));
        try testing.expect(!snap.value.allKeysInOneRegion(&.{ "a", "m" }));
    }

    try cache.invalidate(io, 2);
    {
        const snap = cache.loadSnapshot();
        defer snap.release();
        try testing.expect(snap.value.find("m") == null);
        try testing.expectEqual(@as(u64, 1), snap.value.find("a").?.id);
    }
}
