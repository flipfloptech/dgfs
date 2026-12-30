//! GPFS-Strict Metadata & Data Tokens (`src/coherence/tokens.zig`; charter §6.2).
//!
//! Token Modes:
//!   - `ms` (Metadata Shared): caches inode attrs, xattrs, dentries (`FOPEN_CACHE_DIR`).
//!   - `mx` (Metadata Exclusive): exclusive metadata mutation right.
//!   - `dr` (Data Read): caches read data (`FOPEN_KEEP_CACHE` + local Read Cache).
//!   - `dw` (Data Write, byte-range `[start, end)`): allows buffering writes in
//!     local RAM Write Cache / Local NVMe WAL; disjoint byte ranges on the same
//!     file grant concurrently across nodes (parallel shared-file HPC writes!).
//!
//! Lock-order discipline (Charter §2 Level 3):
//!   - The per-authority token mutex is NEVER held across peer network recall RPCs.
//!   - Recalls queue kernel invalidations (`FUSE_NOTIFY_INVAL_INODE` / `ENTRY`)
//!     asynchronously before returning `RecallAck` (deadlock freedom proved by
//!     `tokens_model.zig`).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");

pub const stats = struct {
    pub var token_grants: counters.ShardedCounter = .{};
    pub var token_recalls: counters.ShardedCounter = .{};
    pub var token_releases: counters.ShardedCounter = .{};
    pub var token_evictions: counters.ShardedCounter = .{};
    pub var token_active: counters.Gauge = .{};
};

pub const TokenMode = enum(u8) {
    ms = 1, // Metadata Shared
    mx = 2, // Metadata Exclusive
    dr = 3, // Data Read
    dw = 4, // Data Write (byte-range)

    pub fn isMeta(self: TokenMode) bool {
        return self == .ms or self == .mx;
    }

    pub fn isWrite(self: TokenMode) bool {
        return self == .mx or self == .dw;
    }
};

pub const ByteRange = struct {
    start: u64 = 0,
    /// Exclusive end (`std.math.maxInt(u64)` = EOF / whole file).
    end: u64 = std.math.maxInt(u64),

    pub const whole_file: ByteRange = .{ .start = 0, .end = std.math.maxInt(u64) };

    pub fn overlaps(a: ByteRange, b: ByteRange) bool {
        return a.start < b.end and b.start < a.end;
    }

    pub fn contains(self: ByteRange, other: ByteRange) bool {
        return self.start <= other.start and self.end >= other.end;
    }
};

/// Returns true iff holding `held` by another member conflicts with granting `want`.
pub fn modesConflict(held_mode: TokenMode, held_range: ByteRange, want_mode: TokenMode, want_range: ByteRange) bool {
    // Metadata tokens and data tokens are orthogonal domains.
    if (held_mode.isMeta() != want_mode.isMeta()) return false;
    if (held_mode.isMeta()) {
        // MS <-> MS compatible; MX conflicts with MS and MX.
        return held_mode == .mx or want_mode == .mx;
    }
    // Data domain: DR <-> DR compatible; DW conflicts with DR or overlapping DW!
    if (held_mode == .dr and want_mode == .dr) return false;
    return held_range.overlaps(want_range);
}

pub const Grant = struct {
    member_id: u64,
    mode: TokenMode,
    range: ByteRange,
    gen: u64,
};

pub const RecallReq = struct {
    target_member_id: u64,
    ino: u64,
    mode: TokenMode,
    range: ByteRange,
    gen: u64,
};

/// Callback invoked outside the token mutex to send a `TokenRecall` over the
/// cluster wire (or directly to a local handler) and wait for `RecallAck`.
pub const RecallFn = *const fn (ctx: *anyopaque, io: Io, req: RecallReq) errors.Error!void;

/// Authority-side GPFS token table hosted by each slot lease holder.
pub const TokenAuthority = struct {
    gpa: Allocator,
    mutex: Io.Mutex = .init,
    next_gen: u64 = 1,
    /// `ino` -> active `Grant` list.
    tables: std.AutoHashMapUnmanaged(u64, std.ArrayList(Grant)) = .empty,

    pub fn init(gpa: Allocator) TokenAuthority {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *TokenAuthority) void {
        var it = self.tables.valueIterator();
        while (it.next()) |list| list.deinit(self.gpa);
        self.tables.deinit(self.gpa);
    }

    /// Acquire a GPFS-strict token on `ino` for `requester_member`.
    /// Recalls all conflicting grants from other members (outside the mutex!)
    /// before installing the new grant.
    pub fn acquire(
        self: *TokenAuthority,
        io: Io,
        ino: u64,
        mode: TokenMode,
        range: ByteRange,
        requester_member: u64,
        recall_ctx: ?*anyopaque,
        recall_fn: ?RecallFn,
    ) errors.Error!u64 {
        while (true) {
            var to_recall: std.ArrayList(RecallReq) = .empty;
            defer to_recall.deinit(self.gpa);

            self.mutex.lockUncancelable(io);
            const gop = self.tables.getOrPut(self.gpa, ino) catch {
                self.mutex.unlock(io);
                return error.OutOfMemory;
            };
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            const list = gop.value_ptr;

            // Fast path: requester already holds a covering grant of this mode.
            for (list.items) |g| {
                if (g.member_id == requester_member and g.mode == mode and g.range.contains(range)) {
                    const gen = g.gen;
                    self.mutex.unlock(io);
                    return gen;
                }
            }

            // Collect conflicting grants held by OTHER members.
            for (list.items) |g| {
                if (g.member_id == requester_member) continue;
                if (modesConflict(g.mode, g.range, mode, range)) {
                    to_recall.append(self.gpa, .{
                        .target_member_id = g.member_id,
                        .ino = ino,
                        .mode = g.mode,
                        .range = g.range,
                        .gen = g.gen,
                    }) catch {
                        self.mutex.unlock(io);
                        return error.OutOfMemory;
                    };
                }
            }

            if (to_recall.items.len == 0) {
                const gen = self.next_gen;
                self.next_gen += 1;
                list.append(self.gpa, .{
                    .member_id = requester_member,
                    .mode = mode,
                    .range = range,
                    .gen = gen,
                }) catch {
                    self.mutex.unlock(io);
                    return error.OutOfMemory;
                };
                self.mutex.unlock(io);
                stats.token_grants.inc();
                _ = stats.token_active.add(1);
                return gen;
            }
            self.mutex.unlock(io);

            // Recall conflicting holders OUTSIDE the mutex (Charter §2 Level 3)!
            for (to_recall.items) |req| {
                stats.token_recalls.inc();
                if (recall_fn) |cb| {
                    try cb(recall_ctx.?, io, req);
                }
                self.revokeGrant(io, req.ino, req.target_member_id, req.gen);
            }
            // Loop and re-check under mutex in case a concurrent grant arrived.
        }
    }

    pub fn revokeGrant(self: *TokenAuthority, io: Io, ino: u64, member_id: u64, gen: u64) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.tables.getPtr(ino)) |list| {
            var i: usize = 0;
            while (i < list.items.len) {
                if (list.items[i].member_id == member_id and list.items[i].gen == gen) {
                    _ = list.swapRemove(i);
                    _ = stats.token_active.sub(1);
                } else {
                    i += 1;
                }
            }
        }
    }

    pub fn release(self: *TokenAuthority, io: Io, ino: u64, member_id: u64, mode: TokenMode) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.tables.getPtr(ino)) |list| {
            var i: usize = 0;
            while (i < list.items.len) {
                if (list.items[i].member_id == member_id and list.items[i].mode == mode) {
                    _ = list.swapRemove(i);
                    stats.token_releases.inc();
                    _ = stats.token_active.sub(1);
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Evict every token held by a crashed/expired peer (`T_owner` lease expiry).
    pub fn evictMember(self: *TokenAuthority, io: Io, member_id: u64) u64 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var removed: u64 = 0;
        var it = self.tables.valueIterator();
        while (it.next()) |list| {
            var i: usize = 0;
            while (i < list.items.len) {
                if (list.items[i].member_id == member_id) {
                    _ = list.swapRemove(i);
                    removed += 1;
                } else {
                    i += 1;
                }
            }
        }
        if (removed > 0) {
            stats.token_evictions.add(removed);
            _ = stats.token_active.sub(removed);
        }
        return removed;
    }

    pub fn holderCount(self: *TokenAuthority, io: Io, ino: u64) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return if (self.tables.get(ino)) |list| list.items.len else 0;
    }
};

// ---------------------------------------------------------------------------
// Local client-side token cache + async FUSE invalidation callback
// ---------------------------------------------------------------------------

pub const InvalidateFn = *const fn (ctx: *anyopaque, ino: u64, is_data: bool, range: ByteRange) void;

pub const LocalTokenCache = struct {
    gpa: Allocator,
    mutex: Io.Mutex = .init,
    held: std.AutoHashMapUnmanaged(u64, std.ArrayList(Grant)) = .empty,

    pub fn init(gpa: Allocator) LocalTokenCache {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *LocalTokenCache) void {
        var it = self.held.valueIterator();
        while (it.next()) |l| l.deinit(self.gpa);
        self.held.deinit(self.gpa);
    }

    pub fn install(self: *LocalTokenCache, io: Io, ino: u64, grant: Grant) errors.Error!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const gop = self.held.getOrPut(self.gpa, ino) catch return error.OutOfMemory;
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        gop.value_ptr.append(self.gpa, grant) catch return error.OutOfMemory;
    }

    pub fn has(self: *LocalTokenCache, io: Io, ino: u64, mode: TokenMode, range: ByteRange) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const list = self.held.get(ino) orelse return false;
        for (list.items) |g| {
            if (g.mode == mode and g.range.contains(range)) return true;
        }
        return false;
    }

    /// Process an incoming recall: drops matching local token(s) and invokes
    /// `inval_fn` (which MUST queue kernel `FUSE_NOTIFY_INVAL_INODE` fire-and-forget
    /// without blocking the recall ack!).
    pub fn handleRecall(
        self: *LocalTokenCache,
        io: Io,
        ino: u64,
        mode: TokenMode,
        range: ByteRange,
        inval_ctx: ?*anyopaque,
        inval_fn: ?InvalidateFn,
    ) void {
        var revoked_any = false;
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            if (self.held.getPtr(ino)) |list| {
                var i: usize = 0;
                while (i < list.items.len) {
                    const g = list.items[i];
                    if (g.mode == mode and g.range.overlaps(range)) {
                        _ = list.swapRemove(i);
                        revoked_any = true;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        if (revoked_any) {
            if (inval_fn) |cb| cb(inval_ctx.?, ino, !mode.isMeta(), range);
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "TokenAuthority: MS/DR share concurrently, MX/DW trigger recalls, disjoint DW ranges run in parallel, eviction clears crashed peers" {
    const gpa = testing.allocator;
    const io = testing.io;
    var auth = TokenAuthority.init(gpa);
    defer auth.deinit();

    var local1 = LocalTokenCache.init(gpa);
    defer local1.deinit();

    const RecallProbe = struct {
        local: *LocalTokenCache,
        recalls_seen: u32 = 0,
        invals_seen: u32 = 0,

        fn onInval(ctx: *anyopaque, _: u64, _: bool, _: ByteRange) void {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            p.invals_seen += 1;
        }

        fn onRecall(ctx: *anyopaque, io_arg: Io, req: RecallReq) errors.Error!void {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            p.recalls_seen += 1;
            p.local.handleRecall(io_arg, req.ino, req.mode, req.range, p, onInval);
        }
    };
    var probe: RecallProbe = .{ .local = &local1 };

    // 1. Node 1 and Node 2 both acquire MS on ino 42 -> 0 recalls!
    const g1 = try auth.acquire(io, 42, .ms, .whole_file, 1, &probe, RecallProbe.onRecall);
    try local1.install(io, 42, .{ .member_id = 1, .mode = .ms, .range = .whole_file, .gen = g1 });
    _ = try auth.acquire(io, 42, .ms, .whole_file, 2, &probe, RecallProbe.onRecall);
    try testing.expectEqual(@as(u32, 0), probe.recalls_seen);
    try testing.expect(local1.has(io, 42, .ms, .whole_file));

    // 2. Node 2 upgrades to MX -> MUST recall Node 1's MS and queue invalidation!
    _ = try auth.acquire(io, 42, .mx, .whole_file, 2, &probe, RecallProbe.onRecall);
    try testing.expectEqual(@as(u32, 1), probe.recalls_seen);
    try testing.expectEqual(@as(u32, 1), probe.invals_seen);
    try testing.expect(!local1.has(io, 42, .ms, .whole_file));

    // 3. Disjoint byte-range DW grants on ino 99 run concurrently with ZERO recalls!
    _ = try auth.acquire(io, 99, .dw, .{ .start = 0, .end = 4096 }, 1, &probe, RecallProbe.onRecall);
    _ = try auth.acquire(io, 99, .dw, .{ .start = 4096, .end = 8192 }, 2, &probe, RecallProbe.onRecall);
    try testing.expectEqual(@as(u32, 1), probe.recalls_seen); // still 1!

    // Overlapping DW from Node 2 recalls Node 1's [0..4096)!
    _ = try auth.acquire(io, 99, .dw, .{ .start = 2048, .end = 6144 }, 2, &probe, RecallProbe.onRecall);
    try testing.expectEqual(@as(u32, 2), probe.recalls_seen);

    // 4. Evicting crashed member 2 drops all its remaining tokens.
    const evicted = auth.evictMember(io, 2);
    try testing.expect(evicted >= 3);
    try testing.expectEqual(@as(usize, 0), auth.holderCount(io, 99));
}

test {
    _ = @import("tokens_model.zig");
}
