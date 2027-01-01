//! Pluggable transactional ordered-KV `MetaStore` interface (charter §5.1).
//!
//! Two implementations share ONE contract:
//!   - `TiKvStore` (`meta/tikv/client.zig`): production pure-Zig `io_uring`
//!     HTTP/2 gRPC client talking directly to TiKV + PD (1PC, Async Commit,
//!     2PC fallback, sorted Pessimistic Locking).
//!   - `MemKvStore` (`meta/mem_kv.zig`): fast in-process ordered-KV simulator
//!     with configurable Region boundaries, 1PC vs Async Commit tracking, and
//!     pessimistic lock / conflict simulation for red-first TDD.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");

pub const stats = struct {
    pub var tikv_1pc_commits: counters.ShardedCounter = .{};
    pub var tikv_async_commits: counters.ShardedCounter = .{};
    pub var tikv_2pc_fallbacks: counters.ShardedCounter = .{};
    pub var tikv_pessimistic_locks: counters.ShardedCounter = .{};
    pub var tikv_write_conflicts: counters.ShardedCounter = .{};
    pub var tikv_tso_batches: counters.ShardedCounter = .{};
    pub var tikv_region_retries: counters.ShardedCounter = .{};
    pub var tikv_lock_resolutions: counters.ShardedCounter = .{};
    pub var tikv_tx_ns: counters.ShardedLatencyHistogram = .{};
    pub var tikv_unsorted_pessimistic_locks: counters.Tripwire = .init("tikv_unsorted_pessimistic_locks");
};

pub const CommitMode = enum(u8) {
    empty,
    one_pc,
    async_commit,
    two_pc,
};

pub const CommitResult = struct {
    commit_ts: u64,
    mode: CommitMode,
};

pub const TxOptions = struct {
    pessimistic: bool = false,
    try_one_pc: bool = true,
    use_async_commit: bool = true,
};

pub const KvPair = struct {
    key: []u8,
    value: []u8,

    pub fn deinit(self: KvPair, gpa: Allocator) void {
        gpa.free(self.key);
        gpa.free(self.value);
    }
};

pub const ScanResult = struct {
    items: std.ArrayList(KvPair) = .empty,

    pub fn deinit(self: *ScanResult, gpa: Allocator) void {
        for (self.items.items) |kv| kv.deinit(gpa);
        self.items.deinit(gpa);
    }
};

pub const BatchGetResult = struct {
    values: []?[]u8,

    pub fn deinit(self: BatchGetResult, gpa: Allocator) void {
        for (self.values) |v| {
            if (v) |s| gpa.free(s);
        }
        gpa.free(self.values);
    }
};

/// Canonical ascending lexicographical key sort + dedup (Charter §2 level 7:
/// all multi-key pessimistic lock acquisitions sort keys strictly ascending
/// to guarantee deadlock freedom inside TiKV).
pub fn sortUniqueKeys(gpa: Allocator, keys: []const []const u8) Allocator.Error![][]const u8 {
    var out = try gpa.alloc([]const u8, keys.len);
    @memcpy(out, keys);
    std.mem.sort([]const u8, out, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    var unique: usize = 0;
    for (out) |k| {
        if (unique == 0 or !std.mem.eql(u8, out[unique - 1], k)) {
            out[unique] = k;
            unique += 1;
        }
    }
    return gpa.realloc(out, unique);
}

pub fn isStrictlySorted(keys: []const []const u8) bool {
    if (keys.len <= 1) return true;
    for (1..keys.len) |i| {
        if (std.mem.order(u8, keys[i - 1], keys[i]) != .lt) return false;
    }
    return true;
}

pub const MetaStore = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const TxHandle = *anyopaque;

    pub const VTable = struct {
        beginTx: *const fn (ptr: *anyopaque, io: Io, opts: TxOptions) errors.Error!TxHandle,
        get: *const fn (ptr: *anyopaque, tx: TxHandle, io: Io, gpa: Allocator, key: []const u8) errors.Error!?[]u8,
        batchGet: ?*const fn (ptr: *anyopaque, tx: TxHandle, io: Io, gpa: Allocator, keys: []const []const u8) errors.Error!BatchGetResult = null,
        scan: *const fn (ptr: *anyopaque, tx: TxHandle, io: Io, gpa: Allocator, start_key: []const u8, end_key: []const u8, limit: u32) errors.Error!ScanResult,
        put: *const fn (ptr: *anyopaque, tx: TxHandle, key: []const u8, value: []const u8) errors.Error!void,
        delete: *const fn (ptr: *anyopaque, tx: TxHandle, key: []const u8) errors.Error!void,
        lockKeys: *const fn (ptr: *anyopaque, tx: TxHandle, io: Io, sorted_keys: []const []const u8) errors.Error!void,
        commit: *const fn (ptr: *anyopaque, tx: TxHandle, io: Io) errors.Error!CommitResult,
        rollback: *const fn (ptr: *anyopaque, tx: TxHandle, io: Io) void,
    };

    pub fn begin(self: MetaStore, io: Io, opts: TxOptions) errors.Error!Tx {
        const handle = try self.vtable.beginTx(self.ptr, io, opts);
        return .{ .store = self, .handle = handle, .io = io };
    }
};

/// Ergonomic RAII transaction handle over any `MetaStore`.
pub const Tx = struct {
    store: MetaStore,
    handle: MetaStore.TxHandle,
    io: Io,
    finished: bool = false,

    pub fn get(self: *Tx, gpa: Allocator, key: []const u8) errors.Error!?[]u8 {
        return self.store.vtable.get(self.store.ptr, self.handle, self.io, gpa, key);
    }

    pub fn batchGet(self: *Tx, gpa: Allocator, keys: []const []const u8) errors.Error!BatchGetResult {
        if (self.store.vtable.batchGet) |bg| {
            return bg(self.store.ptr, self.handle, self.io, gpa, keys);
        }
        const vals = gpa.alloc(?[]u8, keys.len) catch return error.OutOfMemory;
        @memset(vals, null);
        errdefer {
            for (vals) |v| if (v) |s| gpa.free(s);
            gpa.free(vals);
        }
        for (keys, 0..) |k, i| {
            vals[i] = try self.get(gpa, k);
        }
        return .{ .values = vals };
    }

    pub fn scan(self: *Tx, gpa: Allocator, start_key: []const u8, end_key: []const u8, limit: u32) errors.Error!ScanResult {
        return self.store.vtable.scan(self.store.ptr, self.handle, self.io, gpa, start_key, end_key, limit);
    }

    pub fn put(self: *Tx, key: []const u8, value: []const u8) errors.Error!void {
        return self.store.vtable.put(self.store.ptr, self.handle, key, value);
    }

    pub fn delete(self: *Tx, key: []const u8) errors.Error!void {
        return self.store.vtable.delete(self.store.ptr, self.handle, key);
    }

    /// Acquire pessimistic locks on `keys` in canonical ascending key order.
    pub fn lockKeys(self: *Tx, gpa: Allocator, keys: []const []const u8) errors.Error!void {
        if (keys.len == 0) return;
        const sorted = sortUniqueKeys(gpa, keys) catch return error.OutOfMemory;
        defer gpa.free(sorted);
        return self.store.vtable.lockKeys(self.store.ptr, self.handle, self.io, sorted);
    }

    pub fn commit(self: *Tx) errors.Error!CommitResult {
        std.debug.assert(!self.finished);
        self.finished = true;
        return self.store.vtable.commit(self.store.ptr, self.handle, self.io);
    }

    pub fn rollback(self: *Tx) void {
        if (self.finished) return;
        self.finished = true;
        self.store.vtable.rollback(self.store.ptr, self.handle, self.io);
    }

    pub fn deinit(self: *Tx) void {
        self.rollback();
    }
};

const testing = std.testing;

test "sortUniqueKeys orders ascending and deduplicates" {
    const sorted = try sortUniqueKeys(testing.allocator, &.{ "k3", "k1", "k2", "k1", "k0", "k3" });
    defer testing.allocator.free(sorted);
    try testing.expectEqual(@as(usize, 4), sorted.len);
    try testing.expectEqualStrings("k0", sorted[0]);
    try testing.expectEqualStrings("k1", sorted[1]);
    try testing.expectEqualStrings("k2", sorted[2]);
    try testing.expectEqualStrings("k3", sorted[3]);
    try testing.expect(isStrictlySorted(sorted));
}
