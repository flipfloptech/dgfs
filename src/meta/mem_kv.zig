//! Fast in-process MVCC transactional ordered-KV `MetaStore` simulator
//! (charter §5.1, §12 Rung 2).
//!
//! Faithfully models TiKV's exact transactional semantics so unit and smoke
//! suites run in milliseconds without an external cluster:
//!   - Monotonic TSO timestamps (`start_ts`, `commit_ts`), snapshot reads,
//!     and read-your-own-writes transaction staging buffer.
//!   - Configurable Region split keys: single-region commits execute as
//!     `.one_pc` (`tikv_1pc_commits`), multi-region commits as `.async_commit`
//!     or `.two_pc` (`tikv_async_commits` / `tikv_2pc_fallbacks`).
//!   - Pessimistic locking (`lockKeys` enforces strictly ascending order per
//!     Charter §2 level 7), write-write conflict detection (`WriteConflict`),
//!     and clean rollback releasing all held locks.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const store_mod = @import("store.zig");
const errors = @import("../core/errors.zig");
const clock = @import("../core/clock.zig");

const VersionEntry = struct {
    commit_ts: u64,
    value: ?[]u8, // null = tombstone delete
};

const KeyHistory = struct {
    key: []u8,
    versions: std.ArrayList(VersionEntry) = .empty, // ascending commit_ts
    pessimistic_owner: ?u64 = null, // start_ts holding pessimistic lock

    fn deinit(self: *KeyHistory, gpa: Allocator) void {
        gpa.free(self.key);
        for (self.versions.items) |v| if (v.value) |b| gpa.free(b);
        self.versions.deinit(gpa);
    }

    fn latestAt(self: *const KeyHistory, read_ts: u64) ?[]const u8 {
        var i = self.versions.items.len;
        while (i > 0) {
            i -= 1;
            const v = self.versions.items[i];
            if (v.commit_ts <= read_ts) return v.value;
        }
        return null;
    }

    fn latestCommitTs(self: *const KeyHistory) u64 {
        if (self.versions.items.len == 0) return 0;
        return self.versions.items[self.versions.items.len - 1].commit_ts;
    }
};

const StagedOp = union(enum) {
    put: []u8,
    delete,
};

const StagedEntry = struct {
    key: []u8,
    op: StagedOp,

    fn deinit(self: StagedEntry, gpa: Allocator) void {
        gpa.free(self.key);
        switch (self.op) {
            .put => |v| gpa.free(v),
            .delete => {},
        }
    }
};

const MemTx = struct {
    start_ts: u64,
    for_update_ts: u64,
    opts: store_mod.TxOptions,
    started_ns: u64,
    staged: std.ArrayList(StagedEntry) = .empty,
    locked_keys: std.ArrayList([]u8) = .empty,

    fn deinit(self: *MemTx, gpa: Allocator) void {
        for (self.staged.items) |s| s.deinit(gpa);
        self.staged.deinit(gpa);
        for (self.locked_keys.items) |k| gpa.free(k);
        self.locked_keys.deinit(gpa);
        gpa.destroy(self);
    }

    fn findStaged(self: *const MemTx, key: []const u8) ?StagedOp {
        for (self.staged.items) |s| {
            if (std.mem.eql(u8, s.key, key)) return s.op;
        }
        return null;
    }
};

pub const MemKvStore = struct {
    gpa: Allocator,
    mutex: Io.Mutex = .init,
    next_ts: u64 = 1,
    /// Sorted by `key` lexicographically (exact ordered KV semantics).
    entries: std.ArrayList(KeyHistory) = .empty,
    /// Sorted Region split boundaries (simulates TiKV Multi-Raft Regions).
    split_keys: std.ArrayList([]u8) = .empty,
    /// Test fault seam: force Async Commit to return `min_commit_ts == 0` -> 2PC fallback.
    force_2pc_fallback: bool = false,

    pub fn init(gpa: Allocator) MemKvStore {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *MemKvStore) void {
        for (self.entries.items) |*e| e.deinit(self.gpa);
        self.entries.deinit(self.gpa);
        for (self.split_keys.items) |k| self.gpa.free(k);
        self.split_keys.deinit(self.gpa);
    }

    /// Add a simulated Region split boundary key so multi-region tests prove
    /// 1PC vs Async Commit / 2PC behavior accurately.
    pub fn addSplitKey(self: *MemKvStore, io: Io, split_key: []const u8) Allocator.Error!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const dup = try self.gpa.dupe(u8, split_key);
        errdefer self.gpa.free(dup);
        try self.split_keys.append(self.gpa, dup);
        std.mem.sort([]u8, self.split_keys.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.order(u8, a, b) == .lt;
            }
        }.lessThan);
    }

    /// Region ordinal for `key` given `split_keys` (binary search).
    pub fn regionIndexLocked(self: *const MemKvStore, key: []const u8) usize {
        var lo: usize = 0;
        var hi: usize = self.split_keys.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (std.mem.order(u8, key, self.split_keys.items[mid]) == .lt) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    }

    pub fn metaStore(self: *MemKvStore) store_mod.MetaStore {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: store_mod.MetaStore.VTable = .{
        .beginTx = beginTx,
        .get = get,
        .scan = scan,
        .put = put,
        .delete = delete,
        .lockKeys = lockKeys,
        .commit = commit,
        .rollback = rollback,
    };

    fn of(ptr: *anyopaque) *MemKvStore {
        return @ptrCast(@alignCast(ptr));
    }

    fn txOf(h: store_mod.MetaStore.TxHandle) *MemTx {
        return @ptrCast(@alignCast(h));
    }

    fn allocTsLocked(self: *MemKvStore) u64 {
        const ts = self.next_ts;
        self.next_ts += 1;
        return ts;
    }

    fn findEntryLocked(self: *MemKvStore, key: []const u8) ?usize {
        var lo: usize = 0;
        var hi: usize = self.entries.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, self.entries.items[mid].key, key)) {
                .eq => return mid,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return null;
    }

    fn findOrInsertEntryLocked(self: *MemKvStore, key: []const u8) Allocator.Error!usize {
        var lo: usize = 0;
        var hi: usize = self.entries.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, self.entries.items[mid].key, key)) {
                .eq => return mid,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        const dup = try self.gpa.dupe(u8, key);
        errdefer self.gpa.free(dup);
        try self.entries.insert(self.gpa, lo, .{ .key = dup });
        return lo;
    }

    fn beginTx(ptr: *anyopaque, io: Io, opts: store_mod.TxOptions) errors.Error!store_mod.MetaStore.TxHandle {
        const self = of(ptr);
        self.mutex.lockUncancelable(io);
        const start_ts = self.allocTsLocked();
        self.mutex.unlock(io);
        const tx = self.gpa.create(MemTx) catch return error.OutOfMemory;
        tx.* = .{
            .start_ts = start_ts,
            .for_update_ts = start_ts,
            .opts = opts,
            .started_ns = clock.phaseNs(),
        };
        return tx;
    }

    fn get(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, gpa: Allocator, key: []const u8) errors.Error!?[]u8 {
        const self = of(ptr);
        const tx = txOf(h);
        // Read-your-own-writes overlay first.
        if (tx.findStaged(key)) |op| {
            return switch (op) {
                .put => |v| gpa.dupe(u8, v) catch return error.OutOfMemory,
                .delete => null,
            };
        }
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const idx = self.findEntryLocked(key) orelse return null;
        const val = self.entries.items[idx].latestAt(tx.start_ts) orelse return null;
        return gpa.dupe(u8, val) catch return error.OutOfMemory;
    }

    fn scan(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, gpa: Allocator, start_key: []const u8, end_key: []const u8, limit: u32) errors.Error!store_mod.ScanResult {
        const self = of(ptr);
        const tx = txOf(h);
        var res: store_mod.ScanResult = .{};
        errdefer res.deinit(gpa);
        if (limit == 0) return res;

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        // Merge durable snapshot keys in [start_key, end_key) with staged overlay.
        var merged: std.ArrayList(store_mod.KvPair) = .empty;
        errdefer {
            for (merged.items) |kv| kv.deinit(gpa);
            merged.deinit(gpa);
        }

        for (self.entries.items) |*e| {
            if (std.mem.order(u8, e.key, start_key) == .lt) continue;
            if (end_key.len > 0 and std.mem.order(u8, e.key, end_key) != .lt) break;
            if (tx.findStaged(e.key)) |op| {
                switch (op) {
                    .put => |v| {
                        const kd = gpa.dupe(u8, e.key) catch return error.OutOfMemory;
                        errdefer gpa.free(kd);
                        const vd = gpa.dupe(u8, v) catch return error.OutOfMemory;
                        merged.append(gpa, .{ .key = kd, .value = vd }) catch return error.OutOfMemory;
                    },
                    .delete => {},
                }
            } else if (e.latestAt(tx.start_ts)) |v| {
                const kd = gpa.dupe(u8, e.key) catch return error.OutOfMemory;
                errdefer gpa.free(kd);
                const vd = gpa.dupe(u8, v) catch return error.OutOfMemory;
                merged.append(gpa, .{ .key = kd, .value = vd }) catch return error.OutOfMemory;
            }
        }
        // Include staged puts for keys not yet in `entries`.
        for (tx.staged.items) |s| {
            if (std.mem.order(u8, s.key, start_key) == .lt) continue;
            if (end_key.len > 0 and std.mem.order(u8, s.key, end_key) != .lt) continue;
            if (self.findEntryLocked(s.key) != null) continue;
            switch (s.op) {
                .put => |v| {
                    const kd = gpa.dupe(u8, s.key) catch return error.OutOfMemory;
                    errdefer gpa.free(kd);
                    const vd = gpa.dupe(u8, v) catch return error.OutOfMemory;
                    merged.append(gpa, .{ .key = kd, .value = vd }) catch return error.OutOfMemory;
                },
                .delete => {},
            }
        }

        std.mem.sort(store_mod.KvPair, merged.items, {}, struct {
            fn lessThan(_: void, a: store_mod.KvPair, b: store_mod.KvPair) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.lessThan);

        const take = @min(merged.items.len, @as(usize, limit));
        for (merged.items[0..take]) |kv| {
            res.items.append(gpa, kv) catch return error.OutOfMemory;
        }
        for (merged.items[take..]) |kv| kv.deinit(gpa);
        merged.deinit(gpa);
        return res;
    }

    fn stageOp(self: *MemKvStore, tx: *MemTx, key: []const u8, op: StagedOp) errors.Error!void {
        for (tx.staged.items) |*s| {
            if (std.mem.eql(u8, s.key, key)) {
                switch (s.op) {
                    .put => |old| self.gpa.free(old),
                    .delete => {},
                }
                s.op = op;
                return;
            }
        }
        const kd = self.gpa.dupe(u8, key) catch {
            switch (op) {
                .put => |v| self.gpa.free(v),
                .delete => {},
            }
            return error.OutOfMemory;
        };
        tx.staged.append(self.gpa, .{ .key = kd, .op = op }) catch {
            self.gpa.free(kd);
            switch (op) {
                .put => |v| self.gpa.free(v),
                .delete => {},
            }
            return error.OutOfMemory;
        };
    }

    fn put(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, key: []const u8, value: []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        const vd = self.gpa.dupe(u8, value) catch return error.OutOfMemory;
        return self.stageOp(tx, key, .{ .put = vd });
    }

    fn delete(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, key: []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        return self.stageOp(tx, key, .delete);
    }

    fn lockKeys(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, sorted_keys: []const []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        if (!store_mod.isStrictlySorted(sorted_keys)) {
            store_mod.stats.tikv_unsorted_pessimistic_locks.fire("lockKeys called with unsorted key set");
            return error.InvalidArgument;
        }
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        // Verify all keys can be locked atomically without conflict before mutating.
        for (sorted_keys) |k| {
            if (self.findEntryLocked(k)) |idx| {
                const e = &self.entries.items[idx];
                if (e.pessimistic_owner) |owner| {
                    if (owner != tx.start_ts) {
                        store_mod.stats.tikv_write_conflicts.inc();
                        return error.KeyIsLocked;
                    }
                }
                if (e.latestCommitTs() > tx.for_update_ts) {
                    store_mod.stats.tikv_write_conflicts.inc();
                    return error.WriteConflict;
                }
            }
        }
        for (sorted_keys) |k| {
            const idx = self.findOrInsertEntryLocked(k) catch return error.OutOfMemory;
            if (self.entries.items[idx].pessimistic_owner != tx.start_ts) {
                self.entries.items[idx].pessimistic_owner = tx.start_ts;
                const kd = self.gpa.dupe(u8, k) catch return error.OutOfMemory;
                tx.locked_keys.append(self.gpa, kd) catch {
                    self.gpa.free(kd);
                    return error.OutOfMemory;
                };
                store_mod.stats.tikv_pessimistic_locks.inc();
            }
        }
        tx.for_update_ts = self.allocTsLocked();
    }

    fn releaseLocksLocked(self: *MemKvStore, tx: *MemTx) void {
        for (tx.locked_keys.items) |k| {
            if (self.findEntryLocked(k)) |idx| {
                if (self.entries.items[idx].pessimistic_owner == tx.start_ts) {
                    self.entries.items[idx].pessimistic_owner = null;
                }
            }
        }
    }

    fn commit(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io) errors.Error!store_mod.CommitResult {
        const self = of(ptr);
        const tx = txOf(h);
        defer tx.deinit(self.gpa);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        defer self.releaseLocksLocked(tx);

        if (tx.staged.items.len == 0) {
            return .{ .commit_ts = tx.start_ts, .mode = .empty };
        }

        // Check conflicts and determine whether all mutations land in one Region (1PC).
        var single_region = true;
        const first_region = self.regionIndexLocked(tx.staged.items[0].key);
        for (tx.staged.items) |s| {
            if (self.regionIndexLocked(s.key) != first_region) single_region = false;
            if (self.findEntryLocked(s.key)) |idx| {
                const e = &self.entries.items[idx];
                if (e.pessimistic_owner) |owner| {
                    if (owner != tx.start_ts) {
                        store_mod.stats.tikv_write_conflicts.inc();
                        return error.KeyIsLocked;
                    }
                }
                const check_ts = if (e.pessimistic_owner == tx.start_ts) tx.for_update_ts else tx.start_ts;
                if (e.latestCommitTs() > check_ts) {
                    store_mod.stats.tikv_write_conflicts.inc();
                    return error.WriteConflict;
                }
            }
        }

        const commit_ts = self.allocTsLocked();
        for (tx.staged.items) |s| {
            const idx = self.findOrInsertEntryLocked(s.key) catch return error.OutOfMemory;
            const val_dup: ?[]u8 = switch (s.op) {
                .put => |v| self.gpa.dupe(u8, v) catch return error.OutOfMemory,
                .delete => null,
            };
            self.entries.items[idx].versions.append(self.gpa, .{
                .commit_ts = commit_ts,
                .value = val_dup,
            }) catch {
                if (val_dup) |b| self.gpa.free(b);
                return error.OutOfMemory;
            };
        }

        const mode: store_mod.CommitMode = if (single_region and tx.opts.try_one_pc) blk: {
            store_mod.stats.tikv_1pc_commits.inc();
            break :blk .one_pc;
        } else if (tx.opts.use_async_commit and !self.force_2pc_fallback) blk: {
            store_mod.stats.tikv_async_commits.inc();
            break :blk .async_commit;
        } else blk: {
            store_mod.stats.tikv_2pc_fallbacks.inc();
            break :blk .two_pc;
        };

        store_mod.stats.tikv_tx_ns.record(clock.phaseNs() -| tx.started_ns);
        return .{ .commit_ts = commit_ts, .mode = mode };
    }

    fn rollback(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io) void {
        const self = of(ptr);
        const tx = txOf(h);
        self.mutex.lockUncancelable(io);
        self.releaseLocksLocked(tx);
        self.mutex.unlock(io);
        tx.deinit(self.gpa);
    }
};

const testing = std.testing;
const keyspace = @import("keyspace.zig");

test "MemKvStore: slot-colocated writes trigger 1PC while cross-region writes trigger Async Commit and 2PC fallback" {
    var kv = MemKvStore.init(testing.allocator);
    defer kv.deinit();
    const io = testing.io;
    const ms = kv.metaStore();

    // Split TiKV Regions right at slot 100.
    const split = keyspace.slotPrefix(1, 100);
    try kv.addSplitKey(io, &split);

    // Same-slot parent + child + dentry => ONE region => 1PC!
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        const k1 = keyspace.inodeKey(1, keyspace.mintIno(17, 2));
        const k2 = keyspace.inodeKey(1, keyspace.mintIno(17, 3));
        try tx.put(&k1, "parent");
        try tx.put(&k2, "child");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.one_pc, res.mode);
    }

    // Cross-slot rename (slot 17 -> slot 200) => TWO regions => Async Commit!
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        const k1 = keyspace.inodeKey(1, keyspace.mintIno(17, 4));
        const k2 = keyspace.inodeKey(1, keyspace.mintIno(200, 2));
        try tx.put(&k1, "src");
        try tx.put(&k2, "dst");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.async_commit, res.mode);
    }

    // Forced 2PC fallback when min_commit_ts == 0.
    kv.force_2pc_fallback = true;
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        const k1 = keyspace.inodeKey(1, keyspace.mintIno(17, 5));
        const k2 = keyspace.inodeKey(1, keyspace.mintIno(200, 3));
        try tx.put(&k1, "a");
        try tx.put(&k2, "b");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.two_pc, res.mode);
    }
}

test "MemKvStore: snapshot isolation, pessimistic locks, write conflicts, and ordered prefix scans" {
    var kv = MemKvStore.init(testing.allocator);
    defer kv.deinit();
    const io = testing.io;
    const ms = kv.metaStore();

    {
        var tx = try ms.begin(io, .{});
        try tx.put("a/1", "one");
        try tx.put("a/2", "two");
        try tx.put("b/1", "three");
        _ = try tx.commit();
    }

    // Snapshot isolation + write-write conflict detection.
    var t1 = try ms.begin(io, .{});
    defer t1.deinit();
    var t2 = try ms.begin(io, .{});
    defer t2.deinit();

    try t1.put("a/1", "v1");
    _ = try t1.commit();

    // t2 still sees old snapshot ("one") and conflicts on commit.
    const old_val = (try t2.get(testing.allocator, "a/1")).?;
    defer testing.allocator.free(old_val);
    try testing.expectEqualStrings("one", old_val);
    try t2.put("a/1", "v2");
    try testing.expectError(error.WriteConflict, t2.commit());

    // Pessimistic lock blocks concurrent lockers and releases cleanly on rollback.
    var p1 = try ms.begin(io, .{ .pessimistic = true });
    defer p1.deinit();
    var p2 = try ms.begin(io, .{ .pessimistic = true });
    defer p2.deinit();
    try p1.lockKeys(testing.allocator, &.{ "a/2", "a/1" });
    try testing.expectError(error.KeyIsLocked, p2.lockKeys(testing.allocator, &.{"a/1"}));
    p1.rollback();
    try p2.lockKeys(testing.allocator, &.{"a/1"});
    p2.rollback();

    // Ordered range scan over prefix "a/".
    var s_tx = try ms.begin(io, .{});
    defer s_tx.deinit();
    var end_buf: [8]u8 = undefined;
    const end = keyspace.prefixEnd("a/", &end_buf).?;
    var scan_res = try s_tx.scan(testing.allocator, "a/", end, 10);
    defer scan_res.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), scan_res.items.items.len);
    try testing.expectEqualStrings("a/1", scan_res.items.items[0].key);
    try testing.expectEqualStrings("v1", scan_res.items.items[0].value);
    try testing.expectEqualStrings("a/2", scan_res.items.items[1].key);
}
