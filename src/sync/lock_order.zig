//! Debug-only lock-order RAIL enforcing dgfs Charter §2's canonical 7-level
//! lock hierarchy (never invert):
//!   (1) op_guard     — per-inode FUSE op guard
//!   (2) dist_lock    — per-inode distributed fcntl/flock lock table mutex
//!   (3) token        — per-inode GPFS token / lease state lock
//!   (4) flush_mat    — per-(inode, range) flush & materialization lock
//!   (5) wal_overlay  — per-inode WAL / Write-Cache overlay lock
//!   (6) slot_door    — slot commit door & local slot-cache lock
//!   (7) tikv_tx      — TiKV transaction / sorted pessimistic lock acquisition
//!
//! Compiles to a zero-cost no-op in ReleaseSafe; armed in Debug unit/smoke tests.

const std = @import("std");
const builtin = @import("builtin");
const counters = @import("../core/counters.zig");
const log = @import("../core/log.zig");
const testkit = @import("../core/testkit.zig");

pub const force_enabled = false;
pub const enabled = builtin.mode == .debug or force_enabled;

pub const Level = enum(u8) {
    op_guard = 10,
    dist_lock = 20,
    token = 30,
    flush_mat = 40,
    wal_overlay = 50,
    slot_door = 60,
    tikv_tx = 70,

    pub fn charterName(self: Level) []const u8 {
        return switch (self) {
            .op_guard => "(1) op guard",
            .dist_lock => "(2) distributed lock table",
            .token => "(3) token / lease lock",
            .flush_mat => "(4) flush / materialization lock",
            .wal_overlay => "(5) WAL / write-cache overlay lock",
            .slot_door => "(6) slot commit door",
            .tikv_tx => "(7) TiKV sorted pessimistic lock",
        };
    }
};

pub var lock_order_inversions: counters.Tripwire = .init("lock_order_inversions");
pub var lock_order_ledger_overflows: counters.Tripwire = .init("lock_order_ledger_overflows");

pub const max_held: usize = 512;

const Held = struct { level: Level, ctx: usize };

threadlocal var held: [max_held]Held = undefined;
threadlocal var depth: usize = 0;

pub var current_context: *const fn () usize = &threadContext;

fn threadContext() usize {
    return 0;
}

fn top(ctx: usize) ?Level {
    var best: ?Level = null;
    for (held[0..depth]) |h| {
        if (h.ctx != ctx) continue;
        if (best == null or @backingInt(h.level) > @backingInt(best.?)) best = h.level;
    }
    return best;
}

pub fn acquiring(level: Level) void {
    if (!enabled) return;
    const ctx = current_context();
    if (top(ctx)) |t| {
        if (@backingInt(level) < @backingInt(t)) lock_order_inversions.fire(level.charterName());
    }
    push(level, ctx);
}

pub fn acquiredTry(level: Level) void {
    if (!enabled) return;
    push(level, current_context());
}

fn push(level: Level, ctx: usize) void {
    if (depth == max_held) {
        lock_order_ledger_overflows.fire("lock-order ledger full");
        return;
    }
    held[depth] = .{ .level = level, .ctx = ctx };
    depth += 1;
}

pub fn released(level: Level) void {
    if (!enabled) return;
    const ctx = current_context();
    var i = depth;
    while (i > 0) {
        i -= 1;
        if (held[i].ctx == ctx and held[i].level == level) {
            remove(i);
            return;
        }
    }
}

pub fn handedOff(level: Level) void {
    if (!enabled) return;
    const ctx = current_context();
    var i = depth;
    while (i > 0) {
        i -= 1;
        if (held[i].ctx == ctx and held[i].level == level) remove(i);
    }
}

pub fn holds(level: Level) bool {
    if (!enabled) return true;
    const ctx = current_context();
    for (held[0..depth]) |h| if (h.ctx == ctx and h.level == level) return true;
    return false;
}

fn remove(idx: usize) void {
    depth -= 1;
    held[idx] = held[depth];
}

test "lock order permits ascending and same-level acquisitions, trips on inversion" {
    if (!enabled) return testkit.skip(@src(), .debug_only, "lock-order rail is debug-only");
    const before = lock_order_inversions.load();
    acquiring(.op_guard);
    acquiring(.dist_lock);
    acquiring(.token);
    acquiring(.flush_mat);
    acquiring(.wal_overlay);
    acquiring(.slot_door);
    acquiring(.slot_door);
    try std.testing.expectEqual(before, lock_order_inversions.load());
    try std.testing.expect(holds(.wal_overlay));

    lock_order_inversions.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    acquiring(.op_guard);
    try log.testing.expectAllFired();
    try std.testing.expectEqual(before + 1, lock_order_inversions.load());

    released(.op_guard);
    released(.slot_door);
    released(.slot_door);
    released(.wal_overlay);
    released(.flush_mat);
    released(.token);
    released(.dist_lock);
    released(.op_guard);
    try std.testing.expect(!holds(.op_guard));
}
