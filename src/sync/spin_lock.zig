//! Short-hold spinlock for O(1) shard-local critical sections (such as
//! `mem/cache.zig`'s intrusive LRU touch/evict under a shard lock).
//! Never held across I/O, parks, or allocations.

const std = @import("std");

pub const SpinLock = struct {
    locked: std.atomic.Value(bool) = .init(false),

    const spin_burst = 64;

    pub fn lock(self: *SpinLock) void {
        var spins: u32 = 0;
        while (true) {
            // acquire pairs with release in unlock.
            if (!self.locked.swap(true, .acquire)) return;
            while (self.locked.load(.monotonic)) {
                spins += 1;
                if (spins % spin_burst == 0) std.Thread.yield() catch {} else std.atomic.spinLoopHint();
            }
        }
    }

    pub fn tryLock(self: *SpinLock) bool {
        return !self.locked.swap(true, .acquire);
    }

    pub fn unlock(self: *SpinLock) void {
        self.locked.store(false, .release);
    }
};

test "SpinLock provides mutual exclusion across concurrent threads" {
    var lk: SpinLock = .{};
    var count: u64 = 0;
    const Worker = struct {
        fn run(l: *SpinLock, c: *u64) void {
            for (0..10_000) |_| {
                l.lock();
                c.* += 1;
                l.unlock();
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &lk, &count });
    for (threads) |t| t.join();
    try std.testing.expectEqual(@as(u64, 40_000), count);
    try std.testing.expect(lk.tryLock());
    try std.testing.expect(!lk.tryLock());
    lk.unlock();
}
