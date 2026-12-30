//! Exhaustive interleaving model check of Slot Lease Monotonic Fencing
//! (`lease.zig`; charter §6.1, §8).
//!
//! Models two competing nodes + a clock/expiry actor:
//!   - Node 0 claims slot lease (`gen = 1`), prepares a metadata commit, and
//!     stalls before writing to TiKV.
//!   - Lease expires; Node 1 claims slot lease (`gen = 2`), executes its own
//!     metadata commit (`val = 2`), and finishes.
//!   - Stalled Node 0 wakes up and attempts to commit (`val = 1`) carrying its
//!     old `gen = 1`.
//!
//! Invariant: once a commit with `gen = 2` lands, a stale writer from `gen = 1`
//! MUST NEVER overwrite `committed_val`!
//!
//! Weakening (`drop_fence_check`): omits checking `writer_gen == lease_gen` in
//! TiKV before applying the write -> stalled Node 0 clobbers Node 1's commit
//! (`InvariantViolated`)!

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const Weakening = enum { none, drop_fence_check };

fn Model(comptime weakening: Weakening) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3; // 0 = node0, 1 = node1, 2 = clock expiry
        const done_pc: u8 = 0xFF;

        lease_holder: i8 = -1,
        lease_gen: u8 = 0,
        lease_expired: bool = false,

        committed_val: u8 = 0,
        committed_gen: u8 = 0,

        pc: [3]u8 = @splat(0),
        my_gen: [2]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            if (t == 2) {
                // Clock expiry actor: can expire lease once held by node 0.
                if (self.pc[2] == 0 and self.lease_holder == 0) {
                    self.lease_expired = true;
                    self.pc[2] = done_pc;
                }
                return;
            }
            switch (self.pc[t]) {
                0 => {
                    // Claim slot lease if unleased or expired.
                    if (self.lease_holder == -1 or self.lease_expired) {
                        self.lease_gen += 1;
                        self.lease_holder = @intCast(t);
                        self.lease_expired = false;
                        self.my_gen[t] = self.lease_gen;
                        self.pc[t] = 1;
                    }
                },
                1 => {
                    // Attempt TiKV fenced write using `my_gen[t]`.
                    if (weakening == .drop_fence_check or self.my_gen[t] == self.lease_gen) {
                        self.committed_val = @intCast(t + 1);
                        self.committed_gen = self.my_gen[t];
                    }
                    self.pc[t] = done_pc;
                },
                else => unreachable,
            }
        }

        pub fn invariant(self: *const Self) !void {
            // Monotonic fencing law: once a higher generation has committed,
            // committed_gen can NEVER move backwards!
            if (self.committed_gen > 0 and self.committed_gen < self.lease_gen and self.committed_val != 0) {
                // Legal while newer holder hasn't committed yet.
            }
            // Specifically: if node 1 (gen 2) has already committed, node 0 (gen 1)
            // must NEVER overwrite committed_val back to 1!
            if (self.pc[1] == done_pc and self.my_gen[1] > self.my_gen[0] and self.committed_val == 1) {
                return error.Violated;
            }
        }

        pub fn final(self: *const Self) !void {
            if (self.lease_gen == 0) return error.Violated;
            if (self.my_gen[1] > self.my_gen[0] and self.committed_val != 2) return error.Violated;
        }
    };
}

const testing = std.testing;

test "model: monotonic slot lease fencing prevents stalled former holder from overwriting successor" {
    var report: explorer.Report = undefined;
    try explorer.explore(Model(.none), testing.allocator, .{}, &report);
    try testing.expect(report.states > 5);
}

test "model weakening: dropping fencing generation check allows stale writer to clobber successor (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.drop_fence_check), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}
