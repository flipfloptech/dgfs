//! Exhaustive interleaving model check of Distributed Quota Hard-Limit
//! Enforcement & Delete-Credit Reuse (`quota.zig`; charter §8, §9).
//!
//! Three concurrent actors sharing a hard byte ceiling (`bytes_hard = 10`):
//!   - Thread 0 (writer A): attempts atomic reserve + write of 6 bytes.
//!   - Thread 1 (writer B): attempts atomic reserve + write of 6 bytes.
//!   - Thread 2 (deleter): deletes writer A's 6-byte file once written,
//!     immediately returning 6 bytes of delete credit so writer B can succeed!
//!
//! Invariant:
//!   - `bytes_used <= bytes_hard` ALWAYS holds (ZERO hard overage!).
//!   - `bytes_used == live_file_bytes` at quiescent final state (`C18` exact accounting).
//!
//! Weakening (`check_without_lock`):
//!   Writer A and Writer B both read `bytes_used == 0`, decide `0 + 6 <= 10`,
//!   and commit `bytes_used += 6` without serialized pessimistic lock ->
//!   `bytes_used == 12 > 10` (`InvariantViolated`)!

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const Weakening = enum { none, check_without_lock };

fn Model(comptime weakening: Weakening) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3; // 0 = writerA, 1 = writerB, 2 = deleter(A)
        const done_pc: u8 = 0xFF;

        const HARD_LIMIT: u8 = 10;

        bytes_used: u8 = 0,
        file_a_alive: bool = false,
        file_b_alive: bool = false,
        saw_ok: [2]bool = @splat(false),
        pc: [3]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            if (t == 2) {
                if (self.pc[2] == 0 and self.file_a_alive) {
                    self.file_a_alive = false;
                    self.bytes_used -= 6;
                    self.pc[2] = done_pc;
                } else if (self.pc[0] == done_pc and !self.file_a_alive) {
                    self.pc[2] = done_pc;
                }
                return;
            }

            switch (self.pc[t]) {
                0 => {
                    if (weakening == .check_without_lock) {
                        // Weakening: non-atomic check separated from charge!
                        self.saw_ok[t] = (self.bytes_used + 6 <= HARD_LIMIT);
                        self.pc[t] = 1;
                    } else {
                        // Shipped law: atomic TiKV pessimistic lock check + charge!
                        if (self.bytes_used + 6 <= HARD_LIMIT) {
                            self.bytes_used += 6;
                            if (t == 0) self.file_a_alive = true else self.file_b_alive = true;
                        }
                        self.pc[t] = done_pc;
                    }
                },
                1 => {
                    // Weakening commit step: charges blindly based on stale check!
                    if (self.saw_ok[t]) {
                        self.bytes_used += 6;
                        if (t == 0) self.file_a_alive = true else self.file_b_alive = true;
                    }
                    self.pc[t] = done_pc;
                },
                else => unreachable,
            }
        }

        pub fn invariant(self: *const Self) !void {
            if (self.bytes_used > HARD_LIMIT) return error.Violated;
        }

        pub fn final(self: *const Self) !void {
            const live: u8 = (@as(u8, if (self.file_a_alive) 6 else 0)) + (@as(u8, if (self.file_b_alive) 6 else 0));
            if (self.bytes_used != live) return error.Violated;
        }
    };
}

const testing = std.testing;

test "model: atomic TiKV quota check-and-charge maintains zero hard overage and exact C18 accounting" {
    var report: explorer.Report = undefined;
    try explorer.explore(Model(.none), testing.allocator, .{}, &report);
    try testing.expect(report.states > 4);
}

test "model weakening: non-atomic quota check allows concurrent writers to exceed hard limit (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.check_without_lock), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}
