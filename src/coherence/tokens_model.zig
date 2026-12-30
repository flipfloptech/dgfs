//! Exhaustive interleaving model checks of GPFS Token Grant/Recall & Async
//! Kernel Notify Ordering (`tokens.zig`; charter §6.2, §8).
//!
//! Model 1 (`GrantRecallModel`):
//!   - Node 0 holds `MS`, Node 1 requests `MX` via Authority.
//!   - Invariant: Node 0 (`MS`) and Node 1 (`MX`) are NEVER simultaneously active!
//!   - Weakening (`skip_recall`): Authority grants `MX` without recalling Node 0
//!     -> `InvariantViolated`.
//!
//! Model 2 (`RecallNotifyDeadlockModel`):
//!   - Node 1 holds parent kernel `i_rwsem` while its FUSE op waits for Authority;
//!     Authority recalls Node 1's cached token before replying; Node 1's sideband
//!     handles recall and emits kernel `FUSE_NOTIFY_INVAL_ENTRY` (which needs `i_rwsem`).
//!   - Law: sideband drops token, queues `INVAL_ENTRY` async, and sends `RecallAck`
//!     BEFORE kernel write finishes -> zero deadlock!
//!   - Weakening (`sync_notify_before_ack`): sideband waits for kernel `INVAL_ENTRY`
//!     before sending `RecallAck` -> `StuckViolated` (AB-BA deadlock!).

const std = @import("std");
const explorer = @import("../model/explorer.zig");

fn GrantRecallModel(comptime skip_recall: bool) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 2; // 0 = holder(MS), 1 = authority+requester(MX)
        const done_pc: u8 = 0xFF;

        node0_has_ms: bool = true,
        node1_has_mx: bool = false,
        recall_sent: bool = false,
        recall_acked: bool = false,
        pc: [2]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            if (t == 0) {
                if (self.pc[0] == 0 and self.recall_sent) {
                    self.node0_has_ms = false;
                    self.recall_acked = true;
                    self.pc[0] = done_pc;
                } else if (skip_recall and self.pc[1] == done_pc) {
                    self.pc[0] = done_pc;
                }
            } else {
                switch (self.pc[1]) {
                    0 => {
                        if (skip_recall) {
                            self.node1_has_mx = true;
                            self.pc[1] = done_pc;
                        } else {
                            self.recall_sent = true;
                            self.pc[1] = 1;
                        }
                    },
                    1 => {
                        if (self.recall_acked) {
                            self.node1_has_mx = true;
                            self.pc[1] = done_pc;
                        }
                    },
                    else => unreachable,
                }
            }
        }

        pub fn invariant(self: *const Self) !void {
            if (self.node0_has_ms and self.node1_has_mx) return error.Violated;
        }

        pub fn final(self: *const Self) !void {
            if (!self.node1_has_mx or self.node0_has_ms) return error.Violated;
        }
    };
}

fn RecallNotifyDeadlockModel(comptime sync_notify_before_ack: bool) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3; // 0 = authority, 1 = op (holds i_rwsem), 2 = sideband
        const done_pc: u8 = 0xFF;

        dir_locked: bool = false,
        op_sent: bool = false,
        op_replied: bool = false,
        recall_sent: bool = false,
        recall_acked: bool = false,
        notify_done: bool = false,
        pc: [3]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            switch (t) {
                0 => switch (self.pc[0]) {
                    0 => if (self.op_sent) {
                        self.recall_sent = true;
                        self.pc[0] = 1;
                    },
                    1 => if (self.recall_acked) {
                        self.op_replied = true;
                        self.pc[0] = done_pc;
                    },
                    else => {},
                },
                1 => switch (self.pc[1]) {
                    0 => {
                        self.dir_locked = true;
                        self.op_sent = true;
                        self.pc[1] = 1;
                    },
                    1 => if (self.op_replied) {
                        self.dir_locked = false;
                        self.pc[1] = done_pc;
                    },
                    else => {},
                },
                2 => switch (self.pc[2]) {
                    0 => if (self.recall_sent) {
                        if (sync_notify_before_ack) {
                            // Weakening: waits for kernel i_rwsem before acking!
                            if (!self.dir_locked) {
                                self.notify_done = true;
                                self.pc[2] = 1;
                            }
                        } else {
                            // Shipped law: drop token & ack immediately, notify runs async!
                            self.recall_acked = true;
                            self.pc[2] = 1;
                        }
                    },
                    1 => {
                        if (sync_notify_before_ack) {
                            self.recall_acked = true;
                            self.pc[2] = done_pc;
                        } else if (!self.dir_locked) {
                            self.notify_done = true;
                            self.pc[2] = done_pc;
                        }
                    },
                    else => {},
                },
                else => unreachable,
            }
        }

        pub fn invariant(_: *const Self) !void {}

        pub fn stuck(self: *const Self) !void {
            for (0..thread_count) |i| if (self.pc[i] != done_pc) return error.Violated;
        }

        pub fn final(self: *const Self) !void {
            if (!self.op_replied or !self.notify_done or self.dir_locked) return error.Violated;
        }
    };
}

const testing = std.testing;

test "model: GPFS MS/MX recall protocol maintains mutual exclusion" {
    var report: explorer.Report = undefined;
    try explorer.explore(GrantRecallModel(false), testing.allocator, .{}, &report);
}

test "model weakening: skipping MS recall before MX grant violates mutual exclusion (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(GrantRecallModel(true), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}

test "model: async kernel invalidation after RecallAck is deadlock-free" {
    var report: explorer.Report = undefined;
    try explorer.explore(RecallNotifyDeadlockModel(false), testing.allocator, .{}, &report);
}

test "model weakening: synchronous INVAL_ENTRY before RecallAck deadlocks on i_rwsem (StuckViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(RecallNotifyDeadlockModel(true), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.StuckViolated, res);
}
