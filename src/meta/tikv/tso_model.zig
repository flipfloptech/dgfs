//! Exhaustive interleaving model check of `TsoBatcher` (`tso.zig`;
//! charter §9 "Model-check every lock-free / concurrent protocol").
//!
//! Models 3 concurrent callers issuing `getTs` with explicit mutex acquisition,
//! queueing, leader-follower batching, RPC completion, and leader handoff:
//!   - Invariants:
//!     1. At most ONE RPC is in flight at any instant.
//!     2. Every delivered timestamp is strictly positive and UNIQUE across all
//!        callers (no two callers ever receive the same TSO).
//!     3. Quiescence (`stuck`): no unfinished caller can ever remain parked
//!        without an active leader or pending promotion (zero lost wakes).
//!
//! Weakening ledger (proven to fail the explorer):
//!   - `drop_handoff`: leader clears `rpc_in_flight = false` without waking a
//!     pending waiter -> explorer finds a schedule where queued callers hang
//!     forever (`StuckViolated`).
//!   - `duplicate_ts`: leader hands the same base timestamp to all followers
//!     instead of incrementing per slot -> `InvariantViolated` (duplicate TSO).

const std = @import("std");
const explorer = @import("../../model/explorer.zig");

const Weakening = enum { none, drop_handoff, duplicate_ts };

const done_pc: u8 = 0xFF;

fn Model(comptime weakening: Weakening) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3;

        mutex_held_by: i8 = -1,
        rpc_in_flight: bool = false,
        next_pd_ts: u16 = 1,

        // Per-thread state:
        // 0: acquire mutex & either claim leader or enqueue
        // 1: parked follower waiting for done or promoted_leader
        // 2: leader drains batch & releases mutex
        // 3: leader executes PD RPC (outside mutex)
        // 4: leader re-acquires mutex, delivers batch, hands off next leader, releases mutex
        pc: [3]u8 = @splat(0),
        queued: [3]bool = @splat(false),
        in_batch: [3]bool = @splat(false),
        promoted: [3]bool = @splat(false),
        finished: [3]bool = @splat(false),
        got_ts: [3]u16 = @splat(0),
        batch_mask: [3]u8 = @splat(0),
        batch_base: [3]u16 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            switch (self.pc[t]) {
                0 => {
                    if (self.mutex_held_by != -1) return; // blocked on mutex
                    self.mutex_held_by = @intCast(t);
                    if (!self.rpc_in_flight) {
                        self.rpc_in_flight = true;
                        self.pc[t] = 2;
                    } else {
                        self.queued[t] = true;
                        self.mutex_held_by = -1;
                        self.pc[t] = 1;
                    }
                },
                1 => {
                    // Follower parked: wakes only when served (`finished`) or `promoted`.
                    if (self.finished[t]) {
                        self.pc[t] = done_pc;
                    } else if (self.promoted[t]) {
                        if (self.mutex_held_by != -1) return;
                        self.mutex_held_by = @intCast(t);
                        self.promoted[t] = false;
                        self.pc[t] = 2;
                    }
                },
                2 => {
                    // Leader (holding mutex) drains all currently queued followers into its batch.
                    var mask: u8 = @as(u8, 1) << @intCast(t);
                    for (0..thread_count) |i| {
                        if (self.queued[i]) {
                            self.queued[i] = false;
                            self.in_batch[i] = true;
                            mask |= (@as(u8, 1) << @intCast(i));
                        }
                    }
                    self.batch_mask[t] = mask;
                    self.mutex_held_by = -1;
                    self.pc[t] = 3;
                },
                3 => {
                    // Leader runs PD Tso(count) outside the mutex.
                    const cnt: u16 = @popCount(self.batch_mask[t]);
                    self.batch_base[t] = self.next_pd_ts;
                    self.next_pd_ts += cnt;
                    self.pc[t] = 4;
                },
                4 => {
                    if (self.mutex_held_by != -1) return;
                    // Re-acquire, deliver timestamps, hand off leadership, release.
                    var offset: u16 = 0;
                    const mask = self.batch_mask[t];
                    for (0..thread_count) |i| {
                        if ((mask & (@as(u8, 1) << @intCast(i))) != 0) {
                            self.got_ts[i] = if (weakening == .duplicate_ts) self.batch_base[t] else self.batch_base[t] + offset;
                            self.in_batch[i] = false;
                            self.finished[i] = true;
                            offset += 1;
                        }
                    }
                    // Leadership handoff.
                    var handed = false;
                    if (weakening != .drop_handoff) {
                        for (0..thread_count) |i| {
                            if (self.queued[i]) {
                                self.queued[i] = false;
                                self.promoted[i] = true;
                                handed = true;
                                break;
                            }
                        }
                    }
                    if (!handed) self.rpc_in_flight = false;
                    self.pc[t] = done_pc;
                },
                else => unreachable,
            }
        }

        pub fn invariant(self: *const Self) !void {
            // 1. At most one thread in RPC phase (pc == 3).
            var in_rpc: u8 = 0;
            for (0..thread_count) |i| if (self.pc[i] == 3) {
                in_rpc += 1;
            };
            if (in_rpc > 1) return error.Violated;

            // 2. Every assigned timestamp is non-zero and pairwise unique.
            for (0..thread_count) |i| {
                if (self.finished[i] and self.got_ts[i] == 0) return error.Violated;
                for (i + 1..thread_count) |j| {
                    if (self.finished[i] and self.finished[j] and self.got_ts[i] == self.got_ts[j]) {
                        return error.Violated;
                    }
                }
            }
        }

        pub fn stuck(self: *const Self) !void {
            // At a quiescent state where no thread can advance, every thread must be done.
            for (0..thread_count) |i| {
                if (self.pc[i] != done_pc) return error.Violated;
            }
        }

        pub fn final(self: *const Self) !void {
            if (self.rpc_in_flight) return error.Violated;
            if (self.mutex_held_by != -1) return error.Violated;
            for (0..thread_count) |i| {
                if (!self.finished[i] or self.got_ts[i] == 0) return error.Violated;
            }
        }
    };
}

const testing = std.testing;

test "model: TsoBatcher leader-follower handoff holds (unique TSOs, zero lost wakes)" {
    var report: explorer.Report = undefined;
    try explorer.explore(Model(.none), testing.allocator, .{}, &report);
    try testing.expect(report.states > 20);
}

test "model weakening: dropping leader handoff hangs queued followers (StuckViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.drop_handoff), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.StuckViolated, res);
}

test "model weakening: duplicating base timestamp across batch violates uniqueness (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.duplicate_ts), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}
