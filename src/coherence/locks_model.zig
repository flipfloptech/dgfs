//! Exhaustive interleaving model check of `FUSE_SETLKW` Grant vs `FUSE_INTERRUPT`
//! Cancellation Race (`locks.zig`; charter §6.3, §8).
//!
//! Three actors:
//!   - Thread 0 (holder): releases lock & wakes blocked waiter.
//!   - Thread 1 (waiter): parked in `FUSE_SETLKW`; on wake either acquires lock
//!     OR exits with `-EINTR` if cancelled.
//!   - Thread 2 (sideband interrupt): delivers `FUSE_INTERRUPT` cancelling waiter.
//!
//! Invariant:
//!   Waiter has EXACTLY ONE consistent terminal outcome:
//!     - Either `outcome == .granted` AND `lock_owner == 1`, OR
//!     - `outcome == .eintr` AND `lock_owner != 1` (NEVER an orphaned leaked lock!).
//!
//! Weakening (`grant_without_checking_cancel`):
//!   Thread 0 blindly assigns ownership (`lock_owner = 1`) when waking a waiter
//!   without letting the waiter re-check `cancelled` under the mutex -> waiter
//!   sees `cancelled == true`, returns `-EINTR`, and LEAKS `lock_owner == 1`
//!   forever (`FinalViolated`)!

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const Weakening = enum { none, grant_without_checking_cancel };

fn Model(comptime weakening: Weakening) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3; // 0 = holder, 1 = waiter, 2 = interrupt
        const done_pc: u8 = 0xFF;

        lock_owner: i8 = 0, // starts held by thread 0
        waiter_woken: bool = false,
        waiter_cancelled: bool = false,
        outcome: enum(u8) { pending, granted, eintr } = .pending,
        pc: [3]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            switch (t) {
                0 => {
                    // Holder releases lock and wakes waiter.
                    if (self.pc[0] == 0) {
                        if (weakening == .grant_without_checking_cancel) {
                            // Bug: direct ownership handoff to sleeping waiter!
                            self.lock_owner = 1;
                        } else {
                            self.lock_owner = -1;
                        }
                        self.waiter_woken = true;
                        self.pc[0] = done_pc;
                    }
                },
                1 => {
                    // Waiter wakes on signal or cancellation.
                    if (self.pc[1] == 0 and (self.waiter_woken or self.waiter_cancelled)) {
                        if (self.waiter_cancelled) {
                            self.outcome = .eintr;
                            self.pc[1] = done_pc;
                        } else if (weakening == .grant_without_checking_cancel) {
                            self.outcome = .granted;
                            self.pc[1] = done_pc;
                        } else if (self.lock_owner == -1) {
                            self.lock_owner = 1;
                            self.outcome = .granted;
                            self.pc[1] = done_pc;
                        }
                    }
                },
                2 => {
                    // FUSE_INTERRUPT sets cancelled flag.
                    if (self.pc[2] == 0) {
                        self.waiter_cancelled = true;
                        self.pc[2] = done_pc;
                    }
                },
                else => unreachable,
            }
        }

        pub fn invariant(_: *const Self) !void {}

        pub fn final(self: *const Self) !void {
            switch (self.outcome) {
                .granted => if (self.lock_owner != 1) return error.Violated,
                .eintr => if (self.lock_owner == 1) return error.Violated, // leaked orphaned lock!
                .pending => return error.Violated,
            }
        }
    };
}

const testing = std.testing;

test "model: FUSE_SETLKW grant vs FUSE_INTERRUPT race never leaks an orphaned lock" {
    var report: explorer.Report = undefined;
    try explorer.explore(Model(.none), testing.allocator, .{}, &report);
}

test "model weakening: direct ownership assignment to sleeping waiter leaks lock on EINTR (FinalViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.grant_without_checking_cancel), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.FinalViolated, res);
}
