//! Exhaustive State-Space Model for Instant O(1) Copy-on-Write (CoW) Cloning,
//! Mutation CoW-Break, and Refcounted Physical Reap (`src/fs/cow_model.zig`;
//! charter §7.4, §8).
//!
//! Proves across EVERY concurrent interleaving of 3 threads (clone + unlink,
//! CoW-break + write + unlink, and read + CoW-break + write + unlink):
//!   1. **Zero cross-clone corruption:** writing to clone A NEVER alters the
//!      observable bytes of clone B or C.
//!   2. **Zero premature physical deletion:** unlinking one clone NEVER deletes
//!      a physical object while another live inode still references it.
//!   3. **Zero leaked physical objects:** once all live inodes drop references
//!      to a physical object (via unlink or CoW-break), every physical object is
//!      reaped (`final` checks zero live objects & zero lingering refcounts).
//!   4. **Three proven weakenings (`expectFails`):**
//!      - `.unlink_without_refcount` -> `InvariantViolated` (dangling shared object)
//!      - `.mutate_without_cow_break` -> `InvariantViolated` (cross-clone corruption)
//!      - `.leak_on_cow_break` -> `FinalViolated` (leaked native object)

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const N_OBJS = 3; // 0 = initial shared object, 1 = private for ino 1, 2 = private for ino 2
const N_INOS = 3; // 0 = original, 1 = first clone, 2 = second clone

pub const Bug = enum {
    none,
    unlink_without_refcount,
    mutate_without_cow_break,
    leak_on_cow_break,
};

const InoState = struct {
    alive: bool = false,
    obj: u2 = 0,
    cow_shared: bool = false,
    expected_val: u8 = 0,
};

const PhysObj = struct {
    exists: bool = false,
    val: u8 = 0,
    refcount: u8 = 0, // 0 when exclusive; >= 2 when CoW-shared (or 1 before final unlink)
};

pub fn CowModel(comptime bug: Bug) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 3;

        inos: [N_INOS]InoState,
        objs: [N_OBJS]PhysObj,
        pc: [thread_count]u8,

        pub fn init() Self {
            // Start with ino 0 and ino 1 already CoW-sharing physical object 0 (val=1, ref=2).
            return .{
                .inos = .{
                    .{ .alive = true, .obj = 0, .cow_shared = true, .expected_val = 1 },
                    .{ .alive = true, .obj = 0, .cow_shared = true, .expected_val = 1 },
                    .{},
                },
                .objs = .{
                    .{ .exists = true, .val = 1, .refcount = 2 },
                    .{},
                    .{},
                },
                .pc = .{ 0, 0, 0 },
            };
        }

        pub fn done(self: *const Self, t: usize) bool {
            return switch (t) {
                0 => self.pc[0] >= 2,
                1 => self.pc[1] >= 3,
                2 => self.pc[2] >= 3,
                else => unreachable,
            };
        }

        pub fn step(self: *Self, t: usize) void {
            switch (t) {
                // Thread 0: O(1) CoW clone ino 0 -> ino 2, then unlink ino 0.
                0 => switch (self.pc[0]) {
                    0 => {
                        const obj = self.inos[0].obj;
                        self.inos[0].cow_shared = true;
                        self.inos[2] = .{
                            .alive = true,
                            .obj = obj,
                            .cow_shared = true,
                            .expected_val = self.inos[0].expected_val,
                        };
                        self.objs[obj].refcount = if (self.objs[obj].refcount == 0) 2 else self.objs[obj].refcount + 1;
                        self.pc[0] = 1;
                    },
                    1 => {
                        self.doUnlink(0);
                        self.pc[0] = 2;
                    },
                    else => unreachable,
                },
                // Thread 1: CoW-break ino 1 to private obj 1, write val=2, then unlink ino 1.
                1 => switch (self.pc[1]) {
                    0 => {
                        self.doCowBreak(1, 1);
                        self.pc[1] = 1;
                    },
                    1 => {
                        self.doWrite(1, 2);
                        self.pc[1] = 2;
                    },
                    2 => {
                        self.doUnlink(1);
                        self.pc[1] = 3;
                    },
                    else => unreachable,
                },
                // Thread 2: wait for ino 2 to appear (blocked step until T0 clones), then CoW-break, write val=3, unlink.
                2 => switch (self.pc[2]) {
                    0 => {
                        if (!self.inos[2].alive) return; // blocked until T0 completes clone
                        self.doCowBreak(2, 2);
                        self.pc[2] = 1;
                    },
                    1 => {
                        self.doWrite(2, 3);
                        self.pc[2] = 2;
                    },
                    2 => {
                        self.doUnlink(2);
                        self.pc[2] = 3;
                    },
                    else => unreachable,
                },
                else => unreachable,
            }
        }

        fn doCowBreak(self: *Self, ino_idx: usize, priv_obj: u2) void {
            if (bug == .mutate_without_cow_break) return;
            if (!self.inos[ino_idx].cow_shared) return;
            const old_obj = self.inos[ino_idx].obj;
            self.objs[priv_obj] = .{
                .exists = true,
                .val = self.objs[old_obj].val,
                .refcount = 0,
            };
            self.inos[ino_idx].obj = priv_obj;
            self.inos[ino_idx].cow_shared = false;
            if (bug != .leak_on_cow_break) {
                self.releaseRef(old_obj);
            }
        }

        fn doWrite(self: *Self, ino_idx: usize, new_val: u8) void {
            const cur = self.inos[ino_idx].obj;
            self.objs[cur].val = new_val;
            self.inos[ino_idx].expected_val = new_val;
        }

        fn doUnlink(self: *Self, ino_idx: usize) void {
            const obj = self.inos[ino_idx].obj;
            const shared = self.inos[ino_idx].cow_shared;
            self.inos[ino_idx].alive = false;
            self.inos[ino_idx].cow_shared = false;
            if (shared and bug != .unlink_without_refcount) {
                self.releaseRef(obj);
            } else {
                self.objs[obj].exists = false;
                self.objs[obj].refcount = 0;
            }
        }

        fn releaseRef(self: *Self, obj: u2) void {
            if (self.objs[obj].refcount <= 1) {
                self.objs[obj].refcount = 0;
                self.objs[obj].exists = false;
            } else {
                self.objs[obj].refcount -= 1;
            }
        }

        pub fn invariant(self: *const Self) !void {
            // Every live inode's backing physical object MUST exist and hold its exact logical value.
            for (self.inos) |ino| {
                if (ino.alive) {
                    if (!self.objs[ino.obj].exists) return error.DanglingPhysicalObject;
                    if (self.objs[ino.obj].val != ino.expected_val) return error.CrossCloneCorruption;
                }
            }
        }

        pub fn final(self: *const Self) !void {
            for (self.inos) |ino| {
                if (ino.alive) return error.LiveInodeRemaining;
            }
            for (self.objs) |obj| {
                if (obj.exists or obj.refcount != 0) return error.LeakedPhysicalObject;
            }
        }

        pub fn stuck(_: *const Self) !void {
            return error.Deadlock;
        }
    };
}

test "model: CoW clone + CoW-break + refcounted reap holds exhaustively (and 3 weakenings fail)" {
    var report: explorer.Report = undefined;
    try explorer.explore(CowModel(.none), std.testing.allocator, .{}, &report);
    try std.testing.expect(report.states >= 20);

    try explorer.expectFails(CowModel(.unlink_without_refcount), .{}, error.InvariantViolated);
    try explorer.expectFails(CowModel(.mutate_without_cow_break), .{}, error.InvariantViolated);
    try explorer.expectFails(CowModel(.leak_on_cow_break), .{}, error.FinalViolated);
}
