//! Exhaustive interleaving model check of WAL Reservation + S3 Materializer
//! Generation CAS (`wal.zig`, `materializer.zig`; charter §7.3, §8).
//!
//! Two concurrent actors operating on the same dirty S3 inode:
//!   - Thread 0 (writer): appends new data (`V2`) to Local NVMe WAL and commits
//!     overlay + `materialization_gen += 1` in TiKV.
//!   - Thread 1 (materializer): snapshots `snap_gen` and `V1`, uploads the
//!     composed S3 object asynchronously, then attempts to commit the new ETag
//!     and delete overlays in TiKV checking `binding.mat_gen == snap_gen`.
//!
//! Invariant:
//!   Once Thread 0 has committed `V2`, the effective readable value of the file
//!   (overlay if present, else S3 base) MUST NEVER revert to `V1`!
//!
//! Weakening (`drop_gen_check`):
//!   Materializer commits new ETag (`V1`) and clears overlays WITHOUT checking
//!   `binding.mat_gen == snap_gen` -> clobbers Thread 0's `V2` write ->
//!   `InvariantViolated`!

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const Weakening = enum { none, drop_gen_check };

fn Model(comptime weakening: Weakening) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 2; // 0 = concurrent writer, 1 = materializer
        const done_pc: u8 = 0xFF;

        // TiKV + S3 state: starts with S3 base = 0, overlay = 1 (V1), mat_gen = 1.
        s3_val: u8 = 0,
        overlay_val: u8 = 1, // 0 = no overlay
        mat_gen: u8 = 1,

        // Materializer local snapshot state:
        snap_gen: u8 = 0,
        uploaded_val: u8 = 0,

        writer_committed: bool = false,
        pc: [2]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn effectiveVal(self: *const Self) u8 {
            return if (self.overlay_val != 0) self.overlay_val else self.s3_val;
        }

        pub fn step(self: *Self, t: usize) void {
            if (t == 0) {
                // Concurrent writer: appends V2 to WAL and atomically updates TiKV overlay + bumps mat_gen.
                if (self.pc[0] == 0) {
                    self.overlay_val = 2;
                    self.mat_gen += 1;
                    self.writer_committed = true;
                    self.pc[0] = done_pc;
                }
            } else {
                switch (self.pc[1]) {
                    0 => {
                        // Snapshot current generation & readable value before async S3 upload.
                        self.snap_gen = self.mat_gen;
                        self.uploaded_val = self.effectiveVal();
                        self.pc[1] = 1;
                    },
                    1 => {
                        // S3 upload finishes; attempt atomic TiKV commit with generation CAS!
                        if (weakening == .drop_gen_check or self.mat_gen == self.snap_gen) {
                            self.s3_val = self.uploaded_val;
                            self.overlay_val = 0;
                            self.mat_gen += 1;
                        }
                        self.pc[1] = done_pc;
                    },
                    else => unreachable,
                }
            }
        }

        pub fn invariant(self: *const Self) !void {
            // Once writer committed V2, file must NEVER revert to V1!
            if (self.writer_committed and self.effectiveVal() != 2) {
                return error.Violated;
            }
        }

        pub fn final(self: *const Self) !void {
            if (self.effectiveVal() != 2) return error.Violated;
        }
    };
}

const testing = std.testing;

test "model: materializer generation CAS prevents clobbering concurrent WAL writes" {
    var report: explorer.Report = undefined;
    try explorer.explore(Model(.none), testing.allocator, .{}, &report);
    try testing.expect(report.states > 3);
}

test "model weakening: dropping materialization_gen CAS clobbers concurrent WAL write (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.drop_gen_check), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}
