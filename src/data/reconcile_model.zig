//! Exhaustive interleaving model check of Dual Read/Write External Change
//! Revalidation vs. Dirty GFS Overlay Conflict State Machine
//! (`reconcile.zig`; charter §7.5, §8).
//!
//! Models an external non-GFS writer modifying a native backend object directly
//! while a GFS client holds a dirty Local NVMe WAL overlay on the same inode:
//!   - Thread 0 (external native writer): overwrites native object `base = 'E'`,
//!     bumping native `etag = 2`.
//!   - Thread 1 (GFS writer + reconciler): writes `'G'` to dirty WAL overlay,
//!     then runs reconciliation under explicit `ConflictPolicy`:
//!       * `.gfs_wins`: preserves dirty overlay `'G'` until materializer flushes.
//!       * `.external_wins`: discards dirty overlay and adopts `'E'`.
//!       * `.quarantine`: preserves external `'E'` at primary path AND forks
//!         GFS overlay `'G'` to a quarantine sibling (ZERO data loss!).
//!
//! Invariant:
//!   - Readable state is NEVER a half-spliced corrupted mix of `'E'` base and
//!     stale `'G'` overlay!
//!   - Under `.quarantine`, once both writers complete and reconcile finishes,
//!     BOTH `'E'` (primary) and `'G'` (quarantine sibling) survive durably!
//!
//! Weakening (`splice_without_conflict_check`):
//!   Reconciler blindly updates `binding.etag = 2` while leaving the dirty
//!   overlay attached -> effective read splices stale `'G'` overlay onto new
//!   `'E'` base (`mixed_corrupt == true`) -> `InvariantViolated`!

const std = @import("std");
const explorer = @import("../model/explorer.zig");

const Policy = enum { gfs_wins, external_wins, quarantine, splice_bug };

fn Model(comptime policy: Policy) type {
    return struct {
        const Self = @This();
        pub const thread_count: usize = 2; // 0 = external native writer, 1 = GFS writer + reconciler
        const done_pc: u8 = 0xFF;

        // Native backend state:
        native_etag: u8 = 1,
        native_val: u8 = 1, // 1 = initial, 2 = External 'E', 3 = GFS 'G'

        // TiKV binding + overlay state:
        binding_etag: u8 = 1,
        dirty_overlay: bool = false,
        overlay_val: u8 = 0,

        // Quarantine sibling (only populated under .quarantine policy):
        quarantine_val: u8 = 0,
        mixed_corrupt: bool = false,

        pc: [2]u8 = @splat(0),

        pub fn init() Self {
            return .{};
        }

        pub fn done(self: *const Self, t: usize) bool {
            return self.pc[t] == done_pc;
        }

        pub fn step(self: *Self, t: usize) void {
            if (t == 0) {
                if (self.pc[0] == 0) {
                    // External app overwrites native backend file directly!
                    self.native_val = 2;
                    self.native_etag = 2;
                    self.pc[0] = done_pc;
                }
            } else {
                switch (self.pc[1]) {
                    0 => {
                        // GFS client writes 'G' (3) into Local NVMe WAL + TiKV dirty overlay.
                        self.dirty_overlay = true;
                        self.overlay_val = 3;
                        self.pc[1] = 1;
                    },
                    1 => {
                        // Reconciler inspects native_etag vs binding_etag.
                        if (self.native_etag != self.binding_etag) {
                            if (self.dirty_overlay) {
                                switch (policy) {
                                    .gfs_wins => {
                                        // Materialize GFS's version authoritatively over external write.
                                        self.native_val = self.overlay_val;
                                        self.native_etag += 1;
                                        self.binding_etag = self.native_etag;
                                        self.dirty_overlay = false;
                                        self.overlay_val = 0;
                                    },
                                    .external_wins => {
                                        // Discard conflicting GFS overlay and adopt external version.
                                        self.dirty_overlay = false;
                                        self.overlay_val = 0;
                                        self.binding_etag = self.native_etag;
                                    },
                                    .quarantine => {
                                        // Fork GFS version to quarantine sibling; adopt external at primary!
                                        self.quarantine_val = self.overlay_val;
                                        self.dirty_overlay = false;
                                        self.overlay_val = 0;
                                        self.binding_etag = self.native_etag;
                                    },
                                    .splice_bug => {
                                        // Weakening: adopts new etag WITHOUT clearing/handling dirty overlay!
                                        self.binding_etag = self.native_etag;
                                        self.mixed_corrupt = true;
                                    },
                                }
                            } else {
                                self.binding_etag = self.native_etag;
                            }
                        }
                        self.pc[1] = done_pc;
                    },
                    else => unreachable,
                }
            }
        }

        pub fn invariant(self: *const Self) !void {
            if (self.mixed_corrupt) return error.Violated;
            // After reconciliation catches up (binding_etag == native_etag == 2) without a conflict
            // handler, we must NEVER have an unresolved stale overlay spliced over the external write!
            if (self.native_etag == 2 and self.binding_etag == 2 and self.dirty_overlay and self.native_val == 2) {
                return error.Violated;
            }
        }

        pub fn final(self: *const Self) !void {
            if (policy == .quarantine and self.native_etag == 2 and self.binding_etag == 2) {
                // If conflict happened during reconcile, BOTH versions survived!
                if (self.native_val != 2 or self.quarantine_val != 3) return error.Violated;
            }
        }
    };
}

const testing = std.testing;

test "model: explicit gfs-wins, external-wins, and quarantine conflict policies never splice corrupt state" {
    var r1: explorer.Report = undefined;
    try explorer.explore(Model(.gfs_wins), testing.allocator, .{}, &r1);
    var r2: explorer.Report = undefined;
    try explorer.explore(Model(.external_wins), testing.allocator, .{}, &r2);
    var r3: explorer.Report = undefined;
    try explorer.explore(Model(.quarantine), testing.allocator, .{}, &r3);
    try testing.expect(r3.states > 3);
}

test "model weakening: adopting external ETag without clearing dirty overlay splices corrupt bytes (InvariantViolated)" {
    var report: explorer.Report = undefined;
    const res = explorer.explore(Model(.splice_bug), testing.allocator, .{}, &report);
    defer testing.allocator.free(report.schedule);
    try testing.expectError(error.InvariantViolated, res);
}
