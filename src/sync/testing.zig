//! Two-executor test contract: every `src/sync/` primitive runs under both
//! `std.testing.io` (`Io.Threaded`) AND `GfsIo.testInstance()` (Linux fibers).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

comptime {
    std.debug.assert(builtin.is_test);
}

const gfs_io = if (builtin.os.tag == .linux) @import("../exec/gfs_io.zig") else struct {};

pub fn underBoth(comptime body: fn (Io) anyerror!void) !void {
    try body(std.testing.io);
    if (builtin.os.tag == .linux) {
        const exec = try gfs_io.GfsIo.testInstance();
        defer exec.deinit();
        try body(exec.io());
    }
}
