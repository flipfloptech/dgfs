//! ONE fuzz entry (charter §11): every `test "fuzz: ..."` calls `fuzzkit.fuzz`
//! instead of `std.testing.fuzz`, adding `GFS_TEST_FUZZ_REPLAY` crash replay.

const std = @import("std");
const builtin = @import("builtin");
const knobs = @import("knobs.zig");

comptime {
    std.debug.assert(builtin.is_test);
}

const replay_knob = "GFS_TEST_FUZZ_REPLAY";
const replay_limit: std.Io.Limit = .limited(16 << 20);

pub inline fn fuzz(
    context: anytype,
    comptime testOne: fn (context: @TypeOf(context), smith: *std.testing.Smith) anyerror!void,
    options: std.testing.FuzzInputOptions,
) anyerror!void {
    if (!builtin.fuzz) try replay(context, testOne);
    return std.testing.fuzz(context, testOne, options);
}

fn replay(
    context: anytype,
    comptime testOne: fn (context: @TypeOf(context), smith: *std.testing.Smith) anyerror!void,
) anyerror!void {
    const path = knobs.present(std.testing.environ.getPosix(replay_knob)) orelse return;
    const gpa = std.testing.allocator;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, gpa, replay_limit);
    defer gpa.free(bytes);
    var smith: std.testing.Smith = .{ .in = bytes };
    try testOne(context, &smith);
}

/// Frame a static corpus entry for `Smith.slice`: `u32 LE len || bytes`.
pub fn slice(comptime bytes: []const u8) []const u8 {
    const framed = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, bytes.len, .little);
        break :blk len ++ bytes[0..bytes.len].*;
    };
    return &framed;
}

test "fuzzkit replay knob is a registered harness row" {
    try std.testing.expectEqual(knobs.Class.harness, knobs.lookup(replay_knob).?.class);
}

fn echoOne(_: void, smith: *std.testing.Smith) !void {
    var buf: [64]u8 = undefined;
    _ = smith.slice(&buf);
}

test "fuzz: fuzzkit entry exercises corpus and empty stream" {
    try fuzz({}, echoOne, .{ .corpus = &.{slice(&.{ 1, 2, 3 })} });
}
