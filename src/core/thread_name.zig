//! Thread naming & CPU-class accounting contract (charter §8, §9, §10).
//!
//! Every thread name fits Linux's 15-character `TASK_COMM_LEN - 1` budget with
//! its numeric index intact (no silent truncation) and maps to one CPU class
//! in `daemon_cpu_ns_by_class`.

const std = @import("std");
const builtin = @import("builtin");

/// `TASK_COMM_LEN - 1`: Linux stores 15 visible chars + NUL.
pub const comm_max = 15;
pub const CommBuf = [comm_max:0]u8;

pub fn commName(buf: *CommBuf, base: []const u8) [:0]const u8 {
    std.debug.assert(base.len <= comm_max);
    @memset(buf[0..comm_max], 0);
    @memcpy(buf[0..base.len], base);
    buf[base.len] = 0;
    return buf[0..base.len :0];
}

pub fn fitsBudget(base: []const u8) bool {
    return base.len <= comm_max;
}

pub fn nameCurrentThread(buf: *CommBuf, base: []const u8) [:0]const u8 {
    const name = commName(buf, base);
    if (builtin.os.tag == .linux) {
        const PR_SET_NAME = 15;
        _ = std.os.linux.prctl(PR_SET_NAME, @intFromPtr(name.ptr), 0, 0, 0);
    }
    return name;
}

pub const Class = struct { prefix: []const u8, class: []const u8 };

pub const classes = [_]Class{
    .{ .prefix = "gfs-fuse-ln", .class = "gfs-fuse-ln" },
    .{ .prefix = "gfs-fuse-ur", .class = "gfs-fuse-ur" },
    .{ .prefix = "gfs-meta", .class = "gfs-meta" },
    .{ .prefix = "gfs-tikv-io", .class = "gfs-tikv-io" },
    .{ .prefix = "gfs-be-io", .class = "gfs-be-io" },
    .{ .prefix = "gfs-wal", .class = "gfs-wal" },
    .{ .prefix = "gfs-mat", .class = "gfs-mat" },
    .{ .prefix = "gfs-watch", .class = "gfs-watch" },
    .{ .prefix = "gfs-jobs", .class = "gfs-jobs" },
    .{ .prefix = "gfs-webui", .class = "gfs-webui" },
    .{ .prefix = "gfs-wire-acc", .class = "gfs-wire-acc" },
    .{ .prefix = "gfs-wire-conn", .class = "gfs-wire-conn" },
    .{ .prefix = "gfs-blk", .class = "gfs-blk" },
    .{ .prefix = "gfs-timer", .class = "gfs-timer" },
};
pub const other = "other";

pub fn classify(comm: []const u8) []const u8 {
    for (classes) |c| if (std.mem.startsWith(u8, comm, c.prefix)) return c.class;
    return other;
}

const testing = std.testing;

test "every dgfs thread pattern fits the 15-char comm budget at widest index" {
    const worst = [_][]const u8{
        "gfs-fuse-ur8191",
        "gfs-fuse-ln9999",
        "gfs-tikv-io999",
        "gfs-be-io999",
        "gfs-wal999",
        "gfs-mat99",
        "gfs-watch99",
        "gfs-jobs99",
        "gfs-webui99",
        "gfs-wire-acc",
        "gfs-wire-conn99",
        "gfs-blk999",
        "gfs-timer",
        "gfs-membudget",
    };
    var buf: CommBuf = undefined;
    for (worst) |base| {
        try testing.expect(fitsBudget(base));
        const n = commName(&buf, base);
        try testing.expectEqualStrings(base, n);
        try testing.expectEqual(@as(u8, 0), n[n.len]);
    }
    try testing.expect(!fitsBudget("gfs-fuse-ln10000"));
}

test "CPU class classification matches all dgfs classes" {
    try testing.expectEqualStrings("gfs-fuse-ur", classify("gfs-fuse-ur17"));
    try testing.expectEqualStrings("gfs-fuse-ln", classify("gfs-fuse-ln3"));
    try testing.expectEqualStrings("gfs-tikv-io", classify("gfs-tikv-io0"));
    try testing.expectEqualStrings("gfs-be-io", classify("gfs-be-io2"));
    try testing.expectEqualStrings("gfs-wal", classify("gfs-wal0"));
    try testing.expectEqualStrings("gfs-webui", classify("gfs-webui0"));
    try testing.expectEqualStrings("gfs-wire-conn", classify("gfs-wire-conn4"));
    try testing.expectEqualStrings("other", classify("gfs-membudget"));
    try testing.expectEqualStrings("other", classify("dgfs"));
}
