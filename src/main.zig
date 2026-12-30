//! dgfs CLI entry point (`dgfs`).
//!
//! Startup runs the ONE knob validation gate (`core/knobs.zig`) before opening
//! any socket, device, or mount (charter §1.6: malformed knobs refuse loudly).

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const gfs = @import("gfs");

pub const std_options: std.Options = .{
    .log_level = .info,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var stderr_buf: [4096]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writer(io, &stderr_buf);
    const stderr = &stderr_writer.interface;

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_writer.interface;

    // Validate all GFS_* env knobs before doing any work.
    if (try gfs.core.knobs.refusalReport(gpa, init.environ_map, stderr)) |report| {
        defer gpa.free(report);
        try stderr.print("Error: {s}\n", .{report});
        try stderr.flush();
        std.process.exit(1);
    }
    try stderr.flush();

    if (args.len >= 2) {
        const verb = args[1];
        if (std.mem.eql(u8, verb, "--version") or std.mem.eql(u8, verb, "-V") or std.mem.eql(u8, verb, "version")) {
            try stdout.print("dgfs {s} ({s}, {s} profile, zig {s})\n", .{
                build_options.train,
                build_options.git_commit,
                build_options.profile,
                builtin.zig_version_string,
            });
            try stdout.flush();
            return;
        }
        if (std.mem.eql(u8, verb, "--help") or std.mem.eql(u8, verb, "-h") or std.mem.eql(u8, verb, "help")) {
            try printUsage(stdout);
            try stdout.flush();
            return;
        }
        try stderr.print("Error: unknown command '{s}'\n\n", .{verb});
        try printUsage(stderr);
        try stderr.flush();
        std.process.exit(2);
    }

    try printUsage(stdout);
    try stdout.flush();
}

fn printUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\dgfs — Distributed Global File System (TiKV + Local/NFS/SMB/Object)
        \\
        \\Usage:
        \\  dgfs --version           Show build version, commit, and profile
        \\  dgfs --help              Show this help message
        \\
        \\Philosophies: 1. KISS  2. Performant  3. Beautiful  4. Secure
        \\
    );
}
