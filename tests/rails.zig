//! Static-rail convention tests (charter §1.6, §11; AGENTS.md).
//!
//! Runs via `zig build rails` and as part of `zig build gate`:
//!   1. Forward knob census: every `GFS_*` literal in `src/` is registered in
//!      `src/core/knobs.zig`.
//!   2. Inverse knob census: every non-retired row in `src/core/knobs.zig` is
//!      referenced outside `knobs.zig` (zero dead knobs).
//!   3. Fuzz entry census: every `test "fuzz: ..."` calls `fuzzkit.fuzz`
//!      (zero bare `std.testing.fuzz` outside `src/core/fuzzkit.zig`).
//!   4. Skip ledger census: zero bare `error.SkipZigTest` outside
//!      `src/core/testkit.zig`.
//!   5. Heritage hygiene: zero `SQUEEZEFS_` knob leaks in `src/`.

const std = @import("std");
const gfs = @import("gfs");
const knobs = gfs.core.knobs;

const testing = std.testing;
const max_file_bytes: std.Io.Limit = .limited(8 << 20);

const SourceFile = struct {
    path: []u8,
    content: []u8,
};

fn collectSources(gpa: std.mem.Allocator, root_dir: []const u8) !std.ArrayList(SourceFile) {
    const io = testing.io;
    var out: std.ArrayList(SourceFile) = .empty;
    errdefer freeSources(gpa, &out);

    var dir = try std.Io.Dir.cwd().openDir(io, root_dir, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(gpa);
    defer walker.deinit();

    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.path, ".zig")) continue;
        const full = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ root_dir, entry.path });
        errdefer gpa.free(full);
        const content = try std.Io.Dir.cwd().readFileAlloc(io, full, gpa, max_file_bytes);
        try out.append(gpa, .{ .path = full, .content = content });
    }
    return out;
}

fn freeSources(gpa: std.mem.Allocator, list: *std.ArrayList(SourceFile)) void {
    for (list.items) |f| {
        gpa.free(f.path);
        gpa.free(f.content);
    }
    list.deinit(gpa);
}

fn isIdentChar(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_';
}

/// Synthetic knob names used solely inside `knobs.zig`'s own unit/fuzz tests.
fn isSyntheticKnobFixture(name: []const u8) bool {
    return std.mem.eql(u8, name, "GFS_FUZZ") or std.mem.eql(u8, name, "GFS_TYPO_KNOB");
}

test "rail: every GFS_* literal in src/ is registered in src/core/knobs.zig" {
    const gpa = testing.allocator;
    var files = try collectSources(gpa, "src");
    defer freeSources(gpa, &files);

    var failures: usize = 0;
    for (files.items) |f| {
        var i: usize = 0;
        while (std.mem.indexOfPos(u8, f.content, i, "\"GFS_")) |pos| {
            const start = pos + 1;
            var end = start + 4;
            while (end < f.content.len and isIdentChar(f.content[end])) : (end += 1) {}
            i = end;
            // Ignore bare prefix checks like `"GFS_"`.
            if (end == start + 4) continue;
            if (end < f.content.len and f.content[end] != '"') continue;
            const name = f.content[start..end];
            if (std.mem.eql(u8, f.path, "src/core/knobs.zig") and isSyntheticKnobFixture(name)) continue;
            if (knobs.lookup(name) == null) {
                std.debug.print("RAIL FAIL: unregistered knob literal '{s}' in {s}\n", .{ name, f.path });
                failures += 1;
            }
        }
    }
    try testing.expectEqual(@as(usize, 0), failures);
}

test "rail: every non-retired knob in src/core/knobs.zig is read outside knobs.zig (no dead knobs)" {
    const gpa = testing.allocator;
    var files = try collectSources(gpa, "src");
    defer freeSources(gpa, &files);

    var unused: usize = 0;
    for (knobs.registry) |k| {
        if (k.class == .retired) continue;
        var quoted_buf: [128]u8 = undefined;
        const quoted = try std.fmt.bufPrint(&quoted_buf, "\"{s}\"", .{k.key});
        var found = false;
        for (files.items) |f| {
            if (std.mem.eql(u8, f.path, "src/core/knobs.zig")) continue;
            if (std.mem.indexOf(u8, f.content, quoted) != null) {
                found = true;
                break;
            }
        }
        if (!found) {
            std.debug.print("RAIL FAIL: registered knob '{s}' is not read by any module outside knobs.zig\n", .{k.key});
            unused += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), unused);
}

test "rail: zero bare std.testing.fuzz outside src/core/fuzzkit.zig" {
    const gpa = testing.allocator;
    var files = try collectSources(gpa, "src");
    defer freeSources(gpa, &files);

    var violations: usize = 0;
    for (files.items) |f| {
        if (std.mem.eql(u8, f.path, "src/core/fuzzkit.zig")) continue;
        if (std.mem.indexOf(u8, f.content, "std.testing.fuzz(") != null or
            std.mem.indexOf(u8, f.content, "testing.fuzz(") != null)
        {
            std.debug.print("RAIL FAIL: bare std.testing.fuzz in {s} — use fuzzkit.fuzz\n", .{f.path});
            violations += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), violations);
}

test "rail: zero bare error.SkipZigTest outside src/core/testkit.zig" {
    const gpa = testing.allocator;
    var files = try collectSources(gpa, "src");
    defer freeSources(gpa, &files);

    var violations: usize = 0;
    for (files.items) |f| {
        if (std.mem.eql(u8, f.path, "src/core/testkit.zig")) continue;
        if (std.mem.indexOf(u8, f.content, "error.SkipZigTest") != null) {
            std.debug.print("RAIL FAIL: bare error.SkipZigTest in {s} — route skips through testkit.skip\n", .{f.path});
            violations += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), violations);
}

test "rail: zero SQUEEZEFS_ knob residue in src/" {
    const gpa = testing.allocator;
    var files = try collectSources(gpa, "src");
    defer freeSources(gpa, &files);

    var leaks: usize = 0;
    for (files.items) |f| {
        if (std.mem.indexOf(u8, f.content, "SQUEEZEFS_") != null) {
            std.debug.print("RAIL FAIL: SQUEEZEFS_ residue in {s}\n", .{f.path});
            leaks += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), leaks);
}
