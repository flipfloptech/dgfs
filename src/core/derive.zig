//! Derivation primitives and machine facts (charter §1.5 "Every constant is DERIVED").
//!
//! Every sizing default is a pure function of `Facts` (CPUs, page size, RAM)
//! and the memory budget, with a drift-is-red tie test.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const fuzzkit = @import("fuzzkit.zig");

pub const KiB: u64 = 1 << 10;
pub const MiB: u64 = 1 << 20;
pub const GiB: u64 = 1 << 30;
pub const TiB: u64 = 1 << 40;

/// `clamp(v, lo, hi)` where floor `lo` wins if `lo > hi`.
pub fn clamp(v: u64, lo: u64, hi: u64) u64 {
    if (lo > hi) return lo;
    return @min(@max(v, lo), hi);
}

pub fn ceilDiv(n: u64, d: u64) u64 {
    std.debug.assert(d != 0);
    return (n + d - 1) / d;
}

pub fn alignUp(v: u64, a: u64) u64 {
    std.debug.assert(std.math.isPowerOfTwo(a));
    return (v + a - 1) & ~(a - 1);
}

pub fn alignDown(v: u64, a: u64) u64 {
    std.debug.assert(std.math.isPowerOfTwo(a));
    return v & ~(a - 1);
}

pub fn isAligned(v: u64, a: u64) bool {
    std.debug.assert(std.math.isPowerOfTwo(a));
    return (v & (a - 1)) == 0;
}

/// Smallest power of two >= v (v == 0 -> 1).
pub fn nextPow2(v: u64) u64 {
    if (v <= 1) return 1;
    return @as(u64, 1) << @intCast(64 - @clz(v - 1));
}

pub fn tenths(v: u64, n: u64) u64 {
    std.debug.assert(n <= 10);
    return v / 10 * n;
}

pub fn pct(v: u64, percent: u64) u64 {
    std.debug.assert(percent <= 100);
    return v / 100 * percent;
}

pub const Facts = struct {
    /// CPUs available to this process (main-thread affinity, divided by fleet share).
    cpus: u32,
    /// Kernel possible CPUs (`/sys/devices/system/cpu/possible`; FUSE queue geometry).
    possible_cpus: u32,
    /// Kernel page size in bytes.
    page_size: u32,
    /// Total usable system RAM in bytes.
    total_ram: u64,

    pub fn probe() Facts {
        const cpus: u32 = if (builtin.os.tag == .linux) processCpusLinux() else @intCast(@max(1, std.Thread.getCpuCount() catch 1));
        const page: u32 = @intCast(std.heap.pageSize());
        return .{
            .cpus = cpus,
            .possible_cpus = if (builtin.os.tag == .linux) possibleCpusLinux() orelse cpus else cpus,
            .page_size = page,
            .total_ram = if (builtin.os.tag == .linux) totalRamLinux() else 0,
        };
    }

    pub fn synthetic(cpus: u32, total_ram: u64) Facts {
        return .{ .cpus = cpus, .possible_cpus = cpus, .page_size = 4096, .total_ram = total_ram };
    }

    pub fn withFleetShare(self: Facts, share: u32) Facts {
        var f = self;
        f.cpus = effectiveParallelism(self.cpus, share);
        return f;
    }
};

pub fn effectiveParallelism(cpus: u32, share: u32) u32 {
    return @intCast(@max(1, ceilDiv(cpus, @max(share, 1))));
}

var facts_in_force: Facts = undefined;
var facts_state: std.atomic.Value(u8) = .init(0);

/// Process-wide machine facts, probed once on first use.
pub fn facts() Facts {
    // acquire pairs with release store of 2 below.
    if (facts_state.load(.acquire) == 2) return facts_in_force;
    if (facts_state.cmpxchgStrong(0, 1, .acquire, .acquire) == null) {
        facts_in_force = Facts.probe();
        facts_state.store(2, .release);
        return facts_in_force;
    }
    while (facts_state.load(.acquire) != 2) std.atomic.spinLoopHint();
    return facts_in_force;
}

fn processCpusLinux() u32 {
    var set: linux.cpu_set_t = undefined;
    if (linux.errno(linux.sched_getaffinity(linux.getpid(), @sizeOf(linux.cpu_set_t), &set)) != .SUCCESS) return 1;
    return @max(1, @as(u32, linux.CPU_COUNT(set)));
}

fn totalRamLinux() u64 {
    var info: linux.Sysinfo = undefined;
    if (linux.errno(linux.sysinfo(&info)) != .SUCCESS) return 0;
    return @as(u64, info.totalram) * @as(u64, info.mem_unit);
}

fn possibleCpusLinux() ?u32 {
    var buf: [256]u8 = undefined;
    const fd_raw = linux.open("/sys/devices/system/cpu/possible", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_raw) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(fd_raw);
    defer _ = linux.close(fd);
    const n_raw = linux.read(fd, &buf, buf.len);
    if (linux.errno(n_raw) != .SUCCESS) return null;
    return parseCpuList(buf[0..n_raw]);
}

/// Parse kernel cpulist syntax ("0-63", "0,2-3"). Total on arbitrary text.
pub fn parseCpuList(text: []const u8) ?u32 {
    var total: u32 = 0;
    var it = std.mem.splitScalar(u8, std.mem.trim(u8, text, " \n\r\t"), ',');
    var any = false;
    while (it.next()) |range| {
        if (range.len == 0) return null;
        any = true;
        if (std.mem.indexOfScalar(u8, range, '-')) |dash| {
            const lo = std.fmt.parseInt(u32, range[0..dash], 10) catch return null;
            const hi = std.fmt.parseInt(u32, range[dash + 1 ..], 10) catch return null;
            if (hi < lo) return null;
            const span = std.math.add(u32, hi - lo, 1) catch return null;
            total = std.math.add(u32, total, span) catch return null;
        } else {
            _ = std.fmt.parseInt(u32, range, 10) catch return null;
            total = std.math.add(u32, total, 1) catch return null;
        }
    }
    return if (any) total else null;
}

test "derive helpers: clamp, pow2, alignment, tenths, pct" {
    try std.testing.expectEqual(@as(u64, 4), clamp(2, 4, 32));
    try std.testing.expectEqual(@as(u64, 32), clamp(100, 4, 32));
    try std.testing.expectEqual(@as(u64, 64), clamp(10, 64, 8));
    try std.testing.expectEqual(@as(u64, 1), nextPow2(0));
    try std.testing.expectEqual(@as(u64, 8192), nextPow2(4097));
    try std.testing.expectEqual(@as(u64, 8192), alignUp(4097, 4096));
    try std.testing.expectEqual(@as(u64, 4096), alignDown(8191, 4096));
    try std.testing.expect(isAligned(8192, 4096));
    try std.testing.expectEqual(@as(u64, 3), ceilDiv(9, 4));
    try std.testing.expectEqual(@as(u64, 70), tenths(100, 7));
    try std.testing.expectEqual(@as(u64, 25), pct(100, 25));
}

test "Facts.probe and fleet share" {
    const f = Facts.probe();
    try std.testing.expect(f.cpus >= 1);
    try std.testing.expect(f.possible_cpus >= f.cpus);
    try std.testing.expect(std.math.isPowerOfTwo(f.page_size));
    if (builtin.os.tag == .linux) try std.testing.expect(f.total_ram > 0);
    try std.testing.expectEqual(facts(), facts());
    const shared = Facts.synthetic(32, 320 * GiB).withFleetShare(4);
    try std.testing.expectEqual(@as(u32, 8), shared.cpus);
    try std.testing.expectEqual(@as(u32, 32), shared.possible_cpus);
}

test "parseCpuList handles valid and malformed inputs" {
    try std.testing.expectEqual(@as(?u32, 64), parseCpuList("0-63\n"));
    try std.testing.expectEqual(@as(?u32, 8), parseCpuList("0-3,8-11"));
    try std.testing.expectEqual(@as(?u32, null), parseCpuList(""));
    try std.testing.expectEqual(@as(?u32, null), parseCpuList("3-1"));
    try std.testing.expectEqual(@as(?u32, null), parseCpuList("0-4294967295"));
}

fn cpuListFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    _ = parseCpuList(buf[0..len]);
}

test "fuzz: parseCpuList is total on arbitrary sysfs text" {
    try fuzzkit.fuzz({}, cpuListFuzz, .{ .corpus = &.{ fuzzkit.slice("0-7\n"), fuzzkit.slice("0,2-3,9999999999\n"), fuzzkit.slice("-") } });
}
