//! Pure memory-budget sizing derivations (charter §1.5, §7.3, §10.2).
//!
//! Precedence everywhere: `explicit > percentage > derived`.
//! Every derivation carries a drift-is-red tie test.

const std = @import("std");
const derive = @import("../core/derive.zig");
const knobs = @import("../core/knobs.zig");
const cache = @import("cache.zig");

const MiB = derive.MiB;

/// Kernel-mandated FUSE-over-io_uring queue depth floor (shipped posture).
pub const transport_q_depth_floor: u64 = 4;
/// Minimum FUSE-over-io_uring per-slot payload base (1 MiB).
pub const transport_payload_base: u64 = 1 * MiB;

pub const RefusalBuf = [512]u8;

/// Derived transport payload-buffer cap: `budget / 8`.
pub fn transportBufferCap(budget_bytes: u64) u64 {
    return budget_bytes / 8;
}

/// Transport payload-buffer cap: `explicit MiB > pct > budget / 8`.
pub fn resolveTransportBufferCap(budget_bytes: u64, explicit_mb: ?u64, pct_val: ?u64) u64 {
    if (explicit_mb) |mb| return mb *| MiB;
    if (pct_val) |p| return derive.pct(budget_bytes, p);
    return transportBufferCap(budget_bytes);
}

pub fn transportBufferCapFromEnv(budget_bytes: u64, env: *const std.process.Environ.Map) u64 {
    return resolveTransportBufferCap(
        budget_bytes,
        knobs.optIntKnob("GFS_TRANSPORT_MEM_MAX", u64, env),
        knobs.optIntKnob("GFS_TRANSPORT_MEM_PCT", u64, env),
    );
}

/// Refuse co-located fleet sharing when the divided derived budget cannot even
/// satisfy the non-divisible kernel FUSE transport floor (`possible_cpus * 4 * 1 MiB`).
pub fn fleetShareFloorRefusal(share: u32, divided_budget: u64, possible_cpus: u32, buf: *RefusalBuf) ?[]const u8 {
    const floor = @as(u64, possible_cpus) *| transport_q_depth_floor *| transport_payload_base;
    if (divided_budget >= floor) return null;
    return std.fmt.bufPrint(
        buf,
        "fleet share {d}: divided derived memory budget {d} B is below the FUSE transport floor {d} B ({d} possible CPUs x {d} depth x {d} B) — run fewer daemons in this cage or set GFS_MEM_BUDGET_MB",
        .{ share, divided_budget, floor, possible_cpus, transport_q_depth_floor, transport_payload_base },
    ) catch buf[0..];
}

/// Read cache bound from `GFS_READ_CACHE_PCT` (default 25 % of RAM scaled under R5 budget).
pub fn readCacheBound(facts: derive.Facts, budget_bytes: u64, env: *const std.process.Environ.Map) u64 {
    const p = knobs.intKnob("GFS_READ_CACHE_PCT", u64, env);
    return cache.resolveBound(p, facts, budget_bytes);
}

/// Write cache bound from `GFS_WRITE_CACHE_PCT` (default 25 % of RAM scaled under R5 budget).
pub fn writeCacheBound(facts: derive.Facts, budget_bytes: u64, env: *const std.process.Environ.Map) u64 {
    const p = knobs.intKnob("GFS_WRITE_CACHE_PCT", u64, env);
    return cache.resolveBound(p, facts, budget_bytes);
}

/// Sheddable Web UI streaming buffer cap: `clamp(budget / 32, 4 MiB, 64 MiB)`
/// (charter §10.2: bounded streaming chunks, sheddable under Red pressure).
pub fn webuiBufferCap(budget_bytes: u64) u64 {
    return derive.clamp(budget_bytes / 32, 4 * MiB, 64 * MiB);
}

const testing = std.testing;

test "transport buffer cap precedence: explicit > pct > budget / 8" {
    const budget_bytes: u64 = 16 * derive.GiB;
    try testing.expectEqual(2 * derive.GiB, resolveTransportBufferCap(budget_bytes, null, null));
    try testing.expectEqual(derive.pct(budget_bytes, 25), resolveTransportBufferCap(budget_bytes, null, 25));
    try testing.expectEqual(512 * MiB, resolveTransportBufferCap(budget_bytes, 512, 25));

    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try testing.expectEqual(2 * derive.GiB, transportBufferCapFromEnv(budget_bytes, &env));
    try env.put("GFS_TRANSPORT_MEM_PCT", "20");
    try testing.expectEqual(derive.pct(budget_bytes, 20), transportBufferCapFromEnv(budget_bytes, &env));
    try env.put("GFS_TRANSPORT_MEM_MAX", "256");
    try testing.expectEqual(256 * MiB, transportBufferCapFromEnv(budget_bytes, &env));
}

test "read/write cache bounds and webui buffer cap derivation ties" {
    const f = derive.Facts.synthetic(16, 64 * derive.GiB);
    const b = derive.tenths(f.total_ram, 7);
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try testing.expectEqual(cache.derivedBound(25, f.total_ram, b), readCacheBound(f, b, &env));
    try testing.expectEqual(cache.derivedBound(25, f.total_ram, b), writeCacheBound(f, b, &env));
    try env.put("GFS_READ_CACHE_PCT", "10");
    try env.put("GFS_WRITE_CACHE_PCT", "0");
    try testing.expectEqual(cache.derivedBound(10, f.total_ram, b), readCacheBound(f, b, &env));
    try testing.expectEqual(@as(u64, 0), writeCacheBound(f, b, &env));
    try testing.expectEqual(64 * MiB, webuiBufferCap(16 * derive.GiB));
    try testing.expectEqual(4 * MiB, webuiBufferCap(64 * MiB));
}

test "fleetShareFloorRefusal refuses divided budget below transport floor" {
    var buf: RefusalBuf = undefined;
    try testing.expectEqual(@as(?[]const u8, null), fleetShareFloorRefusal(2, 16 * derive.GiB, 32, &buf));
    const msg = fleetShareFloorRefusal(4, 64 * MiB, 64, &buf).?;
    try testing.expect(std.mem.indexOf(u8, msg, "GFS_MEM_BUDGET_MB") != null);
}
