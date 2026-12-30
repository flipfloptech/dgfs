//! Clocks for hot paths: direct `clock_gettime` and calibrated CPU counter,
//! never requiring a `std.Io` handle (charter §1.4, §9).
//!
//! - `monotonicNs`: fine monotonic clock for deadlines and op latencies.
//! - `monotonicCoarseNs`: vDSO coarse tick clock for ms+ ages and heartbeats.
//! - `phaseNs`: per-thread calibrated invariant TSC / CNTVCT for exact-sum
//!   phase histograms with zero syscall overhead.
//! - `realtimeCoarseS` / `realtimeCoarseNs`: coarse wall clock matching Linux
//!   VFS cmtime granularity (prevents cross-inode ctime inversion).

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

/// Fine clock reads in test builds (per-op clock budget audit).
pub var fine_reads: std.atomic.Value(u64) = .init(0);

fn read(clock: posix.clockid_t) posix.timespec {
    if (builtin.is_test and !(builtin.os.tag == .linux and (clock == .REALTIME_COARSE or clock == .MONOTONIC_COARSE))) {
        _ = fine_reads.fetchAdd(1, .monotonic);
    }
    var ts: posix.timespec = undefined;
    switch (posix.errno(posix.system.clock_gettime(clock, &ts))) {
        .SUCCESS => return ts,
        else => return .{ .sec = 0, .nsec = 0 },
    }
}

pub fn monotonicNs() u64 {
    const ts = read(.MONOTONIC);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn boottimeNs() u64 {
    const id: posix.clockid_t = if (builtin.os.tag == .linux) .BOOTTIME else .MONOTONIC;
    const ts = read(id);
    const sec: u64 = if (ts.sec < 0) 0 else @intCast(ts.sec);
    const nsec: u64 = if (ts.nsec < 0) 0 else @intCast(ts.nsec);
    return sec * std.time.ns_per_s + nsec;
}

pub fn monotonicCoarseNs() u64 {
    const clock: posix.clockid_t = if (builtin.os.tag == .linux) .MONOTONIC_COARSE else .MONOTONIC;
    const ts = read(clock);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn coarseLagNs() u64 {
    const known = coarse_lag_ns.load(.monotonic);
    if (known != 0) return known;
    var ts: posix.timespec = undefined;
    const clock: posix.clockid_t = if (builtin.os.tag == .linux) .MONOTONIC_COARSE else .MONOTONIC;
    const ns: u64 = switch (posix.errno(posix.system.clock_getres(clock, &ts))) {
        .SUCCESS => @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec)),
        else => 10 * std.time.ns_per_ms,
    };
    const lag = COARSE_LAG_TICKS * @max(ns, 1);
    coarse_lag_ns.store(lag, .monotonic);
    return lag;
}

var coarse_lag_ns: std.atomic.Value(u64) = .init(0);
const COARSE_LAG_TICKS = 3;

/// Read `monotonicNs` only when `deadline_ns` is within `coarseLagNs + horizon_ns`.
pub fn fineNear(deadline_ns: u64, horizon_ns: u64) ?u64 {
    if (monotonicCoarseNs() +| coarseLagNs() +| horizon_ns < deadline_ns) return null;
    return monotonicNs();
}

/// Phase-histogram clock: calibrated invariant CPU counter when available,
/// falling back to `monotonicNs` during the initial 100 ms calibration window.
pub fn phaseNs() u64 {
    // acquire pairs with the release store of `.ready` in `phaseCalibrating`.
    if (cal.state.load(.acquire) == .ready) return cal.at(counter());
    return phaseCalibrating();
}

const CAL_WINDOW_NS = 100 * std.time.ns_per_ms;
const CAL_BRACKET_RATIO = 1000;
const MULT_FRAC_BITS = 32;

const Cal = struct {
    const State = enum(u8) { unanchored, anchoring, anchored, scaling, ready, none };
    state: std.atomic.Value(State) = .init(.unanchored),
    m0: u64 = 0,
    c0: u64 = 0,
    w0: u64 = 0,
    m1: u64 = 0,
    c1: u64 = 0,
    mult: u64 = 0,

    fn at(self: *const Cal, c: u64) u64 {
        const d = c -| self.c1;
        return self.m1 + @as(u64, @intCast((@as(u128, d) * self.mult) >> MULT_FRAC_BITS));
    }
};
var cal: Cal = .{};

fn phaseCalibrating() u64 {
    switch (cal.state.load(.acquire)) {
        .unanchored => if (cal.state.cmpxchgStrong(.unanchored, .anchoring, .acquire, .monotonic) == null) {
            if (!counterUsable()) {
                cal.state.store(.none, .release);
                return monotonicNs();
            }
            const before = counter();
            cal.m0 = monotonicNs();
            const after = counter();
            cal.c0 = before + (after - before) / 2;
            cal.w0 = after - before;
            // release pairs with `.anchored` acquire below.
            cal.state.store(.anchored, .release);
            return cal.m0;
        },
        .anchored => if (monotonicCoarseNs() -| cal.m0 >= CAL_WINDOW_NS and cal.state.cmpxchgStrong(.anchored, .scaling, .acquire, .monotonic) == null) {
            const before = counter();
            const m1 = monotonicNs();
            const after = counter();
            const c1 = before + (after - before) / 2;
            if (after >= before and c1 > cal.c0 and m1 > cal.m0 and (cal.w0 + (after - before)) * CAL_BRACKET_RATIO <= c1 - cal.c0) {
                cal.c1 = c1;
                cal.m1 = m1;
                cal.mult = @intCast(@min((@as(u128, m1 - cal.m0) << MULT_FRAC_BITS) / (c1 - cal.c0), std.math.maxInt(u64)));
                // release pairs with `phaseNs` acquire.
                cal.state.store(.ready, .release);
            } else {
                cal.state.store(if (c1 <= cal.c0) .none else .anchored, .release);
            }
            return m1;
        },
        else => {},
    }
    return monotonicNs();
}

fn counterUsable() bool {
    if (builtin.os.tag != .linux) return false;
    return switch (builtin.cpu.arch) {
        .x86_64 => invariantTsc(),
        .aarch64 => true,
        else => false,
    };
}

const CPUID_EXT_MAX_LEAF = 0x8000_0000;
const CPUID_APM_LEAF = 0x8000_0007;

fn invariantTsc() bool {
    var eax: u32 = CPUID_EXT_MAX_LEAF;
    var ebx: u32 = undefined;
    var ecx: u32 = 0;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [a] "={eax}" (eax),
          [b] "={ebx}" (ebx),
          [c] "={ecx}" (ecx),
          [d] "={edx}" (edx),
        : [a_in] "{eax}" (eax),
          [c_in] "{ecx}" (ecx),
    );
    if (eax < CPUID_APM_LEAF) return false;
    eax = CPUID_APM_LEAF;
    ecx = 0;
    asm volatile ("cpuid"
        : [a] "={eax}" (eax),
          [b] "={ebx}" (ebx),
          [c] "={ecx}" (ecx),
          [d] "={edx}" (edx),
        : [a_in] "{eax}" (eax),
          [c_in] "{ecx}" (ecx),
    );
    return edx & (1 << 8) != 0;
}

inline fn counter() u64 {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            var lo: u32 = undefined;
            var hi: u32 = undefined;
            asm volatile ("rdtsc"
                : [lo] "={eax}" (lo),
                  [hi] "={edx}" (hi),
            );
            return @as(u64, hi) << 32 | lo;
        },
        .aarch64 => return asm volatile ("mrs %[r], cntvct_el0"
            : [r] "=r" (-> u64),
        ),
        else => return 0,
    }
}

pub fn realtimeCoarseS() u64 {
    const clock: posix.clockid_t = if (builtin.os.tag == .linux) .REALTIME_COARSE else .REALTIME;
    const ts = read(clock);
    return if (ts.sec < 0) 0 else @intCast(ts.sec);
}

pub fn realtimeCoarseNs() i64 {
    const clock: posix.clockid_t = if (builtin.os.tag == .linux) .REALTIME_COARSE else .REALTIME;
    const ts = read(clock);
    return @as(i64, @intCast(ts.sec)) *| std.time.ns_per_s +| @as(i64, @intCast(ts.nsec));
}

test "clocks are monotonic and coarse realtime is valid" {
    const a = monotonicNs();
    const b = monotonicNs();
    try std.testing.expect(b >= a);
    try std.testing.expect(boottimeNs() > 0);
    try std.testing.expect(realtimeCoarseS() > 1_577_836_800);
    try std.testing.expect(realtimeCoarseNs() > 1_577_836_800 * std.time.ns_per_s);
}

test "fineNear skips fine clock outside coarse lag + horizon" {
    const now = monotonicNs();
    const before = fine_reads.load(.monotonic);
    try std.testing.expectEqual(@as(?u64, null), fineNear(now + std.time.ns_per_s, coarseLagNs()));
    try std.testing.expect(fine_reads.load(.monotonic) == before or builtin.os.tag != .linux);
    try std.testing.expect(fineNear(now, 0).? >= now);
    try std.testing.expect(fineNear(now + std.time.ns_per_s, std.time.ns_per_s) != null);
}
