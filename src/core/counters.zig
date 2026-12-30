//! Observability primitives (charter §9): per-thread sharded counters folded
//! on read, gauges, exact-sum latency histograms, must-stay-0 tripwires, and
//! comptime JSON export (`writeNamespaceJson` / `writeFieldsJson`) so every
//! declared instrument is automatically exported in `.stats` and the Web UI.

const std = @import("std");
const derive = @import("derive.zig");
const clock = @import("clock.zig");
const log = @import("log.zig");

pub const max_stripes = 64;

pub fn stripeCount(cpus: u32) usize {
    return @intCast(derive.clamp(derive.nextPow2(cpus), 1, max_stripes));
}

var stripe_count_cache: std.atomic.Value(usize) = .init(0);

fn stripeCountLive() usize {
    const cached = stripe_count_cache.load(.monotonic);
    if (cached != 0) return cached;
    const n = stripeCount(derive.facts().cpus);
    stripe_count_cache.store(n, .monotonic);
    return n;
}

var next_stripe: std.atomic.Value(usize) = .init(0);
threadlocal var my_stripe: usize = std.math.maxInt(usize);

pub fn stripeIndex() usize {
    if (my_stripe == std.math.maxInt(usize)) {
        my_stripe = next_stripe.fetchAdd(1, .monotonic) % stripeCountLive();
    }
    return my_stripe;
}

const Line = struct {
    v: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),
};

/// Monotone counter striped per thread (never a shared cache-line RMW on hot paths).
pub const ShardedCounter = struct {
    lines: [max_stripes]Line = @splat(.{}),

    pub fn add(self: *ShardedCounter, n: u64) void {
        _ = self.lines[stripeIndex()].v.fetchAdd(n, .monotonic);
    }

    pub fn inc(self: *ShardedCounter) void {
        self.add(1);
    }

    pub fn load(self: *const ShardedCounter) u64 {
        var sum: u64 = 0;
        for (&self.lines) |*l| sum +%= l.v.load(.monotonic);
        return sum;
    }
};

/// Point-in-time gauge on its own cache line.
pub const Gauge = struct {
    v: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0),

    pub fn set(self: *Gauge, n: u64) void {
        self.v.store(n, .monotonic);
    }
    pub fn raise(self: *Gauge, n: u64) void {
        _ = self.v.fetchMax(n, .monotonic);
    }
    pub fn add(self: *Gauge, n: u64) void {
        _ = self.v.fetchAdd(n, .monotonic);
    }
    pub fn sub(self: *Gauge, n: u64) void {
        _ = self.v.fetchSub(n, .monotonic);
    }
    pub fn load(self: *const Gauge) u64 {
        return self.v.load(.monotonic);
    }
};

pub const hist_buckets = 26;

pub const bucket_labels = [hist_buckets][]const u8{
    "<=1us", "<=2us", "<=4us", "<=8us", "<=16us", "<=32us", "<=64us", "<=128us", "<=256us", "<=512us",
    "<=1ms", "<=2ms", "<=4ms", "<=8ms", "<=16ms", "<=32ms", "<=64ms", "<=128ms", "<=256ms", "<=512ms",
    "<=1s",  "<=2s",  "<=4s",  "<=8s",  "<=16s",  ">16s",
};

pub fn bucketIndex(micros: u64) usize {
    if (micros <= 1) return 0;
    return @min(@as(usize, std.math.log2_int(u64, micros - 1)) + 1, hist_buckets - 1);
}

pub const LatencyHistogram = struct {
    buckets: [hist_buckets]std.atomic.Value(u64) = @splat(.init(0)),
    count: std.atomic.Value(u64) = .init(0),
    sum_ns: std.atomic.Value(u64) = .init(0),

    pub fn record(self: *LatencyHistogram, ns: u64) void {
        _ = self.buckets[bucketIndex(ns / 1000)].fetchAdd(1, .monotonic);
        _ = self.count.fetchAdd(1, .monotonic);
        _ = self.sum_ns.fetchAdd(ns, .monotonic);
    }

    pub fn fold(self: *const LatencyHistogram, into: *Snapshot) void {
        for (&self.buckets, 0..) |*b, i| into.buckets[i] +%= b.load(.monotonic);
        into.count +%= self.count.load(.monotonic);
        into.sum_ns +%= self.sum_ns.load(.monotonic);
    }

    pub const Snapshot = struct {
        buckets: [hist_buckets]u64 = @splat(0),
        count: u64 = 0,
        sum_ns: u64 = 0,

        pub fn meanNs(self: Snapshot) u64 {
            return if (self.count == 0) 0 else self.sum_ns / self.count;
        }

        pub fn writeJson(self: Snapshot, w: *std.Io.Writer) std.Io.Writer.Error!void {
            try w.writeAll("{\"buckets\":{");
            for (bucket_labels, 0..) |label, i| {
                if (i != 0) try w.writeByte(',');
                try w.print("\"{s}\":{d}", .{ label, self.buckets[i] });
            }
            try w.print("}},\"count\":{d},\"sum_ns\":{d},\"mean_ns\":{d}}}", .{ self.count, self.sum_ns, self.meanNs() });
        }
    };
};

const HistStripe = struct {
    h: LatencyHistogram align(256) = .{},
};

pub const ShardedLatencyHistogram = struct {
    stripes: [max_stripes]HistStripe = @splat(.{}),

    pub fn record(self: *ShardedLatencyHistogram, ns: u64) void {
        self.stripes[stripeIndex()].h.record(ns);
    }

    pub fn snapshot(self: *const ShardedLatencyHistogram) LatencyHistogram.Snapshot {
        var s: LatencyHistogram.Snapshot = .{};
        for (&self.stripes) |*st| st.h.fold(&s);
        return s;
    }
};

/// Must-stay-0 invariant tripwire: loud, counted, rate-limited, never panics
/// inside a handler (losing a FUSE reply is worse than logging an invariant hit).
pub const Tripwire = struct {
    site: []const u8,
    count: std.atomic.Value(u64) = .init(0),
    slot: std.atomic.Value(?*Slot) = .init(null),

    pub fn init(site: []const u8) Tripwire {
        return .{ .site = site };
    }

    pub fn fire(self: *Tripwire, detail: []const u8) void {
        _ = self.count.fetchAdd(1, .monotonic);
        _ = tripwire_total.fetchAdd(1, .monotonic);
        const slot = self.resolveSlot();
        if (slot) |sl| _ = sl.count.fetchAdd(1, .monotonic);
        const now = clock.realtimeCoarseS();
        const last = if (slot) |sl| &sl.last_log_s else &overflow_last_log_s;
        if (last.swap(now, .monotonic) != now) {
            log.err("INVARIANT TRIPWIRE '{s}': {s} — counted in invariant_tripwires; daemon proceeds without panicking", .{ self.site, detail });
        }
    }

    pub fn load(self: *const Tripwire) u64 {
        return self.count.load(.monotonic);
    }

    pub fn resetLogBudgetForTest(self: *Tripwire) void {
        std.debug.assert(@import("builtin").is_test);
        const last = if (self.resolveSlot()) |sl| &sl.last_log_s else &overflow_last_log_s;
        last.store(0, .monotonic);
    }

    fn resolveSlot(self: *Tripwire) ?*Slot {
        // acquire pairs with release store below.
        if (self.slot.load(.acquire)) |sl| return sl;
        const sl = siteSlot(self.site) orelse return null;
        self.slot.store(sl, .release);
        return sl;
    }
};

pub const Slot = struct {
    site: std.atomic.Value(?[*]const u8) = .init(null),
    site_len: usize = 0,
    count: std.atomic.Value(u64) = .init(0),
    last_log_s: std.atomic.Value(u64) = .init(0),
};

pub const max_sites = 512;
var sites: [max_sites]Slot = @splat(.{});
var sites_used: std.atomic.Value(usize) = .init(0);
var tripwire_total: std.atomic.Value(u64) = .init(0);
var tripwire_sites_overflow: std.atomic.Value(u64) = .init(0);
var overflow_last_log_s: std.atomic.Value(u64) = .init(0);

fn siteSlot(site: []const u8) ?*Slot {
    var i: usize = 0;
    while (true) {
        // acquire pairs with acq_rel CAS below.
        const used = sites_used.load(.acquire);
        while (i < used) : (i += 1) {
            const sl = &sites[i];
            const ptr = while (true) {
                // acquire pairs with release store of site.ptr below.
                if (sl.site.load(.acquire)) |p| break p;
                std.atomic.spinLoopHint();
            };
            if (sl.site_len == site.len and std.mem.eql(u8, ptr[0..sl.site_len], site)) return sl;
        }
        if (used >= max_sites) {
            _ = tripwire_sites_overflow.fetchAdd(1, .monotonic);
            return null;
        }
        if (sites_used.cmpxchgWeak(used, used + 1, .acq_rel, .acquire) == null) {
            const sl = &sites[used];
            sl.site_len = site.len;
            sl.site.store(site.ptr, .release);
            return sl;
        }
    }
}

pub fn invariantTripwires() u64 {
    return tripwire_total.load(.monotonic);
}

pub fn tripwireCount(site: []const u8) u64 {
    const used = sites_used.load(.acquire);
    for (sites[0..used]) |*sl| {
        const ptr = sl.site.load(.acquire) orelse continue;
        if (sl.site_len == site.len and std.mem.eql(u8, ptr[0..sl.site_len], site)) return sl.count.load(.monotonic);
    }
    return 0;
}

pub fn forEachTripwireSite(ctx: anytype, comptime visit: fn (@TypeOf(ctx), site: []const u8, count: u64) void) void {
    const used = sites_used.load(.acquire);
    for (sites[0..used]) |*sl| {
        const ptr = sl.site.load(.acquire) orelse continue;
        visit(ctx, ptr[0..sl.site_len], sl.count.load(.monotonic));
    }
}

pub fn isInstrument(comptime T: type) bool {
    if (T == ShardedCounter or T == Gauge or T == Tripwire or T == ShardedLatencyHistogram) return true;
    switch (@typeInfo(T)) {
        .array => |a| return isInstrument(a.child),
        .@"struct" => |s| {
            if (s.field_types.len == 0) return false;
            inline for (s.field_types) |F| if (!isInstrument(F)) return false;
            return true;
        },
        else => return false,
    }
}

fn writeInstrumentValue(comptime T: type, ptr: *const T, w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (T == ShardedCounter or T == Gauge or T == Tripwire) return w.print("{d}", .{ptr.load()});
    if (T == ShardedLatencyHistogram) return ptr.snapshot().writeJson(w);
    switch (@typeInfo(T)) {
        .array => |a| {
            try w.writeByte('[');
            for (ptr, 0..) |*e, i| {
                if (i != 0) try w.writeByte(',');
                try writeInstrumentValue(a.child, e, w);
            }
            try w.writeByte(']');
        },
        .@"struct" => try writeFieldsJson(ptr, w),
        else => comptime unreachable,
    }
}

fn writeInstrumentEntry(comptime T: type, name: []const u8, ptr: *const T, w: *std.Io.Writer) std.Io.Writer.Error!void {
    const k = if (T == Tripwire) ptr.site else name;
    try w.print("\"{s}\":", .{k});
    try writeInstrumentValue(T, ptr, w);
}

pub fn writeFieldsJson(ptr: anytype, w: *std.Io.Writer) std.Io.Writer.Error!void {
    const S = @TypeOf(ptr.*);
    try w.writeByte('{');
    var first = true;
    const info = @typeInfo(S).@"struct";
    inline for (info.field_names, info.field_types) |name, F| {
        if (comptime isInstrument(F)) {
            if (!first) try w.writeByte(',');
            first = false;
            try writeInstrumentEntry(F, name, &@field(ptr.*, name), w);
        }
    }
    try w.writeByte('}');
}

pub fn writeNamespaceJson(comptime Ns: type, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.writeByte('{');
    _ = try writeNamespaceEntries(Ns, w);
    try w.writeByte('}');
}

pub fn writeNamespaceEntries(comptime Ns: type, w: *std.Io.Writer) std.Io.Writer.Error!bool {
    var first = true;
    inline for (@typeInfo(Ns).@"struct".decl_names) |name| {
        const T = @TypeOf(@field(Ns, name));
        if (comptime isInstrument(T)) {
            if (!first) try w.writeByte(',');
            first = false;
            try writeInstrumentEntry(T, name, &@field(Ns, name), w);
        }
    }
    return !first;
}

const testing = std.testing;

test "stripe count derivation tie" {
    try testing.expectEqual(@as(usize, 1), stripeCount(1));
    try testing.expectEqual(@as(usize, 4), stripeCount(3));
    try testing.expectEqual(@as(usize, 32), stripeCount(32));
    try testing.expectEqual(@as(usize, 64), stripeCount(33));
}

test "sharded counter folds exactly across concurrent threads" {
    var c: ShardedCounter = .{};
    const per_thread: u64 = 10_000;
    const Worker = struct {
        fn run(cnt: *ShardedCounter) void {
            var i: u64 = 0;
            while (i < per_thread) : (i += 1) cnt.inc();
        }
    };
    var threads: [8]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{&c});
    for (threads) |t| t.join();
    try testing.expectEqual(per_thread * threads.len, c.load());
}

test "exact-sum histogram and JSON export" {
    var h: ShardedLatencyHistogram = .{};
    h.record(500);
    h.record(1_500);
    h.record(3_000_000);
    const s = h.snapshot();
    try testing.expectEqual(@as(u64, 3), s.count);
    try testing.expectEqual(@as(u64, 3_002_000), s.sum_ns);
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try s.writeJson(&w);
    try testing.expect(std.mem.endsWith(u8, w.buffered(), ",\"count\":3,\"sum_ns\":3002000,\"mean_ns\":1000666}"));
}

test "tripwire increments total and site and rate-limits error logs" {
    const S = struct {
        var tw: Tripwire = .init("gfs_counters_test_site");
    };
    const before = invariantTripwires();
    log.testing.expectErrorLogs(1);
    S.tw.fire("first hit");
    S.tw.fire("second hit within 1s");
    try log.testing.expectAllFired();
    try testing.expectEqual(before + 2, invariantTripwires());
    try testing.expectEqual(@as(u64, 2), tripwireCount("gfs_counters_test_site"));
}
