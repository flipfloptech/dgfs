//! The ONE `GFS_*` environment knob registry and parser (charter §1.6).
//!
//! Laws:
//!   - Absent = unset / empty / whitespace-only.
//!   - Booleans: `1/true/yes/on` vs `0/false/no/off` (case-insensitive).
//!   - Integers: inclusive admissible range; out-of-range REFUSES loudly (never clamps).
//!   - Enums: case-insensitive match yielding canonical spelling.
//!   - Unregistered `GFS_*` names are warned as probable typos; malformed or
//!     retired knobs refuse startup naming every offender at once.
//!   - Static rails (`tests/rails.zig`) fail on any unregistered `GFS_*` literal
//!     and on any registered non-retired knob nothing reads.

const std = @import("std");
const log = @import("log.zig");
const fuzzkit = @import("fuzzkit.zig");

pub const Kind = union(enum) {
    bool,
    int: struct { lo: i128, hi: i128 },
    enumeration: struct {
        allowed: []const []const u8,
        retired: []const struct { value: []const u8, why: []const u8 } = &.{},
    },
    str,
    retired: struct { successor: []const u8 },
    harness,
};

pub const Class = enum {
    switch_,
    derived_override,
    test_seam,
    ab_lever,
    config,
    enum_select,
    harness,
    retired,
};

pub const Knob = struct {
    key: []const u8,
    kind: Kind,
    default: []const u8,
    class: Class,
    doc: []const u8,
};

pub const MS_MAX: i128 = 600_000;
pub const BYTES_MAX: i128 = 1 << 40;
pub const MIB_MAX: i128 = BYTES_MAX >> 20;

/// THE REGISTRY. Rows land strictly alongside the modules that read them.
pub const registry = [_]Knob{
    // ---- R5 memory budget & caches (read by mem/budget.zig, mem/cache.zig, mem/sizing.zig) ----
    .{ .key = "GFS_MEM_BUDGET_MB", .kind = .{ .int = .{ .lo = 1, .hi = MIB_MAX } }, .default = "derived", .class = .derived_override, .doc = "R5 memory budget in MiB (explicit > cgroup memory.max*0.8 > 70% RAM)." },
    .{ .key = "GFS_READ_CACHE_PCT", .kind = .{ .int = .{ .lo = 0, .hi = 100 } }, .default = "25", .class = .switch_, .doc = "Sharded LRU read cache as percentage of system RAM scaled under R5 budget (0 disables)." },
    .{ .key = "GFS_WRITE_CACHE_PCT", .kind = .{ .int = .{ .lo = 0, .hi = 100 } }, .default = "25", .class = .switch_, .doc = "Supervisor-held RAM write cache as percentage of system RAM scaled under R5 budget (0 disables)." },
    .{ .key = "GFS_TRANSPORT_MEM_MAX", .kind = .{ .int = .{ .lo = 1, .hi = MIB_MAX } }, .default = "derived", .class = .derived_override, .doc = "FUSE transport payload-buffer cap in MiB (explicit > pct > derived budget/8)." },
    .{ .key = "GFS_TRANSPORT_MEM_PCT", .kind = .{ .int = .{ .lo = 1, .hi = 100 } }, .default = "derived", .class = .derived_override, .doc = "FUSE transport payload-buffer cap as percentage of the R5 memory budget." },
    .{ .key = "GFS_TEST_FLEET_SHARE", .kind = .{ .int = .{ .lo = 1, .hi = 4096 } }, .default = "derived", .class = .test_seam, .doc = "Test seam: pin co-located daemon fleet share instead of cgroup census." },
    .{ .key = "GFS_TEST_MEM_SAMPLER_TICK_ON_STOP", .kind = .bool, .default = "0", .class = .test_seam, .doc = "Test seam: run one final R5 sampler tick on stop to verify teardown ordering." },

    // ---- std.Io fiber executor (read by exec/placement.zig, exec/gfs_io.zig) ----
    .{ .key = "GFS_FUSE_PIN_SCOPE", .kind = .{ .enumeration = .{ .allowed = &.{ "node", "cpu" } } }, .default = "node", .class = .ab_lever, .doc = "FUSE handler lane CPU affinity scope (`node` or `cpu`). A/B lever: `cpu` is the strict pin control arm." },
    .{ .key = "GFS_NUMA", .kind = .bool, .default = "1", .class = .switch_, .doc = "Enable NUMA-aware lane affinity and placement (0 disables affinity pinning)." },
    .{ .key = "GFS_FUSE_SAME_LANE_DISPATCH", .kind = .bool, .default = "1", .class = .ab_lever, .doc = "Dispatch spawns from a lane onto the same lane by default. A/B lever: 0 forces round-robin." },
    .{ .key = "GFS_TEST_EXEC_DROP_WAKE", .kind = .bool, .default = "0", .class = .test_seam, .doc = "Test seam: drop the first cross-thread lane wake to prove the 100 ms backstop rescue." },

    // ---- Local NVMe WAL, async S3 materializer & external drift watcher (read by main.zig, data/) ----
    .{ .key = "GFS_WAL_DIR", .kind = .str, .default = "-", .class = .config, .doc = "Optional local NVMe WAL directory for sub-ms S3 random write durability." },
    .{ .key = "GFS_MATERIALIZE_INTERVAL_MS", .kind = .{ .int = .{ .lo = 100, .hi = MS_MAX } }, .default = "5000", .class = .config, .doc = "Background S3 UploadPartCopy materializer sweep interval in milliseconds." },
    .{ .key = "GFS_WATCH_INTERVAL_MS", .kind = .{ .int = .{ .lo = 0, .hi = MS_MAX } }, .default = "0", .class = .config, .doc = "Optional periodic remote backend reconciliation sweep interval in ms (0 = local inotify event-driven only)." },

    // ---- Embedded Web Management UI & File Manager (read by main.zig, webui/server.zig) ----
    .{ .key = "GFS_WEBUI", .kind = .bool, .default = "0", .class = .switch_, .doc = "Enable opt-in embedded Web Management Console & POSIX File Manager (zero-cost when 0)." },
    .{ .key = "GFS_WEBUI_BIND", .kind = .str, .default = "127.0.0.1:9443", .class = .config, .doc = "Listen ip:port for the embedded Web UI (non-loopback requires TLS unless explicitly opted in)." },
    .{ .key = "GFS_WEBUI_TLS", .kind = .{ .enumeration = .{ .allowed = &.{ "off", "auto", "pem" } } }, .default = "off", .class = .enum_select, .doc = "Pure-Zig TLS 1.3 mode for embedded Web UI (`off`, `auto` self-signed ECDSA P-256, or `pem`)." },
    .{ .key = "GFS_WEBUI_TLS_CERT", .kind = .str, .default = "-", .class = .config, .doc = "PEM X.509 certificate chain path for Web UI TLS 1.3." },
    .{ .key = "GFS_WEBUI_TLS_KEY", .kind = .str, .default = "-", .class = .config, .doc = "0600 PEM private key path (ECDSA P-256 or Ed25519) for Web UI TLS 1.3." },
    .{ .key = "GFS_WEBUI_RO", .kind = .bool, .default = "0", .class = .switch_, .doc = "Read-only Web UI posture: allows observability, browsing, and downloads; refuses mutations with 403." },
    .{ .key = "GFS_WEBUI_INSECURE_NONLOOPBACK", .kind = .bool, .default = "0", .class = .switch_, .doc = "Explicit dev/lab opt-in permitting plain HTTP Web UI on non-loopback interfaces behind a TLS proxy/VPN." },

    // ---- Test & fuzz harness (read by core/testkit.zig, core/fuzzkit.zig) ----
    .{ .key = "GFS_TEST_RELEASE_GATE", .kind = .harness, .default = "0", .class = .harness, .doc = "Harness: release-gate mode turning non-exempt skips into failures." },
    .{ .key = "GFS_TEST_FUZZ_REPLAY", .kind = .harness, .default = "-", .class = .harness, .doc = "Harness: file path replayed through fuzzkit.fuzz targets before corpus." },
};

pub fn lookup(key: []const u8) ?*const Knob {
    for (&registry) |*k| if (std.mem.eql(u8, k.key, key)) return k;
    return null;
}

pub fn row(comptime key: []const u8) *const Knob {
    return comptime lookupComptime(key) orelse @compileError(key ++ " is not a registry row (src/core/knobs.zig)");
}

fn lookupComptime(comptime key: []const u8) ?*const Knob {
    @setEvalBranchQuota(registry.len * 200 + 1000);
    for (&registry) |*k| if (std.mem.eql(u8, k.key, key)) return k;
    return null;
}

pub fn isOurs(key: []const u8) bool {
    return std.mem.startsWith(u8, key, "GFS_");
}

pub const Want = union(enum) {
    boolean,
    integer,
    int_range: struct { lo: i128, hi: i128 },
    enum_set: []const []const u8,

    pub fn format(self: Want, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .boolean => try w.writeAll(bool_want),
            .integer => try w.writeAll("expected an integer"),
            .int_range => |r| try w.print("expected an integer in {d}..={d}", .{ r.lo, r.hi }),
            .enum_set => |allowed| {
                try w.writeAll("expected one of ");
                for (allowed, 0..) |a, i| {
                    if (i != 0) try w.writeByte('|');
                    try w.writeAll(a);
                }
            },
        }
    }
};

pub const Diagnostic = struct {
    key: []const u8,
    raw: []const u8,
    want: Want,

    pub fn format(self: Diagnostic, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{s}='{s}' is invalid: {f}", .{ self.key, self.raw, self.want });
    }
};

pub fn Parsed(comptime T: type) type {
    return union(enum) {
        absent,
        value: T,
        invalid: Diagnostic,
    };
}

pub fn present(raw: ?[]const u8) ?[]const u8 {
    const r = raw orelse return null;
    const t = std.mem.trim(u8, r, " \t\r\n");
    return if (t.len == 0) null else t;
}

pub const bool_true = [_][]const u8{ "1", "true", "yes", "on" };
pub const bool_false = [_][]const u8{ "0", "false", "no", "off" };
pub const bool_want = "expected a boolean — 1/true/yes/on or 0/false/no/off";

pub fn parseBool(key: []const u8, raw: ?[]const u8) Parsed(bool) {
    const v = present(raw) orelse return .absent;
    for (bool_true) |t| if (std.ascii.eqlIgnoreCase(v, t)) return .{ .value = true };
    for (bool_false) |f| if (std.ascii.eqlIgnoreCase(v, f)) return .{ .value = false };
    return .{ .invalid = .{ .key = key, .raw = v, .want = .boolean } };
}

pub fn parseIntIn(comptime T: type, key: []const u8, raw: ?[]const u8, lo: T, hi: T) Parsed(T) {
    const v = present(raw) orelse return .absent;
    const parsed: ?T = std.fmt.parseInt(T, v, 10) catch null;
    if (parsed) |p| if (p >= lo and p <= hi) return .{ .value = p };
    return .{ .invalid = .{ .key = key, .raw = v, .want = .{ .int_range = .{ .lo = lo, .hi = hi } } } };
}

pub fn parseEnum(key: []const u8, raw: ?[]const u8, allowed: []const []const u8) Parsed([]const u8) {
    const v = present(raw) orelse return .absent;
    for (allowed) |a| if (std.ascii.eqlIgnoreCase(v, a)) return .{ .value = a };
    return .{ .invalid = .{ .key = key, .raw = v, .want = .{ .enum_set = allowed } } };
}

pub fn parseStr(raw: ?[]const u8) ?[]const u8 {
    return present(raw);
}

pub const Validation = struct {
    errors: std.ArrayList([]u8) = .empty,
    unknown: std.ArrayList([]u8) = .empty,

    pub fn deinit(self: *Validation, gpa: std.mem.Allocator) void {
        for (self.errors.items) |e| gpa.free(e);
        for (self.unknown.items) |u| gpa.free(u);
        self.errors.deinit(gpa);
        self.unknown.deinit(gpa);
    }

    pub fn isClean(self: Validation) bool {
        return self.errors.items.len == 0 and self.unknown.items.len == 0;
    }
};

pub fn validateOne(gpa: std.mem.Allocator, knob: *const Knob, raw: []const u8) !?[]u8 {
    switch (knob.kind) {
        .bool => switch (parseBool(knob.key, raw)) {
            .invalid => |d| return try std.fmt.allocPrint(gpa, "{f}", .{d}),
            .absent, .value => {},
        },
        .int => |r| switch (parseIntIn(i128, knob.key, raw, r.lo, r.hi)) {
            .invalid => |d| return try std.fmt.allocPrint(gpa, "{f}", .{d}),
            .absent, .value => {},
        },
        .enumeration => |e| {
            const v = present(raw) orelse return null;
            for (e.retired) |rv| if (std.ascii.eqlIgnoreCase(v, rv.value)) {
                return try std.fmt.allocPrint(gpa, "{s}='{s}' was RETIRED: {s}", .{ knob.key, v, rv.why });
            };
            switch (parseEnum(knob.key, raw, e.allowed)) {
                .invalid => |d| return try std.fmt.allocPrint(gpa, "{f}", .{d}),
                .absent, .value => {},
            }
        },
        .str, .harness => {},
        .retired => |r| {
            const v = present(raw) orelse return null;
            return try std.fmt.allocPrint(gpa, "{s}='{s}' was RETIRED: use {s} instead", .{ knob.key, v, r.successor });
        },
    }
    return null;
}

pub fn validateVars(gpa: std.mem.Allocator, env: *const std.process.Environ.Map) !Validation {
    var v: Validation = .{};
    errdefer v.deinit(gpa);
    var it = env.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        if (!isOurs(key)) continue;
        if (lookup(key)) |knob| {
            if (try validateOne(gpa, knob, entry.value_ptr.*)) |line| try v.errors.append(gpa, line);
        } else {
            try v.unknown.append(gpa, try gpa.dupe(u8, key));
        }
    }
    std.mem.sort([]u8, v.errors.items, {}, lessThanBytes);
    std.mem.sort([]u8, v.unknown.items, {}, lessThanBytes);
    return v;
}

fn lessThanBytes(_: void, a: []u8, b: []u8) bool {
    return std.mem.lessThan(u8, a, b);
}

pub fn refusalReport(gpa: std.mem.Allocator, env: *const std.process.Environ.Map, warn_w: *std.Io.Writer) !?[]u8 {
    var v = try validateVars(gpa, env);
    defer v.deinit(gpa);
    for (v.unknown.items) |name| {
        try warn_w.print("Warning: {s} is not a dgfs knob (typo? see src/core/knobs.zig) — ignored\n", .{name});
    }
    if (v.errors.items.len == 0) return null;
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("refusing to start: invalid dgfs environment knob(s)\n");
    for (v.errors.items) |e| try w.print("  - {s}\n", .{e});
    try w.writeAll("  (a malformed knob is never silently defaulted — fix or unset it; empty means unset)");
    return try out.toOwnedSlice();
}

fn intRange(comptime key: []const u8, comptime T: type) struct { lo: T, hi: T } {
    const r = comptime row(key);
    comptime if (r.kind != .int) @compileError(key ++ " is not an integer row");
    return comptime .{ .lo = @intCast(r.kind.int.lo), .hi = @intCast(r.kind.int.hi) };
}

pub fn boolDefault(comptime key: []const u8) bool {
    const r = comptime row(key);
    comptime if (r.kind != .bool) @compileError(key ++ " is not a bool row");
    return comptime switch (parseBool(key, r.default)) {
        .value => |v| v,
        else => @compileError(key ++ " has no literal boolean default"),
    };
}

pub fn intDefault(comptime key: []const u8, comptime T: type) T {
    const r = comptime row(key);
    const range = comptime intRange(key, T);
    return comptime switch (parseIntIn(T, key, r.default, range.lo, range.hi)) {
        .value => |v| v,
        else => @compileError(key ++ " has no literal integer default — derived rows use optIntKnob"),
    };
}

pub fn boolKnob(comptime key: []const u8, env: *const std.process.Environ.Map) bool {
    const default = comptime boolDefault(key);
    return switch (parseBool(key, env.get(key))) {
        .value => |v| v,
        .absent => default,
        .invalid => |d| blk: {
            log.err("{f} — keeping default ({})", .{ d, default });
            break :blk default;
        },
    };
}

pub fn intKnob(comptime key: []const u8, comptime T: type, env: *const std.process.Environ.Map) T {
    const default = comptime intDefault(key, T);
    const range = comptime intRange(key, T);
    return switch (parseIntIn(T, key, env.get(key), range.lo, range.hi)) {
        .value => |v| v,
        .absent => default,
        .invalid => |d| blk: {
            log.err("{f} — keeping default ({d})", .{ d, default });
            break :blk default;
        },
    };
}

pub fn optIntKnob(comptime key: []const u8, comptime T: type, env: *const std.process.Environ.Map) ?T {
    const range = comptime intRange(key, T);
    return switch (parseIntIn(T, key, env.get(key), range.lo, range.hi)) {
        .value => |v| v,
        .absent => null,
        .invalid => |d| blk: {
            log.err("{f} — ignoring override", .{d});
            break :blk null;
        },
    };
}

pub fn enumKnob(comptime key: []const u8, env: *const std.process.Environ.Map) []const u8 {
    const r = comptime row(key);
    comptime if (r.kind != .enumeration) @compileError(key ++ " is not an enum row");
    const allowed = r.kind.enumeration.allowed;
    const default = comptime switch (parseEnum(key, r.default, allowed)) {
        .value => |v| v,
        else => @compileError(key ++ " has no default among allowed values"),
    };
    return switch (parseEnum(key, env.get(key), allowed)) {
        .value => |v| v,
        .absent => default,
        .invalid => |d| blk: {
            log.err("{f} — keeping default ({s})", .{ d, default });
            break :blk default;
        },
    };
}

const testing = std.testing;

test "registry hygiene: unique keys, GFS_ prefix, non-empty docs" {
    for (registry, 0..) |a, i| {
        try testing.expect(isOurs(a.key));
        try testing.expect(a.default.len > 0);
        try testing.expect(a.doc.len > 10);
        for (registry[i + 1 ..]) |b| try testing.expect(!std.mem.eql(u8, a.key, b.key));
    }
}

test "gate refuses invalid knobs loudly and warns on unregistered GFS_* typos" {
    const gpa = testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("GFS_READ_CACHE_PCT", "150");
    try env.put("GFS_MEM_BUDGET_MB", "0");
    try env.put("GFS_TYPO_KNOB", "1");
    try env.put("PATH", "/usr/bin");

    var warn_buf: [512]u8 = undefined;
    var warn_w: std.Io.Writer = .fixed(&warn_buf);
    const report = (try refusalReport(gpa, &env, &warn_w)).?;
    defer gpa.free(report);
    try testing.expect(std.mem.indexOf(u8, report, "GFS_MEM_BUDGET_MB='0'") != null);
    try testing.expect(std.mem.indexOf(u8, report, "GFS_READ_CACHE_PCT='150'") != null);
    try testing.expect(std.mem.indexOf(u8, warn_w.buffered(), "GFS_TYPO_KNOB") != null);
}

test "readers honour defaults and refuse out-of-range without clamping" {
    const gpa = testing.allocator;
    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try testing.expectEqual(@as(u64, 25), intKnob("GFS_READ_CACHE_PCT", u64, &env));
    try testing.expectEqual(@as(?u64, null), optIntKnob("GFS_MEM_BUDGET_MB", u64, &env));
    try env.put("GFS_READ_CACHE_PCT", "40");
    try testing.expectEqual(@as(u64, 40), intKnob("GFS_READ_CACHE_PCT", u64, &env));
    try env.put("GFS_READ_CACHE_PCT", "999");
    log.testing.expectErrorLogs(1);
    try testing.expectEqual(@as(u64, 25), intKnob("GFS_READ_CACHE_PCT", u64, &env));
    try log.testing.expectAllFired();
}

fn parsersFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    const raw = buf[0..len];
    _ = parseBool("GFS_FUZZ", raw);
    switch (parseIntIn(i64, "GFS_FUZZ", raw, -7, 1 << 40)) {
        .value => |v| try testing.expect(v >= -7 and v <= 1 << 40),
        .absent, .invalid => {},
    }
    switch (parseEnum("GFS_FUZZ", raw, &.{ "gfs-wins", "external-wins", "quarantine" })) {
        .value => |canonical| try testing.expectEqualStrings(canonical, parseEnum("GFS_FUZZ", canonical, &.{ "gfs-wins", "external-wins", "quarantine" }).value),
        .absent, .invalid => {},
    }
}

test "fuzz: knob parsers are total on arbitrary environment bytes" {
    try fuzzkit.fuzz({}, parsersFuzz, .{ .corpus = &.{ fuzzkit.slice("  yes "), fuzzkit.slice("-7"), fuzzkit.slice("GFS-WINS") } });
}
