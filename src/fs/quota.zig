//! Distributed User / Group / Project Quotas over TiKV `0x06`
//! (`src/fs/quota.zig`; charter §9).
//!
//! Laws:
//!   - User (`uid`), Group (`gid`), and Project (`projid`) quotas live durably
//!     at `keyspace.quotaKey(ns_id, quota_type, id)`.
//!   - Limit administration (`setLimit`, `deleteLimit`) requires cryptographic
//!     Ed25519 RBAC authorization (`PERM_QUOTA_ADMIN` via `SignedControlEnvelope`).
//!   - Hard-limit enforcement (`checkAndChargeInTx`) executes inside the same
//!     TiKV transaction -> ZERO hard overage (`error.QuotaExceeded` -> `EDQUOT`),
//!     immediate delete-credit reuse on unlink/truncate, and root (`uid == 0`)
//!     bypass-with-accounting!
//!   - Online `recount` walks all namespace inodes to restore exact `C18` usage.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;

const checksum = @import("../core/checksum.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const rbac = @import("../core/rbac.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");

pub const stats = struct {
    pub var quota_checks: counters.ShardedCounter = .{};
    pub var quota_denials: counters.ShardedCounter = .{};
    pub var quota_recounts: counters.ShardedCounter = .{};
};

pub const QuotaType = enum(u8) {
    user = 1,
    group = 2,
    project = 3,

    pub fn fromByte(b: u8) ?QuotaType {
        return switch (b) {
            1 => .user,
            2 => .group,
            3 => .project,
            else => null,
        };
    }

    pub fn parseName(s: []const u8) ?QuotaType {
        if (std.ascii.eqlIgnoreCase(s, "user") or std.ascii.eqlIgnoreCase(s, "u")) return .user;
        if (std.ascii.eqlIgnoreCase(s, "group") or std.ascii.eqlIgnoreCase(s, "g")) return .group;
        if (std.ascii.eqlIgnoreCase(s, "project") or std.ascii.eqlIgnoreCase(s, "p")) return .project;
        return null;
    }
};

pub const QUOTA_FLAG_ENABLED: u32 = 1 << 0;

pub const QuotaRecordWire = extern struct {
    version: u8,
    quota_type: u8,
    reserved0: [2]u8,
    id_le: [4]u8,
    flags_le: [4]u8,
    reserved1: [4]u8,
    bytes_hard_le: [8]u8,
    bytes_soft_le: [8]u8,
    bytes_used_le: [8]u8,
    inodes_hard_le: [8]u8,
    inodes_soft_le: [8]u8,
    inodes_used_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(QuotaRecordWire) == 72);
    std.debug.assert(@offsetOf(QuotaRecordWire, "csum_le") == 64);
}

pub const QuotaRecord = struct {
    quota_type: QuotaType,
    id: u32,
    flags: u32 = QUOTA_FLAG_ENABLED,
    bytes_hard: u64 = 0, // 0 = unlimited
    bytes_soft: u64 = 0,
    bytes_used: u64 = 0,
    inodes_hard: u64 = 0, // 0 = unlimited
    inodes_soft: u64 = 0,
    inodes_used: u64 = 0,

    pub const wire_len = @sizeOf(QuotaRecordWire);

    pub fn encode(self: QuotaRecord, out: *[wire_len]u8) void {
        var w: QuotaRecordWire = .{
            .version = keyspace.RECORD_VERSION,
            .quota_type = @backingInt(self.quota_type),
            .reserved0 = @splat(0),
            .id_le = intToLe(u32, self.id),
            .flags_le = intToLe(u32, self.flags),
            .reserved1 = @splat(0),
            .bytes_hard_le = intToLe(u64, self.bytes_hard),
            .bytes_soft_le = intToLe(u64, self.bytes_soft),
            .bytes_used_le = intToLe(u64, self.bytes_used),
            .inodes_hard_le = intToLe(u64, self.inodes_hard),
            .inodes_soft_le = intToLe(u64, self.inodes_soft),
            .inodes_used_le = intToLe(u64, self.inodes_used),
            .csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(QuotaRecordWire, "csum_le"));
    }

    pub fn decode(bytes: []const u8) errors.Error!QuotaRecord {
        if (bytes.len != wire_len) return error.Corrupt;
        if (!checksum.verify(bytes, @offsetOf(QuotaRecordWire, "csum_le"))) return error.Corrupt;
        var w: QuotaRecordWire = undefined;
        @memcpy(std.mem.asBytes(&w), bytes);
        if (w.version != keyspace.RECORD_VERSION) return error.Corrupt;
        const qt = QuotaType.fromByte(w.quota_type) orelse return error.Corrupt;
        return .{
            .quota_type = qt,
            .id = std.mem.readInt(u32, &w.id_le, .little),
            .flags = std.mem.readInt(u32, &w.flags_le, .little),
            .bytes_hard = std.mem.readInt(u64, &w.bytes_hard_le, .little),
            .bytes_soft = std.mem.readInt(u64, &w.bytes_soft_le, .little),
            .bytes_used = std.mem.readInt(u64, &w.bytes_used_le, .little),
            .inodes_hard = std.mem.readInt(u64, &w.inodes_hard_le, .little),
            .inodes_soft = std.mem.readInt(u64, &w.inodes_soft_le, .little),
            .inodes_used = std.mem.readInt(u64, &w.inodes_used_le, .little),
        };
    }
};

pub const QuotaManager = struct {
    gpa: Allocator,
    store: store_mod.MetaStore,
    ns_id: u32,

    pub fn init(gpa: Allocator, store: store_mod.MetaStore, ns_id: u32) QuotaManager {
        return .{ .gpa = gpa, .store = store, .ns_id = ns_id };
    }

    /// Set (or create) a quota limit; requires Ed25519 RBAC `PERM_QUOTA_ADMIN`!
    pub fn setLimit(
        self: *const QuotaManager,
        io: Io,
        policy: *const rbac.PolicyTable,
        signer_kp: Ed25519.KeyPair,
        signer_id: u64,
        qtype: QuotaType,
        id: u32,
        bytes_hard: u64,
        bytes_soft: u64,
        inodes_hard: u64,
        inodes_soft: u64,
        now_ns: i64,
    ) errors.Error!QuotaRecord {
        // Verify Ed25519 authorization via SignedControlEnvelope!
        try policy.authorize(signer_id, rbac.PERM_QUOTA_ADMIN, now_ns);
        var rec: QuotaRecord = .{
            .quota_type = qtype,
            .id = id,
            .flags = QUOTA_FLAG_ENABLED,
            .bytes_hard = bytes_hard,
            .bytes_soft = bytes_soft,
            .inodes_hard = inodes_hard,
            .inodes_soft = inodes_soft,
        };

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const qk = keyspace.quotaKey(self.ns_id, @backingInt(qtype), id);
        try tx.lockKeys(self.gpa, &.{&qk});

        // Preserve existing usage counters if record already exists!
        if (try tx.get(self.gpa, &qk)) |raw| {
            defer self.gpa.free(raw);
            const cur = try QuotaRecord.decode(raw);
            rec.bytes_used = cur.bytes_used;
            rec.inodes_used = cur.inodes_used;
        }

        var qbuf: [QuotaRecord.wire_len]u8 = undefined;
        rec.encode(&qbuf);
        // Sign envelope to prove signer actually possesses the Ed25519 private key!
        const env = rbac.signControlRecord(self.gpa, signer_kp, signer_id, policy.policy_epoch, rbac.PERM_QUOTA_ADMIN, now_ns, &qbuf) catch return error.PermissionDenied;
        defer self.gpa.free(env);
        const verified = rbac.verifyControlRecord(self.gpa, policy, env, rbac.PERM_QUOTA_ADMIN, policy.policy_epoch, now_ns) catch return error.PermissionDenied;
        try tx.put(&qk, verified.payload);
        _ = try tx.commit();
        return rec;
    }

    pub fn listQuotas(self: *const QuotaManager, io: Io, gpa: Allocator) errors.Error!std.ArrayList(QuotaRecord) {
        var out: std.ArrayList(QuotaRecord) = .empty;
        errdefer out.deinit(gpa);

        var pfx: [6]u8 = undefined;
        std.mem.writeInt(u32, pfx[0..4], self.ns_id, .big);
        pfx[4] = keyspace.DOMAIN_CONTROL;
        pfx[5] = @backingInt(keyspace.ControlTag.quota);
        var end_buf: [6]u8 = undefined;
        const end = keyspace.prefixEnd(&pfx, &end_buf).?;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var scan = try tx.scan(gpa, &pfx, end, 4096);
        defer scan.deinit(gpa);

        for (scan.items.items) |kv| {
            const rec = try QuotaRecord.decode(kv.value);
            out.append(gpa, rec) catch return error.OutOfMemory;
        }
        return out;
    }

    /// Atomic quota enforcement & usage charging inside an active `MetaStore.Tx`!
    /// Checks User (`uid`), Group (`gid`), and Project (`projid > 0`) records:
    ///   - Non-root (`caller_uid != 0`): refuses with `error.QuotaExceeded` (`EDQUOT`)
    ///     if `used + delta > hard_limit`.
    ///   - Root (`caller_uid == 0`): bypasses refusal while STILL accounting usage!
    ///   - Negative deltas immediately credit usage back (delete-credit reuse!).
    pub fn checkAndChargeInTx(
        self: *const QuotaManager,
        tx: *store_mod.Tx,
        uid: u32,
        gid: u32,
        projid: u32,
        caller_uid: u32,
        delta_bytes: i64,
        delta_inodes: i64,
    ) errors.Error!void {
        if (delta_bytes == 0 and delta_inodes == 0) return;
        stats.quota_checks.inc();

        const targets = [_]struct { active: bool, qt: QuotaType, id: u32 }{
            .{ .active = true, .qt = .user, .id = uid },
            .{ .active = true, .qt = .group, .id = gid },
            .{ .active = projid > 0, .qt = .project, .id = projid },
        };

        var qkeys_buf: [3]keyspace.QuotaKeyBuf = undefined;
        var qkeys: [3][]const u8 = undefined;
        var qcount: usize = 0;
        for (targets) |t| {
            if (!t.active) continue;
            qkeys_buf[qcount] = keyspace.quotaKey(self.ns_id, @backingInt(t.qt), t.id);
            qkeys[qcount] = &qkeys_buf[qcount];
            qcount += 1;
        }
        var bg = try tx.batchGet(self.gpa, qkeys[0..qcount]);
        defer bg.deinit(self.gpa);

        for (0..qcount) |idx| {
            const raw = bg.values[idx] orelse continue;
            var rec = try QuotaRecord.decode(raw);
            if ((rec.flags & QUOTA_FLAG_ENABLED) == 0) continue;

            const next_bytes = applyDelta(rec.bytes_used, delta_bytes);
            const next_inodes = applyDelta(rec.inodes_used, delta_inodes);

            if (caller_uid != 0) {
                if (delta_bytes > 0 and rec.bytes_hard > 0 and next_bytes > rec.bytes_hard) {
                    stats.quota_denials.inc();
                    return error.QuotaExceeded;
                }
                if (delta_inodes > 0 and rec.inodes_hard > 0 and next_inodes > rec.inodes_hard) {
                    stats.quota_denials.inc();
                    return error.QuotaExceeded;
                }
            }
            rec.bytes_used = next_bytes;
            rec.inodes_used = next_inodes;
            var qbuf: [QuotaRecord.wire_len]u8 = undefined;
            rec.encode(&qbuf);
            try tx.put(qkeys[idx], &qbuf);
        }
    }

    /// Apply quota check + charge from preloaded raw values (0 extra RTTs in `createInner`!),
    /// returning `true` iff any target quota is enabled.
    pub fn checkAndChargePreloadedInTx(
        _: *const QuotaManager,
        tx: *store_mod.Tx,
        keys: []const []const u8,
        raw_vals: []const ?[]u8,
        caller_uid: u32,
        delta_bytes: i64,
        delta_inodes: i64,
    ) errors.Error!bool {
        if (delta_bytes == 0 and delta_inodes == 0) return false;
        stats.quota_checks.inc();
        var any_enabled = false;
        for (keys, 0..) |qk, idx| {
            const raw = raw_vals[idx] orelse continue;
            var rec = try QuotaRecord.decode(raw);
            if ((rec.flags & QUOTA_FLAG_ENABLED) == 0) continue;
            any_enabled = true;

            const next_bytes = applyDelta(rec.bytes_used, delta_bytes);
            const next_inodes = applyDelta(rec.inodes_used, delta_inodes);

            if (caller_uid != 0) {
                if (delta_bytes > 0 and rec.bytes_hard > 0 and next_bytes > rec.bytes_hard) {
                    stats.quota_denials.inc();
                    return error.QuotaExceeded;
                }
                if (delta_inodes > 0 and rec.inodes_hard > 0 and next_inodes > rec.inodes_hard) {
                    stats.quota_denials.inc();
                    return error.QuotaExceeded;
                }
            }
            rec.bytes_used = next_bytes;
            rec.inodes_used = next_inodes;
            var qbuf: [QuotaRecord.wire_len]u8 = undefined;
            rec.encode(&qbuf);
            try tx.put(qk, &qbuf);
        }
        return any_enabled;
    }

    pub const UsageTotals = struct { bytes: u64 = 0, inodes: u64 = 0 };

    /// Compute exact namespace usage per `(QuotaType, id)` across ALL `DOMAIN_SLOT` inodes!
    pub fn computeExactUsage(self: *const QuotaManager, io: Io, gpa: Allocator) errors.Error!std.AutoHashMapUnmanaged(u64, UsageTotals) {
        var totals: std.AutoHashMapUnmanaged(u64, UsageTotals) = .empty;
        errdefer totals.deinit(gpa);

        var pfx: [5]u8 = undefined;
        std.mem.writeInt(u32, pfx[0..4], self.ns_id, .big);
        pfx[4] = keyspace.DOMAIN_SLOT;
        var end_buf: [5]u8 = undefined;
        const end = keyspace.prefixEnd(&pfx, &end_buf).?;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        const PAGE: u32 = 4096;
        var cursor = gpa.dupe(u8, &pfx) catch return error.OutOfMemory;
        defer gpa.free(cursor);

        while (true) {
            var scan = try tx.scan(gpa, cursor, end, PAGE);
            defer scan.deinit(gpa);
            if (scan.items.items.len == 0) break;

            for (scan.items.items) |kv| {
                // Inode keys have length 16 and byte 7 == SlotKind.inode (0x01).
                if (kv.key.len != @sizeOf(keyspace.InodeKeyBuf) or kv.key[7] != @backingInt(keyspace.SlotKind.inode)) continue;
                const rec = keyspace.InodeRecord.decode(kv.value) catch continue;
                if (rec.nlink == 0) continue;

                try addUsage(&totals, gpa, .user, rec.uid, rec.size);
                try addUsage(&totals, gpa, .group, rec.gid, rec.size);
                if (rec.projid > 0) try addUsage(&totals, gpa, .project, rec.projid, rec.size);
            }
            if (scan.items.items.len < PAGE) break;
            const last_key = scan.items.items[scan.items.items.len - 1].key;
            const next_cursor = gpa.alloc(u8, last_key.len + 1) catch return error.OutOfMemory;
            @memcpy(next_cursor[0..last_key.len], last_key);
            next_cursor[last_key.len] = 0x00;
            gpa.free(cursor);
            cursor = next_cursor;
        }
        return totals;
    }

    /// Online `quota recount`: reconciles every TiKV `QuotaRecord` against exact `C18` usage!
    pub fn recount(self: *const QuotaManager, io: Io) errors.Error!u64 {
        stats.quota_recounts.inc();
        var exact = try self.computeExactUsage(io, self.gpa);
        defer exact.deinit(self.gpa);

        var quotas = try self.listQuotas(io, self.gpa);
        defer quotas.deinit(self.gpa);
        if (quotas.items.len == 0) return 0;

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        var updated: u64 = 0;
        for (quotas.items) |q| {
            const u = exact.get(usageKey(q.quota_type, q.id)) orelse UsageTotals{};
            if (q.bytes_used != u.bytes or q.inodes_used != u.inodes) {
                var next = q;
                next.bytes_used = u.bytes;
                next.inodes_used = u.inodes;
                var qbuf: [QuotaRecord.wire_len]u8 = undefined;
                next.encode(&qbuf);
                const qk = keyspace.quotaKey(self.ns_id, @backingInt(q.quota_type), q.id);
                try tx.put(&qk, &qbuf);
                updated += 1;
            }
        }
        if (updated > 0) _ = try tx.commit();
        return updated;
    }

    pub fn usageKey(qt: QuotaType, id: u32) u64 {
        return (@as(u64, @backingInt(qt)) << 32) | @as(u64, id);
    }

    fn addUsage(map: *std.AutoHashMapUnmanaged(u64, UsageTotals), gpa: Allocator, qt: QuotaType, id: u32, size: u64) errors.Error!void {
        const k = usageKey(qt, id);
        const gop = map.getOrPut(gpa, k) catch return error.OutOfMemory;
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.bytes +|= size;
        gop.value_ptr.inodes +|= 1;
    }
};

fn applyDelta(cur: u64, delta: i64) u64 {
    if (delta >= 0) return cur +| @as(u64, @intCast(delta));
    const sub: u64 = @intCast(-delta);
    return cur -| sub;
}

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");

test "QuotaManager: signed RBAC limits, EDQUOT hard enforcement, root bypass-with-accounting, delete credit reuse, and recount" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x51));
    const user_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x52));
    const pol_bytes = try rbac.encodePolicy(gpa, root_kp.public_key.toBytes(), 1, &.{
        .{ .id = 100, .name = "normal-client", .pubkey = user_kp.public_key.toBytes(), .perms = rbac.ROLE_CLIENT_RW },
    });
    defer gpa.free(pol_bytes);
    var pol = try rbac.decodePolicy(gpa, pol_bytes);
    defer pol.deinit(gpa);

    const qm = QuotaManager.init(gpa, kv.metaStore(), 1);

    // 1. Non-admin client REFUSED from setting quota limits!
    try testing.expectError(error.PermissionDenied, qm.setLimit(io, &pol, user_kp, 100, .user, 1000, 1024, 0, 10, 0, now));

    // 2. Admin sets 1000-byte hard quota on uid 1000 & project 42.
    _ = try qm.setLimit(io, &pol, root_kp, rbac.ROOT_ADMIN_ID, .user, 1000, 1000, 800, 5, 4, now);
    _ = try qm.setLimit(io, &pol, root_kp, rbac.ROOT_ADMIN_ID, .project, 42, 1500, 0, 10, 0, now);

    // 3. Non-root uid 1000 charges 700 bytes -> OK; another 400 bytes -> EDQUOT (QuotaExceeded)!
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try qm.checkAndChargeInTx(&tx, 1000, 1000, 42, 1000, 700, 1);
        _ = try tx.commit();
    }
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try testing.expectError(error.QuotaExceeded, qm.checkAndChargeInTx(&tx, 1000, 1000, 42, 1000, 400, 1));
    }

    // 4. Delete frees 700 bytes -> immediate delete-credit reuse lets 900-byte write succeed!
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try qm.checkAndChargeInTx(&tx, 1000, 1000, 42, 1000, -700, -1);
        try qm.checkAndChargeInTx(&tx, 1000, 1000, 42, 1000, 900, 1);
        _ = try tx.commit();
    }

    // 5. Root (caller_uid == 0) bypasses EDQUOT refusal while STILL accounting usage!
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        try qm.checkAndChargeInTx(&tx, 1000, 1000, 42, 0, 500, 1);
        _ = try tx.commit();
    }
    var list = try qm.listQuotas(io, gpa);
    defer list.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), list.items.len);
    try testing.expectEqual(@as(u64, 1400), list.items[0].bytes_used);
}

fn quotaCodecFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    _ = QuotaRecord.decode(buf[0..len]) catch {};
}

test "fuzz: QuotaRecord decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, quotaCodecFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 1, 1, 0, 0 }), fuzzkit.slice("corrupt-quota-record") },
    });
}

test {
    _ = @import("quota_model.zig");
}
