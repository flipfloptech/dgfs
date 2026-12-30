//! Distributed Member Leases & Slot Leases with Monotonic Fencing Epochs
//! over `MetaStore` (charter §6.1).
//!
//! Laws:
//!   - Every live mount holds a Member Lease (`DOMAIN_CONTROL || 0x03 || member_id`)
//!     renewed every `T_hb = 10 s`, expiring at `T_owner = 45 s`.
//!   - Every routing slot (`0..65535`) has at most ONE active Slot Lease holder
//!     (`DOMAIN_CONTROL || 0x04 || slot_id`) with strictly monotonic `generation`.
//!   - Any claim of an unleased or expired slot bumps `generation + 1` via a
//!     TiKV pessimistic transaction so a stalled/partitioned former holder can
//!     NEVER commit stale metadata or grants over a successor (exhaustively
//!     model-checked in `lease_model.zig`).

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const checksum = @import("../core/checksum.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");

pub const T_HB_NS: u64 = 10 * std.time.ns_per_s;
pub const T_OWNER_NS: u64 = 45 * std.time.ns_per_s;
pub const MAX_ENDPOINT_LEN: usize = 128;

// ---------------------------------------------------------------------------
// MemberLeaseRecord canonical wire codec (stored at `keyspace.memberKey`)
// ---------------------------------------------------------------------------

pub const MemberHeaderWire = extern struct {
    version: u8,
    reserved0: u8,
    endpoint_len_le: [2]u8,
    reserved1: [4]u8,
    member_id_le: [8]u8,
    principal_id_le: [8]u8,
    expiry_ts_ns_le: [8]u8,
    fencing_epoch_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(MemberHeaderWire) == 48);
    std.debug.assert(@offsetOf(MemberHeaderWire, "csum_le") == 40);
}

pub const MemberLeaseRecord = struct {
    member_id: u64,
    principal_id: u64,
    expiry_ts_ns: u64,
    fencing_epoch: u64,
    wire_endpoint: []const u8,

    pub const max_wire_len = @sizeOf(MemberHeaderWire) + MAX_ENDPOINT_LEN;

    pub fn encode(self: MemberLeaseRecord, out: []u8) errors.Error![]const u8 {
        if (self.wire_endpoint.len > MAX_ENDPOINT_LEN) return error.NameTooLong;
        const total = @sizeOf(MemberHeaderWire) + self.wire_endpoint.len;
        if (out.len < total) return error.BufferTooSmall;
        var h: MemberHeaderWire = .{
            .version = keyspace.RECORD_VERSION,
            .reserved0 = 0,
            .endpoint_len_le = intToLe(u16, @intCast(self.wire_endpoint.len)),
            .reserved1 = @splat(0),
            .member_id_le = intToLe(u64, self.member_id),
            .principal_id_le = intToLe(u64, self.principal_id),
            .expiry_ts_ns_le = intToLe(u64, self.expiry_ts_ns),
            .fencing_epoch_le = intToLe(u64, self.fencing_epoch),
            .csum_le = @splat(0),
        };
        @memcpy(out[0..@sizeOf(MemberHeaderWire)], std.mem.asBytes(&h));
        @memcpy(out[@sizeOf(MemberHeaderWire)..total], self.wire_endpoint);
        checksum.stamp(out[0..total], @offsetOf(MemberHeaderWire, "csum_le"));
        return out[0..total];
    }

    pub fn decode(bytes: []const u8) errors.Error!MemberLeaseRecord {
        if (bytes.len < @sizeOf(MemberHeaderWire)) return error.Corrupt;
        if (!checksum.verify(bytes, @offsetOf(MemberHeaderWire, "csum_le"))) return error.Corrupt;
        var h: MemberHeaderWire = undefined;
        @memcpy(std.mem.asBytes(&h), bytes[0..@sizeOf(MemberHeaderWire)]);
        if (h.version != keyspace.RECORD_VERSION or h.reserved0 != 0) return error.Corrupt;
        const elen: usize = std.mem.readInt(u16, &h.endpoint_len_le, .little);
        if (elen > MAX_ENDPOINT_LEN or @sizeOf(MemberHeaderWire) + elen != bytes.len) return error.Corrupt;
        return .{
            .member_id = std.mem.readInt(u64, &h.member_id_le, .little),
            .principal_id = std.mem.readInt(u64, &h.principal_id_le, .little),
            .expiry_ts_ns = std.mem.readInt(u64, &h.expiry_ts_ns_le, .little),
            .fencing_epoch = std.mem.readInt(u64, &h.fencing_epoch_le, .little),
            .wire_endpoint = bytes[@sizeOf(MemberHeaderWire)..][0..elen],
        };
    }
};

pub const OwnedMember = struct {
    member_id: u64,
    principal_id: u64,
    expiry_ts_ns: u64,
    fencing_epoch: u64,
    wire_endpoint: []u8,

    pub fn deinit(self: OwnedMember, gpa: Allocator) void {
        gpa.free(self.wire_endpoint);
    }
};

pub const LeaseManager = struct {
    gpa: Allocator,
    store: store_mod.MetaStore,
    ns_id: u32,

    pub fn init(gpa: Allocator, store: store_mod.MetaStore, ns_id: u32) LeaseManager {
        return .{ .gpa = gpa, .store = store, .ns_id = ns_id };
    }

    /// Register or heartbeat a cluster member lease in TiKV.
    pub fn heartbeatMember(
        self: *const LeaseManager,
        io: Io,
        member_id: u64,
        principal_id: u64,
        wire_endpoint: []const u8,
        now_ns: u64,
        ttl_ns: u64,
    ) errors.Error!u64 {
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const mk = keyspace.memberKey(self.ns_id, member_id);
        try tx.lockKeys(self.gpa, &.{&mk});

        var next_epoch: u64 = 1;
        if (try tx.get(self.gpa, &mk)) |raw| {
            defer self.gpa.free(raw);
            const cur = try MemberLeaseRecord.decode(raw);
            next_epoch = cur.fencing_epoch + 1;
        }
        var buf: [MemberLeaseRecord.max_wire_len]u8 = undefined;
        const enc = try (MemberLeaseRecord{
            .member_id = member_id,
            .principal_id = principal_id,
            .expiry_ts_ns = now_ns + ttl_ns,
            .fencing_epoch = next_epoch,
            .wire_endpoint = wire_endpoint,
        }).encode(&buf);
        try tx.put(&mk, enc);
        _ = try tx.commit();
        return next_epoch;
    }

    /// List live members and optionally evict any members expired past `now_ns`.
    pub fn sweepExpiredMembers(self: *const LeaseManager, io: Io, now_ns: u64) errors.Error!std.ArrayList(u64) {
        var evicted: std.ArrayList(u64) = .empty;
        errdefer evicted.deinit(self.gpa);

        var prefix: [6]u8 = undefined;
        std.mem.writeInt(u32, prefix[0..4], self.ns_id, .big);
        prefix[4] = keyspace.DOMAIN_CONTROL;
        prefix[5] = @backingInt(keyspace.ControlTag.member);
        var end_buf: [6]u8 = undefined;
        const end = keyspace.prefixEnd(&prefix, &end_buf).?;

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        var scan = try tx.scan(self.gpa, &prefix, end, 1024);
        defer scan.deinit(self.gpa);

        for (scan.items.items) |kv| {
            const m = try MemberLeaseRecord.decode(kv.value);
            if (m.expiry_ts_ns <= now_ns) {
                try tx.delete(kv.key);
                evicted.append(self.gpa, m.member_id) catch return error.OutOfMemory;
            }
        }
        if (evicted.items.len > 0) _ = try tx.commit();
        return evicted;
    }

    pub fn lookupMember(self: *const LeaseManager, io: Io, member_id: u64) errors.Error!?OwnedMember {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const mk = keyspace.memberKey(self.ns_id, member_id);
        const raw = (try tx.get(self.gpa, &mk)) orelse return null;
        defer self.gpa.free(raw);
        const rec = try MemberLeaseRecord.decode(raw);
        const ep = self.gpa.dupe(u8, rec.wire_endpoint) catch return error.OutOfMemory;
        return .{
            .member_id = rec.member_id,
            .principal_id = rec.principal_id,
            .expiry_ts_ns = rec.expiry_ts_ns,
            .fencing_epoch = rec.fencing_epoch,
            .wire_endpoint = ep,
        };
    }

    /// Claim an unleased or expired routing slot (or renew if already ours),
    /// returning the current authoritative `SlotLeaseRecord`. If another live
    /// member holds the slot (`expiry > now_ns`), returns the existing holder
    /// without stealing it!
    pub fn claimOrLookupSlot(
        self: *const LeaseManager,
        io: Io,
        slot: u16,
        my_member_id: u64,
        now_ns: u64,
        ttl_ns: u64,
    ) errors.Error!keyspace.SlotLeaseRecord {
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const sk = keyspace.slotLeaseKey(self.ns_id, slot);
        try tx.lockKeys(self.gpa, &.{&sk});

        var rec: keyspace.SlotLeaseRecord = .{ .state = .unleased, .generation = 0 };
        if (try tx.get(self.gpa, &sk)) |raw| {
            defer self.gpa.free(raw);
            rec = keyspace.SlotLeaseRecord.decode(raw) catch return error.Corrupt;
        }

        // Already held by another LIVE member -> return holder info (caller routes RPCs there!).
        if (rec.state == .leased and rec.holder_member_id != my_member_id and rec.expiry_ts_ns > now_ns) {
            return rec;
        }

        // Claim or renew! Stealing an expired slot bumps generation + 1 (fencing old holder!).
        const next_gen = if (rec.state == .leased and rec.holder_member_id == my_member_id)
            rec.generation
        else
            rec.generation + 1;

        const updated: keyspace.SlotLeaseRecord = .{
            .state = .leased,
            .holder_member_id = my_member_id,
            .generation = next_gen,
            .expiry_ts_ns = now_ns + ttl_ns,
            .cursor_floor = @max(rec.cursor_floor, 2),
        };
        var buf: [keyspace.SlotLeaseRecord.wire_len]u8 = undefined;
        updated.encode(&buf);
        try tx.put(&sk, &buf);
        _ = try tx.commit();
        return updated;
    }

    /// Clean holder-decided handover to `target_member_id`, enforcing that
    /// `expected_gen` still matches (refuses with `error.Fenced` if displaced!).
    pub fn handoverSlot(
        self: *const LeaseManager,
        io: Io,
        slot: u16,
        from_member_id: u64,
        expected_gen: u64,
        to_member_id: u64,
        now_ns: u64,
        ttl_ns: u64,
    ) errors.Error!keyspace.SlotLeaseRecord {
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const sk = keyspace.slotLeaseKey(self.ns_id, slot);
        try tx.lockKeys(self.gpa, &.{&sk});

        const raw = (try tx.get(self.gpa, &sk)) orelse return error.Fenced;
        defer self.gpa.free(raw);
        const cur = keyspace.SlotLeaseRecord.decode(raw) catch return error.Corrupt;
        if (cur.state != .leased or cur.holder_member_id != from_member_id or cur.generation != expected_gen) {
            return error.Fenced;
        }

        const next: keyspace.SlotLeaseRecord = .{
            .state = .leased,
            .holder_member_id = to_member_id,
            .generation = cur.generation + 1,
            .expiry_ts_ns = now_ns + ttl_ns,
            .cursor_floor = cur.cursor_floor,
        };
        var buf: [keyspace.SlotLeaseRecord.wire_len]u8 = undefined;
        next.encode(&buf);
        try tx.put(&sk, &buf);
        _ = try tx.commit();
        return next;
    }
};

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

test "LeaseManager: member heartbeats, slot claim, expiry fencing, clean handover, and member eviction" {
    const gpa = testing.allocator;
    const io = testing.io;
    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const lm = LeaseManager.init(gpa, kv.metaStore(), 1);
    const t0: u64 = 1_000_000_000_000;

    // 1. Register two members.
    _ = try lm.heartbeatMember(io, 1, 100, "10.60.0.13:7400", t0, T_OWNER_NS);
    _ = try lm.heartbeatMember(io, 2, 101, "10.60.0.14:7400", t0, T_OWNER_NS);

    // 2. Member 1 claims slot 7 (gen 1). Member 2 trying while live sees member 1 as holder!
    const s1 = try lm.claimOrLookupSlot(io, 7, 1, t0, T_OWNER_NS);
    try testing.expectEqual(@as(u64, 1), s1.holder_member_id);
    try testing.expectEqual(@as(u64, 1), s1.generation);

    const s2_live = try lm.claimOrLookupSlot(io, 7, 2, t0 + 5 * std.time.ns_per_s, T_OWNER_NS);
    try testing.expectEqual(@as(u64, 1), s2_live.holder_member_id);

    // 3. Clean handover 1 -> 2 bumps generation to 2; stale handover by member 1 is FENCED!
    const s2 = try lm.handoverSlot(io, 7, 1, 1, 2, t0 + 6 * std.time.ns_per_s, T_OWNER_NS);
    try testing.expectEqual(@as(u64, 2), s2.holder_member_id);
    try testing.expectEqual(@as(u64, 2), s2.generation);
    try testing.expectError(error.Fenced, lm.handoverSlot(io, 7, 1, 1, 1, t0 + 7 * std.time.ns_per_s, T_OWNER_NS));

    // 4. After T_OWNER_NS expiry, member 1 reclaims slot 7 with bumped generation 3!
    const t_exp = t0 + 60 * std.time.ns_per_s;
    const s3 = try lm.claimOrLookupSlot(io, 7, 1, t_exp, T_OWNER_NS);
    try testing.expectEqual(@as(u64, 1), s3.holder_member_id);
    try testing.expectEqual(@as(u64, 3), s3.generation);

    // 5. Evict expired members.
    var evicted = try lm.sweepExpiredMembers(io, t_exp);
    defer evicted.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), evicted.items.len);
}

fn memberCodecFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    _ = MemberLeaseRecord.decode(buf[0..len]) catch {};
}

test "fuzz: MemberLeaseRecord decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, memberCodecFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 1, 0, 0, 0 }), fuzzkit.slice("corrupt-member") },
    });
}

test {
    _ = @import("lease_model.zig");
}
