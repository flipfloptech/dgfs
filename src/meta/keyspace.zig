//! 1PC-colocated Slot Forest Keyspace and canonical wire codecs (charter §5.2).
//!
//! Every key is big-endian and `memcmp`-ordered, prefixed by `ns_id (u32 BE)`
//! and a 1-byte domain discriminator:
//!   - `DOMAIN_CONTROL (0x01)` — namespace config, backends, cluster members,
//!     slot leases, global `dir_rename` lease, quotas, reverse native-path
//!     index, open-file/lock recovery records, orphan queue, materialization queue.
//!   - `DOMAIN_SLOT (0x02)` — `ns_id || 0x02 || slot_id (u16 BE) || kind (u8) || ...`
//!     so a directory's inode, its dentries, its xattrs, its backend binding,
//!     and its parent-affinity children colocate in ONE TiKV Region, unlocking
//!     TiKV 1PC (single RTT, single Raft consensus round) for >95 % of POSIX ops.
//!
//! Every value record carries an explicit format version, explicit little-endian
//! fields, comptime size/offset assertions, and a `sqzhash128` low-64 checksum.
//! Every decoder is total and fuzz-tested; a lying length never allocates.

const std = @import("std");
const checksum = @import("../core/checksum.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

/// Routing slot width W = 2^16 = 65,536, frozen in global inode encoding.
pub const ROUTING_WIDTH: u64 = 65_536;
pub const ROOT_INO: u64 = 1;
pub const MAX_NAME_LEN: usize = 255;
pub const MAX_PATH_LEN: usize = 4096;
pub const MAX_ETAG_LEN: usize = 128;
pub const META_XATTR_PREFIX = "user.dgfs.meta.";
pub const MAX_META_KEY_LEN: usize = 240; // 15B prefix + 240B key = 255B Linux XATTR_NAME_MAX
pub const MAX_META_VAL_LEN: usize = 65536;

pub const DOMAIN_CONTROL: u8 = 0x01;
pub const DOMAIN_SLOT: u8 = 0x02;

pub const ControlTag = enum(u8) {
    ns_config = 0x01,
    backend = 0x02,
    member = 0x03,
    slot_lease = 0x04,
    dir_rename_lease = 0x05,
    quota = 0x06,
    rev_path_idx = 0x07,
    member_open_lock = 0x08,
    orphan = 0x09,
    materialize_q = 0x0A,
    rbac_policy = 0x0B,
    cow_ref = 0x0C,
    meta_key_idx = 0x0D,
    meta_kv_idx = 0x0E,
};

pub const SlotKind = enum(u8) {
    inode = 0x01,
    dentry = 0x02,
    xattr = 0x03,
    binding = 0x04,
    overlay = 0x05,
    dir_stripe = 0x06,
};

/// Map global inode number to routing slot in `[0, 65536)`. Root ino 1 -> slot 0.
pub inline fn slotOf(ino: u64) u16 {
    if (ino <= ROOT_INO) return 0;
    return @intCast((ino - 2) % ROUTING_WIDTH);
}

/// Extract per-slot monotonic local inode id (`>= 2` for non-root).
pub inline fn localOf(ino: u64) u64 {
    if (ino <= ROOT_INO) return ROOT_INO;
    return (ino - 2) / ROUTING_WIDTH + 2;
}

/// Mint a global inode number from `(slot, local >= 2)`.
pub inline fn mintIno(slot: u16, local: u64) u64 {
    std.debug.assert(local >= 2);
    return (local - 2) * ROUTING_WIDTH + @as(u64, slot) + 2;
}

/// Keyed 54-bit dentry name hash (`low64(sqzhash128(name, key)) >> 10`).
pub inline fn dentryHash54(name_key: *const checksum.Key, name: []const u8) u64 {
    return checksum.hash64Keyed(name_key, name) >> 10;
}

/// Keyed 56-bit xattr name hash (`low64(sqzhash128(name, key)) >> 8`).
pub inline fn xattrHash56(name_key: *const checksum.Key, name: []const u8) u64 {
    return checksum.hash64Keyed(name_key, name) >> 8;
}

/// Stable POSIX `readdir` cookie: `3 + ((hash54 << 8) | coll)` (1=`.`, 2=`..`).
pub inline fn readdirCookie(hash54: u64, coll: u8) u64 {
    std.debug.assert(hash54 < (@as(u64, 1) << 54));
    return 3 + ((hash54 << 8) | @as(u64, coll));
}

pub const HashColl = struct { hash54: u64, coll: u8 };

pub inline fn cookieToHashColl(cookie: u64) ?HashColl {
    if (cookie < 3) return null;
    const raw = cookie - 3;
    return .{ .hash54 = raw >> 8, .coll = @truncate(raw) };
}

// ---------------------------------------------------------------------------
// Key builders (big-endian, zero allocation, fixed output sizes).
// ---------------------------------------------------------------------------

pub const SlotPrefixBuf = [7]u8;
pub const InodeKeyBuf = [16]u8;
pub const DentryPrefixBuf = [16]u8;
pub const DentryKeyBuf = [24]u8;
pub const XattrPrefixBuf = [16]u8;
pub const XattrKeyBuf = [24]u8;
pub const BindingKeyBuf = [16]u8;
pub const OverlayPrefixBuf = [16]u8;
pub const OverlayKeyBuf = [24]u8;
pub const SlotLeaseKeyBuf = [8]u8;
pub const BackendKeyBuf = [10]u8;
pub const RbacPolicyKeyBuf = [6]u8;
pub const MemberKeyBuf = [14]u8;
pub const QuotaKeyBuf = [11]u8;
pub const OrphanKeyBuf = [14]u8;
pub const MaterializeKeyBuf = [14]u8;
pub const RevPathKeyBuf = [18]u8;
pub const CowRefKeyBuf = [18]u8;
pub const MetaIdxPrefixBuf = [14]u8;
pub const MetaIdxKeyBuf = [22]u8;

fn writeSlotHeader(buf: []u8, ns_id: u32, slot: u16, kind: SlotKind) void {
    std.mem.writeInt(u32, buf[0..4], ns_id, .big);
    buf[4] = DOMAIN_SLOT;
    std.mem.writeInt(u16, buf[5..7], slot, .big);
    buf[7] = @backingInt(kind);
}

fn writeControlHeader(buf: []u8, ns_id: u32, tag: ControlTag) void {
    std.mem.writeInt(u32, buf[0..4], ns_id, .big);
    buf[4] = DOMAIN_CONTROL;
    buf[5] = @backingInt(tag);
}

/// Range prefix covering every key in `slot` (for TiKV Region placement / splits).
pub fn slotPrefix(ns_id: u32, slot: u16) SlotPrefixBuf {
    var buf: SlotPrefixBuf = undefined;
    std.mem.writeInt(u32, buf[0..4], ns_id, .big);
    buf[4] = DOMAIN_SLOT;
    std.mem.writeInt(u16, buf[5..7], slot, .big);
    return buf;
}

pub fn inodeKey(ns_id: u32, ino: u64) InodeKeyBuf {
    var buf: InodeKeyBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .inode);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    return buf;
}

pub fn dentryPrefix(ns_id: u32, parent_ino: u64) DentryPrefixBuf {
    var buf: DentryPrefixBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(parent_ino), .dentry);
    std.mem.writeInt(u64, buf[8..16], parent_ino, .big);
    return buf;
}

/// Dentry key: `slot(parent) || 0x02 || parent_ino || ((hash54 << 8) | coll) BE`.
pub fn dentryKey(ns_id: u32, parent_ino: u64, hash54: u64, coll: u8) DentryKeyBuf {
    std.debug.assert(hash54 < (@as(u64, 1) << 54));
    var buf: DentryKeyBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(parent_ino), .dentry);
    std.mem.writeInt(u64, buf[8..16], parent_ino, .big);
    std.mem.writeInt(u64, buf[16..24], (hash54 << 8) | @as(u64, coll), .big);
    return buf;
}

pub fn xattrPrefix(ns_id: u32, ino: u64) XattrPrefixBuf {
    var buf: XattrPrefixBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .xattr);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    return buf;
}

pub fn xattrKey(ns_id: u32, ino: u64, hash56: u64, coll: u8) XattrKeyBuf {
    std.debug.assert(hash56 < (@as(u64, 1) << 56));
    var buf: XattrKeyBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .xattr);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    std.mem.writeInt(u64, buf[16..24], (hash56 << 8) | @as(u64, coll), .big);
    return buf;
}

pub fn bindingKey(ns_id: u32, ino: u64) BindingKeyBuf {
    var buf: BindingKeyBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .binding);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    return buf;
}

pub fn overlayPrefix(ns_id: u32, ino: u64) OverlayPrefixBuf {
    var buf: OverlayPrefixBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .overlay);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    return buf;
}

pub fn overlayKey(ns_id: u32, ino: u64, range_start: u64) OverlayKeyBuf {
    var buf: OverlayKeyBuf = undefined;
    writeSlotHeader(&buf, ns_id, slotOf(ino), .overlay);
    std.mem.writeInt(u64, buf[8..16], ino, .big);
    std.mem.writeInt(u64, buf[16..24], range_start, .big);
    return buf;
}

pub fn slotLeaseKey(ns_id: u32, slot: u16) SlotLeaseKeyBuf {
    var buf: SlotLeaseKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .slot_lease);
    std.mem.writeInt(u16, buf[6..8], slot, .big);
    return buf;
}

pub fn backendRegistryKey(ns_id: u32, backend_id: u32) BackendKeyBuf {
    var buf: BackendKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .backend);
    std.mem.writeInt(u32, buf[6..10], backend_id, .big);
    return buf;
}

pub fn rbacPolicyKey(ns_id: u32) RbacPolicyKeyBuf {
    var buf: RbacPolicyKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .rbac_policy);
    return buf;
}

pub fn memberKey(ns_id: u32, member_id: u64) MemberKeyBuf {
    var buf: MemberKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .member);
    std.mem.writeInt(u64, buf[6..14], member_id, .big);
    return buf;
}

pub fn quotaPrefix(ns_id: u32) [6]u8 {
    var buf: [6]u8 = undefined;
    writeControlHeader(&buf, ns_id, .quota);
    return buf;
}

pub fn quotaKey(ns_id: u32, quota_type: u8, id: u32) QuotaKeyBuf {
    var buf: QuotaKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .quota);
    buf[6] = quota_type;
    std.mem.writeInt(u32, buf[7..11], id, .big);
    return buf;
}

pub fn orphanKey(ns_id: u32, ino: u64) OrphanKeyBuf {
    var buf: OrphanKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .orphan);
    std.mem.writeInt(u64, buf[6..14], ino, .big);
    return buf;
}

pub fn materializeQueueKey(ns_id: u32, ino: u64) MaterializeKeyBuf {
    var buf: MaterializeKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .materialize_q);
    std.mem.writeInt(u64, buf[6..14], ino, .big);
    return buf;
}

pub fn revPathIdxKey(ns_id: u32, backend_id: u32, path_hash64: u64) RevPathKeyBuf {
    var buf: RevPathKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .rev_path_idx);
    std.mem.writeInt(u32, buf[6..10], backend_id, .big);
    std.mem.writeInt(u64, buf[10..18], path_hash64, .big);
    return buf;
}

/// CoW shared-physical-object refcount key: `ns_id || 0x01 || 0x0C || backend_id || path_hash64`.
pub fn cowRefKey(ns_id: u32, backend_id: u32, path_hash64: u64) CowRefKeyBuf {
    var buf: CowRefKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .cow_ref);
    std.mem.writeInt(u32, buf[6..10], backend_id, .big);
    std.mem.writeInt(u64, buf[10..18], path_hash64, .big);
    return buf;
}

/// Deterministic 64-bit hash of a user metadata attribute key.
pub fn metaKeyHash64(key: []const u8) u64 {
    return checksum.hash64(key);
}

/// Domain-separated 64-bit hash of `(key, value)` (`key || 0x00 || value`).
pub fn metaKvHash64(key: []const u8, val: []const u8) u64 {
    var h = checksum.Hasher.init();
    h.update(key);
    h.update(&.{0x00});
    h.update(val);
    return h.finalLow64();
}

/// Inverted metadata key index prefix: `ns_id || 0x01 || 0x0D || key_hash64`.
pub fn metaKeyIdxPrefix(ns_id: u32, key_hash64: u64) MetaIdxPrefixBuf {
    var buf: MetaIdxPrefixBuf = undefined;
    writeControlHeader(&buf, ns_id, .meta_key_idx);
    std.mem.writeInt(u64, buf[6..14], key_hash64, .big);
    return buf;
}

/// Inverted metadata key index entry: `ns_id || 0x01 || 0x0D || key_hash64 || ino_be`.
pub fn metaKeyIdxKey(ns_id: u32, key_hash64: u64, ino: u64) MetaIdxKeyBuf {
    var buf: MetaIdxKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .meta_key_idx);
    std.mem.writeInt(u64, buf[6..14], key_hash64, .big);
    std.mem.writeInt(u64, buf[14..22], ino, .big);
    return buf;
}

/// Inverted metadata exact `(key, value)` index prefix: `ns_id || 0x01 || 0x0E || kv_hash64`.
pub fn metaKvIdxPrefix(ns_id: u32, kv_hash64: u64) MetaIdxPrefixBuf {
    var buf: MetaIdxPrefixBuf = undefined;
    writeControlHeader(&buf, ns_id, .meta_kv_idx);
    std.mem.writeInt(u64, buf[6..14], kv_hash64, .big);
    return buf;
}

/// Inverted metadata exact `(key, value)` index entry: `ns_id || 0x01 || 0x0E || kv_hash64 || ino_be`.
pub fn metaKvIdxKey(ns_id: u32, kv_hash64: u64, ino: u64) MetaIdxKeyBuf {
    var buf: MetaIdxKeyBuf = undefined;
    writeControlHeader(&buf, ns_id, .meta_kv_idx);
    std.mem.writeInt(u64, buf[6..14], kv_hash64, .big);
    std.mem.writeInt(u64, buf[14..22], ino, .big);
    return buf;
}

pub fn metaKeyIdxAllPrefix(ns_id: u32) [6]u8 {
    var buf: [6]u8 = undefined;
    writeControlHeader(&buf, ns_id, .meta_key_idx);
    return buf;
}

pub fn metaKvIdxAllPrefix(ns_id: u32) [6]u8 {
    var buf: [6]u8 = undefined;
    writeControlHeader(&buf, ns_id, .meta_kv_idx);
    return buf;
}

/// Exclusive upper bound for a prefix scan (`prefix` incremented at rightmost
/// non-0xFF byte). Returns null if `prefix` is all 0xFF (unbounded end).
pub fn prefixEnd(prefix: []const u8, out: []u8) ?[]const u8 {
    std.debug.assert(out.len >= prefix.len);
    @memcpy(out[0..prefix.len], prefix);
    var i = prefix.len;
    while (i > 0) {
        i -= 1;
        if (out[i] < 0xFF) {
            out[i] += 1;
            return out[0 .. i + 1];
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// Canonical value codecs (extern struct, explicit endianness, sqzhash csum).
// ---------------------------------------------------------------------------

pub const DecodeError = error{
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    ChecksumMismatch,
    InvalidEnum,
    NameTooLong,
    BufferTooSmall,
};

pub const RECORD_VERSION: u8 = 1;

pub const INODE_FLAG_STRIPE: u32 = 1 << 0;
pub const INODE_FLAG_IMMUTABLE: u32 = 1 << 1;
pub const INODE_FLAG_APPEND: u32 = 1 << 2;
pub const INODE_FLAG_PROJINHERIT: u32 = 1 << 3;
pub const INODE_FLAG_NOATIME: u32 = 1 << 4;

pub const InodeWire = extern struct {
    version: u8,
    dir_depth: u8,
    reserved0: u16,
    mode_le: [4]u8,
    uid_le: [4]u8,
    gid_le: [4]u8,
    nlink_le: [4]u8,
    flags_le: [4]u8,
    projid_le: [4]u8,
    backend_id_le: [4]u8,
    size_le: [8]u8,
    alloc_bytes_le: [8]u8,
    atime_ns_le: [8]u8,
    mtime_ns_le: [8]u8,
    ctime_ns_le: [8]u8,
    btime_ns_le: [8]u8,
    dir_epoch_le: [8]u8,
    size_epoch_le: [8]u8,
    generation_le: [4]u8,
    rdev_le: [4]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(InodeWire) == 112);
    std.debug.assert(@offsetOf(InodeWire, "csum_le") == 104);
}

pub const InodeRecord = struct {
    dir_depth: u8 = 0,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    flags: u32 = 0,
    projid: u32 = 0,
    backend_id: u32 = 0,
    size: u64 = 0,
    alloc_bytes: u64 = 0,
    atime_ns: i64 = 0,
    mtime_ns: i64 = 0,
    ctime_ns: i64 = 0,
    btime_ns: i64 = 0,
    dir_epoch: u64 = 0,
    size_epoch: u64 = 0,
    generation: u32 = 1,
    rdev: u32 = 0,

    pub const wire_len = @sizeOf(InodeWire);

    pub fn encode(self: InodeRecord, out: *[wire_len]u8) void {
        var w: InodeWire = .{
            .version = RECORD_VERSION,
            .dir_depth = self.dir_depth,
            .reserved0 = 0,
            .mode_le = intToLe(u32, self.mode),
            .uid_le = intToLe(u32, self.uid),
            .gid_le = intToLe(u32, self.gid),
            .nlink_le = intToLe(u32, self.nlink),
            .flags_le = intToLe(u32, self.flags),
            .projid_le = intToLe(u32, self.projid),
            .backend_id_le = intToLe(u32, self.backend_id),
            .size_le = intToLe(u64, self.size),
            .alloc_bytes_le = intToLe(u64, self.alloc_bytes),
            .atime_ns_le = intToLe(i64, self.atime_ns),
            .mtime_ns_le = intToLe(i64, self.mtime_ns),
            .ctime_ns_le = intToLe(i64, self.ctime_ns),
            .btime_ns_le = intToLe(i64, self.btime_ns),
            .dir_epoch_le = intToLe(u64, self.dir_epoch),
            .size_epoch_le = intToLe(u64, self.size_epoch),
            .generation_le = intToLe(u32, self.generation),
            .rdev_le = intToLe(u32, self.rdev),
            .csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(InodeWire, "csum_le"));
    }

    pub fn decode(bytes: []const u8) DecodeError!InodeRecord {
        if (bytes.len < wire_len) return error.Truncated;
        if (bytes.len > wire_len) return error.TrailingBytes;
        if (!checksum.verify(bytes, @offsetOf(InodeWire, "csum_le"))) return error.ChecksumMismatch;
        var w: InodeWire = undefined;
        @memcpy(std.mem.asBytes(&w), bytes);
        if (w.version != RECORD_VERSION) return error.UnsupportedVersion;
        if (w.reserved0 != 0) return error.InvalidEnum;
        return .{
            .dir_depth = w.dir_depth,
            .mode = leToInt(u32, w.mode_le),
            .uid = leToInt(u32, w.uid_le),
            .gid = leToInt(u32, w.gid_le),
            .nlink = leToInt(u32, w.nlink_le),
            .flags = leToInt(u32, w.flags_le),
            .projid = leToInt(u32, w.projid_le),
            .backend_id = leToInt(u32, w.backend_id_le),
            .size = leToInt(u64, w.size_le),
            .alloc_bytes = leToInt(u64, w.alloc_bytes_le),
            .atime_ns = leToInt(i64, w.atime_ns_le),
            .mtime_ns = leToInt(i64, w.mtime_ns_le),
            .ctime_ns = leToInt(i64, w.ctime_ns_le),
            .btime_ns = leToInt(i64, w.btime_ns_le),
            .dir_epoch = leToInt(u64, w.dir_epoch_le),
            .size_epoch = leToInt(u64, w.size_epoch_le),
            .generation = leToInt(u32, w.generation_le),
            .rdev = leToInt(u32, w.rdev_le),
        };
    }
};

pub const DentryHeaderWire = extern struct {
    version: u8,
    file_type: u8,
    name_len_le: [2]u8,
    reserved_le: [4]u8,
    child_ino_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(DentryHeaderWire) == 24);
    std.debug.assert(@offsetOf(DentryHeaderWire, "csum_le") == 16);
}

pub const DentryRecord = struct {
    child_ino: u64,
    file_type: u8,
    name: []const u8,

    pub const max_wire_len = @sizeOf(DentryHeaderWire) + MAX_NAME_LEN;

    pub fn encode(self: DentryRecord, out: []u8) DecodeError![]const u8 {
        if (self.name.len == 0 or self.name.len > MAX_NAME_LEN) return error.NameTooLong;
        const total = @sizeOf(DentryHeaderWire) + self.name.len;
        if (out.len < total) return error.BufferTooSmall;
        var h: DentryHeaderWire = .{
            .version = RECORD_VERSION,
            .file_type = self.file_type,
            .name_len_le = intToLe(u16, @intCast(self.name.len)),
            .reserved_le = @splat(0),
            .child_ino_le = intToLe(u64, self.child_ino),
            .csum_le = @splat(0),
        };
        @memcpy(out[0..@sizeOf(DentryHeaderWire)], std.mem.asBytes(&h));
        @memcpy(out[@sizeOf(DentryHeaderWire)..total], self.name);
        checksum.stamp(out[0..total], @offsetOf(DentryHeaderWire, "csum_le"));
        return out[0..total];
    }

    pub fn decode(bytes: []const u8) DecodeError!DentryRecord {
        if (bytes.len < @sizeOf(DentryHeaderWire)) return error.Truncated;
        if (!checksum.verify(bytes, @offsetOf(DentryHeaderWire, "csum_le"))) return error.ChecksumMismatch;
        var h: DentryHeaderWire = undefined;
        @memcpy(std.mem.asBytes(&h), bytes[0..@sizeOf(DentryHeaderWire)]);
        if (h.version != RECORD_VERSION) return error.UnsupportedVersion;
        if (leToInt(u32, h.reserved_le) != 0) return error.InvalidEnum;
        const name_len: usize = leToInt(u16, h.name_len_le);
        if (name_len == 0 or name_len > MAX_NAME_LEN) return error.NameTooLong;
        const expected = @sizeOf(DentryHeaderWire) + name_len;
        if (bytes.len < expected) return error.Truncated;
        if (bytes.len > expected) return error.TrailingBytes;
        return .{
            .child_ino = leToInt(u64, h.child_ino_le),
            .file_type = h.file_type,
            .name = bytes[@sizeOf(DentryHeaderWire)..expected],
        };
    }
};

pub const BINDING_FLAG_DIRTY_OVERLAY: u32 = 1 << 0;
pub const BINDING_FLAG_RENAME_PENDING: u32 = 1 << 1;
pub const BINDING_FLAG_COW_SHARED: u32 = 1 << 2;
pub const BINDING_FLAG_ESCAPED_NAME: u32 = 1 << 3;
/// POSIX metadata (`mode`/`uid`/`gid`) updated in TiKV and awaiting S3 `x-amz-meta-dgfs-*` sync.
pub const BINDING_FLAG_DIRTY_META: u32 = 1 << 4;
/// Backing native file/object vanished externally under `OrphanPolicy.tombstone`:
/// TiKV inode & unlimited `key:value` metadata stay intact (`_orphaned:true`),
/// data open/read fails loud with `ESTALE`, and restoring the native file auto-heals it.
pub const BINDING_FLAG_ORPHANED: u32 = 1 << 5;

/// True iff `rel_path` cannot safely be used verbatim as an S3 object key:
/// exceeds 960 bytes (near S3's 1024-byte key limit), contains an ASCII control
/// byte (`< 0x20` or `0x7F`, e.g. `\n` in LTP `dup06`/`dup203`/`dup205`) or `\`,
/// or is non-UTF-8. Escaped keys live under `.dgfs-long/<ino>` with
/// `BINDING_FLAG_ESCAPED_NAME` while keeping the exact POSIX name in TiKV.
pub fn s3KeyNeedsEscape(rel_path: []const u8) bool {
    if (rel_path.len > 960) return true;
    for (rel_path) |c| {
        if (c < 0x20 or c == 0x7F or c == '\\') return true;
    }
    return !std.unicode.utf8ValidateSlice(rel_path);
}

pub const BindingHeaderWire = extern struct {
    version: u8,
    reserved0: u8,
    phys_len_le: [2]u8,
    desired_len_le: [2]u8,
    etag_len_le: [2]u8,
    backend_id_le: [4]u8,
    flags_le: [4]u8,
    backend_size_le: [8]u8,
    backend_mtime_ns_le: [8]u8,
    materialization_gen_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(BindingHeaderWire) == 48);
    std.debug.assert(@offsetOf(BindingHeaderWire, "csum_le") == 40);
}

pub const BackendBinding = struct {
    backend_id: u32,
    flags: u32 = 0,
    backend_size: u64 = 0,
    backend_mtime_ns: i64 = 0,
    materialization_gen: u64 = 0,
    physical_key: []const u8,
    desired_path: []const u8 = "",
    etag: []const u8 = "",

    pub fn encode(self: BackendBinding, out: []u8) DecodeError![]const u8 {
        if (self.physical_key.len > MAX_PATH_LEN or self.desired_path.len > MAX_PATH_LEN or self.etag.len > MAX_ETAG_LEN) {
            return error.NameTooLong;
        }
        const total = @sizeOf(BindingHeaderWire) + self.physical_key.len + self.desired_path.len + self.etag.len;
        if (out.len < total) return error.BufferTooSmall;
        var h: BindingHeaderWire = .{
            .version = RECORD_VERSION,
            .reserved0 = 0,
            .phys_len_le = intToLe(u16, @intCast(self.physical_key.len)),
            .desired_len_le = intToLe(u16, @intCast(self.desired_path.len)),
            .etag_len_le = intToLe(u16, @intCast(self.etag.len)),
            .backend_id_le = intToLe(u32, self.backend_id),
            .flags_le = intToLe(u32, self.flags),
            .backend_size_le = intToLe(u64, self.backend_size),
            .backend_mtime_ns_le = intToLe(i64, self.backend_mtime_ns),
            .materialization_gen_le = intToLe(u64, self.materialization_gen),
            .csum_le = @splat(0),
        };
        var pos: usize = 0;
        @memcpy(out[pos..][0..@sizeOf(BindingHeaderWire)], std.mem.asBytes(&h));
        pos += @sizeOf(BindingHeaderWire);
        @memcpy(out[pos..][0..self.physical_key.len], self.physical_key);
        pos += self.physical_key.len;
        @memcpy(out[pos..][0..self.desired_path.len], self.desired_path);
        pos += self.desired_path.len;
        @memcpy(out[pos..][0..self.etag.len], self.etag);
        pos += self.etag.len;
        checksum.stamp(out[0..total], @offsetOf(BindingHeaderWire, "csum_le"));
        return out[0..total];
    }

    pub fn decode(bytes: []const u8) DecodeError!BackendBinding {
        if (bytes.len < @sizeOf(BindingHeaderWire)) return error.Truncated;
        if (!checksum.verify(bytes, @offsetOf(BindingHeaderWire, "csum_le"))) return error.ChecksumMismatch;
        var h: BindingHeaderWire = undefined;
        @memcpy(std.mem.asBytes(&h), bytes[0..@sizeOf(BindingHeaderWire)]);
        if (h.version != RECORD_VERSION) return error.UnsupportedVersion;
        if (h.reserved0 != 0) return error.InvalidEnum;
        const phys_len: usize = leToInt(u16, h.phys_len_le);
        const desired_len: usize = leToInt(u16, h.desired_len_le);
        const etag_len: usize = leToInt(u16, h.etag_len_le);
        if (phys_len > MAX_PATH_LEN or desired_len > MAX_PATH_LEN or etag_len > MAX_ETAG_LEN) return error.NameTooLong;
        const expected = @sizeOf(BindingHeaderWire) + phys_len + desired_len + etag_len;
        if (bytes.len < expected) return error.Truncated;
        if (bytes.len > expected) return error.TrailingBytes;
        var pos: usize = @sizeOf(BindingHeaderWire);
        const phys = bytes[pos..][0..phys_len];
        pos += phys_len;
        const desired = bytes[pos..][0..desired_len];
        pos += desired_len;
        const etag = bytes[pos..][0..etag_len];
        return .{
            .backend_id = leToInt(u32, h.backend_id_le),
            .flags = leToInt(u32, h.flags_le),
            .backend_size = leToInt(u64, h.backend_size_le),
            .backend_mtime_ns = leToInt(i64, h.backend_mtime_ns_le),
            .materialization_gen = leToInt(u64, h.materialization_gen_le),
            .physical_key = phys,
            .desired_path = desired,
            .etag = etag,
        };
    }
};

pub const LeaseState = enum(u8) { unleased = 0, leased = 1 };

pub const SlotLeaseWire = extern struct {
    version: u8,
    state: u8,
    reserved0: u16,
    reserved1: u32,
    holder_member_id_le: [8]u8,
    generation_le: [8]u8,
    expiry_ts_ns_le: [8]u8,
    cursor_floor_le: [8]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(SlotLeaseWire) == 48);
    std.debug.assert(@offsetOf(SlotLeaseWire, "csum_le") == 40);
}

pub const SlotLeaseRecord = struct {
    state: LeaseState,
    holder_member_id: u64 = 0,
    generation: u64 = 1,
    expiry_ts_ns: u64 = 0,
    cursor_floor: u64 = 2,

    pub const wire_len = @sizeOf(SlotLeaseWire);

    pub fn encode(self: SlotLeaseRecord, out: *[wire_len]u8) void {
        var w: SlotLeaseWire = .{
            .version = RECORD_VERSION,
            .state = @backingInt(self.state),
            .reserved0 = 0,
            .reserved1 = 0,
            .holder_member_id_le = intToLe(u64, self.holder_member_id),
            .generation_le = intToLe(u64, self.generation),
            .expiry_ts_ns_le = intToLe(u64, self.expiry_ts_ns),
            .cursor_floor_le = intToLe(u64, self.cursor_floor),
            .csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(SlotLeaseWire, "csum_le"));
    }

    pub fn decode(bytes: []const u8) DecodeError!SlotLeaseRecord {
        if (bytes.len < wire_len) return error.Truncated;
        if (bytes.len > wire_len) return error.TrailingBytes;
        if (!checksum.verify(bytes, @offsetOf(SlotLeaseWire, "csum_le"))) return error.ChecksumMismatch;
        var w: SlotLeaseWire = undefined;
        @memcpy(std.mem.asBytes(&w), bytes);
        if (w.version != RECORD_VERSION) return error.UnsupportedVersion;
        if (w.reserved0 != 0 or w.reserved1 != 0) return error.InvalidEnum;
        const st: LeaseState = switch (w.state) {
            0 => .unleased,
            1 => .leased,
            else => return error.InvalidEnum,
        };
        return .{
            .state = st,
            .holder_member_id = leToInt(u64, w.holder_member_id_le),
            .generation = leToInt(u64, w.generation_le),
            .expiry_ts_ns = leToInt(u64, w.expiry_ts_ns_le),
            .cursor_floor = leToInt(u64, w.cursor_floor_le),
        };
    }
};

/// Canonical value stored under `ControlTag.meta_key_idx` / `meta_kv_idx`:
/// carries exact `(key, value)` strings for collision-proof verification and
/// fast single-scan wildcard / numeric comparisons without fetching inodes.
pub const MetaIndexRecord = struct {
    key: []const u8,
    value: []const u8,

    pub const WireHeader = extern struct {
        version: u8,
        reserved0: u8,
        key_len_le: [2]u8,
        val_len_le: [4]u8,
        csum_le: [8]u8,
    };

    comptime {
        std.debug.assert(@sizeOf(WireHeader) == 16);
        std.debug.assert(@offsetOf(WireHeader, "csum_le") == 8);
    }

    pub fn encodeAlloc(self: MetaIndexRecord, gpa: std.mem.Allocator) (std.mem.Allocator.Error || DecodeError)![]u8 {
        if (self.key.len == 0 or self.key.len > MAX_META_KEY_LEN or self.value.len > MAX_META_VAL_LEN) {
            return error.NameTooLong;
        }
        const total = @sizeOf(WireHeader) + self.key.len + self.value.len;
        const buf = try gpa.alloc(u8, total);
        const hdr: WireHeader = .{
            .version = RECORD_VERSION,
            .reserved0 = 0,
            .key_len_le = intToLe(u16, @intCast(self.key.len)),
            .val_len_le = intToLe(u32, @intCast(self.value.len)),
            .csum_le = @splat(0),
        };
        @memcpy(buf[0..@sizeOf(WireHeader)], std.mem.asBytes(&hdr));
        @memcpy(buf[@sizeOf(WireHeader)..][0..self.key.len], self.key);
        @memcpy(buf[@sizeOf(WireHeader) + self.key.len ..][0..self.value.len], self.value);
        checksum.stamp(buf, @offsetOf(WireHeader, "csum_le"));
        return buf;
    }

    pub fn decode(bytes: []const u8) DecodeError!MetaIndexRecord {
        if (bytes.len < @sizeOf(WireHeader)) return error.Truncated;
        if (!checksum.verify(bytes, @offsetOf(WireHeader, "csum_le"))) return error.ChecksumMismatch;
        var hdr: WireHeader = undefined;
        @memcpy(std.mem.asBytes(&hdr), bytes[0..@sizeOf(WireHeader)]);
        if (hdr.version != RECORD_VERSION) return error.UnsupportedVersion;
        if (hdr.reserved0 != 0) return error.InvalidEnum;
        const klen: usize = leToInt(u16, hdr.key_len_le);
        const vlen: usize = leToInt(u32, hdr.val_len_le);
        if (klen == 0 or klen > MAX_META_KEY_LEN or vlen > MAX_META_VAL_LEN) return error.NameTooLong;
        if (@sizeOf(WireHeader) + klen + vlen != bytes.len) return error.TrailingBytes;
        return .{
            .key = bytes[@sizeOf(WireHeader)..][0..klen],
            .value = bytes[@sizeOf(WireHeader) + klen ..][0..vlen],
        };
    }
};

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

fn leToInt(comptime T: type, bytes: [@sizeOf(T)]u8) T {
    return std.mem.readInt(T, &bytes, .little);
}

const testing = std.testing;

test "slot routing bijects non-root inodes and colocates parent, dentries, and affinity children in one slot prefix" {
    try testing.expectEqual(@as(u16, 0), slotOf(ROOT_INO));
    try testing.expectEqual(@as(u64, 1), localOf(ROOT_INO));
    for ([_]u16{ 0, 1, 42, 4095, 65535 }) |slot| {
        for ([_]u64{ 2, 3, 1000, 999_999 }) |local| {
            const ino = mintIno(slot, local);
            try testing.expectEqual(slot, slotOf(ino));
            try testing.expectEqual(local, localOf(ino));
        }
    }
    const ns: u32 = 7;
    const parent = mintIno(17, 2);
    const child = mintIno(17, 3);
    const pfx = slotPrefix(ns, 17);
    const pk = inodeKey(ns, parent);
    const ck = inodeKey(ns, child);
    const nk = checksum.keyFromSeed(12345);
    const dk = dentryKey(ns, parent, dentryHash54(&nk, "data.parquet"), 0);
    const bk = bindingKey(ns, child);
    try testing.expect(std.mem.startsWith(u8, &pk, &pfx));
    try testing.expect(std.mem.startsWith(u8, &ck, &pfx));
    try testing.expect(std.mem.startsWith(u8, &dk, &pfx));
    try testing.expect(std.mem.startsWith(u8, &bk, &pfx));
}

test "inode, dentry, backend binding, and slot lease codecs round-trip and catch corruption" {
    const ino_rec: InodeRecord = .{
        .dir_depth = 2,
        .mode = 0o100644,
        .uid = 1000,
        .gid = 1000,
        .nlink = 2,
        .flags = INODE_FLAG_IMMUTABLE | INODE_FLAG_PROJINHERIT,
        .projid = 99,
        .backend_id = 3,
        .size = 1 << 30,
        .alloc_bytes = 1 << 30,
        .atime_ns = 1_700_000_000_000_000_000,
        .mtime_ns = 1_700_000_001_000_000_000,
        .ctime_ns = 1_700_000_002_000_000_000,
        .btime_ns = 1_700_000_000_000_000_000,
        .dir_epoch = 5,
        .size_epoch = 8,
        .generation = 42,
    };
    var ibuf: [InodeRecord.wire_len]u8 = undefined;
    ino_rec.encode(&ibuf);
    try testing.expectEqual(ino_rec, try InodeRecord.decode(&ibuf));
    ibuf[10] ^= 0x01;
    try testing.expectError(error.ChecksumMismatch, InodeRecord.decode(&ibuf));

    var dbuf: [DentryRecord.max_wire_len]u8 = undefined;
    const drec: DentryRecord = .{ .child_ino = mintIno(9, 12), .file_type = 8, .name = "checkpoint.safetensors" };
    const enc_d = try drec.encode(&dbuf);
    const dec_d = try DentryRecord.decode(enc_d);
    try testing.expectEqual(drec.child_ino, dec_d.child_ino);
    try testing.expectEqual(drec.file_type, dec_d.file_type);
    try testing.expectEqualStrings(drec.name, dec_d.name);

    var bbuf: [512]u8 = undefined;
    const brec: BackendBinding = .{
        .backend_id = 4,
        .flags = BINDING_FLAG_DIRTY_OVERLAY | BINDING_FLAG_RENAME_PENDING,
        .backend_size = 4096,
        .backend_mtime_ns = 123456,
        .materialization_gen = 7,
        .physical_key = "bucket/old/a.bin",
        .desired_path = "bucket/new/b.bin",
        .etag = "\"abc123\"",
    };
    const enc_b = try brec.encode(&bbuf);
    const dec_b = try BackendBinding.decode(enc_b);
    try testing.expectEqual(brec.backend_id, dec_b.backend_id);
    try testing.expectEqual(brec.flags, dec_b.flags);
    try testing.expectEqualStrings(brec.physical_key, dec_b.physical_key);
    try testing.expectEqualStrings(brec.desired_path, dec_b.desired_path);
    try testing.expectEqualStrings(brec.etag, dec_b.etag);

    var lbuf: [SlotLeaseRecord.wire_len]u8 = undefined;
    const lrec: SlotLeaseRecord = .{ .state = .leased, .holder_member_id = 77, .generation = 3, .expiry_ts_ns = 99999, .cursor_floor = 42 };
    lrec.encode(&lbuf);
    try testing.expectEqual(lrec, try SlotLeaseRecord.decode(&lbuf));

    const mrec: MetaIndexRecord = .{ .key = "project", .value = "apollo-v2" };
    const mbuf = try mrec.encodeAlloc(testing.allocator);
    defer testing.allocator.free(mbuf);
    const mdec = try MetaIndexRecord.decode(mbuf);
    try testing.expectEqualStrings("project", mdec.key);
    try testing.expectEqualStrings("apollo-v2", mdec.value);
    mbuf[17] ^= 0x01;
    try testing.expectError(error.ChecksumMismatch, MetaIndexRecord.decode(mbuf));
}

fn keyspaceDecodersFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    _ = InodeRecord.decode(input) catch {};
    _ = DentryRecord.decode(input) catch {};
    _ = BackendBinding.decode(input) catch {};
    _ = SlotLeaseRecord.decode(input) catch {};
    _ = MetaIndexRecord.decode(input) catch {};
}

test "fuzz: keyspace record decoders are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, keyspaceDecodersFuzz, .{ .corpus = &.{ fuzzkit.slice(&.{ 1, 0, 0 }), fuzzkit.slice("arbitrary-payload") } });
}
