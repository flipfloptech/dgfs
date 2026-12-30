//! ONE checksum facade for dgfs WAL, TiKV schema, and wire frames
//! (charter §1.7): sqzhash128 (`core/sqzhash.zig`) projected to its low 64
//! bits for 8-byte checksum fields.

const std = @import("std");
const sqzhash = @import("sqzhash.zig").native;

pub const Key = sqzhash.Key;

/// Fixed public format key: ASCII "DGFS    FORMAT01" (16 bytes big-endian).
/// Upper 64 bits are non-zero so no zero-extended namespace `hash_seed` collides.
pub const FORMAT_KEY: u128 = 0x4447_4653_2020_2020_464F_524D_4154_3031;

/// Expanded at comptime once per build.
pub const format_key: Key = .init(FORMAT_KEY);

/// Namespace 64-bit `hash_seed` zero-extended to a 128-bit secret for keyed
/// dentry/xattr hashing (`hash54` / `hash56` collision resistance).
pub fn keyFromSeed(hash_seed: u64) Key {
    return .init(@as(u128, hash_seed));
}

pub inline fn low64(h: u128) u64 {
    return @truncate(h);
}

pub inline fn hash64(bytes: []const u8) u64 {
    return sqzhash.hash64(&format_key, bytes);
}

pub inline fn hash128(bytes: []const u8) u128 {
    return sqzhash.hash(&format_key, bytes);
}

pub inline fn hash64Keyed(key: *const Key, bytes: []const u8) u64 {
    return sqzhash.hash64(key, bytes);
}

pub const Hasher = struct {
    inner: sqzhash.Hasher,

    pub fn init() Hasher {
        return .{ .inner = .initWithKey(&format_key) };
    }

    pub fn initKeyed(key: *const Key) Hasher {
        return .{ .inner = .initWithKey(key) };
    }

    pub fn update(self: *Hasher, bytes: []const u8) void {
        self.inner.update(bytes);
    }

    pub fn final(self: *const Hasher) u128 {
        return self.inner.final();
    }

    pub fn finalLow64(self: *const Hasher) u64 {
        return self.inner.finalLow64();
    }
};

/// Checksum a struct/frame buffer with its 8-byte little-endian checksum field
/// at `field_off` treated as zero.
pub fn hash64FieldZeroed(bytes: []const u8, field_off: usize) u64 {
    std.debug.assert(field_off + 8 <= bytes.len);
    var h: Hasher = .init();
    h.update(bytes[0..field_off]);
    const zeros: [8]u8 = @splat(0);
    h.update(&zeros);
    h.update(bytes[field_off + 8 ..]);
    return h.finalLow64();
}

pub fn stamp(bytes: []u8, field_off: usize) void {
    const sum = hash64FieldZeroed(bytes, field_off);
    std.mem.writeInt(u64, bytes[field_off..][0..8], sum, .little);
}

pub fn verify(bytes: []const u8, field_off: usize) bool {
    const stored = std.mem.readInt(u64, bytes[field_off..][0..8], .little);
    return stored == hash64FieldZeroed(bytes, field_off);
}

const testing = std.testing;

test "comptime format key equals runtime expansion and streaming matches one-shot" {
    const runtime: Key = .init(FORMAT_KEY);
    try testing.expectEqualSlices(@TypeOf(runtime.v[0]), &runtime.v, &format_key.v);

    var buf: [4096]u8 = undefined;
    for (&buf, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

    var h: Hasher = .init();
    h.update(buf[0..137]);
    h.update(buf[137..1025]);
    h.update(buf[1025..]);
    try testing.expectEqual(hash128(&buf), h.final());
    try testing.expectEqual(hash64(&buf), h.finalLow64());
    try testing.expectEqual(low64(hash128(&buf)), hash64(&buf));
}

test "stamp and verify catch any single-bit flip" {
    var page: [4096]u8 = undefined;
    for (&page, 0..) |*b, i| b.* = @truncate(i *% 97 +% 5);
    stamp(&page, 32);
    try testing.expect(verify(&page, 32));
    var i: usize = 0;
    while (i < page.len) : (i += 61) {
        page[i] ^= 0x80;
        try testing.expect(!verify(&page, 32));
        page[i] ^= 0x80;
    }
    try testing.expect(verify(&page, 32));
}

test "keyFromSeed separates name keys from format key and each other" {
    const k1 = keyFromSeed(1);
    const k2 = keyFromSeed(2);
    try testing.expect(hash64Keyed(&k1, "file.parquet") != hash64Keyed(&k2, "file.parquet"));
    try testing.expect(hash64Keyed(&k1, "file.parquet") != hash64("file.parquet"));
}
