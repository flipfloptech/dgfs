//! Linux POSIX.1e ACL Xattr Wire Codec & Mode/Inheritance Logic (`src/fs/acl.zig`;
//! charter §4 `FUSE_POSIX_ACL`).
//!
//! Pure-Zig canonical total decoder for `system.posix_acl_access` and
//! `system.posix_acl_default` (`include/uapi/linux/posix_acl_xattr.h`), paired
//! with exact Linux VFS `posix_acl_equiv_mode`, `posix_acl_chmod`, and
//! `posix_acl_create` semantics plus fuzz coverage (`fuzzkit.fuzz`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

pub const XATTR_ACL_ACCESS = "system.posix_acl_access";
pub const XATTR_ACL_DEFAULT = "system.posix_acl_default";

pub const POSIX_ACL_XATTR_VERSION: u32 = 0x0002;
pub const MAX_ACL_ENTRIES: usize = 512;

pub const ACL_USER_OBJ: u16 = 0x01;
pub const ACL_USER: u16 = 0x02;
pub const ACL_GROUP_OBJ: u16 = 0x04;
pub const ACL_GROUP: u16 = 0x08;
pub const ACL_MASK: u16 = 0x10;
pub const ACL_OTHER: u16 = 0x20;
pub const ACL_UNDEFINED_ID: u32 = 0xFFFF_FFFF;

pub const PosixAclXattrHeader = extern struct {
    version_le: [4]u8,
};

pub const PosixAclXattrEntry = extern struct {
    tag_le: [2]u8,
    perm_le: [2]u8,
    id_le: [4]u8,
};

comptime {
    std.debug.assert(@sizeOf(PosixAclXattrHeader) == 4);
    std.debug.assert(@sizeOf(PosixAclXattrEntry) == 8);
}

pub const EquivResult = struct {
    /// Low 9 POSIX permission bits `(u << 6) | (g << 3) | o`.
    mode_bits: u32,
    /// `true` iff ACL contains only `{USER_OBJ, GROUP_OBJ, OTHER}` (no extended ACEs / MASK).
    is_equiv: bool,
};

pub const InheritResult = struct {
    mode: u32,
    /// Owned extended `system.posix_acl_access` xattr bytes, or `null` if minimal.
    access_xattr: ?[]u8,

    pub fn deinit(self: InheritResult, gpa: Allocator) void {
        if (self.access_xattr) |x| gpa.free(x);
    }
};

/// Validate a raw Linux `posix_acl_xattr` buffer and compute its equivalent
/// 9-bit POSIX mode (`fs/posix_acl.c:posix_acl_valid` + `posix_acl_equiv_mode`).
pub fn parseAndEquiv(raw: []const u8) errors.Error!EquivResult {
    if (raw.len < @sizeOf(PosixAclXattrHeader)) return error.InvalidArgument;
    const body = raw[@sizeOf(PosixAclXattrHeader)..];
    if ((body.len % @sizeOf(PosixAclXattrEntry)) != 0) return error.InvalidArgument;
    const ver = std.mem.readInt(u32, raw[0..4], .little);
    if (ver != POSIX_ACL_XATTR_VERSION) return error.InvalidArgument;

    const count = body.len / @sizeOf(PosixAclXattrEntry);
    if (count < 3 or count > MAX_ACL_ENTRIES) return error.InvalidArgument;

    var user_obj: ?u16 = null;
    var group_obj: ?u16 = null;
    var mask: ?u16 = null;
    var other: ?u16 = null;
    var has_named = false;

    var i: usize = 0;
    while (i < count) : (i += 1) {
        const off = i * @sizeOf(PosixAclXattrEntry);
        const tag = std.mem.readInt(u16, body[off..][0..2], .little);
        const perm = std.mem.readInt(u16, body[off + 2 ..][0..2], .little);
        const id = std.mem.readInt(u32, body[off + 4 ..][0..4], .little);
        if (perm > 7) return error.InvalidArgument;
        switch (tag) {
            ACL_USER_OBJ => {
                if (user_obj != null) return error.InvalidArgument;
                user_obj = perm;
            },
            ACL_GROUP_OBJ => {
                if (group_obj != null) return error.InvalidArgument;
                group_obj = perm;
            },
            ACL_MASK => {
                if (mask != null) return error.InvalidArgument;
                mask = perm;
            },
            ACL_OTHER => {
                if (other != null) return error.InvalidArgument;
                other = perm;
            },
            ACL_USER, ACL_GROUP => {
                if (id == ACL_UNDEFINED_ID) return error.InvalidArgument;
                has_named = true;
            },
            else => return error.InvalidArgument,
        }
    }

    const u = user_obj orelse return error.InvalidArgument;
    const g_obj = group_obj orelse return error.InvalidArgument;
    const o = other orelse return error.InvalidArgument;
    if (has_named and mask == null) return error.InvalidArgument;

    const g: u16 = mask orelse g_obj;
    const mode_bits: u32 = (@as(u32, u) << 6) | (@as(u32, g) << 3) | @as(u32, o);
    return .{
        .mode_bits = mode_bits,
        .is_equiv = (!has_named and mask == null),
    };
}

/// Update an existing `system.posix_acl_access` buffer in place for `chmod(mode)`
/// (`fs/posix_acl.c:__posix_acl_chmod_masq`).
pub fn applyChmod(buf: []u8, mode: u32) errors.Error!void {
    _ = try parseAndEquiv(buf);
    const body = buf[@sizeOf(PosixAclXattrHeader)..];
    const count = body.len / @sizeOf(PosixAclXattrEntry);

    var mask_idx: ?usize = null;
    var group_idx: ?usize = null;
    var i: usize = 0;
    while (i < count) : (i += 1) {
        const off = i * @sizeOf(PosixAclXattrEntry);
        const tag = std.mem.readInt(u16, body[off..][0..2], .little);
        switch (tag) {
            ACL_USER_OBJ => std.mem.writeInt(u16, body[off + 2 ..][0..2], @intCast((mode >> 6) & 7), .little),
            ACL_MASK => mask_idx = off,
            ACL_GROUP_OBJ => group_idx = off,
            ACL_OTHER => std.mem.writeInt(u16, body[off + 2 ..][0..2], @intCast(mode & 7), .little),
            else => {},
        }
    }
    const g_off = mask_idx orelse group_idx orelse return error.InvalidArgument;
    std.mem.writeInt(u16, body[g_off + 2 ..][0..2], @intCast((mode >> 3) & 7), .little);
}

/// Compute child inode `mode` and optional extended `system.posix_acl_access`
/// from parent's `system.posix_acl_default` and raw create `mode` (ignoring
/// `umask`, per POSIX.1e / `fs/posix_acl.c:__posix_acl_create`).
pub fn inheritCreate(gpa: Allocator, default_raw: []const u8, mode: u32) errors.Error!InheritResult {
    _ = try parseAndEquiv(default_raw);
    const copy = gpa.dupe(u8, default_raw) catch return error.OutOfMemory;
    errdefer gpa.free(copy);

    const body = copy[@sizeOf(PosixAclXattrHeader)..];
    const count = body.len / @sizeOf(PosixAclXattrEntry);
    var mask_off: ?usize = null;
    var group_off: ?usize = null;

    var i: usize = 0;
    while (i < count) : (i += 1) {
        const off = i * @sizeOf(PosixAclXattrEntry);
        const tag = std.mem.readInt(u16, body[off..][0..2], .little);
        const perm = std.mem.readInt(u16, body[off + 2 ..][0..2], .little);
        switch (tag) {
            ACL_USER_OBJ => std.mem.writeInt(u16, body[off + 2 ..][0..2], perm & @as(u16, @intCast((mode >> 6) & 7)), .little),
            ACL_MASK => mask_off = off,
            ACL_GROUP_OBJ => group_off = off,
            ACL_OTHER => std.mem.writeInt(u16, body[off + 2 ..][0..2], perm & @as(u16, @intCast(mode & 7)), .little),
            else => {},
        }
    }
    const g_off = mask_off orelse group_off orelse return error.InvalidArgument;
    const g_perm = std.mem.readInt(u16, body[g_off + 2 ..][0..2], .little);
    std.mem.writeInt(u16, body[g_off + 2 ..][0..2], g_perm & @as(u16, @intCast((mode >> 3) & 7)), .little);

    const eq = try parseAndEquiv(copy);
    const new_mode = (mode & ~@as(u32, 0o777)) | eq.mode_bits;
    if (eq.is_equiv) {
        gpa.free(copy);
        return .{ .mode = new_mode, .access_xattr = null };
    }
    return .{ .mode = new_mode, .access_xattr = copy };
}

// ---------------------------------------------------------------------------
// Tests & Fuzz Target
// ---------------------------------------------------------------------------

const testing = std.testing;

fn fuzzAclOne(_: void, smith: *testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    const raw = buf[0..len];
    const eq = parseAndEquiv(raw) catch return;
    try testing.expect(eq.mode_bits <= 0o777);

    const dup = try gpa.dupe(u8, raw);
    defer gpa.free(dup);
    try applyChmod(dup, 0o640);
    const eq2 = try parseAndEquiv(dup);
    try testing.expectEqual(@as(u32, 0o640), eq2.mode_bits);

    const inh = try inheritCreate(gpa, raw, 0o100666);
    defer inh.deinit(gpa);
    try testing.expectEqual(@as(u32, 0o100000), inh.mode & ~@as(u32, 0o777));
}

test "acl: parseAndEquiv, applyChmod, inheritCreate, and fuzz target" {
    try fuzzkit.fuzz({}, fuzzAclOne, .{ .corpus = &.{
        &[_]u8{
            2,    0,    0,    0,
            1,    0,    7,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
            4,    0,    5,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
            0x20, 0,    4,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
        },
        &[_]u8{
            2,    0,    0,    0,
            1,    0,    6,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
            2,    0,    5,    0,
            0xE8, 0x03, 0,    0,
            4,    0,    4,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
            0x10, 0,    7,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
            0x20, 0,    0,    0,
            0xFF, 0xFF, 0xFF, 0xFF,
        },
    } });
}
