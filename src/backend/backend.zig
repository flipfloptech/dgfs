//! Unified Native Storage Backend interface & canonical `BackendConfig` wire
//! codec (charter §7.1–§7.2; decision 0003).
//!
//! Every storage backend — whether a locally mounted filesystem (Local Disk,
//! kernel-mounted NFS, kernel-mounted SMB/CIFS via `mounted.zig`), Object/S3
//! (RustFS/MinIO/AWS via `s3.zig`), or direct wire NFS/SMB — implements ONE
//! clean `Backend` vtable.
//!
//! `BackendConfig` records are persisted in TiKV at `keyspace.backendRegistryKey`
//! wrapped inside an Ed25519 `rbac.SignedControlEnvelope(PERM_BACKEND_ADMIN)`.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const checksum = @import("../core/checksum.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

pub const BackendKind = enum(u8) {
    /// Any locally mounted Linux filesystem path (ext4/XFS/ZFS/NVMe,
    /// kernel-mounted NFSv3/v4.x, kernel-mounted SMB/CIFS, tmpfs, virtiofs).
    mounted = 1,
    /// S3-compatible object storage (RustFS, MinIO, Garage, AWS S3).
    s3 = 2,

    pub fn fromByte(b: u8) ?BackendKind {
        return switch (b) {
            1 => .mounted,
            2 => .s3,
            else => null,
        };
    }

    pub fn parseName(s: []const u8) ?BackendKind {
        if (std.ascii.eqlIgnoreCase(s, "mounted") or
            std.ascii.eqlIgnoreCase(s, "local") or
            std.ascii.eqlIgnoreCase(s, "nfs") or
            std.ascii.eqlIgnoreCase(s, "nfs-mount") or
            std.ascii.eqlIgnoreCase(s, "smb") or
            std.ascii.eqlIgnoreCase(s, "cifs")) return .mounted;
        if (std.ascii.eqlIgnoreCase(s, "s3") or std.ascii.eqlIgnoreCase(s, "object") or std.ascii.eqlIgnoreCase(s, "rustfs")) return .s3;
        return null;
    }
};

pub const ConflictPolicy = enum(u8) {
    gfs_wins = 0,
    external_wins = 1,
    quarantine = 2,

    pub fn fromByte(b: u8) ?ConflictPolicy {
        return switch (b) {
            0 => .gfs_wins,
            1 => .external_wins,
            2 => .quarantine,
            else => null,
        };
    }

    pub fn parseName(s: []const u8) ?ConflictPolicy {
        if (std.ascii.eqlIgnoreCase(s, "gfs-wins")) return .gfs_wins;
        if (std.ascii.eqlIgnoreCase(s, "external-wins")) return .external_wins;
        if (std.ascii.eqlIgnoreCase(s, "quarantine")) return .quarantine;
        return null;
    }
};

/// Action taken when a clean native file/directory disappears directly from
/// a backing filesystem (Local, NFS, SMB, or S3) outside `dgfs`:
///   - `prune` (0, default): atomically remove vanished clean files & empty
///     vanished dirs from TiKV (cleaning dentries, bindings, xattrs, search indices).
///   - `tombstone` (1): keep inode & all `key:value` metadata intact, flag
///     `BINDING_FLAG_ORPHANED` + `_orphaned:true` (searchable, `ESTALE` on read),
///     and auto-heal if the backing file reappears.
///   - `keep` (2): never auto-mutate TiKV; log & count `external_orphaned` alerts
///     until an operator explicitly runs `dgfs fsck --prune-orphans`.
pub const OrphanPolicy = enum(u8) {
    prune = 0,
    tombstone = 1,
    keep = 2,

    pub fn fromByte(b: u8) ?OrphanPolicy {
        return switch (b) {
            0 => .prune,
            1 => .tombstone,
            2 => .keep,
            else => null,
        };
    }

    pub fn parseName(s: []const u8) ?OrphanPolicy {
        if (std.ascii.eqlIgnoreCase(s, "prune")) return .prune;
        if (std.ascii.eqlIgnoreCase(s, "tombstone")) return .tombstone;
        if (std.ascii.eqlIgnoreCase(s, "keep")) return .keep;
        return null;
    }
};

pub const BackendState = enum(u8) {
    active = 0,
    draining = 1,
    offline = 2,

    pub fn fromByte(b: u8) ?BackendState {
        return switch (b) {
            0 => .active,
            1 => .draining,
            2 => .offline,
            else => null,
        };
    }
};

pub const FsMountClass = enum(u8) {
    local_block,
    nfs,
    smb_cifs,
    tmpfs,
    object_s3,
    other,
};

pub const BackendCaps = struct {
    kind: BackendKind,
    mount_class: FsMountClass,
    supports_random_write: bool,
    supports_punch_hole: bool,
    supports_local_inotify: bool,
    is_remote: bool,
    /// True when the backing filesystem natively enforces POSIX uid/gid/mode
    /// (local disk, NFS, SMB). False for object/S3 stores where POSIX metadata
    /// is persisted in object metadata headers (`x-amz-meta-dgfs-*`) and untagged
    /// objects default fail-closed to `root:root` (`0600` files / `0700` dirs).
    has_native_posix_perms: bool = true,
};

pub const PosixMeta = struct {
    mode: u32,
    uid: u32,
    gid: u32,
};

/// Filesystem capacity normalized to 4096-byte blocks (`statfs(2)` / `FUSE_STATFS`).
pub const NativeStatfs = struct {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32 = .{ 0, 0 },
};

pub const NativeStat = struct {
    size: u64 = 0,
    mtime_ns: i64 = 0,
    ctime_ns: i64 = 0,
    mode: u32 = 0o100600,
    uid: u32 = 0,
    gid: u32 = 0,
    is_dir: bool = false,
    /// True when `mode`/`uid`/`gid` came from explicit backing POSIX attributes or
    /// stored S3 `x-amz-meta-*` headers (false only when synthesized from default).
    has_explicit_meta: bool = false,
    /// Native version tag (S3 ETag or formatted `(ino, mtime_ns, size)`).
    etag_buf: [64]u8 = @splat(0),
    etag_len: u8 = 0,

    pub fn etag(self: *const NativeStat) []const u8 {
        return self.etag_buf[0..self.etag_len];
    }
};

pub const NativeDirEntry = struct {
    name: []u8,
    is_dir: bool,
    size: u64 = 0,

    pub fn deinit(self: NativeDirEntry, gpa: Allocator) void {
        gpa.free(self.name);
    }
};

pub const ListDirResult = struct {
    entries: std.ArrayList(NativeDirEntry) = .empty,

    pub fn deinit(self: *ListDirResult, gpa: Allocator) void {
        for (self.entries.items) |e| e.deinit(gpa);
        self.entries.deinit(gpa);
    }
};

/// Unified async/Io backend vtable. Every native backend implements this ONE contract.
pub const Backend = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        capabilities: *const fn (ptr: *anyopaque) BackendCaps,
        readRange: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, dst: []u8) errors.Error!usize,
        writeRange: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, src: []const u8) errors.Error!usize,
        statNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!NativeStat,
        createNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, mode: u32) errors.Error!void,
        mkdirNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, mode: u32) errors.Error!void,
        unlinkNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!void,
        rmdirNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!void,
        renameNative: *const fn (ptr: *anyopaque, io: Io, old_rel: []const u8, new_rel: []const u8) errors.Error!void,
        /// Optional atomic RENAME_EXCHANGE on backends that support it (falls back to 3-way tmp rename).
        exchangeNative: ?*const fn (ptr: *anyopaque, io: Io, a_rel: []const u8, b_rel: []const u8) errors.Error!void = null,
        truncateNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, size: u64) errors.Error!void,
        fsyncNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8) errors.Error!void,
        punchHoleNative: *const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, offset: u64, len: u64) errors.Error!void,
        /// Optional native `fallocate(2)` (preallocation / ZERO_RANGE / PUNCH_HOLE with real ENOSPC enforcement).
        fallocateNative: ?*const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, mode: u32, offset: u64, len: u64) errors.Error!void = null,
        listDir: *const fn (ptr: *anyopaque, io: Io, gpa: Allocator, rel_dir: []const u8) errors.Error!ListDirResult,
        /// Optional direct native fd open for lock-free pread/pwrite fast paths (MountedBackend).
        openNativeFd: ?*const fn (ptr: *anyopaque, rel_path: []const u8, writable: bool) errors.Error!linux.fd_t = null,
        /// Optional POSIX metadata sync (`fchmodat`/`fchownat` on mounted FS, `CopyObject` metadata replace on S3).
        setMetaNative: ?*const fn (ptr: *anyopaque, io: Io, rel_path: []const u8, meta: PosixMeta) errors.Error!void = null,
        /// Optional backing filesystem capacity probe (`fstatfs(2)` on MountedBackend).
        statfsNative: ?*const fn (ptr: *anyopaque, io: Io) errors.Error!NativeStatfs = null,
        deinit: *const fn (ptr: *anyopaque) void,
    };

    pub fn capabilities(self: Backend) BackendCaps {
        return self.vtable.capabilities(self.ptr);
    }
    pub fn readRange(self: Backend, io: Io, rel_path: []const u8, offset: u64, dst: []u8) errors.Error!usize {
        return self.vtable.readRange(self.ptr, io, rel_path, offset, dst);
    }
    pub fn writeRange(self: Backend, io: Io, rel_path: []const u8, offset: u64, src: []const u8) errors.Error!usize {
        return self.vtable.writeRange(self.ptr, io, rel_path, offset, src);
    }
    pub fn statNative(self: Backend, io: Io, rel_path: []const u8) errors.Error!NativeStat {
        return self.vtable.statNative(self.ptr, io, rel_path);
    }
    pub fn createNative(self: Backend, io: Io, rel_path: []const u8, mode: u32) errors.Error!void {
        return self.vtable.createNative(self.ptr, io, rel_path, mode);
    }
    pub fn mkdirNative(self: Backend, io: Io, rel_path: []const u8, mode: u32) errors.Error!void {
        return self.vtable.mkdirNative(self.ptr, io, rel_path, mode);
    }
    pub fn unlinkNative(self: Backend, io: Io, rel_path: []const u8) errors.Error!void {
        return self.vtable.unlinkNative(self.ptr, io, rel_path);
    }
    pub fn rmdirNative(self: Backend, io: Io, rel_path: []const u8) errors.Error!void {
        return self.vtable.rmdirNative(self.ptr, io, rel_path);
    }
    pub fn renameNative(self: Backend, io: Io, old_rel: []const u8, new_rel: []const u8) errors.Error!void {
        return self.vtable.renameNative(self.ptr, io, old_rel, new_rel);
    }
    pub fn exchangeNative(self: Backend, io: Io, a_rel: []const u8, b_rel: []const u8) errors.Error!void {
        if (self.vtable.exchangeNative) |f| return f(self.ptr, io, a_rel, b_rel);
        // Generic 3-way tmp swap fallback (S3 or filesystems without RENAME_EXCHANGE).
        var tmp_buf: [64]u8 = undefined;
        const h = checksum.hash64(a_rel) ^ checksum.hash64(b_rel);
        const tmp_rel = std.fmt.bufPrint(&tmp_buf, ".dgfs-obj-xchg-{x:0>16}", .{h}) catch return error.InvalidArgument;
        try self.renameNative(io, a_rel, tmp_rel);
        self.renameNative(io, b_rel, a_rel) catch |e| {
            self.renameNative(io, tmp_rel, a_rel) catch {};
            return e;
        };
        try self.renameNative(io, tmp_rel, b_rel);
    }
    pub fn truncateNative(self: Backend, io: Io, rel_path: []const u8, size: u64) errors.Error!void {
        return self.vtable.truncateNative(self.ptr, io, rel_path, size);
    }
    pub fn fsyncNative(self: Backend, io: Io, rel_path: []const u8) errors.Error!void {
        return self.vtable.fsyncNative(self.ptr, io, rel_path);
    }
    pub fn punchHoleNative(self: Backend, io: Io, rel_path: []const u8, offset: u64, len: u64) errors.Error!void {
        return self.vtable.punchHoleNative(self.ptr, io, rel_path, offset, len);
    }
    pub fn fallocateNative(self: Backend, io: Io, rel_path: []const u8, mode: u32, offset: u64, len: u64) errors.Error!void {
        if (self.vtable.fallocateNative) |f| return f(self.ptr, io, rel_path, mode, offset, len);
        return error.NotSupported;
    }
    pub fn listDir(self: Backend, io: Io, gpa: Allocator, rel_dir: []const u8) errors.Error!ListDirResult {
        return self.vtable.listDir(self.ptr, io, gpa, rel_dir);
    }
    pub fn openNativeFd(self: Backend, rel_path: []const u8, writable: bool) errors.Error!?linux.fd_t {
        if (self.vtable.openNativeFd) |f| return try f(self.ptr, rel_path, writable);
        return null;
    }
    pub fn setMetaNative(self: Backend, io: Io, rel_path: []const u8, meta: PosixMeta) errors.Error!void {
        if (self.vtable.setMetaNative) |f| return f(self.ptr, io, rel_path, meta);
    }
    pub fn statfsNative(self: Backend, io: Io) errors.Error!?NativeStatfs {
        if (self.vtable.statfsNative) |f| return try f(self.ptr, io);
        return null;
    }
    pub fn deinit(self: Backend) void {
        self.vtable.deinit(self.ptr);
    }
};

// ---------------------------------------------------------------------------
// Canonical `BackendConfig` Wire Codec (stored in TiKV inside SignedControlEnvelope)
// ---------------------------------------------------------------------------

pub const CONFIG_VERSION: u8 = 2;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_PREFIX_LEN: usize = 512;
pub const MAX_TARGET_LEN: usize = 1024;
pub const MAX_CRED_REF_LEN: usize = 256;
pub const MAX_MOUNT_SOURCE_LEN: usize = 512;

pub const BackendConfigWire = extern struct {
    version: u8,
    kind: u8,
    conflict_policy: u8,
    state: u8,
    write_exclusive: u8,
    /// `OrphanPolicy` (byte 5; 0 = `.prune` for 100% backward compatibility with v2 records).
    orphan_policy: u8,
    reserved0: [2]u8,
    backend_id_le: [4]u8,
    revalidate_ms_le: [4]u8,
    /// Cryptographic 128-bit backend volume UUID (`.dgfs-backend-id`); zero = unpinned.
    backend_uuid: [16]u8,
    name_len_le: [2]u8,
    prefix_len_le: [2]u8,
    target_len_le: [2]u8,
    cred_len_le: [2]u8,
    source_len_le: [2]u8,
    reserved1: [6]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(BackendConfigWire) == 56);
    std.debug.assert(@offsetOf(BackendConfigWire, "csum_le") == 48);
}

pub const ConfigError = error{
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    ChecksumMismatch,
    InvalidEnum,
    FieldTooLong,
    OutOfMemory,
};

pub const BackendConfig = struct {
    backend_id: u32,
    kind: BackendKind,
    conflict_policy: ConflictPolicy = .gfs_wins,
    orphan_policy: OrphanPolicy = .prune,
    state: BackendState = .active,
    write_exclusive: bool = false,
    revalidate_ms: u32 = 1000,
    /// Cryptographic 128-bit volume UUID stamped into `<root>/.dgfs-backend-id` (all zero = unpinned).
    backend_uuid: [16]u8 = @splat(0),
    name: []const u8,
    /// Namespace prefix mapped to this backend (e.g. "/", "/local", "/nfs", "/s3").
    mount_prefix: []const u8,
    /// Local mount path (for `.mounted`) or endpoint/bucket URI (for `.s3`, `.nfs`, `.smb`).
    target: []const u8,
    /// Optional non-secret credential reference (env var name or local 0600 file path).
    cred_ref: []const u8 = "",
    /// Canonical shared network mount source (e.g. `10.0.0.1:/export1` for NFS/SMB; empty for local disk/S3).
    mount_source: []const u8 = "",

    pub fn encode(self: BackendConfig, gpa: Allocator) ConfigError![]u8 {
        if (self.name.len == 0 or self.name.len > MAX_NAME_LEN) return error.FieldTooLong;
        if (self.mount_prefix.len == 0 or self.mount_prefix.len > MAX_PREFIX_LEN or self.mount_prefix[0] != '/') return error.FieldTooLong;
        if (self.target.len == 0 or self.target.len > MAX_TARGET_LEN) return error.FieldTooLong;
        if (self.cred_ref.len > MAX_CRED_REF_LEN) return error.FieldTooLong;
        if (self.mount_source.len > MAX_MOUNT_SOURCE_LEN) return error.FieldTooLong;

        const total = @sizeOf(BackendConfigWire) + self.name.len + self.mount_prefix.len + self.target.len + self.cred_ref.len + self.mount_source.len;
        const out = try gpa.alloc(u8, total);
        var hdr: BackendConfigWire = .{
            .version = CONFIG_VERSION,
            .kind = @backingInt(self.kind),
            .conflict_policy = @backingInt(self.conflict_policy),
            .state = @backingInt(self.state),
            .write_exclusive = if (self.write_exclusive) 1 else 0,
            .orphan_policy = @backingInt(self.orphan_policy),
            .reserved0 = @splat(0),
            .backend_id_le = intToLe(u32, self.backend_id),
            .revalidate_ms_le = intToLe(u32, self.revalidate_ms),
            .backend_uuid = self.backend_uuid,
            .name_len_le = intToLe(u16, @intCast(self.name.len)),
            .prefix_len_le = intToLe(u16, @intCast(self.mount_prefix.len)),
            .target_len_le = intToLe(u16, @intCast(self.target.len)),
            .cred_len_le = intToLe(u16, @intCast(self.cred_ref.len)),
            .source_len_le = intToLe(u16, @intCast(self.mount_source.len)),
            .reserved1 = @splat(0),
            .csum_le = @splat(0),
        };
        var pos: usize = 0;
        @memcpy(out[pos..][0..@sizeOf(BackendConfigWire)], std.mem.asBytes(&hdr));
        pos += @sizeOf(BackendConfigWire);
        @memcpy(out[pos..][0..self.name.len], self.name);
        pos += self.name.len;
        @memcpy(out[pos..][0..self.mount_prefix.len], self.mount_prefix);
        pos += self.mount_prefix.len;
        @memcpy(out[pos..][0..self.target.len], self.target);
        pos += self.target.len;
        @memcpy(out[pos..][0..self.cred_ref.len], self.cred_ref);
        pos += self.cred_ref.len;
        @memcpy(out[pos..][0..self.mount_source.len], self.mount_source);
        checksum.stamp(out, @offsetOf(BackendConfigWire, "csum_le"));
        return out;
    }

    pub fn decode(bytes: []const u8) ConfigError!BackendConfig {
        if (bytes.len < @sizeOf(BackendConfigWire)) return error.Truncated;
        if (!checksum.verify(bytes, @offsetOf(BackendConfigWire, "csum_le"))) return error.ChecksumMismatch;

        var hdr: BackendConfigWire = undefined;
        @memcpy(std.mem.asBytes(&hdr), bytes[0..@sizeOf(BackendConfigWire)]);
        if (hdr.version != CONFIG_VERSION) return error.UnsupportedVersion;
        if (hdr.reserved0[0] != 0 or hdr.reserved0[1] != 0) return error.InvalidEnum;
        for (hdr.reserved1) |r| if (r != 0) return error.InvalidEnum;
        if (hdr.write_exclusive > 1) return error.InvalidEnum;

        const kind = BackendKind.fromByte(hdr.kind) orelse return error.InvalidEnum;
        const policy = ConflictPolicy.fromByte(hdr.conflict_policy) orelse return error.InvalidEnum;
        const orphan_policy = OrphanPolicy.fromByte(hdr.orphan_policy) orelse return error.InvalidEnum;
        const state = BackendState.fromByte(hdr.state) orelse return error.InvalidEnum;

        const name_len: usize = leToInt(u16, hdr.name_len_le);
        const prefix_len: usize = leToInt(u16, hdr.prefix_len_le);
        const target_len: usize = leToInt(u16, hdr.target_len_le);
        const cred_len: usize = leToInt(u16, hdr.cred_len_le);
        const source_len: usize = leToInt(u16, hdr.source_len_le);

        if (name_len == 0 or name_len > MAX_NAME_LEN) return error.FieldTooLong;
        if (prefix_len == 0 or prefix_len > MAX_PREFIX_LEN) return error.FieldTooLong;
        if (target_len == 0 or target_len > MAX_TARGET_LEN) return error.FieldTooLong;
        if (cred_len > MAX_CRED_REF_LEN) return error.FieldTooLong;
        if (source_len > MAX_MOUNT_SOURCE_LEN) return error.FieldTooLong;

        const expected = @sizeOf(BackendConfigWire) + name_len + prefix_len + target_len + cred_len + source_len;
        if (bytes.len < expected) return error.Truncated;
        if (bytes.len > expected) return error.TrailingBytes;

        var pos: usize = @sizeOf(BackendConfigWire);
        const name = bytes[pos..][0..name_len];
        pos += name_len;
        const prefix = bytes[pos..][0..prefix_len];
        if (prefix[0] != '/') return error.InvalidEnum;
        pos += prefix_len;
        const target = bytes[pos..][0..target_len];
        pos += target_len;
        const cred = bytes[pos..][0..cred_len];
        pos += cred_len;
        const mount_source = bytes[pos..][0..source_len];

        return .{
            .backend_id = leToInt(u32, hdr.backend_id_le),
            .kind = kind,
            .conflict_policy = policy,
            .orphan_policy = orphan_policy,
            .state = state,
            .write_exclusive = hdr.write_exclusive == 1,
            .revalidate_ms = leToInt(u32, hdr.revalidate_ms_le),
            .backend_uuid = hdr.backend_uuid,
            .name = name,
            .mount_prefix = prefix,
            .target = target,
            .cred_ref = cred,
            .mount_source = mount_source,
        };
    }
};

pub const OwnedBackendConfig = struct {
    backend_id: u32,
    kind: BackendKind,
    conflict_policy: ConflictPolicy,
    orphan_policy: OrphanPolicy = .prune,
    state: BackendState,
    write_exclusive: bool,
    revalidate_ms: u32,
    backend_uuid: [16]u8 = @splat(0),
    name: []u8,
    mount_prefix: []u8,
    target: []u8,
    cred_ref: []u8,
    mount_source: []u8,

    pub fn fromView(gpa: Allocator, v: BackendConfig) Allocator.Error!OwnedBackendConfig {
        const name = try gpa.dupe(u8, v.name);
        errdefer gpa.free(name);
        const prefix = try gpa.dupe(u8, v.mount_prefix);
        errdefer gpa.free(prefix);
        const target = try gpa.dupe(u8, v.target);
        errdefer gpa.free(target);
        const cred = try gpa.dupe(u8, v.cred_ref);
        errdefer gpa.free(cred);
        const src = try gpa.dupe(u8, v.mount_source);
        return .{
            .backend_id = v.backend_id,
            .kind = v.kind,
            .conflict_policy = v.conflict_policy,
            .orphan_policy = v.orphan_policy,
            .state = v.state,
            .write_exclusive = v.write_exclusive,
            .revalidate_ms = v.revalidate_ms,
            .backend_uuid = v.backend_uuid,
            .name = name,
            .mount_prefix = prefix,
            .target = target,
            .cred_ref = cred,
            .mount_source = src,
        };
    }

    pub fn view(self: OwnedBackendConfig) BackendConfig {
        return .{
            .backend_id = self.backend_id,
            .kind = self.kind,
            .conflict_policy = self.conflict_policy,
            .orphan_policy = self.orphan_policy,
            .state = self.state,
            .write_exclusive = self.write_exclusive,
            .revalidate_ms = self.revalidate_ms,
            .backend_uuid = self.backend_uuid,
            .name = self.name,
            .mount_prefix = self.mount_prefix,
            .target = self.target,
            .cred_ref = self.cred_ref,
            .mount_source = self.mount_source,
        };
    }

    pub fn deinit(self: OwnedBackendConfig, gpa: Allocator) void {
        gpa.free(self.name);
        gpa.free(self.mount_prefix);
        gpa.free(self.target);
        gpa.free(self.cred_ref);
        gpa.free(self.mount_source);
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

pub const identity = @import("identity.zig");
pub const mounted = @import("mounted.zig");
pub const s3 = @import("s3.zig");

const testing = std.testing;

test "BackendConfig wire codec round-trips and detects tampering" {
    const gpa = testing.allocator;
    const sample_uuid: [16]u8 = .{ 0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00 };
    const cfg: BackendConfig = .{
        .backend_id = 3,
        .kind = .mounted,
        .conflict_policy = .quarantine,
        .orphan_policy = .tombstone,
        .state = .active,
        .write_exclusive = false,
        .revalidate_ms = 500,
        .backend_uuid = sample_uuid,
        .name = "nfs-export1",
        .mount_prefix = "/nfs",
        .target = "/mnt/nfs",
        .cred_ref = "",
        .mount_source = "10.0.0.1:/export1",
    };
    const enc = try cfg.encode(gpa);
    defer gpa.free(enc);
    const dec = try BackendConfig.decode(enc);
    try testing.expectEqual(cfg.backend_id, dec.backend_id);
    try testing.expectEqual(cfg.kind, dec.kind);
    try testing.expectEqual(cfg.conflict_policy, dec.conflict_policy);
    try testing.expectEqual(cfg.orphan_policy, dec.orphan_policy);
    try testing.expectEqualSlices(u8, &sample_uuid, &dec.backend_uuid);
    try testing.expectEqualStrings(cfg.name, dec.name);
    try testing.expectEqualStrings(cfg.mount_prefix, dec.mount_prefix);
    try testing.expectEqualStrings(cfg.target, dec.target);
    try testing.expectEqualStrings(cfg.cred_ref, dec.cred_ref);
    try testing.expectEqualStrings(cfg.mount_source, dec.mount_source);

    enc[5] ^= 0xFF;
    try testing.expectError(error.ChecksumMismatch, BackendConfig.decode(enc));
}

fn backendConfigFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    _ = BackendConfig.decode(buf[0..len]) catch {};
}

test "fuzz: BackendConfig decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, backendConfigFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 2, 1, 0, 0 }), fuzzkit.slice("corrupt-backend-record") },
    });
}

test {
    _ = identity;
    _ = mounted;
    _ = s3;
}
