//! 100% POSIX Filesystem Engine over `MetaStore` + Federated `Backend` Router
//! + Cryptographic RBAC (charter §4, §5, §7; decision 0003).
//!
//! Responsibilities:
//!   - Maps every POSIX namespace & data op onto the 1PC Slot Forest keyspace
//!     (`keyspace.zig`) with strict serializability over TiKV SI (`dir_epoch`
//!     write-write coupling, sorted pessimistic locks on cross-slot ops).
//!   - Routes regular files natively to their mounted/federated backend
//!     (Local FS, Mounted NFS, RustFS S3, etc.) using `control.routePathToBackend`
//!     so files stay natively readable/writable in place!
//!   - Preserves open-unlinked files via the TiKV Orphan Queue (`0x09 || ino`).
//!   - Enforces `FUSE_HANDLE_KILLPRIV_V2` (clears SUID/SGID/`security.capability`),
//!     inode flags (`IMMUTABLE`, `APPEND`, `PROJINHERIT`), `FUSE_EXPORT_SUPPORT`
//!     (`system.gfs.parent` + monotonic `generation`), and RBAC principal scopes!

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const checksum = @import("../core/checksum.zig");
const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");

pub const stats = struct {
    pub var cow_clones: counters.ShardedCounter = .{};
    pub var cow_breaks: counters.ShardedCounter = .{};
};
const rbac = @import("../core/rbac.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const backend_mod = @import("../backend/backend.zig");
const wal_mod = @import("../data/wal.zig");
const overlay = @import("../data/overlay.zig");
const control = @import("control.zig");
const quota_mod = @import("quota.zig");

pub const XATTR_PARENT = "system.gfs.parent";
pub const XATTR_SYMLINK = "system.gfs.symlink";
pub const XATTR_CAPABILITY = "security.capability";

pub const FATTR_MODE: u32 = 1 << 0;
pub const FATTR_UID: u32 = 1 << 1;
pub const FATTR_GID: u32 = 1 << 2;
pub const FATTR_SIZE: u32 = 1 << 3;
pub const FATTR_ATIME: u32 = 1 << 4;
pub const FATTR_MTIME: u32 = 1 << 5;
pub const FATTR_ATIME_NOW: u32 = 1 << 7;
pub const FATTR_MTIME_NOW: u32 = 1 << 8;
pub const FATTR_CTIME: u32 = 1 << 10;
pub const FATTR_KILL_SUIDGID: u32 = 1 << 11;

pub const RENAME_NOREPLACE: u32 = 1 << 0;
pub const RENAME_EXCHANGE: u32 = 1 << 1;

pub const XATTR_CREATE: u32 = 1;
pub const XATTR_REPLACE: u32 = 2;

pub const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
pub const FALLOC_FL_ZERO_RANGE: u32 = 0x10;

pub const CallerCtx = struct {
    uid: u32 = 0,
    gid: u32 = 0,
    pid: u32 = 0,
};

pub const SetAttrReq = struct {
    valid: u32 = 0,
    mode: u32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    size: u64 = 0,
    atime_ns: i64 = 0,
    mtime_ns: i64 = 0,
    ctime_ns: i64 = 0,
};

pub const StatResult = struct {
    ino: u64,
    rec: keyspace.InodeRecord,
};

pub const OwnedBinding = struct {
    backend_id: u32,
    flags: u32,
    backend_size: u64,
    backend_mtime_ns: i64,
    materialization_gen: u64,
    physical_key: []u8,
    desired_path: []u8,
    etag: []u8,

    pub fn view(self: OwnedBinding) keyspace.BackendBinding {
        return .{
            .backend_id = self.backend_id,
            .flags = self.flags,
            .backend_size = self.backend_size,
            .backend_mtime_ns = self.backend_mtime_ns,
            .materialization_gen = self.materialization_gen,
            .physical_key = self.physical_key,
            .desired_path = self.desired_path,
            .etag = self.etag,
        };
    }

    pub fn deinit(self: OwnedBinding, gpa: Allocator) void {
        gpa.free(self.physical_key);
        gpa.free(self.desired_path);
        gpa.free(self.etag);
    }
};

pub const OwnedXattr = struct {
    name: []u8,
    value: []u8,

    pub fn deinit(self: OwnedXattr, gpa: Allocator) void {
        gpa.free(self.name);
        gpa.free(self.value);
    }
};

pub const DirEntryOut = struct {
    ino: u64,
    cookie: u64,
    file_type: u8,
    name: []u8,

    pub fn deinit(self: DirEntryOut, gpa: Allocator) void {
        gpa.free(self.name);
    }
};

pub const ReadDirResult = struct {
    entries: std.ArrayList(DirEntryOut) = .empty,

    pub fn deinit(self: *ReadDirResult, gpa: Allocator) void {
        for (self.entries.items) |e| e.deinit(gpa);
        self.entries.deinit(gpa);
    }
};

pub const MountedBackendEntry = struct {
    config: backend_mod.OwnedBackendConfig,
    driver: backend_mod.Backend,
};

pub const XattrWireHeader = extern struct {
    version: u8,
    reserved0: u8,
    name_len_le: [2]u8,
    val_len_le: [4]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(XattrWireHeader) == 16);
    std.debug.assert(@offsetOf(XattrWireHeader, "csum_le") == 8);
}

fn encodeXattr(gpa: Allocator, name: []const u8, val: []const u8) errors.Error![]u8 {
    if (name.len == 0 or name.len > 255 or val.len > 65536) return error.InvalidArgument;
    const total = @sizeOf(XattrWireHeader) + name.len + val.len;
    const buf = gpa.alloc(u8, total) catch return error.OutOfMemory;
    var hdr: XattrWireHeader = .{
        .version = keyspace.RECORD_VERSION,
        .reserved0 = 0,
        .name_len_le = intToLe(u16, @intCast(name.len)),
        .val_len_le = intToLe(u32, @intCast(val.len)),
        .csum_le = @splat(0),
    };
    @memcpy(buf[0..@sizeOf(XattrWireHeader)], std.mem.asBytes(&hdr));
    @memcpy(buf[@sizeOf(XattrWireHeader)..][0..name.len], name);
    @memcpy(buf[@sizeOf(XattrWireHeader) + name.len ..][0..val.len], val);
    checksum.stamp(buf, @offsetOf(XattrWireHeader, "csum_le"));
    return buf;
}

const DecodedXattr = struct { name: []const u8, value: []const u8 };

fn decodeXattr(bytes: []const u8) errors.Error!DecodedXattr {
    if (bytes.len < @sizeOf(XattrWireHeader)) return error.Corrupt;
    if (!checksum.verify(bytes, @offsetOf(XattrWireHeader, "csum_le"))) return error.Corrupt;
    var hdr: XattrWireHeader = undefined;
    @memcpy(std.mem.asBytes(&hdr), bytes[0..@sizeOf(XattrWireHeader)]);
    if (hdr.version != keyspace.RECORD_VERSION or hdr.reserved0 != 0) return error.Corrupt;
    const nlen: usize = std.mem.readInt(u16, &hdr.name_len_le, .little);
    const vlen: usize = std.mem.readInt(u32, &hdr.val_len_le, .little);
    if (@sizeOf(XattrWireHeader) + nlen + vlen != bytes.len) return error.Corrupt;
    return .{
        .name = bytes[@sizeOf(XattrWireHeader)..][0..nlen],
        .value = bytes[@sizeOf(XattrWireHeader) + nlen ..][0..vlen],
    };
}

pub const PosixFs = struct {
    gpa: Allocator,
    store: store_mod.MetaStore,
    ns_id: u32,
    name_key: checksum.Key,
    principal_id: u64,
    policy: rbac.PolicyTable,
    backends: std.ArrayList(MountedBackendEntry) = .empty,
    /// Monotonic local inode counter per mount (combined with slot for unique mints).
    next_local_ino: std.atomic.Value(u64) = .init(2),
    /// Per-inode local open handle count (protects open-unlinked orphans).
    open_mu: Io.Mutex = .init,
    open_counts: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    /// Cached logical namespace path per directory inode (reconstructed on miss).
    path_mu: Io.Mutex = .init,
    dir_paths: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    /// Optional Local NVMe WAL + remote peer WAL reader for sub-ms S3 random writes.
    wal: ?*wal_mod.LocalWal = null,
    remote_wal_ctx: ?*anyopaque = null,
    remote_wal_fn: ?overlay.WalReadFn = null,

    pub fn init(
        gpa: Allocator,
        store: store_mod.MetaStore,
        ns_id: u32,
        hash_seed: u64,
        principal_id: u64,
        policy: rbac.PolicyTable,
    ) errors.Error!*PosixFs {
        const self = gpa.create(PosixFs) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        self.* = .{
            .gpa = gpa,
            .store = store,
            .ns_id = ns_id,
            .name_key = checksum.keyFromSeed(hash_seed),
            .principal_id = principal_id,
            .policy = policy,
            // Partition per-client local inode namespace (< 2^40 so local * 2^16 never overflows u64)
            // so concurrent mounts never collide on minted inode IDs before Rung 4 slot cursors.
            .next_local_ino = .init(((@as(u64, principal_id & 0xFF) << 32) | ((clock.realtimeCoarseS() & 0xFFFF) << 16)) + 2),
        };
        const root_p = gpa.dupe(u8, "/") catch return error.OutOfMemory;
        self.dir_paths.put(gpa, keyspace.ROOT_INO, root_p) catch {
            gpa.free(root_p);
            return error.OutOfMemory;
        };
        return self;
    }

    pub fn deinit(self: *PosixFs) void {
        for (self.backends.items) |*b| {
            b.driver.deinit();
            b.config.deinit(self.gpa);
        }
        self.backends.deinit(self.gpa);
        self.open_counts.deinit(self.gpa);
        var it = self.dir_paths.valueIterator();
        while (it.next()) |v| self.gpa.free(v.*);
        self.dir_paths.deinit(self.gpa);
        self.policy.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    /// Attach a verified storage backend driver to this mounted filesystem instance.
    pub fn attachBackend(self: *PosixFs, cfg: backend_mod.OwnedBackendConfig, driver: backend_mod.Backend) errors.Error!void {
        self.backends.append(self.gpa, .{ .config = cfg, .driver = driver }) catch return error.OutOfMemory;
    }

    pub fn attachWal(self: *PosixFs, wal: *wal_mod.LocalWal) void {
        self.wal = wal;
    }

    pub fn attachRemoteWal(self: *PosixFs, ctx: *anyopaque, cb: overlay.WalReadFn) void {
        self.remote_wal_ctx = ctx;
        self.remote_wal_fn = cb;
    }

    pub fn findBackendDriver(self: *const PosixFs, backend_id: u32) ?backend_mod.Backend {
        const entry = self.findBackendById(backend_id) orelse return null;
        return entry.driver;
    }

    pub fn routeLogicalPath(self: *const PosixFs, full_path: []const u8) ?control.RouteMatch {
        return self.routePath(full_path);
    }

    pub fn readWalExtent(self: *const PosixFs, io: Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) errors.Error!usize {
        if (self.wal) |w| {
            if (wal_node_id == 0 or wal_node_id == w.node_id) {
                return w.readPayload(wal_data_offset, dst);
            }
        }
        if (self.remote_wal_fn) |cb| {
            return cb(self.remote_wal_ctx.?, io, wal_node_id, wal_data_offset, dst);
        }
        return error.BackendTemporarilyUnavailable;
    }

    fn findBackendById(self: *const PosixFs, backend_id: u32) ?*const MountedBackendEntry {
        for (self.backends.items) |*b| {
            if (b.config.backend_id == backend_id) return b;
        }
        return null;
    }

    fn routePath(self: *const PosixFs, full_path: []const u8) ?control.RouteMatch {
        var best_idx: ?usize = null;
        var best_len: usize = 0;
        for (self.backends.items, 0..) |b, i| {
            if (b.config.state == .offline) continue;
            const pfx = b.config.mount_prefix;
            if (std.mem.eql(u8, pfx, "/")) {
                if (best_idx == null or best_len < 1) {
                    best_idx = i;
                    best_len = 1;
                }
                continue;
            }
            const trimmed = std.mem.trimEnd(u8, pfx, "/");
            const exact = std.mem.eql(u8, full_path, trimmed);
            const child = full_path.len > trimmed.len and std.mem.startsWith(u8, full_path, trimmed) and full_path[trimmed.len] == '/';
            if ((exact or child) and trimmed.len > best_len) {
                best_idx = i;
                best_len = trimmed.len;
            }
        }
        const idx = best_idx orelse return null;
        const matched = self.backends.items[idx].config;
        if (std.mem.eql(u8, matched.mount_prefix, "/")) {
            return .{ .backend_id = matched.backend_id, .rel_path = std.mem.trimStart(u8, full_path, "/") };
        }
        const trimmed = std.mem.trimEnd(u8, matched.mount_prefix, "/");
        if (full_path.len <= trimmed.len) return .{ .backend_id = matched.backend_id, .rel_path = "" };
        return .{ .backend_id = matched.backend_id, .rel_path = full_path[trimmed.len + 1 ..] };
    }

    fn nowNs() i64 {
        return @intCast(clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s));
    }

    fn checkMountPerm(self: *const PosixFs, perm: u64, path: ?[]const u8, backend_id: ?u32) errors.Error!void {
        self.policy.authorizeAccess(self.principal_id, perm, path, backend_id, nowNs()) catch return error.PermissionDenied;
    }

    fn getDirPath(self: *PosixFs, io: Io, dir_ino: u64) errors.Error![]u8 {
        self.path_mu.lockUncancelable(io);
        defer self.path_mu.unlock(io);
        if (self.dir_paths.get(dir_ino)) |p| {
            return self.gpa.dupe(u8, p) catch return error.OutOfMemory;
        }
        return self.gpa.dupe(u8, "/") catch return error.OutOfMemory;
    }

    fn recordDirPath(self: *PosixFs, io: Io, dir_ino: u64, full_path: []const u8) errors.Error!void {
        const dup = self.gpa.dupe(u8, full_path) catch return error.OutOfMemory;
        self.path_mu.lockUncancelable(io);
        defer self.path_mu.unlock(io);
        if (self.dir_paths.fetchPut(self.gpa, dir_ino, dup) catch {
            self.gpa.free(dup);
            return error.OutOfMemory;
        }) |old| {
            self.gpa.free(old.value);
        }
    }

    fn joinPath(self: *const PosixFs, parent_path: []const u8, name: []const u8) errors.Error![]u8 {
        if (std.mem.eql(u8, parent_path, "/")) {
            return std.fmt.allocPrint(self.gpa, "/{s}", .{name}) catch return error.OutOfMemory;
        }
        return std.fmt.allocPrint(self.gpa, "{s}/{s}", .{ parent_path, name }) catch return error.OutOfMemory;
    }

    fn loadInode(self: *const PosixFs, tx: *store_mod.Tx, ino: u64) errors.Error!keyspace.InodeRecord {
        const ik = keyspace.inodeKey(self.ns_id, ino);
        const raw = (try tx.get(self.gpa, &ik)) orelse return error.FileNotFound;
        defer self.gpa.free(raw);
        return keyspace.InodeRecord.decode(raw) catch return error.Corrupt;
    }

    fn saveInode(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, rec: keyspace.InodeRecord) errors.Error!void {
        var buf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        rec.encode(&buf);
        const ik = keyspace.inodeKey(self.ns_id, ino);
        try tx.put(&ik, &buf);
    }

    const FoundDentry = struct {
        key: keyspace.DentryKeyBuf,
        coll: u8,
        child_ino: u64,
        file_type: u8,
    };

    /// Probe dentry hash chain `(hash54, coll = 0..255)` for exact `name` match.
    fn findDentry(self: *const PosixFs, tx: *store_mod.Tx, parent_ino: u64, name: []const u8) errors.Error!?FoundDentry {
        const h54 = keyspace.dentryHash54(&self.name_key, name);
        var coll: u16 = 0;
        while (coll < 256) : (coll += 1) {
            const dk = keyspace.dentryKey(self.ns_id, parent_ino, h54, @intCast(coll));
            const raw = (try tx.get(self.gpa, &dk)) orelse return null;
            defer self.gpa.free(raw);
            const dec = keyspace.DentryRecord.decode(raw) catch return error.Corrupt;
            if (std.mem.eql(u8, dec.name, name)) {
                return .{ .key = dk, .coll = @intCast(coll), .child_ino = dec.child_ino, .file_type = dec.file_type };
            }
        }
        return null;
    }

    fn insertDentry(self: *const PosixFs, tx: *store_mod.Tx, parent_ino: u64, name: []const u8, child_ino: u64, file_type: u8) errors.Error!void {
        const h54 = keyspace.dentryHash54(&self.name_key, name);
        var coll: u16 = 0;
        var free_coll: ?u8 = null;
        while (coll < 256) : (coll += 1) {
            const dk = keyspace.dentryKey(self.ns_id, parent_ino, h54, @intCast(coll));
            const raw = try tx.get(self.gpa, &dk);
            if (raw) |r| {
                defer self.gpa.free(r);
                const dec = keyspace.DentryRecord.decode(r) catch return error.Corrupt;
                if (std.mem.eql(u8, dec.name, name)) return error.PathAlreadyExists;
            } else {
                free_coll = @intCast(coll);
                break;
            }
        }
        const slot_coll = free_coll orelse return error.NoSpaceLeft;
        var dbuf: [keyspace.DentryRecord.max_wire_len]u8 = undefined;
        const enc = (keyspace.DentryRecord{
            .child_ino = child_ino,
            .file_type = file_type,
            .name = name,
        }).encode(&dbuf) catch return error.NameTooLong;
        const dk = keyspace.dentryKey(self.ns_id, parent_ino, h54, slot_coll);
        try tx.put(&dk, enc);
    }

    fn putXattrInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, name: []const u8, value: []const u8, flags: u32) errors.Error!void {
        const h56 = keyspace.xattrHash56(&self.name_key, name);
        var coll: u16 = 0;
        var target_coll: ?u8 = null;
        var existed = false;
        while (coll < 256) : (coll += 1) {
            const xk = keyspace.xattrKey(self.ns_id, ino, h56, @intCast(coll));
            const raw = try tx.get(self.gpa, &xk);
            if (raw) |r| {
                defer self.gpa.free(r);
                const dec = try decodeXattr(r);
                if (std.mem.eql(u8, dec.name, name)) {
                    existed = true;
                    target_coll = @intCast(coll);
                    break;
                }
            } else {
                if (target_coll == null) target_coll = @intCast(coll);
                break;
            }
        }
        if ((flags & XATTR_CREATE) != 0 and existed) return error.PathAlreadyExists;
        if ((flags & XATTR_REPLACE) != 0 and !existed) return error.NoAttribute;
        const c = target_coll orelse return error.NoSpaceLeft;
        const enc = try encodeXattr(self.gpa, name, value);
        defer self.gpa.free(enc);
        const xk = keyspace.xattrKey(self.ns_id, ino, h56, c);
        try tx.put(&xk, enc);
    }

    fn getXattrInTx(self: *const PosixFs, tx: *store_mod.Tx, gpa: Allocator, ino: u64, name: []const u8) errors.Error![]u8 {
        const h56 = keyspace.xattrHash56(&self.name_key, name);
        var coll: u16 = 0;
        while (coll < 256) : (coll += 1) {
            const xk = keyspace.xattrKey(self.ns_id, ino, h56, @intCast(coll));
            const raw = (try tx.get(self.gpa, &xk)) orelse return error.NoAttribute;
            defer self.gpa.free(raw);
            const dec = try decodeXattr(raw);
            if (std.mem.eql(u8, dec.name, name)) {
                return gpa.dupe(u8, dec.value) catch return error.OutOfMemory;
            }
        }
        return error.NoAttribute;
    }

    fn removeXattrInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, name: []const u8) errors.Error!void {
        const h56 = keyspace.xattrHash56(&self.name_key, name);
        var coll: u16 = 0;
        while (coll < 256) : (coll += 1) {
            const xk = keyspace.xattrKey(self.ns_id, ino, h56, @intCast(coll));
            const raw = (try tx.get(self.gpa, &xk)) orelse return error.NoAttribute;
            defer self.gpa.free(raw);
            const dec = try decodeXattr(raw);
            if (std.mem.eql(u8, dec.name, name)) {
                try tx.delete(&xk);
                return;
            }
        }
        return error.NoAttribute;
    }

    fn saveBindingInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, b: keyspace.BackendBinding) errors.Error!void {
        var buf: [9000]u8 = undefined;
        const enc = b.encode(&buf) catch return error.NameTooLong;
        const bk = keyspace.bindingKey(self.ns_id, ino);
        try tx.put(&bk, enc);
    }

    fn loadBindingRaw(self: *const PosixFs, tx: *store_mod.Tx, ino: u64) errors.Error!?[]u8 {
        const bk = keyspace.bindingKey(self.ns_id, ino);
        return tx.get(self.gpa, &bk);
    }

    pub fn insertDentryPublic(self: *const PosixFs, tx: *store_mod.Tx, parent_ino: u64, name: []const u8, child_ino: u64, file_type: u8) errors.Error!void {
        return self.insertDentry(tx, parent_ino, name, child_ino, file_type);
    }

    pub fn mintExternalIno(self: *PosixFs, parent_ino: u64, parent_depth: u8) u64 {
        return self.mintChildIno(parent_ino, parent_depth, false);
    }

    fn quotaMgr(self: *const PosixFs) quota_mod.QuotaManager {
        return quota_mod.QuotaManager.init(self.gpa, self.store, self.ns_id);
    }

    fn mintChildIno(self: *PosixFs, parent_ino: u64, parent_depth: u8, is_dir: bool) u64 {
        const local = self.next_local_ino.fetchAdd(1, .monotonic);
        // Directories at depth <= 3 spread across slots to avoid single-Region hotspots;
        // regular files and deeper dirs inherit parent's slot for TiKV 1PC colocation!
        const slot: u16 = if (is_dir and parent_depth <= 3)
            @truncate((local *% 2654435761) & (keyspace.ROUTING_WIDTH - 1))
        else
            keyspace.slotOf(parent_ino);
        return keyspace.mintIno(slot, local);
    }

    fn modeToFileType(mode: u32) u8 {
        return switch (mode & linux.S.IFMT) {
            linux.S.IFREG => linux.DT.REG,
            linux.S.IFDIR => linux.DT.DIR,
            linux.S.IFLNK => linux.DT.LNK,
            linux.S.IFIFO => linux.DT.FIFO,
            linux.S.IFSOCK => linux.DT.SOCK,
            linux.S.IFCHR => linux.DT.CHR,
            linux.S.IFBLK => linux.DT.BLK,
            else => linux.DT.UNKNOWN,
        };
    }

    fn clearKillPriv(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, rec: *keyspace.InodeRecord) void {
        if ((rec.mode & linux.S.IFMT) != linux.S.IFREG) return;
        rec.mode &= ~@as(u32, linux.S.ISUID);
        if ((rec.mode & linux.S.IXGRP) != 0) rec.mode &= ~@as(u32, linux.S.ISGID);
        self.removeXattrInTx(tx, ino, XATTR_CAPABILITY) catch {};
    }

    // -----------------------------------------------------------------------
    // Public 100% POSIX Operations
    // -----------------------------------------------------------------------

    pub fn getattr(self: *PosixFs, io: Io, ino: u64) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        return .{ .ino = ino, .rec = rec };
    }

    fn isInodeVisible(self: *const PosixFs, rec: keyspace.InodeRecord) bool {
        if (rec.backend_id == 0) return true;
        return self.findBackendById(rec.backend_id) != null;
    }

    pub fn lookup(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        if (std.mem.eql(u8, name, ".")) return self.getattr(io, parent_ino);
        if (std.mem.eql(u8, name, "..")) {
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            if (parent_ino == keyspace.ROOT_INO) return .{ .ino = keyspace.ROOT_INO, .rec = try self.loadInode(&tx, keyspace.ROOT_INO) };
            const pbytes = self.getXattrInTx(&tx, self.gpa, parent_ino, XATTR_PARENT) catch return .{ .ino = keyspace.ROOT_INO, .rec = try self.loadInode(&tx, keyspace.ROOT_INO) };
            defer self.gpa.free(pbytes);
            if (pbytes.len != 8) return error.Corrupt;
            const p_ino = std.mem.readInt(u64, pbytes[0..8], .little);
            return .{ .ino = p_ino, .rec = try self.loadInode(&tx, p_ino) };
        }

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        const dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        const child = try self.loadInode(&tx, dent.child_ino);
        if (!self.isInodeVisible(child)) return error.FileNotFound;
        if ((child.mode & linux.S.IFMT) == linux.S.IFDIR) {
            const ppath = try self.getDirPath(io, parent_ino);
            defer self.gpa.free(ppath);
            const full = try self.joinPath(ppath, name);
            defer self.gpa.free(full);
            try self.recordDirPath(io, dent.child_ino, full);
        }
        return .{ .ino = dent.child_ino, .rec = child };
    }

    pub fn create(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, rdev: u32) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);

        const route = self.routePath(full_path);
        const be_id: u32 = if (route) |r| r.backend_id else 0;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_path, if (be_id > 0) be_id else null);

        const ftype = mode & linux.S.IFMT;
        const eff_mode = if (ftype == 0) (linux.S.IFREG | (mode & 0o7777)) else mode;
        const is_reg = (eff_mode & linux.S.IFMT) == linux.S.IFREG;
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if ((try self.findDentry(&tx, parent_ino, name)) != null) return error.PathAlreadyExists;

        const child_ino = self.mintChildIno(parent_ino, parent.dir_depth, false);

        // If regular file routed to a federated backend, materialize empty native file in place!
        if (is_reg) {
            if (route) |r| {
                if (r.rel_path.len > 0) {
                    if (self.findBackendById(r.backend_id)) |be| {
                        try be.driver.createNative(io, r.rel_path, eff_mode & 0o777);
                        try self.saveBindingInTx(&tx, child_ino, .{
                            .backend_id = r.backend_id,
                            .physical_key = r.rel_path,
                            .desired_path = r.rel_path,
                            .backend_mtime_ns = now,
                        });
                    }
                }
            }
        }

        const inherited_proj = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) parent.projid else 0;
        const eff_gid = if ((parent.mode & linux.S.ISGID) != 0) parent.gid else ctx.gid;
        try self.quotaMgr().checkAndChargeInTx(&tx, ctx.uid, eff_gid, inherited_proj, ctx.uid, 0, 1);

        const child_rec: keyspace.InodeRecord = .{
            .dir_depth = parent.dir_depth +| 1,
            .mode = eff_mode,
            .uid = ctx.uid,
            .gid = eff_gid,
            .nlink = 1,
            .flags = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) keyspace.INODE_FLAG_PROJINHERIT else 0,
            .projid = inherited_proj,
            .backend_id = be_id,
            .atime_ns = now,
            .mtime_ns = now,
            .ctime_ns = now,
            .btime_ns = now,
            .generation = 1,
            .rdev = rdev,
        };
        try self.saveInode(&tx, child_ino, child_rec);
        try self.insertDentry(&tx, parent_ino, name, child_ino, modeToFileType(eff_mode));

        // Strict serializability: mutate parent dir_epoch + mtime/ctime.
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        _ = try tx.commit();
        return .{ .ino = child_ino, .rec = child_rec };
    }

    pub fn mkdir(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);

        const route = self.routePath(full_path);
        const be_id: u32 = if (route) |r| r.backend_id else 0;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_path, if (be_id > 0) be_id else null);

        const now = nowNs();
        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if ((try self.findDentry(&tx, parent_ino, name)) != null) return error.PathAlreadyExists;

        const dir_ino = self.mintChildIno(parent_ino, parent.dir_depth, true);
        if (route) |r| {
            if (r.rel_path.len > 0) {
                if (self.findBackendById(r.backend_id)) |be| {
                    try be.driver.mkdirNative(io, r.rel_path, mode & 0o777);
                }
            }
        }

        const dir_mode = linux.S.IFDIR | (mode & 0o7777) | (parent.mode & linux.S.ISGID);
        const eff_gid = if ((parent.mode & linux.S.ISGID) != 0) parent.gid else ctx.gid;
        const eff_proj = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) parent.projid else 0;
        try self.quotaMgr().checkAndChargeInTx(&tx, ctx.uid, eff_gid, eff_proj, ctx.uid, 0, 1);

        const dir_rec: keyspace.InodeRecord = .{
            .dir_depth = parent.dir_depth +| 1,
            .mode = dir_mode,
            .uid = ctx.uid,
            .gid = eff_gid,
            .nlink = 2,
            .flags = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) keyspace.INODE_FLAG_PROJINHERIT else 0,
            .projid = eff_proj,
            .backend_id = be_id,
            .atime_ns = now,
            .mtime_ns = now,
            .ctime_ns = now,
            .btime_ns = now,
            .generation = 1,
        };
        try self.saveInode(&tx, dir_ino, dir_rec);
        const parent_le = intToLe(u64, parent_ino);
        try self.putXattrInTx(&tx, dir_ino, XATTR_PARENT, &parent_le, 0);
        try self.insertDentry(&tx, parent_ino, name, dir_ino, linux.DT.DIR);

        parent.nlink += 1;
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        _ = try tx.commit();
        try self.recordDirPath(io, dir_ino, full_path);
        return .{ .ino = dir_ino, .rec = dir_rec };
    }

    pub fn symlink(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, target: []const u8) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        if (target.len == 0 or target.len > keyspace.MAX_PATH_LEN) return error.NameTooLong;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);

        const now = nowNs();
        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if ((try self.findDentry(&tx, parent_ino, name)) != null) return error.PathAlreadyExists;

        const ino = self.mintChildIno(parent_ino, parent.dir_depth, false);
        const rec: keyspace.InodeRecord = .{
            .dir_depth = parent.dir_depth +| 1,
            .mode = linux.S.IFLNK | 0o777,
            .uid = ctx.uid,
            .gid = if ((parent.mode & linux.S.ISGID) != 0) parent.gid else ctx.gid,
            .nlink = 1,
            .size = target.len,
            .atime_ns = now,
            .mtime_ns = now,
            .ctime_ns = now,
            .btime_ns = now,
            .generation = 1,
        };
        try self.saveInode(&tx, ino, rec);
        try self.putXattrInTx(&tx, ino, XATTR_SYMLINK, target, 0);
        try self.insertDentry(&tx, parent_ino, name, ino, linux.DT.LNK);

        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);
        _ = try tx.commit();
        return .{ .ino = ino, .rec = rec };
    }

    pub fn readlink(self: *PosixFs, io: Io, gpa: Allocator, ino: u64) errors.Error![]u8 {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        if ((rec.mode & linux.S.IFMT) != linux.S.IFLNK) return error.InvalidArgument;
        return self.getXattrInTx(&tx, gpa, ino, XATTR_SYMLINK);
    }

    pub fn link(self: *PosixFs, io: Io, ino: u64, newparent_ino: u64, newname: []const u8) errors.Error!StatResult {
        if (newname.len == 0 or newname.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);

        const now = nowNs();
        const cross_slot = keyspace.slotOf(ino) != keyspace.slotOf(newparent_ino);
        var tx = try self.store.begin(io, .{ .pessimistic = cross_slot });
        errdefer tx.deinit();

        if (cross_slot) {
            const k1 = keyspace.inodeKey(self.ns_id, ino);
            const k2 = keyspace.inodeKey(self.ns_id, newparent_ino);
            try tx.lockKeys(self.gpa, &.{ &k1, &k2 });
        }

        var target = try self.loadInode(&tx, ino);
        if ((target.mode & linux.S.IFMT) == linux.S.IFDIR) return error.PermissionDenied;
        if ((target.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        var parent = try self.loadInode(&tx, newparent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((try self.findDentry(&tx, newparent_ino, newname)) != null) return error.PathAlreadyExists;

        target.nlink += 1;
        target.ctime_ns = now;
        try self.saveInode(&tx, ino, target);
        try self.insertDentry(&tx, newparent_ino, newname, ino, modeToFileType(target.mode));

        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, newparent_ino, parent);
        _ = try tx.commit();
        return .{ .ino = ino, .rec = target };
    }

    pub fn unlink(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        const now = nowNs();

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        const dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        var child = try self.loadInode(&tx, dent.child_ino);
        if ((child.mode & linux.S.IFMT) == linux.S.IFDIR) return error.IsDir;
        if ((child.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        try tx.delete(&dent.key);
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        var phys_to_unlink: ?struct { backend_id: u32, key: []u8 } = null;
        defer if (phys_to_unlink) |p| self.gpa.free(p.key);

        if (child.nlink > 1) {
            child.nlink -= 1;
            child.ctime_ns = now;
            try self.saveInode(&tx, dent.child_ino, child);
        } else {
            child.nlink = 0;
            child.ctime_ns = now;
            const is_open = self.isOpen(io, dent.child_ino);
            if (is_open) {
                // Keep inode + native file alive in TiKV Orphan Queue until last close!
                try self.saveInode(&tx, dent.child_ino, child);
                const ok = keyspace.orphanKey(self.ns_id, dent.child_ino);
                try tx.put(&ok, &intToLe(i64, now));
            } else {
                if (try self.loadBindingRaw(&tx, dent.child_ino)) |raw_b| {
                    defer self.gpa.free(raw_b);
                    const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                    const should_unlink = if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0)
                        try self.releaseCowRefInTx(&tx, b.backend_id, b.physical_key)
                    else
                        true;
                    if (should_unlink) {
                        phys_to_unlink = .{
                            .backend_id = b.backend_id,
                            .key = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                        };
                    }
                    const bk = keyspace.bindingKey(self.ns_id, dent.child_ino);
                    try tx.delete(&bk);
                }
                try overlay.clearOverlays(&tx, self.gpa, self.ns_id, dent.child_ino);
                const qk = keyspace.materializeQueueKey(self.ns_id, dent.child_ino);
                try tx.delete(&qk);
                const ik = keyspace.inodeKey(self.ns_id, dent.child_ino);
                try tx.delete(&ik);
                try self.quotaMgr().checkAndChargeInTx(&tx, child.uid, child.gid, child.projid, 0, -@as(i64, @intCast(child.size)), -1);
            }
        }
        _ = try tx.commit();

        if (phys_to_unlink) |p| {
            if (self.findBackendById(p.backend_id)) |be| {
                be.driver.unlinkNative(io, p.key) catch {};
            }
        }
    }

    pub fn rmdir(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        const now = nowNs();

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        const dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        const child = try self.loadInode(&tx, dent.child_ino);
        if ((child.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((child.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        // Check directory is empty via prefix scan.
        const dpfx = keyspace.dentryPrefix(self.ns_id, dent.child_ino);
        var dend_buf: [16]u8 = undefined;
        const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
        var scan = try tx.scan(self.gpa, &dpfx, dend, 1);
        defer scan.deinit(self.gpa);
        if (scan.items.items.len > 0) return error.DirectoryNotEmpty;

        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);

        try tx.delete(&dent.key);
        const ik = keyspace.inodeKey(self.ns_id, dent.child_ino);
        try tx.delete(&ik);
        try self.quotaMgr().checkAndChargeInTx(&tx, child.uid, child.gid, child.projid, 0, 0, -1);
        parent.nlink -|= 1;
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);
        _ = try tx.commit();

        if (self.routePath(full_path)) |r| {
            if (r.rel_path.len > 0) {
                if (self.findBackendById(r.backend_id)) |be| {
                    be.driver.rmdirNative(io, r.rel_path) catch {};
                }
            }
        }
    }

    pub fn rename(self: *PosixFs, io: Io, oldparent: u64, oldname: []const u8, newparent: u64, newname: []const u8, flags: u32) errors.Error!void {
        if (oldname.len == 0 or newname.len == 0 or oldname.len > keyspace.MAX_NAME_LEN or newname.len > keyspace.MAX_NAME_LEN) {
            return error.NameTooLong;
        }
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (oldparent == newparent and std.mem.eql(u8, oldname, newname)) return;

        const now = nowNs();
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();

        // Charter §2 Level 7: lock both parent inodes in canonical ascending order.
        const pk1 = keyspace.inodeKey(self.ns_id, oldparent);
        const pk2 = keyspace.inodeKey(self.ns_id, newparent);
        if (oldparent == newparent) {
            try tx.lockKeys(self.gpa, &.{&pk1});
        } else {
            try tx.lockKeys(self.gpa, &.{ &pk1, &pk2 });
        }

        var old_p = try self.loadInode(&tx, oldparent);
        var new_p = if (oldparent == newparent) old_p else try self.loadInode(&tx, newparent);
        if ((old_p.mode & linux.S.IFMT) != linux.S.IFDIR or (new_p.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((old_p.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if ((new_p.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;

        const src_dent = (try self.findDentry(&tx, oldparent, oldname)) orelse return error.FileNotFound;
        var src_ino = try self.loadInode(&tx, src_dent.child_ino);
        if ((src_ino.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        const src_is_dir = (src_ino.mode & linux.S.IFMT) == linux.S.IFDIR;

        const dst_dent = try self.findDentry(&tx, newparent, newname);
        if ((flags & RENAME_NOREPLACE) != 0 and dst_dent != null) return error.PathAlreadyExists;

        if ((flags & RENAME_EXCHANGE) != 0) {
            const dst = dst_dent orelse return error.FileNotFound;
            try tx.delete(&src_dent.key);
            try tx.delete(&dst.key);
            try self.insertDentry(&tx, newparent, newname, src_dent.child_ino, src_dent.file_type);
            try self.insertDentry(&tx, oldparent, oldname, dst.child_ino, dst.file_type);
            old_p.dir_epoch += 1;
            old_p.mtime_ns = now;
            old_p.ctime_ns = now;
            try self.saveInode(&tx, oldparent, old_p);
            if (oldparent != newparent) {
                new_p.dir_epoch += 1;
                new_p.mtime_ns = now;
                new_p.ctime_ns = now;
                try self.saveInode(&tx, newparent, new_p);
            }
            _ = try tx.commit();
            return;
        }

        // Prevent moving a directory into its own subtree (ancestry walk).
        if (src_is_dir and oldparent != newparent) {
            var cur = newparent;
            while (cur != keyspace.ROOT_INO) {
                if (cur == src_dent.child_ino) return error.InvalidArgument;
                const pbytes = self.getXattrInTx(&tx, self.gpa, cur, XATTR_PARENT) catch break;
                defer self.gpa.free(pbytes);
                if (pbytes.len != 8) break;
                cur = std.mem.readInt(u64, pbytes[0..8], .little);
            }
        }

        if (dst_dent) |dst| {
            if (dst.child_ino == src_dent.child_ino) return; // POSIX no-op for same hardlink
            var dst_ino = try self.loadInode(&tx, dst.child_ino);
            const dst_is_dir = (dst_ino.mode & linux.S.IFMT) == linux.S.IFDIR;
            if (src_is_dir and !dst_is_dir) return error.NotDir;
            if (!src_is_dir and dst_is_dir) return error.IsDir;
            if (dst_is_dir) {
                const dpfx = keyspace.dentryPrefix(self.ns_id, dst.child_ino);
                var dend_buf: [16]u8 = undefined;
                const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
                var scan = try tx.scan(self.gpa, &dpfx, dend, 1);
                defer scan.deinit(self.gpa);
                if (scan.items.items.len > 0) return error.DirectoryNotEmpty;
                new_p.nlink -|= 1;
            }
            try tx.delete(&dst.key);
            if (dst_ino.nlink > 1) {
                dst_ino.nlink -= 1;
                dst_ino.ctime_ns = now;
                try self.saveInode(&tx, dst.child_ino, dst_ino);
            } else {
                const dik = keyspace.inodeKey(self.ns_id, dst.child_ino);
                try tx.delete(&dik);
            }
        }

        try tx.delete(&src_dent.key);
        try self.insertDentry(&tx, newparent, newname, src_dent.child_ino, src_dent.file_type);

        // Update native backend binding (inline rename if same backend; RENAME_PENDING if cross-backend!).
        const new_ppath = try self.getDirPath(io, newparent);
        defer self.gpa.free(new_ppath);
        const new_full = try self.joinPath(new_ppath, newname);
        defer self.gpa.free(new_full);

        if (!src_is_dir) {
            if (try self.loadBindingRaw(&tx, src_dent.child_ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                const old_b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.routePath(new_full)) |dst_route| {
                    if (dst_route.backend_id == old_b.backend_id and dst_route.rel_path.len > 0) {
                        // Same backend: execute native rename in place!
                        if (self.findBackendById(old_b.backend_id)) |be| {
                            be.driver.renameNative(io, old_b.physical_key, dst_route.rel_path) catch {};
                        }
                        var updated = old_b;
                        updated.physical_key = dst_route.rel_path;
                        updated.desired_path = dst_route.rel_path;
                        updated.flags &= ~keyspace.BINDING_FLAG_RENAME_PENDING;
                        try self.saveBindingInTx(&tx, src_dent.child_ino, updated);
                    } else if (dst_route.rel_path.len > 0) {
                        // Cross-backend move: atomic instant TiKV rename + deferred physical migration!
                        var updated = old_b;
                        updated.desired_path = new_full;
                        updated.flags |= keyspace.BINDING_FLAG_RENAME_PENDING;
                        try self.saveBindingInTx(&tx, src_dent.child_ino, updated);
                        const qk = keyspace.materializeQueueKey(self.ns_id, src_dent.child_ino);
                        try tx.put(&qk, &.{1});
                    }
                }
            }
        } else {
            const np_le = intToLe(u64, newparent);
            try self.putXattrInTx(&tx, src_dent.child_ino, XATTR_PARENT, &np_le, 0);
            if (oldparent != newparent) {
                old_p.nlink -|= 1;
                new_p.nlink += 1;
            }
        }

        src_ino.ctime_ns = now;
        try self.saveInode(&tx, src_dent.child_ino, src_ino);
        old_p.dir_epoch += 1;
        old_p.mtime_ns = now;
        old_p.ctime_ns = now;
        try self.saveInode(&tx, oldparent, old_p);
        if (oldparent != newparent) {
            new_p.dir_epoch += 1;
            new_p.mtime_ns = now;
            new_p.ctime_ns = now;
            try self.saveInode(&tx, newparent, new_p);
        }
        _ = try tx.commit();
        if (src_is_dir) try self.recordDirPath(io, src_dent.child_ino, new_full);
    }

    pub fn readdir(self: *PosixFs, io: Io, gpa: Allocator, dir_ino: u64, offset_cookie: u64, max_entries: u32) errors.Error!ReadDirResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var out: ReadDirResult = .{};
        errdefer out.deinit(gpa);
        if (max_entries == 0) return out;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const dir = try self.loadInode(&tx, dir_ino);
        if ((dir.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;

        if (offset_cookie < 1 and out.entries.items.len < max_entries) {
            const d1 = gpa.dupe(u8, ".") catch return error.OutOfMemory;
            out.entries.append(gpa, .{ .ino = dir_ino, .cookie = 1, .file_type = linux.DT.DIR, .name = d1 }) catch {
                gpa.free(d1);
                return error.OutOfMemory;
            };
        }
        if (offset_cookie < 2 and out.entries.items.len < max_entries) {
            const p_ino: u64 = blk: {
                if (dir_ino == keyspace.ROOT_INO) break :blk keyspace.ROOT_INO;
                const pb = self.getXattrInTx(&tx, self.gpa, dir_ino, XATTR_PARENT) catch break :blk keyspace.ROOT_INO;
                defer self.gpa.free(pb);
                break :blk if (pb.len == 8) std.mem.readInt(u64, pb[0..8], .little) else keyspace.ROOT_INO;
            };
            const d2 = gpa.dupe(u8, "..") catch return error.OutOfMemory;
            out.entries.append(gpa, .{ .ino = p_ino, .cookie = 2, .file_type = linux.DT.DIR, .name = d2 }) catch {
                gpa.free(d2);
                return error.OutOfMemory;
            };
        }

        if (out.entries.items.len >= max_entries) return out;

        const dpfx = keyspace.dentryPrefix(self.ns_id, dir_ino);
        var start_buf: keyspace.DentryKeyBuf = undefined;
        const start_slice: []const u8 = if (keyspace.cookieToHashColl(offset_cookie)) |hc| blk: {
            // Resume strictly AFTER `offset_cookie`.
            const next_raw = ((hc.hash54 << 8) | @as(u64, hc.coll)) + 1;
            @memcpy(start_buf[0..16], &dpfx);
            std.mem.writeInt(u64, start_buf[16..24], next_raw, .big);
            break :blk &start_buf;
        } else &dpfx;

        var dend_buf: [16]u8 = undefined;
        const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
        const want = max_entries - @as(u32, @intCast(out.entries.items.len));
        var scan = try tx.scan(self.gpa, start_slice, dend, want);
        defer scan.deinit(self.gpa);

        const parent_path = try self.getDirPath(io, dir_ino);
        defer self.gpa.free(parent_path);

        for (scan.items.items) |kv| {
            if (kv.key.len != @sizeOf(keyspace.DentryKeyBuf)) continue;
            const dec = keyspace.DentryRecord.decode(kv.value) catch return error.Corrupt;
            // Hide entries bound to backends unavailable or outside RBAC scope on this client!
            const child_rec = self.loadInode(&tx, dec.child_ino) catch continue;
            if (!self.isInodeVisible(child_rec)) continue;
            if ((child_rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
                const full = try self.joinPath(parent_path, dec.name);
                defer self.gpa.free(full);
                try self.recordDirPath(io, dec.child_ino, full);
            }
            const raw_hc = std.mem.readInt(u64, kv.key[16..24], .big);
            const cookie = keyspace.readdirCookie(raw_hc >> 8, @truncate(raw_hc));
            const nd = gpa.dupe(u8, dec.name) catch return error.OutOfMemory;
            out.entries.append(gpa, .{
                .ino = dec.child_ino,
                .cookie = cookie,
                .file_type = dec.file_type,
                .name = nd,
            }) catch {
                gpa.free(nd);
                return error.OutOfMemory;
            };
        }
        return out;
    }

    pub fn setattr(self: *PosixFs, io: Io, ino: u64, req: SetAttrReq) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if ((req.valid & FATTR_SIZE) != 0) {
            try self.breakCowIfNeeded(io, ino);
        }
        const now = nowNs();

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0 and (req.valid & FATTR_SIZE) != 0 and req.size < rec.size) {
            return error.PermissionDenied;
        }

        if ((req.valid & FATTR_MODE) != 0) {
            rec.mode = (rec.mode & linux.S.IFMT) | (req.mode & 0o7777);
        }
        if ((req.valid & FATTR_UID) != 0) {
            rec.uid = req.uid;
            self.clearKillPriv(&tx, ino, &rec);
        }
        if ((req.valid & FATTR_GID) != 0) {
            rec.gid = req.gid;
            self.clearKillPriv(&tx, ino, &rec);
        }
        if ((req.valid & FATTR_KILL_SUIDGID) != 0) {
            self.clearKillPriv(&tx, ino, &rec);
        }
        if ((req.valid & FATTR_SIZE) != 0) {
            if ((rec.mode & linux.S.IFMT) == linux.S.IFDIR) return error.IsDir;
            const delta_bytes: i64 = @as(i64, @intCast(req.size)) - @as(i64, @intCast(rec.size));
            try self.quotaMgr().checkAndChargeInTx(&tx, rec.uid, rec.gid, rec.projid, rec.uid, delta_bytes, 0);
            if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.findBackendById(b.backend_id)) |be| {
                    if (!be.driver.capabilities().supports_random_write and self.wal != null) {
                        _ = try self.wal.?.appendControl(io, .truncate, ino, 0, req.size, b.materialization_gen);
                        try overlay.truncateOverlays(&tx, self.gpa, self.ns_id, ino, req.size);
                        b.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                        b.materialization_gen += 1;
                        try self.saveBindingInTx(&tx, ino, b);
                        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                        try tx.put(&qk, &.{1});
                    } else {
                        try be.driver.truncateNative(io, b.physical_key, req.size);
                        b.backend_size = req.size;
                        b.backend_mtime_ns = now;
                        try self.saveBindingInTx(&tx, ino, b);
                    }
                }
            }
            rec.size = req.size;
            rec.size_epoch += 1;
            rec.mtime_ns = now;
            self.clearKillPriv(&tx, ino, &rec);
        }
        if ((req.valid & FATTR_ATIME_NOW) != 0) {
            rec.atime_ns = now;
        } else if ((req.valid & FATTR_ATIME) != 0) {
            rec.atime_ns = req.atime_ns;
        }
        if ((req.valid & FATTR_MTIME_NOW) != 0) {
            rec.mtime_ns = now;
        } else if ((req.valid & FATTR_MTIME) != 0) {
            rec.mtime_ns = req.mtime_ns;
        }
        rec.ctime_ns = if ((req.valid & FATTR_CTIME) != 0) req.ctime_ns else now;
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
        return .{ .ino = ino, .rec = rec };
    }

    pub fn open(self: *PosixFs, io: Io, ino: u64, write_access: bool) errors.Error!void {
        const need = if (write_access) rbac.PERM_MOUNT_RW else rbac.PERM_MOUNT_RO;
        try self.checkMountPerm(need, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        if (write_access and (rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if (rec.backend_id > 0) try self.checkMountPerm(need, null, rec.backend_id);

        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        const gop = self.open_counts.getOrPut(self.gpa, ino) catch return error.OutOfMemory;
        gop.value_ptr.* = if (gop.found_existing) gop.value_ptr.* + 1 else 1;
    }

    fn isOpen(self: *PosixFs, io: Io, ino: u64) bool {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        return (self.open_counts.get(ino) orelse 0) > 0;
    }

    pub fn release(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        var reached_zero = false;
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            if (self.open_counts.getPtr(ino)) |cnt| {
                if (cnt.* <= 1) {
                    _ = self.open_counts.remove(ino);
                    reached_zero = true;
                } else {
                    cnt.* -= 1;
                }
            }
        }
        if (!reached_zero) return;

        // Reap orphan if nlink == 0!
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const ok = keyspace.orphanKey(self.ns_id, ino);
        const orphan_marker = try tx.get(self.gpa, &ok);
        if (orphan_marker == null) return;
        self.gpa.free(orphan_marker.?);

        var phys_to_unlink: ?struct { backend_id: u32, key: []u8 } = null;
        defer if (phys_to_unlink) |p| self.gpa.free(p.key);
        if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
            defer self.gpa.free(raw_b);
            const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
            const should_unlink = if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0)
                try self.releaseCowRefInTx(&tx, b.backend_id, b.physical_key)
            else
                true;
            if (should_unlink) {
                phys_to_unlink = .{
                    .backend_id = b.backend_id,
                    .key = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                };
            }
            const bk = keyspace.bindingKey(self.ns_id, ino);
            try tx.delete(&bk);
        }
        const ik = keyspace.inodeKey(self.ns_id, ino);
        try tx.delete(&ik);
        try tx.delete(&ok);
        _ = try tx.commit();

        if (phys_to_unlink) |p| {
            if (self.findBackendById(p.backend_id)) |be| {
                be.driver.unlinkNative(io, p.key) catch {};
            }
        }
    }

    pub fn read(self: *PosixFs, io: Io, ino: u64, offset: u64, dst: []u8) errors.Error!usize {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        if (dst.len == 0) return 0;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        if (offset >= rec.size) return 0;
        const max_read: usize = @intCast(@min(@as(u64, dst.len), rec.size - offset));
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse {
            @memset(dst[0..max_read], 0);
            return max_read;
        };
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, b.backend_id);
        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;
        if ((b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0) {
            var exts = try overlay.loadExtents(&tx, self.gpa, self.ns_id, ino);
            defer exts.deinit(self.gpa);
            const BaseCtx = struct {
                driver: backend_mod.Backend,
                key: []const u8,
                fn readBase(ctx: *anyopaque, io_arg: Io, off: u64, out: []u8) errors.Error!usize {
                    const c: *@This() = @ptrCast(@alignCast(ctx));
                    return c.driver.readRange(io_arg, c.key, off, out);
                }
            };
            const WalCtx = struct {
                fs: *const PosixFs,
                fn readWal(ctx: *anyopaque, io_arg: Io, node_id: u64, off: u64, out: []u8) errors.Error!usize {
                    const c: *@This() = @ptrCast(@alignCast(ctx));
                    return c.fs.readWalExtent(io_arg, node_id, off, out);
                }
            };
            var bctx: BaseCtx = .{ .driver = be.driver, .key = b.physical_key };
            var wctx: WalCtx = .{ .fs = self };
            return overlay.composeRead(io, &bctx, BaseCtx.readBase, &wctx, WalCtx.readWal, exts.items, b.backend_size, rec.size, offset, dst[0..max_read]);
        }
        const n = try be.driver.readRange(io, b.physical_key, offset, dst[0..max_read]);
        if (n < max_read) @memset(dst[n..max_read], 0); // POSIX sparse zero fill up to rec.size
        return max_read;
    }

    pub fn write(self: *PosixFs, io: Io, ino: u64, offset: u64, src: []const u8, kill_suidgid: bool) errors.Error!usize {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (src.len == 0) return 0;
        try self.breakCowIfNeeded(io, ino);
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0 and offset < rec.size) return error.PermissionDenied;

        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return error.InputOutput;
        defer self.gpa.free(raw_b);
        var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, b.backend_id);
        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;

        const target_end = offset + src.len;
        if (target_end > rec.size) {
            // Check hard quota BEFORE mutating WAL or native backend (zero hard overage!).
            try self.quotaMgr().checkAndChargeInTx(&tx, rec.uid, rec.gid, rec.projid, rec.uid, @intCast(target_end - rec.size), 0);
        }

        const written: usize = if (!be.driver.capabilities().supports_random_write and self.wal != null) blk: {
            // Sub-millisecond NVMe O_DIRECT WAL commit + TiKV Extent Overlay!
            const wref = try self.wal.?.appendWrite(io, ino, offset, src, b.materialization_gen);
            try overlay.applyOverlay(&tx, self.gpa, self.ns_id, ino, .{
                .kind = .wal_data,
                .range_start = offset,
                .range_end = offset + src.len,
                .wal_node_id = wref.wal_node_id,
                .wal_data_offset = wref.wal_data_offset,
                .lsn = wref.lsn,
            });
            b.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
            b.materialization_gen += 1;
            try self.saveBindingInTx(&tx, ino, b);
            const qk = keyspace.materializeQueueKey(self.ns_id, ino);
            try tx.put(&qk, &.{1});
            break :blk src.len;
        } else blk: {
            const w = try be.driver.writeRange(io, b.physical_key, offset, src);
            b.backend_size = @max(b.backend_size, offset + w);
            b.backend_mtime_ns = now;
            try self.saveBindingInTx(&tx, ino, b);
            break :blk w;
        };

        const new_end = offset + written;
        if (new_end > rec.size) {
            rec.size = new_end;
            rec.alloc_bytes = @max(rec.alloc_bytes, new_end);
            rec.size_epoch += 1;
        }
        rec.mtime_ns = now;
        rec.ctime_ns = now;
        if (kill_suidgid) self.clearKillPriv(&tx, ino, &rec);
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
        return written;
    }

    pub fn fsync(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return;
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        if (self.findBackendById(b.backend_id)) |be| {
            try be.driver.fsyncNative(io, b.physical_key);
        }
    }

    pub fn fallocate(self: *PosixFs, io: Io, ino: u64, mode: u32, offset: u64, len: u64) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (len == 0) return error.InvalidArgument;
        try self.breakCowIfNeeded(io, ino);
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return error.InputOutput;
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;

        if ((mode & FALLOC_FL_PUNCH_HOLE) != 0) {
            if ((mode & FALLOC_FL_KEEP_SIZE) == 0) return error.NotSupported;
            if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0) return error.PermissionDenied;
            if (!be.driver.capabilities().supports_random_write and self.wal != null) {
                var mb = b;
                const lsn = try self.wal.?.appendControl(io, .punch_hole, ino, offset, len, mb.materialization_gen);
                try overlay.applyOverlay(&tx, self.gpa, self.ns_id, ino, .{
                    .kind = .zero_hole,
                    .range_start = offset,
                    .range_end = offset + len,
                    .lsn = lsn,
                });
                mb.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                mb.materialization_gen += 1;
                try self.saveBindingInTx(&tx, ino, mb);
                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                try tx.put(&qk, &.{1});
            } else {
                try be.driver.punchHoleNative(io, b.physical_key, offset, len);
            }
        } else {
            const end_off = offset + len;
            if ((mode & FALLOC_FL_ZERO_RANGE) != 0) {
                try be.driver.punchHoleNative(io, b.physical_key, offset, len);
            }
            if ((mode & FALLOC_FL_KEEP_SIZE) == 0 and end_off > rec.size) {
                try be.driver.truncateNative(io, b.physical_key, end_off);
                rec.size = end_off;
                rec.size_epoch += 1;
            }
            rec.alloc_bytes = @max(rec.alloc_bytes, end_off);
        }
        rec.mtime_ns = now;
        rec.ctime_ns = now;
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
    }

    pub fn setxattr(self: *PosixFs, io: Io, ino: u64, name: []const u8, value: []const u8, flags: u32) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        try self.putXattrInTx(&tx, ino, name, value, flags);
        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
    }

    pub fn getxattr(self: *PosixFs, io: Io, gpa: Allocator, ino: u64, name: []const u8) errors.Error![]u8 {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        _ = try self.loadInode(&tx, ino);
        return self.getXattrInTx(&tx, gpa, ino, name);
    }

    pub fn listxattr(self: *PosixFs, io: Io, gpa: Allocator, ino: u64) errors.Error![]u8 {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        _ = try self.loadInode(&tx, ino);
        const xpfx = keyspace.xattrPrefix(self.ns_id, ino);
        var xend_buf: [16]u8 = undefined;
        const xend = keyspace.prefixEnd(&xpfx, &xend_buf).?;
        var scan = try tx.scan(self.gpa, &xpfx, xend, 1024);
        defer scan.deinit(self.gpa);

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        for (scan.items.items) |kv| {
            const dec = try decodeXattr(kv.value);
            // Hide internal system.gfs.* keys from user listxattr.
            if (std.mem.startsWith(u8, dec.name, "system.gfs.")) continue;
            out.appendSlice(gpa, dec.name) catch return error.OutOfMemory;
            out.append(gpa, 0) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
    }

    pub fn removexattr(self: *PosixFs, io: Io, ino: u64, name: []const u8) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        try self.removeXattrInTx(&tx, ino, name);
        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
    }

    pub fn setInodeFlags(self: *PosixFs, io: Io, ino: u64, flags: u32, projid: ?u32) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        var tx = try self.store.begin(io, .{});
        errdefer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        rec.flags = flags;
        if (projid) |pid| rec.projid = pid;
        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
    }

    /// Resolve a canonical `/a/b/c` path into its `StatResult` (returns `FileNotFound` on missing).
    pub fn resolvePath(self: *PosixFs, io: Io, canonical_path: []const u8) errors.Error!StatResult {
        var cur = try self.getattr(io, keyspace.ROOT_INO);
        if (std.mem.eql(u8, canonical_path, "/")) return cur;
        var it = std.mem.splitScalar(u8, std.mem.trim(u8, canonical_path, "/"), '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            cur = try self.lookup(io, cur.ino, seg);
        }
        return cur;
    }

    /// Load owned `BackendBinding` metadata for inspector / File Manager UI display.
    pub fn getBindingOwned(self: *PosixFs, io: Io, gpa: Allocator, ino: u64) errors.Error!?OwnedBinding {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const raw = (try self.loadBindingRaw(&tx, ino)) orelse return null;
        defer self.gpa.free(raw);
        const b = keyspace.BackendBinding.decode(raw) catch return error.Corrupt;
        const pk = gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory;
        errdefer gpa.free(pk);
        const dp = gpa.dupe(u8, b.desired_path) catch return error.OutOfMemory;
        errdefer gpa.free(dp);
        const et = gpa.dupe(u8, b.etag) catch return error.OutOfMemory;
        return .{
            .backend_id = b.backend_id,
            .flags = b.flags,
            .backend_size = b.backend_size,
            .backend_mtime_ns = b.backend_mtime_ns,
            .materialization_gen = b.materialization_gen,
            .physical_key = pk,
            .desired_path = dp,
            .etag = et,
        };
    }

    /// List all user-visible `(name, value)` extended attributes for Inspector display.
    pub fn listXattrsOwned(self: *PosixFs, io: Io, gpa: Allocator, ino: u64) errors.Error!std.ArrayList(OwnedXattr) {
        var out: std.ArrayList(OwnedXattr) = .empty;
        errdefer {
            for (out.items) |x| x.deinit(gpa);
            out.deinit(gpa);
        }
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        _ = try self.loadInode(&tx, ino);
        const xpfx = keyspace.xattrPrefix(self.ns_id, ino);
        var xend_buf: [16]u8 = undefined;
        const xend = keyspace.prefixEnd(&xpfx, &xend_buf).?;
        var scan = try tx.scan(self.gpa, &xpfx, xend, 256);
        defer scan.deinit(self.gpa);
        for (scan.items.items) |kv| {
            const dec = try decodeXattr(kv.value);
            if (std.mem.startsWith(u8, dec.name, "system.gfs.")) continue;
            const n = gpa.dupe(u8, dec.name) catch return error.OutOfMemory;
            errdefer gpa.free(n);
            const v = gpa.dupe(u8, dec.value) catch return error.OutOfMemory;
            out.append(gpa, .{ .name = n, .value = v }) catch {
                gpa.free(v);
                return error.OutOfMemory;
            };
        }
        return out;
    }

    /// Decrement TiKV CoW refcount for `(backend_id, physical_key)` inside `tx`.
    /// Returns `true` iff refcount reached 0 and caller should unlink the native object.
    fn releaseCowRefInTx(self: *PosixFs, tx: *store_mod.Tx, backend_id: u32, physical_key: []const u8) errors.Error!bool {
        const ck = keyspace.cowRefKey(self.ns_id, backend_id, checksum.hash64(physical_key));
        const raw = (try tx.get(self.gpa, &ck)) orelse return true;
        defer self.gpa.free(raw);
        if (raw.len != 8) return true;
        const cur = std.mem.readInt(u64, raw[0..8], .little);
        if (cur <= 1) {
            try tx.delete(&ck);
            return true;
        }
        try tx.put(&ck, &intToLe(u64, cur - 1));
        return false;
    }

    /// Break CoW sharing before mutating `ino` (`write`, `truncate`, `fallocate`):
    /// streams the shared native file/object to a private native key (preserving
    /// 100% native readability for both clones!), clears `BINDING_FLAG_COW_SHARED`,
    /// and decrements the shared physical refcount atomically in TiKV.
    pub fn breakCowIfNeeded(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        const b_opt = try self.getBindingOwned(io, self.gpa, ino);
        if (b_opt == null) return;
        defer b_opt.?.deinit(self.gpa);
        const b = b_opt.?;
        if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) return;

        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;
        const st = try self.getattr(io, ino);

        // Choose clean private native key: prefer `desired_path` when distinct from shared `physical_key`.
        const priv_key = if (b.desired_path.len > 0 and !std.mem.eql(u8, b.desired_path, b.physical_key))
            self.gpa.dupe(u8, b.desired_path) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.gpa, "{s}.cow-{x}", .{ b.physical_key, ino }) catch return error.OutOfMemory;
        defer self.gpa.free(priv_key);

        // Materialize private native copy in bounded 256 KiB chunks (zero whole-file RAM!).
        try be.driver.createNative(io, priv_key, st.rec.mode & 0o777);
        errdefer be.driver.unlinkNative(io, priv_key) catch {};

        if (st.rec.size > 0) {
            const csz: usize = @intCast(@min(st.rec.size, 256 * 1024));
            const buf = self.gpa.alloc(u8, csz) catch return error.OutOfMemory;
            defer self.gpa.free(buf);
            var off: u64 = 0;
            while (off < st.rec.size) {
                const want: usize = @intCast(@min(@as(u64, buf.len), st.rec.size - off));
                const got = try be.driver.readRange(io, b.physical_key, off, buf[0..want]);
                if (got == 0) break;
                _ = try be.driver.writeRange(io, priv_key, off, buf[0..got]);
                off += got;
            }
        }
        be.driver.fsyncNative(io, priv_key) catch {};

        // Atomically re-point `ino` to `priv_key`, clear COW_SHARED, and release old refcount!
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const bk = keyspace.bindingKey(self.ns_id, ino);
        const ck = keyspace.cowRefKey(self.ns_id, b.backend_id, checksum.hash64(b.physical_key));
        try tx.lockKeys(self.gpa, &.{ &bk, &ck });

        const fresh_raw = (try self.loadBindingRaw(&tx, ino)) orelse return error.StaleHandle;
        defer self.gpa.free(fresh_raw);
        var fresh_b = keyspace.BackendBinding.decode(fresh_raw) catch return error.Corrupt;
        if ((fresh_b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) {
            // Concurrent writer already broke CoW on this inode.
            tx.deinit();
            be.driver.unlinkNative(io, priv_key) catch {};
            return;
        }

        const old_phys = self.gpa.dupe(u8, fresh_b.physical_key) catch return error.OutOfMemory;
        defer self.gpa.free(old_phys);
        const reap_old = try self.releaseCowRefInTx(&tx, fresh_b.backend_id, old_phys);

        fresh_b.flags &= ~keyspace.BINDING_FLAG_COW_SHARED;
        fresh_b.physical_key = priv_key;
        fresh_b.backend_size = st.rec.size;
        fresh_b.backend_mtime_ns = nowNs();
        try self.saveBindingInTx(&tx, ino, fresh_b);
        _ = try tx.commit();

        if (reap_old) {
            be.driver.unlinkNative(io, old_phys) catch {};
        }
        stats.cow_breaks.inc();
    }

    /// Instant O(1) Copy-on-Write Clone (`charter §7.4`):
    ///   - Same-backend clean regular file: shares `physical_key` via TiKV `cowRefKey`
    ///     with `BINDING_FLAG_COW_SHARED` (zero data bytes copied — instant even on
    ///     100 GiB S3 checkpoints!).
    ///   - Dirty-overlay or cross-backend source: gracefully falls back to streaming
    ///     byte copy so `dgfs clone` / Web UI Clone always succeeds across backends.
    pub fn cloneFile(
        self: *PosixFs,
        io: Io,
        ctx: CallerCtx,
        src_ino: u64,
        dst_parent_ino: u64,
        dst_name: []const u8,
    ) errors.Error!StatResult {
        if (dst_name.len == 0 or dst_name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        const ppath = try self.getDirPath(io, dst_parent_ino);
        defer self.gpa.free(ppath);
        const full_dst = try self.joinPath(ppath, dst_name);
        defer self.gpa.free(full_dst);
        const route = self.routePath(full_dst);
        const dst_be_id: u32 = if (route) |r| r.backend_id else 0;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_dst, if (dst_be_id > 0) dst_be_id else null);

        const src_st = try self.getattr(io, src_ino);
        if ((src_st.rec.mode & linux.S.IFMT) != linux.S.IFREG) return error.IsDir;

        const src_b_opt = try self.getBindingOwned(io, self.gpa, src_ino);
        defer if (src_b_opt) |b| b.deinit(self.gpa);

        // Fast-path O(1) CoW when source is clean and destination routes to the SAME backend!
        if (src_b_opt) |sb| {
            const is_dirty = (sb.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0;
            if (!is_dirty and route != null and route.?.backend_id == sb.backend_id and route.?.rel_path.len > 0) {
                const now = nowNs();
                var tx = try self.store.begin(io, .{ .pessimistic = true });
                errdefer tx.deinit();

                const pk = keyspace.inodeKey(self.ns_id, dst_parent_ino);
                const sk = keyspace.bindingKey(self.ns_id, src_ino);
                const ck = keyspace.cowRefKey(self.ns_id, sb.backend_id, checksum.hash64(sb.physical_key));
                try tx.lockKeys(self.gpa, &.{ &pk, &sk, &ck });

                var parent = try self.loadInode(&tx, dst_parent_ino);
                if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
                if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
                if ((try self.findDentry(&tx, dst_parent_ino, dst_name)) != null) return error.PathAlreadyExists;

                // Bump shared physical object refcount (initial 2 for src+dst, else cur+1).
                const cur_ref: u64 = if (try tx.get(self.gpa, &ck)) |raw_r| blk: {
                    defer self.gpa.free(raw_r);
                    break :blk if (raw_r.len == 8) std.mem.readInt(u64, raw_r[0..8], .little) else 1;
                } else 1;
                try tx.put(&ck, &intToLe(u64, cur_ref + 1));

                // Mark source binding COW_SHARED as well.
                var upd_src = sb.view();
                upd_src.flags |= keyspace.BINDING_FLAG_COW_SHARED;
                try self.saveBindingInTx(&tx, src_ino, upd_src);

                const dst_ino = self.mintChildIno(dst_parent_ino, parent.dir_depth, false);
                const eff_gid = if ((parent.mode & linux.S.ISGID) != 0) parent.gid else ctx.gid;
                const eff_proj = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) parent.projid else 0;
                try self.quotaMgr().checkAndChargeInTx(&tx, ctx.uid, eff_gid, eff_proj, ctx.uid, @intCast(src_st.rec.size), 1);

                const dst_rec: keyspace.InodeRecord = .{
                    .dir_depth = parent.dir_depth +| 1,
                    .mode = linux.S.IFREG | (src_st.rec.mode & 0o777),
                    .uid = ctx.uid,
                    .gid = eff_gid,
                    .nlink = 1,
                    .flags = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) keyspace.INODE_FLAG_PROJINHERIT else 0,
                    .projid = eff_proj,
                    .backend_id = sb.backend_id,
                    .size = src_st.rec.size,
                    .alloc_bytes = src_st.rec.alloc_bytes,
                    .atime_ns = now,
                    .mtime_ns = now,
                    .ctime_ns = now,
                    .btime_ns = now,
                    .generation = 1,
                };
                try self.saveInode(&tx, dst_ino, dst_rec);
                try self.saveBindingInTx(&tx, dst_ino, .{
                    .backend_id = sb.backend_id,
                    .flags = keyspace.BINDING_FLAG_COW_SHARED,
                    .backend_size = sb.backend_size,
                    .backend_mtime_ns = sb.backend_mtime_ns,
                    .materialization_gen = 1,
                    .physical_key = sb.physical_key,
                    .desired_path = route.?.rel_path,
                    .etag = sb.etag,
                });
                try self.insertDentry(&tx, dst_parent_ino, dst_name, dst_ino, linux.DT.REG);

                parent.dir_epoch += 1;
                parent.mtime_ns = now;
                parent.ctime_ns = now;
                try self.saveInode(&tx, dst_parent_ino, parent);
                _ = try tx.commit();

                stats.cow_clones.inc();
                return .{ .ino = dst_ino, .rec = dst_rec };
            }
        }

        // Fallback: streaming byte copy (handles dirty-overlay or cross-backend clone!).
        const created = try self.create(io, ctx, dst_parent_ino, dst_name, src_st.rec.mode & 0o777, 0);
        if (src_st.rec.size > 0) {
            const csz: usize = @intCast(@min(src_st.rec.size, 256 * 1024));
            const buf = self.gpa.alloc(u8, csz) catch return error.OutOfMemory;
            defer self.gpa.free(buf);
            var off: u64 = 0;
            while (off < src_st.rec.size) {
                const want: usize = @intCast(@min(@as(u64, buf.len), src_st.rec.size - off));
                const got = try self.read(io, src_ino, off, buf[0..want]);
                if (got == 0) break;
                _ = try self.write(io, created.ino, off, buf[0..got], false);
                off += got;
            }
        }
        return self.getattr(io, created.ino);
    }

    /// Opportunistic O(1) CoW fast-path for whole-file `FUSE_COPY_FILE_RANGE`
    /// onto an empty file on the same backend. Returns `copied_bytes` if CoW
    /// succeeded, or `null` to fall through to normal byte-range streaming.
    pub fn tryCowCopyFileRange(self: *PosixFs, io: Io, src_ino: u64, dst_ino: u64, off_in: u64, off_out: u64, len: u64) errors.Error!?u64 {
        if (src_ino == dst_ino or off_in != 0 or off_out != 0) return null;
        const src_st = try self.getattr(io, src_ino);
        const dst_st = try self.getattr(io, dst_ino);
        if (src_st.rec.size == 0 or dst_st.rec.size != 0 or len < src_st.rec.size) return null;

        const sb_opt = try self.getBindingOwned(io, self.gpa, src_ino);
        if (sb_opt == null) return null;
        defer sb_opt.?.deinit(self.gpa);
        const sb = sb_opt.?;

        const db_opt = try self.getBindingOwned(io, self.gpa, dst_ino);
        if (db_opt == null) return null;
        defer db_opt.?.deinit(self.gpa);
        const db = db_opt.?;

        if (sb.backend_id != db.backend_id) return null;
        if ((sb.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0) return null;
        if ((db.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_COW_SHARED)) != 0) return null;

        const now = nowNs();
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();

        const ik_d = keyspace.inodeKey(self.ns_id, dst_ino);
        const bk_s = keyspace.bindingKey(self.ns_id, src_ino);
        const bk_d = keyspace.bindingKey(self.ns_id, dst_ino);
        const ck = keyspace.cowRefKey(self.ns_id, sb.backend_id, checksum.hash64(sb.physical_key));
        try tx.lockKeys(self.gpa, &.{ &ik_d, &bk_s, &bk_d, &ck });

        var drec = try self.loadInode(&tx, dst_ino);
        if (drec.size != 0) return null;
        try self.quotaMgr().checkAndChargeInTx(&tx, drec.uid, drec.gid, drec.projid, drec.uid, @intCast(src_st.rec.size), 0);

        const cur_ref: u64 = if (try tx.get(self.gpa, &ck)) |raw_r| blk: {
            defer self.gpa.free(raw_r);
            break :blk if (raw_r.len == 8) std.mem.readInt(u64, raw_r[0..8], .little) else 1;
        } else 1;
        try tx.put(&ck, &intToLe(u64, cur_ref + 1));

        var upd_src = sb.view();
        upd_src.flags |= keyspace.BINDING_FLAG_COW_SHARED;
        try self.saveBindingInTx(&tx, src_ino, upd_src);

        try self.saveBindingInTx(&tx, dst_ino, .{
            .backend_id = sb.backend_id,
            .flags = keyspace.BINDING_FLAG_COW_SHARED,
            .backend_size = sb.backend_size,
            .backend_mtime_ns = sb.backend_mtime_ns,
            .materialization_gen = 1,
            .physical_key = sb.physical_key,
            .desired_path = db.desired_path,
            .etag = sb.etag,
        });

        drec.size = src_st.rec.size;
        drec.alloc_bytes = src_st.rec.alloc_bytes;
        drec.size_epoch += 1;
        drec.mtime_ns = now;
        drec.ctime_ns = now;
        try self.saveInode(&tx, dst_ino, drec);
        _ = try tx.commit();

        // Remove empty pre-created native target placeholder (now sharing `sb.physical_key`!).
        if (!std.mem.eql(u8, db.physical_key, sb.physical_key)) {
            if (self.findBackendById(db.backend_id)) |be| {
                be.driver.unlinkNative(io, db.physical_key) catch {};
            }
        }
        stats.cow_clones.inc();
        return src_st.rec.size;
    }

    pub fn backendMetaById(self: *const PosixFs, backend_id: u32) ?*const backend_mod.OwnedBackendConfig {
        const entry = self.findBackendById(backend_id) orelse return null;
        return &entry.config;
    }
};

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "PosixFs: federated Local + Mounted-NFS native data-in-place, open-unlinked orphans, KILLPRIV_V2, IMMUTABLE, xattrs, and RBAC read-only guard" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp_local = testing.tmpDir(.{});
    defer tmp_local.cleanup();
    const local_root = try tmp_local.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var tmp_nfs = testing.tmpDir(.{});
    defer tmp_nfs.cleanup();
    const nfs_root = try tmp_nfs.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(nfs_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x55));
    const ro_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x66));

    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, root_kp.public_key.toBytes());
    try cp.initCluster(io, root_kp, &.{.{
        .id = 50,
        .name = "readonly-mount",
        .pubkey = ro_kp.public_key.toBytes(),
        .perms = rbac.ROLE_CLIENT_RO,
    }}, now);

    // Register Local FS (/local) and Mounted NFS (/nfs) backends via signed control plane.
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local-fs",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 2,
        .kind = .mounted,
        .name = "nfs-mount",
        .mount_prefix = "/nfs",
        .target = nfs_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xCAFEBABE, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    for (bes.items) |cfg| {
        const mb = try backend_mod.mounted.MountedBackend.open(gpa, cfg.target);
        try fs.attachBackend(cfg, mb.backend());
    }

    // 1. Create /local and /nfs directories + native files inside each!
    const ctx: CallerCtx = .{ .uid = 1000, .gid = 1000, .pid = 42 };
    const d_local = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
    const d_nfs = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "nfs", 0o755);

    const f1 = try fs.create(io, ctx, d_local.ino, "notes.txt", 0o104755, 0); // SUID bit set!
    try fs.open(io, f1.ino, true);
    try testing.expectEqual(@as(usize, 11), try fs.write(io, f1.ino, 0, "hello local", true));
    try fs.fsync(io, f1.ino);

    // Verify KILLPRIV_V2 cleared SUID bit on write!
    const st1 = try fs.getattr(io, f1.ino);
    try testing.expectEqual(@as(u32, 0), st1.rec.mode & linux.S.ISUID);

    // Verify native data-in-place: file physically exists right inside `local_root/notes.txt`!
    const native_bytes = try tmp_local.dir.readFileAlloc(io, "notes.txt", gpa, .limited(1024));
    defer gpa.free(native_bytes);
    try testing.expectEqualStrings("hello local", native_bytes);

    // 2. Write a file in `/nfs/shared.dat` -> physically exists inside `nfs_root/shared.dat`!
    const f2 = try fs.create(io, ctx, d_nfs.ino, "shared.dat", 0o100644, 0);
    _ = try fs.write(io, f2.ino, 0, "nfs-payload", false);
    const native_nfs = try tmp_nfs.dir.readFileAlloc(io, "shared.dat", gpa, .limited(1024));
    defer gpa.free(native_nfs);
    try testing.expectEqualStrings("nfs-payload", native_nfs);

    // 3. Open-unlinked orphan: unlink while open -> still readable until release!
    try fs.unlink(io, d_local.ino, "notes.txt");
    try testing.expectError(error.FileNotFound, fs.lookup(io, d_local.ino, "notes.txt"));
    var rbuf: [32]u8 = undefined;
    const rn = try fs.read(io, f1.ino, 0, &rbuf);
    try testing.expectEqualStrings("hello local", rbuf[0..rn]);
    try fs.release(io, f1.ino);
    try testing.expectError(error.FileNotFound, fs.getattr(io, f1.ino));

    // 4. Xattrs, symlinks, IMMUTABLE flag enforcement, readdir!
    try fs.setxattr(io, f2.ino, "user.team", "storage", XATTR_CREATE);
    try testing.expectError(error.PathAlreadyExists, fs.setxattr(io, f2.ino, "user.team", "x", XATTR_CREATE));
    const xv = try fs.getxattr(io, gpa, f2.ino, "user.team");
    defer gpa.free(xv);
    try testing.expectEqualStrings("storage", xv);

    const sym = try fs.symlink(io, ctx, d_nfs.ino, "link-to-shared", "shared.dat");
    const tgt = try fs.readlink(io, gpa, sym.ino);
    defer gpa.free(tgt);
    try testing.expectEqualStrings("shared.dat", tgt);

    try fs.setInodeFlags(io, f2.ino, keyspace.INODE_FLAG_IMMUTABLE, 42);
    try testing.expectError(error.PermissionDenied, fs.write(io, f2.ino, 0, "denied", false));
    try testing.expectError(error.PermissionDenied, fs.unlink(io, d_nfs.ino, "shared.dat"));

    var rd = try fs.readdir(io, gpa, d_nfs.ino, 0, 32);
    defer rd.deinit(gpa);
    try testing.expectEqual(@as(usize, 4), rd.entries.items.len); // ., .., shared.dat, link-to-shared

    // 5. RBAC read-only mount (`principal_id = 50`) can READ `/nfs/shared.dat` (when backend 2 is attached)
    //    and is REFUSED on writes, AND does NOT see `/local` (unattached backend 1)!
    const pol_ro = try cp.loadVerifiedPolicy(io, 1, now);
    var fs_ro = try PosixFs.init(gpa, kv.metaStore(), 1, 0xCAFEBABE, 50, pol_ro);
    defer fs_ro.deinit();
    const nfs_cfg_ro = try backend_mod.OwnedBackendConfig.fromView(gpa, .{
        .backend_id = 2,
        .kind = .mounted,
        .name = "nfs-mount",
        .mount_prefix = "/nfs",
        .target = nfs_root,
    });
    const mb_nfs_ro = try backend_mod.mounted.MountedBackend.open(gpa, nfs_root);
    try fs_ro.attachBackend(nfs_cfg_ro, mb_nfs_ro.backend());

    // Client without local disk does NOT see `/local` in lookup or readdir!
    try testing.expectError(error.FileNotFound, fs_ro.lookup(io, keyspace.ROOT_INO, "local"));
    var ro_root = try fs_ro.readdir(io, gpa, keyspace.ROOT_INO, 0, 16);
    defer ro_root.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), ro_root.entries.items.len); // ., .., nfs (NOT local!)

    const ro_st = try fs_ro.lookup(io, d_nfs.ino, "shared.dat");
    try testing.expectEqual(f2.ino, ro_st.ino);
    try testing.expectError(error.PermissionDenied, fs_ro.create(io, ctx, d_nfs.ino, "forbidden.txt", 0o644, 0));
}

test "PosixFs: instant O(1) CoW clone, safe unlink of original, and CoW-break isolation on write" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x71));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, root_kp.public_key.toBytes());
    try cp.initCluster(io, root_kp, &.{}, now);
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xC0F0001, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 1000, .gid = 1000, .pid = 1 };
    const d = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
    const orig = try fs.create(io, ctx, d.ino, "ckpt.bin", 0o644, 0);
    _ = try fs.write(io, orig.ino, 0, "hello-cow-world!", false);

    // 1. Instant O(1) CoW clone -> zero physical bytes duplicated!
    const clone1 = try fs.cloneFile(io, ctx, orig.ino, d.ino, "ckpt-copy1.bin");
    try testing.expectEqual(@as(u64, 16), clone1.rec.size);
    const b1 = (try fs.getBindingOwned(io, gpa, clone1.ino)).?;
    defer b1.deinit(gpa);
    try testing.expect((b1.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0);
    try testing.expectEqualStrings("ckpt.bin", b1.physical_key);
    try testing.expectEqualStrings("ckpt-copy1.bin", b1.desired_path);

    // 2. Unlink original -> shared physical file MUST survive for clone1!
    try fs.unlink(io, d.ino, "ckpt.bin");
    var rbuf: [32]u8 = undefined;
    const n1 = try fs.read(io, clone1.ino, 0, &rbuf);
    try testing.expectEqualStrings("hello-cow-world!", rbuf[0..n1]);

    // 3. Second CoW clone + write mutation triggers CoW break -> sibling untouched!
    const clone2 = try fs.cloneFile(io, ctx, clone1.ino, d.ino, "ckpt-copy2.bin");
    _ = try fs.write(io, clone2.ino, 0, "MUTATED", false);

    const n_c1 = try fs.read(io, clone1.ino, 0, &rbuf);
    try testing.expectEqualStrings("hello-cow-world!", rbuf[0..n_c1]);
    const n_c2 = try fs.read(io, clone2.ino, 0, &rbuf);
    try testing.expectEqualStrings("MUTATEDow-world!", rbuf[0..n_c2]);

    // Verify clone2 now owns its own private native key (`ckpt-copy2.bin`)!
    const b2 = (try fs.getBindingOwned(io, gpa, clone2.ino)).?;
    defer b2.deinit(gpa);
    try testing.expect((b2.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0);
    try testing.expectEqualStrings("ckpt-copy2.bin", b2.physical_key);
}
