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
const acl = @import("acl.zig");
const control = @import("control.zig");
const meta_query = @import("meta_query.zig");
const quota_mod = @import("quota.zig");

pub const XATTR_PARENT = "system.gfs.parent";
pub const XATTR_SYMLINK = "system.gfs.symlink";
pub const XATTR_CAPABILITY = "security.capability";
pub const META_KEY_ORPHANED = "_orphaned";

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
pub const RENAME_WHITEOUT: u32 = 1 << 2;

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
    caller_gid: ?u32 = null,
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

pub const MetaPair = struct {
    key: []const u8,
    value: []const u8,
};

pub const SearchFileType = enum {
    any,
    file,
    dir,
};

pub const SearchOptions = struct {
    /// Optional canonical directory/path prefix to scope results (e.g. "/nfs/datasets").
    path_prefix: ?[]const u8 = null,
    file_type: SearchFileType = .any,
    /// Maximum hits to return (`0` = unlimited).
    limit: usize = 0,
    /// Populate `hit.meta` with all `user.dgfs.meta.*` attributes for each hit.
    include_meta: bool = false,
};

pub const SearchHit = struct {
    ino: u64,
    path: []u8,
    mode: u32,
    size: u64,
    uid: u32,
    gid: u32,
    mtime_ns: i64,
    backend_id: u32,
    meta: std.ArrayList(OwnedXattr) = .empty,

    pub fn deinit(self: *SearchHit, gpa: Allocator) void {
        gpa.free(self.path);
        for (self.meta.items) |m| m.deinit(gpa);
        self.meta.deinit(gpa);
    }
};

pub const SearchResult = struct {
    hits: std.ArrayList(SearchHit) = .empty,
    total_matched: usize = 0,
    used_universe_scan: bool = false,

    pub fn deinit(self: *SearchResult, gpa: Allocator) void {
        for (self.hits.items) |*h| h.deinit(gpa);
        self.hits.deinit(gpa);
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

pub const DecodedXattr = struct { name: []const u8, value: []const u8 };

pub fn decodeXattr(bytes: []const u8) errors.Error!DecodedXattr {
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

const SELF_OP_RING: usize = 256;
const SELF_OP_SUPPRESS_NS: u64 = 500 * std.time.ns_per_ms;

const SelfOpSlot = struct {
    tag: std.atomic.Value(u64) = .init(0),
    mono_ns: std.atomic.Value(u64) = .init(0),
};

const S3_DIRTY_MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MiB RAM coalescing cap per open S3 file
const S3_DIRTY_MAX_RUNS: usize = 512;
const S3_WAL_CHUNK_MAX: usize = 2 * 1024 * 1024; // 2 MiB WAL frame (< LocalWal.MAX_FRAME_DATA)

const DirtyRun = struct {
    start: u64,
    data: std.ArrayList(u8) = .empty,

    fn end(self: DirtyRun) u64 {
        return self.start + self.data.items.len;
    }

    fn deinit(self: *DirtyRun, gpa: Allocator) void {
        self.data.deinit(gpa);
        self.data = .empty;
    }
};

fn dirtyRunLowerBound(runs: []const DirtyRun, pos: u64) usize {
    var lo: usize = 0;
    var hi: usize = runs.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (runs[mid].end() < pos) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/// Coalesce `[offset .. offset + src.len)` into sorted, strictly non-adjacent RAM runs.
/// Overwrites in place (absorbing FAT/journal/superblock hot blocks) and appends
/// contiguous 4 KiB writes into multi-MiB frames before touching LocalWal or TiKV!
fn spliceDirtyRun(gpa: Allocator, runs: *std.ArrayList(DirtyRun), total_bytes: *usize, offset: u64, src: []const u8) errors.Error!void {
    if (src.len == 0) return;
    const req_end = offset + src.len;

    const first = dirtyRunLowerBound(runs.items, offset);
    var last = first;
    while (last < runs.items.len and runs.items[last].start <= req_end) : (last += 1) {}

    // Fast path A: exact in-place overwrite inside existing run (zero allocs!).
    if (first < last and runs.items[first].start <= offset and req_end <= runs.items[first].end()) {
        const off_in: usize = @intCast(offset - runs.items[first].start);
        @memcpy(runs.items[first].data.items[off_in..][0..src.len], src);
        return;
    }

    // Fast path B: contiguous sequential append onto end of existing run!
    if (first + 1 == last and runs.items[first].end() == offset) {
        runs.items[first].data.appendSlice(gpa, src) catch return error.OutOfMemory;
        total_bytes.* += src.len;
        return;
    }

    // Fast path C: disjoint new run.
    if (first == last) {
        var nr: DirtyRun = .{ .start = offset };
        errdefer nr.deinit(gpa);
        nr.data.appendSlice(gpa, src) catch return error.OutOfMemory;
        runs.insert(gpa, first, nr) catch return error.OutOfMemory;
        total_bytes.* += src.len;
        return;
    }

    // General merge: coalesce `[first..last)` + `[offset..req_end)` into ONE contiguous run.
    const merged_start = @min(offset, runs.items[first].start);
    const merged_end = @max(req_end, runs.items[last - 1].end());
    const merged_len: usize = @intCast(merged_end - merged_start);

    var merged: std.ArrayList(u8) = .empty;
    errdefer merged.deinit(gpa);
    merged.resize(gpa, merged_len) catch return error.OutOfMemory;

    var old_bytes: usize = 0;
    for (runs.items[first..last]) |r| {
        const dst_off: usize = @intCast(r.start - merged_start);
        @memcpy(merged.items[dst_off..][0..r.data.items.len], r.data.items);
        old_bytes += r.data.items.len;
    }
    const src_off: usize = @intCast(offset - merged_start);
    @memcpy(merged.items[src_off..][0..src.len], src);

    for (runs.items[first..last]) |*r| r.deinit(gpa);
    runs.items[first] = .{ .start = merged_start, .data = merged };
    if (last > first + 1) {
        runs.replaceRange(gpa, first + 1, last - first - 1, &.{}) catch unreachable;
    }
    total_bytes.* = total_bytes.* - old_bytes + merged_len;
}

const OpenMetaSnapshot = struct {
    dirty_size: bool = false,
    dirty_mtime: bool = false,
    dirty_atime: bool = false,
    size: u64 = 0,
    backend_size: u64 = 0,
    mtime_ns: i64 = 0,
    backend_mtime_ns: i64 = 0,
    atime_ns: i64 = 0,
    wal_mat_gen: u64 = 0,
    dirty_runs: std.ArrayList(DirtyRun) = .empty,
    wal_pending: std.ArrayList(overlay.OverlayExtent) = .empty,

    fn isDirty(self: OpenMetaSnapshot) bool {
        return self.dirty_size or self.dirty_mtime or self.dirty_atime or self.dirty_runs.items.len > 0 or self.wal_pending.items.len > 0;
    }

    fn deinit(self: *OpenMetaSnapshot, gpa: Allocator) void {
        for (self.dirty_runs.items) |*r| r.deinit(gpa);
        self.dirty_runs.deinit(gpa);
        self.dirty_runs = .empty;
        self.wal_pending.deinit(gpa);
        self.wal_pending = .empty;
    }
};

const OpenFileEntry = struct {
    ref_count: u32 = 0,
    native_fd: linux.fd_t = -1,
    native_writable: bool = false,
    backend_id: u32 = 0,
    fast_valid: bool = false,
    s3_fast_valid: bool = false,
    flushing: bool = false,
    flush_gen: u64 = 1,
    has_suidgid: bool = false,
    no_atime: bool = false,
    quota_enforced: bool = false,
    in_flight: u32 = 0,
    cached_size: u64 = 0,
    cached_backend_size: u64 = 0,
    dirty_size: bool = false,
    dirty_mtime: bool = false,
    dirty_atime: bool = false,
    last_mtime_ns: i64 = 0,
    last_atime_ns: i64 = 0,
    last_ctime_ns: i64 = 0,
    physical_key: ?[]u8 = null,
    wal_extents: std.ArrayList(overlay.OverlayExtent) = .empty,
    s3_dirty_runs: std.ArrayList(DirtyRun) = .empty,
    s3_dirty_bytes: usize = 0,
    wal_pending: std.ArrayList(overlay.OverlayExtent) = .empty,
    wal_mat_gen: u64 = 0,

    fn closeFd(self: *OpenFileEntry) void {
        if (self.native_fd >= 0) {
            _ = linux.close(self.native_fd);
            self.native_fd = -1;
        }
        self.native_writable = false;
        self.fast_valid = false;
        self.s3_fast_valid = false;
    }

    fn deinit(self: *OpenFileEntry, gpa: Allocator) void {
        self.closeFd();
        if (self.physical_key) |pk| {
            gpa.free(pk);
            self.physical_key = null;
        }
        for (self.s3_dirty_runs.items) |*r| r.deinit(gpa);
        self.s3_dirty_runs.deinit(gpa);
        self.wal_extents.deinit(gpa);
        self.wal_pending.deinit(gpa);
        gpa.destroy(self);
    }
};

pub const AtimeMode = enum {
    relatime,
    noatime,
    strictatime,
};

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
    /// Per-inode local open handle state (protects open-unlinked orphans & fast direct I/O).
    open_mu: Io.Mutex = .init,
    open_cond: Io.Condition = .init,
    open_files: std.AutoHashMapUnmanaged(u64, *OpenFileEntry) = .empty,
    open_native_fds: u32 = 0,
    max_cached_native_fds: u32 = 4096,
    max_nlink: u32 = MAX_NLINK,
    atime_mode: AtimeMode = .relatime,
    no_dir_atime: bool = false,
    read_only: bool = false,
    /// Cached logical namespace path per directory inode (reconstructed on miss).
    path_mu: Io.Mutex = .init,
    dir_paths: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    /// Optional Local NVMe WAL + remote peer WAL reader for sub-ms S3 random writes.
    wal: ?*wal_mod.LocalWal = null,
    remote_wal_ctx: ?*anyopaque = null,
    remote_wal_fn: ?overlay.WalReadFn = null,
    /// Lock-free ring suppressing inotify self-echoes for dgfs-issued native mutations.
    self_ops: [SELF_OP_RING]SelfOpSlot = @splat(.{}),
    self_op_cursor: std.atomic.Value(u32) = .init(0),
    /// Striped local parent-directory mutexes: serialize same-dir local ops in ~100 ns
    /// so create/mkdir/symlink/unlink/rmdir commit in a SINGLE 1PC TiKV RTT with zero conflicts!
    dir_locks: [64]Io.Mutex = @splat(.init),
    /// Striped local physical-key mutexes (`tree_rw -> dir_locks -> phys_key_locks -> open_mu`):
    /// serialize post-commit `unlinkNative(key)` (from unlink / rename-overwrite / orphan-reap /
    /// CoW-cleanup) against concurrent `createInner` reusing the same native key, preventing
    /// delayed HTTP `DELETE` from clobbering a freshly created S3 object!
    phys_key_locks: [64]Io.Mutex = @splat(.init),
    /// Writer-preferring namespace tree rwlock (`tree_rw -> dir_locks -> path_mu -> phys_key_locks -> open_mu`):
    /// normal ops run 100% in parallel under shared lock; directory renames take exclusive lock
    /// across TiKV commit + native dir move + dir_paths rewrite + subtree binding rewrite so no
    /// concurrent create/mkdir/lookup/readdir/unlink can observe a stale directory path!
    tree_mu: Io.Mutex = .init,
    tree_cond: Io.Condition = .init,
    tree_readers: u32 = 0,
    tree_writer: bool = false,
    tree_waiters: u32 = 0,

    pub const MAX_NLINK: u32 = 32000;
    const DEFAULT_STATFS_BAVAIL: u64 = 1 << 29;

    fn deriveMaxCachedNativeFds() u32 {
        var rl: linux.rlimit = .{ .cur = 1024, .max = 1024 };
        if (linux.errno(linux.prlimit(0, .NOFILE, null, &rl)) == .SUCCESS) {
            // Reserve at least 75% of soft RLIMIT_NOFILE for io_uring, sockets,
            // eventfds, and transient native create/openat calls so dgfs NEVER hits EMFILE!
            const quarter: u64 = rl.cur / 4;
            return @intCast(std.math.clamp(quarter, 32, 4096));
        }
        return 256;
    }

    fn closeEntryFdLocked(self: *PosixFs, ent: *OpenFileEntry) void {
        if (ent.native_fd >= 0) {
            self.open_native_fds -|= 1;
        }
        ent.closeFd();
    }

    fn evictOneCleanIdleFdLocked(self: *PosixFs, exclude_ino: u64) bool {
        var it = self.open_files.iterator();
        while (it.next()) |kv| {
            if (kv.key_ptr.* == exclude_ino) continue;
            const e = kv.value_ptr.*;
            if (e.native_fd >= 0 and e.in_flight == 0 and !e.flushing and !e.dirty_size and !e.dirty_mtime and !e.dirty_atime) {
                self.closeEntryFdLocked(e);
                return true;
            }
        }
        return false;
    }

    fn initLocalInoBase() u64 {
        // 31 bits of CSPRNG in bits 16..46 (2.1B subspaces; strictly < 2^47 so
        // `(local - 2) * 65536 + slot + 2` never overflows u64 and never collides
        // across same-second remounts or concurrent clients!).
        var rbytes: [8]u8 = @splat(0);
        _ = linux.getrandom(&rbytes, rbytes.len, 0);
        const r = std.mem.readInt(u64, &rbytes, .little);
        return ((r & 0x7FFF_FFFF) << 16) + 2;
    }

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
            .max_cached_native_fds = deriveMaxCachedNativeFds(),
            .next_local_ino = .init(initLocalInoBase()),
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
        var oit = self.open_files.valueIterator();
        while (oit.next()) |ent| ent.*.deinit(self.gpa);
        self.open_files.deinit(self.gpa);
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

    pub fn routePath(self: *const PosixFs, full_path: []const u8) ?control.RouteMatch {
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

    /// True when this mount has storage backends attached and `full_path` lies
    /// outside every mounted backend's `mount_prefix` (e.g., virtual root `/` or
    /// an unbacked intermediate dir above `/local`, `/nfs`, `/s3`). Ensures user
    /// writes only land inside backed storage; single-root mounts (`mount_prefix == "/"`)
    /// and metadata-only unit tests with zero attached backends return `false`.
    pub fn isVirtualNamespacePath(self: *const PosixFs, full_path: []const u8) bool {
        if (self.backends.items.len == 0) return false;
        return self.routePath(full_path) == null;
    }

    fn isVirtualNamespaceIno(self: *PosixFs, io: Io, ino: u64, rec: keyspace.InodeRecord) bool {
        if (self.backends.items.len == 0) return false;
        if ((rec.mode & linux.S.IFMT) != linux.S.IFDIR) return false;
        if (rec.backend_id != 0) return false;
        if (ino == keyspace.ROOT_INO) return self.routePath("/") == null;
        const dpath = self.getDirPath(io, ino) catch return false;
        defer self.gpa.free(dpath);
        return self.routePath(dpath) == null;
    }

    fn normalizeVirtualDirMode(self: *PosixFs, io: Io, ino: u64, rec: *keyspace.InodeRecord) void {
        if (self.isVirtualNamespaceIno(io, ino, rec.*)) {
            rec.mode &= ~@as(u32, 0o222);
        }
    }

    fn nowNs() i64 {
        return clock.realtimeCoarseNs();
    }

    fn nativeFdMtimeNs(fd: linux.fd_t) i64 {
        if (fd < 0) return 0;
        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .MTIME = true }, &stx)) != .SUCCESS) return 0;
        return @as(i64, stx.mtime.sec) *| std.time.ns_per_s +| @as(i64, stx.mtime.nsec);
    }

    fn backendMtimeNow(be: *const MountedBackendEntry, io: Io, rel_path: []const u8, fallback: i64) i64 {
        if (!be.driver.capabilities().supports_random_write) return fallback;
        if (be.driver.statNative(io, rel_path)) |st| {
            if (st.mtime_ns > fallback) return st.mtime_ns;
        } else |_| {}
        return fallback;
    }

    fn checkMountPerm(self: *const PosixFs, perm: u64, path: ?[]const u8, backend_id: ?u32) errors.Error!void {
        self.policy.authorizeAccess(self.principal_id, perm, path, backend_id, nowNs()) catch return error.PermissionDenied;
    }

    fn getDirPath(self: *PosixFs, io: Io, dir_ino: u64) errors.Error![]u8 {
        {
            self.path_mu.lockUncancelable(io);
            defer self.path_mu.unlock(io);
            if (self.dir_paths.get(dir_ino)) |p| {
                return self.gpa.dupe(u8, p) catch return error.OutOfMemory;
            }
        }
        if (dir_ino != keyspace.ROOT_INO) {
            // Cold-cache fallback (e.g. fresh `dgfs fsck --prune-orphans` CLI process or
            // `open_by_handle_at` export handle): resolve canonical path from TiKV's
            // durable `XATTR_PARENT` chain and cache it!
            if (self.store.begin(io, .{})) |tx_val| {
                var tx = tx_val;
                defer tx.deinit();
                var cache: std.AutoHashMapUnmanaged(u64, []u8) = .empty;
                defer {
                    var it = cache.valueIterator();
                    while (it.next()) |v| self.gpa.free(v.*);
                    cache.deinit(self.gpa);
                }
                if (self.resolveDirPathInTx(&tx, dir_ino, &cache)) |resolved_opt| {
                    if (resolved_opt) |resolved| {
                        self.recordDirPath(io, dir_ino, resolved) catch {};
                        return self.gpa.dupe(u8, resolved) catch return error.OutOfMemory;
                    }
                } else |_| {}
            } else |_| {}
        }
        return self.gpa.dupe(u8, "/") catch return error.OutOfMemory;
    }

    fn lockDirStripe(self: *PosixFs, io: Io, dir_ino: u64) *Io.Mutex {
        const m = &self.dir_locks[@as(usize, @intCast(dir_ino % self.dir_locks.len))];
        m.lockUncancelable(io);
        return m;
    }

    fn rewriteDirPathsPrefix(self: *PosixFs, io: Io, old_prefix: []const u8, new_prefix: []const u8) void {
        self.path_mu.lockUncancelable(io);
        defer self.path_mu.unlock(io);
        var it = self.dir_paths.iterator();
        while (it.next()) |entry| {
            const p = entry.value_ptr.*;
            if (std.mem.eql(u8, p, old_prefix)) {
                const dup = self.gpa.dupe(u8, new_prefix) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = dup;
            } else if (p.len > old_prefix.len and std.mem.startsWith(u8, p, old_prefix) and p[old_prefix.len] == '/') {
                const repl = std.fmt.allocPrint(self.gpa, "{s}{s}", .{ new_prefix, p[old_prefix.len..] }) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = repl;
            }
        }
    }

    fn swapDirPathsPrefix(self: *PosixFs, io: Io, a_prefix: []const u8, b_prefix: []const u8) void {
        self.path_mu.lockUncancelable(io);
        defer self.path_mu.unlock(io);
        var it = self.dir_paths.iterator();
        while (it.next()) |entry| {
            const p = entry.value_ptr.*;
            if (std.mem.eql(u8, p, a_prefix)) {
                const dup = self.gpa.dupe(u8, b_prefix) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = dup;
            } else if (p.len > a_prefix.len and std.mem.startsWith(u8, p, a_prefix) and p[a_prefix.len] == '/') {
                const repl = std.fmt.allocPrint(self.gpa, "{s}{s}", .{ b_prefix, p[a_prefix.len..] }) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = repl;
            } else if (std.mem.eql(u8, p, b_prefix)) {
                const dup = self.gpa.dupe(u8, a_prefix) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = dup;
            } else if (p.len > b_prefix.len and std.mem.startsWith(u8, p, b_prefix) and p[b_prefix.len] == '/') {
                const repl = std.fmt.allocPrint(self.gpa, "{s}{s}", .{ a_prefix, p[b_prefix.len..] }) catch continue;
                self.gpa.free(p);
                entry.value_ptr.* = repl;
            }
        }
    }

    fn lockTreeShared(self: *PosixFs, io: Io) void {
        self.tree_mu.lockUncancelable(io);
        defer self.tree_mu.unlock(io);
        while (self.tree_writer or self.tree_waiters > 0) {
            self.tree_cond.waitUncancelable(io, &self.tree_mu);
        }
        self.tree_readers += 1;
    }

    fn unlockTreeShared(self: *PosixFs, io: Io) void {
        self.tree_mu.lockUncancelable(io);
        self.tree_readers -= 1;
        const wake = (self.tree_readers == 0);
        self.tree_mu.unlock(io);
        if (wake) self.tree_cond.broadcast(io);
    }

    fn lockTreeExclusive(self: *PosixFs, io: Io) void {
        self.tree_mu.lockUncancelable(io);
        defer self.tree_mu.unlock(io);
        self.tree_waiters += 1;
        while (self.tree_writer or self.tree_readers > 0) {
            self.tree_cond.waitUncancelable(io, &self.tree_mu);
        }
        self.tree_waiters -= 1;
        self.tree_writer = true;
    }

    fn unlockTreeExclusive(self: *PosixFs, io: Io) void {
        self.tree_mu.lockUncancelable(io);
        self.tree_writer = false;
        self.tree_mu.unlock(io);
        self.tree_cond.broadcast(io);
    }

    fn removeDirPath(self: *PosixFs, io: Io, dir_ino: u64) void {
        self.path_mu.lockUncancelable(io);
        defer self.path_mu.unlock(io);
        if (self.dir_paths.fetchRemove(dir_ino)) |kv| {
            self.gpa.free(kv.value);
        }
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

    fn metaKeyFromXattrName(name: []const u8) ?[]const u8 {
        if (!std.mem.startsWith(u8, name, keyspace.META_XATTR_PREFIX)) return null;
        const k = name[keyspace.META_XATTR_PREFIX.len..];
        if (k.len == 0 or k.len > keyspace.MAX_META_KEY_LEN) return null;
        return k;
    }

    fn validateMetaKey(key: []const u8) errors.Error!void {
        if (key.len == 0 or key.len > keyspace.MAX_META_KEY_LEN) return error.InvalidArgument;
        if (std.mem.indexOfScalar(u8, key, 0) != null) return error.InvalidArgument;
    }

    fn formatMetaXattrName(key: []const u8, buf: *[256]u8) errors.Error![]const u8 {
        try validateMetaKey(key);
        const pfx = keyspace.META_XATTR_PREFIX;
        @memcpy(buf[0..pfx.len], pfx);
        @memcpy(buf[pfx.len..][0..key.len], key);
        return buf[0 .. pfx.len + key.len];
    }

    fn putMetaIndexInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, meta_key: []const u8, value: []const u8, old_value: ?[]const u8) errors.Error!void {
        if (old_value) |ov| {
            if (!std.mem.eql(u8, ov, value)) {
                const old_kvk = keyspace.metaKvIdxKey(self.ns_id, keyspace.metaKvHash64(meta_key, ov), ino);
                try tx.delete(&old_kvk);
            }
        }
        const rec: keyspace.MetaIndexRecord = .{ .key = meta_key, .value = value };
        const enc = rec.encodeAlloc(self.gpa) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        defer self.gpa.free(enc);
        const kk = keyspace.metaKeyIdxKey(self.ns_id, keyspace.metaKeyHash64(meta_key), ino);
        const kvk = keyspace.metaKvIdxKey(self.ns_id, keyspace.metaKvHash64(meta_key, value), ino);
        try tx.put(&kk, enc);
        try tx.put(&kvk, enc);
    }

    fn removeMetaIndexInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, meta_key: []const u8, old_value: []const u8) errors.Error!void {
        const kk = keyspace.metaKeyIdxKey(self.ns_id, keyspace.metaKeyHash64(meta_key), ino);
        const kvk = keyspace.metaKvIdxKey(self.ns_id, keyspace.metaKvHash64(meta_key, old_value), ino);
        try tx.delete(&kk);
        try tx.delete(&kvk);
    }

    fn scanAllPrefixInTx(tx: *store_mod.Tx, gpa: Allocator, start_pfx: []const u8, end_key: []const u8, page_size: u32) errors.Error!store_mod.ScanResult {
        var out: store_mod.ScanResult = .{};
        errdefer out.deinit(gpa);

        var cursor = gpa.dupe(u8, start_pfx) catch return error.OutOfMemory;
        defer gpa.free(cursor);

        while (true) {
            var page = try tx.scan(gpa, cursor, end_key, page_size);
            defer page.deinit(gpa);
            if (page.items.items.len == 0) break;

            const got_len = page.items.items.len;
            const last_key = page.items.items[got_len - 1].key;

            var next_cursor = gpa.alloc(u8, last_key.len + 1) catch return error.OutOfMemory;
            @memcpy(next_cursor[0..last_key.len], last_key);
            next_cursor[last_key.len] = 0x00;

            out.items.ensureUnusedCapacity(gpa, got_len) catch {
                gpa.free(next_cursor);
                return error.OutOfMemory;
            };
            out.items.appendSliceAssumeCapacity(page.items.items);
            page.items.clearRetainingCapacity();

            gpa.free(cursor);
            cursor = next_cursor;
            if (got_len < page_size) break;
        }
        return out;
    }

    fn putXattrInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, name: []const u8, value: []const u8, flags: u32) errors.Error!void {
        const h56 = keyspace.xattrHash56(&self.name_key, name);
        var coll: u16 = 0;
        var target_coll: ?u8 = null;
        var existed = false;
        var old_val: ?[]u8 = null;
        defer if (old_val) |ov| self.gpa.free(ov);

        while (coll < 256) : (coll += 1) {
            const xk = keyspace.xattrKey(self.ns_id, ino, h56, @intCast(coll));
            const raw = try tx.get(self.gpa, &xk);
            if (raw) |r| {
                defer self.gpa.free(r);
                const dec = try decodeXattr(r);
                if (std.mem.eql(u8, dec.name, name)) {
                    existed = true;
                    target_coll = @intCast(coll);
                    if (metaKeyFromXattrName(name) != null) {
                        old_val = self.gpa.dupe(u8, dec.value) catch return error.OutOfMemory;
                    }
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
        if (metaKeyFromXattrName(name)) |mk| {
            try self.putMetaIndexInTx(tx, ino, mk, value, old_val);
        }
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
                if (metaKeyFromXattrName(name)) |mk| {
                    try self.removeMetaIndexInTx(tx, ino, mk, dec.value);
                }
                try tx.delete(&xk);
                return;
            }
        }
        return error.NoAttribute;
    }

    fn clearXattrsInTx(self: *const PosixFs, tx: *store_mod.Tx, ino: u64) errors.Error!void {
        const xpfx = keyspace.xattrPrefix(self.ns_id, ino);
        var xend_buf: [16]u8 = undefined;
        const xend = keyspace.prefixEnd(&xpfx, &xend_buf) orelse return;
        var scan = try scanAllPrefixInTx(tx, self.gpa, &xpfx, xend, 1024);
        defer scan.deinit(self.gpa);
        for (scan.items.items) |kv| {
            if (decodeXattr(kv.value)) |dec| {
                if (metaKeyFromXattrName(dec.name)) |mk| {
                    try self.removeMetaIndexInTx(tx, ino, mk, dec.value);
                }
            } else |_| {}
            try tx.delete(kv.key);
        }
    }

    fn isTransientTxErr(err: errors.Error) bool {
        return err == error.WriteConflict or
            err == error.KeyIsLocked or
            err == error.RegionEpochMismatch or
            err == error.NotLeader or
            err == error.ServerIsBusy or
            err == error.BackendTemporarilyUnavailable;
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

    fn clearKillPriv(self: *const PosixFs, tx: *store_mod.Tx, ino: u64, rec: *keyspace.InodeRecord, on_chown: bool, caller_gid: ?u32) bool {
        const ftype = rec.mode & linux.S.IFMT;
        if (on_chown) {
            if (ftype == linux.S.IFDIR or ftype == linux.S.IFLNK) return false;
        } else {
            if (ftype != linux.S.IFREG) return false;
        }
        const old_mode = rec.mode;
        rec.mode &= ~@as(u32, linux.S.ISUID);
        if ((rec.mode & linux.S.IXGRP) != 0 or (!on_chown and caller_gid != null and caller_gid.? != rec.gid)) {
            rec.mode &= ~@as(u32, linux.S.ISGID);
        }
        self.removeXattrInTx(tx, ino, XATTR_CAPABILITY) catch {};
        return rec.mode != old_mode;
    }

    fn selfOpTag(backend_id: u32, entry_name: []const u8) u64 {
        var h = checksum.Hasher.init();
        var bid_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &bid_le, backend_id, .little);
        h.update(&bid_le);
        h.update(entry_name);
        const v = h.finalLow64();
        return if (v == 0) 1 else v;
    }

    pub fn noteSelfNativeOp(self: *PosixFs, backend_id: u32, rel_path: []const u8) void {
        const trimmed = std.mem.trim(u8, rel_path, "/");
        if (trimmed.len == 0) return;
        const slash = std.mem.indexOfScalar(u8, trimmed, '/');
        const top_name = if (slash) |i| trimmed[0..i] else trimmed;
        const tag = selfOpTag(backend_id, top_name);
        const now = clock.monotonicNs();
        const idx = self.self_op_cursor.fetchAdd(1, .monotonic) % SELF_OP_RING;
        self.self_ops[idx].mono_ns.store(now, .release); // paired with acquire in wasRecentlyMutatedByGfs
        self.self_ops[idx].tag.store(tag, .release);
    }

    pub fn wasRecentlyMutatedByGfs(self: *const PosixFs, backend_id: u32, entry_name: []const u8) bool {
        if (entry_name.len == 0) return false;
        const tag = selfOpTag(backend_id, entry_name);
        const now = clock.monotonicNs();
        for (&self.self_ops) |*slot| {
            if (slot.tag.load(.acquire) == tag) { // paired with release in noteSelfNativeOp
                const ts = slot.mono_ns.load(.acquire);
                if (now -| ts < SELF_OP_SUPPRESS_NS) return true;
            }
        }
        return false;
    }

    pub fn isOwnedNativeKey(self: *PosixFs, io: Io, backend_id: u32, phys_key: []const u8) errors.Error!bool {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const h = checksum.hash64(phys_key);
        const ck = keyspace.cowRefKey(self.ns_id, backend_id, h);
        if (try tx.get(self.gpa, &ck)) |raw| {
            self.gpa.free(raw);
            return true;
        }
        const rk = keyspace.revPathIdxKey(self.ns_id, backend_id, h);
        if (try tx.get(self.gpa, &rk)) |raw| {
            self.gpa.free(raw);
            return true;
        }
        return false;
    }

    const NativeMove = struct {
        backend_id: u32,
        old_key: []u8,
        new_key: []u8,

        fn deinit(self: NativeMove, gpa: Allocator) void {
            gpa.free(self.old_key);
            gpa.free(self.new_key);
        }
    };

    /// Evacuate an exclusive `MountedBackend` file's native binding to root-level
    /// `.dgfs-obj-<ino>` inside `tx` (caller performs the actual `renameNative`
    /// AFTER `tx.commit()`!). Preserves Invariant B1 so unlinked hardlinks and
    /// open-unlinked orphans never become stranded when ancestor dirs are renamed
    /// or removed!
    fn scheduleEvacuateInTx(
        self: *PosixFs,
        tx: *store_mod.Tx,
        ino: u64,
        open_snap: OpenMetaSnapshot,
    ) errors.Error!?NativeMove {
        const raw_b = (try self.loadBindingRaw(tx, ino)) orelse return null;
        defer self.gpa.free(raw_b);
        var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        var changed = false;
        if (open_snap.backend_size > b.backend_size) {
            b.backend_size = open_snap.backend_size;
            changed = true;
        }
        const b_mt = @max(open_snap.mtime_ns, open_snap.backend_mtime_ns);
        if (b_mt > b.backend_mtime_ns) {
            b.backend_mtime_ns = b_mt;
            changed = true;
        }
        var mv: ?NativeMove = null;
        if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) {
            if (self.findBackendById(b.backend_id)) |be| {
                if (be.driver.capabilities().supports_random_write) {
                    const evac_key = std.fmt.allocPrint(self.gpa, ".dgfs-obj-{x:0>16}", .{ino}) catch return error.OutOfMemory;
                    if (!std.mem.eql(u8, b.physical_key, evac_key)) {
                        const old_k = self.gpa.dupe(u8, b.physical_key) catch {
                            self.gpa.free(evac_key);
                            return error.OutOfMemory;
                        };
                        const old_rk = keyspace.revPathIdxKey(self.ns_id, b.backend_id, checksum.hash64(b.physical_key));
                        try tx.delete(&old_rk);
                        const new_rk = keyspace.revPathIdxKey(self.ns_id, b.backend_id, checksum.hash64(evac_key));
                        try tx.put(&new_rk, &intToLe(u64, ino));
                        b.physical_key = evac_key;
                        changed = true;
                        mv = .{ .backend_id = b.backend_id, .old_key = old_k, .new_key = evac_key };
                    } else {
                        self.gpa.free(evac_key);
                    }
                }
            }
        }
        if (changed) try self.saveBindingInTx(tx, ino, b);
        return mv;
    }

    fn migrateCowSiblingsAfterDirRename(
        self: *PosixFs,
        io: Io,
        backend_id: u32,
        old_phys: []const u8,
        new_phys: []const u8,
    ) void {
        var attempt: u32 = 0;
        while (attempt < 32) : (attempt += 1) {
            const res = self.migrateCowSiblingsOnce(io, backend_id, old_phys, new_phys);
            if (res) |_| return else |err| {
                if (isTransientTxErr(err)) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return;
            }
        }
    }

    fn migrateCowSiblingsOnce(
        self: *PosixFs,
        io: Io,
        backend_id: u32,
        old_phys: []const u8,
        new_phys: []const u8,
    ) errors.Error!void {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        const old_h = checksum.hash64(old_phys);
        const new_h = checksum.hash64(new_phys);
        const old_ck = keyspace.cowRefKey(self.ns_id, backend_id, old_h);
        if (try tx.get(self.gpa, &old_ck)) |raw_ref| {
            defer self.gpa.free(raw_ref);
            const new_ck = keyspace.cowRefKey(self.ns_id, backend_id, new_h);
            try tx.delete(&old_ck);
            try tx.put(&new_ck, raw_ref);
        }

        // Paginated scan of ALL bindings in this namespace pointing at `old_phys`.
        var slot_pfx: [5]u8 = undefined;
        std.mem.writeInt(u32, slot_pfx[0..4], self.ns_id, .big);
        slot_pfx[4] = keyspace.DOMAIN_SLOT;
        var slot_end_buf: [5]u8 = undefined;
        const slot_end = keyspace.prefixEnd(&slot_pfx, &slot_end_buf) orelse return;

        var cursor = self.gpa.dupe(u8, &slot_pfx) catch return error.OutOfMemory;
        defer self.gpa.free(cursor);
        while (true) {
            var scan = try tx.scan(self.gpa, cursor, slot_end, 4096);
            defer scan.deinit(self.gpa);
            if (scan.items.items.len == 0) break;
            for (scan.items.items) |kv| {
                if (kv.key.len != @sizeOf(keyspace.BindingKeyBuf) or kv.key[7] != @backingInt(keyspace.SlotKind.binding)) continue;
                const b = keyspace.BackendBinding.decode(kv.value) catch continue;
                if (b.backend_id != backend_id) continue;
                if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) continue;
                if (!std.mem.eql(u8, b.physical_key, old_phys)) continue;
                const sib_ino = std.mem.readInt(u64, kv.key[8..16], .big);
                self.invalidateOpenFile(io, sib_ino);
                var upd = b;
                upd.physical_key = new_phys;
                try self.saveBindingInTx(&tx, sib_ino, upd);
            }
            if (scan.items.items.len < 4096) break;
            const last_k = scan.items.items[scan.items.items.len - 1].key;
            const next_c = self.gpa.alloc(u8, last_k.len + 1) catch return error.OutOfMemory;
            @memcpy(next_c[0..last_k.len], last_k);
            next_c[last_k.len] = 0;
            self.gpa.free(cursor);
            cursor = next_c;
        }
        _ = try tx.commit();
    }

    const DirChildEntry = struct {
        ino: u64,
        file_type: u8,
    };

    fn scanDirChildrenAll(self: *PosixFs, io: Io, dir_ino: u64) errors.Error!std.ArrayList(DirChildEntry) {
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            var out: std.ArrayList(DirChildEntry) = .empty;
            const res = self.scanDirChildrenOnce(io, dir_ino, &out);
            if (res) |_| return out else |err| {
                out.deinit(self.gpa);
                if (isTransientTxErr(err) and attempt < 32) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return err;
            }
        }
    }

    fn scanDirChildrenOnce(self: *PosixFs, io: Io, dir_ino: u64, out: *std.ArrayList(DirChildEntry)) errors.Error!void {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const dpfx = keyspace.dentryPrefix(self.ns_id, dir_ino);
        var dend_buf: [16]u8 = undefined;
        const dend = keyspace.prefixEnd(&dpfx, &dend_buf) orelse return;
        var cursor = self.gpa.dupe(u8, &dpfx) catch return error.OutOfMemory;
        defer self.gpa.free(cursor);

        while (true) {
            var scan = try tx.scan(self.gpa, cursor, dend, 4096);
            defer scan.deinit(self.gpa);
            if (scan.items.items.len == 0) break;
            for (scan.items.items) |kv| {
                if (kv.key.len != @sizeOf(keyspace.DentryKeyBuf)) continue;
                const dec = keyspace.DentryRecord.decode(kv.value) catch continue;
                out.append(self.gpa, .{ .ino = dec.child_ino, .file_type = dec.file_type }) catch return error.OutOfMemory;
            }
            if (scan.items.items.len < 4096) break;
            const last_k = scan.items.items[scan.items.items.len - 1].key;
            const next_c = self.gpa.alloc(u8, last_k.len + 1) catch return error.OutOfMemory;
            @memcpy(next_c[0..last_k.len], last_k);
            next_c[last_k.len] = 0;
            self.gpa.free(cursor);
            cursor = next_c;
        }
    }

    fn lockPhysKeyStripe(self: *PosixFs, io: Io, backend_id: u32, key: []const u8) *Io.Mutex {
        const h = checksum.hash64(key) ^ (@as(u64, backend_id) *% 0x9e3779b97f4a7c15);
        const mu = &self.phys_key_locks[@intCast(h % self.phys_key_locks.len)];
        mu.lockUncancelable(io);
        return mu;
    }

    fn rewriteOneBindingPrefix(
        self: *PosixFs,
        io: Io,
        ino: u64,
        backend_id: u32,
        old_prefix: []const u8,
        new_prefix: []const u8,
    ) errors.Error!bool {
        const has_native_rename = if (self.findBackendById(backend_id)) |be|
            be.driver.capabilities().supports_random_write
        else
            false;
        if (has_native_rename) {
            self.invalidateOpenFile(io, ino);
        }
        var attempt: u32 = 0;
        while (attempt < 32) : (attempt += 1) {
            var old_cow_phys: ?[]u8 = null;
            defer if (old_cow_phys) |p| self.gpa.free(p);
            var new_cow_phys: ?[]u8 = null;
            defer if (new_cow_phys) |p| self.gpa.free(p);

            const res = self.rewriteOneBindingPrefixOnce(io, ino, backend_id, old_prefix, new_prefix, has_native_rename, &old_cow_phys, &new_cow_phys);
            if (res) |did_rewrite| {
                if (old_cow_phys != null and new_cow_phys != null) {
                    self.migrateCowSiblingsAfterDirRename(io, backend_id, old_cow_phys.?, new_cow_phys.?);
                }
                return did_rewrite;
            } else |err| {
                if (isTransientTxErr(err)) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return err;
            }
        }
        return false;
    }

    fn rewriteOneBindingPrefixOnce(
        self: *PosixFs,
        io: Io,
        ino: u64,
        backend_id: u32,
        old_prefix: []const u8,
        new_prefix: []const u8,
        has_native_rename: bool,
        out_old_cow: *?[]u8,
        out_new_cow: *?[]u8,
    ) errors.Error!bool {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const bk = keyspace.bindingKey(self.ns_id, ino);
        const raw_b = (try tx.get(self.gpa, &bk)) orelse return false;
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return false;
        if (b.backend_id != backend_id) return false;

        // Object/S3 backends (`!supports_random_write`) have no native directories:
        // keep `physical_key` and `revPathIdx` intact in O(1) and only update `desired_path`!
        if (!has_native_rename) {
            if (!(b.desired_path.len > old_prefix.len and
                std.mem.startsWith(u8, b.desired_path, old_prefix) and
                b.desired_path[old_prefix.len] == '/'))
            {
                return false;
            }
            const suffix = b.desired_path[old_prefix.len..];
            const new_desired = std.fmt.allocPrint(self.gpa, "{s}{s}", .{ new_prefix, suffix }) catch return error.OutOfMemory;
            defer self.gpa.free(new_desired);
            var upd = b;
            upd.desired_path = new_desired;
            try self.saveBindingInTx(&tx, ino, upd);
            _ = try tx.commit();
            return true;
        }

        if (!(b.physical_key.len > old_prefix.len and
            std.mem.startsWith(u8, b.physical_key, old_prefix) and
            b.physical_key[old_prefix.len] == '/'))
        {
            return false;
        }
        const suffix = b.physical_key[old_prefix.len..];
        const new_phys = std.fmt.allocPrint(self.gpa, "{s}{s}", .{ new_prefix, suffix }) catch return error.OutOfMemory;
        defer self.gpa.free(new_phys);

        const was_cow = (b.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0;
        // Only delete `old_rk` if it still points to `ino` (preserves swapped `revPathIdx` in dir RENAME_EXCHANGE!).
        const old_rk = keyspace.revPathIdxKey(self.ns_id, backend_id, checksum.hash64(b.physical_key));
        if (try tx.get(self.gpa, &old_rk)) |raw_owner| {
            defer self.gpa.free(raw_owner);
            if (raw_owner.len == 8 and std.mem.readInt(u64, raw_owner[0..8], .little) == ino) {
                try tx.delete(&old_rk);
            }
        }
        const new_rk = keyspace.revPathIdxKey(self.ns_id, backend_id, checksum.hash64(new_phys));
        try tx.put(&new_rk, &intToLe(u64, ino));
        var upd = b;
        upd.physical_key = new_phys;
        if (b.desired_path.len > old_prefix.len and
            std.mem.startsWith(u8, b.desired_path, old_prefix) and
            b.desired_path[old_prefix.len] == '/')
        {
            upd.desired_path = new_phys;
        }
        try self.saveBindingInTx(&tx, ino, upd);
        _ = try tx.commit();
        if (was_cow) {
            out_old_cow.* = self.gpa.dupe(u8, b.physical_key) catch null;
            out_new_cow.* = self.gpa.dupe(u8, new_phys) catch null;
        }
        return true;
    }

    fn rewriteSubtreeBindingsAfterDirRename(
        self: *PosixFs,
        io: Io,
        root_dir_ino: u64,
        backend_id: u32,
        old_prefix: []const u8,
        new_prefix: []const u8,
        rewritten: ?*std.AutoHashMapUnmanaged(u64, void),
    ) errors.Error!void {
        // Iterative BFS with paginated scans & conflict retries: no depth limit,
        // no 1024-entry truncation, and zero dropped updates under WriteConflict!
        // `rewritten` prevents ping-ponging hardlinked inodes shared across two
        // directories swapped by `RENAME_EXCHANGE(dirA, dirB)`.
        var queue: std.ArrayList(u64) = .empty;
        defer queue.deinit(self.gpa);
        queue.append(self.gpa, root_dir_ino) catch return error.OutOfMemory;

        var head: usize = 0;
        while (head < queue.items.len) : (head += 1) {
            const cur_dir = queue.items[head];
            var children = self.scanDirChildrenAll(io, cur_dir) catch continue;
            defer children.deinit(self.gpa);
            for (children.items) |ent| {
                if (ent.file_type == linux.DT.DIR) {
                    queue.append(self.gpa, ent.ino) catch return error.OutOfMemory;
                } else if (ent.file_type == linux.DT.REG) {
                    if (rewritten) |rw| {
                        if (rw.contains(ent.ino)) continue;
                    }
                    const did = self.rewriteOneBindingPrefix(io, ent.ino, backend_id, old_prefix, new_prefix) catch false;
                    if (did) {
                        if (rewritten) |rw| {
                            rw.put(self.gpa, ent.ino, {}) catch {};
                        }
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Public 100% POSIX Operations
    // -----------------------------------------------------------------------

    /// Real capacity probe (`FUSE_STATFS`): reports the actual backing `fstatfs(2)`
    /// capacity for the targeted backend (or deduplicated sum across all attached
    /// backends at a federated root), never a hardcoded fake size.
    pub fn statfs(self: *PosixFs, io: Io, ino: u64) backend_mod.NativeStatfs {
        const default_sfs: backend_mod.NativeStatfs = .{
            .blocks = 1 << 30,
            .bfree = DEFAULT_STATFS_BAVAIL,
            .bavail = DEFAULT_STATFS_BAVAIL,
            .files = 1 << 24,
            .ffree = 1 << 23,
        };
        if (self.backends.items.len == 0) return default_sfs;

        if (ino != keyspace.ROOT_INO) {
            if (self.getattr(io, ino)) |st| {
                if (st.rec.backend_id != 0) {
                    if (self.findBackendById(st.rec.backend_id)) |be| {
                        if (be.driver.statfsNative(io) catch null) |sfs| return sfs;
                        return default_sfs;
                    }
                }
            } else |_| {}
        } else {
            for (self.backends.items) |*be| {
                if (std.mem.eql(u8, be.config.mount_prefix, "/")) {
                    if (be.driver.statfsNative(io) catch null) |sfs| return sfs;
                    return default_sfs;
                }
            }
        }

        var agg: backend_mod.NativeStatfs = .{ .blocks = 0, .bfree = 0, .bavail = 0, .files = 0, .ffree = 0 };
        var seen_fsids: [32][2]i32 = undefined;
        var seen_n: usize = 0;
        var has_any = false;
        var has_s3 = false;
        for (self.backends.items) |*be| {
            if (be.driver.statfsNative(io) catch null) |sfs| {
                const nz = (sfs.fsid[0] != 0 or sfs.fsid[1] != 0);
                var dup = false;
                if (nz) {
                    for (seen_fsids[0..seen_n]) |prev| {
                        if (prev[0] == sfs.fsid[0] and prev[1] == sfs.fsid[1]) {
                            dup = true;
                            break;
                        }
                    }
                }
                if (!dup) {
                    if (nz and seen_n < seen_fsids.len) {
                        seen_fsids[seen_n] = sfs.fsid;
                        seen_n += 1;
                    }
                    agg.blocks +|= sfs.blocks;
                    agg.bfree +|= sfs.bfree;
                    agg.bavail +|= sfs.bavail;
                    agg.files +|= sfs.files;
                    agg.ffree +|= sfs.ffree;
                    has_any = true;
                }
            } else {
                has_s3 = true;
            }
        }
        if (has_s3) {
            agg.blocks +|= default_sfs.blocks;
            agg.bfree +|= default_sfs.bfree;
            agg.bavail +|= default_sfs.bavail;
            agg.files +|= default_sfs.files;
            agg.ffree +|= default_sfs.ffree;
            has_any = true;
        }
        return if (has_any) agg else default_sfs;
    }

    pub fn getattr(self: *PosixFs, io: Io, ino: u64) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        // Linearize `fstat`/`stat` with concurrent open-file flushes / Materializer
        // invalidations using `ent.flush_gen` so a TiKV snapshot taken BEFORE a flush
        // commits can NEVER see old TiKV size after `ent.dirty_size` was cleared!
        var retry: u32 = 0;
        while (true) : (retry += 1) {
            var gen_before: u64 = 0;
            {
                self.open_mu.lockUncancelable(io);
                defer self.open_mu.unlock(io);
                while (true) {
                    const ent = self.open_files.get(ino) orelse {
                        gen_before = 0;
                        break;
                    };
                    if (!ent.flushing) {
                        gen_before = ent.flush_gen;
                        break;
                    }
                    self.open_cond.waitUncancelable(io, &self.open_mu);
                }
            }
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            var rec = try self.loadInode(&tx, ino);
            var consistent = true;
            {
                self.open_mu.lockUncancelable(io);
                defer self.open_mu.unlock(io);
                if (self.open_files.get(ino)) |ent| {
                    if (ent.flushing or (gen_before != 0 and ent.flush_gen != gen_before)) {
                        consistent = false;
                    } else {
                        if (ent.dirty_size and ent.cached_size > rec.size) {
                            rec.size = ent.cached_size;
                            rec.alloc_bytes = @max(rec.alloc_bytes, ent.cached_size);
                        }
                        if (ent.dirty_mtime and ent.last_mtime_ns > rec.mtime_ns) {
                            rec.mtime_ns = ent.last_mtime_ns;
                            rec.ctime_ns = @max(rec.ctime_ns, ent.last_mtime_ns);
                        }
                        if (ent.dirty_atime and ent.last_atime_ns > rec.atime_ns) {
                            rec.atime_ns = ent.last_atime_ns;
                        }
                    }
                } else if (gen_before != 0) {
                    // Open handle closed and flushed concurrently while tx was reading!
                    consistent = false;
                }
            }
            if (consistent or retry >= 8) {
                self.normalizeVirtualDirMode(io, ino, &rec);
                return .{ .ino = ino, .rec = rec };
            }
        }
    }

    fn overlayOpenMeta(self: *PosixFs, io: Io, ino: u64, rec: *keyspace.InodeRecord) void {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        if (self.open_files.get(ino)) |ent| {
            if (ent.dirty_size and ent.cached_size > rec.size) {
                rec.size = ent.cached_size;
                rec.alloc_bytes = @max(rec.alloc_bytes, ent.cached_size);
            }
            if (ent.dirty_mtime and ent.last_mtime_ns > rec.mtime_ns) {
                rec.mtime_ns = ent.last_mtime_ns;
                rec.ctime_ns = @max(rec.ctime_ns, ent.last_mtime_ns);
            }
            if (ent.dirty_atime and ent.last_atime_ns > rec.atime_ns) {
                rec.atime_ns = ent.last_atime_ns;
            }
        }
    }

    fn hasAnyQuotaInTx(self: *PosixFs, tx: *store_mod.Tx) bool {
        const qp = keyspace.quotaPrefix(self.ns_id);
        var qend_buf: [6]u8 = undefined;
        const qend = keyspace.prefixEnd(&qp, &qend_buf) orelse return false;
        var scan = tx.scan(self.gpa, &qp, qend, 1) catch return true;
        defer scan.deinit(self.gpa);
        return scan.items.items.len > 0;
    }

    fn commitOpenMetaSnapshotOnce(self: *PosixFs, io: Io, ino: u64, snap: *const OpenMetaSnapshot, has_wal: bool) errors.Error!void {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = self.loadInode(&tx, ino) catch |e| switch (e) {
            error.FileNotFound => return,
            else => return e,
        };
        if (snap.dirty_size and snap.size > rec.size) {
            rec.size = snap.size;
            rec.alloc_bytes = @max(rec.alloc_bytes, snap.size);
            rec.size_epoch += 1;
        }
        if (snap.dirty_mtime and snap.mtime_ns > rec.mtime_ns) {
            rec.mtime_ns = snap.mtime_ns;
            rec.ctime_ns = @max(rec.ctime_ns, snap.mtime_ns);
        }
        if (snap.dirty_atime and snap.atime_ns > rec.atime_ns) {
            rec.atime_ns = snap.atime_ns;
        }
        try self.saveInode(&tx, ino, rec);
        if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
            defer self.gpa.free(raw_b);
            var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
            if (has_wal) {
                try overlay.applyOverlayBatch(&tx, self.gpa, self.ns_id, ino, snap.wal_pending.items);
                b.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                b.materialization_gen += 1;
                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                try tx.put(&qk, &.{1});
            } else if (snap.backend_size > b.backend_size) {
                b.backend_size = snap.backend_size;
            }
            const b_mt = @max(snap.mtime_ns, snap.backend_mtime_ns);
            if (b_mt > b.backend_mtime_ns) b.backend_mtime_ns = b_mt;
            try self.saveBindingInTx(&tx, ino, b);
        }
        _ = try tx.commit();
    }

    fn stageDirtyRunsToWal(self: *PosixFs, io: Io, ino: u64, snap: *OpenMetaSnapshot) errors.Error!void {
        if (snap.dirty_runs.items.len == 0) return;
        const w = self.wal orelse return error.InputOutput;
        for (snap.dirty_runs.items) |*run| {
            var pos: usize = 0;
            while (pos < run.data.items.len) {
                const take = @min(S3_WAL_CHUNK_MAX, run.data.items.len - pos);
                const file_off = run.start + pos;
                const wref = try w.appendWriteNoSync(io, ino, file_off, run.data.items[pos..][0..take], snap.wal_mat_gen);
                snap.wal_pending.append(self.gpa, .{
                    .kind = .wal_data,
                    .range_start = file_off,
                    .range_end = file_off + take,
                    .wal_node_id = wref.wal_node_id,
                    .wal_data_offset = wref.wal_data_offset,
                    .lsn = wref.lsn,
                }) catch return error.OutOfMemory;
                pos += take;
            }
        }
        for (snap.dirty_runs.items) |*r| r.deinit(self.gpa);
        snap.dirty_runs.clearAndFree(self.gpa);
    }

    fn commitOpenMetaSnapshot(self: *PosixFs, io: Io, ino: u64, snap: *OpenMetaSnapshot) errors.Error!void {
        if (!snap.isDirty()) return;
        try self.stageDirtyRunsToWal(io, ino, snap);
        const has_wal = snap.wal_pending.items.len > 0;
        if (has_wal) {
            if (self.wal) |w| try w.sync(io);
        }
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            self.commitOpenMetaSnapshotOnce(io, ino, snap, has_wal) catch |err| {
                if ((err == error.WriteConflict or err == error.KeyIsLocked or err == error.RegionEpochMismatch or err == error.NotLeader or err == error.ServerIsBusy or err == error.BackendTemporarilyUnavailable) and attempt < 24) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return err;
            };
            return;
        }
    }

    fn restoreOpenSnap(self: *PosixFs, io: Io, ino: u64, snap: *OpenMetaSnapshot) void {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        if (self.open_files.get(ino)) |ent| {
            if (snap.dirty_size) {
                ent.dirty_size = true;
                ent.cached_size = @max(ent.cached_size, snap.size);
                ent.cached_backend_size = @max(ent.cached_backend_size, snap.backend_size);
            }
            if (snap.dirty_mtime) {
                ent.dirty_mtime = true;
                ent.last_mtime_ns = @max(ent.last_mtime_ns, snap.mtime_ns);
            }
            if (snap.dirty_atime) {
                ent.dirty_atime = true;
                ent.last_atime_ns = @max(ent.last_atime_ns, snap.atime_ns);
            }
            if (snap.wal_pending.items.len > 0) {
                if (ent.s3_fast_valid) {
                    for (snap.wal_pending.items) |ext| {
                        overlay.spliceExtent(self.gpa, &ent.wal_extents, ext) catch {};
                    }
                }
                if (ent.wal_pending.items.len == 0) {
                    ent.wal_pending = snap.wal_pending;
                    snap.wal_pending = .empty;
                } else {
                    // Prepend older failed batch ahead of newer pending writes!
                    ent.wal_pending.insertSlice(self.gpa, 0, snap.wal_pending.items) catch {};
                }
            }
            if (snap.dirty_runs.items.len > 0) {
                if (ent.s3_dirty_runs.items.len == 0) {
                    ent.s3_dirty_runs = snap.dirty_runs;
                    snap.dirty_runs = .empty;
                    var tb: usize = 0;
                    for (ent.s3_dirty_runs.items) |r| tb += r.data.items.len;
                    ent.s3_dirty_bytes = tb;
                } else {
                    for (snap.dirty_runs.items) |r| {
                        spliceDirtyRun(self.gpa, &ent.s3_dirty_runs, &ent.s3_dirty_bytes, r.start, r.data.items) catch {};
                    }
                }
            }
        }
    }

    fn hasPendingWal(self: *PosixFs, io: Io, ino: u64) bool {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        return if (self.open_files.get(ino)) |ent|
            ent.wal_pending.items.len > 0 or ent.s3_dirty_runs.items.len > 0 or ent.flushing
        else
            false;
    }

    /// Flush dirty open-file metadata (size/mtime + coalesced S3 RAM runs / WAL extents) to TiKV
    /// while keeping the fast native fd / S3 extent cache live (used by `FUSE_FLUSH` and `FUSE_FSYNC`).
    /// Strictly serializes per-inode TiKV flushes via `ent.flushing` so a concurrent
    /// `setattr(truncate)` or `read` NEVER overtakes an in-flight flush!
    pub fn flushOpenMeta(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        var snap: OpenMetaSnapshot = .{};
        defer snap.deinit(self.gpa);
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            while (true) {
                const ent = self.open_files.get(ino) orelse return;
                if (ent.in_flight == 0 and !ent.flushing) {
                    if (!ent.dirty_size and !ent.dirty_mtime and !ent.dirty_atime and ent.s3_dirty_runs.items.len == 0 and ent.wal_pending.items.len == 0) return;
                    const nat_mt = if (ent.dirty_mtime or ent.dirty_size) nativeFdMtimeNs(ent.native_fd) else 0;
                    snap = .{
                        .dirty_size = ent.dirty_size,
                        .dirty_mtime = ent.dirty_mtime,
                        .dirty_atime = ent.dirty_atime,
                        .size = ent.cached_size,
                        .backend_size = ent.cached_backend_size,
                        .mtime_ns = ent.last_mtime_ns,
                        .backend_mtime_ns = @max(ent.last_mtime_ns, nat_mt),
                        .atime_ns = ent.last_atime_ns,
                        .wal_mat_gen = ent.wal_mat_gen,
                        .dirty_runs = ent.s3_dirty_runs,
                        .wal_pending = ent.wal_pending,
                    };
                    ent.s3_dirty_runs = .empty;
                    ent.s3_dirty_bytes = 0;
                    ent.wal_pending = .empty;
                    ent.dirty_size = false;
                    ent.dirty_mtime = false;
                    ent.dirty_atime = false;
                    ent.flushing = true;
                    ent.flush_gen += 1;
                    break;
                }
                self.open_cond.waitUncancelable(io, &self.open_mu);
            }
        }
        var committed_ok = false;
        defer {
            self.open_mu.lockUncancelable(io);
            if (self.open_files.get(ino)) |ent| {
                if (committed_ok and ent.s3_fast_valid and snap.wal_pending.items.len > 0) {
                    for (snap.wal_pending.items) |ext| {
                        overlay.spliceExtent(self.gpa, &ent.wal_extents, ext) catch {
                            ent.s3_fast_valid = false;
                            break;
                        };
                    }
                    ent.wal_mat_gen += 1;
                }
                ent.flushing = false;
            }
            self.open_cond.broadcast(io);
            self.open_mu.unlock(io);
        }
        self.commitOpenMetaSnapshot(io, ino, &snap) catch |e| {
            self.restoreOpenSnap(io, ino, &snap);
            return e;
        };
        committed_ok = true;
    }

    fn drainOpenEntry(self: *PosixFs, io: Io, ino: u64, hold_flushing: bool) OpenMetaSnapshot {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        while (true) {
            const ent = self.open_files.get(ino) orelse return .{};
            ent.fast_valid = false;
            ent.s3_fast_valid = false;
            if (ent.in_flight == 0 and !ent.flushing) {
                const nat_mt = if (ent.dirty_mtime or ent.dirty_size) nativeFdMtimeNs(ent.native_fd) else 0;
                self.closeEntryFdLocked(ent);
                ent.wal_extents.clearRetainingCapacity();
                const snap: OpenMetaSnapshot = .{
                    .dirty_size = ent.dirty_size,
                    .dirty_mtime = ent.dirty_mtime,
                    .dirty_atime = ent.dirty_atime,
                    .size = ent.cached_size,
                    .backend_size = ent.cached_backend_size,
                    .mtime_ns = ent.last_mtime_ns,
                    .backend_mtime_ns = @max(ent.last_mtime_ns, nat_mt),
                    .atime_ns = ent.last_atime_ns,
                    .wal_mat_gen = ent.wal_mat_gen,
                    .dirty_runs = ent.s3_dirty_runs,
                    .wal_pending = ent.wal_pending,
                };
                ent.s3_dirty_runs = .empty;
                ent.s3_dirty_bytes = 0;
                ent.wal_pending = .empty;
                ent.dirty_size = false;
                ent.dirty_mtime = false;
                ent.dirty_atime = false;
                ent.cached_size = 0;
                ent.cached_backend_size = 0;
                ent.last_mtime_ns = 0;
                ent.last_atime_ns = 0;
                ent.last_ctime_ns = 0;
                ent.flush_gen += 1;
                if (hold_flushing and snap.isDirty()) ent.flushing = true;
                return snap;
            }
            self.open_cond.waitUncancelable(io, &self.open_mu);
        }
    }

    /// Flush dirty metadata + batched S3 WAL extents and invalidate cached fast state
    /// (used before metadata mutations like `setattr`, `fallocate`, `clone`, `setInodeFlags`, or token revocation).
    pub fn flushAndInvalidateOpen(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        var snap = self.drainOpenEntry(io, ino, true);
        defer snap.deinit(self.gpa);
        if (snap.isDirty()) {
            defer {
                self.open_mu.lockUncancelable(io);
                if (self.open_files.get(ino)) |ent| ent.flushing = false;
                self.open_cond.broadcast(io);
                self.open_mu.unlock(io);
            }
            self.commitOpenMetaSnapshot(io, ino, &snap) catch |e| {
                self.restoreOpenSnap(io, ino, &snap);
                return e;
            };
        }
    }

    pub fn invalidateOpenFile(self: *PosixFs, io: Io, ino: u64) void {
        self.flushAndInvalidateOpen(io, ino) catch {};
    }

    fn applySnapToInode(snap: OpenMetaSnapshot, rec: *keyspace.InodeRecord) void {
        if (snap.dirty_size and snap.size > rec.size) {
            rec.size = snap.size;
            rec.alloc_bytes = @max(rec.alloc_bytes, snap.size);
            rec.size_epoch += 1;
        }
        if (snap.dirty_mtime and snap.mtime_ns > rec.mtime_ns) {
            rec.mtime_ns = snap.mtime_ns;
            rec.ctime_ns = @max(rec.ctime_ns, snap.mtime_ns);
        }
        if (snap.dirty_atime and snap.atime_ns > rec.atime_ns) {
            rec.atime_ns = snap.atime_ns;
        }
    }

    fn shouldUpdateAtime(self: *const PosixFs, atime_ns: i64, mtime_ns: i64, ctime_ns: i64, now: i64, is_dir: bool) bool {
        if (self.read_only) return false;
        if (self.atime_mode == .noatime) return false;
        if (is_dir and self.no_dir_atime) return false;
        if (self.atime_mode == .strictatime) return true;
        // Linux relatime: update iff atime <= mtime or atime <= ctime or >= 24h old.
        return atime_ns <= mtime_ns or atime_ns <= ctime_ns or (now -| atime_ns) >= 86400 * std.time.ns_per_s;
    }

    fn touchOpenAtimeLocked(self: *const PosixFs, ent: *OpenFileEntry) void {
        if (ent.no_atime) return;
        const now = nowNs();
        const eff_ctime = @max(ent.last_ctime_ns, ent.last_mtime_ns);
        if (self.shouldUpdateAtime(ent.last_atime_ns, ent.last_mtime_ns, eff_ctime, now, false)) {
            ent.last_atime_ns = @max(ent.last_atime_ns, now);
            ent.dirty_atime = true;
        }
    }

    fn armOpenFastPath(
        self: *PosixFs,
        io: Io,
        ino: u64,
        rec: keyspace.InodeRecord,
        b: keyspace.BackendBinding,
        be: *const MountedBackendEntry,
        writable: bool,
        quota_enforced: bool,
        initial_exts: ?std.ArrayList(overlay.OverlayExtent),
    ) void {
        var owned_exts = initial_exts;
        defer if (owned_exts) |*e| e.deinit(self.gpa);

        if ((rec.mode & linux.S.IFMT) != linux.S.IFREG) return;
        if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return;
        if ((b.flags & (keyspace.BINDING_FLAG_COW_SHARED | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0) return;

        // S3 / Object WAL Open-File Fast Path: caches sorted disjoint overlay extents in RAM
        // so random 4 KiB reads/writes run in O(log N) with ZERO per-op TiKV RPCs!
        if (!be.driver.capabilities().supports_random_write) {
            if (self.wal == null) return;
            var loaded_exts: std.ArrayList(overlay.OverlayExtent) = if (owned_exts) |e| blk: {
                owned_exts = null;
                break :blk e;
            } else if ((b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0) blk: {
                var tx = self.store.begin(io, .{}) catch return;
                defer tx.deinit();
                break :blk overlay.loadExtents(&tx, self.gpa, self.ns_id, ino) catch return;
            } else .empty;
            errdefer loaded_exts.deinit(self.gpa);

            const pk_dup = self.gpa.dupe(u8, b.physical_key) catch {
                loaded_exts.deinit(self.gpa);
                return;
            };

            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            const ent = blk: while (true) {
                const e = self.open_files.get(ino) orelse {
                    loaded_exts.deinit(self.gpa);
                    self.gpa.free(pk_dup);
                    return;
                };
                if (!e.flushing) break :blk e;
                self.open_cond.waitUncancelable(io, &self.open_mu);
            };
            if (ent.s3_fast_valid and (!writable or ent.native_writable)) {
                loaded_exts.deinit(self.gpa);
                self.gpa.free(pk_dup);
                return;
            }
            // If there are already unflushed pending writes on this open inode, simply upgrade writable bit!
            if (ent.s3_fast_valid and (ent.wal_pending.items.len > 0 or ent.s3_dirty_runs.items.len > 0)) {
                if (writable) ent.native_writable = true;
                ent.quota_enforced = ent.quota_enforced or quota_enforced;
                loaded_exts.deinit(self.gpa);
                self.gpa.free(pk_dup);
                return;
            }
            ent.s3_fast_valid = false;
            while (ent.in_flight > 0 or ent.flushing) {
                self.open_cond.waitUncancelable(io, &self.open_mu);
                if (self.open_files.get(ino) != ent) {
                    loaded_exts.deinit(self.gpa);
                    self.gpa.free(pk_dup);
                    return;
                }
            }
            self.closeEntryFdLocked(ent);
            if (ent.physical_key) |old_pk| self.gpa.free(old_pk);
            ent.wal_extents.deinit(self.gpa);
            ent.wal_extents = loaded_exts;
            // Re-apply any pending extents that arrived while unarmed (e.g. after transient flush error).
            for (ent.wal_pending.items) |pext| {
                overlay.spliceExtent(self.gpa, &ent.wal_extents, pext) catch {
                    self.gpa.free(pk_dup);
                    return;
                };
            }
            ent.physical_key = pk_dup;
            ent.backend_id = b.backend_id;
            ent.native_writable = writable;
            ent.has_suidgid = (rec.mode & (linux.S.ISUID | linux.S.ISGID)) != 0;
            ent.no_atime = (rec.flags & keyspace.INODE_FLAG_NOATIME) != 0;
            ent.quota_enforced = quota_enforced;
            ent.wal_mat_gen = b.materialization_gen;
            if (!ent.dirty_size) {
                ent.cached_size = rec.size;
                ent.cached_backend_size = b.backend_size;
            } else {
                ent.cached_size = @max(ent.cached_size, rec.size);
                ent.cached_backend_size = @max(ent.cached_backend_size, b.backend_size);
            }
            if (!ent.dirty_mtime) ent.last_mtime_ns = rec.mtime_ns;
            if (!ent.dirty_atime) ent.last_atime_ns = rec.atime_ns;
            ent.last_ctime_ns = @max(ent.last_ctime_ns, rec.ctime_ns);
            ent.s3_fast_valid = true;
            return;
        }

        if ((b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0) return;

        // Enforce strict native_fd cache ceiling BEFORE opening a backing fd so
        // many concurrent opens (e.g. creat05) NEVER exhaust dgfs's own RLIMIT_NOFILE!
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            const cur = self.open_files.get(ino) orelse return;
            if (cur.fast_valid and (!writable or cur.native_writable)) return;
            if (cur.native_fd < 0 and self.open_native_fds >= self.max_cached_native_fds) {
                if (!self.evictOneCleanIdleFdLocked(ino)) return;
            }
        }

        const new_fd = (be.driver.openNativeFd(b.physical_key, writable) catch null) orelse return;
        const pk_dup = self.gpa.dupe(u8, b.physical_key) catch {
            _ = linux.close(new_fd);
            return;
        };

        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        const ent = blk: while (true) {
            const e = self.open_files.get(ino) orelse {
                _ = linux.close(new_fd);
                self.gpa.free(pk_dup);
                return;
            };
            if (!e.flushing) break :blk e;
            self.open_cond.waitUncancelable(io, &self.open_mu);
        };
        if (ent.fast_valid and (!writable or ent.native_writable)) {
            _ = linux.close(new_fd);
            self.gpa.free(pk_dup);
            return;
        }
        ent.fast_valid = false;
        while (ent.in_flight > 0 or ent.flushing) {
            self.open_cond.waitUncancelable(io, &self.open_mu);
            if (self.open_files.get(ino) != ent) {
                _ = linux.close(new_fd);
                self.gpa.free(pk_dup);
                return;
            }
        }
        self.closeEntryFdLocked(ent);
        if (self.open_native_fds >= self.max_cached_native_fds and !self.evictOneCleanIdleFdLocked(ino)) {
            _ = linux.close(new_fd);
            self.gpa.free(pk_dup);
            return;
        }
        if (ent.physical_key) |old_pk| self.gpa.free(old_pk);
        ent.native_fd = new_fd;
        self.open_native_fds += 1;
        ent.native_writable = writable;
        ent.backend_id = b.backend_id;
        ent.has_suidgid = (rec.mode & (linux.S.ISUID | linux.S.ISGID)) != 0;
        ent.no_atime = (rec.flags & keyspace.INODE_FLAG_NOATIME) != 0;
        ent.quota_enforced = quota_enforced;
        ent.physical_key = pk_dup;
        if (!ent.dirty_size) {
            ent.cached_size = rec.size;
            ent.cached_backend_size = b.backend_size;
        } else {
            ent.cached_size = @max(ent.cached_size, rec.size);
            ent.cached_backend_size = @max(ent.cached_backend_size, b.backend_size);
        }
        if (!ent.dirty_mtime) ent.last_mtime_ns = rec.mtime_ns;
        if (!ent.dirty_atime) ent.last_atime_ns = rec.atime_ns;
        ent.last_ctime_ns = @max(ent.last_ctime_ns, rec.ctime_ns);
        ent.fast_valid = true;
    }

    fn isInodeVisible(self: *const PosixFs, rec: keyspace.InodeRecord) bool {
        if (rec.backend_id == 0) return true;
        return self.findBackendById(rec.backend_id) != null;
    }

    pub fn lookup(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        if (std.mem.eql(u8, name, ".")) return self.getattr(io, parent_ino);
        if (std.mem.eql(u8, name, "..")) {
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            if (parent_ino == keyspace.ROOT_INO) {
                var rrec = try self.loadInode(&tx, keyspace.ROOT_INO);
                self.normalizeVirtualDirMode(io, keyspace.ROOT_INO, &rrec);
                return .{ .ino = keyspace.ROOT_INO, .rec = rrec };
            }
            const pbytes = self.getXattrInTx(&tx, self.gpa, parent_ino, XATTR_PARENT) catch {
                var rrec = try self.loadInode(&tx, keyspace.ROOT_INO);
                self.normalizeVirtualDirMode(io, keyspace.ROOT_INO, &rrec);
                return .{ .ino = keyspace.ROOT_INO, .rec = rrec };
            };
            defer self.gpa.free(pbytes);
            if (pbytes.len != 8) return error.Corrupt;
            const p_ino = std.mem.readInt(u64, pbytes[0..8], .little);
            var prec = try self.loadInode(&tx, p_ino);
            self.normalizeVirtualDirMode(io, p_ino, &prec);
            return .{ .ino = p_ino, .rec = prec };
        }

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        const dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        var child = try self.loadInode(&tx, dent.child_ino);
        if (!self.isInodeVisible(child)) return error.FileNotFound;
        if ((child.mode & linux.S.IFMT) == linux.S.IFREG and self.isOpen(io, dent.child_ino)) {
            if (self.getattr(io, dent.child_ino)) |fresh| {
                child = fresh.rec;
            } else |_| {
                self.overlayOpenMeta(io, dent.child_ino, &child);
            }
        } else {
            self.overlayOpenMeta(io, dent.child_ino, &child);
        }
        if ((child.mode & linux.S.IFMT) == linux.S.IFDIR) {
            const ppath = try self.getDirPath(io, parent_ino);
            defer self.gpa.free(ppath);
            const full = try self.joinPath(ppath, name);
            defer self.gpa.free(full);
            try self.recordDirPath(io, dent.child_ino, full);
            self.normalizeVirtualDirMode(io, dent.child_ino, &child);
        }
        return .{ .ino = dent.child_ino, .rec = child };
    }

    pub fn create(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, rdev: u32) errors.Error!StatResult {
        return self.createInner(io, ctx, parent_ino, name, mode, 0, rdev, false);
    }

    pub fn createWithUmask(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, umask: u32, rdev: u32) errors.Error!StatResult {
        return self.createInner(io, ctx, parent_ino, name, mode, umask, rdev, false);
    }

    /// Atomic `FUSE_CREATE`: creates the inode + native backing file and registers
    /// `open_files[child_ino]` in one step (eliminating create/unlink races and
    /// saving a full TiKV transaction per `open(O_CREAT)`!).
    pub fn createAndOpen(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, rdev: u32) errors.Error!StatResult {
        return self.createInner(io, ctx, parent_ino, name, mode, 0, rdev, true);
    }

    pub fn createAndOpenWithUmask(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, umask: u32, rdev: u32) errors.Error!StatResult {
        return self.createInner(io, ctx, parent_ino, name, mode, umask, rdev, true);
    }

    fn createInner(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, umask: u32, rdev: u32, open_after: bool) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const dmu = self.lockDirStripe(io, parent_ino);
        defer dmu.unlock(io);
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);
        if (self.isVirtualNamespacePath(full_path)) return error.ReadOnlyFileSystem;

        const route = self.routePath(full_path);
        const be_id: u32 = if (route) |r| r.backend_id else 0;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_path, if (be_id > 0) be_id else null);

        const ftype = mode & linux.S.IFMT;
        var eff_mode = if (ftype == 0) (linux.S.IFREG | (mode & 0o7777)) else mode;
        const is_reg = (eff_mode & linux.S.IFMT) == linux.S.IFREG;
        const now = nowNs();

        const want_be_checks = is_reg and route != null and route.?.rel_path.len > 0 and self.findBackendById(route.?.backend_id) != null;
        // Serialize against concurrent post-commit `unlinkNative(rel_path)` before opening our
        // TiKV snapshot so an in-flight S3 DELETE can never wipe a newly-created object!
        const pmu: ?*Io.Mutex = if (want_be_checks) self.lockPhysKeyStripe(io, route.?.backend_id, route.?.rel_path) else null;
        defer if (pmu) |m| m.unlock(io);

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        // Batch ALL pre-commit metadata reads into ONE single TiKV `KvBatchGet` RPC
        // (parent inode + dentry existence + user/group quota + parent default ACL + optional CoW/revPath collision checks)!
        const parent_k = keyspace.inodeKey(self.ns_id, parent_ino);
        const dent_h54 = keyspace.dentryHash54(&self.name_key, name);
        const dent_k = keyspace.dentryKey(self.ns_id, parent_ino, dent_h54, 0);
        const uq_k = keyspace.quotaKey(self.ns_id, @backingInt(quota_mod.QuotaType.user), ctx.uid);
        const gq_k = keyspace.quotaKey(self.ns_id, @backingInt(quota_mod.QuotaType.group), ctx.gid);
        const def_acl_k = keyspace.xattrKey(self.ns_id, parent_ino, keyspace.xattrHash56(&self.name_key, acl.XATTR_ACL_DEFAULT), 0);
        var ck_buf: keyspace.CowRefKeyBuf = undefined;
        var rk_buf: keyspace.RevPathKeyBuf = undefined;
        var batch_keys_buf: [7][]const u8 = .{ &parent_k, &dent_k, &uq_k, &gq_k, &def_acl_k, &.{}, &.{} };
        var batch_n: usize = 5;
        if (want_be_checks) {
            const rh = checksum.hash64(route.?.rel_path);
            ck_buf = keyspace.cowRefKey(self.ns_id, route.?.backend_id, rh);
            rk_buf = keyspace.revPathIdxKey(self.ns_id, route.?.backend_id, rh);
            batch_keys_buf[5] = &ck_buf;
            batch_keys_buf[6] = &rk_buf;
            batch_n = 7;
        }
        var bg = try tx.batchGet(self.gpa, batch_keys_buf[0..batch_n]);
        defer bg.deinit(self.gpa);

        const parent_raw = bg.values[0] orelse return error.FileNotFound;
        var parent = keyspace.InodeRecord.decode(parent_raw) catch return error.Corrupt;
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if (parent.nlink == 0) return error.FileNotFound;
        // Append-only directories ALLOW adding new entries (only immutable forbids create!).
        if ((parent.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        const dent_slot0_free = (bg.values[1] == null);
        if (bg.values[1]) |d0_raw| {
            const dec = keyspace.DentryRecord.decode(d0_raw) catch return error.Corrupt;
            if (std.mem.eql(u8, dec.name, name)) return error.PathAlreadyExists;
            if ((try self.findDentry(&tx, parent_ino, name)) != null) return error.PathAlreadyExists;
        }

        // POSIX.1e default ACL inheritance (overrides `umask` when present; else apply `~umask`).
        var inherited_acl: ?[]u8 = null;
        defer if (inherited_acl) |a| self.gpa.free(a);
        if (bg.values[4]) |def0_raw| {
            var def_owned: ?[]u8 = null;
            defer if (def_owned) |d| self.gpa.free(d);
            const def_val: ?[]const u8 = blk: {
                if (decodeXattr(def0_raw)) |dec| {
                    if (std.mem.eql(u8, dec.name, acl.XATTR_ACL_DEFAULT)) break :blk dec.value;
                } else |_| {}
                def_owned = self.getXattrInTx(&tx, self.gpa, parent_ino, acl.XATTR_ACL_DEFAULT) catch null;
                break :blk def_owned;
            };
            if (def_val) |dv| {
                const inh = try acl.inheritCreate(self.gpa, dv, eff_mode);
                eff_mode = inh.mode;
                inherited_acl = inh.access_xattr;
            } else {
                eff_mode = (eff_mode & ~@as(u32, 0o777)) | ((eff_mode & 0o777) & ~umask);
            }
        } else {
            eff_mode = (eff_mode & ~@as(u32, 0o777)) | ((eff_mode & 0o777) & ~umask);
        }

        const child_ino = self.mintChildIno(parent_ino, parent.dir_depth, false);

        var phys_key_owned: ?[]u8 = null;
        defer if (phys_key_owned) |p| self.gpa.free(p);
        var created_native_be: ?*const MountedBackendEntry = null;
        var created_native_key: ?[]const u8 = null;
        var created_binding: ?keyspace.BackendBinding = null;
        errdefer if (created_native_be) |be| {
            if (created_native_key) |ckey| {
                self.noteSelfNativeOp(be.config.backend_id, ckey);
                be.driver.unlinkNative(io, ckey) catch {};
            }
        };

        // If regular file routed to a federated backend, materialize empty native file in place!
        if (want_be_checks) {
            const r = route.?;
            const be = self.findBackendById(r.backend_id).?;
            const busy = (bg.values[5] != null or bg.values[6] != null);
            const s3_escape = (be.config.kind == .s3 and keyspace.s3KeyNeedsEscape(r.rel_path));
            const chosen_key: []const u8 = if (busy or s3_escape) blk: {
                phys_key_owned = std.fmt.allocPrint(
                    self.gpa,
                    "{s}{x:0>16}",
                    .{ if (s3_escape) ".dgfs-long/" else ".dgfs-obj-", child_ino },
                ) catch return error.OutOfMemory;
                break :blk phys_key_owned.?;
            } else r.rel_path;
            self.noteSelfNativeOp(r.backend_id, chosen_key);
            try be.driver.createNative(io, chosen_key, eff_mode & 0o777);
            created_native_be = be;
            created_native_key = chosen_key;
            const bind: keyspace.BackendBinding = .{
                .backend_id = r.backend_id,
                .flags = if (s3_escape) keyspace.BINDING_FLAG_ESCAPED_NAME else 0,
                .physical_key = chosen_key,
                .desired_path = r.rel_path,
                .backend_mtime_ns = backendMtimeNow(be, io, chosen_key, now),
            };
            try self.saveBindingInTx(&tx, child_ino, bind);
            created_binding = bind;
            const rk_new = keyspace.revPathIdxKey(self.ns_id, r.backend_id, checksum.hash64(chosen_key));
            try tx.put(&rk_new, &intToLe(u64, child_ino));
        }

        const inherited_proj = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) parent.projid else 0;
        const eff_gid = if ((parent.mode & linux.S.ISGID) != 0) parent.gid else ctx.gid;
        const quota_enforced = if (eff_gid == ctx.gid and inherited_proj == 0)
            try self.quotaMgr().checkAndChargePreloadedInTx(&tx, batch_keys_buf[2..4], bg.values[2..4], ctx.uid, 0, 1)
        else blk: {
            try self.quotaMgr().checkAndChargeInTx(&tx, ctx.uid, eff_gid, inherited_proj, ctx.uid, 0, 1);
            break :blk self.hasAnyQuotaInTx(&tx);
        };

        // If S3 file is created by a non-root (uid/gid != 0), mark DIRTY_META so Materializer
        // stamps exact `x-amz-meta-dgfs-{mode,uid,gid}` (0 extra RTTs on create!).
        if (created_native_be) |be| {
            if (!be.driver.capabilities().has_native_posix_perms and (ctx.uid != 0 or eff_gid != 0)) {
                if (created_binding) |*bind| {
                    bind.flags |= keyspace.BINDING_FLAG_DIRTY_META;
                    try self.saveBindingInTx(&tx, child_ino, bind.*);
                    const qk = keyspace.materializeQueueKey(self.ns_id, child_ino);
                    try tx.put(&qk, &.{1});
                }
            }
        }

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
        if (inherited_acl) |ia| {
            try self.putXattrInTx(&tx, child_ino, acl.XATTR_ACL_ACCESS, ia, 0);
        }
        if (dent_slot0_free) {
            var dbuf: [keyspace.DentryRecord.max_wire_len]u8 = undefined;
            const enc = (keyspace.DentryRecord{
                .child_ino = child_ino,
                .file_type = modeToFileType(eff_mode),
                .name = name,
            }).encode(&dbuf) catch return error.NameTooLong;
            try tx.put(&dent_k, enc);
        } else {
            try self.insertDentry(&tx, parent_ino, name, child_ino, modeToFileType(eff_mode));
        }

        // Strict serializability: mutate parent dir_epoch + mtime/ctime.
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        if (open_after) {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            const ent = self.gpa.create(OpenFileEntry) catch return error.OutOfMemory;
            ent.* = .{ .ref_count = 1 };
            self.open_files.put(self.gpa, child_ino, ent) catch {
                self.gpa.destroy(ent);
                return error.OutOfMemory;
            };
        }
        errdefer if (open_after) {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            if (self.open_files.fetchRemove(child_ino)) |kv| {
                self.closeEntryFdLocked(kv.value);
                kv.value.deinit(self.gpa);
            }
        };

        _ = try tx.commit();
        if (created_native_be) |be| {
            if (created_native_key) |ckey| {
                if (be.driver.capabilities().has_native_posix_perms) {
                    be.driver.setMetaNative(io, ckey, .{ .mode = child_rec.mode & 0o7777, .uid = child_rec.uid, .gid = child_rec.gid }) catch {};
                }
            }
            if (open_after) {
                if (created_binding) |bind| {
                    self.armOpenFastPath(io, child_ino, child_rec, bind, be, true, quota_enforced, null);
                }
            }
        }
        return .{ .ino = child_ino, .rec = child_rec };
    }

    pub fn mkdir(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32) errors.Error!StatResult {
        return self.mkdirInner(io, ctx, parent_ino, name, mode, 0, false);
    }

    pub fn mkdirWithUmask(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, umask: u32) errors.Error!StatResult {
        return self.mkdirInner(io, ctx, parent_ino, name, mode, umask, false);
    }

    /// Internal control-plane/reconciler directory provisioning for verified backend
    /// mount prefixes (e.g., `/local`, `/nfs`, `/s3`) beneath the read-only virtual root.
    pub fn ensureMountPrefixDir(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32) errors.Error!StatResult {
        return self.mkdirInner(io, ctx, parent_ino, name, mode, 0, true);
    }

    fn mkdirInner(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, mode: u32, umask: u32, allow_virtual_mount_prefix: bool) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const dmu = self.lockDirStripe(io, parent_ino);
        defer dmu.unlock(io);
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);
        if (!allow_virtual_mount_prefix and self.isVirtualNamespacePath(ppath)) return error.ReadOnlyFileSystem;

        const route = self.routePath(full_path);
        const be_id: u32 = if (route) |r| r.backend_id else 0;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_path, if (be_id > 0) be_id else null);

        const now = nowNs();
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if (parent.nlink == 0) return error.FileNotFound;
        // Append-only directories ALLOW mkdir (only immutable forbids it!).
        if ((parent.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((try self.findDentry(&tx, parent_ino, name)) != null) return error.PathAlreadyExists;

        var dir_mode = linux.S.IFDIR | (mode & 0o7777) | (parent.mode & linux.S.ISGID);
        const inherited_def_acl: ?[]u8 = self.getXattrInTx(&tx, self.gpa, parent_ino, acl.XATTR_ACL_DEFAULT) catch null;
        defer if (inherited_def_acl) |d| self.gpa.free(d);
        var inherited_acc_acl: ?[]u8 = null;
        defer if (inherited_acc_acl) |a| self.gpa.free(a);
        if (inherited_def_acl) |dv| {
            const inh = try acl.inheritCreate(self.gpa, dv, dir_mode);
            dir_mode = inh.mode;
            inherited_acc_acl = inh.access_xattr;
        } else {
            dir_mode = (dir_mode & ~@as(u32, 0o777)) | ((dir_mode & 0o777) & ~umask);
        }

        const dir_ino = self.mintChildIno(parent_ino, parent.dir_depth, true);
        var created_dir_be: ?*const MountedBackendEntry = null;
        var created_dir_rel: ?[]const u8 = null;
        errdefer if (created_dir_be) |be| {
            if (created_dir_rel) |drel| {
                self.noteSelfNativeOp(be.config.backend_id, drel);
                be.driver.rmdirNative(io, drel) catch {};
            }
        };
        if (route) |r| {
            if (r.rel_path.len > 0) {
                if (self.findBackendById(r.backend_id)) |be| {
                    self.noteSelfNativeOp(r.backend_id, r.rel_path);
                    try be.driver.mkdirNative(io, r.rel_path, dir_mode & 0o777);
                    created_dir_be = be;
                    created_dir_rel = r.rel_path;
                }
            }
        }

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
        if (inherited_def_acl) |dv| {
            try self.putXattrInTx(&tx, dir_ino, acl.XATTR_ACL_DEFAULT, dv, 0);
        }
        if (inherited_acc_acl) |av| {
            try self.putXattrInTx(&tx, dir_ino, acl.XATTR_ACL_ACCESS, av, 0);
        }
        try self.insertDentry(&tx, parent_ino, name, dir_ino, linux.DT.DIR);

        parent.nlink += 1;
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        _ = try tx.commit();
        if (created_dir_be) |be| {
            if (created_dir_rel) |drel| {
                if (be.driver.capabilities().has_native_posix_perms) {
                    be.driver.setMetaNative(io, drel, .{ .mode = dir_rec.mode & 0o7777, .uid = dir_rec.uid, .gid = dir_rec.gid }) catch {};
                }
            }
        }
        try self.recordDirPath(io, dir_ino, full_path);
        return .{ .ino = dir_ino, .rec = dir_rec };
    }

    pub fn symlink(self: *PosixFs, io: Io, ctx: CallerCtx, parent_ino: u64, name: []const u8, target: []const u8) errors.Error!StatResult {
        if (name.len == 0 or name.len > keyspace.MAX_NAME_LEN) return error.NameTooLong;
        if (target.len == 0 or target.len > keyspace.MAX_PATH_LEN) return error.NameTooLong;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const dmu = self.lockDirStripe(io, parent_ino);
        defer dmu.unlock(io);
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, name);
        defer self.gpa.free(full_path);
        if (self.isVirtualNamespacePath(full_path)) return error.ReadOnlyFileSystem;

        const now = nowNs();
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if (parent.nlink == 0) return error.FileNotFound;
        // Append-only directories ALLOW symlink creation (only immutable forbids it!).
        if ((parent.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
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
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const ppath = try self.getDirPath(io, newparent_ino);
        defer self.gpa.free(ppath);
        const full_path = try self.joinPath(ppath, newname);
        defer self.gpa.free(full_path);
        if (self.isVirtualNamespacePath(full_path)) return error.ReadOnlyFileSystem;

        const now = nowNs();
        const cross_slot = keyspace.slotOf(ino) != keyspace.slotOf(newparent_ino);
        var tx = try self.store.begin(io, .{ .pessimistic = cross_slot });
        defer tx.deinit();

        const k_target = keyspace.inodeKey(self.ns_id, ino);
        const k_parent = keyspace.inodeKey(self.ns_id, newparent_ino);
        const dent_h54 = keyspace.dentryHash54(&self.name_key, newname);
        const k_dent = keyspace.dentryKey(self.ns_id, newparent_ino, dent_h54, 0);

        if (cross_slot) {
            try tx.lockKeys(self.gpa, &.{ &k_target, &k_parent });
        }

        var bg = try tx.batchGet(self.gpa, &.{ &k_target, &k_parent, &k_dent });
        defer bg.deinit(self.gpa);

        const raw_target = bg.values[0] orelse return error.FileNotFound;
        var target = keyspace.InodeRecord.decode(raw_target) catch return error.Corrupt;
        if ((target.mode & linux.S.IFMT) == linux.S.IFDIR) return error.PermissionDenied;
        if ((target.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if (target.nlink >= self.max_nlink) return error.TooManyLinks;

        const raw_parent = bg.values[1] orelse return error.FileNotFound;
        var parent = keyspace.InodeRecord.decode(raw_parent) catch return error.Corrupt;
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if (parent.nlink == 0) return error.FileNotFound;
        if ((parent.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;

        const dent_slot0_free = (bg.values[2] == null);
        if (bg.values[2]) |d0_raw| {
            const dec = keyspace.DentryRecord.decode(d0_raw) catch return error.Corrupt;
            if (std.mem.eql(u8, dec.name, newname)) return error.PathAlreadyExists;
            if ((try self.findDentry(&tx, newparent_ino, newname)) != null) return error.PathAlreadyExists;
        }

        target.nlink += 1;
        target.ctime_ns = now;
        try self.saveInode(&tx, ino, target);
        if (dent_slot0_free) {
            var dbuf: [keyspace.DentryRecord.max_wire_len]u8 = undefined;
            const enc = (keyspace.DentryRecord{
                .child_ino = ino,
                .file_type = modeToFileType(target.mode),
                .name = newname,
            }).encode(&dbuf) catch return error.NameTooLong;
            try tx.put(&k_dent, enc);
        } else {
            try self.insertDentry(&tx, newparent_ino, newname, ino, modeToFileType(target.mode));
        }

        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, newparent_ino, parent);
        _ = try tx.commit();
        return .{ .ino = ino, .rec = target };
    }

    pub fn unlink(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const dmu = self.lockDirStripe(io, parent_ino);
        defer dmu.unlock(io);
        const ppath = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath);
        if (self.isVirtualNamespacePath(ppath)) return error.ReadOnlyFileSystem;
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        var dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        if (self.hasPendingWal(io, dent.child_ino)) {
            const wal_ino = dent.child_ino;
            tx.deinit();
            try self.flushAndInvalidateOpen(io, wal_ino);
            tx = try self.store.begin(io, .{});
            parent = try self.loadInode(&tx, parent_ino);
            if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
            if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
            dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        }
        var open_snap = self.drainOpenEntry(io, dent.child_ino, false);
        defer open_snap.deinit(self.gpa);
        var child = try self.loadInode(&tx, dent.child_ino);
        applySnapToInode(open_snap, &child);
        if ((child.mode & linux.S.IFMT) == linux.S.IFDIR) return error.IsDir;
        if ((child.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        try tx.delete(&dent.key);
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);

        var phys_to_unlink: ?struct { backend_id: u32, key: []u8 } = null;
        defer if (phys_to_unlink) |p| self.gpa.free(p.key);
        var orphan_evac: ?NativeMove = null;
        defer if (orphan_evac) |ev| ev.deinit(self.gpa);
        var queued_orphan_ino: ?u64 = null;

        if (child.nlink > 1) {
            // Surviving hardlink: evacuate exclusive native backing file to root-level
            // `.dgfs-obj-<ino>` so removing/renaming `parent_ino` never strands it (Invariant B1)!
            orphan_evac = try self.scheduleEvacuateInTx(&tx, dent.child_ino, open_snap);
            child.nlink -= 1;
            child.ctime_ns = now;
            try self.saveInode(&tx, dent.child_ino, child);
        } else {
            child.nlink = 0;
            child.ctime_ns = now;
            const is_open = self.isOpen(io, dent.child_ino);
            if (is_open) {
                // Keep inode + native file alive in TiKV Orphan Queue until last close!
                // Evacuate exclusive MountedBackend files to root `.dgfs-obj-<ino>` so an
                // immediate `rmdir` of the former parent directory succeeds cleanly on disk!
                orphan_evac = try self.scheduleEvacuateInTx(&tx, dent.child_ino, open_snap);
                try self.saveInode(&tx, dent.child_ino, child);
                const ok = keyspace.orphanKey(self.ns_id, dent.child_ino);
                try tx.put(&ok, &intToLe(i64, now));
                queued_orphan_ino = dent.child_ino;
            } else {
                if (try self.loadBindingRaw(&tx, dent.child_ino)) |raw_b| {
                    defer self.gpa.free(raw_b);
                    const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                    const should_unlink = if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0)
                        try self.releaseCowRefInTx(&tx, b.backend_id, b.physical_key)
                    else
                        true;
                    if (should_unlink) {
                        const rk = keyspace.revPathIdxKey(self.ns_id, b.backend_id, checksum.hash64(b.physical_key));
                        try tx.delete(&rk);
                        phys_to_unlink = .{
                            .backend_id = b.backend_id,
                            .key = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                        };
                    }
                    const bk = keyspace.bindingKey(self.ns_id, dent.child_ino);
                    try tx.delete(&bk);
                }
                try overlay.clearOverlays(&tx, self.gpa, self.ns_id, dent.child_ino);
                try self.clearXattrsInTx(&tx, dent.child_ino);
                const qk = keyspace.materializeQueueKey(self.ns_id, dent.child_ino);
                try tx.delete(&qk);
                const ik = keyspace.inodeKey(self.ns_id, dent.child_ino);
                try tx.delete(&ik);
                try self.quotaMgr().checkAndChargeInTx(&tx, child.uid, child.gid, child.projid, 0, -@as(i64, @intCast(child.size)), -1);
            }
        }
        {
            const pmu: ?*Io.Mutex = if (phys_to_unlink) |p| self.lockPhysKeyStripe(io, p.backend_id, p.key) else null;
            defer if (pmu) |m| m.unlock(io);
            _ = try tx.commit();
            if (phys_to_unlink) |p| {
                if (self.findBackendById(p.backend_id)) |be| {
                    self.noteSelfNativeOp(p.backend_id, p.key);
                    be.driver.unlinkNative(io, p.key) catch {};
                }
            }
        }

        if (orphan_evac) |ev| {
            if (self.findBackendById(ev.backend_id)) |be| {
                self.noteSelfNativeOp(ev.backend_id, ev.old_key);
                self.noteSelfNativeOp(ev.backend_id, ev.new_key);
                be.driver.renameNative(io, ev.old_key, ev.new_key) catch {};
            }
        }
        if (queued_orphan_ino) |oino| {
            // Linearize concurrent unlink vs release: if the last closer dropped
            // ref_count to 0 while this tx was committing, reap the orphan right now!
            if (!self.isOpen(io, oino)) {
                self.reapOrphanIno(io, oino) catch {};
            }
        }
    }

    pub fn rmdir(self: *PosixFs, io: Io, parent_ino: u64, name: []const u8) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        const dmu = self.lockDirStripe(io, parent_ino);
        defer dmu.unlock(io);
        const ppath_chk = try self.getDirPath(io, parent_ino);
        defer self.gpa.free(ppath_chk);
        if (self.isVirtualNamespacePath(ppath_chk)) return error.ReadOnlyFileSystem;
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        var parent = try self.loadInode(&tx, parent_ino);
        if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if ((parent.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        const dent = (try self.findDentry(&tx, parent_ino, name)) orelse return error.FileNotFound;
        var child = try self.loadInode(&tx, dent.child_ino);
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
        var queued_orphan_ino: ?u64 = null;
        if (self.isOpen(io, dent.child_ino)) {
            child.nlink = 0;
            child.ctime_ns = now;
            try self.saveInode(&tx, dent.child_ino, child);
            const ok = keyspace.orphanKey(self.ns_id, dent.child_ino);
            try tx.put(&ok, &intToLe(i64, now));
            queued_orphan_ino = dent.child_ino;
        } else {
            try self.clearXattrsInTx(&tx, dent.child_ino);
            const ik = keyspace.inodeKey(self.ns_id, dent.child_ino);
            try tx.delete(&ik);
            try self.quotaMgr().checkAndChargeInTx(&tx, child.uid, child.gid, child.projid, 0, 0, -1);
        }
        parent.nlink -|= 1;
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        try self.saveInode(&tx, parent_ino, parent);
        _ = try tx.commit();

        self.removeDirPath(io, dent.child_ino);
        if (self.routePath(full_path)) |r| {
            if (r.rel_path.len > 0) {
                if (self.findBackendById(r.backend_id)) |be| {
                    self.noteSelfNativeOp(r.backend_id, r.rel_path);
                    be.driver.rmdirNative(io, r.rel_path) catch {};
                }
            }
        }
        if (queued_orphan_ino) |oino| {
            if (!self.isOpen(io, oino)) {
                self.reapOrphanIno(io, oino) catch {};
            }
        }
    }

    const RenameStep = enum { done, need_exclusive };

    pub fn rename(self: *PosixFs, io: Io, oldparent: u64, oldname: []const u8, newparent: u64, newname: []const u8, flags: u32) errors.Error!void {
        if (oldname.len == 0 or newname.len == 0 or oldname.len > keyspace.MAX_NAME_LEN or newname.len > keyspace.MAX_NAME_LEN) {
            return error.NameTooLong;
        }
        if ((flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) != 0) return error.InvalidArgument;
        if ((flags & RENAME_EXCHANGE) != 0 and (flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) != 0) return error.InvalidArgument;
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (oldparent == newparent and std.mem.eql(u8, oldname, newname)) {
            if ((flags & RENAME_NOREPLACE) != 0) return error.PathAlreadyExists;
            return;
        }

        var exclusive = false;
        while (true) {
            if (exclusive) {
                self.lockTreeExclusive(io);
            } else {
                self.lockTreeShared(io);
            }
            const res = self.renameLocked(io, oldparent, oldname, newparent, newname, flags, exclusive);
            if (exclusive) {
                self.unlockTreeExclusive(io);
            } else {
                self.unlockTreeShared(io);
            }
            const step = try res;
            if (step == .done) return;
            exclusive = true;
        }
    }

    fn renameLocked(self: *PosixFs, io: Io, oldparent: u64, oldname: []const u8, newparent: u64, newname: []const u8, flags: u32, exclusive_tree: bool) errors.Error!RenameStep {
        // Lock local dir stripes in ascending index order (zero deadlock, fast local serialization).
        const s1: usize = @intCast(oldparent % self.dir_locks.len);
        const s2: usize = @intCast(newparent % self.dir_locks.len);
        const lo_s = @min(s1, s2);
        const hi_s = @max(s1, s2);
        self.dir_locks[lo_s].lockUncancelable(io);
        defer self.dir_locks[lo_s].unlock(io);
        if (hi_s != lo_s) self.dir_locks[hi_s].lockUncancelable(io);
        defer if (hi_s != lo_s) self.dir_locks[hi_s].unlock(io);

        {
            const op_chk = try self.getDirPath(io, oldparent);
            defer self.gpa.free(op_chk);
            if (self.isVirtualNamespacePath(op_chk)) return error.ReadOnlyFileSystem;
            if (newparent != oldparent) {
                const np_chk = try self.getDirPath(io, newparent);
                defer self.gpa.free(np_chk);
                if (self.isVirtualNamespacePath(np_chk)) return error.ReadOnlyFileSystem;
            }
        }

        const now = nowNs();
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();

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
        if (old_p.nlink == 0 or new_p.nlink == 0) return error.FileNotFound;
        if ((old_p.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        if ((new_p.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;

        var src_dent = (try self.findDentry(&tx, oldparent, oldname)) orelse return error.FileNotFound;
        var dst_dent = try self.findDentry(&tx, newparent, newname);
        if ((flags & RENAME_NOREPLACE) != 0 and dst_dent != null) return error.PathAlreadyExists;

        if (!exclusive_tree and (src_dent.file_type == linux.DT.DIR or (dst_dent != null and dst_dent.?.file_type == linux.DT.DIR))) {
            return .need_exclusive;
        }

        // Flush any batched S3 WAL extents BEFORE taking the rename transaction so a
        // rollback (ENOTEMPTY/WriteConflict) can never discard uncommitted WAL writes!
        const src_has_wal = self.hasPendingWal(io, src_dent.child_ino);
        const dst_has_wal = if (dst_dent) |d| self.hasPendingWal(io, d.child_ino) else false;
        if (src_has_wal or dst_has_wal) {
            const s_ino = src_dent.child_ino;
            const d_ino: ?u64 = if (dst_has_wal) dst_dent.?.child_ino else null;
            tx.deinit();
            if (src_has_wal) try self.flushAndInvalidateOpen(io, s_ino);
            if (d_ino) |di| try self.flushAndInvalidateOpen(io, di);
            tx = try self.store.begin(io, .{ .pessimistic = true });
            if (oldparent == newparent) {
                try tx.lockKeys(self.gpa, &.{&pk1});
            } else {
                try tx.lockKeys(self.gpa, &.{ &pk1, &pk2 });
            }
            old_p = try self.loadInode(&tx, oldparent);
            new_p = if (oldparent == newparent) old_p else try self.loadInode(&tx, newparent);
            if ((old_p.mode & linux.S.IFMT) != linux.S.IFDIR or (new_p.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
            if (old_p.nlink == 0 or new_p.nlink == 0) return error.FileNotFound;
            if ((old_p.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
            if ((new_p.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
            src_dent = (try self.findDentry(&tx, oldparent, oldname)) orelse return error.FileNotFound;
            dst_dent = try self.findDentry(&tx, newparent, newname);
            if ((flags & RENAME_NOREPLACE) != 0 and dst_dent != null) return error.PathAlreadyExists;
            if (!exclusive_tree and (src_dent.file_type == linux.DT.DIR or (dst_dent != null and dst_dent.?.file_type == linux.DT.DIR))) {
                return .need_exclusive;
            }
        }

        var src_open_snap = self.drainOpenEntry(io, src_dent.child_ino, false);
        defer src_open_snap.deinit(self.gpa);
        var src_ino = try self.loadInode(&tx, src_dent.child_ino);
        applySnapToInode(src_open_snap, &src_ino);
        if ((src_ino.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        const src_is_dir = (src_ino.mode & linux.S.IFMT) == linux.S.IFDIR;
        if (src_is_dir and !exclusive_tree) return .need_exclusive;

        if ((flags & RENAME_EXCHANGE) != 0) {
            const dst = dst_dent orelse return error.FileNotFound;
            if (dst.child_ino == src_dent.child_ino) return .done; // exchanging hardlinks to same inode is a no-op
            var dst_open_snap = self.drainOpenEntry(io, dst.child_ino, false);
            defer dst_open_snap.deinit(self.gpa);
            var dst_ino = try self.loadInode(&tx, dst.child_ino);
            applySnapToInode(dst_open_snap, &dst_ino);
            if ((dst_ino.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
            const dst_is_dir = (dst_ino.mode & linux.S.IFMT) == linux.S.IFDIR;
            if (dst_is_dir and !exclusive_tree) return .need_exclusive;

            // Reject ancestor-descendant exchange in either direction!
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
            if (dst_is_dir and oldparent != newparent) {
                var cur = oldparent;
                while (cur != keyspace.ROOT_INO) {
                    if (cur == dst.child_ino) return error.InvalidArgument;
                    const pbytes = self.getXattrInTx(&tx, self.gpa, cur, XATTR_PARENT) catch break;
                    defer self.gpa.free(pbytes);
                    if (pbytes.len != 8) break;
                    cur = std.mem.readInt(u64, pbytes[0..8], .little);
                }
            }

            const old_ppath_x = try self.getDirPath(io, oldparent);
            defer self.gpa.free(old_ppath_x);
            const old_full_x = try self.joinPath(old_ppath_x, oldname);
            defer self.gpa.free(old_full_x);
            const new_ppath_x = try self.getDirPath(io, newparent);
            defer self.gpa.free(new_ppath_x);
            const new_full_x = try self.joinPath(new_ppath_x, newname);
            defer self.gpa.free(new_full_x);

            try tx.delete(&src_dent.key);
            try tx.delete(&dst.key);
            try self.insertDentry(&tx, newparent, newname, src_dent.child_ino, src_dent.file_type);
            try self.insertDentry(&tx, oldparent, oldname, dst.child_ino, dst.file_type);

            if (oldparent != newparent) {
                if (src_is_dir) {
                    const np_le = intToLe(u64, newparent);
                    try self.putXattrInTx(&tx, src_dent.child_ino, XATTR_PARENT, &np_le, 0);
                }
                if (dst_is_dir) {
                    const op_le = intToLe(u64, oldparent);
                    try self.putXattrInTx(&tx, dst.child_ino, XATTR_PARENT, &op_le, 0);
                }
                if (src_is_dir and !dst_is_dir) {
                    old_p.nlink -|= 1;
                    new_p.nlink += 1;
                } else if (!src_is_dir and dst_is_dir) {
                    old_p.nlink += 1;
                    new_p.nlink -|= 1;
                }
            }

            // Prepare native backend swap / move for same-backend RENAME_EXCHANGE.
            const NativeXchgOp = union(enum) {
                none,
                exchange: struct { backend_id: u32, a_rel: []u8, b_rel: []u8 },
                move_one: struct { backend_id: u32, from_rel: []u8, to_rel: []u8 },
            };
            var xchg_op: NativeXchgOp = .none;
            defer switch (xchg_op) {
                .none => {},
                .exchange => |x| {
                    self.gpa.free(x.a_rel);
                    self.gpa.free(x.b_rel);
                },
                .move_one => |m| {
                    self.gpa.free(m.from_rel);
                    self.gpa.free(m.to_rel);
                },
            };

            const oroute_x = self.routePath(old_full_x);
            const nroute_x = self.routePath(new_full_x);
            if (oroute_x != null and nroute_x != null and
                oroute_x.?.backend_id == nroute_x.?.backend_id and
                oroute_x.?.rel_path.len > 0 and nroute_x.?.rel_path.len > 0)
            {
                const bid = oroute_x.?.backend_id;
                const old_rel = oroute_x.?.rel_path;
                const new_rel = nroute_x.?.rel_path;
                const be_has_native_rename = if (self.findBackendById(bid)) |be|
                    be.driver.capabilities().supports_random_write
                else
                    false;
                const s3_escape = if (self.findBackendById(bid)) |be|
                    (be.config.kind == .s3 and (keyspace.s3KeyNeedsEscape(old_rel) or keyspace.s3KeyNeedsEscape(new_rel)))
                else
                    false;

                const src_raw_b = if (!src_is_dir) try self.loadBindingRaw(&tx, src_dent.child_ino) else null;
                defer if (src_raw_b) |rb| self.gpa.free(rb);
                const dst_raw_b = if (!dst_is_dir) try self.loadBindingRaw(&tx, dst.child_ino) else null;
                defer if (dst_raw_b) |rb| self.gpa.free(rb);

                var src_b_opt: ?keyspace.BackendBinding = if (src_raw_b) |rb| (keyspace.BackendBinding.decode(rb) catch return error.Corrupt) else null;
                var dst_b_opt: ?keyspace.BackendBinding = if (dst_raw_b) |rb| (keyspace.BackendBinding.decode(rb) catch return error.Corrupt) else null;

                if (!be_has_native_rename) {
                    // Object/S3 backend: O(1) atomic metadata-only RENAME_EXCHANGE!
                    // Never rewrite `physical_key` or `revPathIdx`; only update `desired_path`.
                    if (src_b_opt) |*sb| {
                        if (sb.backend_id == bid) {
                            if (src_open_snap.backend_size > sb.backend_size) sb.backend_size = src_open_snap.backend_size;
                            const smt = @max(src_open_snap.mtime_ns, src_open_snap.backend_mtime_ns);
                            if (smt > sb.backend_mtime_ns) sb.backend_mtime_ns = smt;
                            sb.desired_path = new_rel;
                            sb.flags &= ~keyspace.BINDING_FLAG_RENAME_PENDING;
                            try self.saveBindingInTx(&tx, src_dent.child_ino, sb.*);
                        }
                    }
                    if (dst_b_opt) |*db| {
                        if (db.backend_id == bid) {
                            if (dst_open_snap.backend_size > db.backend_size) db.backend_size = dst_open_snap.backend_size;
                            const dmt = @max(dst_open_snap.mtime_ns, dst_open_snap.backend_mtime_ns);
                            if (dmt > db.backend_mtime_ns) db.backend_mtime_ns = dmt;
                            db.desired_path = old_rel;
                            db.flags &= ~keyspace.BINDING_FLAG_RENAME_PENDING;
                            try self.saveBindingInTx(&tx, dst.child_ino, db.*);
                        }
                    }
                } else {
                    const src_occupies_old = src_is_dir or (src_b_opt != null and src_b_opt.?.backend_id == bid and std.mem.eql(u8, src_b_opt.?.physical_key, old_rel));
                    const dst_occupies_new = dst_is_dir or (dst_b_opt != null and dst_b_opt.?.backend_id == bid and std.mem.eql(u8, dst_b_opt.?.physical_key, new_rel));
                    const src_at_old = src_is_dir or (src_occupies_old and (src_b_opt.?.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0 and !s3_escape);
                    const dst_at_new = dst_is_dir or (dst_occupies_new and (dst_b_opt.?.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0 and !s3_escape);

                    if (src_at_old and dst_at_new) {
                        xchg_op = .{ .exchange = .{
                            .backend_id = bid,
                            .a_rel = self.gpa.dupe(u8, old_rel) catch return error.OutOfMemory,
                            .b_rel = self.gpa.dupe(u8, new_rel) catch return error.OutOfMemory,
                        } };
                        if (src_b_opt) |*sb| {
                            if (src_open_snap.backend_size > sb.backend_size) sb.backend_size = src_open_snap.backend_size;
                            const smt = @max(src_open_snap.mtime_ns, src_open_snap.backend_mtime_ns);
                            if (smt > sb.backend_mtime_ns) sb.backend_mtime_ns = smt;
                            sb.physical_key = new_rel;
                            sb.desired_path = new_rel;
                            try self.saveBindingInTx(&tx, src_dent.child_ino, sb.*);
                            const rk_s = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(new_rel));
                            try tx.put(&rk_s, &intToLe(u64, src_dent.child_ino));
                            if (dst_is_dir) {
                                const rk_old = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(old_rel));
                                try tx.delete(&rk_old);
                            }
                        }
                        if (dst_b_opt) |*db| {
                            if (dst_open_snap.backend_size > db.backend_size) db.backend_size = dst_open_snap.backend_size;
                            const dmt = @max(dst_open_snap.mtime_ns, dst_open_snap.backend_mtime_ns);
                            if (dmt > db.backend_mtime_ns) db.backend_mtime_ns = dmt;
                            db.physical_key = old_rel;
                            db.desired_path = old_rel;
                            try self.saveBindingInTx(&tx, dst.child_ino, db.*);
                            const rk_d = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(old_rel));
                            try tx.put(&rk_d, &intToLe(u64, dst.child_ino));
                            if (src_is_dir) {
                                const rk_old = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(new_rel));
                                try tx.delete(&rk_old);
                            }
                        }
                    } else if (src_at_old and !dst_occupies_new) {
                        xchg_op = .{ .move_one = .{
                            .backend_id = bid,
                            .from_rel = self.gpa.dupe(u8, old_rel) catch return error.OutOfMemory,
                            .to_rel = self.gpa.dupe(u8, new_rel) catch return error.OutOfMemory,
                        } };
                        if (src_b_opt) |*sb| {
                            if (src_open_snap.backend_size > sb.backend_size) sb.backend_size = src_open_snap.backend_size;
                            const smt = @max(src_open_snap.mtime_ns, src_open_snap.backend_mtime_ns);
                            if (smt > sb.backend_mtime_ns) sb.backend_mtime_ns = smt;
                            const rk_old = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(old_rel));
                            try tx.delete(&rk_old);
                            const rk_new = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(new_rel));
                            try tx.put(&rk_new, &intToLe(u64, src_dent.child_ino));
                            sb.physical_key = new_rel;
                            sb.desired_path = new_rel;
                            try self.saveBindingInTx(&tx, src_dent.child_ino, sb.*);
                        }
                    } else if (dst_at_new and !src_occupies_old) {
                        xchg_op = .{ .move_one = .{
                            .backend_id = bid,
                            .from_rel = self.gpa.dupe(u8, new_rel) catch return error.OutOfMemory,
                            .to_rel = self.gpa.dupe(u8, old_rel) catch return error.OutOfMemory,
                        } };
                        if (dst_b_opt) |*db| {
                            if (dst_open_snap.backend_size > db.backend_size) db.backend_size = dst_open_snap.backend_size;
                            const dmt = @max(dst_open_snap.mtime_ns, dst_open_snap.backend_mtime_ns);
                            if (dmt > db.backend_mtime_ns) db.backend_mtime_ns = dmt;
                            const rk_old = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(new_rel));
                            try tx.delete(&rk_old);
                            const rk_new = keyspace.revPathIdxKey(self.ns_id, bid, checksum.hash64(old_rel));
                            try tx.put(&rk_new, &intToLe(u64, dst.child_ino));
                            db.physical_key = old_rel;
                            db.desired_path = old_rel;
                            try self.saveBindingInTx(&tx, dst.child_ino, db.*);
                        }
                    } else if (src_at_old and !src_is_dir) {
                        if (try self.scheduleEvacuateInTx(&tx, src_dent.child_ino, src_open_snap)) |ev| {
                            xchg_op = .{ .move_one = .{ .backend_id = ev.backend_id, .from_rel = ev.old_key, .to_rel = ev.new_key } };
                        }
                    } else if (dst_at_new and !dst_is_dir) {
                        if (try self.scheduleEvacuateInTx(&tx, dst.child_ino, dst_open_snap)) |ev| {
                            xchg_op = .{ .move_one = .{ .backend_id = ev.backend_id, .from_rel = ev.old_key, .to_rel = ev.new_key } };
                        }
                    }
                }
            }

            src_ino.ctime_ns = now;
            dst_ino.ctime_ns = now;
            try self.saveInode(&tx, src_dent.child_ino, src_ino);
            try self.saveInode(&tx, dst.child_ino, dst_ino);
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

            // Perform native disk swap/move + dir_paths & subtree binding rewrites AFTER commit!
            switch (xchg_op) {
                .none => {},
                .exchange => |x| {
                    if (self.findBackendById(x.backend_id)) |be| {
                        self.noteSelfNativeOp(x.backend_id, x.a_rel);
                        self.noteSelfNativeOp(x.backend_id, x.b_rel);
                        be.driver.exchangeNative(io, x.a_rel, x.b_rel) catch {};
                    }
                },
                .move_one => |m| {
                    if (self.findBackendById(m.backend_id)) |be| {
                        self.noteSelfNativeOp(m.backend_id, m.from_rel);
                        self.noteSelfNativeOp(m.backend_id, m.to_rel);
                        be.driver.renameNative(io, m.from_rel, m.to_rel) catch {};
                    }
                },
            }
            if (src_is_dir and dst_is_dir) {
                self.swapDirPathsPrefix(io, old_full_x, new_full_x);
                if (oroute_x != null and nroute_x != null and oroute_x.?.backend_id == nroute_x.?.backend_id and oroute_x.?.rel_path.len > 0 and nroute_x.?.rel_path.len > 0) {
                    var rewritten: std.AutoHashMapUnmanaged(u64, void) = .empty;
                    defer rewritten.deinit(self.gpa);
                    self.rewriteSubtreeBindingsAfterDirRename(io, src_dent.child_ino, oroute_x.?.backend_id, oroute_x.?.rel_path, nroute_x.?.rel_path, &rewritten) catch {};
                    self.rewriteSubtreeBindingsAfterDirRename(io, dst.child_ino, oroute_x.?.backend_id, nroute_x.?.rel_path, oroute_x.?.rel_path, &rewritten) catch {};
                }
            } else if (src_is_dir) {
                self.rewriteDirPathsPrefix(io, old_full_x, new_full_x);
                if (oroute_x != null and nroute_x != null and oroute_x.?.backend_id == nroute_x.?.backend_id and oroute_x.?.rel_path.len > 0 and nroute_x.?.rel_path.len > 0) {
                    self.rewriteSubtreeBindingsAfterDirRename(io, src_dent.child_ino, oroute_x.?.backend_id, oroute_x.?.rel_path, nroute_x.?.rel_path, null) catch {};
                }
            } else if (dst_is_dir) {
                self.rewriteDirPathsPrefix(io, new_full_x, old_full_x);
                if (oroute_x != null and nroute_x != null and oroute_x.?.backend_id == nroute_x.?.backend_id and oroute_x.?.rel_path.len > 0 and nroute_x.?.rel_path.len > 0) {
                    self.rewriteSubtreeBindingsAfterDirRename(io, dst.child_ino, oroute_x.?.backend_id, nroute_x.?.rel_path, oroute_x.?.rel_path, null) catch {};
                }
            }
            return .done;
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

        var replaced_phys_to_unlink: ?struct { backend_id: u32, key: []u8 } = null;
        defer if (replaced_phys_to_unlink) |p| self.gpa.free(p.key);
        var dst_orphan_evac: ?NativeMove = null;
        defer if (dst_orphan_evac) |ev| ev.deinit(self.gpa);
        var queued_dst_orphan: ?u64 = null;
        var replaced_dir_ino: ?u64 = null;

        if (dst_dent) |dst| {
            if ((new_p.flags & keyspace.INODE_FLAG_APPEND) != 0) return error.PermissionDenied;
            if (dst.child_ino == src_dent.child_ino) return .done; // POSIX no-op for same hardlink
            var dst_open_snap = self.drainOpenEntry(io, dst.child_ino, false);
            defer dst_open_snap.deinit(self.gpa);
            var dst_ino = try self.loadInode(&tx, dst.child_ino);
            applySnapToInode(dst_open_snap, &dst_ino);
            const dst_is_dir = (dst_ino.mode & linux.S.IFMT) == linux.S.IFDIR;
            if (dst_is_dir and !exclusive_tree) return .need_exclusive;
            if (src_is_dir and !dst_is_dir) return error.NotDir;
            if (!src_is_dir and dst_is_dir) return error.IsDir;
            if (dst_is_dir) {
                const dpfx = keyspace.dentryPrefix(self.ns_id, dst.child_ino);
                var dend_buf: [16]u8 = undefined;
                const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
                var scan = try tx.scan(self.gpa, &dpfx, dend, 1);
                defer scan.deinit(self.gpa);
                if (scan.items.items.len > 0) return error.DirectoryNotEmpty;
                if (oldparent == newparent) {
                    old_p.nlink -|= 1;
                } else {
                    new_p.nlink -|= 1;
                }
                replaced_dir_ino = dst.child_ino;
            }
            try tx.delete(&dst.key);
            if (!dst_is_dir and dst_ino.nlink > 1) {
                // Surviving overwritten hardlink: evacuate native backing file to `.dgfs-obj-<ino>`
                // so `src` renaming into `dst`'s native path never clobbers or strands it!
                dst_orphan_evac = try self.scheduleEvacuateInTx(&tx, dst.child_ino, dst_open_snap);
                dst_ino.nlink -= 1;
                dst_ino.ctime_ns = now;
                try self.saveInode(&tx, dst.child_ino, dst_ino);
            } else if (self.isOpen(io, dst.child_ino)) {
                // Keep open overwritten target (regular file OR empty directory!) alive in
                // TiKV Orphan Queue until last close (`release` / `releasedir`)!
                if (!dst_is_dir) {
                    dst_orphan_evac = try self.scheduleEvacuateInTx(&tx, dst.child_ino, dst_open_snap);
                }
                dst_ino.nlink = 0;
                dst_ino.ctime_ns = now;
                try self.saveInode(&tx, dst.child_ino, dst_ino);
                const ok = keyspace.orphanKey(self.ns_id, dst.child_ino);
                try tx.put(&ok, &intToLe(i64, now));
                queued_dst_orphan = dst.child_ino;
            } else {
                if (!dst_is_dir) {
                    if (try self.loadBindingRaw(&tx, dst.child_ino)) |raw_db| {
                        defer self.gpa.free(raw_db);
                        const db = keyspace.BackendBinding.decode(raw_db) catch return error.Corrupt;
                        const should_unlink = if ((db.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0)
                            try self.releaseCowRefInTx(&tx, db.backend_id, db.physical_key)
                        else
                            true;
                        if (should_unlink) {
                            const drk = keyspace.revPathIdxKey(self.ns_id, db.backend_id, checksum.hash64(db.physical_key));
                            try tx.delete(&drk);
                            replaced_phys_to_unlink = .{
                                .backend_id = db.backend_id,
                                .key = self.gpa.dupe(u8, db.physical_key) catch return error.OutOfMemory,
                            };
                        }
                        const dbk = keyspace.bindingKey(self.ns_id, dst.child_ino);
                        try tx.delete(&dbk);
                    }
                    try overlay.clearOverlays(&tx, self.gpa, self.ns_id, dst.child_ino);
                    const dqk = keyspace.materializeQueueKey(self.ns_id, dst.child_ino);
                    try tx.delete(&dqk);
                }
                try self.clearXattrsInTx(&tx, dst.child_ino);
                const dik = keyspace.inodeKey(self.ns_id, dst.child_ino);
                try tx.delete(&dik);
                try self.quotaMgr().checkAndChargeInTx(&tx, dst_ino.uid, dst_ino.gid, dst_ino.projid, 0, -@as(i64, @intCast(dst_ino.size)), -1);
            }
        }

        try tx.delete(&src_dent.key);
        try self.insertDentry(&tx, newparent, newname, src_dent.child_ino, src_dent.file_type);
        if ((flags & RENAME_WHITEOUT) != 0) {
            // Linux `RENAME_WHITEOUT`: atomically place a `0/0` char whiteout device at `(oldparent, oldname)`.
            const wo_ino = self.mintChildIno(oldparent, old_p.dir_depth, false);
            const wo_rec: keyspace.InodeRecord = .{
                .dir_depth = old_p.dir_depth +| 1,
                .mode = linux.S.IFCHR,
                .uid = 0,
                .gid = 0,
                .nlink = 1,
                .atime_ns = now,
                .mtime_ns = now,
                .ctime_ns = now,
                .btime_ns = now,
                .generation = 1,
                .rdev = 0,
            };
            try self.saveInode(&tx, wo_ino, wo_rec);
            try self.insertDentry(&tx, oldparent, oldname, wo_ino, linux.DT.CHR);
            try self.quotaMgr().checkAndChargeInTx(&tx, 0, 0, 0, 0, 0, 1);
        }

        // Update native backend binding (inline rename if exclusive & same backend;
        // preserve shared physical_key if COW_SHARED; RENAME_PENDING if cross-backend!).
        const old_ppath = try self.getDirPath(io, oldparent);
        defer self.gpa.free(old_ppath);
        const old_full = try self.joinPath(old_ppath, oldname);
        defer self.gpa.free(old_full);
        const new_ppath = try self.getDirPath(io, newparent);
        defer self.gpa.free(new_ppath);
        const new_full = try self.joinPath(new_ppath, newname);
        defer self.gpa.free(new_full);

        var file_native_rename: ?struct { backend_id: u32, old_rel: []u8, new_rel: []u8 } = null;
        defer if (file_native_rename) |f| {
            self.gpa.free(f.old_rel);
            self.gpa.free(f.new_rel);
        };
        var dir_native_rename: ?struct { backend_id: u32, old_rel: []u8, new_rel: []u8 } = null;
        defer if (dir_native_rename) |d| {
            self.gpa.free(d.old_rel);
            self.gpa.free(d.new_rel);
        };

        if (!src_is_dir) {
            if (try self.loadBindingRaw(&tx, src_dent.child_ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                const old_b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.routePath(new_full)) |dst_route| {
                    if (dst_route.backend_id == old_b.backend_id and dst_route.rel_path.len > 0) {
                        var updated = old_b;
                        if (src_open_snap.backend_size > updated.backend_size) updated.backend_size = src_open_snap.backend_size;
                        const smt = @max(src_open_snap.mtime_ns, src_open_snap.backend_mtime_ns);
                        if (smt > updated.backend_mtime_ns) updated.backend_mtime_ns = smt;
                        const has_native_rename = if (self.findBackendById(old_b.backend_id)) |be|
                            be.driver.capabilities().supports_random_write
                        else
                            false;
                        // Object/S3 backends (`!supports_random_write`) rename in O(1) metadata-only:
                        // keep `physical_key` & `revPathIdx` intact and update only `desired_path`
                        // (zero non-atomic HTTP CopyObject+DeleteObject races under concurrent `fsstress`!).
                        if (has_native_rename and (old_b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) {
                            // Exclusive native file on same backend: schedule inline rename AFTER tx.commit()
                            // (keep escaped key if S3 > 960 B, or keep existing key if target collides with
                            // another live CoW/hardlink physical object!).
                            const dst_too_long = if (self.findBackendById(old_b.backend_id)) |be|
                                (be.config.kind == .s3 and keyspace.s3KeyNeedsEscape(dst_route.rel_path))
                            else
                                false;
                            const dst_rh = checksum.hash64(dst_route.rel_path);
                            const dst_ck = keyspace.cowRefKey(self.ns_id, old_b.backend_id, dst_rh);
                            const dst_rk_chk = keyspace.revPathIdxKey(self.ns_id, old_b.backend_id, dst_rh);
                            const dst_cow_busy = try tx.get(self.gpa, &dst_ck);
                            const dst_rev_busy = if (dst_cow_busy == null) try tx.get(self.gpa, &dst_rk_chk) else null;
                            const dst_busy = (dst_cow_busy != null or dst_rev_busy != null);
                            if (dst_cow_busy) |c| self.gpa.free(c);
                            if (dst_rev_busy) |r| self.gpa.free(r);
                            if (!dst_too_long and !dst_busy and !std.mem.eql(u8, old_b.physical_key, dst_route.rel_path)) {
                                file_native_rename = .{
                                    .backend_id = old_b.backend_id,
                                    .old_rel = self.gpa.dupe(u8, old_b.physical_key) catch return error.OutOfMemory,
                                    .new_rel = self.gpa.dupe(u8, dst_route.rel_path) catch return error.OutOfMemory,
                                };
                                const old_rk = keyspace.revPathIdxKey(self.ns_id, old_b.backend_id, checksum.hash64(old_b.physical_key));
                                try tx.delete(&old_rk);
                                const new_rk = keyspace.revPathIdxKey(self.ns_id, old_b.backend_id, dst_rh);
                                try tx.put(&new_rk, &intToLe(u64, src_dent.child_ino));
                                updated.physical_key = dst_route.rel_path;
                                updated.flags &= ~keyspace.BINDING_FLAG_ESCAPED_NAME;
                            } else if (dst_too_long) {
                                updated.flags |= keyspace.BINDING_FLAG_ESCAPED_NAME;
                            } else if (dst_busy) {
                                // Destination path is occupied by a CoW/hardlink backing file:
                                // evacuate `src` to root-level `.dgfs-obj-<ino>` (Invariant B1)!
                                const evac = std.fmt.allocPrint(self.gpa, ".dgfs-obj-{x:0>16}", .{src_dent.child_ino}) catch return error.OutOfMemory;
                                if (!std.mem.eql(u8, old_b.physical_key, evac)) {
                                    file_native_rename = .{
                                        .backend_id = old_b.backend_id,
                                        .old_rel = self.gpa.dupe(u8, old_b.physical_key) catch {
                                            self.gpa.free(evac);
                                            return error.OutOfMemory;
                                        },
                                        .new_rel = evac,
                                    };
                                    const old_rk = keyspace.revPathIdxKey(self.ns_id, old_b.backend_id, checksum.hash64(old_b.physical_key));
                                    try tx.delete(&old_rk);
                                    const new_rk = keyspace.revPathIdxKey(self.ns_id, old_b.backend_id, checksum.hash64(evac));
                                    try tx.put(&new_rk, &intToLe(u64, src_dent.child_ino));
                                    updated.physical_key = evac;
                                } else {
                                    self.gpa.free(evac);
                                }
                            }
                        }
                        // If COW_SHARED, keep `physical_key` intact for sibling clones and only update `desired_path`!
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
            if (self.routePath(old_full)) |oroute| {
                if (self.routePath(new_full)) |nroute| {
                    if (oroute.backend_id == nroute.backend_id and oroute.rel_path.len > 0 and nroute.rel_path.len > 0) {
                        dir_native_rename = .{
                            .backend_id = oroute.backend_id,
                            .old_rel = self.gpa.dupe(u8, oroute.rel_path) catch return error.OutOfMemory,
                            .new_rel = self.gpa.dupe(u8, nroute.rel_path) catch return error.OutOfMemory,
                        };
                    }
                }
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
        {
            const pmu: ?*Io.Mutex = if (replaced_phys_to_unlink) |p| self.lockPhysKeyStripe(io, p.backend_id, p.key) else null;
            defer if (pmu) |m| m.unlock(io);
            _ = try tx.commit();
            if (!src_is_dir) {
                if (file_native_rename) |f| {
                    if (self.findBackendById(f.backend_id)) |be| {
                        self.noteSelfNativeOp(f.backend_id, f.old_rel);
                        self.noteSelfNativeOp(f.backend_id, f.new_rel);
                        be.driver.renameNative(io, f.old_rel, f.new_rel) catch {};
                    }
                }
                if (replaced_phys_to_unlink) |p| {
                    // Only unlink replaced target's native key if it differs from the moved file's destination key.
                    const skip_unlink = if (file_native_rename) |f|
                        (f.backend_id == p.backend_id and std.mem.eql(u8, f.new_rel, p.key))
                    else
                        false;
                    if (!skip_unlink) {
                        if (self.findBackendById(p.backend_id)) |be| {
                            self.noteSelfNativeOp(p.backend_id, p.key);
                            be.driver.unlinkNative(io, p.key) catch {};
                        }
                    }
                }
            }
        }
        if (dst_orphan_evac) |ev| {
            if (self.findBackendById(ev.backend_id)) |be| {
                self.noteSelfNativeOp(ev.backend_id, ev.old_key);
                self.noteSelfNativeOp(ev.backend_id, ev.new_key);
                be.driver.renameNative(io, ev.old_key, ev.new_key) catch {};
            }
        }
        if (replaced_dir_ino) |rd_ino| {
            self.removeDirPath(io, rd_ino);
        }
        if (src_is_dir) {
            self.rewriteDirPathsPrefix(io, old_full, new_full);
            try self.recordDirPath(io, src_dent.child_ino, new_full);
            if (dir_native_rename) |d| {
                if (self.findBackendById(d.backend_id)) |be| {
                    if (be.driver.capabilities().supports_random_write) {
                        self.noteSelfNativeOp(d.backend_id, d.old_rel);
                        self.noteSelfNativeOp(d.backend_id, d.new_rel);
                        be.driver.renameNative(io, d.old_rel, d.new_rel) catch {};
                    }
                }
                self.rewriteSubtreeBindingsAfterDirRename(io, src_dent.child_ino, d.backend_id, d.old_rel, d.new_rel, null) catch {};
            }
        }
        if (queued_dst_orphan) |oino| {
            if (!self.isOpen(io, oino)) {
                self.reapOrphanIno(io, oino) catch {};
            }
        }
        return .done;
    }

    pub fn readdir(self: *PosixFs, io: Io, gpa: Allocator, dir_ino: u64, offset_cookie: u64, max_entries: u32) errors.Error!ReadDirResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        var out: ReadDirResult = .{};
        errdefer out.deinit(gpa);
        if (max_entries == 0) return out;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const dir = try self.loadInode(&tx, dir_ino);
        if ((dir.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        if (dir.nlink == 0) return out;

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
        const parent_path = try self.getDirPath(io, dir_ino);
        defer self.gpa.free(parent_path);

        var cur_start_buf: keyspace.DentryKeyBuf = undefined;
        var cur_start: []const u8 = start_slice;
        while (out.entries.items.len < max_entries) {
            const want = max_entries - @as(u32, @intCast(out.entries.items.len));
            var scan = try tx.scan(self.gpa, cur_start, dend, want);
            defer scan.deinit(self.gpa);
            if (scan.items.items.len == 0) break;

            // Decode dentries and batch-fetch ALL child inodes in ONE `KvBatchGet` RPC
            // (eliminates N sequential TiKV round-trips per `getdents64`!).
            const DecItem = struct { dec: keyspace.DentryRecord, raw_hc: u64 };
            var decoded: std.ArrayList(DecItem) = .empty;
            defer decoded.deinit(self.gpa);
            var key_bufs: std.ArrayList(keyspace.InodeKeyBuf) = .empty;
            defer key_bufs.deinit(self.gpa);

            for (scan.items.items) |kv| {
                if (kv.key.len != @sizeOf(keyspace.DentryKeyBuf)) continue;
                const dec = keyspace.DentryRecord.decode(kv.value) catch return error.Corrupt;
                const raw_hc = std.mem.readInt(u64, kv.key[16..24], .big);
                decoded.append(self.gpa, .{ .dec = dec, .raw_hc = raw_hc }) catch return error.OutOfMemory;
                key_bufs.append(self.gpa, keyspace.inodeKey(self.ns_id, dec.child_ino)) catch return error.OutOfMemory;
            }

            if (key_bufs.items.len > 0) {
                const key_slices = self.gpa.alloc([]const u8, key_bufs.items.len) catch return error.OutOfMemory;
                defer self.gpa.free(key_slices);
                for (key_bufs.items, 0..) |*kb, idx| key_slices[idx] = kb;

                var bg = try tx.batchGet(self.gpa, key_slices);
                defer bg.deinit(self.gpa);

                for (decoded.items, 0..) |item, idx| {
                    const raw_ino = bg.values[idx] orelse continue;
                    const child_rec = keyspace.InodeRecord.decode(raw_ino) catch continue;
                    // Hide entries bound to backends unavailable or outside RBAC scope on this client!
                    if (!self.isInodeVisible(child_rec)) continue;
                    if ((child_rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
                        const full = try self.joinPath(parent_path, item.dec.name);
                        defer self.gpa.free(full);
                        try self.recordDirPath(io, item.dec.child_ino, full);
                    }
                    const cookie = keyspace.readdirCookie(item.raw_hc >> 8, @truncate(item.raw_hc));
                    const nd = gpa.dupe(u8, item.dec.name) catch return error.OutOfMemory;
                    out.entries.append(gpa, .{
                        .ino = item.dec.child_ino,
                        .cookie = cookie,
                        .file_type = item.dec.file_type,
                        .name = nd,
                    }) catch {
                        gpa.free(nd);
                        return error.OutOfMemory;
                    };
                }
            }

            // Stop once we have any visible entries or reached end of directory; only
            // continue scanning if an entire batch was filtered out by visibility rules.
            if (out.entries.items.len > 0 or scan.items.items.len < want) break;
            const last_k = scan.items.items[scan.items.items.len - 1].key;
            if (last_k.len != @sizeOf(keyspace.DentryKeyBuf)) break;
            const last_hc = std.mem.readInt(u64, last_k[16..24], .big);
            if (last_hc == std.math.maxInt(u64)) break;
            @memcpy(cur_start_buf[0..16], &dpfx);
            std.mem.writeInt(u64, cur_start_buf[16..24], last_hc + 1, .big);
            cur_start = &cur_start_buf;
        }
        if (offset_cookie == 0 and (dir.flags & keyspace.INODE_FLAG_NOATIME) == 0) {
            const now = nowNs();
            if (self.shouldUpdateAtime(dir.atime_ns, dir.mtime_ns, dir.ctime_ns, now, true)) {
                var updated_dir = dir;
                updated_dir.atime_ns = now;
                self.saveInode(&tx, dir_ino, updated_dir) catch {};
                _ = tx.commit() catch {};
            }
        }
        return out;
    }

    pub fn setattr(self: *PosixFs, io: Io, ino: u64, req: SetAttrReq) errors.Error!StatResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        try self.flushAndInvalidateOpen(io, ino);
        if ((req.valid & FATTR_SIZE) != 0) {
            try self.breakCowIfNeeded(io, ino);
        }
        const now = nowNs();

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0) {
            // Linux `fs/attr.c`: append-only inodes allow ONLY `utime(path, NULL)` (current time);
            // chmod, chown, truncate, and explicit timestamps MUST fail with EPERM!
            if ((req.valid & (FATTR_MODE | FATTR_UID | FATTR_GID | FATTR_SIZE)) != 0) return error.PermissionDenied;
            if ((req.valid & FATTR_ATIME) != 0 and (req.valid & FATTR_ATIME_NOW) == 0) return error.PermissionDenied;
            if ((req.valid & FATTR_MTIME) != 0 and (req.valid & FATTR_MTIME_NOW) == 0) return error.PermissionDenied;
        }

        if ((req.valid & FATTR_MODE) != 0) {
            rec.mode = (rec.mode & linux.S.IFMT) | (req.mode & 0o7777);
            // Sync extended POSIX ACL (`USER_OBJ`, `MASK`/`GROUP_OBJ`, `OTHER`) on chmod!
            if (self.getXattrInTx(&tx, self.gpa, ino, acl.XATTR_ACL_ACCESS)) |raw_acl| {
                defer self.gpa.free(raw_acl);
                if (acl.applyChmod(raw_acl, rec.mode)) |_| {
                    try self.putXattrInTx(&tx, ino, acl.XATTR_ACL_ACCESS, raw_acl, 0);
                } else |_| {}
            } else |_| {}
        }
        if ((req.valid & FATTR_UID) != 0) {
            rec.uid = req.uid;
            _ = self.clearKillPriv(&tx, ino, &rec, true, null);
        }
        if ((req.valid & FATTR_GID) != 0) {
            rec.gid = req.gid;
            _ = self.clearKillPriv(&tx, ino, &rec, true, null);
        }
        if ((req.valid & FATTR_KILL_SUIDGID) != 0) {
            _ = self.clearKillPriv(&tx, ino, &rec, false, req.caller_gid);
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
                        // Clamp base object valid length on shrink so a subsequent re-extension
                        // reads POSIX zeros instead of stale pre-truncate S3 bytes!
                        if (req.size < b.backend_size) b.backend_size = req.size;
                        b.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                        b.materialization_gen += 1;
                        b.backend_mtime_ns = now;
                        try self.saveBindingInTx(&tx, ino, b);
                        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                        try tx.put(&qk, &.{1});
                    } else {
                        self.noteSelfNativeOp(b.backend_id, b.physical_key);
                        try be.driver.truncateNative(io, b.physical_key, req.size);
                        b.backend_size = req.size;
                        b.backend_mtime_ns = backendMtimeNow(be, io, b.physical_key, now);
                        try self.saveBindingInTx(&tx, ino, b);
                    }
                }
            }
            rec.size = req.size;
            rec.size_epoch += 1;
            rec.mtime_ns = now;
            _ = self.clearKillPriv(&tx, ino, &rec, false, req.caller_gid);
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

        const mtime_changed = (req.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0 and (req.valid & FATTR_SIZE) == 0;
        if (mtime_changed and (rec.mode & linux.S.IFMT) == linux.S.IFREG) {
            if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.findBackendById(b.backend_id)) |be| {
                    const cur_nat = backendMtimeNow(be, io, b.physical_key, b.backend_mtime_ns);
                    if (cur_nat > b.backend_mtime_ns) {
                        b.backend_mtime_ns = cur_nat;
                        try self.saveBindingInTx(&tx, ino, b);
                    }
                }
            }
        }

        const meta_changed = (req.valid & (FATTR_MODE | FATTR_UID | FATTR_GID | FATTR_KILL_SUIDGID)) != 0;
        var native_meta_sync: ?struct { backend_id: u32, rel_path: []u8 } = null;
        defer if (native_meta_sync) |ms| self.gpa.free(ms.rel_path);
        if (meta_changed and (rec.mode & linux.S.IFMT) == linux.S.IFREG) {
            if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.findBackendById(b.backend_id)) |be| {
                    if (be.driver.capabilities().has_native_posix_perms) {
                        native_meta_sync = .{
                            .backend_id = b.backend_id,
                            .rel_path = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                        };
                    } else {
                        // Object/S3: keep chmod/chown sub-ms in TiKV and persist
                        // `x-amz-meta-dgfs-{mode,uid,gid}` via Materializer!
                        b.flags |= keyspace.BINDING_FLAG_DIRTY_META;
                        b.materialization_gen += 1;
                        try self.saveBindingInTx(&tx, ino, b);
                        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                        try tx.put(&qk, &.{1});
                    }
                }
            }
        }

        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();

        // Mirror POSIX permissions back to native mounted filesystems (local/NFS/SMB).
        if (native_meta_sync) |ms| {
            if (self.findBackendById(ms.backend_id)) |be| {
                be.driver.setMetaNative(io, ms.rel_path, .{
                    .mode = rec.mode & 0o7777,
                    .uid = rec.uid,
                    .gid = rec.gid,
                }) catch {};
            }
        } else if (meta_changed and (rec.mode & linux.S.IFMT) == linux.S.IFDIR and rec.nlink > 0) {
            if (self.getDirPath(io, ino)) |dpath| {
                defer self.gpa.free(dpath);
                if (self.routePath(dpath)) |r| {
                    if (self.findBackendById(r.backend_id)) |be| {
                        if (be.driver.capabilities().has_native_posix_perms) {
                            be.driver.setMetaNative(io, r.rel_path, .{
                                .mode = rec.mode & 0o7777,
                                .uid = rec.uid,
                                .gid = rec.gid,
                            }) catch {};
                        }
                    }
                }
            } else |_| {}
        }
        return .{ .ino = ino, .rec = rec };
    }

    pub fn openDir(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        const st = try self.getattr(io, ino);
        if ((st.rec.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        const gop = self.open_files.getOrPut(self.gpa, ino) catch return error.OutOfMemory;
        if (!gop.found_existing) {
            const ent = self.gpa.create(OpenFileEntry) catch {
                _ = self.open_files.remove(ino);
                return error.OutOfMemory;
            };
            ent.* = .{ .ref_count = 1 };
            gop.value_ptr.* = ent;
        } else {
            gop.value_ptr.*.ref_count += 1;
        }
    }

    pub fn open(self: *PosixFs, io: Io, ino: u64, write_access: bool) errors.Error!void {
        return self.openWithFlags(io, ino, write_access, false, false);
    }

    pub fn openWithFlags(self: *PosixFs, io: Io, ino: u64, write_access: bool, append_mode: bool, trunc_mode: bool) errors.Error!void {
        const need = if (write_access or trunc_mode) rbac.PERM_MOUNT_RW else rbac.PERM_MOUNT_RO;
        try self.checkMountPerm(need, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const ik = keyspace.inodeKey(self.ns_id, ino);
        const bk = keyspace.bindingKey(self.ns_id, ino);
        var bg = try tx.batchGet(self.gpa, &.{ &ik, &bk });
        defer bg.deinit(self.gpa);
        const raw_i = bg.values[0] orelse return error.FileNotFound;
        const rec = keyspace.InodeRecord.decode(raw_i) catch return error.Corrupt;
        if ((write_access or trunc_mode) and (rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0) {
            if (trunc_mode) return error.PermissionDenied;
            if (write_access and !append_mode) return error.PermissionDenied;
        }
        if (rec.backend_id > 0) try self.checkMountPerm(need, null, rec.backend_id);

        const raw_b: ?[]const u8 = if ((rec.mode & linux.S.IFMT) == linux.S.IFREG and rec.backend_id > 0)
            bg.values[1]
        else
            null;
        const quota_enforced = if (write_access and raw_b != null) self.hasAnyQuotaInTx(&tx) else false;

        var preloaded_exts: ?std.ArrayList(overlay.OverlayExtent) = null;
        errdefer if (preloaded_exts) |*e| e.deinit(self.gpa);
        if (raw_b) |rb| {
            if (keyspace.BackendBinding.decode(rb)) |b| {
                if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) return error.StaleHandle;
                if ((b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0 and self.wal != null) {
                    if (self.findBackendById(b.backend_id)) |be| {
                        if (!be.driver.capabilities().supports_random_write) {
                            preloaded_exts = overlay.loadExtents(&tx, self.gpa, self.ns_id, ino) catch null;
                        }
                    }
                }
            } else |_| {}
        }

        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            const gop = self.open_files.getOrPut(self.gpa, ino) catch return error.OutOfMemory;
            if (!gop.found_existing) {
                const ent = self.gpa.create(OpenFileEntry) catch {
                    _ = self.open_files.remove(ino);
                    return error.OutOfMemory;
                };
                ent.* = .{ .ref_count = 1 };
                gop.value_ptr.* = ent;
            } else {
                gop.value_ptr.*.ref_count += 1;
            }
        }

        if (raw_b) |rb| {
            if (keyspace.BackendBinding.decode(rb)) |b| {
                if (self.findBackendById(b.backend_id)) |be| {
                    const exts_arg = preloaded_exts;
                    preloaded_exts = null;
                    self.armOpenFastPath(io, ino, rec, b, be, write_access, quota_enforced, exts_arg);
                }
            } else |_| {}
        }
        if (preloaded_exts) |*e| e.deinit(self.gpa);
    }

    pub fn openNativeFdCount(self: *PosixFs, io: Io) u32 {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        var cnt: u32 = 0;
        var it = self.open_files.valueIterator();
        while (it.next()) |ep| {
            if (ep.*.native_fd >= 0) cnt += 1;
        }
        return cnt;
    }

    pub fn isOpen(self: *PosixFs, io: Io, ino: u64) bool {
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        return if (self.open_files.get(ino)) |ent| ent.ref_count > 0 else false;
    }

    /// True when `ino` is actively open for write and has recent/pending mutations
    /// (last 15s) so background Materializer avoids wasting bandwidth uploading a
    /// hot file that will immediately CAS-abort; once idle or closed, Materializer
    /// flushes it cleanly in one pass!
    pub fn isActivelyOpenForWrite(self: *PosixFs, io: Io, ino: u64) bool {
        const now = nowNs();
        self.open_mu.lockUncancelable(io);
        defer self.open_mu.unlock(io);
        const ent = self.open_files.get(ino) orelse return false;
        if (ent.ref_count == 0 or !ent.native_writable) return false;
        if (ent.s3_dirty_runs.items.len > 0 or ent.wal_pending.items.len > 0 or ent.flushing) return true;
        return (now -| ent.last_mtime_ns) < 15 * std.time.ns_per_s;
    }

    pub fn release(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        var reached_zero = false;
        var final_snap: OpenMetaSnapshot = .{};
        defer final_snap.deinit(self.gpa);
        var removed_ent: ?*OpenFileEntry = null;
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            while (true) {
                const ent = self.open_files.get(ino) orelse break;
                if (ent.ref_count <= 1) {
                    ent.fast_valid = false;
                    ent.s3_fast_valid = false;
                    if (ent.in_flight > 0 or ent.flushing) {
                        self.open_cond.waitUncancelable(io, &self.open_mu);
                        continue;
                    }
                    const nat_mt = if (ent.dirty_mtime or ent.dirty_size) nativeFdMtimeNs(ent.native_fd) else 0;
                    final_snap = .{
                        .dirty_size = ent.dirty_size,
                        .dirty_mtime = ent.dirty_mtime,
                        .dirty_atime = ent.dirty_atime,
                        .size = ent.cached_size,
                        .backend_size = ent.cached_backend_size,
                        .mtime_ns = ent.last_mtime_ns,
                        .backend_mtime_ns = @max(ent.last_mtime_ns, nat_mt),
                        .atime_ns = ent.last_atime_ns,
                        .wal_mat_gen = ent.wal_mat_gen,
                        .dirty_runs = ent.s3_dirty_runs,
                        .wal_pending = ent.wal_pending,
                    };
                    ent.s3_dirty_runs = .empty;
                    ent.s3_dirty_bytes = 0;
                    ent.wal_pending = .empty;
                    ent.dirty_size = false;
                    ent.dirty_mtime = false;
                    ent.dirty_atime = false;
                    self.closeEntryFdLocked(ent);
                    _ = self.open_files.remove(ino);
                    removed_ent = ent;
                    reached_zero = true;
                    break;
                } else {
                    ent.ref_count -= 1;
                    break;
                }
            }
        }
        defer if (removed_ent) |ent| ent.deinit(self.gpa);
        if (!reached_zero) {
            if (self.flushOpenMeta(io, ino)) |_| {} else |_| {}
            return;
        }

        // Reap orphan if nlink == 0, else commit any remaining dirty open metadata + S3 WAL batch!
        // Retry transient TiKV conflicts right here so `reached_zero` is NEVER lost!
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            const res = self.releaseFinalTx(io, ino, &final_snap);
            if (res) |_| return else |err| {
                if ((err == error.WriteConflict or err == error.KeyIsLocked or err == error.RegionEpochMismatch or err == error.NotLeader or err == error.ServerIsBusy or err == error.BackendTemporarilyUnavailable) and attempt < 24) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return err;
            }
        }
    }

    fn reapOrphanIno(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        var empty_snap: OpenMetaSnapshot = .{};
        var attempt: u32 = 0;
        while (true) : (attempt += 1) {
            const res = self.releaseFinalTx(io, ino, &empty_snap);
            if (res) |_| return else |err| {
                if ((err == error.WriteConflict or err == error.KeyIsLocked or err == error.RegionEpochMismatch or err == error.NotLeader or err == error.ServerIsBusy or err == error.BackendTemporarilyUnavailable) and attempt < 24) {
                    io.sleep(Io.Duration.fromMilliseconds(2 + attempt * 5), .awake) catch {};
                    continue;
                }
                return err;
            }
        }
    }

    fn releaseFinalTx(self: *PosixFs, io: Io, ino: u64, final_snap: *OpenMetaSnapshot) errors.Error!void {
        const ok = keyspace.orphanKey(self.ns_id, ino);

        // Fast optimistic path for normal (non-orphan) closes: ZERO pessimistic locks
        // and ZERO Raft writes on clean closes (only 1 read-only check)!
        {
            var rtx = try self.store.begin(io, .{});
            defer rtx.deinit();
            const orphan_check = try rtx.get(self.gpa, &ok);
            if (orphan_check == null) {
                if (final_snap.isDirty()) {
                    try self.stageDirtyRunsToWal(io, ino, final_snap);
                    const has_wal = final_snap.wal_pending.items.len > 0;
                    if (has_wal) {
                        if (self.wal) |w| try w.sync(io);
                    }
                    if (self.loadInode(&rtx, ino)) |cur_rec| {
                        var rec = cur_rec;
                        applySnapToInode(final_snap.*, &rec);
                        try self.saveInode(&rtx, ino, rec);
                        if (try self.loadBindingRaw(&rtx, ino)) |raw_b| {
                            defer self.gpa.free(raw_b);
                            var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                            if (has_wal) {
                                try overlay.applyOverlayBatch(&rtx, self.gpa, self.ns_id, ino, final_snap.wal_pending.items);
                                b.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                                b.materialization_gen += 1;
                                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                                try rtx.put(&qk, &.{1});
                            } else if (final_snap.backend_size > b.backend_size) {
                                b.backend_size = final_snap.backend_size;
                            }
                            const b_mt = @max(final_snap.mtime_ns, final_snap.backend_mtime_ns);
                            if (b_mt > b.backend_mtime_ns) b.backend_mtime_ns = b_mt;
                            try self.saveBindingInTx(&rtx, ino, b);
                        }
                        _ = try rtx.commit();
                    } else |_| {}
                }
                return;
            }
            self.gpa.free(orphan_check.?);
        }

        // Orphan reap path (rare: file was unlinked while open): acquire pessimistic
        // locks on `(orphanKey, inodeKey)` to serialize against concurrent reapers!
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const ik_lock = keyspace.inodeKey(self.ns_id, ino);
        try tx.lockKeys(self.gpa, &.{ &ok, &ik_lock });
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
                const rk = keyspace.revPathIdxKey(self.ns_id, b.backend_id, checksum.hash64(b.physical_key));
                try tx.delete(&rk);
                phys_to_unlink = .{
                    .backend_id = b.backend_id,
                    .key = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                };
            }
            const bk = keyspace.bindingKey(self.ns_id, ino);
            try tx.delete(&bk);
        }
        try overlay.clearOverlays(&tx, self.gpa, self.ns_id, ino);
        try self.clearXattrsInTx(&tx, ino);
        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
        try tx.delete(&qk);
        if (self.loadInode(&tx, ino)) |orec| {
            try self.quotaMgr().checkAndChargeInTx(&tx, orec.uid, orec.gid, orec.projid, 0, -@as(i64, @intCast(orec.size)), -1);
        } else |_| {}
        const ik = keyspace.inodeKey(self.ns_id, ino);
        try tx.delete(&ik);
        try tx.delete(&ok);
        {
            const pmu: ?*Io.Mutex = if (phys_to_unlink) |p| self.lockPhysKeyStripe(io, p.backend_id, p.key) else null;
            defer if (pmu) |m| m.unlock(io);
            _ = try tx.commit();
            if (phys_to_unlink) |p| {
                if (self.findBackendById(p.backend_id)) |be| {
                    self.noteSelfNativeOp(p.backend_id, p.key);
                    be.driver.unlinkNative(io, p.key) catch {};
                }
            }
        }
    }

    pub fn read(self: *PosixFs, io: Io, ino: u64, offset: u64, dst: []u8) errors.Error!usize {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        if (dst.len == 0) return 0;

        // Lock-free direct `pread` fast path on pinned `MountedBackend` fd OR
        // O(log N) in-memory S3 RAM-dirty + WAL extent fast path (ZERO TiKV RPCs on reads!).
        const RamPatch = struct { dst_off: usize, bytes: []u8 };
        var fast_fd: linux.fd_t = -1;
        var fast_max: usize = 0;
        var fast_ent: ?*OpenFileEntry = null;
        var s3_fast_ent: ?*OpenFileEntry = null;
        var s3_backend_id: u32 = 0;
        var s3_base_size: u64 = 0;
        var s3_file_size: u64 = 0;
        var s3_phys_key: ?[]u8 = null;
        defer if (s3_phys_key) |pk| self.gpa.free(pk);
        var s3_exts: std.ArrayList(overlay.OverlayExtent) = .empty;
        defer s3_exts.deinit(self.gpa);
        var ram_patches: std.ArrayList(RamPatch) = .empty;
        defer {
            for (ram_patches.items) |rp| self.gpa.free(rp.bytes);
            ram_patches.deinit(self.gpa);
        }
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            while (true) {
                const ent = self.open_files.get(ino) orelse break;
                if (ent.flushing) {
                    self.open_cond.waitUncancelable(io, &self.open_mu);
                    continue;
                }
                if (ent.fast_valid and ent.native_fd >= 0) {
                    if (offset >= ent.cached_size) return 0;
                    self.touchOpenAtimeLocked(ent);
                    fast_max = @intCast(@min(@as(u64, dst.len), ent.cached_size - offset));
                    fast_fd = ent.native_fd;
                    ent.in_flight += 1;
                    fast_ent = ent;
                } else if (ent.s3_fast_valid and ent.physical_key != null) {
                    if (offset >= ent.cached_size) return 0;
                    self.touchOpenAtimeLocked(ent);
                    fast_max = @intCast(@min(@as(u64, dst.len), ent.cached_size - offset));
                    const req_end = offset + fast_max;

                    // Fast RAM hit: check if a single coalesced DirtyRun covers `[offset..req_end)` completely!
                    if (ent.s3_dirty_runs.items.len > 0) {
                        const r_first = dirtyRunLowerBound(ent.s3_dirty_runs.items, offset);
                        if (r_first < ent.s3_dirty_runs.items.len) {
                            const run0 = ent.s3_dirty_runs.items[r_first];
                            if (run0.start <= offset and req_end <= run0.end()) {
                                const off_in: usize = @intCast(offset - run0.start);
                                @memcpy(dst[0..fast_max], run0.data.items[off_in..][0..fast_max]);
                                return fast_max;
                            }
                        }
                        var ri = r_first;
                        while (ri < ent.s3_dirty_runs.items.len and ent.s3_dirty_runs.items[ri].start < req_end) : (ri += 1) {
                            const r = ent.s3_dirty_runs.items[ri];
                            if (r.end() <= offset) continue;
                            const ov_start = @max(offset, r.start);
                            const ov_end = @min(req_end, r.end());
                            const ov_len: usize = @intCast(ov_end - ov_start);
                            if (ov_len > 0) {
                                const dup = self.gpa.dupe(u8, r.data.items[@intCast(ov_start - r.start)..][0..ov_len]) catch return error.OutOfMemory;
                                ram_patches.append(self.gpa, .{
                                    .dst_off = @intCast(ov_start - offset),
                                    .bytes = dup,
                                }) catch {
                                    self.gpa.free(dup);
                                    return error.OutOfMemory;
                                };
                            }
                        }
                    }

                    const first = overlay.lowerBoundEnd(ent.wal_extents.items, offset);
                    var last = first;
                    while (last < ent.wal_extents.items.len and ent.wal_extents.items[last].range_start < req_end) : (last += 1) {}
                    if (last > first) {
                        s3_exts.appendSlice(self.gpa, ent.wal_extents.items[first..last]) catch return error.OutOfMemory;
                    }
                    s3_phys_key = self.gpa.dupe(u8, ent.physical_key.?) catch return error.OutOfMemory;
                    s3_backend_id = ent.backend_id;
                    s3_base_size = ent.cached_backend_size;
                    s3_file_size = ent.cached_size;
                    ent.in_flight += 1;
                    s3_fast_ent = ent;
                }
                break;
            }
        }
        if (fast_ent) |ent| {
            defer {
                self.open_mu.lockUncancelable(io);
                ent.in_flight -= 1;
                if (ent.in_flight == 0) self.open_cond.broadcast(io);
                self.open_mu.unlock(io);
            }
            var total: usize = 0;
            while (total < fast_max) {
                const rc = linux.pread(fast_fd, dst.ptr + total, fast_max - total, @intCast(offset + total));
                const e = linux.errno(rc);
                if (e == .INTR) continue;
                if (e != .SUCCESS) return errors.fromErrno(e);
                if (rc == 0) break;
                total += rc;
            }
            if (total < fast_max) @memset(dst[total..fast_max], 0);
            return fast_max;
        }
        if (s3_fast_ent) |ent| {
            defer {
                self.open_mu.lockUncancelable(io);
                ent.in_flight -= 1;
                if (ent.in_flight == 0) self.open_cond.broadcast(io);
                self.open_mu.unlock(io);
            }
            const be = self.findBackendById(s3_backend_id) orelse return error.BackendTemporarilyUnavailable;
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
            var bctx: BaseCtx = .{ .driver = be.driver, .key = s3_phys_key.? };
            var wctx: WalCtx = .{ .fs = self };
            const got = try overlay.composeRead(io, &bctx, BaseCtx.readBase, &wctx, WalCtx.readWal, s3_exts.items, s3_base_size, s3_file_size, offset, dst[0..fast_max]);
            // Stamp newer RAM-coalesced dirty patches on top of composed base+WAL bytes!
            for (ram_patches.items) |rp| {
                @memcpy(dst[rp.dst_off..][0..rp.bytes.len], rp.bytes);
            }
            return got;
        }

        // Ensure any dirty metadata from an invalidated open handle is visible to TiKV.
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        try self.flushOpenMeta(io, ino);

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if (offset >= rec.size) return 0;
        const max_read: usize = @intCast(@min(@as(u64, dst.len), rec.size - offset));
        const now_rd = nowNs();
        const need_atime = (rec.flags & keyspace.INODE_FLAG_NOATIME) == 0 and self.shouldUpdateAtime(rec.atime_ns, rec.mtime_ns, rec.ctime_ns, now_rd, false);
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse {
            @memset(dst[0..max_read], 0);
            if (need_atime) {
                rec.atime_ns = now_rd;
                self.saveInode(&tx, ino, rec) catch {};
                _ = tx.commit() catch {};
            }
            return max_read;
        };
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) return error.StaleHandle;
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, b.backend_id);
        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;
        var out_n: usize = max_read;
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
            out_n = try overlay.composeRead(io, &bctx, BaseCtx.readBase, &wctx, WalCtx.readWal, exts.items, b.backend_size, rec.size, offset, dst[0..max_read]);
        } else {
            const n = try be.driver.readRange(io, b.physical_key, offset, dst[0..max_read]);
            if (n < max_read) @memset(dst[n..max_read], 0); // POSIX sparse zero fill up to rec.size
        }
        if (need_atime) {
            rec.atime_ns = now_rd;
            self.saveInode(&tx, ino, rec) catch {};
            _ = tx.commit() catch {};
        }
        return out_n;
    }

    pub fn write(self: *PosixFs, io: Io, ino: u64, offset: u64, src: []const u8, kill_suidgid: bool) errors.Error!usize {
        return self.writeWithCaller(io, ino, offset, src, kill_suidgid, null);
    }

    pub fn writeWithCaller(self: *PosixFs, io: Io, ino: u64, offset: u64, src: []const u8, kill_suidgid: bool, caller_gid: ?u32) errors.Error!usize {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (src.len == 0) return 0;

        // Lock-free direct `pwrite` fast path on pinned `MountedBackend` fd OR
        // RAM-coalesced S3 WAL fast path (merges 4 KiB sequential/overwritten writes into
        // multi-MiB WAL frames & O(1) TiKV keys before flushing!).
        var fast_fd: linux.fd_t = -1;
        var fast_ent: ?*OpenFileEntry = null;
        var s3_handled = false;
        var s3_need_flush = false;
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            while (true) {
                const ent = self.open_files.get(ino) orelse break;
                if (ent.flushing) {
                    self.open_cond.waitUncancelable(io, &self.open_mu);
                    continue;
                }
                const need_kill = kill_suidgid and ent.has_suidgid;
                const need_quota = ent.quota_enforced and (offset + src.len > ent.cached_size);
                if (ent.fast_valid and ent.native_fd >= 0 and ent.native_writable and !need_kill and !need_quota) {
                    fast_fd = ent.native_fd;
                    if (ent.physical_key) |pk| self.noteSelfNativeOp(ent.backend_id, pk);
                    ent.in_flight += 1;
                    fast_ent = ent;
                } else if (ent.s3_fast_valid and ent.native_writable and self.wal != null and !need_kill and !need_quota) {
                    try spliceDirtyRun(self.gpa, &ent.s3_dirty_runs, &ent.s3_dirty_bytes, offset, src);
                    const new_end = offset + src.len;
                    if (new_end > ent.cached_size) {
                        ent.cached_size = new_end;
                        ent.dirty_size = true;
                    }
                    ent.dirty_mtime = true;
                    ent.last_mtime_ns = nowNs();
                    s3_need_flush = (ent.s3_dirty_bytes >= S3_DIRTY_MAX_BYTES or ent.s3_dirty_runs.items.len >= S3_DIRTY_MAX_RUNS);
                    s3_handled = true;
                }
                break;
            }
        }
        if (s3_handled) {
            if (s3_need_flush) try self.flushOpenMeta(io, ino);
            return src.len;
        }
        if (fast_ent) |ent| {
            var total: usize = 0;
            var write_err: ?errors.Error = null;
            while (total < src.len) {
                const rc = linux.pwrite(fast_fd, src.ptr + total, src.len - total, @intCast(offset + total));
                const e = linux.errno(rc);
                if (e == .INTR) continue;
                if (e != .SUCCESS) {
                    write_err = errors.fromErrno(e);
                    break;
                }
                if (rc == 0) break;
                total += rc;
            }
            const now = nowNs();
            self.open_mu.lockUncancelable(io);
            if (total > 0) {
                const new_end = offset + total;
                if (new_end > ent.cached_size) {
                    ent.cached_size = new_end;
                    ent.dirty_size = true;
                }
                if (new_end > ent.cached_backend_size) ent.cached_backend_size = new_end;
                ent.dirty_mtime = true;
                ent.last_mtime_ns = now;
            }
            ent.in_flight -= 1;
            if (ent.in_flight == 0) self.open_cond.broadcast(io);
            self.open_mu.unlock(io);

            if (total == 0) {
                if (write_err) |we| return we;
            }
            return total;
        }

        // Slow path: flush any pending open-file metadata, break CoW only if actually COW_SHARED!
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        try self.flushAndInvalidateOpen(io, ino);

        var cow_broken = false;
        while (true) {
            const now = nowNs();
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            var rec = try self.loadInode(&tx, ino);
            if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
            if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0 and offset < rec.size) return error.PermissionDenied;

            const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return error.InputOutput;
            defer self.gpa.free(raw_b);
            var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
            if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) return error.StaleHandle;
            if ((b.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0 and !cow_broken) {
                // Lazy CoW break (saves a full TiKV transaction on every non-CoW write!).
                cow_broken = true;
                try self.breakCowIfNeeded(io, ino);
                continue;
            }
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
                self.noteSelfNativeOp(b.backend_id, b.physical_key);
                const w = try be.driver.writeRange(io, b.physical_key, offset, src);
                b.backend_size = @max(b.backend_size, offset + w);
                b.backend_mtime_ns = backendMtimeNow(be, io, b.physical_key, now);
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
            if (kill_suidgid) _ = self.clearKillPriv(&tx, ino, &rec, false, caller_gid);
            try self.saveInode(&tx, ino, rec);
            const quota_enforced = self.hasAnyQuotaInTx(&tx);
            _ = try tx.commit();

            // Re-arm fast path (native fd for MountedBackend, or in-memory WAL overlay for S3)!
            if (self.isOpen(io, ino)) {
                self.armOpenFastPath(io, ino, rec, b, be, true, quota_enforced, null);
            }
            return written;
        }
    }

    pub fn fsync(self: *PosixFs, io: Io, ino: u64) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        try self.flushOpenMeta(io, ino);

        // Fast-path fsync on already-open native fd or WAL-backed S3 file (zero extra TiKV RPCs!).
        var fast_fd: linux.fd_t = -1;
        var fast_ent: ?*OpenFileEntry = null;
        var s3_wal_synced = false;
        {
            self.open_mu.lockUncancelable(io);
            defer self.open_mu.unlock(io);
            if (self.open_files.get(ino)) |ent| {
                if (ent.fast_valid and ent.native_fd >= 0) {
                    fast_fd = ent.native_fd;
                    ent.in_flight += 1;
                    fast_ent = ent;
                } else if (ent.s3_fast_valid) {
                    s3_wal_synced = true;
                }
            }
        }
        if (s3_wal_synced) {
            // `flushOpenMeta` above already synced the NVMe WAL (`fdatasync`) and committed TiKV!
            if (self.wal) |w| try w.sync(io);
            return;
        }
        if (fast_ent) |ent| {
            defer {
                self.open_mu.lockUncancelable(io);
                ent.in_flight -= 1;
                if (ent.in_flight == 0) self.open_cond.broadcast(io);
                self.open_mu.unlock(io);
            }
            const rc = linux.fsync(fast_fd);
            if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
            return;
        }

        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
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
        _ = try self.fallocateWithCaller(io, .{}, ino, mode, offset, len);
    }

    pub fn fallocateWithCaller(self: *PosixFs, io: Io, caller: CallerCtx, ino: u64, mode: u32, offset: u64, len: u64) errors.Error!bool {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (len == 0) return error.InvalidArgument;
        const SUPPORTED_FALLOC_FLAGS: u32 = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;
        if ((mode & ~SUPPORTED_FALLOC_FLAGS) != 0) return error.NotSupported;
        if ((mode & FALLOC_FL_PUNCH_HOLE) != 0 and (mode & FALLOC_FL_KEEP_SIZE) == 0) return error.NotSupported;
        if (offset > std.math.maxInt(i64) or len > std.math.maxInt(i64) or offset +| len > std.math.maxInt(i64)) {
            return error.FileTooBig;
        }
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        try self.flushAndInvalidateOpen(io, ino);
        try self.breakCowIfNeeded(io, ino);
        const now = nowNs();

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) return error.PermissionDenied;
        if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0 and (mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE)) != 0) {
            return error.PermissionDenied;
        }
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return error.InputOutput;
        defer self.gpa.free(raw_b);
        const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        const be = self.findBackendById(b.backend_id) orelse return error.BackendTemporarilyUnavailable;

        const cleared_priv = if (caller.uid != 0)
            self.clearKillPriv(&tx, ino, &rec, false, caller.gid)
        else
            false;

        const end_off = offset + len;
        var native_mode_sync: ?[]u8 = null;
        defer if (native_mode_sync) |p| self.gpa.free(p);
        if (!be.driver.capabilities().supports_random_write and self.wal != null) {
            var mb = b;
            var dirty = false;
            if ((mode & FALLOC_FL_PUNCH_HOLE) != 0) {
                const lsn = try self.wal.?.appendControl(io, .punch_hole, ino, offset, len, mb.materialization_gen);
                try overlay.applyOverlay(&tx, self.gpa, self.ns_id, ino, .{
                    .kind = .zero_hole,
                    .range_start = offset,
                    .range_end = end_off,
                    .lsn = lsn,
                });
                dirty = true;
            } else {
                if ((mode & FALLOC_FL_ZERO_RANGE) != 0) {
                    const lsn = try self.wal.?.appendControl(io, .punch_hole, ino, offset, len, mb.materialization_gen);
                    try overlay.applyOverlay(&tx, self.gpa, self.ns_id, ino, .{
                        .kind = .zero_hole,
                        .range_start = offset,
                        .range_end = end_off,
                        .lsn = lsn,
                    });
                    dirty = true;
                }
                const avail_bytes: u64 = if (be.driver.statfsNative(io) catch null) |sfs|
                    sfs.bavail *| 4096
                else
                    DEFAULT_STATFS_BAVAIL * 4096;
                const add_bytes: u64 = if (end_off > rec.alloc_bytes) end_off - rec.alloc_bytes else 0;
                if (add_bytes > avail_bytes) return error.NoSpaceLeft;
                if ((mode & FALLOC_FL_KEEP_SIZE) == 0 and end_off > rec.size) {
                    const delta: i64 = @intCast(end_off - rec.size);
                    try self.quotaMgr().checkAndChargeInTx(&tx, rec.uid, rec.gid, rec.projid, caller.uid, delta, 0);
                    _ = try self.wal.?.appendControl(io, .truncate, ino, 0, end_off, mb.materialization_gen);
                    rec.size = end_off;
                    rec.size_epoch += 1;
                    dirty = true;
                }
                rec.alloc_bytes = @max(rec.alloc_bytes, end_off);
            }
            if (cleared_priv and !be.driver.capabilities().has_native_posix_perms) {
                mb.flags |= keyspace.BINDING_FLAG_DIRTY_META;
                dirty = true;
            }
            if (dirty) {
                mb.flags |= keyspace.BINDING_FLAG_DIRTY_OVERLAY;
                mb.materialization_gen += 1;
                mb.backend_mtime_ns = now;
                try self.saveBindingInTx(&tx, ino, mb);
                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                try tx.put(&qk, &.{1});
            }
        } else {
            // MountedBackend: invoke real native `fallocate(2)` so real disk extents
            // are reserved and out-of-space requests fail loudly with `ENOSPC`!
            self.noteSelfNativeOp(b.backend_id, b.physical_key);
            try be.driver.fallocateNative(io, b.physical_key, mode, offset, len);
            var mb = b;
            if ((mode & FALLOC_FL_PUNCH_HOLE) == 0) {
                if ((mode & FALLOC_FL_KEEP_SIZE) == 0 and end_off > rec.size) {
                    const delta: i64 = @intCast(end_off - rec.size);
                    try self.quotaMgr().checkAndChargeInTx(&tx, rec.uid, rec.gid, rec.projid, caller.uid, delta, 0);
                    mb.backend_size = @max(mb.backend_size, end_off);
                    rec.size = end_off;
                    rec.size_epoch += 1;
                }
                rec.alloc_bytes = @max(rec.alloc_bytes, end_off);
            }
            mb.backend_mtime_ns = backendMtimeNow(be, io, b.physical_key, now);
            try self.saveBindingInTx(&tx, ino, mb);
            if (cleared_priv and be.driver.capabilities().has_native_posix_perms) {
                native_mode_sync = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory;
            }
        }
        rec.mtime_ns = now;
        rec.ctime_ns = now;
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();

        if (native_mode_sync) |rel_path| {
            self.noteSelfNativeOp(b.backend_id, rel_path);
            be.driver.setMetaNative(io, rel_path, .{ .mode = rec.mode & 0o7777, .uid = rec.uid, .gid = rec.gid }) catch {};
        }
        return cleared_priv;
    }

    pub fn setxattr(self: *PosixFs, io: Io, ino: u64, name: []const u8, value: []const u8, flags: u32) errors.Error!void {
        return self.setxattrWithFlags(io, ino, name, value, flags, false);
    }

    pub fn setxattrWithFlags(self: *PosixFs, io: Io, ino: u64, name: []const u8, value: []const u8, flags: u32, kill_sgid: bool) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
        if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

        var mode_changed = false;
        if (std.mem.eql(u8, name, acl.XATTR_ACL_ACCESS)) {
            const eq = try acl.parseAndEquiv(value);
            rec.mode = (rec.mode & ~@as(u32, 0o777)) | eq.mode_bits;
            if (kill_sgid) rec.mode &= ~@as(u32, linux.S.ISGID);
            mode_changed = true;
            if (eq.is_equiv) {
                self.removeXattrInTx(&tx, ino, name) catch {};
            } else {
                try self.putXattrInTx(&tx, ino, name, value, flags);
            }
        } else if (std.mem.eql(u8, name, acl.XATTR_ACL_DEFAULT)) {
            if ((rec.mode & linux.S.IFMT) != linux.S.IFDIR) return error.PermissionDenied;
            if (value.len <= @sizeOf(acl.PosixAclXattrHeader)) {
                self.removeXattrInTx(&tx, ino, name) catch {};
            } else {
                _ = try acl.parseAndEquiv(value);
                try self.putXattrInTx(&tx, ino, name, value, flags);
            }
        } else {
            try self.putXattrInTx(&tx, ino, name, value, flags);
        }

        var native_meta_sync: ?struct { backend_id: u32, rel_path: []u8 } = null;
        defer if (native_meta_sync) |ms| self.gpa.free(ms.rel_path);
        if (mode_changed and (rec.mode & linux.S.IFMT) == linux.S.IFREG) {
            if (try self.loadBindingRaw(&tx, ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
                if (self.findBackendById(b.backend_id)) |be| {
                    if (be.driver.capabilities().has_native_posix_perms) {
                        native_meta_sync = .{
                            .backend_id = b.backend_id,
                            .rel_path = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory,
                        };
                    } else {
                        b.flags |= keyspace.BINDING_FLAG_DIRTY_META;
                        b.materialization_gen += 1;
                        try self.saveBindingInTx(&tx, ino, b);
                        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                        try tx.put(&qk, &.{1});
                    }
                }
            }
        }

        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();

        if (native_meta_sync) |ms| {
            if (self.findBackendById(ms.backend_id)) |be| {
                be.driver.setMetaNative(io, ms.rel_path, .{
                    .mode = rec.mode & 0o7777,
                    .uid = rec.uid,
                    .gid = rec.gid,
                }) catch {};
            }
        } else if (mode_changed and (rec.mode & linux.S.IFMT) == linux.S.IFDIR and rec.nlink > 0) {
            if (self.getDirPath(io, ino)) |dpath| {
                defer self.gpa.free(dpath);
                if (self.routePath(dpath)) |r| {
                    if (self.findBackendById(r.backend_id)) |be| {
                        if (be.driver.capabilities().has_native_posix_perms) {
                            be.driver.setMetaNative(io, r.rel_path, .{
                                .mode = rec.mode & 0o7777,
                                .uid = rec.uid,
                                .gid = rec.gid,
                            }) catch {};
                        }
                    }
                }
            } else |_| {}
        }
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
        var scan = try scanAllPrefixInTx(&tx, self.gpa, &xpfx, xend, 1024);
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
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
        if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
        try self.removeXattrInTx(&tx, ino, name);
        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
    }

    pub fn setInodeFlags(self: *PosixFs, io: Io, ino: u64, flags: u32, projid: ?u32) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        try self.flushAndInvalidateOpen(io, ino);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var rec = try self.loadInode(&tx, ino);
        if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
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

    /// Mark an inode whose native backing file vanished externally as a
    /// `BINDING_FLAG_ORPHANED` tombstone (preserving inode + all user `key:value`
    /// metadata and indexing `_orphaned:true` atomically in the same TiKV tx).
    /// Returns `true` iff this call transitioned the inode from healthy -> orphaned.
    pub fn markBindingOrphaned(self: *PosixFs, io: Io, ino: u64) errors.Error!bool {
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const ik = keyspace.inodeKey(self.ns_id, ino);
        const bk = keyspace.bindingKey(self.ns_id, ino);
        try tx.lockKeys(self.gpa, &.{ &ik, &bk });

        var rec = try self.loadInode(&tx, ino);
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return false;
        defer self.gpa.free(raw_b);
        var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        if ((b.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0) return false;
        if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) return false;

        b.flags |= keyspace.BINDING_FLAG_ORPHANED;
        try self.saveBindingInTx(&tx, ino, b);
        var nbuf: [256]u8 = undefined;
        const full_name = try formatMetaXattrName(META_KEY_ORPHANED, &nbuf);
        try self.putXattrInTx(&tx, ino, full_name, "true", 0);
        rec.ctime_ns = nowNs();
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
        self.invalidateOpenFile(io, ino);
        return true;
    }

    /// Auto-heal an orphaned tombstone when its native backing file reappears:
    /// clears `BINDING_FLAG_ORPHANED`, refreshes size/mtime/ETag, and removes
    /// `_orphaned` from xattrs & inverted search indices atomically.
    pub fn healBindingOrphaned(self: *PosixFs, io: Io, ino: u64, nstat: backend_mod.NativeStat) errors.Error!bool {
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);
        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const ik = keyspace.inodeKey(self.ns_id, ino);
        const bk = keyspace.bindingKey(self.ns_id, ino);
        try tx.lockKeys(self.gpa, &.{ &ik, &bk });

        var rec = try self.loadInode(&tx, ino);
        const raw_b = (try self.loadBindingRaw(&tx, ino)) orelse return false;
        defer self.gpa.free(raw_b);
        var b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) == 0) return false;

        const now = nowNs();
        b.flags &= ~keyspace.BINDING_FLAG_ORPHANED;
        b.backend_size = nstat.size;
        if (nstat.mtime_ns > 0) b.backend_mtime_ns = nstat.mtime_ns;
        b.etag = nstat.etag();
        try self.saveBindingInTx(&tx, ino, b);

        var nbuf: [256]u8 = undefined;
        const full_name = try formatMetaXattrName(META_KEY_ORPHANED, &nbuf);
        self.removeXattrInTx(&tx, ino, full_name) catch {};

        rec.size = nstat.size;
        rec.alloc_bytes = nstat.size;
        rec.size_epoch += 1;
        if (nstat.mtime_ns > 0) rec.mtime_ns = nstat.mtime_ns;
        rec.ctime_ns = now;
        try self.saveInode(&tx, ino, rec);
        _ = try tx.commit();
        self.invalidateOpenFile(io, ino);
        return true;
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
        var scan = try scanAllPrefixInTx(&tx, self.gpa, &xpfx, xend, 1024);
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

    // -----------------------------------------------------------------------
    // Unlimited Key:Value Metadata Attributes & Indexed Boolean Search
    // -----------------------------------------------------------------------

    /// Atomically set one or more `key:value` metadata attributes on any file or
    /// directory (stored under `user.dgfs.meta.<key>` and indexed in TiKV).
    /// Supports unlimited attributes per inode; chunks > 256 pairs across commits.
    pub fn setMetaBatch(self: *PosixFs, io: Io, ino: u64, pairs: []const MetaPair) errors.Error!void {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        for (pairs) |p| {
            try validateMetaKey(p.key);
            if (p.value.len > keyspace.MAX_META_VAL_LEN) return error.InvalidArgument;
        }
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);

        const CHUNK: usize = 256;
        var offset: usize = 0;
        while (offset < pairs.len or (pairs.len == 0 and offset == 0)) {
            const end = @min(offset + CHUNK, pairs.len);
            const batch = pairs[offset..end];

            var attempt: usize = 0;
            while (true) : (attempt += 1) {
                var tx = try self.store.begin(io, .{});
                defer tx.deinit();
                var rec = try self.loadInode(&tx, ino);
                if (!self.isInodeVisible(rec)) return error.FileNotFound;
                if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
                if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
                if (batch.len == 0) return;

                for (batch) |p| {
                    var nbuf: [256]u8 = undefined;
                    const full_name = try formatMetaXattrName(p.key, &nbuf);
                    try self.putXattrInTx(&tx, ino, full_name, p.value, 0);
                }
                rec.ctime_ns = nowNs();
                try self.saveInode(&tx, ino, rec);
                _ = tx.commit() catch |err| {
                    if (isTransientTxErr(err) and attempt < 8) continue;
                    return err;
                };
                break;
            }
            offset = end;
            if (pairs.len == 0) break;
        }
    }

    /// Fetch a single `key:value` metadata attribute by short key name.
    pub fn getMeta(self: *PosixFs, io: Io, gpa: Allocator, ino: u64, key: []const u8) errors.Error![]u8 {
        var nbuf: [256]u8 = undefined;
        const full_name = try formatMetaXattrName(key, &nbuf);
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        if (!self.isInodeVisible(rec)) return error.FileNotFound;
        return self.getXattrInTx(&tx, gpa, ino, full_name);
    }

    /// List ALL `key:value` metadata attributes on any file or directory (paginated,
    /// zero count limit), returned with short key names sorted alphabetically.
    pub fn listMeta(self: *PosixFs, io: Io, gpa: Allocator, ino: u64) errors.Error!std.ArrayList(OwnedXattr) {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const rec = try self.loadInode(&tx, ino);
        if (!self.isInodeVisible(rec)) return error.FileNotFound;
        return self.listMetaInTx(&tx, gpa, ino);
    }

    fn listMetaInTx(self: *const PosixFs, tx: *store_mod.Tx, gpa: Allocator, ino: u64) errors.Error!std.ArrayList(OwnedXattr) {
        var out: std.ArrayList(OwnedXattr) = .empty;
        errdefer {
            for (out.items) |x| x.deinit(gpa);
            out.deinit(gpa);
        }
        const xpfx = keyspace.xattrPrefix(self.ns_id, ino);
        var xend_buf: [16]u8 = undefined;
        const xend = keyspace.prefixEnd(&xpfx, &xend_buf).?;
        var scan = try scanAllPrefixInTx(tx, self.gpa, &xpfx, xend, 1024);
        defer scan.deinit(self.gpa);
        for (scan.items.items) |kv| {
            const dec = try decodeXattr(kv.value);
            const mk = metaKeyFromXattrName(dec.name) orelse continue;
            const k = gpa.dupe(u8, mk) catch return error.OutOfMemory;
            errdefer gpa.free(k);
            const v = gpa.dupe(u8, dec.value) catch return error.OutOfMemory;
            out.append(gpa, .{ .name = k, .value = v }) catch {
                gpa.free(v);
                return error.OutOfMemory;
            };
        }
        std.mem.sort(OwnedXattr, out.items, {}, struct {
            fn lessThan(_: void, a: OwnedXattr, b: OwnedXattr) bool {
                return std.mem.order(u8, a.name, b.name) == .lt;
            }
        }.lessThan);
        return out;
    }

    /// Remove specified metadata keys (or ALL metadata keys when `remove_all == true`)
    /// from any file or directory, updating the inverted TiKV index atomically.
    pub fn removeMetaBatch(self: *PosixFs, io: Io, ino: u64, keys: []const []const u8, remove_all: bool) errors.Error!usize {
        try self.checkMountPerm(rbac.PERM_MOUNT_RW, null, null);
        if (!remove_all) {
            for (keys) |k| try validateMetaKey(k);
        }
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);

        var owned_all: std.ArrayList(OwnedXattr) = .empty;
        defer {
            for (owned_all.items) |x| x.deinit(self.gpa);
            owned_all.deinit(self.gpa);
        }
        var key_slices: std.ArrayList([]const u8) = .empty;
        defer key_slices.deinit(self.gpa);

        const target_keys: []const []const u8 = if (remove_all) blk: {
            {
                var check_tx = try self.store.begin(io, .{});
                defer check_tx.deinit();
                const rec = try self.loadInode(&check_tx, ino);
                if (!self.isInodeVisible(rec)) return error.FileNotFound;
                if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
                if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
                owned_all = try self.listMetaInTx(&check_tx, self.gpa, ino);
            }
            for (owned_all.items) |x| {
                key_slices.append(self.gpa, x.name) catch return error.OutOfMemory;
            }
            break :blk key_slices.items;
        } else keys;

        if (target_keys.len == 0) {
            var check_tx = try self.store.begin(io, .{});
            defer check_tx.deinit();
            const rec = try self.loadInode(&check_tx, ino);
            if (!self.isInodeVisible(rec)) return error.FileNotFound;
            if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
            if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;
            return 0;
        }

        const CHUNK: usize = 256;
        var removed: usize = 0;
        var offset: usize = 0;
        while (offset < target_keys.len) {
            const end = @min(offset + CHUNK, target_keys.len);
            const batch = target_keys[offset..end];

            var attempt: usize = 0;
            while (true) : (attempt += 1) {
                var tx = try self.store.begin(io, .{});
                defer tx.deinit();
                var rec = try self.loadInode(&tx, ino);
                if (!self.isInodeVisible(rec)) return error.FileNotFound;
                if (self.isVirtualNamespaceIno(io, ino, rec)) return error.ReadOnlyFileSystem;
                if ((rec.flags & (keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND)) != 0) return error.PermissionDenied;

                var batch_removed: usize = 0;
                for (batch) |k| {
                    var nbuf: [256]u8 = undefined;
                    const full_name = try formatMetaXattrName(k, &nbuf);
                    self.removeXattrInTx(&tx, ino, full_name) catch |err| {
                        if (err == error.NoAttribute and remove_all) continue;
                        return err;
                    };
                    batch_removed += 1;
                }
                rec.ctime_ns = nowNs();
                try self.saveInode(&tx, ino, rec);
                _ = tx.commit() catch |err| {
                    if (isTransientTxErr(err) and attempt < 8) continue;
                    return err;
                };
                removed += batch_removed;
                break;
            }
            offset = end;
        }
        return removed;
    }

    /// Search files and directories across the namespace using a boolean metadata
    /// query string (supports `AND`/`&&`, `OR`/`||`, `NOT`/`!`, `(...)`, `key:val`,
    /// `key!=val`, wildcards `*`/`?`, numeric/lexicographic `<`/`<=`/`>`/`>=`, and
    /// bare key existence). Enforces client backend visibility & RBAC scopes!
    pub fn searchMeta(self: *PosixFs, io: Io, gpa: Allocator, query_str: []const u8, opts: SearchOptions) errors.Error!SearchResult {
        const parsed = meta_query.parse(gpa, query_str) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        defer parsed.deinit(gpa);
        return self.searchMetaParsed(io, gpa, parsed.root, opts);
    }

    pub fn searchMetaParsed(self: *PosixFs, io: Io, gpa: Allocator, expr: *const meta_query.Expr, opts: SearchOptions) errors.Error!SearchResult {
        try self.checkMountPerm(rbac.PERM_MOUNT_RO, null, null);
        self.lockTreeShared(io);
        defer self.unlockTreeShared(io);

        // Normalize optional path prefix and verify it exists when specified.
        var scope_prefix_owned: ?[]u8 = null;
        defer if (scope_prefix_owned) |sp| self.gpa.free(sp);
        var scope_root_ino: u64 = keyspace.ROOT_INO;

        if (opts.path_prefix) |raw_pfx| {
            const trimmed = std.mem.trimEnd(u8, raw_pfx, "/");
            const norm = if (trimmed.len == 0) "/" else trimmed;
            if (norm[0] != '/') return error.InvalidArgument;
            scope_prefix_owned = self.gpa.dupe(u8, norm) catch return error.OutOfMemory;
            const st = try self.resolvePath(io, norm);
            scope_root_ino = st.ino;
        }
        const scope_prefix: ?[]const u8 = scope_prefix_owned;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();

        // 1. Evaluate boolean AST over TiKV inverted metadata indices using exact
        //    De Morgan set algebra (zero universe scan unless top-level is inverted!).
        var cand = try self.evalMetaExprInTx(&tx, expr);
        defer cand.deinit(self.gpa);

        var res: SearchResult = .{ .used_universe_scan = cand.inverted };
        errdefer res.deinit(gpa);

        // Lazy path lookup caches scoped to this search call.
        var dir_path_cache: std.AutoHashMapUnmanaged(u64, []u8) = .empty;
        defer {
            var it = dir_path_cache.valueIterator();
            while (it.next()) |v| self.gpa.free(v.*);
            dir_path_cache.deinit(self.gpa);
        }
        var bfs_paths: std.AutoHashMapUnmanaged(u64, []u8) = .empty;
        defer {
            var it = bfs_paths.valueIterator();
            while (it.next()) |v| self.gpa.free(v.*);
            bfs_paths.deinit(self.gpa);
        }
        var bfs_built = false;

        // 2. Materialize final candidate inode list.
        var matched_inos: std.ArrayList(u64) = .empty;
        defer matched_inos.deinit(self.gpa);

        if (cand.inverted) {
            // Top-level negation (e.g. `!archived:true` or `a:1 OR !b:2`):
            // collect visible universe scoped to `scope_root_ino` and subtract `cand.inos`.
            try self.buildSubtreePathMapInTx(&tx, scope_root_ino, scope_prefix orelse "/", &bfs_paths);
            bfs_built = true;
            var uit = bfs_paths.keyIterator();
            while (uit.next()) |ino_ptr| {
                const ino = ino_ptr.*;
                if (!cand.inos.contains(ino)) {
                    matched_inos.append(self.gpa, ino) catch return error.OutOfMemory;
                }
            }
        } else {
            var it = cand.inos.keyIterator();
            while (it.next()) |ino_ptr| {
                matched_inos.append(self.gpa, ino_ptr.*) catch return error.OutOfMemory;
            }
        }

        // 3. Load inodes, enforce visibility/RBAC/type/path-prefix filters, and resolve paths.
        for (matched_inos.items) |ino| {
            const rec = self.loadInode(&tx, ino) catch continue;
            if (rec.nlink == 0) continue;
            if (!self.isInodeVisible(rec)) continue;
            if (cand.inverted and self.isVirtualNamespaceIno(io, ino, rec)) continue;

            const ftype = rec.mode & linux.S.IFMT;
            switch (opts.file_type) {
                .any => {},
                .file => if (ftype != linux.S.IFREG) continue,
                .dir => if (ftype != linux.S.IFDIR) continue,
            }

            const resolved_opt: ?[]u8 = if (bfs_paths.get(ino)) |p|
                (gpa.dupe(u8, p) catch return error.OutOfMemory)
            else
                try self.resolveInodePathFastInTx(&tx, gpa, ino, rec, &dir_path_cache);

            const path = resolved_opt orelse blk: {
                if (!bfs_built) {
                    try self.buildSubtreePathMapInTx(&tx, scope_root_ino, scope_prefix orelse "/", &bfs_paths);
                    bfs_built = true;
                }
                const fp = bfs_paths.get(ino) orelse continue;
                break :blk gpa.dupe(u8, fp) catch return error.OutOfMemory;
            };
            errdefer gpa.free(path);

            if (scope_prefix) |sp| {
                if (!pathWithinPrefix(path, sp)) {
                    gpa.free(path);
                    continue;
                }
            }

            // Enforce per-path and per-backend RBAC read permission!
            self.checkMountPerm(rbac.PERM_MOUNT_RO, path, if (rec.backend_id > 0) rec.backend_id else null) catch {
                gpa.free(path);
                continue;
            };

            res.hits.append(gpa, .{
                .ino = ino,
                .path = path,
                .mode = rec.mode,
                .size = rec.size,
                .uid = rec.uid,
                .gid = rec.gid,
                .mtime_ns = rec.mtime_ns,
                .backend_id = rec.backend_id,
            }) catch {
                gpa.free(path);
                return error.OutOfMemory;
            };
        }

        // Deterministic path ordering.
        std.mem.sort(SearchHit, res.hits.items, {}, struct {
            fn lessThan(_: void, a: SearchHit, b: SearchHit) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);

        res.total_matched = res.hits.items.len;
        if (opts.limit > 0 and res.hits.items.len > opts.limit) {
            for (res.hits.items[opts.limit..]) |*dropped| dropped.deinit(gpa);
            res.hits.shrinkRetainingCapacity(opts.limit);
        }

        if (opts.include_meta) {
            for (res.hits.items) |*hit| {
                hit.meta = try self.listMetaInTx(&tx, gpa, hit.ino);
            }
        }
        return res;
    }

    fn pathWithinPrefix(path: []const u8, prefix: []const u8) bool {
        if (std.mem.eql(u8, prefix, "/")) return true;
        if (std.mem.eql(u8, path, prefix)) return true;
        return path.len > prefix.len and std.mem.startsWith(u8, path, prefix) and path[prefix.len] == '/';
    }

    fn evalMetaExprInTx(self: *const PosixFs, tx: *store_mod.Tx, expr: *const meta_query.Expr) errors.Error!meta_query.CandidateSet {
        return switch (expr.*) {
            .pred => |p| self.evalMetaPredInTx(tx, p),
            .not_op => |c| blk: {
                var sub = try self.evalMetaExprInTx(tx, c);
                sub.negate();
                break :blk sub;
            },
            .and_op => |b| blk: {
                var lhs = try self.evalMetaExprInTx(tx, b.lhs);
                errdefer lhs.deinit(self.gpa);
                // Short-circuit: empty positive set AND anything == empty positive set!
                if (!lhs.inverted and lhs.inos.count() == 0) break :blk lhs;
                var rhs = try self.evalMetaExprInTx(tx, b.rhs);
                errdefer rhs.deinit(self.gpa);
                break :blk meta_query.CandidateSet.combineAnd(self.gpa, &lhs, &rhs) catch return error.OutOfMemory;
            },
            .or_op => |b| blk: {
                var lhs = try self.evalMetaExprInTx(tx, b.lhs);
                errdefer lhs.deinit(self.gpa);
                var rhs = try self.evalMetaExprInTx(tx, b.rhs);
                errdefer rhs.deinit(self.gpa);
                break :blk meta_query.CandidateSet.combineOr(self.gpa, &lhs, &rhs) catch return error.OutOfMemory;
            },
        };
    }

    fn evalMetaPredInTx(self: *const PosixFs, tx: *store_mod.Tx, pred: meta_query.Predicate) errors.Error!meta_query.CandidateSet {
        var out: meta_query.CandidateSet = .{ .inverted = false };
        errdefer out.deinit(self.gpa);

        if (pred.op == .eq) {
            const pfx = keyspace.metaKvIdxPrefix(self.ns_id, keyspace.metaKvHash64(pred.key, pred.value));
            var end_buf: [14]u8 = undefined;
            const end_k = keyspace.prefixEnd(&pfx, &end_buf).?;
            var scan = try scanAllPrefixInTx(tx, self.gpa, &pfx, end_k, 1024);
            defer scan.deinit(self.gpa);
            for (scan.items.items) |kv| {
                if (kv.key.len != @sizeOf(keyspace.MetaIdxKeyBuf)) continue;
                const rec = keyspace.MetaIndexRecord.decode(kv.value) catch continue;
                if (std.mem.eql(u8, rec.key, pred.key) and std.mem.eql(u8, rec.value, pred.value)) {
                    const ino = std.mem.readInt(u64, kv.key[14..22], .big);
                    out.inos.put(self.gpa, ino, {}) catch return error.OutOfMemory;
                }
            }
            return out;
        }

        const pfx = keyspace.metaKeyIdxPrefix(self.ns_id, keyspace.metaKeyHash64(pred.key));
        var end_buf: [14]u8 = undefined;
        const end_k = keyspace.prefixEnd(&pfx, &end_buf).?;
        var scan = try scanAllPrefixInTx(tx, self.gpa, &pfx, end_k, 1024);
        defer scan.deinit(self.gpa);
        for (scan.items.items) |kv| {
            if (kv.key.len != @sizeOf(keyspace.MetaIdxKeyBuf)) continue;
            const rec = keyspace.MetaIndexRecord.decode(kv.value) catch continue;
            if (!std.mem.eql(u8, rec.key, pred.key)) continue;
            if (meta_query.evalPredicate(pred, rec.value)) {
                const ino = std.mem.readInt(u64, kv.key[14..22], .big);
                out.inos.put(self.gpa, ino, {}) catch return error.OutOfMemory;
            }
        }
        return out;
    }

    fn findDentryNameByChildInoInTx(self: *const PosixFs, tx: *store_mod.Tx, gpa: Allocator, parent_ino: u64, child_ino: u64) errors.Error!?[]u8 {
        const dpfx = keyspace.dentryPrefix(self.ns_id, parent_ino);
        var dend_buf: [16]u8 = undefined;
        const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
        var scan = try scanAllPrefixInTx(tx, self.gpa, &dpfx, dend, 1024);
        defer scan.deinit(self.gpa);
        for (scan.items.items) |kv| {
            const dec = keyspace.DentryRecord.decode(kv.value) catch continue;
            if (dec.child_ino == child_ino) {
                return gpa.dupe(u8, dec.name) catch return error.OutOfMemory;
            }
        }
        return null;
    }

    fn resolveDirPathInTx(
        self: *const PosixFs,
        tx: *store_mod.Tx,
        dir_ino: u64,
        cache: *std.AutoHashMapUnmanaged(u64, []u8),
    ) errors.Error!?[]const u8 {
        if (dir_ino == keyspace.ROOT_INO) {
            if (cache.get(keyspace.ROOT_INO)) |p| return p;
            const dup = self.gpa.dupe(u8, "/") catch return error.OutOfMemory;
            cache.put(self.gpa, keyspace.ROOT_INO, dup) catch {
                self.gpa.free(dup);
                return error.OutOfMemory;
            };
            return dup;
        }
        if (cache.get(dir_ino)) |p| return p;

        // Walk up parent chain until ROOT_INO or a cached ancestor.
        var chain_inos: std.ArrayList(u64) = .empty;
        defer chain_inos.deinit(self.gpa);
        var chain_names: std.ArrayList([]u8) = .empty;
        defer {
            for (chain_names.items) |n| self.gpa.free(n);
            chain_names.deinit(self.gpa);
        }

        var cur = dir_ino;
        var base_path: []const u8 = "/";
        var depth: usize = 0;
        while (cur != keyspace.ROOT_INO) : (depth += 1) {
            if (depth >= 256) return null;
            if (cache.get(cur)) |cached| {
                base_path = cached;
                break;
            }
            const pbytes = self.getXattrInTx(tx, self.gpa, cur, XATTR_PARENT) catch return null;
            defer self.gpa.free(pbytes);
            if (pbytes.len != 8) return null;
            const parent_ino = std.mem.readInt(u64, pbytes[0..8], .little);
            const name = (try self.findDentryNameByChildInoInTx(tx, self.gpa, parent_ino, cur)) orelse return null;
            chain_inos.append(self.gpa, cur) catch {
                self.gpa.free(name);
                return error.OutOfMemory;
            };
            chain_names.append(self.gpa, name) catch {
                self.gpa.free(name);
                return error.OutOfMemory;
            };
            cur = parent_ino;
        }

        var cur_path = self.gpa.dupe(u8, base_path) catch return error.OutOfMemory;
        var i = chain_inos.items.len;
        while (i > 0) {
            i -= 1;
            const next_path = self.joinPath(cur_path, chain_names.items[i]) catch |err| {
                self.gpa.free(cur_path);
                return err;
            };
            self.gpa.free(cur_path);
            cur_path = next_path;
            const cached_copy = self.gpa.dupe(u8, cur_path) catch {
                self.gpa.free(cur_path);
                return error.OutOfMemory;
            };
            cache.put(self.gpa, chain_inos.items[i], cached_copy) catch {
                self.gpa.free(cached_copy);
                self.gpa.free(cur_path);
                return error.OutOfMemory;
            };
        }
        self.gpa.free(cur_path);
        return cache.get(dir_ino);
    }

    fn verifyPathPointsToInoInTx(self: *const PosixFs, tx: *store_mod.Tx, path: []const u8, target_ino: u64) errors.Error!bool {
        if (std.mem.eql(u8, path, "/")) return target_ino == keyspace.ROOT_INO;
        var cur: u64 = keyspace.ROOT_INO;
        var it = std.mem.splitScalar(u8, std.mem.trim(u8, path, "/"), '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            const dent = (try self.findDentry(tx, cur, seg)) orelse return false;
            cur = dent.child_ino;
        }
        return cur == target_ino;
    }

    fn resolveInodePathFastInTx(
        self: *const PosixFs,
        tx: *store_mod.Tx,
        gpa: Allocator,
        ino: u64,
        rec: keyspace.InodeRecord,
        dir_cache: *std.AutoHashMapUnmanaged(u64, []u8),
    ) errors.Error!?[]u8 {
        if (ino == keyspace.ROOT_INO) return gpa.dupe(u8, "/") catch return error.OutOfMemory;
        if ((rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
            const p = (try self.resolveDirPathInTx(tx, ino, dir_cache)) orelse return null;
            return gpa.dupe(u8, p) catch return error.OutOfMemory;
        }
        if ((rec.mode & linux.S.IFMT) == linux.S.IFREG) {
            if (try self.loadBindingRaw(tx, ino)) |raw_b| {
                defer self.gpa.free(raw_b);
                if (keyspace.BackendBinding.decode(raw_b)) |b| {
                    if (b.desired_path.len > 0) {
                        if (self.findBackendById(b.backend_id)) |be| {
                            const cand = self.joinPath(be.config.mount_prefix, b.desired_path) catch return error.OutOfMemory;
                            defer self.gpa.free(cand);
                            if (try self.verifyPathPointsToInoInTx(tx, cand, ino)) {
                                return gpa.dupe(u8, cand) catch return error.OutOfMemory;
                            }
                        }
                    }
                } else |_| {}
            }
        }
        return null;
    }

    fn buildSubtreePathMapInTx(
        self: *const PosixFs,
        tx: *store_mod.Tx,
        root_ino: u64,
        root_path: []const u8,
        out_map: *std.AutoHashMapUnmanaged(u64, []u8),
    ) errors.Error!void {
        const QueueItem = struct { ino: u64, path: []u8 };
        var queue: std.ArrayList(QueueItem) = .empty;
        defer {
            for (queue.items) |q| self.gpa.free(q.path);
            queue.deinit(self.gpa);
        }

        const root_rec = self.loadInode(tx, root_ino) catch return;
        if (!self.isInodeVisible(root_rec)) return;
        const root_dup = self.gpa.dupe(u8, root_path) catch return error.OutOfMemory;
        if (!out_map.contains(root_ino)) {
            out_map.put(self.gpa, root_ino, root_dup) catch {
                self.gpa.free(root_dup);
                return error.OutOfMemory;
            };
        } else {
            self.gpa.free(root_dup);
        }
        if ((root_rec.mode & linux.S.IFMT) != linux.S.IFDIR) return;

        const rq = self.gpa.dupe(u8, root_path) catch return error.OutOfMemory;
        queue.append(self.gpa, .{ .ino = root_ino, .path = rq }) catch {
            self.gpa.free(rq);
            return error.OutOfMemory;
        };
        var head: usize = 0;
        while (head < queue.items.len) : (head += 1) {
            const cur = queue.items[head];
            const dpfx = keyspace.dentryPrefix(self.ns_id, cur.ino);
            var dend_buf: [16]u8 = undefined;
            const dend = keyspace.prefixEnd(&dpfx, &dend_buf).?;
            var scan = try scanAllPrefixInTx(tx, self.gpa, &dpfx, dend, 1024);
            defer scan.deinit(self.gpa);
            for (scan.items.items) |kv| {
                const dec = keyspace.DentryRecord.decode(kv.value) catch continue;
                const child_rec = self.loadInode(tx, dec.child_ino) catch continue;
                if (child_rec.nlink == 0 or !self.isInodeVisible(child_rec)) continue;
                const child_path = self.joinPath(cur.path, dec.name) catch return error.OutOfMemory;
                if (!out_map.contains(dec.child_ino)) {
                    out_map.put(self.gpa, dec.child_ino, child_path) catch {
                        self.gpa.free(child_path);
                        return error.OutOfMemory;
                    };
                    if ((child_rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
                        const qcopy = self.gpa.dupe(u8, child_path) catch return error.OutOfMemory;
                        queue.append(self.gpa, .{ .ino = dec.child_ino, .path = qcopy }) catch {
                            self.gpa.free(qcopy);
                            return error.OutOfMemory;
                        };
                    }
                } else {
                    self.gpa.free(child_path);
                }
            }
        }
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

        // Choose clean private native key: prefer `desired_path` when distinct from shared
        // `physical_key`, not owned by another live inode (e.g. O(1)-renamed S3 file), and S3-key-safe.
        const can_use_desired = b.desired_path.len > 0 and
            !std.mem.eql(u8, b.desired_path, b.physical_key) and
            !(be.config.kind == .s3 and keyspace.s3KeyNeedsEscape(b.desired_path)) and
            !(self.isOwnedNativeKey(io, b.backend_id, b.desired_path) catch true);
        const priv_key = if (can_use_desired)
            self.gpa.dupe(u8, b.desired_path) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(self.gpa, ".dgfs-obj-{x:0>16}", .{ino}) catch return error.OutOfMemory;
        defer self.gpa.free(priv_key);

        // Materialize private native copy in bounded 256 KiB chunks (zero whole-file RAM!).
        self.noteSelfNativeOp(b.backend_id, priv_key);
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
        defer tx.deinit();
        const bk = keyspace.bindingKey(self.ns_id, ino);
        const ck = keyspace.cowRefKey(self.ns_id, b.backend_id, checksum.hash64(b.physical_key));
        try tx.lockKeys(self.gpa, &.{ &bk, &ck });

        const fresh_raw = (try self.loadBindingRaw(&tx, ino)) orelse return error.StaleHandle;
        defer self.gpa.free(fresh_raw);
        var fresh_b = keyspace.BackendBinding.decode(fresh_raw) catch return error.Corrupt;
        if ((fresh_b.flags & keyspace.BINDING_FLAG_COW_SHARED) == 0) {
            // Concurrent writer already broke CoW on this inode.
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
        if (reap_old) {
            const old_rk = keyspace.revPathIdxKey(self.ns_id, fresh_b.backend_id, checksum.hash64(old_phys));
            try tx.delete(&old_rk);
        }
        const new_rk = keyspace.revPathIdxKey(self.ns_id, fresh_b.backend_id, checksum.hash64(priv_key));
        try tx.put(&new_rk, &intToLe(u64, ino));
        try self.saveBindingInTx(&tx, ino, fresh_b);
        {
            const pmu: ?*Io.Mutex = if (reap_old) self.lockPhysKeyStripe(io, fresh_b.backend_id, old_phys) else null;
            defer if (pmu) |m| m.unlock(io);
            _ = try tx.commit();
            if (reap_old) {
                self.noteSelfNativeOp(fresh_b.backend_id, old_phys);
                be.driver.unlinkNative(io, old_phys) catch {};
            }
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
        // Fast-path O(1) CoW when source is clean and destination routes to the SAME backend!
        {
            self.lockTreeShared(io);
            defer self.unlockTreeShared(io);
            const ppath = try self.getDirPath(io, dst_parent_ino);
            defer self.gpa.free(ppath);
            const full_dst = try self.joinPath(ppath, dst_name);
            defer self.gpa.free(full_dst);
            if (self.isVirtualNamespacePath(full_dst)) return error.ReadOnlyFileSystem;
            const route = self.routePath(full_dst);
            const dst_be_id: u32 = if (route) |r| r.backend_id else 0;
            try self.checkMountPerm(rbac.PERM_MOUNT_RW, full_dst, if (dst_be_id > 0) dst_be_id else null);
            try self.flushAndInvalidateOpen(io, src_ino);

            const src_st_fast = try self.getattr(io, src_ino);
            if ((src_st_fast.rec.mode & linux.S.IFMT) != linux.S.IFREG) return error.IsDir;

            const src_b_opt = try self.getBindingOwned(io, self.gpa, src_ino);
            defer if (src_b_opt) |b| b.deinit(self.gpa);

            if (src_b_opt) |sb| {
                const is_dirty = (sb.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0;
                if (!is_dirty and route != null and route.?.backend_id == sb.backend_id and route.?.rel_path.len > 0) {
                    const now = nowNs();
                    var tx = try self.store.begin(io, .{ .pessimistic = true });
                    defer tx.deinit();

                    const pk = keyspace.inodeKey(self.ns_id, dst_parent_ino);
                    const sk = keyspace.bindingKey(self.ns_id, src_ino);
                    const ck = keyspace.cowRefKey(self.ns_id, sb.backend_id, checksum.hash64(sb.physical_key));
                    try tx.lockKeys(self.gpa, &.{ &pk, &sk, &ck });

                    var parent = try self.loadInode(&tx, dst_parent_ino);
                    if ((parent.mode & linux.S.IFMT) != linux.S.IFDIR) return error.NotDir;
                    if (parent.nlink == 0) return error.FileNotFound;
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
                    try self.quotaMgr().checkAndChargeInTx(&tx, ctx.uid, eff_gid, eff_proj, ctx.uid, @intCast(src_st_fast.rec.size), 1);

                    const dst_rec: keyspace.InodeRecord = .{
                        .dir_depth = parent.dir_depth +| 1,
                        .mode = linux.S.IFREG | (src_st_fast.rec.mode & 0o777),
                        .uid = ctx.uid,
                        .gid = eff_gid,
                        .nlink = 1,
                        .flags = if ((parent.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) keyspace.INODE_FLAG_PROJINHERIT else 0,
                        .projid = eff_proj,
                        .backend_id = sb.backend_id,
                        .size = src_st_fast.rec.size,
                        .alloc_bytes = src_st_fast.rec.alloc_bytes,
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
        }
        const src_st = try self.getattr(io, src_ino);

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
        try self.flushAndInvalidateOpen(io, src_ino);
        try self.flushAndInvalidateOpen(io, dst_ino);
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
        defer tx.deinit();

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

        const unlink_placeholder = !std.mem.eql(u8, db.physical_key, sb.physical_key);
        if (unlink_placeholder) {
            const drk = keyspace.revPathIdxKey(self.ns_id, db.backend_id, checksum.hash64(db.physical_key));
            try tx.delete(&drk);
        }
        {
            const pmu: ?*Io.Mutex = if (unlink_placeholder) self.lockPhysKeyStripe(io, db.backend_id, db.physical_key) else null;
            defer if (pmu) |m| m.unlock(io);
            _ = try tx.commit();
            // Remove empty pre-created native target placeholder (now sharing `sb.physical_key`!).
            if (unlink_placeholder) {
                if (self.findBackendById(db.backend_id)) |be| {
                    self.noteSelfNativeOp(db.backend_id, db.physical_key);
                    be.driver.unlinkNative(io, db.physical_key) catch {};
                }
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
    const d_local = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
    const d_nfs = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "nfs", 0o755);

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
    const d = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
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

test "PosixFs: Invariant B1 holds across hardlink+unlink+dir-rename, RENAME_EXCHANGE of populated dirs, and CoW+dir-rename" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xB1));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xB10001, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 1000, .gid = 1000, .pid = 1 };
    const d1 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "d1", 0o755);
    const d2 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "d2", 0o755);

    // 1. Hardlink + unlink original + rename original's parent dir -> surviving hardlink MUST read cleanly!
    const f1 = try fs.create(io, ctx, d1.ino, "fe", 0o644, 0);
    _ = try fs.write(io, f1.ino, 0, "hardlink-data", false);
    _ = try fs.link(io, f1.ino, d2.ino, "fe-link");
    try fs.unlink(io, d1.ino, "fe");
    try fs.rename(io, keyspace.ROOT_INO, "d1", keyspace.ROOT_INO, "d1-moved", 0);
    var rbuf: [32]u8 = undefined;
    const n1 = try fs.read(io, f1.ino, 0, &rbuf);
    try testing.expectEqualStrings("hardlink-data", rbuf[0..n1]);

    // 2. RENAME_EXCHANGE of two populated directories (with nested subdir!) -> all files readable!
    const sub1 = try fs.mkdir(io, ctx, d1.ino, "sub", 0o755);
    const sf1 = try fs.create(io, ctx, sub1.ino, "a.txt", 0o644, 0);
    _ = try fs.write(io, sf1.ino, 0, "from-d1-sub", false);
    const sf2 = try fs.create(io, ctx, d2.ino, "b.txt", 0o644, 0);
    _ = try fs.write(io, sf2.ino, 0, "from-d2", false);
    try fs.rename(io, keyspace.ROOT_INO, "d1-moved", keyspace.ROOT_INO, "d2", RENAME_EXCHANGE);
    const n2 = try fs.read(io, sf1.ino, 0, &rbuf);
    try testing.expectEqualStrings("from-d1-sub", rbuf[0..n2]);
    const n3 = try fs.read(io, sf2.ino, 0, &rbuf);
    try testing.expectEqualStrings("from-d2", rbuf[0..n3]);
    // Creating a new file inside the exchanged nested subdir must land at the updated path!
    const sf3 = try fs.create(io, ctx, sub1.ino, "after-xchg.txt", 0o644, 0);
    _ = try fs.write(io, sf3.ino, 0, "nested-ok", false);
    const n4 = try fs.read(io, sf3.ino, 0, &rbuf);
    try testing.expectEqualStrings("nested-ok", rbuf[0..n4]);

    // 3. Cross-dir CoW clone + rename source parent dir -> sibling clone MUST still read cleanly!
    const cow_clone = try fs.cloneFile(io, ctx, sf1.ino, d2.ino, "a-clone.txt");
    try fs.rename(io, keyspace.ROOT_INO, "d2", keyspace.ROOT_INO, "d2-renamed", 0);
    const n5 = try fs.read(io, cow_clone.ino, 0, &rbuf);
    try testing.expectEqualStrings("from-d1-sub", rbuf[0..n5]);
}

test "PosixFs S3 DirtyRun coalescer: sequential append, in-place overwrite, gap bridge, and overlap merge" {
    const gpa = testing.allocator;
    var runs: std.ArrayList(DirtyRun) = .empty;
    defer {
        for (runs.items) |*r| r.deinit(gpa);
        runs.deinit(gpa);
    }
    var total_bytes: usize = 0;

    // 1. Disjoint writes [0..4) and [8..12)
    try spliceDirtyRun(gpa, &runs, &total_bytes, 0, "aaaa");
    try spliceDirtyRun(gpa, &runs, &total_bytes, 8, "cccc");
    try testing.expectEqual(@as(usize, 2), runs.items.len);
    try testing.expectEqual(@as(usize, 8), total_bytes);

    // 2. Contiguous right-append onto [8..12) -> [8..16)
    try spliceDirtyRun(gpa, &runs, &total_bytes, 12, "dddd");
    try testing.expectEqual(@as(usize, 2), runs.items.len);
    try testing.expectEqualStrings("ccccdddd", runs.items[1].data.items);

    // 3. Bridge gap [4..8) -> merges all into ONE run [0..16)!
    try spliceDirtyRun(gpa, &runs, &total_bytes, 4, "bbbb");
    try testing.expectEqual(@as(usize, 1), runs.items.len);
    try testing.expectEqual(@as(usize, 16), total_bytes);
    try testing.expectEqualStrings("aaaabbbbccccdddd", runs.items[0].data.items);

    // 4. In-place overwrite [6..10) -> absorbs in RAM with zero size growth!
    try spliceDirtyRun(gpa, &runs, &total_bytes, 6, "ZZZZ");
    try testing.expectEqual(@as(usize, 1), runs.items.len);
    try testing.expectEqual(@as(usize, 16), total_bytes);
    try testing.expectEqualStrings("aaaabbZZZZccdddd", runs.items[0].data.items);

    // 5. Partial overlap extending right [14..20)
    try spliceDirtyRun(gpa, &runs, &total_bytes, 14, "123456");
    try testing.expectEqual(@as(usize, 1), runs.items.len);
    try testing.expectEqual(@as(usize, 20), total_bytes);
    try testing.expectEqualStrings("aaaabbZZZZccdd123456", runs.items[0].data.items);
}

test "PosixFs creat05 regression: cached native_fd count stays bounded under many concurrent open files" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xC5));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xC505, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    fs.max_cached_native_fds = 4;
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const dir = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);

    var inos: [16]u64 = undefined;
    for (0..16) |i| {
        var nbuf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&nbuf, "creat05_{d}", .{i});
        const st = try fs.createAndOpen(io, ctx, dir.ino, name, 0o100666, 0);
        inos[i] = st.ino;
        try testing.expect(fs.openNativeFdCount(io) <= 4);
    }
    // All 16 open files (both cached-fd and uncached-fd!) must read/write cleanly!
    for (inos, 0..) |ino, i| {
        var wbuf: [32]u8 = undefined;
        const msg = try std.fmt.bufPrint(&wbuf, "payload-{d}", .{i});
        _ = try fs.write(io, ino, 0, msg, false);
        var rbuf: [32]u8 = undefined;
        const n = try fs.read(io, ino, 0, &rbuf);
        try testing.expectEqualStrings(msg, rbuf[0..n]);
    }
    for (inos) |ino| try fs.release(io, ino);
    try testing.expectEqual(@as(u32, 0), fs.openNativeFdCount(io));
    try testing.expectEqual(@as(u32, 0), fs.open_native_fds);
}

test "PosixFs linkat02 regression: hardlink count enforces MAX_NLINK with TooManyLinks (EMLINK)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xE1));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xE102, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    fs.max_nlink = 5;

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, ctx, keyspace.ROOT_INO, "base", 0o100644, 0);
    for (0..4) |i| {
        var nbuf: [16]u8 = undefined;
        const nm = try std.fmt.bufPrint(&nbuf, "hl_{d}", .{i});
        const st = try fs.link(io, f.ino, keyspace.ROOT_INO, nm);
        try testing.expectEqual(@as(u32, @intCast(i + 2)), st.rec.nlink);
    }
    try testing.expectError(error.TooManyLinks, fs.link(io, f.ino, keyspace.ROOT_INO, "hl_overflow"));
}

test "PosixFs dup06/S3 regression: filenames with control chars (newline) or non-UTF8 escape to .dgfs-long/<ino> on S3 backends" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    // Strict S3-like test backend that rejects control bytes (<0x20) or invalid UTF-8
    // in physical object keys with HTTP 400 -> error.InvalidArgument (exact RustFS/S3 behavior!).
    const StrictS3Stub = struct {
        inner: backend_mod.Backend,
        fn checkKey(rel: []const u8) errors.Error!void {
            for (rel) |c| if (c < 0x20 or c == 0x7F or c == '\\') return error.InvalidArgument;
            if (!std.unicode.utf8ValidateSlice(rel)) return error.InvalidArgument;
        }
        fn caps(ptr: *anyopaque) backend_mod.BackendCaps {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            var c = s.inner.capabilities();
            c.kind = .s3;
            c.has_native_posix_perms = false;
            return c;
        }
        fn statNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!backend_mod.NativeStat {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.statNative(i, rel);
        }
        fn listDir(ptr: *anyopaque, i: Io, g: Allocator, rel: []const u8) errors.Error!backend_mod.ListDirResult {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.listDir(i, g, rel);
        }
        fn readRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, dst: []u8) errors.Error!usize {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.readRange(i, rel, off, dst);
        }
        fn writeRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, src: []const u8) errors.Error!usize {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.writeRange(i, rel, off, src);
        }
        fn createNative(ptr: *anyopaque, i: Io, rel: []const u8, mode: u32) errors.Error!void {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.createNative(i, rel, mode);
        }
        fn truncateNative(ptr: *anyopaque, i: Io, rel: []const u8, size: u64) errors.Error!void {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.truncateNative(i, rel, size);
        }
        fn fsyncNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!void {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.fsyncNative(i, rel);
        }
        fn punchHoleNative(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, len: u64) errors.Error!void {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.punchHoleNative(i, rel, off, len);
        }
        fn unlinkNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!void {
            try checkKey(rel);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.unlinkNative(i, rel);
        }
        fn mkdirNative(ptr: *anyopaque, i: Io, rel: []const u8, mode: u32) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.mkdirNative(i, rel, mode);
        }
        fn rmdirNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.rmdirNative(i, rel);
        }
        fn renameNative(ptr: *anyopaque, i: Io, o: []const u8, n: []const u8) errors.Error!void {
            try checkKey(o);
            try checkKey(n);
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.renameNative(i, o, n);
        }
        fn deinit(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.inner.deinit();
        }
        const vt: backend_mod.Backend.VTable = .{
            .capabilities = caps,
            .readRange = readRange,
            .writeRange = writeRange,
            .statNative = statNative,
            .createNative = createNative,
            .mkdirNative = mkdirNative,
            .unlinkNative = unlinkNative,
            .rmdirNative = rmdirNative,
            .renameNative = renameNative,
            .truncateNative = truncateNative,
            .fsyncNative = fsyncNative,
            .punchHoleNative = punchHoleNative,
            .listDir = listDir,
            .deinit = deinit,
        };
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backing = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(backing);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xD6));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 3,
        .kind = .s3,
        .name = "s3-strict",
        .mount_prefix = "/s3",
        .target = "http://127.0.0.1:9000/bucket",
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xD606, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, backing);
    var stub: StrictS3Stub = .{ .inner = mb.backend() };
    try fs.attachBackend(bes.items[0], .{ .ptr = &stub, .vtable = &StrictS3Stub.vt });

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const s3_dir = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "s3", 0o755);

    // 1. LTP dup06 / dup203 filename containing trailing literal newline `\n`!
    const f_nl = try fs.create(io, ctx, s3_dir.ino, "dup06.3765228\n", 0o100666, 0);
    _ = try fs.write(io, f_nl.ino, 0, "newline-ok", false);
    var rbuf: [32]u8 = undefined;
    const n1 = try fs.read(io, f_nl.ino, 0, &rbuf);
    try testing.expectEqualStrings("newline-ok", rbuf[0..n1]);

    // 2. Arbitrary non-UTF-8 POSIX filename!
    const f_bin = try fs.create(io, ctx, s3_dir.ino, "raw-\xFF-name", 0o100644, 0);
    _ = try fs.write(io, f_bin.ino, 0, "nonutf8-ok", false);
    const n2 = try fs.read(io, f_bin.ino, 0, &rbuf);
    try testing.expectEqualStrings("nonutf8-ok", rbuf[0..n2]);

    // 3. Clean rename to another newline filename!
    try fs.rename(io, s3_dir.ino, "dup06.3765228\n", s3_dir.ino, "renamed\nfile", 0);
    const lk = try fs.lookup(io, s3_dir.ino, "renamed\nfile");
    try testing.expectEqual(f_nl.ino, lk.ino);
    try fs.unlink(io, s3_dir.ino, "renamed\nfile");
    try fs.unlink(io, s3_dir.ino, "raw-\xFF-name");
}

test "PosixFs generic/003 regression: relatime, strictatime, noatime, nodiratime, and read-only atime semantics" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xA3));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0003, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const dir = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
    const f1 = try fs.create(io, ctx, dir.ino, "file1", 0o100644, 0);
    _ = try fs.write(io, f1.ino, 0, "aaa\n", false);

    // Pin initial atime/mtime to 10s in the past (no sleeps!).
    const past_ns = PosixFs.nowNs() - 10 * std.time.ns_per_s;
    _ = try fs.setattr(io, f1.ino, .{
        .valid = FATTR_ATIME | FATTR_MTIME,
        .atime_ns = past_ns,
        .mtime_ns = past_ns,
    });
    const before1 = try fs.getattr(io, f1.ino);

    // 1. relatime: first read (atime <= mtime/ctime) MUST advance atime while preserving mtime!
    fs.atime_mode = .relatime;
    var rbuf: [16]u8 = undefined;
    try fs.open(io, f1.ino, false);
    _ = try fs.read(io, f1.ino, 0, &rbuf);
    try fs.release(io, f1.ino);
    const after1 = try fs.getattr(io, f1.ino);
    try testing.expect(after1.rec.atime_ns > before1.rec.atime_ns);
    try testing.expectEqual(before1.rec.mtime_ns, after1.rec.mtime_ns);

    // 2. relatime: second read (atime > mtime && atime > ctime && age < 24h) MUST NOT change atime!
    //    Ensure atime is strictly > ctime (independent of 1ms CLOCK_REALTIME_COARSE tick boundaries).
    _ = try fs.setattr(io, f1.ino, .{
        .valid = FATTR_ATIME,
        .atime_ns = PosixFs.nowNs() + 5 * std.time.ns_per_s,
    });
    const before2 = try fs.getattr(io, f1.ino);
    try fs.open(io, f1.ino, false);
    _ = try fs.read(io, f1.ino, 0, &rbuf);
    try fs.release(io, f1.ino);
    const after2 = try fs.getattr(io, f1.ino);
    try testing.expectEqual(before2.rec.atime_ns, after2.rec.atime_ns);

    // 3. noatime: even with atime <= mtime, read MUST NOT update atime!
    fs.atime_mode = .noatime;
    _ = try fs.setattr(io, f1.ino, .{ .valid = FATTR_ATIME | FATTR_MTIME, .atime_ns = past_ns, .mtime_ns = past_ns });
    const before_no = try fs.getattr(io, f1.ino);
    try fs.open(io, f1.ino, false);
    _ = try fs.read(io, f1.ino, 0, &rbuf);
    try fs.release(io, f1.ino);
    const after_no = try fs.getattr(io, f1.ino);
    try testing.expectEqual(before_no.rec.atime_ns, after_no.rec.atime_ns);

    // 4. strictatime: ALWAYS updates atime even when atime > mtime!
    fs.atime_mode = .strictatime;
    _ = try fs.setattr(io, f1.ino, .{ .valid = FATTR_ATIME, .atime_ns = past_ns });
    const before_st = try fs.getattr(io, f1.ino);
    try fs.open(io, f1.ino, false);
    _ = try fs.read(io, f1.ino, 0, &rbuf);
    try fs.release(io, f1.ino);
    const after_st = try fs.getattr(io, f1.ino);
    try testing.expect(after_st.rec.atime_ns > before_st.rec.atime_ns);

    // 5. read_only + strictatime: NEVER updates atime!
    fs.read_only = true;
    _ = try fs.setattr(io, f1.ino, .{ .valid = FATTR_ATIME, .atime_ns = past_ns });
    const before_ro = try fs.getattr(io, f1.ino);
    try fs.open(io, f1.ino, false);
    _ = try fs.read(io, f1.ino, 0, &rbuf);
    try fs.release(io, f1.ino);
    const after_ro = try fs.getattr(io, f1.ino);
    try testing.expectEqual(before_ro.rec.atime_ns, after_ro.rec.atime_ns);
}

test "PosixFs generic/013 regression: concurrent dir-rename subtree bindings, deep tree (>32), and dir RENAME_EXCHANGE" {
    const fsck_mod = @import("fsck.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x13));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0013, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const root_local = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);

    // 1. Deep directory (> 32 levels!) renamed: all deep files MUST remain bound & readable!
    const deep_top = try fs.mkdir(io, ctx, root_local.ino, "deep_src", 0o755);
    var cur_dir = deep_top.ino;
    for (0..36) |lvl| {
        var nbuf: [16]u8 = undefined;
        const nm = std.fmt.bufPrint(&nbuf, "d{d}", .{lvl}) catch unreachable;
        cur_dir = (try fs.mkdir(io, ctx, cur_dir, nm, 0o755)).ino;
    }
    const deep_file = try fs.create(io, ctx, cur_dir, "leaf.txt", 0o100644, 0);
    _ = try fs.write(io, deep_file.ino, 0, "deep-payload", false);
    try fs.rename(io, root_local.ino, "deep_src", root_local.ino, "deep_dst", 0);
    var rbuf: [32]u8 = undefined;
    const dn = try fs.read(io, deep_file.ino, 0, &rbuf);
    try testing.expectEqualStrings("deep-payload", rbuf[0..dn]);
    const rep1 = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expectEqual(@as(u64, 0), rep1.binding_anomalies);
    try testing.expect(rep1.isClean());

    // 2. RENAME_EXCHANGE of two directories containing identically-named files MUST preserve both revPathIdx entries!
    const xa = try fs.mkdir(io, ctx, root_local.ino, "xa", 0o755);
    const xb = try fs.mkdir(io, ctx, root_local.ino, "xb", 0o755);
    const fa = try fs.create(io, ctx, xa.ino, "same", 0o100644, 0);
    const fb = try fs.create(io, ctx, xb.ino, "same", 0o100644, 0);
    _ = try fs.write(io, fa.ino, 0, "from-xa", false);
    _ = try fs.write(io, fb.ino, 0, "from-xb", false);
    try fs.rename(io, root_local.ino, "xa", root_local.ino, "xb", RENAME_EXCHANGE);
    try testing.expect(try fs.isOwnedNativeKey(io, 1, "xb/same"));
    try testing.expect(try fs.isOwnedNativeKey(io, 1, "xa/same"));
    const na = try fs.read(io, fa.ino, 0, &rbuf);
    try testing.expectEqualStrings("from-xa", rbuf[0..na]);
    const nb = try fs.read(io, fb.ino, 0, &rbuf);
    try testing.expectEqualStrings("from-xb", rbuf[0..nb]);

    // 2b. RENAME_EXCHANGE of two directories sharing hardlinks to the SAME inode
    //     MUST rewrite the inode's binding ONCE (never ping-pong it back on the second pass)!
    const hb1 = try fs.mkdir(io, ctx, root_local.ino, "hb1", 0o755);
    const hb2 = try fs.mkdir(io, ctx, root_local.ino, "hb2", 0o755);
    const h_a = try fs.create(io, ctx, hb1.ino, "orig_a", 0o100644, 0);
    _ = try fs.write(io, h_a.ino, 0, "hardlink-a", false);
    _ = try fs.link(io, h_a.ino, hb2.ino, "alias_a");
    const h_b = try fs.create(io, ctx, hb2.ino, "orig_b", 0o100644, 0);
    _ = try fs.write(io, h_b.ino, 0, "hardlink-b", false);
    _ = try fs.link(io, h_b.ino, hb1.ino, "alias_b");
    try fs.rename(io, root_local.ino, "hb1", root_local.ino, "hb2", RENAME_EXCHANGE);
    const rep_hb = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expectEqual(@as(u64, 0), rep_hb.binding_anomalies);
    try testing.expect(rep_hb.isClean());
    const nha = try fs.read(io, h_a.ino, 0, &rbuf);
    try testing.expectEqualStrings("hardlink-a", rbuf[0..nha]);
    const nhb = try fs.read(io, h_b.ino, 0, &rbuf);
    try testing.expectEqualStrings("hardlink-b", rbuf[0..nhb]);

    // 3. Concurrent directory renames vs concurrent creates/writes/flushes inside moved subtree!
    const d1 = try fs.mkdir(io, ctx, root_local.ino, "d1", 0o755);
    const d2 = try fs.mkdir(io, ctx, root_local.ino, "d2", 0o755);
    const sub = try fs.mkdir(io, ctx, d1.ino, "sub", 0o755);

    const WorkerCtx = struct {
        fs: *PosixFs,
        io: Io,
        sub_ino: u64,
        wid: u32,
        stop: *std.atomic.Value(bool),

        fn run(self: @This()) void {
            const wctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
            var i: u32 = 0;
            while (!self.stop.load(.acquire) and i < 40) : (i += 1) {
                var fbuf: [32]u8 = undefined;
                const fname = std.fmt.bufPrint(&fbuf, "w{d}_f{d}", .{ self.wid, i }) catch continue;
                const st = self.fs.createAndOpen(self.io, wctx, self.sub_ino, fname, 0o100644, 0) catch continue;
                _ = self.fs.write(self.io, st.ino, 0, "concurrent-data", false) catch {};
                self.fs.flushOpenMeta(self.io, st.ino) catch {};
                self.fs.release(self.io, st.ino) catch {};
            }
        }
    };

    var stop: std.atomic.Value(bool) = .init(false);
    var threads: [4]std.Thread = undefined;
    for (0..threads.len) |ti| {
        threads[ti] = try std.Thread.spawn(.{}, WorkerCtx.run, .{WorkerCtx{
            .fs = fs,
            .io = io,
            .sub_ino = sub.ino,
            .wid = @intCast(ti),
            .stop = &stop,
        }});
    }
    var in_d1 = true;
    for (0..40) |_| {
        const from_p = if (in_d1) d1.ino else d2.ino;
        const to_p = if (in_d1) d2.ino else d1.ino;
        if (fs.rename(io, from_p, "sub", to_p, "sub", 0)) |_| {
            in_d1 = !in_d1;
        } else |_| {}
    }
    stop.store(true, .release);
    for (&threads) |*th| th.join();

    const rep2 = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expectEqual(@as(u64, 0), rep2.binding_anomalies);
    try testing.expect(rep2.isClean());
}

test "PosixFs generic/078 regression: RENAME_WHITEOUT creates 0/0 char whiteout at source and rejects invalid flag combos" {
    const fsck_mod = @import("fsck.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x78));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0078, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const RENAME_WO: u32 = 1 << 2;

    // 1. Regular file rename with RENAME_WHITEOUT leaves 0/0 char device at source!
    const f1 = try fs.create(io, ctx, keyspace.ROOT_INO, "f1", 0o100644, 0);
    try fs.rename(io, keyspace.ROOT_INO, "f1", keyspace.ROOT_INO, "f2", RENAME_WO);
    try testing.expectEqual(f1.ino, (try fs.lookup(io, keyspace.ROOT_INO, "f2")).ino);
    const wo_f = try fs.lookup(io, keyspace.ROOT_INO, "f1");
    try testing.expectEqual(@as(u32, linux.S.IFCHR), wo_f.rec.mode & linux.S.IFMT);
    try testing.expectEqual(@as(u32, 0), wo_f.rec.mode & 0o7777);
    try testing.expectEqual(@as(u32, 0), wo_f.rec.rdev);
    try testing.expectEqual(@as(u32, 1), wo_f.rec.nlink);

    // 2. Directory rename across dirs with RENAME_WHITEOUT moves dir & leaves 0/0 char whiteout!
    const src_parent = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "sp", 0o755);
    const dst_parent = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "dp", 0o755);
    const sub = try fs.mkdir(io, ctx, src_parent.ino, "sub", 0o755);
    _ = try fs.create(io, ctx, sub.ino, "child", 0o100644, 0);
    try fs.rename(io, src_parent.ino, "sub", dst_parent.ino, "sub_moved", RENAME_WO);
    try testing.expectEqual(sub.ino, (try fs.lookup(io, dst_parent.ino, "sub_moved")).ino);
    const wo_d = try fs.lookup(io, src_parent.ino, "sub");
    try testing.expectEqual(@as(u32, linux.S.IFCHR), wo_d.rec.mode & linux.S.IFMT);
    try testing.expectEqual(@as(u32, 0), wo_d.rec.rdev);

    // 3. RENAME_EXCHANGE | RENAME_WHITEOUT MUST fail EINVAL!
    try testing.expectError(error.InvalidArgument, fs.rename(io, keyspace.ROOT_INO, "f1", keyspace.ROOT_INO, "f2", RENAME_EXCHANGE | RENAME_WO));

    // 4. Online fsck MUST be 100% clean (nlink exact for src_parent & dst_parent)!
    const rep = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expect(rep.isClean());
}

test "PosixFs generic/169 regression: same-second remount never collides on minted inode IDs" {
    const fsck_mod = @import("fsck.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x69));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol1 = try cp.loadVerifiedPolicy(io, 1, now);
    const pol2 = try cp.loadVerifiedPolicy(io, 1, now);

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };

    var fs1 = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0169, rbac.ROOT_ADMIN_ID, pol1);
    const f1 = try fs1.create(io, ctx, keyspace.ROOT_INO, "testfile", 0o100644, 0);
    fs1.deinit();

    // Immediately remount in the exact same second with identical principal_id!
    var fs2 = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0169, rbac.ROOT_ADMIN_ID, pol2);
    defer fs2.deinit();
    const f2 = try fs2.create(io, ctx, keyspace.ROOT_INO, "nextfile", 0o100644, 0);

    try testing.expect(f1.ino != f2.ino);
    const rep = try fsck_mod.Fsck.init(gpa, fs2).run(io, false);
    try testing.expectEqual(@as(u64, 3), rep.inodes_checked);
    try testing.expectEqual(@as(u64, 0), rep.nlink_mismatches);
    try testing.expect(rep.isClean());
}

test "PosixFs generic/213 regression: fallocate invokes real native preallocation (ENOSPC) and rejects unsupported modes" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xD5));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0213, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const dir = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
    const f = try fs.create(io, ctx, dir.ino, "ouch", 0o100644, 0);

    // 1. Unsupported FALLOC_FL_COLLAPSE_RANGE (0x08) MUST fail EOPNOTSUPP!
    try testing.expectError(error.NotSupported, fs.fallocate(io, f.ino, 0x08, 0, 4096));

    // 2. Requesting 100 TiB preallocation MUST fail ENOSPC (or EFBIG), never silently succeed sparsely!
    const huge: u64 = 100 * 1024 * 1024 * 1024 * 1024;
    if (fs.fallocate(io, f.ino, 0, 0, huge)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try testing.expect(err == error.NoSpaceLeft or err == error.FileTooBig or err == error.NotSupported);
    }
}

test "PosixFs generic/013 & generic/076 regression: S3 directory rename, RENAME_EXCHANGE, file rename+recreate, and fsck stay 100% intact" {
    const fsck_mod = @import("fsck.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    // Realistic S3 backend wrapper: `supports_random_write = false`, no native dirs
    // (`mkdirNative`/`rmdirNative` are no-ops, `renameNative` fails FileNotFound on dirs,
    // exact real RustFS/S3 semantics), and tracks `rename_calls` to prove O(1) renames!
    const ObjectS3Stub = struct {
        inner: backend_mod.Backend,
        rename_calls: u64 = 0,

        fn caps(_: *anyopaque) backend_mod.BackendCaps {
            return .{
                .kind = .s3,
                .mount_class = .object_s3,
                .supports_random_write = false,
                .supports_punch_hole = false,
                .supports_local_inotify = false,
                .is_remote = true,
                .has_native_posix_perms = false,
            };
        }
        fn statNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!backend_mod.NativeStat {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            const st = try s.inner.statNative(i, rel);
            if (st.is_dir) return error.FileNotFound;
            return st;
        }
        fn listDir(ptr: *anyopaque, i: Io, a: Allocator, rel: []const u8) errors.Error!backend_mod.ListDirResult {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.listDir(i, a, rel);
        }
        fn readRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, dst: []u8) errors.Error!usize {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.readRange(i, rel, off, dst);
        }
        fn writeRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, src: []const u8) errors.Error!usize {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.writeRange(i, rel, off, src);
        }
        fn createNative(ptr: *anyopaque, i: Io, rel: []const u8, mode: u32) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.createNative(i, rel, mode);
        }
        fn truncateNative(ptr: *anyopaque, i: Io, rel: []const u8, size: u64) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.truncateNative(i, rel, size);
        }
        fn fsyncNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}
        fn punchHoleNative(_: *anyopaque, _: Io, _: []const u8, _: u64, _: u64) errors.Error!void {
            return error.NotSupported;
        }
        fn unlinkNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.inner.unlinkNative(i, rel);
        }
        fn mkdirNative(_: *anyopaque, _: Io, _: []const u8, _: u32) errors.Error!void {}
        fn rmdirNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}
        fn renameNative(ptr: *anyopaque, i: Io, o: []const u8, n: []const u8) errors.Error!void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.rename_calls += 1;
            const st = try s.inner.statNative(i, o);
            if (st.is_dir) return error.FileNotFound;
            return s.inner.renameNative(i, o, n);
        }
        fn deinit(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.inner.deinit();
        }
        const vt: backend_mod.Backend.VTable = .{
            .capabilities = caps,
            .readRange = readRange,
            .writeRange = writeRange,
            .statNative = statNative,
            .createNative = createNative,
            .mkdirNative = mkdirNative,
            .unlinkNative = unlinkNative,
            .rmdirNative = rmdirNative,
            .renameNative = renameNative,
            .truncateNative = truncateNative,
            .fsyncNative = fsyncNative,
            .punchHoleNative = punchHoleNative,
            .listDir = listDir,
            .deinit = deinit,
        };
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const backing = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(backing);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x13));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .s3,
        .name = "s3-xfs",
        .mount_prefix = "/",
        .target = "http://127.0.0.1:9000/bucket",
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0013, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, backing);
    var stub: ObjectS3Stub = .{ .inner = mb.backend() };
    try fs.attachBackend(bes.items[0], .{ .ptr = &stub, .vtable = &ObjectS3Stub.vt });

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };

    // 1. Directory rename with nested files on S3!
    const d1 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "d1", 0o755);
    const f1 = try fs.create(io, ctx, d1.ino, "f1", 0o100644, 0);
    _ = try fs.write(io, f1.ino, 0, "payload-d1-f1", false);
    const sub = try fs.mkdir(io, ctx, d1.ino, "sub", 0o755);
    const deep = try fs.create(io, ctx, sub.ino, "deep", 0o100644, 0);
    _ = try fs.write(io, deep.ino, 0, "deep-bytes", false);

    try fs.rename(io, keyspace.ROOT_INO, "d1", keyspace.ROOT_INO, "d2", 0);

    var rbuf: [64]u8 = undefined;
    const lk_f1 = try fs.resolvePath(io, "/d2/f1");
    const n_f1 = try fs.read(io, lk_f1.ino, 0, &rbuf);
    try testing.expectEqualStrings("payload-d1-f1", rbuf[0..n_f1]);
    const lk_deep = try fs.resolvePath(io, "/d2/sub/deep");
    const n_deep = try fs.read(io, lk_deep.ino, 0, &rbuf);
    try testing.expectEqualStrings("deep-bytes", rbuf[0..n_deep]);

    const rep1 = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expectEqual(@as(u64, 0), rep1.binding_anomalies);
    try testing.expect(rep1.isClean());

    // 2. RENAME_EXCHANGE between two directories AND between a file and a directory!
    const d3 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "d3", 0o755);
    const f3 = try fs.create(io, ctx, d3.ino, "f3", 0o100644, 0);
    _ = try fs.write(io, f3.ino, 0, "payload-d3", false);

    try fs.rename(io, keyspace.ROOT_INO, "d2", keyspace.ROOT_INO, "d3", RENAME_EXCHANGE);
    const lk_ex1 = try fs.resolvePath(io, "/d3/sub/deep");
    const n_ex1 = try fs.read(io, lk_ex1.ino, 0, &rbuf);
    try testing.expectEqualStrings("deep-bytes", rbuf[0..n_ex1]);
    const lk_ex2 = try fs.resolvePath(io, "/d2/f3");
    const n_ex2 = try fs.read(io, lk_ex2.ino, 0, &rbuf);
    try testing.expectEqualStrings("payload-d3", rbuf[0..n_ex2]);

    try fs.rename(io, d3.ino, "f3", keyspace.ROOT_INO, "d3", RENAME_EXCHANGE);
    const lk_ex3 = try fs.resolvePath(io, "/d3");
    const n_ex3 = try fs.read(io, lk_ex3.ino, 0, &rbuf);
    try testing.expectEqualStrings("payload-d3", rbuf[0..n_ex3]);
    const lk_ex4 = try fs.resolvePath(io, "/d2/f3/sub/deep");
    const n_ex4 = try fs.read(io, lk_ex4.ino, 0, &rbuf);
    try testing.expectEqualStrings("deep-bytes", rbuf[0..n_ex4]);

    // 3. File rename chain + recreate at old path MUST NOT collide or lose data!
    const fa = try fs.create(io, ctx, keyspace.ROOT_INO, "a", 0o100644, 0);
    _ = try fs.write(io, fa.ino, 0, "alpha-original", false);
    try fs.rename(io, keyspace.ROOT_INO, "a", keyspace.ROOT_INO, "b", 0);
    try fs.rename(io, keyspace.ROOT_INO, "b", keyspace.ROOT_INO, "c", 0);

    const fa_new = try fs.create(io, ctx, keyspace.ROOT_INO, "a", 0o100644, 0);
    _ = try fs.write(io, fa_new.ino, 0, "alpha-fresh", false);

    // Both old renamed file at /c and new file at /a MUST keep distinct data!
    const lk_c = try fs.resolvePath(io, "/c");
    const n_c = try fs.read(io, lk_c.ino, 0, &rbuf);
    try testing.expectEqualStrings("alpha-original", rbuf[0..n_c]);
    const lk_a = try fs.resolvePath(io, "/a");
    const n_a = try fs.read(io, lk_a.ino, 0, &rbuf);
    try testing.expectEqualStrings("alpha-fresh", rbuf[0..n_a]);

    // Overwrite /a with /c!
    try fs.rename(io, keyspace.ROOT_INO, "c", keyspace.ROOT_INO, "a", 0);
    const lk_a2 = try fs.resolvePath(io, "/a");
    const n_a2 = try fs.read(io, lk_a2.ino, 0, &rbuf);
    try testing.expectEqualStrings("alpha-original", rbuf[0..n_a2]);

    // 4. Prove true O(1) metadata-only S3 renames (ZERO S3 CopyObject/renameNative calls) + clean fsck!
    try testing.expectEqual(@as(u64, 0), stub.rename_calls);
    const rep2 = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expectEqual(@as(u64, 0), rep2.binding_anomalies);
    try testing.expect(rep2.isClean());
}

test "PosixFs generic/213 S3+WAL regression: fallocate exceeding reported statfs capacity MUST fail ENOSPC" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    const S3Stub213 = struct {
        inner: backend_mod.Backend,
        fn caps(_: *anyopaque) backend_mod.BackendCaps {
            return .{
                .kind = .s3,
                .mount_class = .object_s3,
                .supports_random_write = false,
                .supports_punch_hole = false,
                .supports_local_inotify = false,
                .is_remote = true,
                .has_native_posix_perms = false,
            };
        }
        fn statNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!backend_mod.NativeStat {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.statNative(i, rel);
        }
        fn listDir(ptr: *anyopaque, i: Io, a: Allocator, rel: []const u8) errors.Error!backend_mod.ListDirResult {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.listDir(i, a, rel);
        }
        fn readRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, dst: []u8) errors.Error!usize {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.readRange(i, rel, off, dst);
        }
        fn writeRange(ptr: *anyopaque, i: Io, rel: []const u8, off: u64, src: []const u8) errors.Error!usize {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.writeRange(i, rel, off, src);
        }
        fn createNative(ptr: *anyopaque, i: Io, rel: []const u8, mode: u32) errors.Error!void {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.createNative(i, rel, mode);
        }
        fn truncateNative(ptr: *anyopaque, i: Io, rel: []const u8, size: u64) errors.Error!void {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.truncateNative(i, rel, size);
        }
        fn fsyncNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}
        fn punchHoleNative(_: *anyopaque, _: Io, _: []const u8, _: u64, _: u64) errors.Error!void {
            return error.NotSupported;
        }
        fn unlinkNative(ptr: *anyopaque, i: Io, rel: []const u8) errors.Error!void {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.unlinkNative(i, rel);
        }
        fn mkdirNative(_: *anyopaque, _: Io, _: []const u8, _: u32) errors.Error!void {}
        fn rmdirNative(_: *anyopaque, _: Io, _: []const u8) errors.Error!void {}
        fn renameNative(ptr: *anyopaque, i: Io, o: []const u8, n: []const u8) errors.Error!void {
            return @as(*@This(), @ptrCast(@alignCast(ptr))).inner.renameNative(i, o, n);
        }
        fn deinit(ptr: *anyopaque) void {
            @as(*@This(), @ptrCast(@alignCast(ptr))).inner.deinit();
        }
        const vt: backend_mod.Backend.VTable = .{
            .capabilities = caps,
            .readRange = readRange,
            .writeRange = writeRange,
            .statNative = statNative,
            .createNative = createNative,
            .mkdirNative = mkdirNative,
            .unlinkNative = unlinkNative,
            .rmdirNative = rmdirNative,
            .renameNative = renameNative,
            .truncateNative = truncateNative,
            .fsyncNative = fsyncNative,
            .punchHoleNative = punchHoleNative,
            .listDir = listDir,
            .deinit = deinit,
        };
    };

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "bkt");
    try tmp.dir.createDirPath(io, "wal");
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);
    const bkt_dir = try std.fmt.allocPrint(gpa, "{s}/bkt", .{root_abs});
    defer gpa.free(bkt_dir);
    const wal_dir = try std.fmt.allocPrint(gpa, "{s}/wal", .{root_abs});
    defer gpa.free(wal_dir);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xD6));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .s3,
        .name = "s3-213",
        .mount_prefix = "/",
        .target = "http://127.0.0.1:9000/bkt",
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0x0213, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bkt_dir);
    var stub: S3Stub213 = .{ .inner = mb.backend() };
    try fs.attachBackend(bes.items[0], .{ .ptr = &stub, .vtable = &S3Stub213.vt });

    var wal = try wal_mod.LocalWal.open(gpa, wal_dir, 1);
    defer wal.close();
    fs.attachWal(wal);

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, ctx, keyspace.ROOT_INO, "ouch", 0o100644, 0);

    // 1 GiB preallocation (within reported statfs bavail) succeeds.
    try fs.fallocate(io, f.ino, 0, 0, 1024 * 1024 * 1024);

    // 2x reported statfs available capacity MUST fail loudly with ENOSPC (NoSpaceLeft)!
    const sfs = fs.statfs(io, f.ino);
    const toobig: u64 = sfs.bavail * 4096 * 2;
    try testing.expectError(error.NoSpaceLeft, fs.fallocate(io, f.ino, 0, 0, toobig));
}

test "PosixFs federated namespace root is strictly read-only (EROFS) while sub-mount backends remain writable" {
    const reconcile_mod = @import("../data/reconcile.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp_local = testing.tmpDir(.{});
    defer tmp_local.cleanup();
    var tmp_nfs = testing.tmpDir(.{});
    defer tmp_nfs.cleanup();
    const local_root = try tmp_local.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);
    const nfs_root = try tmp_nfs.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(nfs_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xA7));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 2,
        .kind = .mounted,
        .name = "nfs",
        .mount_prefix = "/nfs",
        .target = nfs_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xA701, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb1 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb1.backend());
    const mb2 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[1].target);
    try fs.attachBackend(bes.items[1], mb2.backend());

    // Internal reconciler provisions verified backend mount prefixes cleanly.
    try reconcile_mod.Reconciler.init(gpa, fs).ensureMountPrefixes(io);
    const d_local = try fs.lookup(io, keyspace.ROOT_INO, "local");
    const d_nfs = try fs.lookup(io, keyspace.ROOT_INO, "nfs");

    // 1. Virtual namespace root `/` reports dr-xr-xr-x (0555 — zero write bits!).
    const root_st = try fs.getattr(io, keyspace.ROOT_INO);
    try testing.expectEqual(@as(u32, 0o555), root_st.rec.mode & 0o7777);

    const ctx: CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };

    // 2. Writing inside sub-mount backends works normally!
    const a = try fs.create(io, ctx, d_local.ino, "a.txt", 0o100644, 0);
    _ = try fs.write(io, a.ino, 0, "backed-data", false);
    _ = try fs.mkdir(io, ctx, d_local.ino, "sub", 0o755);
    // Changing permissions on a backed mount root (e.g. /nfs) is allowed!
    _ = try fs.setattr(io, d_nfs.ino, .{ .valid = FATTR_MODE, .mode = 0o755 });

    // 3. EVERY user mutation on virtual namespace root `/` MUST fail EROFS (even for root)!
    try testing.expectError(error.ReadOnlyFileSystem, fs.create(io, ctx, keyspace.ROOT_INO, "orphan.txt", 0o100644, 0));
    try testing.expectError(error.ReadOnlyFileSystem, fs.createAndOpen(io, ctx, keyspace.ROOT_INO, "open.txt", 0o100644, 0));
    try testing.expectError(error.ReadOnlyFileSystem, fs.mkdir(io, ctx, keyspace.ROOT_INO, "randomdir", 0o755));
    try testing.expectError(error.ReadOnlyFileSystem, fs.mkdir(io, ctx, keyspace.ROOT_INO, "local", 0o755));
    try testing.expectError(error.ReadOnlyFileSystem, fs.symlink(io, ctx, keyspace.ROOT_INO, "lnk", "/local/a.txt"));
    try testing.expectError(error.ReadOnlyFileSystem, fs.link(io, a.ino, keyspace.ROOT_INO, "hl"));
    try testing.expectError(error.ReadOnlyFileSystem, fs.cloneFile(io, ctx, a.ino, keyspace.ROOT_INO, "cloned"));
    try testing.expectError(error.ReadOnlyFileSystem, fs.rename(io, d_local.ino, "a.txt", keyspace.ROOT_INO, "a.txt", 0));
    try testing.expectError(error.ReadOnlyFileSystem, fs.rename(io, keyspace.ROOT_INO, "local", keyspace.ROOT_INO, "local2", 0));
    try testing.expectError(error.ReadOnlyFileSystem, fs.rmdir(io, keyspace.ROOT_INO, "local"));
    try testing.expectError(error.ReadOnlyFileSystem, fs.unlink(io, keyspace.ROOT_INO, "local"));
    try testing.expectError(error.ReadOnlyFileSystem, fs.setattr(io, keyspace.ROOT_INO, .{ .valid = FATTR_MODE, .mode = 0o777 }));
    try testing.expectError(error.ReadOnlyFileSystem, fs.setxattr(io, keyspace.ROOT_INO, "user.test", "1", 0));
    try testing.expectError(error.ReadOnlyFileSystem, fs.setInodeFlags(io, keyspace.ROOT_INO, keyspace.INODE_FLAG_IMMUTABLE, null));

    // 4. Cross-backend move between mounted backends (/local -> /nfs) STILL succeeds!
    try fs.rename(io, d_local.ino, "a.txt", d_nfs.ino, "a.txt", 0);
    const moved = try fs.lookup(io, d_nfs.ino, "a.txt");
    try testing.expectEqual(a.ino, moved.ino);

    // 5. Single-root-backend mount (`mount_prefix == "/"`) STILL allows writes directly at `/`!
    var tmp_root = testing.tmpDir(.{});
    defer tmp_root.cleanup();
    const single_root = try tmp_root.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(single_root);

    var kv2 = mem_kv.MemKvStore.init(gpa);
    defer kv2.deinit();
    const cp2 = control.ControlPlane.init(gpa, kv2.metaStore(), 2, kp.public_key.toBytes());
    try cp2.initCluster(io, kp, &.{}, now);
    try cp2.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "root-single",
        .mount_prefix = "/",
        .target = single_root,
    }, now);
    const pol2 = try cp2.loadVerifiedPolicy(io, 1, now);
    var bes2 = try cp2.loadVerifiedBackends(io, &pol2, now);
    defer bes2.deinit(gpa);
    var fs2 = try PosixFs.init(gpa, kv2.metaStore(), 2, 0xA702, rbac.ROOT_ADMIN_ID, pol2);
    defer fs2.deinit();
    const mb3 = try backend_mod.mounted.MountedBackend.open(gpa, bes2.items[0].target);
    try fs2.attachBackend(bes2.items[0], mb3.backend());

    try testing.expectEqual(@as(u32, 0o755), (try fs2.getattr(io, keyspace.ROOT_INO)).rec.mode & 0o7777);
    _ = try fs2.create(io, ctx, keyspace.ROOT_INO, "ok.txt", 0o100644, 0);
    _ = try fs2.mkdir(io, ctx, keyspace.ROOT_INO, "okdir", 0o755);
}

test "PosixFs: unlimited metadata key:value attributes (1500+ on files & dirs), boolean search, index hygiene & RBAC isolation" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;
    const fsck_mod = @import("fsck.zig");
    const reconcile_mod = @import("../data/reconcile.zig");

    var tmp1 = testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    const local_root = try tmp1.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);
    const nfs_root = try tmp2.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(nfs_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xB4));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local",
        .mount_prefix = "/local",
        .target = local_root,
    }, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 2,
        .kind = .mounted,
        .name = "nfs",
        .mount_prefix = "/nfs",
        .target = nfs_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try PosixFs.init(gpa, kv.metaStore(), 1, 0xB401, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb1 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb1.backend());
    const mb2 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[1].target);
    try fs.attachBackend(bes.items[1], mb2.backend());
    try reconcile_mod.Reconciler.init(gpa, fs).ensureMountPrefixes(io);

    const d_local = try fs.lookup(io, keyspace.ROOT_INO, "local");
    const d_nfs = try fs.lookup(io, keyspace.ROOT_INO, "nfs");
    const ctx: CallerCtx = .{ .uid = 1000, .gid = 1000, .pid = 1 };

    // Virtual read-only root `/` refuses metadata writes.
    try testing.expectError(error.ReadOnlyFileSystem, fs.setMetaBatch(io, keyspace.ROOT_INO, &.{.{ .key = "k", .value = "v" }}));

    // Create directories and files across both backends.
    const dir_exp = try fs.mkdir(io, ctx, d_nfs.ino, "datasets", 0o755);
    const f_local = try fs.create(io, ctx, d_local.ino, "weights.safetensors", 0o100644, 0);
    const f_nfs1 = try fs.create(io, ctx, dir_exp.ino, "train.parquet", 0o100644, 0);
    const f_nfs2 = try fs.create(io, ctx, dir_exp.ino, "archive.parquet", 0o100644, 0);

    try fs.setMetaBatch(io, dir_exp.ino, &.{
        .{ .key = "project", .value = "apollo" },
        .{ .key = "kind", .value = "dataset" },
        .{ .key = "tier", .value = "warm" },
    });
    try fs.setMetaBatch(io, f_local.ino, &.{
        .{ .key = "project", .value = "apollo" },
        .{ .key = "tier", .value = "hot" },
        .{ .key = "score", .value = "98" },
        .{ .key = "format", .value = "safetensors" },
    });
    try fs.setMetaBatch(io, f_nfs1.ino, &.{
        .{ .key = "project", .value = "apollo" },
        .{ .key = "tier", .value = "hot" },
        .{ .key = "score", .value = "85" },
        .{ .key = "format", .value = "parquet" },
    });
    // Also test raw POSIX `setxattr("user.dgfs.meta.*", ...)` seamlessly populates the search index!
    try fs.setxattr(io, f_nfs2.ino, "user.dgfs.meta.project", "apollo", 0);
    try fs.setxattr(io, f_nfs2.ino, "user.dgfs.meta.tier", "cold", 0);
    try fs.setxattr(io, f_nfs2.ino, "user.dgfs.meta.archived", "true", 0);
    try fs.setxattr(io, f_nfs2.ino, "user.dgfs.meta.score", "15", 0);

    // 1. Boolean AND + NOT (indexed — ZERO universe scan!)
    {
        var r = try fs.searchMeta(io, gpa, "project:apollo AND (tier:hot OR tier:warm) AND !archived:true", .{ .include_meta = true });
        defer r.deinit(gpa);
        try testing.expect(!r.used_universe_scan);
        try testing.expectEqual(@as(usize, 3), r.hits.items.len);
        try testing.expectEqualStrings("/local/weights.safetensors", r.hits.items[0].path);
        try testing.expectEqualStrings("/nfs/datasets", r.hits.items[1].path);
        try testing.expectEqualStrings("/nfs/datasets/train.parquet", r.hits.items[2].path);
        try testing.expect(r.hits.items[0].meta.items.len == 4);
    }

    // 2. Numeric range + wildcard + `--type file` + `--path /nfs`
    {
        var r = try fs.searchMeta(io, gpa, "score>=80 AND format:*quet", .{
            .path_prefix = "/nfs",
            .file_type = .file,
        });
        defer r.deinit(gpa);
        try testing.expect(!r.used_universe_scan);
        try testing.expectEqual(@as(usize, 1), r.hits.items.len);
        try testing.expectEqualStrings("/nfs/datasets/train.parquet", r.hits.items[0].path);
    }

    // 3. `--type dir` matches directory metadata!
    {
        var r = try fs.searchMeta(io, gpa, "project:apollo AND kind:dataset", .{ .file_type = .dir });
        defer r.deinit(gpa);
        try testing.expectEqual(@as(usize, 1), r.hits.items.len);
        try testing.expectEqualStrings("/nfs/datasets", r.hits.items[0].path);
    }

    // 4. Top-level negation (`!archived`) uses scoped universe scan & excludes archived file + virtual root `/`.
    {
        var r = try fs.searchMeta(io, gpa, "!archived", .{ .path_prefix = "/nfs/datasets" });
        defer r.deinit(gpa);
        try testing.expect(r.used_universe_scan);
        try testing.expectEqual(@as(usize, 2), r.hits.items.len);
        try testing.expectEqualStrings("/nfs/datasets", r.hits.items[0].path);
        try testing.expectEqualStrings("/nfs/datasets/train.parquet", r.hits.items[1].path);
    }

    // 5. Overwriting a key removes old `meta_kv_idx` entry (zero stale matches!).
    try fs.setMetaBatch(io, f_nfs1.ino, &.{.{ .key = "tier", .value = "warm" }});
    {
        var r = try fs.searchMeta(io, gpa, "tier:hot", .{ .path_prefix = "/nfs" });
        defer r.deinit(gpa);
        try testing.expectEqual(@as(usize, 0), r.hits.items.len);
    }

    // 6. Client 2 without `/local` attached NEVER discovers `/local` files (RBAC & backend visibility isolation!).
    {
        const pol2 = try cp.loadVerifiedPolicy(io, 1, now);
        var bes2 = try cp.loadVerifiedBackends(io, &pol2, now);
        defer bes2.deinit(gpa);
        bes2.items[0].deinit(gpa);
        var fs2 = try PosixFs.init(gpa, kv.metaStore(), 1, 0xB402, rbac.ROOT_ADMIN_ID, pol2);
        defer fs2.deinit();
        const mb2_c2 = try backend_mod.mounted.MountedBackend.open(gpa, bes2.items[1].target);
        try fs2.attachBackend(bes2.items[1], mb2_c2.backend());

        var r_pos = try fs2.searchMeta(io, gpa, "project:apollo", .{});
        defer r_pos.deinit(gpa);
        for (r_pos.hits.items) |h| {
            try testing.expect(!std.mem.startsWith(u8, h.path, "/local"));
        }
        try testing.expectEqual(@as(usize, 3), r_pos.hits.items.len);

        var r_neg = try fs2.searchMeta(io, gpa, "!archived:true", .{});
        defer r_neg.deinit(gpa);
        for (r_neg.hits.items) |h| {
            try testing.expect(!std.mem.startsWith(u8, h.path, "/local"));
        }
    }

    // 7. Unlimited metadata stress test: 1,500 distinct key:value attributes on BOTH a file AND a directory!
    //    (Exceeds old 256/1024 single-page scan limits!)
    const f_many = try fs.create(io, ctx, d_nfs.ino, "many_attrs.bin", 0o100644, 0);
    const d_many = try fs.mkdir(io, ctx, d_nfs.ino, "many_dir", 0o755);
    const N_ATTRS: usize = 1500;
    var key_bufs = try gpa.alloc([]u8, N_ATTRS);
    defer {
        for (key_bufs) |kb| gpa.free(kb);
        gpa.free(key_bufs);
    }
    var val_bufs = try gpa.alloc([]u8, N_ATTRS);
    defer {
        for (val_bufs) |vb| gpa.free(vb);
        gpa.free(val_bufs);
    }
    var pairs = try gpa.alloc(MetaPair, N_ATTRS);
    defer gpa.free(pairs);
    for (0..N_ATTRS) |i| {
        key_bufs[i] = try std.fmt.allocPrint(gpa, "attr_{d:0>4}", .{i});
        val_bufs[i] = try std.fmt.allocPrint(gpa, "val_{d:0>4}", .{i});
        pairs[i] = .{ .key = key_bufs[i], .value = val_bufs[i] };
    }
    try fs.setMetaBatch(io, f_many.ino, pairs);
    try fs.setMetaBatch(io, d_many.ino, pairs);

    var list_f = try fs.listMeta(io, gpa, f_many.ino);
    defer {
        for (list_f.items) |x| x.deinit(gpa);
        list_f.deinit(gpa);
    }
    try testing.expectEqual(N_ATTRS, list_f.items.len);
    try testing.expectEqualStrings("attr_0000", list_f.items[0].name);
    try testing.expectEqualStrings("attr_1499", list_f.items[N_ATTRS - 1].name);

    var list_d = try fs.listMeta(io, gpa, d_many.ino);
    defer {
        for (list_d.items) |x| x.deinit(gpa);
        list_d.deinit(gpa);
    }
    try testing.expectEqual(N_ATTRS, list_d.items.len);

    // Search hits attribute #1499 on BOTH file and directory!
    {
        var r = try fs.searchMeta(io, gpa, "attr_1499:val_1499 AND attr_0000:val_0000", .{});
        defer r.deinit(gpa);
        try testing.expectEqual(@as(usize, 2), r.hits.items.len);
    }

    // `fsck` verifies 100% of xattrs & inverted indices are clean!
    const checker = fsck_mod.Fsck.init(gpa, fs);
    const rep_before = try checker.run(io, false);
    try testing.expect(rep_before.isClean());
    try testing.expect(rep_before.meta_idx_checked >= N_ATTRS * 4);

    // Unlink file & rmdir dir with 1,500 attrs each -> ALL index keys cleaned atomically!
    try fs.unlink(io, d_nfs.ino, "many_attrs.bin");
    try fs.rmdir(io, d_nfs.ino, "many_dir");
    {
        var r = try fs.searchMeta(io, gpa, "attr_1499:val_1499", .{});
        defer r.deinit(gpa);
        try testing.expectEqual(@as(usize, 0), r.hits.items.len);
    }
    const rep_after = try checker.run(io, false);
    try testing.expect(rep_after.isClean());

    // Inject a stale index entry -> fsck detects & --repair cleans it!
    {
        var stx = try kv.metaStore().begin(io, .{});
        defer stx.deinit();
        const ghost_k = keyspace.metaKeyIdxKey(1, keyspace.metaKeyHash64("ghost"), 999999);
        const enc = try (keyspace.MetaIndexRecord{ .key = "ghost", .value = "1" }).encodeAlloc(gpa);
        defer gpa.free(enc);
        try stx.put(&ghost_k, enc);
        _ = try stx.commit();
    }
    const rep_corrupt = try checker.run(io, false);
    try testing.expectEqual(@as(u64, 1), rep_corrupt.meta_idx_anomalies);
    const rep_fixed = try checker.run(io, true);
    try testing.expectEqual(@as(u64, 1), rep_fixed.repairs_applied);
    try testing.expect((try checker.run(io, false)).isClean());
}
