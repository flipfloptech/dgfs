//! Stock Linux >= 7.4 FUSE-over-io_uring Buffer-Pool Session (`src/fuse/session.zig`;
//! charter §1.2, §3, §4).
//!
//! Speaks Linux uapi 7.46 buffer-pool FUSE-over-io_uring ONLY (zero classic
//! `/dev/fuse` polling fallback):
//!   1. Enables `/sys/module/fuse/parameters/enable_uring = Y` BEFORE `mount(2)`.
//!   2. Opens `/dev/fuse` and mounts `fuse.dgfs` on `mountpoint`.
//!   3. Performs `FUSE_INIT`, refusing loud if `FUSE_HAS_IO_URING_BUFPOOL` (bit 43)
//!      is absent, then negotiates exact `max_write` / `max_pages` / `payload_sz`.
//!   4. Spawns `nqueues = possible_cpus` queue worker threads (`gfs-fuse-ur<qid>`),
//!      each owning an SQE128/CQE32 `Ring128`, registering fixed file 0 (`fuse_fd`)
//!      and fixed buffer pool 0, issuing `ADD_QUEUE` + `ADD_BUFPOOL` + `depth`
//!      `REGISTER` commands, and serving replies via `COMMIT_AND_FETCH` directly
//!      over `fs.PosixFs`.
//!   5. Runs a dedicated sideband thread (`gfs-fuse-sb`) on `/dev/fuse` for
//!      `FORGET` / `BATCH_FORGET` / `INTERRUPT` / `DESTROY` and kernel notifies.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const abi = @import("abi.zig");
const uring128 = @import("../io/uring128.zig");
const derive = @import("../core/derive.zig");
const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const harden = @import("../core/harden.zig");
const log = @import("../core/log.zig");
const thread_name = @import("../core/thread_name.zig");
const keyspace = @import("../meta/keyspace.zig");
const posix_fs = @import("../fs/posix.zig");
const coherence_mod = @import("../coherence/coherence.zig");

comptime {
    if (builtin.os.tag != .linux) @compileError("fuse/session is Linux only (charter §1.2)");
}

pub const stats = struct {
    pub var fuse_requests: counters.ShardedCounter = .{};
    pub var fuse_errors: counters.ShardedCounter = .{};
    pub var fuse_uring_commits: counters.ShardedCounter = .{};
    pub var fuse_sideband_events: counters.ShardedCounter = .{};
    pub var fuse_notify_invals: counters.ShardedCounter = .{};
};

pub const ENABLE_URING_PATH = "/sys/module/fuse/parameters/enable_uring";
pub const DEV_FUSE_PATH = "/dev/fuse";
pub const POOL_INDEX: u16 = 0;
pub const DEFAULT_DEPTH: u32 = 128;
pub const DEFAULT_POOL_SLOTS: u32 = 8;
pub const MAX_WRITE_BYTES: u32 = 1024 * 1024; // 1 MiB (256 * 4 KiB pages)
pub const MAX_PAGES: u16 = 256;
pub const PAYLOAD_SZ: u32 = MAX_WRITE_BYTES;
pub const HEADER_STRIDE: usize = @sizeOf(abi.fuse_uring_req_header);
const FIXED_FUSE_FD: u32 = 0;
const FIXED_WAKE_FD: u32 = 1;
const WAKE_USER_DATA: u64 = 0xFFFF_0003;

const RegIov = extern struct { base: ?[*]u8, len: usize };

comptime {
    std.debug.assert(HEADER_STRIDE == 288);
    std.debug.assert(@sizeOf(RegIov) == @sizeOf(std.posix.iovec));
}

pub const VIRTUAL_CONFIG_INO: u64 = 0xFFFF_FFFF_FFFF_FF01;
pub const VIRTUAL_CONFIG_NAME = ".config";
const FOPEN_DIRECT_IO: u32 = 1 << 0;

pub const MountConfig = struct {
    mountpoint: []const u8,
    fsname: []const u8 = "dgfs",
    read_only: bool = false,
    no_dev: bool = false,
    no_suid: bool = false,
    atime_mode: posix_fs.AtimeMode = .relatime,
    no_dir_atime: bool = false,
    allow_other: bool = true,
    depth: u32 = DEFAULT_DEPTH,
    coherence: ?*coherence_mod.CoherenceNode = null,
    /// Public non-secret cluster JSON exposed read-only at `<mountpoint>/.config`
    /// (hidden from `readdir("/")` so POSIX tests see a clean root directory).
    config_json: []const u8 = "",
};

pub const FhLockEntry = struct {
    kind: coherence_mod.locks.LockKind,
    owner_id: u64,
};

/// Client-local tracker mapping unique per-open file handles (`fh`) to lock owners
/// acquired through that `struct file *`.
///
/// Linux `fuse_file_release` sets `FUSE_RELEASE_FLOCK_UNLOCK` + `lock_owner` ONLY for
/// BSD `flock(2)` (`ff->flock == true`), NEVER for OFD locks (`F_OFD_SETLK/SETLKW`):
/// for OFD locks, `FUSE_RELEASE` arrives with `release_flags = 0, lock_owner = 0` and
/// ONLY `rel.fh` identifies the closing `struct file *`! Tracking active lock owners
/// per `fh` (with a zero-mutex `active == 0` fast path) ensures OFD locks are always
/// released on final `FUSE_RELEASE(fh)` without interfering with POSIX `files_struct`
/// locks already cleared by `FUSE_FLUSH`.
pub const FhLockTracker = struct {
    gpa: Allocator,
    mu: Io.Mutex = .init,
    next_fh: std.atomic.Value(u64) = .init(1),
    active: std.atomic.Value(u64) = .init(0),
    release_gen: std.atomic.Value(u64) = .init(0),
    by_fh: std.AutoHashMapUnmanaged(u64, std.ArrayList(FhLockEntry)) = .empty,
    /// Inodes that just saw `FUSE_FLUSH` on an `fh` still holding an OFD lock;
    /// lets an immediate cross-lane `FUSE_GETLK`/`FUSE_SETLK` linearize against
    /// Linux's asynchronous `fuse_file_put` `FUSE_RELEASE` without racing!
    recent_flush_ns: std.AutoHashMapUnmanaged(u64, u64) = .empty,

    const OFD_RELEASE_GRACE_NS: u64 = 10 * std.time.ns_per_ms;

    pub fn init(gpa: Allocator) FhLockTracker {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *FhLockTracker) void {
        var it = self.by_fh.valueIterator();
        while (it.next()) |list| list.deinit(self.gpa);
        self.by_fh.deinit(self.gpa);
        self.recent_flush_ns.deinit(self.gpa);
    }

    pub fn allocFh(self: *FhLockTracker) u64 {
        var fh = self.next_fh.fetchAdd(1, .monotonic);
        if (fh == 0 or fh == VIRTUAL_CONFIG_INO) {
            fh = self.next_fh.fetchAdd(1, .monotonic);
        }
        return fh;
    }

    pub fn record(self: *FhLockTracker, io: Io, fh: u64, kind: coherence_mod.locks.LockKind, owner_id: u64) void {
        if (fh == 0 or owner_id == 0) return;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const gop = self.by_fh.getOrPut(self.gpa, fh) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        for (gop.value_ptr.items) |e| {
            if (e.kind == kind and e.owner_id == owner_id) return;
        }
        gop.value_ptr.append(self.gpa, .{ .kind = kind, .owner_id = owner_id }) catch return;
        _ = self.active.fetchAdd(1, .acq_rel);
    }

    pub fn forgetOnFlush(self: *FhLockTracker, io: Io, ino: u64, fh: u64, kind: coherence_mod.locks.LockKind, owner_id: u64) void {
        if (fh == 0 or self.active.load(.acquire) == 0) return;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const list = self.by_fh.getPtr(fh) orelse return;
        var i: usize = 0;
        while (i < list.items.len) {
            if (list.items[i].kind == kind and list.items[i].owner_id == owner_id) {
                _ = list.swapRemove(i);
                _ = self.active.fetchSub(1, .acq_rel);
            } else {
                i += 1;
            }
        }
        if (list.items.len == 0) {
            list.deinit(self.gpa);
            _ = self.by_fh.remove(fh);
        } else {
            // Remaining lock on closing `fh` is an OFD/flock lock; kernel may follow
            // synchronously-returned `close()` with an async `FUSE_RELEASE(fh)`!
            self.recent_flush_ns.put(self.gpa, ino, clock.monotonicNs()) catch {};
        }
    }

    pub fn takeForRelease(self: *FhLockTracker, io: Io, fh: u64) ?std.ArrayList(FhLockEntry) {
        if (fh == 0 or self.active.load(.acquire) == 0) return null;
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const kv = self.by_fh.fetchRemove(fh) orelse return null;
        if (kv.value.items.len > 0) {
            _ = self.active.fetchSub(kv.value.items.len, .acq_rel);
        }
        return kv.value;
    }

    pub fn notifyReleaseDone(self: *FhLockTracker, io: Io, ino: u64) void {
        self.mu.lockUncancelable(io);
        _ = self.recent_flush_ns.remove(ino);
        self.mu.unlock(io);
        _ = self.release_gen.fetchAdd(1, .release); // paired with acquire in waitPendingOfdRelease
    }

    pub fn waitPendingOfdRelease(self: *FhLockTracker, io: Io, ino: u64) bool {
        if (self.active.load(.acquire) == 0) return false;
        self.mu.lockUncancelable(io);
        const flush_ns = self.recent_flush_ns.get(ino) orelse {
            self.mu.unlock(io);
            return false;
        };
        if (clock.monotonicNs() -| flush_ns >= OFD_RELEASE_GRACE_NS) {
            _ = self.recent_flush_ns.remove(ino);
            self.mu.unlock(io);
            return false;
        }
        const start_gen = self.release_gen.load(.acquire); // paired with release in notifyReleaseDone
        self.mu.unlock(io);

        while (clock.monotonicNs() -| flush_ns < OFD_RELEASE_GRACE_NS) {
            if (self.release_gen.load(.acquire) != start_gen or self.active.load(.acquire) == 0) return true;
            io.sleep(Io.Duration.fromMicroseconds(200), .awake) catch {};
        }
        return true;
    }
};

pub const DispatchExtra = struct {
    coherence: ?*coherence_mod.CoherenceNode = null,
    local_locks: ?*coherence_mod.LockManager = null,
    fh_locks: ?*FhLockTracker = null,
    config_json: []const u8 = "",
    fuse_fd: linux.fd_t = -1,
};

fn invalInodeAttr(fuse_fd: linux.fd_t, ino: u64) void {
    if (fuse_fd < 0) return;
    const hdr = abi.encode(abi.fuse_out_header{
        .len = @sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_notify_inval_inode_out),
        .@"error" = @intCast(@backingInt(abi.NotifyCode.inval_inode)),
        .unique = 0,
    });
    const body = abi.encode(abi.fuse_notify_inval_inode_out{
        .ino = ino,
        .off = -1,
        .len = 0,
    });
    var frame: [@sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_notify_inval_inode_out)]u8 = undefined;
    @memcpy(frame[0..hdr.len], &hdr);
    @memcpy(frame[hdr.len..], &body);
    _ = linux.write(fuse_fd, &frame, frame.len);
    stats.fuse_notify_invals.inc();
}

fn virtualConfigAttr(len: usize) abi.fuse_attr {
    return .{
        .ino = VIRTUAL_CONFIG_INO,
        .size = len,
        .blocks = (len + 511) / 512,
        .atime = 0,
        .mtime = 0,
        .ctime = 0,
        .atimensec = 0,
        .mtimensec = 0,
        .ctimensec = 0,
        .mode = linux.S.IFREG | 0o444,
        .nlink = 1,
        .uid = 0,
        .gid = 0,
        .rdev = 0,
        .blksize = 4096,
        .flags = 0,
    };
}

fn cmdBytes(req: abi.fuse_uring_cmd_req) [uring128.cmd_len]u8 {
    var cmd: [uring128.cmd_len]u8 = @splat(0);
    cmd[0..@sizeOf(abi.fuse_uring_cmd_req)].* = abi.encode(req);
    return cmd;
}

fn enableKernelFuseUring() void {
    const fd_rc = linux.openat(linux.AT.FDCWD, ENABLE_URING_PATH, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var cur: [8]u8 = @splat(0);
    const n = linux.read(fd, &cur, cur.len);
    if (linux.errno(n) == .SUCCESS and n > 0 and cur[0] == 'Y') return;
    const yes = "Y";
    _ = linux.write(fd, yes.ptr, yes.len);
}

pub fn fuseAttrFromInode(ino: u64, rec: keyspace.InodeRecord) abi.fuse_attr {
    const at = splitNs(rec.atime_ns);
    const mt = splitNs(rec.mtime_ns);
    const ct = splitNs(rec.ctime_ns);
    return .{
        .ino = ino,
        .size = rec.size,
        .blocks = (rec.alloc_bytes + 511) / 512,
        .atime = at.sec,
        .mtime = mt.sec,
        .ctime = ct.sec,
        .atimensec = at.nsec,
        .mtimensec = mt.nsec,
        .ctimensec = ct.nsec,
        .mode = rec.mode,
        .nlink = rec.nlink,
        .uid = rec.uid,
        .gid = rec.gid,
        .rdev = rec.rdev,
        .blksize = 4096,
        .flags = 0,
    };
}

pub fn fuseStatxFromInode(ino: u64, rec: keyspace.InodeRecord) abi.fuse_statx {
    const STATX_BASIC_STATS: u32 = 0x0000_07ff;
    const STATX_BTIME: u32 = 0x0000_0800;
    const STATX_ATTR_IMMUTABLE: u64 = 0x0000_0010;
    const STATX_ATTR_APPEND: u64 = 0x0000_0020;

    const at = splitNs(rec.atime_ns);
    const bt = splitNs(rec.btime_ns);
    const ct = splitNs(rec.ctime_ns);
    const mt = splitNs(rec.mtime_ns);

    var attrs: u64 = 0;
    if ((rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) attrs |= STATX_ATTR_IMMUTABLE;
    if ((rec.flags & keyspace.INODE_FLAG_APPEND) != 0) attrs |= STATX_ATTR_APPEND;

    return .{
        .mask = STATX_BASIC_STATS | STATX_BTIME,
        .blksize = 4096,
        .attributes = attrs,
        .nlink = rec.nlink,
        .uid = rec.uid,
        .gid = rec.gid,
        .mode = @truncate(rec.mode),
        .ino = ino,
        .size = rec.size,
        .blocks = (rec.alloc_bytes + 511) / 512,
        .attributes_mask = STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND,
        .atime = .{ .tv_sec = @bitCast(at.sec), .tv_nsec = at.nsec },
        .btime = .{ .tv_sec = @bitCast(bt.sec), .tv_nsec = bt.nsec },
        .ctime = .{ .tv_sec = @bitCast(ct.sec), .tv_nsec = ct.nsec },
        .mtime = .{ .tv_sec = @bitCast(mt.sec), .tv_nsec = mt.nsec },
        .rdev_major = (rec.rdev >> 8) & 0xfff,
        .rdev_minor = (rec.rdev & 0xff) | ((rec.rdev >> 12) & 0xfff00),
    };
}

pub fn fuseEntryFromStat(st: posix_fs.StatResult) abi.fuse_entry_out {
    return .{
        .nodeid = st.ino,
        .generation = st.rec.generation,
        .entry_valid = 1,
        .attr_valid = 1,
        .entry_valid_nsec = 0,
        .attr_valid_nsec = 0,
        .attr = fuseAttrFromInode(st.ino, st.rec),
    };
}

const MAX_I64_SEC: i64 = @divFloor(std.math.maxInt(i64), std.time.ns_per_s) - 1;
const MIN_I64_SEC: i64 = @divTrunc(std.math.minInt(i64), std.time.ns_per_s) + 1;

fn splitNs(ns: i64) struct { sec: u64, nsec: u32 } {
    const sec: i64 = @divFloor(ns, std.time.ns_per_s);
    const rem: i64 = @mod(ns, std.time.ns_per_s);
    return .{ .sec = @bitCast(sec), .nsec = @intCast(rem) };
}

fn joinNs(sec: u64, nsec: u32) i64 {
    const raw_sec: i64 = @bitCast(sec);
    const clamped_sec = std.math.clamp(raw_sec, MIN_I64_SEC, MAX_I64_SEC);
    const clamped_nsec: i64 = @min(nsec, std.time.ns_per_s - 1);
    return clamped_sec * std.time.ns_per_s + clamped_nsec;
}

fn extractCString(bytes: []const u8) ?struct { s: []const u8, rest: []const u8 } {
    const nul = std.mem.indexOfScalar(u8, bytes, 0) orelse return null;
    return .{ .s = bytes[0..nul], .rest = bytes[nul + 1 ..] };
}

pub const DispatchResult = struct {
    header: abi.fuse_out_header,
    payload_len: u32,
    no_reply: bool = false,
};

/// Pure FUSE opcode dispatcher backed by `PosixFs`.
/// Writes `out_struct || body` directly into `reply_payload` (in-place zero-copy
/// into the ring buffer pool!) and returns the `fuse_out_header` + payload byte count.
pub fn dispatchOp(
    fs: *posix_fs.PosixFs,
    io: Io,
    gpa: Allocator,
    in_hdr: abi.fuse_in_header,
    op_in: []const u8,
    req_payload: []const u8,
    reply_payload: []u8,
) DispatchResult {
    return dispatchOpWith(fs, .{}, io, gpa, in_hdr, op_in, req_payload, reply_payload);
}

pub fn dispatchOpWith(
    fs: *posix_fs.PosixFs,
    extra: DispatchExtra,
    io: Io,
    gpa: Allocator,
    in_hdr: abi.fuse_in_header,
    op_in: []const u8,
    req_payload: []const u8,
    reply_payload: []u8,
) DispatchResult {
    stats.fuse_requests.inc();
    const op = in_hdr.op();
    switch (op) {
        .interrupt => {
            if (abi.decodePrefix(abi.fuse_interrupt_in, op_in)) |intr| {
                if (extra.coherence) |c| {
                    _ = c.cancelLockWaiter(io, intr.unique);
                } else if (extra.local_locks) |lm| {
                    _ = lm.cancelWaiter(io, intr.unique);
                }
            }
            return .{
                .header = .{ .len = @sizeOf(abi.fuse_out_header), .@"error" = 0, .unique = in_hdr.unique },
                .payload_len = 0,
                .no_reply = true,
            };
        },
        .forget, .batch_forget, .notify_reply => {
            return .{
                .header = .{ .len = @sizeOf(abi.fuse_out_header), .@"error" = 0, .unique = in_hdr.unique },
                .payload_len = 0,
                .no_reply = true,
            };
        },
        .destroy => {
            return .{
                .header = .{ .len = @sizeOf(abi.fuse_out_header), .@"error" = 0, .unique = in_hdr.unique },
                .payload_len = 0,
            };
        },
        else => {},
    }

    var attempt: u32 = 0;
    while (true) : (attempt += 1) {
        if (dispatchOpInner(fs, extra, io, gpa, in_hdr, op_in, req_payload, reply_payload)) |plen| {
            return .{
                .header = .{
                    .len = @intCast(@sizeOf(abi.fuse_out_header) + plen),
                    .@"error" = 0,
                    .unique = in_hdr.unique,
                },
                .payload_len = plen,
            };
        } else |err| {
            // Transparently retry internal TiKV MVCC write conflicts and transient
            // region-split / leader-election / lock-resolution retries (never surface as EAGAIN to POSIX!).
            const is_transient = (err == error.WriteConflict or
                err == error.KeyIsLocked or
                err == error.RegionEpochMismatch or
                err == error.NotLeader or
                err == error.ServerIsBusy or
                err == error.BackendTemporarilyUnavailable or
                err == error.ConnectionLost);
            if (is_transient and attempt < 16) {
                const ms: i64 = @min(250, 2 + @as(i64, attempt) * 10);
                io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
                continue;
            }
            stats.fuse_errors.inc();
            const errno_val: i32 = -@as(i32, @intCast(@backingInt(errors.toErrno(err))));
            return .{
                .header = .{
                    .len = @sizeOf(abi.fuse_out_header),
                    .@"error" = errno_val,
                    .unique = in_hdr.unique,
                },
                .payload_len = 0,
            };
        }
    }
}

fn dispatchOpInner(
    fs: *posix_fs.PosixFs,
    extra: DispatchExtra,
    io: Io,
    gpa: Allocator,
    in_hdr: abi.fuse_in_header,
    op_in: []const u8,
    req_payload: []const u8,
    reply_payload: []u8,
) errors.Error!u32 {
    const op = in_hdr.op();
    const caller: posix_fs.CallerCtx = .{ .uid = in_hdr.uid, .gid = in_hdr.gid, .pid = in_hdr.pid };

    return switch (op) {
        .lookup => blk: {
            const name_pair = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (in_hdr.nodeid == keyspace.ROOT_INO and extra.config_json.len > 0 and std.mem.eql(u8, name_pair.s, VIRTUAL_CONFIG_NAME)) {
                const entry: abi.fuse_entry_out = .{
                    .nodeid = VIRTUAL_CONFIG_INO,
                    .generation = 1,
                    .entry_valid = 60,
                    .attr_valid = 60,
                    .entry_valid_nsec = 0,
                    .attr_valid_nsec = 0,
                    .attr = virtualConfigAttr(extra.config_json.len),
                };
                break :blk writeReplyStruct(reply_payload, entry);
            }
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .ms, .whole_file);
            const st = try fs.lookup(io, in_hdr.nodeid, name_pair.s);
            if (extra.coherence) |c| try c.acquireToken(io, st.ino, .ms, .whole_file);
            const entry = fuseEntryFromStat(st);
            break :blk writeReplyStruct(reply_payload, entry);
        },
        .getattr => blk: {
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO and extra.config_json.len > 0) {
                const out: abi.fuse_attr_out = .{
                    .attr_valid = 60,
                    .attr_valid_nsec = 0,
                    .dummy = 0,
                    .attr = virtualConfigAttr(extra.config_json.len),
                };
                break :blk writeReplyStruct(reply_payload, out);
            }
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .ms, .whole_file);
            const st = try fs.getattr(io, in_hdr.nodeid);
            const out: abi.fuse_attr_out = .{
                .attr_valid = 1,
                .attr_valid_nsec = 0,
                .dummy = 0,
                .attr = fuseAttrFromInode(st.ino, st.rec),
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .statx => blk: {
            _ = abi.decodePrefix(abi.fuse_statx_in, op_in) orelse break :blk error.InvalidArgument;
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO and extra.config_json.len > 0) {
                const va = virtualConfigAttr(extra.config_json.len);
                const out: abi.fuse_statx_out = .{
                    .attr_valid = 60,
                    .attr_valid_nsec = 0,
                    .stat = .{
                        .mask = 0x0000_07ff,
                        .blksize = va.blksize,
                        .attributes = 0,
                        .nlink = va.nlink,
                        .uid = va.uid,
                        .gid = va.gid,
                        .mode = @truncate(va.mode),
                        .ino = va.ino,
                        .size = va.size,
                        .blocks = va.blocks,
                        .attributes_mask = 0,
                        .atime = .{ .tv_sec = @bitCast(va.atime), .tv_nsec = va.atimensec },
                        .btime = .{ .tv_sec = 0, .tv_nsec = 0 },
                        .ctime = .{ .tv_sec = @bitCast(va.ctime), .tv_nsec = va.ctimensec },
                        .mtime = .{ .tv_sec = @bitCast(va.mtime), .tv_nsec = va.mtimensec },
                        .rdev_major = 0,
                        .rdev_minor = 0,
                    },
                };
                break :blk writeReplyStruct(reply_payload, out);
            }
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .ms, .whole_file);
            const st = try fs.getattr(io, in_hdr.nodeid);
            const out: abi.fuse_statx_out = .{
                .attr_valid = 1,
                .attr_valid_nsec = 0,
                .stat = fuseStatxFromInode(st.ino, st.rec),
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .setattr => blk: {
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO) break :blk error.ReadOnlyFileSystem;
            const sa = abi.decodePrefix(abi.fuse_setattr_in, op_in) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.setattr(io, in_hdr.nodeid, .{
                .valid = sa.valid,
                .mode = sa.mode,
                .uid = sa.uid,
                .gid = sa.gid,
                .size = sa.size,
                .atime_ns = joinNs(sa.atime, sa.atimensec),
                .mtime_ns = joinNs(sa.mtime, sa.mtimensec),
                .ctime_ns = joinNs(sa.ctime, sa.ctimensec),
                .caller_gid = if (in_hdr.uid != 0) in_hdr.gid else null,
            });
            const out: abi.fuse_attr_out = .{
                .attr_valid = 1,
                .attr_valid_nsec = 0,
                .dummy = 0,
                .attr = fuseAttrFromInode(st.ino, st.rec),
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .mkdir => blk: {
            const mk = abi.decodePrefix(abi.fuse_mkdir_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.mkdirWithUmask(io, caller, in_hdr.nodeid, np.s, mk.mode, mk.umask);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .mknod => blk: {
            const mn = abi.decodePrefix(abi.fuse_mknod_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.createWithUmask(io, caller, in_hdr.nodeid, np.s, mn.mode, mn.umask, mn.rdev);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .create => blk: {
            const cr = abi.decodePrefix(abi.fuse_create_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.createAndOpenWithUmask(io, caller, in_hdr.nodeid, np.s, cr.mode, cr.umask, 0);
            const entry = fuseEntryFromStat(st);
            const fh = if (extra.fh_locks) |ft| ft.allocFh() else st.ino;
            const open_out: abi.fuse_open_out = .{ .fh = fh, .open_flags = 0, .backing_id = 0 };
            const ebytes = abi.encode(entry);
            const obytes = abi.encode(open_out);
            const total = ebytes.len + obytes.len;
            if (total > reply_payload.len) break :blk error.BufferTooSmall;
            @memcpy(reply_payload[0..ebytes.len], &ebytes);
            @memcpy(reply_payload[ebytes.len..total], &obytes);
            break :blk @intCast(total);
        },
        .unlink => blk: {
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (in_hdr.nodeid == keyspace.ROOT_INO and extra.config_json.len > 0 and std.mem.eql(u8, np.s, VIRTUAL_CONFIG_NAME)) {
                break :blk error.ReadOnlyFileSystem;
            }
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            try fs.unlink(io, in_hdr.nodeid, np.s);
            break :blk 0;
        },
        .rmdir => blk: {
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            try fs.rmdir(io, in_hdr.nodeid, np.s);
            break :blk 0;
        },
        .symlink => blk: {
            const p1 = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            const p2 = extractCString(p1.rest) orelse break :blk error.InvalidArgument;
            const st = try fs.symlink(io, caller, in_hdr.nodeid, p1.s, p2.s);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .readlink => blk: {
            const target = try fs.readlink(io, gpa, in_hdr.nodeid);
            defer gpa.free(target);
            if (target.len > reply_payload.len) break :blk error.BufferTooSmall;
            @memcpy(reply_payload[0..target.len], target);
            break :blk @intCast(target.len);
        },
        .link => blk: {
            const lk = abi.decodePrefix(abi.fuse_link_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            const st = try fs.link(io, lk.oldnodeid, in_hdr.nodeid, np.s);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .rename => blk: {
            const rn = abi.decodePrefix(abi.fuse_rename_in, op_in) orelse break :blk error.InvalidArgument;
            const p1 = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            const p2 = extractCString(p1.rest) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| {
                try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
                if (rn.newdir != in_hdr.nodeid) try c.acquireToken(io, rn.newdir, .mx, .whole_file);
            }
            try fs.rename(io, in_hdr.nodeid, p1.s, rn.newdir, p2.s, 0);
            break :blk 0;
        },
        .rename2 => blk: {
            const rn = abi.decodePrefix(abi.fuse_rename2_in, op_in) orelse break :blk error.InvalidArgument;
            const p1 = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            const p2 = extractCString(p1.rest) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| {
                try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
                if (rn.newdir != in_hdr.nodeid) try c.acquireToken(io, rn.newdir, .mx, .whole_file);
            }
            try fs.rename(io, in_hdr.nodeid, p1.s, rn.newdir, p2.s, rn.flags);
            break :blk 0;
        },
        .open => blk: {
            const oi = abi.decodePrefix(abi.fuse_open_in, op_in) orelse break :blk error.InvalidArgument;
            const acc = oi.flags & 3;
            const o_trunc_bit: u32 = @bitCast(linux.O{ .TRUNC = true });
            const o_append_bit: u32 = @bitCast(linux.O{ .APPEND = true });
            const is_trunc = (oi.flags & o_trunc_bit) != 0;
            const is_append = (oi.flags & o_append_bit) != 0;
            const is_write = (acc == 1 or acc == 2 or is_trunc);
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO and extra.config_json.len > 0) {
                if (is_write) break :blk error.ReadOnlyFileSystem;
                const open_out: abi.fuse_open_out = .{ .fh = VIRTUAL_CONFIG_INO, .open_flags = FOPEN_DIRECT_IO, .backing_id = 0 };
                break :blk writeReplyStruct(reply_payload, open_out);
            }
            try fs.openWithFlags(io, in_hdr.nodeid, is_write, is_append, is_trunc);
            if (is_trunc) {
                // FUSE_ATOMIC_O_TRUNC: truncate to 0 atomically inside FUSE_OPEN!
                if (extra.coherence) |c| {
                    try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
                    try c.acquireToken(io, in_hdr.nodeid, .dw, .whole_file);
                }
                const kill_priv = (oi.open_flags & abi.FUSE_OPEN_KILL_SUIDGID) != 0;
                const valid = posix_fs.FATTR_SIZE | (if (kill_priv) posix_fs.FATTR_KILL_SUIDGID else 0);
                _ = try fs.setattr(io, in_hdr.nodeid, .{ .valid = valid, .size = 0, .caller_gid = if (in_hdr.uid != 0) in_hdr.gid else null });
                if (kill_priv) invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
            }
            const fh = if (extra.fh_locks) |ft| ft.allocFh() else in_hdr.nodeid;
            const open_out: abi.fuse_open_out = .{ .fh = fh, .open_flags = 0, .backing_id = 0 };
            break :blk writeReplyStruct(reply_payload, open_out);
        },
        .opendir => blk: {
            try fs.openDir(io, in_hdr.nodeid);
            const open_out: abi.fuse_open_out = .{ .fh = in_hdr.nodeid, .open_flags = 0, .backing_id = 0 };
            break :blk writeReplyStruct(reply_payload, open_out);
        },
        .read => blk: {
            const rd = abi.decodePrefix(abi.fuse_read_in, op_in) orelse break :blk error.InvalidArgument;
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO and extra.config_json.len > 0) {
                if (rd.offset >= extra.config_json.len) break :blk 0;
                const off: usize = @intCast(rd.offset);
                const avail = extra.config_json.len - off;
                const n = @min(@min(@as(usize, rd.size), reply_payload.len), avail);
                @memcpy(reply_payload[0..n], extra.config_json[off..][0..n]);
                break :blk @intCast(n);
            }
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .dr, .{ .start = rd.offset, .end = rd.offset +| rd.size });
            const want: usize = @min(@as(usize, rd.size), reply_payload.len);
            const n = try fs.read(io, in_hdr.nodeid, rd.offset, reply_payload[0..want]);
            break :blk @intCast(n);
        },
        .write => blk: {
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO) break :blk error.ReadOnlyFileSystem;
            const wr = abi.decodePrefix(abi.fuse_write_in, op_in) orelse break :blk error.InvalidArgument;
            if (wr.size > req_payload.len) break :blk error.InvalidArgument;
            if (extra.coherence) |c| {
                try c.acquireToken(io, in_hdr.nodeid, .dw, .{ .start = wr.offset, .end = wr.offset +| wr.size });
                try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            }
            const kill_priv = (wr.write_flags & abi.FUSE_WRITE_KILL_SUIDGID) != 0;
            const n = try fs.writeWithCaller(io, in_hdr.nodeid, wr.offset, req_payload[0..wr.size], kill_priv, if (in_hdr.uid != 0) in_hdr.gid else null);
            if (kill_priv) invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
            const out: abi.fuse_write_out = .{ .size = @intCast(n), .padding = 0 };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .flush => blk: {
            if (in_hdr.nodeid != VIRTUAL_CONFIG_INO) {
                try fs.flushOpenMeta(io, in_hdr.nodeid);
            }
            if (abi.decodePrefix(abi.fuse_flush_in, op_in)) |fl| {
                if (extra.coherence) |c| {
                    c.unlockOwner(io, in_hdr.nodeid, .posix, fl.lock_owner);
                } else if (extra.local_locks) |lm| {
                    lm.unlockOwner(io, in_hdr.nodeid, .posix, .{ .member_id = 0, .owner_id = fl.lock_owner });
                }
                if (extra.fh_locks) |ft| ft.forgetOnFlush(io, in_hdr.nodeid, fl.fh, .posix, fl.lock_owner);
            }
            break :blk 0;
        },
        .getlk => blk: {
            const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse break :blk error.InvalidArgument;
            const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
            var res = if (extra.coherence) |c|
                try c.getLock(io, in_hdr.nodeid, req)
            else if (extra.local_locks) |lm|
                lm.getLock(io, in_hdr.nodeid, req)
            else
                break :blk error.NotImplemented;
            if (res.lock_type != coherence_mod.locks.F_UNLCK) {
                if (extra.fh_locks) |ft| {
                    if (ft.waitPendingOfdRelease(io, in_hdr.nodeid)) {
                        res = if (extra.coherence) |c|
                            try c.getLock(io, in_hdr.nodeid, req)
                        else
                            extra.local_locks.?.getLock(io, in_hdr.nodeid, req);
                    }
                }
            }
            const out: abi.fuse_lk_out = .{
                .lk = .{ .start = res.start, .end = res.end, .type = res.lock_type, .pid = res.pid },
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .setlk => blk: {
            const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse break :blk error.InvalidArgument;
            const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
            const set_res = if (extra.coherence) |c|
                c.setLock(io, in_hdr.nodeid, req)
            else if (extra.local_locks) |lm|
                lm.setLock(io, in_hdr.nodeid, req)
            else
                break :blk error.NotImplemented;
            if (set_res) |_| {} else |err| {
                if (err == error.WouldBlock and extra.fh_locks != null and extra.fh_locks.?.waitPendingOfdRelease(io, in_hdr.nodeid)) {
                    if (extra.coherence) |c| {
                        try c.setLock(io, in_hdr.nodeid, req);
                    } else {
                        try extra.local_locks.?.setLock(io, in_hdr.nodeid, req);
                    }
                } else {
                    break :blk err;
                }
            }
            if (req.lock_type != coherence_mod.locks.F_UNLCK) {
                if (extra.fh_locks) |ft| ft.record(io, lk.fh, req.kind, req.owner.owner_id);
            }
            break :blk 0;
        },
        .setlkw => blk: {
            const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse break :blk error.InvalidArgument;
            const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
            if (extra.coherence) |c| {
                try c.setLockWait(io, in_hdr.nodeid, req, in_hdr.unique);
            } else if (extra.local_locks) |lm| {
                try lm.setLockWait(io, in_hdr.nodeid, req, in_hdr.unique);
            } else {
                break :blk error.NotImplemented;
            }
            if (req.lock_type != coherence_mod.locks.F_UNLCK) {
                if (extra.fh_locks) |ft| ft.record(io, lk.fh, req.kind, req.owner.owner_id);
            }
            break :blk 0;
        },
        .releasedir => blk: {
            if (in_hdr.nodeid != VIRTUAL_CONFIG_INO) {
                try fs.release(io, in_hdr.nodeid);
            }
            break :blk 0;
        },
        .fsyncdir, .syncfs, .access => 0,
        .release => blk: {
            if (in_hdr.nodeid == VIRTUAL_CONFIG_INO) break :blk 0;
            if (abi.decodePrefix(abi.fuse_release_in, op_in)) |rel| {
                if (extra.fh_locks) |ft| {
                    if (ft.takeForRelease(io, rel.fh)) |entries_val| {
                        var entries = entries_val;
                        defer entries.deinit(ft.gpa);
                        for (entries.items) |e| {
                            if (extra.coherence) |c| {
                                c.unlockOwner(io, in_hdr.nodeid, e.kind, e.owner_id);
                            } else if (extra.local_locks) |lm| {
                                lm.unlockOwner(io, in_hdr.nodeid, e.kind, .{ .member_id = 0, .owner_id = e.owner_id });
                            }
                        }
                        ft.notifyReleaseDone(io, in_hdr.nodeid);
                    }
                }
                const unlock_flock = (rel.release_flags & abi.FUSE_RELEASE_FLOCK_UNLOCK) != 0;
                const unlock_posix = unlock_flock or ((rel.release_flags & abi.FUSE_RELEASE_FLUSH) != 0);
                if (extra.coherence) |c| {
                    if (unlock_flock) c.unlockOwner(io, in_hdr.nodeid, .flock, rel.lock_owner);
                    if (unlock_posix) c.unlockOwner(io, in_hdr.nodeid, .posix, rel.lock_owner);
                } else if (extra.local_locks) |lm| {
                    const owner: coherence_mod.locks.LockOwner = .{ .member_id = 0, .owner_id = rel.lock_owner };
                    if (unlock_flock) lm.unlockOwner(io, in_hdr.nodeid, .flock, owner);
                    if (unlock_posix) lm.unlockOwner(io, in_hdr.nodeid, .posix, owner);
                }
            }
            try fs.release(io, in_hdr.nodeid);
            break :blk 0;
        },
        .fsync => blk: {
            try fs.fsync(io, in_hdr.nodeid);
            break :blk 0;
        },
        .readdir => blk: {
            const rd = abi.decodePrefix(abi.fuse_read_in, op_in) orelse break :blk error.InvalidArgument;
            const cap: usize = @min(@as(usize, rd.size), reply_payload.len);
            const max_ent: u32 = @intCast(@min(@as(usize, 256), @max(@as(usize, 4), cap / 24)));
            var list = try fs.readdir(io, gpa, in_hdr.nodeid, rd.offset, max_ent);
            defer list.deinit(gpa);
            var pos: usize = 0;
            for (list.entries.items) |ent| {
                const rlen = abi.fuse_dirent.recordLen(ent.name.len);
                if (pos + rlen > cap) break;
                const d: abi.fuse_dirent = .{
                    .ino = ent.ino,
                    .off = ent.cookie,
                    .namelen = @intCast(ent.name.len),
                    .type = ent.file_type,
                };
                const db = abi.encode(d);
                @memcpy(reply_payload[pos..][0..db.len], &db);
                @memcpy(reply_payload[pos + db.len ..][0..ent.name.len], ent.name);
                const pad_start = pos + db.len + ent.name.len;
                @memset(reply_payload[pad_start .. pos + rlen], 0);
                pos += rlen;
            }
            break :blk @intCast(pos);
        },
        .readdirplus => blk: {
            const rd = abi.decodePrefix(abi.fuse_read_in, op_in) orelse break :blk error.InvalidArgument;
            const cap: usize = @min(@as(usize, rd.size), reply_payload.len);
            var list = try fs.readdir(io, gpa, in_hdr.nodeid, rd.offset, 128);
            defer list.deinit(gpa);
            var pos: usize = 0;
            for (list.entries.items) |ent| {
                const rlen = abi.fuse_direntplus.recordLen(ent.name.len);
                if (pos + rlen > cap) break;
                const child_st = fs.getattr(io, ent.ino) catch continue;
                const dp: abi.fuse_direntplus = .{
                    .entry_out = fuseEntryFromStat(child_st),
                    .dirent = .{
                        .ino = ent.ino,
                        .off = ent.cookie,
                        .namelen = @intCast(ent.name.len),
                        .type = ent.file_type,
                    },
                };
                const dpb = abi.encode(dp);
                @memcpy(reply_payload[pos..][0..dpb.len], &dpb);
                @memcpy(reply_payload[pos + dpb.len ..][0..ent.name.len], ent.name);
                const pad_start = pos + dpb.len + ent.name.len;
                @memset(reply_payload[pad_start .. pos + rlen], 0);
                pos += rlen;
            }
            break :blk @intCast(pos);
        },
        .fallocate => blk: {
            const fa = abi.decodePrefix(abi.fuse_fallocate_in, op_in) orelse break :blk error.InvalidArgument;
            const cleared_priv = try fs.fallocateWithCaller(io, caller, in_hdr.nodeid, fa.mode, fa.offset, fa.length);
            if (cleared_priv) invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
            break :blk 0;
        },
        .lseek => blk: {
            const ls = abi.decodePrefix(abi.fuse_lseek_in, op_in) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .ms, .whole_file);
            const st = try fs.getattr(io, in_hdr.nodeid);
            const SEEK_DATA: u32 = 3;
            const SEEK_HOLE: u32 = 4;
            if (ls.whence != SEEK_DATA and ls.whence != SEEK_HOLE) break :blk error.InvalidArgument;
            if (ls.offset >= st.rec.size) break :blk error.NoSuchDeviceOrAddress;
            const out_off: u64 = if (ls.whence == SEEK_DATA) ls.offset else st.rec.size;
            const out: abi.fuse_lseek_out = .{ .offset = out_off };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .copy_file_range => blk: {
            const cfr = abi.decodePrefix(abi.fuse_copy_file_range_in, op_in) orelse break :blk error.InvalidArgument;
            if (cfr.flags != 0) break :blk error.InvalidArgument;
            if (cfr.len == 0) {
                const out: abi.fuse_write_out = .{ .size = 0, .padding = 0 };
                break :blk writeReplyStruct(reply_payload, out);
            }
            if (extra.coherence) |c| {
                try c.acquireToken(io, in_hdr.nodeid, .dr, .{ .start = cfr.off_in, .end = cfr.off_in +| cfr.len });
                try c.acquireToken(io, cfr.nodeid_out, .dw, .{ .start = cfr.off_out, .end = cfr.off_out +| cfr.len });
            }
            // Instant O(1) CoW fast-path for whole-file clone onto an empty file on the same backend!
            if (try fs.tryCowCopyFileRange(io, in_hdr.nodeid, cfr.nodeid_out, cfr.off_in, cfr.off_out, cfr.len)) |cow_bytes| {
                const out: abi.fuse_write_out = .{ .size = @intCast(@min(cow_bytes, std.math.maxInt(u32))), .padding = 0 };
                break :blk writeReplyStruct(reply_payload, out);
            }
            const chunk_cap: usize = @intCast(@min(cfr.len, 256 * 1024));
            const buf = gpa.alloc(u8, chunk_cap) catch break :blk error.OutOfMemory;
            defer gpa.free(buf);

            var copied: u64 = 0;
            while (copied < cfr.len) {
                const want: usize = @intCast(@min(@as(u64, buf.len), cfr.len - copied));
                const got = try fs.read(io, in_hdr.nodeid, cfr.off_in + copied, buf[0..want]);
                if (got == 0) break;
                const put = try fs.write(io, cfr.nodeid_out, cfr.off_out + copied, buf[0..got], true);
                copied += put;
                if (put < got) break;
            }
            const out: abi.fuse_write_out = .{ .size = @intCast(@min(copied, std.math.maxInt(u32))), .padding = 0 };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .setxattr => blk: {
            var sx_size: u32 = 0;
            var sx_flags: u32 = 0;
            var kill_sgid = false;
            if (abi.decodePrefix(abi.fuse_setxattr_in_ext, op_in)) |sxe| {
                sx_size = sxe.size;
                sx_flags = sxe.flags;
                kill_sgid = (sxe.setxattr_flags & abi.FUSE_SETXATTR_ACL_KILL_SGID) != 0;
            } else if (abi.decodePrefix(abi.fuse_setxattr_in, op_in)) |sx| {
                sx_size = sx.size;
                sx_flags = sx.flags;
            } else break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (sx_size > np.rest.len) break :blk error.InvalidArgument;
            try fs.setxattrWithFlags(io, in_hdr.nodeid, np.s, np.rest[0..sx_size], sx_flags, kill_sgid);
            if (std.mem.eql(u8, np.s, "system.posix_acl_access")) {
                invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
            }
            break :blk 0;
        },
        .getxattr => blk: {
            const gx = abi.decodePrefix(abi.fuse_getxattr_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            const val = try fs.getxattr(io, gpa, in_hdr.nodeid, np.s);
            defer gpa.free(val);
            if (gx.size == 0) {
                const out: abi.fuse_getxattr_out = .{ .size = @intCast(val.len), .padding = 0 };
                break :blk writeReplyStruct(reply_payload, out);
            }
            if (val.len > gx.size or val.len > reply_payload.len) break :blk error.BufferTooSmall;
            @memcpy(reply_payload[0..val.len], val);
            break :blk @intCast(val.len);
        },
        .listxattr => blk: {
            const gx = abi.decodePrefix(abi.fuse_getxattr_in, op_in) orelse break :blk error.InvalidArgument;
            const names = try fs.listxattr(io, gpa, in_hdr.nodeid);
            defer gpa.free(names);
            if (gx.size == 0) {
                const out: abi.fuse_getxattr_out = .{ .size = @intCast(names.len), .padding = 0 };
                break :blk writeReplyStruct(reply_payload, out);
            }
            if (names.len > gx.size or names.len > reply_payload.len) break :blk error.BufferTooSmall;
            @memcpy(reply_payload[0..names.len], names);
            break :blk @intCast(names.len);
        },
        .removexattr => blk: {
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            try fs.removexattr(io, in_hdr.nodeid, np.s);
            break :blk 0;
        },
        .ioctl => blk: {
            const ioc = abi.decodePrefix(abi.fuse_ioctl_in, op_in) orelse break :blk error.InvalidArgument;
            const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
            const FS_IOC32_GETFLAGS: u32 = 0x8004_6601;
            const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
            const FS_IOC32_SETFLAGS: u32 = 0x4004_6602;
            const FS_IOC_FSGETXATTR: u32 = 0x801c_581f;
            const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;

            const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
            const FS_APPEND_FL: u32 = 0x0000_0020;
            const FS_NOATIME_FL: u32 = 0x0000_0080;
            const FS_PROJINHERIT_FL: u32 = 0x2000_0000;
            const FS_XFLAG_IMMUTABLE: u32 = 0x0000_0008;
            const FS_XFLAG_APPEND: u32 = 0x0000_0010;
            const FS_XFLAG_NOATIME: u32 = 0x0000_0040;
            const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;

            const Fsxattr = extern struct {
                fsx_xflags: u32 = 0,
                fsx_extsize: u32 = 0,
                fsx_nextents: u32 = 0,
                fsx_projid: u32 = 0,
                fsx_cowextsize: u32 = 0,
                fsx_pad: [8]u8 = @splat(0),
            };
            comptime std.debug.assert(@sizeOf(Fsxattr) == 28);

            const out_hdr_len = @sizeOf(abi.fuse_ioctl_out);
            const ioc_out = abi.encode(abi.fuse_ioctl_out{ .result = 0, .flags = 0, .in_iovs = 0, .out_iovs = 0 });

            switch (ioc.cmd) {
                FS_IOC_GETFLAGS, FS_IOC32_GETFLAGS => {
                    const out_sz: usize = if (ioc.out_size == 4 or ioc.out_size == 8) ioc.out_size else if (ioc.cmd == FS_IOC32_GETFLAGS) 4 else 8;
                    if (out_hdr_len + out_sz > reply_payload.len) break :blk error.BufferTooSmall;
                    const st = try fs.getattr(io, in_hdr.nodeid);
                    var fl: u32 = 0;
                    if ((st.rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) fl |= FS_IMMUTABLE_FL;
                    if ((st.rec.flags & keyspace.INODE_FLAG_APPEND) != 0) fl |= FS_APPEND_FL;
                    if ((st.rec.flags & keyspace.INODE_FLAG_NOATIME) != 0) fl |= FS_NOATIME_FL;
                    if ((st.rec.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) fl |= FS_PROJINHERIT_FL;
                    @memcpy(reply_payload[0..out_hdr_len], &ioc_out);
                    @memset(reply_payload[out_hdr_len..][0..out_sz], 0);
                    std.mem.writeInt(u32, reply_payload[out_hdr_len..][0..4], fl, .little);
                    break :blk @intCast(out_hdr_len + out_sz);
                },
                FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS => {
                    if (ioc.in_size < 4 or req_payload.len < 4) break :blk error.InvalidArgument;
                    const req_fl = std.mem.readInt(u32, req_payload[0..4], .little);
                    const supported_fl = FS_IMMUTABLE_FL | FS_APPEND_FL | FS_NOATIME_FL | FS_PROJINHERIT_FL;
                    if ((req_fl & ~supported_fl) != 0) break :blk error.NotSupported;
                    const st = try fs.getattr(io, in_hdr.nodeid);
                    if (in_hdr.uid != 0 and in_hdr.uid != st.rec.uid) break :blk error.PermissionDenied;
                    var next_flags = st.rec.flags & ~(keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND | keyspace.INODE_FLAG_NOATIME | keyspace.INODE_FLAG_PROJINHERIT);
                    if ((req_fl & FS_IMMUTABLE_FL) != 0) next_flags |= keyspace.INODE_FLAG_IMMUTABLE;
                    if ((req_fl & FS_APPEND_FL) != 0) next_flags |= keyspace.INODE_FLAG_APPEND;
                    if ((req_fl & FS_NOATIME_FL) != 0) next_flags |= keyspace.INODE_FLAG_NOATIME;
                    if ((req_fl & FS_PROJINHERIT_FL) != 0) next_flags |= keyspace.INODE_FLAG_PROJINHERIT;
                    const priv_mask = keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND;
                    if (((st.rec.flags ^ next_flags) & priv_mask) != 0 and in_hdr.uid != 0) {
                        break :blk error.PermissionDenied;
                    }
                    try fs.setInodeFlags(io, in_hdr.nodeid, next_flags, null);
                    invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
                    break :blk writeReplyStruct(reply_payload, abi.fuse_ioctl_out{ .result = 0, .flags = 0, .in_iovs = 0, .out_iovs = 0 });
                },
                FS_IOC_FSGETXATTR => {
                    if (out_hdr_len + @sizeOf(Fsxattr) > reply_payload.len) break :blk error.BufferTooSmall;
                    const st = try fs.getattr(io, in_hdr.nodeid);
                    var xf: u32 = 0;
                    if ((st.rec.flags & keyspace.INODE_FLAG_IMMUTABLE) != 0) xf |= FS_XFLAG_IMMUTABLE;
                    if ((st.rec.flags & keyspace.INODE_FLAG_APPEND) != 0) xf |= FS_XFLAG_APPEND;
                    if ((st.rec.flags & keyspace.INODE_FLAG_NOATIME) != 0) xf |= FS_XFLAG_NOATIME;
                    if ((st.rec.flags & keyspace.INODE_FLAG_PROJINHERIT) != 0) xf |= FS_XFLAG_PROJINHERIT;
                    const fx = abi.encode(Fsxattr{ .fsx_xflags = xf, .fsx_projid = st.rec.projid });
                    @memcpy(reply_payload[0..out_hdr_len], &ioc_out);
                    @memcpy(reply_payload[out_hdr_len..][0..fx.len], &fx);
                    break :blk @intCast(out_hdr_len + fx.len);
                },
                FS_IOC_FSSETXATTR => {
                    if (ioc.in_size < @sizeOf(Fsxattr) or req_payload.len < @sizeOf(Fsxattr)) break :blk error.InvalidArgument;
                    const fx = abi.decodePrefix(Fsxattr, req_payload) orelse break :blk error.InvalidArgument;
                    const supported_xfl = FS_XFLAG_IMMUTABLE | FS_XFLAG_APPEND | FS_XFLAG_NOATIME | FS_XFLAG_PROJINHERIT;
                    if ((fx.fsx_xflags & ~supported_xfl) != 0) break :blk error.NotSupported;
                    const st = try fs.getattr(io, in_hdr.nodeid);
                    if (in_hdr.uid != 0 and in_hdr.uid != st.rec.uid) break :blk error.PermissionDenied;
                    var next_flags = st.rec.flags & ~(keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND | keyspace.INODE_FLAG_NOATIME | keyspace.INODE_FLAG_PROJINHERIT);
                    if ((fx.fsx_xflags & FS_XFLAG_IMMUTABLE) != 0) next_flags |= keyspace.INODE_FLAG_IMMUTABLE;
                    if ((fx.fsx_xflags & FS_XFLAG_APPEND) != 0) next_flags |= keyspace.INODE_FLAG_APPEND;
                    if ((fx.fsx_xflags & FS_XFLAG_NOATIME) != 0) next_flags |= keyspace.INODE_FLAG_NOATIME;
                    if ((fx.fsx_xflags & FS_XFLAG_PROJINHERIT) != 0) next_flags |= keyspace.INODE_FLAG_PROJINHERIT;
                    const priv_mask = keyspace.INODE_FLAG_IMMUTABLE | keyspace.INODE_FLAG_APPEND;
                    if (((st.rec.flags ^ next_flags) & priv_mask) != 0 and in_hdr.uid != 0) {
                        break :blk error.PermissionDenied;
                    }
                    try fs.setInodeFlags(io, in_hdr.nodeid, next_flags, fx.fsx_projid);
                    invalInodeAttr(extra.fuse_fd, in_hdr.nodeid);
                    break :blk writeReplyStruct(reply_payload, abi.fuse_ioctl_out{ .result = 0, .flags = 0, .in_iovs = 0, .out_iovs = 0 });
                },
                else => break :blk error.NotATty,
            }
        },
        .statfs => blk: {
            const sfs = fs.statfs(io, in_hdr.nodeid);
            const out: abi.fuse_statfs_out = .{
                .st = .{
                    .blocks = sfs.blocks,
                    .bfree = sfs.bfree,
                    .bavail = sfs.bavail,
                    .files = sfs.files,
                    .ffree = sfs.ffree,
                    .bsize = 4096,
                    .namelen = keyspace.MAX_NAME_LEN,
                    .frsize = 4096,
                    .padding = 0,
                    .spare = @splat(0),
                },
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        else => error.NotImplemented,
    };
}

fn lockReqFromFuse(lk: abi.fuse_lk_in, member_id: u64) coherence_mod.locks.LockReq {
    return .{
        .kind = if ((lk.lk_flags & abi.FUSE_LK_FLOCK) != 0) .flock else .posix,
        .owner = .{ .member_id = member_id, .owner_id = lk.owner },
        .pid = lk.lk.pid,
        .lock_type = lk.lk.type,
        .start = lk.lk.start,
        .end = lk.lk.end,
    };
}

fn writeReplyStruct(dst: []u8, val: anytype) errors.Error!u32 {
    const bytes = abi.encode(val);
    if (bytes.len > dst.len) return error.BufferTooSmall;
    @memcpy(dst[0..bytes.len], &bytes);
    return @intCast(bytes.len);
}

// ---------------------------------------------------------------------------
// Live Linux >= 7.4 FUSE-over-io_uring Buffer-Pool Mount Session
// ---------------------------------------------------------------------------

const AsyncReply = struct {
    ent: u32,
    commit_id: u64,
    header: abi.fuse_out_header,
};

const SetlkwTask = struct {
    worker: *QueueWorker,
    ent: u32,
    commit_id: u64,
    ino: u64,
    fh: u64,
    unique: u64,
    req: coherence_mod.locks.LockReq,
};

const QueueWorker = struct {
    session: *FuseSession,
    qid: u16,
    depth: u32,
    wake_efd: linux.fd_t = -1,
    pool_mmap: []align(std.heap.page_size_min) u8,
    headers: []abi.fuse_uring_req_header,
    iovs: [][2]RegIov,
    thread: ?std.Thread = null,
    pending_mu: Io.Mutex = .init,
    pending_replies: std.ArrayList(AsyncReply) = .empty,
    has_pending_replies: std.atomic.Value(bool) = .init(false),
    in_flight_async: std.atomic.Value(u32) = .init(0),

    fn start(self: *QueueWorker) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn signalWake(self: *QueueWorker) void {
        if (self.wake_efd < 0) return;
        const one: u64 = 1;
        _ = linux.write(self.wake_efd, std.mem.asBytes(&one), @sizeOf(u64));
    }

    fn pushWakePoll(self: *QueueWorker, ring: *uring128.Ring128) void {
        if (self.wake_efd < 0) return;
        const sqe = ring.getSqe() orelse return;
        uring128.prepPollAdd(sqe, .{ .fixed = FIXED_WAKE_FD }, linux.POLL.IN);
        sqe.user_data = WAKE_USER_DATA;
    }

    fn run(self: *QueueWorker) void {
        var name_buf: [15]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "gfs-fuse-ur{d}", .{self.qid}) catch "gfs-fuse-ur";
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, name);
        _ = harden.setIoFlusher();

        const sq_entries: u16 = @intCast(derive.clamp(derive.nextPow2(self.depth * 2 + 16), 32, 4096));
        var ring = uring128.Ring128.init(sq_entries, linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN) catch
            (uring128.Ring128.init(sq_entries, linux.IORING_SETUP_SINGLE_ISSUER) catch {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            });
        defer ring.deinit();

        ring.registerFiles(&.{ self.session.fuse_fd, self.wake_efd }) catch {
            self.session.setup_failed.store(true, .release);
            _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
            return;
        };
        ring.registerBuffersSparse(1) catch {
            self.session.setup_failed.store(true, .release);
            _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
            return;
        };
        const pool_iov = [_]std.posix.iovec{.{ .base = self.pool_mmap.ptr, .len = self.pool_mmap.len }};
        ring.registerBuffersUpdate(POOL_INDEX, &pool_iov) catch {
            self.session.setup_failed.store(true, .release);
            _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
            return;
        };

        // 1. ADD_QUEUE then ADD_BUFPOOL (ordered synchronous setup).
        {
            const s1 = ring.getSqe() orelse {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            };
            const c1 = cmdBytes(abi.fuse_uring_cmd_req.addQueue(self.qid, false));
            uring128.prepUringCmd(s1, .{ .fixed = FIXED_FUSE_FD }, abi.FUSE_IO_URING_CMD_ADD_QUEUE, &c1);
            s1.flags |= linux.IOSQE_IO_LINK;
            s1.user_data = 0xFFFF_0001;

            const s2 = ring.getSqe() orelse {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            };
            const c2 = cmdBytes(abi.fuse_uring_cmd_req.addBufpool(self.qid, @intFromPtr(self.pool_mmap.ptr), @intCast(self.pool_mmap.len)));
            uring128.prepUringCmd(s2, .{ .fixed = FIXED_FUSE_FD }, abi.FUSE_IO_URING_CMD_ADD_BUFPOOL, &c2);
            s2.rw_flags = abi.IORING_URING_CMD_FIXED;
            s2.buf_index = POOL_INDEX;
            s2.user_data = 0xFFFF_0002;

            _ = ring.submitAndWait(2) catch {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            };
            var cqes: [4]uring128.Cqe32 = undefined;
            const n = ring.copyCqes(&cqes, 2) catch 0;
            for (cqes[0..n]) |cqe| {
                if (cqe.res < 0) {
                    log.err("fuse-uring qid={d} setup CQE failed res={d}", .{ self.qid, cqe.res });
                    self.session.setup_failed.store(true, .release);
                    _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                    return;
                }
            }
        }

        // 2. Arm `depth` REGISTER SQEs + wake eventfd POLL_ADD.
        for (0..self.depth) |ent| {
            self.iovs[ent] = .{
                .{ .base = @ptrCast(&self.headers[ent]), .len = HEADER_STRIDE },
                .{ .base = null, .len = 0 },
            };
            self.pushRegister(&ring, @intCast(ent));
        }
        self.pushWakePoll(&ring);
        _ = ring.submit() catch {
            self.session.setup_failed.store(true, .release);
            _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
            return;
        };
        _ = self.session.armed_queues.fetchAdd(1, .acq_rel);

        // 3. Steady-state delivery -> dispatch -> COMMIT_AND_FETCH loop.
        var cqes: [64]uring128.Cqe32 = undefined;
        while (!self.session.stop.load(.acquire)) {
            self.drainAsyncReplies(&ring);
            _ = ring.submitAndWaitTimed(1, 200 * std.time.ns_per_ms) catch |e| switch (e) {
                error.Interrupted => continue,
                else => break,
            };
            const n = ring.copyCqes(&cqes, 0) catch break;
            for (cqes[0..n]) |cqe| {
                if (cqe.user_data == WAKE_USER_DATA) {
                    // Drain eventfd BEFORE draining pending_replies so any concurrent append
                    // after this read re-triggers POLL_ADD cleanly (zero lost wakeups).
                    var cnt: u64 = 0;
                    _ = linux.read(self.wake_efd, std.mem.asBytes(&cnt), @sizeOf(u64));
                    if (!self.session.stop.load(.acquire)) self.pushWakePoll(&ring);
                    continue;
                }
                const ent: u32 = @truncate(cqe.user_data);
                if (ent >= self.depth) continue;
                if (cqe.res < 0) {
                    const e = cqe.err();
                    if (e == .NOTCONN or e == .CONNABORTED or e == .NODEV or e == .PIPE or e == .BADF or e == .SHUTDOWN) {
                        self.session.kernel_unmounted.store(true, .release);
                        self.session.stop.store(true, .release);
                        return;
                    }
                    self.pushRegister(&ring, ent);
                    continue;
                }

                const hdr = &self.headers[ent];
                const in_hdr = abi.decodePrefix(abi.fuse_in_header, &hdr.in_out) orelse {
                    self.pushRegister(&ring, ent);
                    continue;
                };
                const ent_io = hdr.ring_ent_in_out;
                const off: usize = ent_io.offset;
                const req_sz: usize = ent_io.payload_sz;
                if (off + PAYLOAD_SZ > self.pool_mmap.len or req_sz > PAYLOAD_SZ) {
                    self.pushRegister(&ring, ent);
                    continue;
                }

                // Contended FUSE_SETLKW offload: try fast non-blocking acquire first;
                // only spawn an async waiter on actual contention so this queue thread
                // NEVER stalls other requests (like same-CPU F_UNLCK!).
                if (in_hdr.op() == .setlkw) {
                    if (self.tryDispatchSetlkwAsync(&ring, ent, ent_io.commit_id, in_hdr, &hdr.op_in)) continue;
                }

                const slot_buf = self.pool_mmap[off..][0..PAYLOAD_SZ];
                const res = dispatchOpWith(
                    self.session.fs,
                    self.session.dispatchExtra(),
                    self.session.io,
                    self.session.gpa,
                    in_hdr,
                    &hdr.op_in,
                    slot_buf[0..req_sz],
                    slot_buf,
                );
                hdr.in_out[0..@sizeOf(abi.fuse_out_header)].* = abi.encode(res.header);
                hdr.ring_ent_in_out.payload_sz = if (res.no_reply) 0 else res.payload_len;
                @memset(&hdr.op_in, 0);
                self.pushCommit(&ring, ent, ent_io.commit_id);
                stats.fuse_uring_commits.inc();
            }
            self.drainAsyncReplies(&ring);
        }
        // Wait for any in-flight async SETLKW helpers to finish before tearing down.
        while (self.in_flight_async.load(.acquire) > 0) {
            self.session.io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn drainAsyncReplies(self: *QueueWorker, ring: *uring128.Ring128) void {
        if (!self.has_pending_replies.load(.acquire)) return;
        self.pending_mu.lockUncancelable(self.session.io);
        defer self.pending_mu.unlock(self.session.io);
        for (self.pending_replies.items) |r| {
            const hdr = &self.headers[r.ent];
            hdr.in_out[0..@sizeOf(abi.fuse_out_header)].* = abi.encode(r.header);
            hdr.ring_ent_in_out.payload_sz = 0;
            @memset(&hdr.op_in, 0);
            self.pushCommit(ring, r.ent, r.commit_id);
            stats.fuse_uring_commits.inc();
        }
        self.pending_replies.clearRetainingCapacity();
        self.has_pending_replies.store(false, .release);
    }

    fn tryDispatchSetlkwAsync(self: *QueueWorker, ring: *uring128.Ring128, ent: u32, commit_id: u64, in_hdr: abi.fuse_in_header, op_in: []const u8) bool {
        const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse return false;
        const extra = self.session.dispatchExtra();
        const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
        // Fast path: try immediate non-blocking acquire!
        const fast_res = if (extra.coherence) |c|
            c.setLock(self.session.io, in_hdr.nodeid, req)
        else if (extra.local_locks) |lm|
            lm.setLock(self.session.io, in_hdr.nodeid, req)
        else
            return false;

        if (fast_res) |_| {
            if (req.lock_type != coherence_mod.locks.F_UNLCK) {
                if (extra.fh_locks) |ft| ft.record(self.session.io, lk.fh, req.kind, req.owner.owner_id);
            }
            const hdr = &self.headers[ent];
            hdr.in_out[0..@sizeOf(abi.fuse_out_header)].* = abi.encode(abi.fuse_out_header{
                .len = @sizeOf(abi.fuse_out_header),
                .@"error" = 0,
                .unique = in_hdr.unique,
            });
            hdr.ring_ent_in_out.payload_sz = 0;
            @memset(&hdr.op_in, 0);
            self.pushCommit(ring, ent, commit_id);
            stats.fuse_uring_commits.inc();
            return true;
        } else |err| {
            if (err != error.WouldBlock) return false;
        }

        // Contended: offload blocking wait to helper thread!
        const task = self.session.gpa.create(SetlkwTask) catch return false;
        task.* = .{
            .worker = self,
            .ent = ent,
            .commit_id = commit_id,
            .ino = in_hdr.nodeid,
            .fh = lk.fh,
            .unique = in_hdr.unique,
            .req = req,
        };
        _ = self.in_flight_async.fetchAdd(1, .acq_rel);
        const th = std.Thread.spawn(.{}, runAsyncSetlkw, .{task}) catch {
            _ = self.in_flight_async.fetchSub(1, .acq_rel);
            self.session.gpa.destroy(task);
            return false;
        };
        th.detach();
        return true;
    }

    fn runAsyncSetlkw(task: *SetlkwTask) void {
        const self = task.worker;
        defer _ = self.in_flight_async.fetchSub(1, .acq_rel);
        defer self.session.gpa.destroy(task);

        const extra = self.session.dispatchExtra();
        const res = if (extra.coherence) |c|
            c.setLockWait(self.session.io, task.ino, task.req, task.unique)
        else if (extra.local_locks) |lm|
            lm.setLockWait(self.session.io, task.ino, task.req, task.unique)
        else
            error.NotImplemented;

        const err_val: i32 = if (res) |_| blk: {
            if (task.req.lock_type != coherence_mod.locks.F_UNLCK) {
                if (extra.fh_locks) |ft| ft.record(self.session.io, task.fh, task.req.kind, task.req.owner.owner_id);
            }
            break :blk 0;
        } else |e| blk: {
            stats.fuse_errors.inc();
            break :blk -@as(i32, @intCast(@backingInt(errors.toErrno(e))));
        };
        if (!self.session.stop.load(.acquire)) {
            self.pending_mu.lockUncancelable(self.session.io);
            self.pending_replies.append(self.session.gpa, .{
                .ent = task.ent,
                .commit_id = task.commit_id,
                .header = .{
                    .len = @sizeOf(abi.fuse_out_header),
                    .@"error" = err_val,
                    .unique = task.unique,
                },
            }) catch {};
            self.has_pending_replies.store(true, .release);
            self.pending_mu.unlock(self.session.io);
            self.signalWake();
        }
    }

    fn pushRegister(self: *QueueWorker, ring: *uring128.Ring128, ent: u32) void {
        const sqe = ring.getSqe() orelse return;
        const c = cmdBytes(abi.fuse_uring_cmd_req.register(self.qid, 0));
        uring128.prepUringCmd(sqe, .{ .fixed = FIXED_FUSE_FD }, abi.FUSE_IO_URING_CMD_REGISTER, &c);
        sqe.addr = @intFromPtr(&self.iovs[ent]);
        sqe.len = abi.REGISTER_IOVEC_COUNT;
        sqe.rw_flags = abi.IORING_URING_CMD_FIXED;
        sqe.buf_index = POOL_INDEX;
        sqe.user_data = ent;
    }

    fn pushCommit(self: *QueueWorker, ring: *uring128.Ring128, ent: u32, commit_id: u64) void {
        const sqe = ring.getSqe() orelse return;
        const c = cmdBytes(abi.fuse_uring_cmd_req.commit(self.qid, commit_id));
        uring128.prepUringCmd(sqe, .{ .fixed = FIXED_FUSE_FD }, abi.FUSE_IO_URING_CMD_COMMIT_AND_FETCH, &c);
        sqe.rw_flags = abi.IORING_URING_CMD_FIXED;
        sqe.buf_index = POOL_INDEX;
        sqe.user_data = ent;
    }
};

const NotifyItem = struct {
    ino: u64,
    off: i64,
    len: i64,
};

pub const FuseSession = struct {
    gpa: Allocator,
    io: Io,
    fs: *posix_fs.PosixFs,
    coherence: ?*coherence_mod.CoherenceNode = null,
    local_locks: coherence_mod.LockManager,
    fh_locks: FhLockTracker,
    mountpoint: []u8,
    config_json: []u8,
    fuse_fd: linux.fd_t,
    workers: []QueueWorker,
    sideband_thread: ?std.Thread = null,
    notify_thread: ?std.Thread = null,
    ntf_mu: Io.Mutex = .init,
    ntf_cond: Io.Condition = .init,
    ntf_queue: std.ArrayList(NotifyItem) = .empty,
    stop: std.atomic.Value(bool) = .init(false),
    /// True once kernel sent FUSE_DESTROY or ENOTCONN/ENODEV (already unmounted by kernel;
    /// `unmount()` MUST NOT call `umount2(mountpoint)` lest it unmount a newer mount at the same path!).
    kernel_unmounted: std.atomic.Value(bool) = .init(false),
    armed_queues: std.atomic.Value(u32) = .init(0),
    setup_failed: std.atomic.Value(bool) = .init(false),

    pub fn isStopped(self: *const FuseSession) bool {
        return self.stop.load(.acquire);
    }

    fn dispatchExtra(self: *FuseSession) DispatchExtra {
        return .{ .coherence = self.coherence, .local_locks = &self.local_locks, .fh_locks = &self.fh_locks, .config_json = self.config_json, .fuse_fd = self.fuse_fd };
    }

    /// Queue an asynchronous `FUSE_NOTIFY_INVAL_INODE` frame to `/dev/fuse`.
    /// Never blocks the caller (deadlock-freedom law proved in `tokens_model.zig`).
    pub fn queueInvalInode(self: *FuseSession, ino: u64, off: i64, len: i64) void {
        if (self.stop.load(.acquire)) return;
        self.ntf_mu.lockUncancelable(self.io);
        self.ntf_queue.append(self.gpa, .{ .ino = ino, .off = off, .len = len }) catch {};
        self.ntf_cond.signal(self.io);
        self.ntf_mu.unlock(self.io);
    }

    fn onTokenInvalidate(ctx: *anyopaque, ino: u64, is_data: bool, range: coherence_mod.tokens.ByteRange) void {
        const self: *FuseSession = @ptrCast(@alignCast(ctx));
        self.fs.invalidateOpenFile(self.io, ino);
        if (!is_data) {
            self.queueInvalInode(ino, -1, 0);
        } else {
            const off: i64 = @intCast(@min(range.start, @as(u64, std.math.maxInt(i64))));
            const len: i64 = if (range.end == std.math.maxInt(u64))
                0
            else
                @intCast(@min(range.end -| range.start, @as(u64, std.math.maxInt(i64))));
            self.queueInvalInode(ino, off, len);
        }
    }

    pub fn buildMountFlags(cfg: MountConfig) u32 {
        var mflags: u32 = if (cfg.read_only) @as(u32, linux.MS.RDONLY) else 0;
        if (cfg.no_suid) mflags |= linux.MS.NOSUID;
        if (cfg.no_dev) mflags |= linux.MS.NODEV;
        mflags |= switch (cfg.atime_mode) {
            .relatime => linux.MS.RELATIME,
            .noatime => linux.MS.NOATIME,
            .strictatime => linux.MS.STRICTATIME,
        };
        if (cfg.no_dir_atime) mflags |= linux.MS.NODIRATIME;
        return mflags;
    }

    pub fn mount(gpa: Allocator, io: Io, fs: *posix_fs.PosixFs, cfg: MountConfig) errors.Error!*FuseSession {
        // Charter §1.2: enable FUSE io_uring BEFORE mount(2).
        enableKernelFuseUring();

        const fd_rc = linux.openat(linux.AT.FDCWD, DEV_FUSE_PATH, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(fd_rc) != .SUCCESS) return errors.fromErrno(linux.errno(fd_rc));
        const fuse_fd: linux.fd_t = @intCast(fd_rc);
        errdefer _ = linux.close(fuse_fd);

        var mp_z: [linux.PATH_MAX]u8 = undefined;
        if (cfg.mountpoint.len == 0 or cfg.mountpoint.len >= mp_z.len) return error.InvalidArgument;
        @memcpy(mp_z[0..cfg.mountpoint.len], cfg.mountpoint);
        mp_z[cfg.mountpoint.len] = 0;

        var opt_buf: [256]u8 = undefined;
        const opts_slice = std.fmt.bufPrint(
            opt_buf[0 .. opt_buf.len - 1],
            "fd={d},rootmode=040000,user_id=0,group_id=0,default_permissions{s}",
            .{ fuse_fd, if (cfg.allow_other) ",allow_other" else "" },
        ) catch return error.InvalidArgument;
        opt_buf[opts_slice.len] = 0;

        var fsname_z: [256]u8 = undefined;
        const fsname_slice = if (cfg.fsname.len > 0 and cfg.fsname.len < fsname_z.len) cfg.fsname else "dgfs";
        @memcpy(fsname_z[0..fsname_slice.len], fsname_slice);
        fsname_z[fsname_slice.len] = 0;

        const mflags = buildMountFlags(cfg);
        const mrc = linux.mount(@ptrCast(&fsname_z), @ptrCast(&mp_z), "fuse.dgfs", mflags, @intFromPtr(&opt_buf));
        if (linux.errno(mrc) != .SUCCESS) return errors.fromErrno(linux.errno(mrc));
        errdefer _ = linux.umount2(@ptrCast(&mp_z), linux.MNT.DETACH);

        // Perform synchronous FUSE_INIT exchange on /dev/fuse.
        try performInitHandshake(fuse_fd);

        const nqueues: u32 = @max(1, derive.facts().possible_cpus);
        const depth: u32 = @intCast(derive.clamp(cfg.depth, 4, 256));
        const pool_slots: usize = @min(@as(usize, depth), @as(usize, DEFAULT_POOL_SLOTS));
        const queue_span: usize = pool_slots * PAYLOAD_SZ;

        const self = gpa.create(FuseSession) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        const mp_dup = gpa.dupe(u8, cfg.mountpoint) catch return error.OutOfMemory;
        errdefer gpa.free(mp_dup);
        const cfg_dup = gpa.dupe(u8, cfg.config_json) catch return error.OutOfMemory;
        errdefer gpa.free(cfg_dup);
        const workers = gpa.alloc(QueueWorker, nqueues) catch return error.OutOfMemory;
        errdefer gpa.free(workers);

        self.* = .{
            .gpa = gpa,
            .io = io,
            .fs = fs,
            .coherence = cfg.coherence,
            .local_locks = coherence_mod.LockManager.init(gpa),
            .fh_locks = FhLockTracker.init(gpa),
            .mountpoint = mp_dup,
            .config_json = cfg_dup,
            .fuse_fd = fuse_fd,
            .workers = workers,
        };
        if (cfg.coherence) |c| c.setInvalidateCallback(self, onTokenInvalidate);

        var built: usize = 0;
        errdefer {
            self.stop.store(true, .release);
            self.local_locks.cancelAllWaiters(io);
            for (workers[0..built]) |*w| {
                w.signalWake();
                if (w.thread) |t| t.join();
                if (w.wake_efd >= 0) _ = linux.close(w.wake_efd);
                _ = linux.munmap(w.pool_mmap.ptr, w.pool_mmap.len);
                gpa.free(w.headers);
                gpa.free(w.iovs);
            }
            self.fh_locks.deinit();
            self.local_locks.deinit();
        }

        for (0..nqueues) |q| {
            const efd_rc = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
            if (linux.errno(efd_rc) != .SUCCESS) return errors.fromErrno(linux.errno(efd_rc));
            const wake_efd: linux.fd_t = @intCast(efd_rc);
            const m = linux.mmap(null, queue_span, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
            if (linux.errno(m) != .SUCCESS) {
                _ = linux.close(wake_efd);
                return errors.fromErrno(linux.errno(m));
            }
            const pool_ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(m);
            const headers = gpa.alloc(abi.fuse_uring_req_header, depth) catch {
                _ = linux.munmap(pool_ptr, queue_span);
                _ = linux.close(wake_efd);
                return error.OutOfMemory;
            };
            @memset(std.mem.sliceAsBytes(headers), 0);
            const iovs = gpa.alloc([2]RegIov, depth) catch {
                gpa.free(headers);
                _ = linux.munmap(pool_ptr, queue_span);
                _ = linux.close(wake_efd);
                return error.OutOfMemory;
            };
            workers[q] = .{
                .session = self,
                .qid = @intCast(q),
                .depth = depth,
                .wake_efd = wake_efd,
                .pool_mmap = pool_ptr[0..queue_span],
                .headers = headers,
                .iovs = iovs,
            };
            built += 1;
            workers[q].start() catch return error.Unexpected;
        }

        // Wait for all queues to arm ADD_QUEUE + ADD_BUFPOOL + REGISTER.
        while (self.armed_queues.load(.acquire) < nqueues) {
            io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
        if (self.setup_failed.load(.acquire)) return error.RingFailed;

        // Start classical sideband reader for FORGET / INTERRUPT / DESTROY and async notifier.
        self.sideband_thread = std.Thread.spawn(.{}, sidebandLoop, .{self}) catch return error.Unexpected;
        self.notify_thread = std.Thread.spawn(.{}, notifyLoop, .{self}) catch return error.Unexpected;
        log.info("dgfs mounted on '{s}' (FUSE-over-io_uring buffer pools: {d} queues x depth {d})", .{ cfg.mountpoint, nqueues, depth });
        return self;
    }

    pub fn unmount(self: *FuseSession) void {
        if (self.coherence) |c| {
            c.clearInvalidateCallback();
            c.locks.cancelAllWaiters(self.io);
        }
        self.stop.store(true, .release);
        self.local_locks.cancelAllWaiters(self.io);
        for (self.workers) |*w| w.signalWake();
        self.ntf_mu.lockUncancelable(self.io);
        self.ntf_cond.signal(self.io);
        self.ntf_mu.unlock(self.io);

        if (!self.kernel_unmounted.load(.acquire)) {
            var mp_z: [linux.PATH_MAX]u8 = undefined;
            @memcpy(mp_z[0..self.mountpoint.len], self.mountpoint);
            mp_z[self.mountpoint.len] = 0;
            const urc = linux.umount2(@ptrCast(&mp_z), 0);
            if (linux.errno(urc) != .SUCCESS) {
                _ = linux.umount2(@ptrCast(&mp_z), linux.MNT.DETACH);
            }
        }
        _ = linux.close(self.fuse_fd);

        for (self.workers) |*w| {
            if (w.thread) |t| t.join();
            if (w.wake_efd >= 0) _ = linux.close(w.wake_efd);
            w.pending_replies.deinit(self.gpa);
            _ = linux.munmap(w.pool_mmap.ptr, w.pool_mmap.len);
            self.gpa.free(w.headers);
            self.gpa.free(w.iovs);
        }
        if (self.sideband_thread) |t| t.join();
        if (self.notify_thread) |t| t.join();
        self.ntf_queue.deinit(self.gpa);
        self.fh_locks.deinit();
        self.local_locks.deinit();
        self.gpa.free(self.workers);
        self.gpa.free(self.config_json);
        self.gpa.free(self.mountpoint);
        self.gpa.destroy(self);
    }

    fn notifyLoop(self: *FuseSession) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-fuse-ntf");
        _ = harden.setIoFlusher();

        while (!self.stop.load(.acquire)) {
            self.ntf_mu.lockUncancelable(self.io);
            while (self.ntf_queue.items.len == 0 and !self.stop.load(.acquire)) {
                self.ntf_cond.waitUncancelable(self.io, &self.ntf_mu);
            }
            if (self.stop.load(.acquire)) {
                self.ntf_mu.unlock(self.io);
                break;
            }
            const item = self.ntf_queue.orderedRemove(0);
            self.ntf_mu.unlock(self.io);

            const hdr = abi.encode(abi.fuse_out_header{
                .len = @sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_notify_inval_inode_out),
                .@"error" = @intCast(@backingInt(abi.NotifyCode.inval_inode)),
                .unique = 0,
            });
            const body = abi.encode(abi.fuse_notify_inval_inode_out{
                .ino = item.ino,
                .off = item.off,
                .len = item.len,
            });
            var frame: [@sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_notify_inval_inode_out)]u8 = undefined;
            @memcpy(frame[0..hdr.len], &hdr);
            @memcpy(frame[hdr.len..], &body);
            _ = linux.write(self.fuse_fd, &frame, frame.len);
            stats.fuse_notify_invals.inc();
        }
    }

    pub fn sidebandReadBufLen() usize {
        return @max(
            @as(usize, abi.FUSE_MIN_READ_BUFFER),
            @sizeOf(abi.fuse_in_header) + @sizeOf(abi.fuse_write_in) + @as(usize, MAX_WRITE_BYTES) + 4096,
        );
    }

    pub fn isRetryableSidebandErrno(e: linux.E) bool {
        return e == .INTR or e == .AGAIN or e == .NOENT;
    }

    fn sidebandLoop(self: *FuseSession) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-fuse-sb");
        _ = harden.setIoFlusher();
        const sb_len = sidebandReadBufLen();
        const buf = self.gpa.alloc(u8, sb_len) catch return;
        defer self.gpa.free(buf);
        const reply_buf = self.gpa.alloc(u8, sb_len) catch return;
        defer self.gpa.free(reply_buf);

        while (!self.stop.load(.acquire)) {
            var pfd = [_]linux.pollfd{.{ .fd = self.fuse_fd, .events = linux.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 200);
            if (linux.errno(prc) == .INTR) continue;
            if (prc == 0) continue;
            if ((pfd[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;

            const nrc = linux.read(self.fuse_fd, buf.ptr, buf.len);
            const e = linux.errno(nrc);
            if (isRetryableSidebandErrno(e)) continue;
            if (e != .SUCCESS or nrc < @sizeOf(abi.fuse_in_header)) {
                if (!self.stop.load(.acquire) and e != .NODEV and e != .NOTCONN and e != .BADF) {
                    log.warn("gfs-fuse-sb read(/dev/fuse) exiting unexpectedly: {t} (buf_len={d})", .{ e, buf.len });
                }
                break;
            }

            stats.fuse_sideband_events.inc();
            const in_hdr = abi.decodePrefix(abi.fuse_in_header, buf[0..nrc]) orelse continue;
            const op = in_hdr.op();
            const body = buf[@sizeOf(abi.fuse_in_header)..nrc];
            if (op == .interrupt) {
                if (abi.decodePrefix(abi.fuse_interrupt_in, body)) |intr| {
                    if (self.coherence) |c| {
                        _ = c.cancelLockWaiter(self.io, intr.unique);
                    } else {
                        _ = self.local_locks.cancelWaiter(self.io, intr.unique);
                    }
                }
                continue;
            }
            if (op == .forget or op == .batch_forget) continue;
            if (op == .destroy) {
                const oh = abi.encode(abi.fuse_out_header{ .len = @sizeOf(abi.fuse_out_header), .@"error" = 0, .unique = in_hdr.unique });
                _ = linux.write(self.fuse_fd, &oh, oh.len);
                self.kernel_unmounted.store(true, .release);
                self.stop.store(true, .release);
                break;
            }
            const res = dispatchOpWith(self.fs, self.dispatchExtra(), self.io, self.gpa, in_hdr, body, body, reply_buf[@sizeOf(abi.fuse_out_header)..]);
            if (!res.no_reply) {
                const oh = abi.encode(res.header);
                @memcpy(reply_buf[0..oh.len], &oh);
                _ = linux.write(self.fuse_fd, reply_buf.ptr, oh.len + res.payload_len);
            }
        }
    }
};

fn performInitHandshake(fuse_fd: linux.fd_t) errors.Error!void {
    // Kernel `/dev/fuse` requires read buffer >= FUSE_MIN_READ_BUFFER (8192 bytes).
    var buf: [16384]u8 = undefined;
    const n = linux.read(fuse_fd, &buf, buf.len);
    const re = linux.errno(n);
    if (re != .SUCCESS) {
        log.err("FUSE_INIT read(/dev/fuse) failed: {t}", .{re});
        return errors.fromErrno(re);
    }
    if (n < @sizeOf(abi.fuse_in_header) + abi.fuse_init_in.CLASSICAL_LEN) {
        log.err("FUSE_INIT short read: {d} bytes", .{n});
        return error.WireMalformed;
    }
    const in_hdr = abi.decodePrefix(abi.fuse_in_header, buf[0..n]) orelse return error.WireMalformed;
    if (in_hdr.op() != .init) return error.WireMalformed;

    var init_in = abi.zeroed(abi.fuse_init_in);
    const body = buf[@sizeOf(abi.fuse_in_header)..n];
    const copy_len = @min(body.len, @sizeOf(abi.fuse_init_in));
    @memcpy(std.mem.asBytes(&init_in)[0..copy_len], body[0..copy_len]);
    const offered = init_in.folded();

    // Charter §1.2 & §3: refuse loud if stock Linux >= 7.4 buffer-pool UAPI is absent!
    if ((offered & abi.FUSE_HAS_IO_URING_BUFPOOL) == 0) {
        log.err("refusing mount: kernel did not offer FUSE_HAS_IO_URING_BUFPOOL (bit 43) — stock Linux >= 7.4 with CONFIG_FUSE_IO_URING=y is required", .{});
        return error.NotSupported;
    }

    const want: u64 =
        abi.FUSE_ASYNC_READ |
        abi.FUSE_POSIX_LOCKS |
        abi.FUSE_FLOCK_LOCKS |
        abi.FUSE_HAS_IOCTL_DIR |
        abi.FUSE_BIG_WRITES |
        abi.FUSE_DONT_MASK |
        abi.FUSE_POSIX_ACL |
        abi.FUSE_ATOMIC_O_TRUNC |
        abi.FUSE_EXPORT_SUPPORT |
        abi.FUSE_PARALLEL_DIROPS |
        abi.FUSE_MAX_PAGES |
        abi.FUSE_ABORT_ERROR |
        abi.FUSE_SETXATTR_EXT |
        abi.FUSE_HANDLE_KILLPRIV_V2 |
        abi.FUSE_INIT_EXT |
        abi.FUSE_OVER_IO_URING |
        abi.FUSE_HAS_IO_URING_BUFPOOL |
        abi.FUSE_HAS_SYNCFS;
    const negotiated = (offered & want) | abi.FUSE_INIT_EXT;

    var out = abi.zeroed(abi.fuse_init_out);
    out.major = abi.FUSE_KERNEL_VERSION;
    out.minor = @min(init_in.minor, abi.FUSE_KERNEL_MINOR_VERSION);
    out.max_readahead = init_in.max_readahead;
    out.flags = abi.flagsOf(negotiated);
    out.flags2 = abi.flags2Of(negotiated);
    out.max_background = 256;
    out.congestion_threshold = 192;
    out.max_write = MAX_WRITE_BYTES;
    out.time_gran = 1;
    out.max_pages = MAX_PAGES;

    const out_bytes = abi.encode(out);
    const hdr_bytes = abi.encode(abi.fuse_out_header{
        .len = @sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_init_out),
        .@"error" = 0,
        .unique = in_hdr.unique,
    });
    var frame: [@sizeOf(abi.fuse_out_header) + @sizeOf(abi.fuse_init_out)]u8 = undefined;
    @memcpy(frame[0..hdr_bytes.len], &hdr_bytes);
    @memcpy(frame[hdr_bytes.len..], &out_bytes);

    const wrc = linux.write(fuse_fd, &frame, frame.len);
    if (linux.errno(wrc) != .SUCCESS) return errors.fromErrno(linux.errno(wrc));
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const control = @import("../fs/control.zig");
const rbac = @import("../core/rbac.zig");
const backend_mod = @import("../backend/backend.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "FUSE dispatchOp exercises MKDIR, CREATE, WRITE, READ, READDIR, SETXATTR, GETXATTR, UNLINK, STATFS end-to-end" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x77));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "root-local",
        .mount_prefix = "/",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 1234, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    var reply: [4096]u8 = undefined;

    // 1. FUSE_CREATE "hello.txt"
    const cr_in = abi.encode(abi.fuse_create_in{ .flags = 0, .mode = 0o100644, .umask = 0, .open_flags = 0 });
    const cr_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.create),
        .unique = 1,
        .nodeid = keyspace.ROOT_INO,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &cr_in, "hello.txt\x00", &reply);
    try testing.expectEqual(@as(i32, 0), cr_res.header.@"error");
    const entry = abi.decodePrefix(abi.fuse_entry_out, reply[0..cr_res.payload_len]).?;
    try testing.expect(entry.nodeid > 1);

    // 2. FUSE_WRITE "dgfs-uring"
    const wr_in = abi.encode(abi.fuse_write_in{ .fh = entry.nodeid, .offset = 0, .size = 10, .write_flags = 0, .lock_owner = 0, .flags = 0, .padding = 0 });
    const wr_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.write),
        .unique = 2,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &wr_in, "dgfs-uring", &reply);
    try testing.expectEqual(@as(i32, 0), wr_res.header.@"error");
    const wr_out = abi.decodePrefix(abi.fuse_write_out, reply[0..wr_res.payload_len]).?;
    try testing.expectEqual(@as(u32, 10), wr_out.size);

    // 3. FUSE_READ back
    const rd_in = abi.encode(abi.fuse_read_in{ .fh = entry.nodeid, .offset = 0, .size = 64, .read_flags = 0, .lock_owner = 0, .flags = 0, .padding = 0 });
    const rd_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.read),
        .unique = 3,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &rd_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rd_res.header.@"error");
    try testing.expectEqualStrings("dgfs-uring", reply[0..rd_res.payload_len]);

    // 4. FUSE_STATFS
    const sf_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.statfs),
        .unique = 4,
        .nodeid = keyspace.ROOT_INO,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &.{}, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), sf_res.header.@"error");
    try testing.expectEqual(@as(u32, @sizeOf(abi.fuse_statfs_out)), sf_res.payload_len);

    // 4b. FUSE_LSEEK (SEEK_DATA=3, SEEK_HOLE=4, past-EOF -> ENXIO) & FUSE_COPY_FILE_RANGE
    const ls_hole_in = abi.encode(abi.fuse_lseek_in{ .fh = entry.nodeid, .offset = 0, .whence = 4, .padding = 0 });
    const ls_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.lseek),
        .unique = 40,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &ls_hole_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ls_res.header.@"error");
    const ls_out = abi.decodeExact(abi.fuse_lseek_out, reply[0..ls_res.payload_len]).?;
    try testing.expectEqual(@as(u64, 10), ls_out.offset);

    const ls_eof_in = abi.encode(abi.fuse_lseek_in{ .fh = entry.nodeid, .offset = 99, .whence = 3, .padding = 0 });
    const ls_eof = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.lseek),
        .unique = 41,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &ls_eof_in, &.{}, &reply);
    try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.NXIO))), ls_eof.header.@"error");

    const dst_st = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, keyspace.ROOT_INO, "copied.txt", 0o100644, 0);
    const cfr_in = abi.encode(abi.fuse_copy_file_range_in{
        .fh_in = entry.nodeid,
        .off_in = 0,
        .nodeid_out = dst_st.ino,
        .fh_out = dst_st.ino,
        .off_out = 0,
        .len = 10,
        .flags = 0,
    });
    const cfr_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.copy_file_range),
        .unique = 42,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &cfr_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), cfr_res.header.@"error");
    var cbuf: [32]u8 = undefined;
    const cn = try fs.read(io, dst_st.ino, 0, &cbuf);
    try testing.expectEqualStrings("dgfs-uring", cbuf[0..cn]);

    // 4c. FUSE_OPEN with O_TRUNC (FUSE_ATOMIC_O_TRUNC regression test!) truncates file to 0 bytes!
    const trunc_flags: u32 = @as(u32, @bitCast(linux.O{ .ACCMODE = .WRONLY, .TRUNC = true }));
    const open_trunc_in = abi.encode(abi.fuse_open_in{ .flags = trunc_flags, .open_flags = 0 });
    const ot_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 43,
        .nodeid = dst_st.ino,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &open_trunc_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ot_res.header.@"error");
    const after_trunc = try fs.getattr(io, dst_st.ino);
    try testing.expectEqual(@as(u64, 0), after_trunc.rec.size);

    // 5. FUSE_SETLK / FUSE_GETLK / FUSE_FLUSH through DispatchExtra
    var lm = coherence_mod.LockManager.init(gpa);
    defer lm.deinit();
    const extra: DispatchExtra = .{ .local_locks = &lm };

    const lk1 = abi.encode(abi.fuse_lk_in{
        .fh = entry.nodeid,
        .owner = 101,
        .lk = .{ .start = 0, .end = 63, .type = coherence_mod.locks.F_WRLCK, .pid = 4242 },
        .lk_flags = 0,
        .padding = 0,
    });
    const slk_res = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.setlk),
        .unique = 5,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &lk1, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), slk_res.header.@"error");

    const lk2 = abi.encode(abi.fuse_lk_in{
        .fh = entry.nodeid,
        .owner = 202,
        .lk = .{ .start = 10, .end = 20, .type = coherence_mod.locks.F_WRLCK, .pid = 4343 },
        .lk_flags = 0,
        .padding = 0,
    });
    const glk_res = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.getlk),
        .unique = 6,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 4343,
        .total_extlen = 0,
        .padding = 0,
    }, &lk2, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), glk_res.header.@"error");
    const glk_out = abi.decodePrefix(abi.fuse_lk_out, reply[0..glk_res.payload_len]).?;
    try testing.expectEqual(coherence_mod.locks.F_WRLCK, glk_out.lk.type);
    try testing.expectEqual(@as(u32, 4242), glk_out.lk.pid);

    const fl_in = abi.encode(abi.fuse_flush_in{ .fh = entry.nodeid, .unused = 0, .padding = 0, .lock_owner = 101 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.flush),
        .unique = 7,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &fl_in, &.{}, &reply);
    try testing.expect(!lm.hasAnyLocks());

    // 5b. fcntl34 OFD lock release regression: OFD locks arrive with lk_flags = 0 (stored in .posix
    //     keyed by struct file *), and close/exit releases them via FUSE_RELEASE with
    //     FUSE_RELEASE_FLOCK_UNLOCK + lock_owner!
    const ofd_owner: u64 = 0xCAFE_0001;
    const ofd_lk = abi.encode(abi.fuse_lk_in{
        .fh = entry.nodeid,
        .owner = ofd_owner,
        .lk = .{ .start = 0, .end = 0, .type = coherence_mod.locks.F_WRLCK, .pid = 0 },
        .lk_flags = 0,
        .padding = 0,
    });
    const ofd_res = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.setlk),
        .unique = 70,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &ofd_lk, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ofd_res.header.@"error");
    try testing.expect(lm.hasAnyLocks());

    const rel_in = abi.encode(abi.fuse_release_in{
        .fh = entry.nodeid,
        .flags = 0,
        .release_flags = abi.FUSE_RELEASE_FLOCK_UNLOCK,
        .lock_owner = ofd_owner,
    });
    const rel_res = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.release),
        .unique = 71,
        .nodeid = entry.nodeid,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &rel_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rel_res.header.@"error");
    try testing.expect(!lm.hasAnyLocks());

    // Virtual read-only `/.config` lookup, read, and write refusal (EROFS).
    const cfg_str = "{\"pd\":\"10.60.0.10:2379\",\"ns\":900,\"cluster_pubkey\":\"00\",\"principal_id\":100}\n";
    const vextra: DispatchExtra = .{ .config_json = cfg_str };
    const lk_cfg = dispatchOpWith(fs, vextra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.lookup),
        .unique = 8,
        .nodeid = keyspace.ROOT_INO,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &.{}, ".config\x00", &reply);
    try testing.expectEqual(@as(i32, 0), lk_cfg.header.@"error");
    const cfg_ent = abi.decodePrefix(abi.fuse_entry_out, reply[0..lk_cfg.payload_len]).?;
    try testing.expectEqual(VIRTUAL_CONFIG_INO, cfg_ent.nodeid);
    try testing.expectEqual(@as(u64, cfg_str.len), cfg_ent.attr.size);

    const rd_cfg_in = abi.encode(abi.fuse_read_in{
        .fh = VIRTUAL_CONFIG_INO,
        .offset = 0,
        .size = 256,
        .read_flags = 0,
        .lock_owner = 0,
        .flags = 0,
        .padding = 0,
    });
    const rd_cfg = dispatchOpWith(fs, vextra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.read),
        .unique = 9,
        .nodeid = VIRTUAL_CONFIG_INO,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &rd_cfg_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rd_cfg.header.@"error");
    try testing.expectEqualStrings(cfg_str, reply[0..rd_cfg.payload_len]);

    // Write open on virtual `/.config` MUST fail with -EROFS!
    const wopen_in = abi.encode(abi.fuse_open_in{ .flags = 1, .open_flags = 0 });
    const wopen_res = dispatchOpWith(fs, vextra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 10,
        .nodeid = VIRTUAL_CONFIG_INO,
        .uid = 1000,
        .gid = 1000,
        .pid = 4242,
        .total_extlen = 0,
        .padding = 0,
    }, &wopen_in, &.{}, &reply);
    try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.ROFS))), wopen_res.header.@"error");
}

test "flock07 regression: /dev/fuse sideband buffer satisfies kernel max_write + headers floor and retries ENOENT" {
    // Linux fuse_dev_do_read() rejects read(/dev/fuse) with -EINVAL whenever
    // nbytes < max(FUSE_MIN_READ_BUFFER, sizeof(fuse_in_header) + sizeof(fuse_write_in) + fc->max_write).
    const min_required: usize = @max(
        @as(usize, abi.FUSE_MIN_READ_BUFFER),
        @sizeOf(abi.fuse_in_header) + @sizeOf(abi.fuse_write_in) + @as(usize, MAX_WRITE_BYTES),
    );
    try testing.expect(FuseSession.sidebandReadBufLen() >= min_required);
    try testing.expect(FuseSession.isRetryableSidebandErrno(.INTR));
    try testing.expect(FuseSession.isRetryableSidebandErrno(.AGAIN));
    try testing.expect(FuseSession.isRetryableSidebandErrno(.NOENT));
    try testing.expect(!FuseSession.isRetryableSidebandErrno(.NODEV));
    try testing.expect(!FuseSession.isRetryableSidebandErrno(.INVAL));
}

test "setxattr03 regression: FUSE_IOCTL FS_IOC_GETFLAGS/SETFLAGS + FSGETXATTR/FSSETXATTR and EPERM on immutable/append xattrs" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x78));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x5E73, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const f_imm = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "imm", 0o100644, 0);
    const f_app = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "app", 0o100644, 0);

    var reply: [4096]u8 = undefined;
    const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
    const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
    const FS_APPEND_FL: u32 = 0x0000_0020;

    // 1. Non-root attempting FS_IOC_SETFLAGS(FS_IMMUTABLE_FL) MUST fail with -EPERM!
    var flag_bytes: [8]u8 = @splat(0);
    std.mem.writeInt(u32, flag_bytes[0..4], FS_IMMUTABLE_FL, .little);
    const set_imm_in = abi.encode(abi.fuse_ioctl_in{
        .fh = f_imm.ino,
        .flags = 0,
        .cmd = FS_IOC_SETFLAGS,
        .arg = 0,
        .in_size = 8,
        .out_size = 0,
    });
    const nonroot_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 1,
        .nodeid = f_imm.ino,
        .uid = 1000,
        .gid = 1000,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &set_imm_in, &flag_bytes, &reply);
    try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.PERM))), nonroot_res.header.@"error");

    // 2. Root sets FS_IMMUTABLE_FL via FS_IOC_SETFLAGS and reads it back via FS_IOC_GETFLAGS!
    const root_imm = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 2,
        .nodeid = f_imm.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &set_imm_in, &flag_bytes, &reply);
    try testing.expectEqual(@as(i32, 0), root_imm.header.@"error");

    const get_fl_in = abi.encode(abi.fuse_ioctl_in{
        .fh = f_imm.ino,
        .flags = 0,
        .cmd = FS_IOC_GETFLAGS,
        .arg = 0,
        .in_size = 0,
        .out_size = 8,
    });
    const got_imm = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 3,
        .nodeid = f_imm.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &get_fl_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), got_imm.header.@"error");
    try testing.expectEqual(@as(u32, @sizeOf(abi.fuse_ioctl_out) + 8), got_imm.payload_len);
    const out_fl = std.mem.readInt(u32, reply[@sizeOf(abi.fuse_ioctl_out)..][0..4], .little);
    try testing.expectEqual(FS_IMMUTABLE_FL, out_fl);

    // 3. setxattr on immutable file MUST fail with EPERM!
    try testing.expectError(error.PermissionDenied, fs.setxattr(io, f_imm.ino, "trusted.test", "v", 0));

    // 4. Root sets FS_APPEND_FL on f_app -> setxattr MUST ALSO fail with EPERM!
    std.mem.writeInt(u32, flag_bytes[0..4], FS_APPEND_FL, .little);
    const set_app_in = abi.encode(abi.fuse_ioctl_in{
        .fh = f_app.ino,
        .flags = 0,
        .cmd = FS_IOC_SETFLAGS,
        .arg = 0,
        .in_size = 8,
        .out_size = 0,
    });
    const root_app = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 4,
        .nodeid = f_app.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &set_app_in, &flag_bytes, &reply);
    try testing.expectEqual(@as(i32, 0), root_app.header.@"error");
    try testing.expectError(error.PermissionDenied, fs.setxattr(io, f_app.ino, "trusted.test", "v", 0));

    // 5. Unknown ioctl command MUST return -ENOTTY!
    const unk_in = abi.encode(abi.fuse_ioctl_in{
        .fh = f_imm.ino,
        .flags = 0,
        .cmd = 0xDEAD_BEEF,
        .arg = 0,
        .in_size = 0,
        .out_size = 0,
    });
    const unk_res = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 5,
        .nodeid = f_imm.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &unk_in, &.{}, &reply);
    try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.NOTTY))), unk_res.header.@"error");
}

test "generic/035 regression: open overwritten or removed directory stays stat-able (nlink==0) until releasedir" {
    const fsck_mod = @import("../fs/fsck.zig");
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x35));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0035, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const dir1 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "dir1", 0o755);
    const dir2 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "dir2", 0o755);

    var reply: [4096]u8 = undefined;

    // 1. Open dir2 via FUSE_OPENDIR.
    const open_in = abi.encode(abi.fuse_open_in{ .flags = 0, .open_flags = 0 });
    const od = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.opendir),
        .unique = 1,
        .nodeid = dir2.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &open_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), od.header.@"error");

    // 2. Overwrite open dir2 via rename(dir1 -> dir2).
    try fs.rename(io, keyspace.ROOT_INO, "dir1", keyspace.ROOT_INO, "dir2", 0);
    try testing.expectEqual(dir1.ino, (try fs.lookup(io, keyspace.ROOT_INO, "dir2")).ino);

    // 3. FUSE_GETATTR on still-open dir2 MUST succeed with nlink == 0!
    const ga_in = abi.encode(abi.fuse_getattr_in{ .getattr_flags = 0, .dummy = 0, .fh = dir2.ino });
    const ga = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.getattr),
        .unique = 2,
        .nodeid = dir2.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &ga_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ga.header.@"error");
    const attr_out = abi.decodePrefix(abi.fuse_attr_out, reply[0..ga.payload_len]).?;
    try testing.expectEqual(@as(u32, 0), attr_out.attr.nlink);

    // 4. readdir on unlinked open dir returns empty; creating inside it fails ENOENT.
    var rd = try fs.readdir(io, gpa, dir2.ino, 0, 64);
    defer rd.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), rd.entries.items.len);
    try testing.expectError(error.FileNotFound, fs.create(io, ctx, dir2.ino, "nope", 0o100644, 0));

    // Online fsck while open-unlinked dir is alive MUST report clean!
    const mid_rep = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expect(mid_rep.isClean());

    // 5. FUSE_RELEASEDIR reaps dir2 cleanly!
    const rel_in = abi.encode(abi.fuse_release_in{ .fh = dir2.ino, .flags = 0, .release_flags = 0, .lock_owner = 0 });
    const rd_rel = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.releasedir),
        .unique = 3,
        .nodeid = dir2.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &rel_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rd_rel.header.@"error");
    try testing.expectError(error.FileNotFound, fs.getattr(io, dir2.ino));

    // 6. Also verify open + rmdir stays stat-able (nlink==0) until releasedir!
    const dir3 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "dir3", 0o755);
    const od3 = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.opendir),
        .unique = 4,
        .nodeid = dir3.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &open_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), od3.header.@"error");
    try fs.rmdir(io, keyspace.ROOT_INO, "dir3");
    const st3 = try fs.getattr(io, dir3.ino);
    try testing.expectEqual(@as(u32, 0), st3.rec.nlink);
    const rel3 = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.releasedir),
        .unique = 5,
        .nodeid = dir3.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &rel_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rel3.header.@"error");
    try testing.expectError(error.FileNotFound, fs.getattr(io, dir3.ino));

    const end_rep = try fsck_mod.Fsck.init(gpa, fs).run(io, false);
    try testing.expect(end_rep.isClean());
}

test "generic/079 regression: FS_APPEND_FL open, setattr/utime, and append-only directory create semantics" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x79));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0079, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f_app = try fs.create(io, ctx, keyspace.ROOT_INO, "append-only.f", 0o100644, 0);
    const d_app = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "append-only.d", 0o755);
    try fs.setInodeFlags(io, f_app.ino, keyspace.INODE_FLAG_APPEND, null);
    try fs.setInodeFlags(io, d_app.ino, keyspace.INODE_FLAG_APPEND, null);

    var reply: [4096]u8 = undefined;
    const o_rdwr: u32 = @bitCast(linux.O{ .ACCMODE = .RDWR });
    const o_wronly: u32 = @bitCast(linux.O{ .ACCMODE = .WRONLY });
    const o_append: u32 = @bitCast(linux.O{ .APPEND = true });
    const o_trunc: u32 = @bitCast(linux.O{ .TRUNC = true });
    const eperm = -@as(i32, @intCast(@backingInt(linux.E.PERM)));

    // 1. open(O_RDWR), open(O_WRONLY), open(O_WRONLY|O_APPEND|O_TRUNC) on append-only file MUST fail -EPERM!
    for ([_]u32{ o_rdwr, o_wronly, o_rdwr | o_trunc, o_wronly | o_append | o_trunc }) |fl| {
        const oi = abi.encode(abi.fuse_open_in{ .flags = fl, .open_flags = 0 });
        const r = dispatchOp(fs, io, gpa, .{
            .len = 0,
            .opcode = @backingInt(abi.Opcode.open),
            .unique = 1,
            .nodeid = f_app.ino,
            .uid = 0,
            .gid = 0,
            .pid = 1,
            .total_extlen = 0,
            .padding = 0,
        }, &oi, &.{}, &reply);
        try testing.expectEqual(eperm, r.header.@"error");
    }

    // 2. open(O_WRONLY|O_APPEND) and open(O_RDONLY) MUST succeed!
    for ([_]u32{ o_wronly | o_append, 0 }) |fl| {
        const oi = abi.encode(abi.fuse_open_in{ .flags = fl, .open_flags = 0 });
        const r = dispatchOp(fs, io, gpa, .{
            .len = 0,
            .opcode = @backingInt(abi.Opcode.open),
            .unique = 2,
            .nodeid = f_app.ino,
            .uid = 0,
            .gid = 0,
            .pid = 1,
            .total_extlen = 0,
            .padding = 0,
        }, &oi, &.{}, &reply);
        try testing.expectEqual(@as(i32, 0), r.header.@"error");
        try fs.release(io, f_app.ino);
    }

    // 3. chmod/chown/explicit-utime on append-only file & dir MUST fail EPERM, while utime(NULL) MUST succeed!
    for ([_]u64{ f_app.ino, d_app.ino }) |ino| {
        try testing.expectError(error.PermissionDenied, fs.setattr(io, ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o777 }));
        try testing.expectError(error.PermissionDenied, fs.setattr(io, ino, .{ .valid = posix_fs.FATTR_UID, .uid = 1 }));
        try testing.expectError(error.PermissionDenied, fs.setattr(io, ino, .{
            .valid = posix_fs.FATTR_ATIME | posix_fs.FATTR_MTIME,
            .atime_ns = 0,
            .mtime_ns = 0,
        }));
        _ = try fs.setattr(io, ino, .{
            .valid = posix_fs.FATTR_ATIME | posix_fs.FATTR_ATIME_NOW | posix_fs.FATTR_MTIME | posix_fs.FATTR_MTIME_NOW,
        });
    }

    // 4. Append-only directory MUST allow creating new entries, while refusing unlink/rmdir/rename-out!
    const nf = try fs.create(io, ctx, d_app.ino, "newfile", 0o100666, 0);
    _ = try fs.mkdir(io, ctx, d_app.ino, "newdir", 0o777);
    _ = try fs.symlink(io, ctx, d_app.ino, "newsym", "newfile");
    try testing.expectError(error.PermissionDenied, fs.unlink(io, d_app.ino, "newfile"));
    try testing.expectError(error.PermissionDenied, fs.rmdir(io, d_app.ino, "newdir"));
    try testing.expectError(error.PermissionDenied, fs.rename(io, d_app.ino, "newfile", keyspace.ROOT_INO, "moved", 0));
    _ = nf;
}

test "generic/099 regression: POSIX ACL sync with mode, chmod, and default ACL inheritance overriding umask" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x99));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0099, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f1 = try fs.create(io, ctx, keyspace.ROOT_INO, "file1", 0o100644, 0);

    // Helper: encode Linux posix_acl_xattr (version=2 + entries (tag, perm, id)).
    const AclEntry = struct { tag: u16, perm: u16, id: u32 };
    const encodeAcl = struct {
        fn f(buf: []u8, entries: []const AclEntry) []const u8 {
            std.mem.writeInt(u32, buf[0..4], 2, .little);
            var pos: usize = 4;
            for (entries) |e| {
                std.mem.writeInt(u16, buf[pos..][0..2], e.tag, .little);
                std.mem.writeInt(u16, buf[pos + 2 ..][0..2], e.perm, .little);
                std.mem.writeInt(u32, buf[pos + 4 ..][0..4], e.id, .little);
                pos += 8;
            }
            return buf[0..pos];
        }
    }.f;

    var acl_buf: [128]u8 = undefined;
    // 1. Minimal ACL (u::r--, g::rwx, o::rw-) updates mode to 0476 and removes redundant access xattr!
    const min_acl = encodeAcl(&acl_buf, &.{
        .{ .tag = 0x01, .perm = 4, .id = 0xFFFF_FFFF },
        .{ .tag = 0x04, .perm = 7, .id = 0xFFFF_FFFF },
        .{ .tag = 0x20, .perm = 6, .id = 0xFFFF_FFFF },
    });
    try fs.setxattr(io, f1.ino, "system.posix_acl_access", min_acl, 0);
    try testing.expectEqual(@as(u32, 0o476), (try fs.getattr(io, f1.ino)).rec.mode & 0o777);
    try testing.expectError(error.NoAttribute, fs.getxattr(io, gpa, f1.ino, "system.posix_acl_access"));

    // 2. Extended ACL (u::---, u:1002:r-x, g::---, m::rwx, o::---) updates mode to 0070 and keeps xattr;
    //    subsequent chmod(0654) updates USER_OBJ=6, MASK=5, OTHER=4 inside the ACL xattr!
    const ext_acl = encodeAcl(&acl_buf, &.{
        .{ .tag = 0x01, .perm = 0, .id = 0xFFFF_FFFF },
        .{ .tag = 0x02, .perm = 5, .id = 1002 },
        .{ .tag = 0x04, .perm = 0, .id = 0xFFFF_FFFF },
        .{ .tag = 0x10, .perm = 7, .id = 0xFFFF_FFFF },
        .{ .tag = 0x20, .perm = 0, .id = 0xFFFF_FFFF },
    });
    try fs.setxattr(io, f1.ino, "system.posix_acl_access", ext_acl, 0);
    try testing.expectEqual(@as(u32, 0o070), (try fs.getattr(io, f1.ino)).rec.mode & 0o777);
    _ = try fs.setattr(io, f1.ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o654 });
    const after_chmod = try fs.getxattr(io, gpa, f1.ino, "system.posix_acl_access");
    defer gpa.free(after_chmod);
    try testing.expectEqual(@as(u16, 6), std.mem.readInt(u16, after_chmod[4 + 2 ..][0..2], .little)); // USER_OBJ
    try testing.expectEqual(@as(u16, 5), std.mem.readInt(u16, after_chmod[4 + 24 + 2 ..][0..2], .little)); // MASK
    try testing.expectEqual(@as(u16, 4), std.mem.readInt(u16, after_chmod[4 + 32 + 2 ..][0..2], .little)); // OTHER

    // 3. Default ACL on directory overrides caller umask (0722!) on FUSE_CREATE and propagates on FUSE_MKDIR!
    const acldir = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "acldir", 0o777);
    const def_acl = encodeAcl(&acl_buf, &.{
        .{ .tag = 0x01, .perm = 5, .id = 0xFFFF_FFFF },
        .{ .tag = 0x04, .perm = 4, .id = 0xFFFF_FFFF },
        .{ .tag = 0x20, .perm = 0, .id = 0xFFFF_FFFF },
    });
    try fs.setxattr(io, acldir.ino, "system.posix_acl_default", def_acl, 0);

    var reply: [4096]u8 = undefined;
    const cr_in = abi.encode(abi.fuse_create_in{ .flags = 0, .mode = 0o100666, .umask = 0o722, .open_flags = 0 });
    const cr = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.create),
        .unique = 10,
        .nodeid = acldir.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &cr_in, "file3\x00", &reply);
    try testing.expectEqual(@as(i32, 0), cr.header.@"error");
    const entry_f3 = abi.decodePrefix(abi.fuse_entry_out, reply[0..cr.payload_len]).?;
    try testing.expectEqual(@as(u32, 0o440), entry_f3.attr.mode & 0o777);
    try fs.release(io, entry_f3.nodeid);

    const mk_in = abi.encode(abi.fuse_mkdir_in{ .mode = 0o777, .umask = 0o022 });
    const mk = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.mkdir),
        .unique = 11,
        .nodeid = acldir.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &mk_in, "subdir\x00", &reply);
    try testing.expectEqual(@as(i32, 0), mk.header.@"error");
    const entry_sub = abi.decodePrefix(abi.fuse_entry_out, reply[0..mk.payload_len]).?;
    try testing.expectEqual(@as(u32, 0o540), entry_sub.attr.mode & 0o777);
    const sub_def = try fs.getxattr(io, gpa, entry_sub.nodeid, "system.posix_acl_default");
    defer gpa.free(sub_def);
    try testing.expectEqualSlices(u8, def_acl, sub_def);
}

test "generic/258 regression: pre-1970 negative timestamps and extreme timestamps round-trip without panic" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x58));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0258, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const f = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "ts.txt", 0o100644, 0);
    var reply: [4096]u8 = undefined;

    // Jan 1, 1960 = -315619200 seconds before UNIX epoch (+ 500ms atime nsec)!
    const sec_1960: i64 = -315_619_200;
    const sa_in = abi.encode(abi.fuse_setattr_in{
        .valid = posix_fs.FATTR_ATIME | posix_fs.FATTR_MTIME,
        .padding = 0,
        .fh = 0,
        .size = 0,
        .lock_owner = 0,
        .atime = @bitCast(sec_1960),
        .mtime = @bitCast(sec_1960),
        .ctime = 0,
        .atimensec = 500_000_000,
        .mtimensec = 0,
        .ctimensec = 0,
        .mode = 0,
        .unused4 = 0,
        .uid = 0,
        .gid = 0,
        .unused5 = 0,
    });
    const r = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.setattr),
        .unique = 1,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &sa_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r.header.@"error");
    const attr_out = abi.decodePrefix(abi.fuse_attr_out, reply[0..r.payload_len]).?;
    try testing.expectEqual(sec_1960, @as(i64, @bitCast(attr_out.attr.atime)));
    try testing.expectEqual(@as(u32, 500_000_000), attr_out.attr.atimensec);
    try testing.expectEqual(sec_1960, @as(i64, @bitCast(attr_out.attr.mtime)));
    try testing.expectEqual(@as(u32, 0), attr_out.attr.mtimensec);

    // Extreme signed min/max timestamps MUST clamp cleanly and never panic!
    _ = joinNs(@bitCast(@as(i64, std.math.minInt(i64))), 999_999_999);
    _ = joinNs(@bitCast(@as(i64, std.math.maxInt(i64))), 999_999_999);
}

test "generic/184 regression: root mount defaults allow device nodes and suid unless nodev/nosuid requested" {
    const def_flags = FuseSession.buildMountFlags(.{ .mountpoint = "/mnt/dgfs" });
    try testing.expectEqual(@as(u32, 0), def_flags & linux.MS.NODEV);
    try testing.expectEqual(@as(u32, 0), def_flags & linux.MS.NOSUID);
    const hard_flags = FuseSession.buildMountFlags(.{ .mountpoint = "/mnt/dgfs", .no_dev = true, .no_suid = true });
    try testing.expect((hard_flags & linux.MS.NODEV) != 0);
    try testing.expect((hard_flags & linux.MS.NOSUID) != 0);
}

test "generic/277 & generic/375 regressions: FS_NOATIME_FL + ctime update and FUSE_SETXATTR_ACL_KILL_SGID clears SGID" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x75));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0375, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, ctx, keyspace.ROOT_INO, "f277", 0o100644, 0);
    var reply: [4096]u8 = undefined;

    // 1. generic/277: FS_IOC_SETFLAGS(FS_NOATIME_FL = 0x80) persists and is returned by FS_IOC_GETFLAGS!
    const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
    const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
    const FS_NOATIME_FL: u32 = 0x0000_0080;
    var fl_bytes: [8]u8 = @splat(0);
    std.mem.writeInt(u32, fl_bytes[0..4], FS_NOATIME_FL, .little);
    const set_in = abi.encode(abi.fuse_ioctl_in{ .fh = f.ino, .flags = 0, .cmd = FS_IOC_SETFLAGS, .arg = 0, .in_size = 8, .out_size = 0 });
    const r_set = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 1,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &set_in, &fl_bytes, &reply);
    try testing.expectEqual(@as(i32, 0), r_set.header.@"error");

    const get_in = abi.encode(abi.fuse_ioctl_in{ .fh = f.ino, .flags = 0, .cmd = FS_IOC_GETFLAGS, .arg = 0, .in_size = 0, .out_size = 8 });
    const r_get = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 2,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &get_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r_get.header.@"error");
    const got_fl = std.mem.readInt(u32, reply[@sizeOf(abi.fuse_ioctl_out)..][0..4], .little);
    try testing.expectEqual(FS_NOATIME_FL, got_fl);

    // 2. generic/375: FUSE_SETXATTR("system.posix_acl_access") with FUSE_SETXATTR_ACL_KILL_SGID
    //    MUST clear S_ISGID on both regular file and directory, while preserving it without the flag!
    const f375 = try fs.create(io, ctx, keyspace.ROOT_INO, "f375", 0o102755, 0);
    const d375 = try fs.mkdir(io, ctx, keyspace.ROOT_INO, "d375", 0o2755);
    var min_acl: [28]u8 = undefined;
    std.mem.writeInt(u32, min_acl[0..4], 2, .little);
    std.mem.writeInt(u16, min_acl[4..6], 0x01, .little);
    std.mem.writeInt(u16, min_acl[6..8], 7, .little);
    std.mem.writeInt(u32, min_acl[8..12], 0xFFFF_FFFF, .little);
    std.mem.writeInt(u16, min_acl[12..14], 0x04, .little);
    std.mem.writeInt(u16, min_acl[14..16], 7, .little);
    std.mem.writeInt(u32, min_acl[16..20], 0xFFFF_FFFF, .little);
    std.mem.writeInt(u16, min_acl[20..22], 0x20, .little);
    std.mem.writeInt(u16, min_acl[22..24], 7, .little);
    std.mem.writeInt(u32, min_acl[24..28], 0xFFFF_FFFF, .little);

    const xname = "system.posix_acl_access\x00";
    var payload: [xname.len + min_acl.len]u8 = undefined;
    @memcpy(payload[0..xname.len], xname);
    @memcpy(payload[xname.len..], &min_acl);

    for ([_]u64{ f375.ino, d375.ino }) |ino| {
        // Without KILL_SGID -> S_ISGID remains set (0o2777).
        var sx_keep: [16]u8 = @splat(0);
        std.mem.writeInt(u32, sx_keep[0..4], min_acl.len, .little);
        const rk = dispatchOp(fs, io, gpa, .{
            .len = 0,
            .opcode = @backingInt(abi.Opcode.setxattr),
            .unique = 3,
            .nodeid = ino,
            .uid = 100,
            .gid = 100,
            .pid = 1,
            .total_extlen = 0,
            .padding = 0,
        }, &sx_keep, &payload, &reply);
        try testing.expectEqual(@as(i32, 0), rk.header.@"error");
        try testing.expectEqual(@as(u32, 0o2777), (try fs.getattr(io, ino)).rec.mode & 0o7777);

        // With FUSE_SETXATTR_ACL_KILL_SGID -> S_ISGID MUST be cleared (0o0777)!
        var sx_kill: [16]u8 = @splat(0);
        std.mem.writeInt(u32, sx_kill[0..4], min_acl.len, .little);
        std.mem.writeInt(u32, sx_kill[8..12], abi.FUSE_SETXATTR_ACL_KILL_SGID, .little);
        const rkill = dispatchOp(fs, io, gpa, .{
            .len = 0,
            .opcode = @backingInt(abi.Opcode.setxattr),
            .unique = 4,
            .nodeid = ino,
            .uid = 100,
            .gid = 101,
            .pid = 1,
            .total_extlen = 0,
            .padding = 0,
        }, &sx_kill, &payload, &reply);
        try testing.expectEqual(@as(i32, 0), rkill.header.@"error");
        try testing.expectEqual(@as(u32, 0o0777), (try fs.getattr(io, ino)).rec.mode & 0o7777);
    }
}

test "FS_IOC_SETFLAGS/FSSETXATTR reject unsupported flags with EOPNOTSUPP and FUSE_STATX reports btime and attributes (generic/424)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x42));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0424, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, ctx, keyspace.ROOT_INO, "f424", 0o100644, 0);
    var reply: [4096]u8 = undefined;

    const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
    const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;
    const FS_COMPR_FL: u32 = 0x0000_0004;
    const FS_IMMUTABLE_FL: u32 = 0x0000_0010;
    const FS_APPEND_FL: u32 = 0x0000_0020;
    const FS_NODUMP_FL: u32 = 0x0000_0040;

    // 1. Unsupported flags (+c, +d) MUST fail with -EOPNOTSUPP, never silently succeed!
    for ([_]u32{ FS_COMPR_FL, FS_NODUMP_FL, FS_APPEND_FL | FS_COMPR_FL }) |bad_fl| {
        var fl_bytes: [8]u8 = @splat(0);
        std.mem.writeInt(u32, fl_bytes[0..4], bad_fl, .little);
        const set_in = abi.encode(abi.fuse_ioctl_in{ .fh = f.ino, .flags = 0, .cmd = FS_IOC_SETFLAGS, .arg = 0, .in_size = 8, .out_size = 0 });
        const r = dispatchOp(fs, io, gpa, .{
            .len = 0,
            .opcode = @backingInt(abi.Opcode.ioctl),
            .unique = 1,
            .nodeid = f.ino,
            .uid = 0,
            .gid = 0,
            .pid = 1,
            .total_extlen = 0,
            .padding = 0,
        }, &set_in, &fl_bytes, &reply);
        try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.OPNOTSUPP))), r.header.@"error");
    }

    // Unsupported FS_IOC_FSSETXATTR bit (FS_XFLAG_SYNC = 0x20) MUST also fail with -EOPNOTSUPP!
    var fx_bad: [28]u8 = @splat(0);
    std.mem.writeInt(u32, fx_bad[0..4], 0x0000_0020, .little);
    const fsset_in = abi.encode(abi.fuse_ioctl_in{ .fh = f.ino, .flags = 0, .cmd = FS_IOC_FSSETXATTR, .arg = 0, .in_size = 28, .out_size = 0 });
    const r_fx = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 2,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &fsset_in, &fx_bad, &reply);
    try testing.expectEqual(-@as(i32, @intCast(@backingInt(linux.E.OPNOTSUPP))), r_fx.header.@"error");

    // 2. Supported flags (+a, +i) succeed and are reflected by FUSE_STATX along with btime!
    var good_fl: [8]u8 = @splat(0);
    std.mem.writeInt(u32, good_fl[0..4], FS_IMMUTABLE_FL | FS_APPEND_FL, .little);
    const set_good = abi.encode(abi.fuse_ioctl_in{ .fh = f.ino, .flags = 0, .cmd = FS_IOC_SETFLAGS, .arg = 0, .in_size = 8, .out_size = 0 });
    const r_good = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.ioctl),
        .unique = 3,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &set_good, &good_fl, &reply);
    try testing.expectEqual(@as(i32, 0), r_good.header.@"error");

    const sx_in = abi.encode(abi.fuse_statx_in{ .getattr_flags = 0, .reserved = 0, .fh = 0, .sx_flags = 0, .sx_mask = 0x0fff });
    const r_sx = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.statx),
        .unique = 4,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &sx_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r_sx.header.@"error");
    try testing.expectEqual(@as(u32, @sizeOf(abi.fuse_statx_out)), r_sx.payload_len);
    const sx_out = abi.decodeExact(abi.fuse_statx_out, reply[0..r_sx.payload_len]).?;
    const STATX_BASIC_STATS: u32 = 0x0000_07ff;
    const STATX_BTIME: u32 = 0x0000_0800;
    const STATX_ATTR_IMMUTABLE: u64 = 0x0000_0010;
    const STATX_ATTR_APPEND: u64 = 0x0000_0020;
    try testing.expectEqual(STATX_BASIC_STATS | STATX_BTIME, sx_out.stat.mask);
    try testing.expectEqual(STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND, sx_out.stat.attributes);
    try testing.expectEqual(STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND, sx_out.stat.attributes_mask);
    try testing.expectEqual(f.ino, sx_out.stat.ino);
    try testing.expect(sx_out.stat.btime.tv_sec > 0);
}

test "OFD locks release on bare FUSE_RELEASE(fh) without FUSE_RELEASE_FLOCK_UNLOCK and never clobber sibling POSIX locks (generic/478)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x48));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0478, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    var lm = coherence_mod.LockManager.init(gpa);
    defer lm.deinit();
    var ft = FhLockTracker.init(gpa);
    defer ft.deinit();
    const extra: DispatchExtra = .{ .local_locks = &lm, .fh_locks = &ft };

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, ctx, keyspace.ROOT_INO, "ofd478", 0o100644, 0);
    var reply: [4096]u8 = undefined;

    // 1. Two FUSE_OPENs on the same inode MUST return distinct per-open `fh` values!
    const oi = abi.encode(abi.fuse_open_in{ .flags = 2, .open_flags = 0 });
    const ro1 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 1,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 10,
        .total_extlen = 0,
        .padding = 0,
    }, &oi, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ro1.header.@"error");
    const fh1 = abi.decodeExact(abi.fuse_open_out, reply[0..ro1.payload_len]).?.fh;

    const ro2 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 2,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 20,
        .total_extlen = 0,
        .padding = 0,
    }, &oi, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ro2.header.@"error");
    const fh2 = abi.decodeExact(abi.fuse_open_out, reply[0..ro2.payload_len]).?.fh;
    try testing.expect(fh1 != fh2);

    // 2. Acquire OFD WRLCK on fh1 (lk_flags=0, owner=H(file1)=0xAA11).
    const lk_acq = abi.encode(abi.fuse_lk_in{
        .fh = fh1,
        .owner = 0xAA11,
        .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_WRLCK, .pid = 10 },
        .lk_flags = 0,
        .padding = 0,
    });
    const r_acq = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.setlkw),
        .unique = 3,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 10,
        .total_extlen = 0,
        .padding = 0,
    }, &lk_acq, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r_acq.header.@"error");

    // 3. FUSE_FLUSH from dup/child close (lock_owner=H(files)=0xBB22 != 0xAA11) MUST keep OFD lock held!
    const fl_in = abi.encode(abi.fuse_flush_in{ .fh = fh1, .unused = 0, .padding = 0, .lock_owner = 0xBB22 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.flush),
        .unique = 4,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 11,
        .total_extlen = 0,
        .padding = 0,
    }, &fl_in, &.{}, &reply);

    const lk_get = abi.encode(abi.fuse_lk_in{
        .fh = fh2,
        .owner = 0xAA22,
        .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_WRLCK, .pid = 20 },
        .lk_flags = 0,
        .padding = 0,
    });
    const r_g1 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.getlk),
        .unique = 5,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 20,
        .total_extlen = 0,
        .padding = 0,
    }, &lk_get, &.{}, &reply);
    try testing.expectEqual(coherence_mod.locks.F_WRLCK, abi.decodeExact(abi.fuse_lk_out, reply[0..r_g1.payload_len]).?.lk.type);

    // 4. Bare FUSE_RELEASE(fh=fh1, release_flags=0, lock_owner=0) MUST release OFD lock!
    const rel1 = abi.encode(abi.fuse_release_in{ .fh = fh1, .flags = 2, .release_flags = 0, .lock_owner = 0 });
    const r_rel1 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.release),
        .unique = 6,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 10,
        .total_extlen = 0,
        .padding = 0,
    }, &rel1, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r_rel1.header.@"error");

    const r_g2 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.getlk),
        .unique = 7,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 20,
        .total_extlen = 0,
        .padding = 0,
    }, &lk_get, &.{}, &reply);
    try testing.expectEqual(coherence_mod.locks.F_UNLCK, abi.decodeExact(abi.fuse_lk_out, reply[0..r_g2.payload_len]).?.lk.type);

    // 5. Sibling POSIX-lock safety: POSIX lock acquired on fh3, flushed on close(fd3), re-acquired on fh4;
    //    delayed FUSE_RELEASE(fh3) MUST NOT clobber fh4's POSIX lock!
    const ro3 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 8,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 30,
        .total_extlen = 0,
        .padding = 0,
    }, &oi, &.{}, &reply);
    const fh3 = abi.decodeExact(abi.fuse_open_out, reply[0..ro3.payload_len]).?.fh;
    const ro4 = dispatchOpWith(fs, extra, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.open),
        .unique = 9,
        .nodeid = f.ino,
        .uid = 0,
        .gid = 0,
        .pid = 30,
        .total_extlen = 0,
        .padding = 0,
    }, &oi, &.{}, &reply);
    const fh4 = abi.decodeExact(abi.fuse_open_out, reply[0..ro4.payload_len]).?.fh;

    const lk_p3 = abi.encode(abi.fuse_lk_in{ .fh = fh3, .owner = 0xCC33, .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_WRLCK, .pid = 30 }, .lk_flags = 0, .padding = 0 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.setlk), .unique = 10, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 30, .total_extlen = 0, .padding = 0 }, &lk_p3, &.{}, &reply);
    const fl_p3 = abi.encode(abi.fuse_flush_in{ .fh = fh3, .unused = 0, .padding = 0, .lock_owner = 0xCC33 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.flush), .unique = 11, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 30, .total_extlen = 0, .padding = 0 }, &fl_p3, &.{}, &reply);

    const lk_p4 = abi.encode(abi.fuse_lk_in{ .fh = fh4, .owner = 0xCC33, .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_WRLCK, .pid = 30 }, .lk_flags = 0, .padding = 0 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.setlk), .unique = 12, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 30, .total_extlen = 0, .padding = 0 }, &lk_p4, &.{}, &reply);

    // Delayed release of fh3 (e.g. child finally closes inherited fd3) MUST NOT release fh4's lock!
    const rel3 = abi.encode(abi.fuse_release_in{ .fh = fh3, .flags = 2, .release_flags = 0, .lock_owner = 0 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.release), .unique = 13, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 31, .total_extlen = 0, .padding = 0 }, &rel3, &.{}, &reply);

    const r_g3 = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.getlk), .unique = 14, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 20, .total_extlen = 0, .padding = 0 }, &lk_get, &.{}, &reply);
    try testing.expectEqual(coherence_mod.locks.F_WRLCK, abi.decodeExact(abi.fuse_lk_out, reply[0..r_g3.payload_len]).?.lk.type);

    // Release remaining open fds cleanly.
    const rel4 = abi.encode(abi.fuse_release_in{ .fh = fh4, .flags = 2, .release_flags = 0, .lock_owner = 0 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.release), .unique = 15, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 30, .total_extlen = 0, .padding = 0 }, &rel4, &.{}, &reply);
    const rel2 = abi.encode(abi.fuse_release_in{ .fh = fh2, .flags = 2, .release_flags = 0, .lock_owner = 0 });
    _ = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.release), .unique = 16, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 20, .total_extlen = 0, .padding = 0 }, &rel2, &.{}, &reply);
}

test "FUSE_FALLOCATE (falloc/fpunch/fzero) drops SUID/SGID for unprivileged callers and preserves for root (generic/683, 684, 685)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x83));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "loc683",
        .mount_prefix = "/",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0683, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const root_ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f = try fs.create(io, root_ctx, keyspace.ROOT_INO, "f683", 0o100666, 0);
    var zeros: [16384]u8 = @splat(0x58);
    _ = try fs.write(io, f.ino, 0, &zeros, false);

    var reply: [4096]u8 = undefined;
    const modes_to_test = [_]u32{
        0, // falloc
        posix_fs.FALLOC_FL_PUNCH_HOLE | posix_fs.FALLOC_FL_KEEP_SIZE, // fpunch
        posix_fs.FALLOC_FL_ZERO_RANGE, // fzero
    };

    for (modes_to_test) |fa_mode| {
        const fa_in = abi.encode(abi.fuse_fallocate_in{ .fh = f.ino, .offset = 4096, .length = 4096, .mode = fa_mode, .padding = 0 });

        // 1. Unprivileged user on root:root 6666 (non-exec!) -> MUST clear BOTH SUID and SGID -> 0666!
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_UID | posix_fs.FATTR_GID, .uid = 0, .gid = 0 });
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o6666 });
        const r1 = dispatchOp(fs, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.fallocate), .unique = 1, .nodeid = f.ino, .uid = 1000, .gid = 1000, .pid = 2, .total_extlen = 0, .padding = 0 }, &fa_in, &.{}, &reply);
        try testing.expectEqual(@as(i32, 0), r1.header.@"error");
        try testing.expectEqual(@as(u32, 0o0666), (try fs.getattr(io, f.ino)).rec.mode & 0o7777);

        // 2. Unprivileged user on root:root 2676 (group-exec sgid) -> MUST become 0676!
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o2676 });
        const r2 = dispatchOp(fs, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.fallocate), .unique = 2, .nodeid = f.ino, .uid = 1000, .gid = 1000, .pid = 2, .total_extlen = 0, .padding = 0 }, &fa_in, &.{}, &reply);
        try testing.expectEqual(@as(i32, 0), r2.header.@"error");
        try testing.expectEqual(@as(u32, 0o0676), (try fs.getattr(io, f.ino)).rec.mode & 0o7777);

        // 3. Root on 6666 -> MUST preserve 6666!
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o6666 });
        const r3 = dispatchOp(fs, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.fallocate), .unique = 3, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 1, .total_extlen = 0, .padding = 0 }, &fa_in, &.{}, &reply);
        try testing.expectEqual(@as(i32, 0), r3.header.@"error");
        try testing.expectEqual(@as(u32, 0o6666), (try fs.getattr(io, f.ino)).rec.mode & 0o7777);

        // 4. Unprivileged user in SAME group on non-group-exec 2666 -> preserves 2666 (Linux 6.2+ rule)!
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_MODE | posix_fs.FATTR_GID, .mode = 0o2666, .gid = 1000 });
        _ = try fs.setattr(io, f.ino, .{ .valid = posix_fs.FATTR_MODE, .mode = 0o2666 });
        const r4 = dispatchOp(fs, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.fallocate), .unique = 4, .nodeid = f.ino, .uid = 1000, .gid = 1000, .pid = 2, .total_extlen = 0, .padding = 0 }, &fa_in, &.{}, &reply);
        try testing.expectEqual(@as(i32, 0), r4.header.@"error");
        try testing.expectEqual(@as(u32, 0o2666), (try fs.getattr(io, f.ino)).rec.mode & 0o7777);
    }
}

test "FUSE_STATFS reports real MountedBackend capacity instead of hardcoded 2 TiB (generic/103)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    const KernelStatFs = extern struct {
        f_type: isize,
        f_bsize: isize,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_fsid: [2]i32,
        f_namelen: isize,
        f_frsize: isize,
        f_flags: isize,
        f_spare: [4]isize,
    };
    var kst: KernelStatFs = std.mem.zeroes(KernelStatFs);
    const sfs_rc = linux.syscall2(.fstatfs, @as(usize, @intCast(tmp.dir.handle)), @intFromPtr(&kst));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(sfs_rc));
    const unit: u64 = if (kst.f_frsize > 0) @intCast(kst.f_frsize) else @intCast(kst.f_bsize);
    const expected_blocks: u64 = @intCast((@as(u128, kst.f_blocks) * @as(u128, unit)) / 4096);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x13));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "loc103",
        .mount_prefix = "/",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0103, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    var reply: [4096]u8 = undefined;
    const r = dispatchOp(fs, io, gpa, .{
        .len = 0,
        .opcode = @backingInt(abi.Opcode.statfs),
        .unique = 1,
        .nodeid = keyspace.ROOT_INO,
        .uid = 0,
        .gid = 0,
        .pid = 1,
        .total_extlen = 0,
        .padding = 0,
    }, &.{}, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), r.header.@"error");
    const out = abi.decodeExact(abi.fuse_statfs_out, reply[0..r.payload_len]).?;
    try testing.expectEqual(expected_blocks, out.st.blocks);
}

test "FUSE_GETLK linearizes against async FUSE_RELEASE after FUSE_FLUSH of OFD-locked fd (generic/478)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x79));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x4782, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    var lm = coherence_mod.LockManager.init(gpa);
    defer lm.deinit();
    var ft = FhLockTracker.init(gpa);
    defer ft.deinit();
    const extra: DispatchExtra = .{ .local_locks = &lm, .fh_locks = &ft };

    const f = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "ofd478", 0o100644, 0);
    var reply: [4096]u8 = undefined;

    // 1. Open fh1, acquire OFD RDLOCK [0..9].
    const oi = abi.encode(abi.fuse_open_in{ .flags = 2, .open_flags = 0 });
    const ro1 = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.open), .unique = 1, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 10, .total_extlen = 0, .padding = 0 }, &oi, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), ro1.header.@"error");
    const fh1 = abi.decodeExact(abi.fuse_open_out, reply[0..ro1.payload_len]).?.fh;

    const lk_rd = abi.encode(abi.fuse_lk_in{
        .fh = fh1,
        .owner = 0x1111_AAAA, // OFD owner (struct file *)
        .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_RDLCK, .pid = 0 },
        .lk_flags = 0,
        .padding = 0,
    });
    const rs = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.setlk), .unique = 2, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 10, .total_extlen = 0, .padding = 0 }, &lk_rd, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rs.header.@"error");

    // 2. Simulate dup()+close(): FUSE_FLUSH fires with files_struct owner (0x9999), NO FUSE_RELEASE!
    const fl_in = abi.encode(abi.fuse_flush_in{ .fh = fh1, .unused = 0, .padding = 0, .lock_owner = 0x9999 });
    const rfl1 = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.flush), .unique = 3, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 10, .total_extlen = 0, .padding = 0 }, &fl_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rfl1.header.@"error");

    const lk_probe = abi.encode(abi.fuse_lk_in{
        .fh = 999,
        .owner = 0x2222_BBBB,
        .lk = .{ .start = 0, .end = 9, .type = coherence_mod.locks.F_WRLCK, .pid = 0 },
        .lk_flags = 0,
        .padding = 0,
    });
    const rg_dup = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.getlk), .unique = 4, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 20, .total_extlen = 0, .padding = 0 }, &lk_probe, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rg_dup.header.@"error");
    const out_dup = abi.decodeExact(abi.fuse_lk_out, reply[0..rg_dup.payload_len]).?;
    try testing.expectEqual(coherence_mod.locks.F_RDLCK, out_dup.lk.type);

    // 3. Simulate CLONE_FILES final close(): FUSE_FLUSH returns, then async FUSE_RELEASE lands 1ms later on another lane!
    const rfl2 = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.flush), .unique = 5, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 10, .total_extlen = 0, .padding = 0 }, &fl_in, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rfl2.header.@"error");

    const RelCtx = struct {
        fs: *posix_fs.PosixFs,
        extra: DispatchExtra,
        ino: u64,
        fh: u64,
        fn run(c: *@This()) void {
            testing.io.sleep(Io.Duration.fromMilliseconds(1), .awake) catch {};
            var rbuf: [256]u8 = undefined;
            const rel = abi.encode(abi.fuse_release_in{ .fh = c.fh, .flags = 2, .release_flags = 0, .lock_owner = 0 });
            _ = dispatchOpWith(c.fs, c.extra, testing.io, testing.allocator, .{ .len = 0, .opcode = @backingInt(abi.Opcode.release), .unique = 6, .nodeid = c.ino, .uid = 0, .gid = 0, .pid = 10, .total_extlen = 0, .padding = 0 }, &rel, &.{}, &rbuf);
        }
    };
    var rctx: RelCtx = .{ .fs = fs, .extra = extra, .ino = f.ino, .fh = fh1 };
    const th = try std.Thread.spawn(.{}, RelCtx.run, .{&rctx});
    defer th.join();

    // Immediate FUSE_GETLK MUST wait for the in-flight async FUSE_RELEASE and see F_UNLCK!
    const rg_fin = dispatchOpWith(fs, extra, io, gpa, .{ .len = 0, .opcode = @backingInt(abi.Opcode.getlk), .unique = 7, .nodeid = f.ino, .uid = 0, .gid = 0, .pid = 20, .total_extlen = 0, .padding = 0 }, &lk_probe, &.{}, &reply);
    try testing.expectEqual(@as(i32, 0), rg_fin.header.@"error");
    const out_fin = abi.decodeExact(abi.fuse_lk_out, reply[0..rg_fin.payload_len]).?;
    try testing.expectEqual(coherence_mod.locks.F_UNLCK, out_fin.lk.type);
}
