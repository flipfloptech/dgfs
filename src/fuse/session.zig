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
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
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
pub const DEFAULT_DEPTH: u32 = 8;
pub const MAX_WRITE_BYTES: u32 = 1024 * 1024; // 1 MiB (256 * 4 KiB pages)
pub const MAX_PAGES: u16 = 256;
pub const PAYLOAD_SZ: u32 = MAX_WRITE_BYTES;
pub const HEADER_STRIDE: usize = @sizeOf(abi.fuse_uring_req_header);

const RegIov = extern struct { base: ?[*]u8, len: usize };

comptime {
    std.debug.assert(HEADER_STRIDE == 288);
    std.debug.assert(@sizeOf(RegIov) == @sizeOf(std.posix.iovec));
}

pub const MountConfig = struct {
    mountpoint: []const u8,
    read_only: bool = false,
    allow_other: bool = true,
    depth: u32 = DEFAULT_DEPTH,
    coherence: ?*coherence_mod.CoherenceNode = null,
};

pub const DispatchExtra = struct {
    coherence: ?*coherence_mod.CoherenceNode = null,
    local_locks: ?*coherence_mod.LockManager = null,
};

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

fn splitNs(ns: i64) struct { sec: u64, nsec: u32 } {
    if (ns <= 0) return .{ .sec = 0, .nsec = 0 };
    const u: u64 = @intCast(ns);
    return .{ .sec = u / std.time.ns_per_s, .nsec = @intCast(u % std.time.ns_per_s) };
}

fn joinNs(sec: u64, nsec: u32) i64 {
    return @as(i64, @intCast(sec)) * std.time.ns_per_s + @as(i64, nsec);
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
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .ms, .whole_file);
            const st = try fs.lookup(io, in_hdr.nodeid, name_pair.s);
            if (extra.coherence) |c| try c.acquireToken(io, st.ino, .ms, .whole_file);
            const entry = fuseEntryFromStat(st);
            break :blk writeReplyStruct(reply_payload, entry);
        },
        .getattr => blk: {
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
        .setattr => blk: {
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
            const st = try fs.mkdir(io, caller, in_hdr.nodeid, np.s, mk.mode & ~mk.umask);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .mknod => blk: {
            const mn = abi.decodePrefix(abi.fuse_mknod_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.create(io, caller, in_hdr.nodeid, np.s, mn.mode & ~mn.umask, mn.rdev);
            break :blk writeReplyStruct(reply_payload, fuseEntryFromStat(st));
        },
        .create => blk: {
            const cr = abi.decodePrefix(abi.fuse_create_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            const st = try fs.create(io, caller, in_hdr.nodeid, np.s, cr.mode & ~cr.umask, 0);
            try fs.open(io, st.ino, true);
            const entry = fuseEntryFromStat(st);
            const open_out: abi.fuse_open_out = .{ .fh = st.ino, .open_flags = 0, .backing_id = 0 };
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
            const is_trunc = (oi.flags & o_trunc_bit) != 0;
            const is_write = (acc == 1 or acc == 2 or is_trunc);
            try fs.open(io, in_hdr.nodeid, is_write);
            if (is_trunc) {
                // FUSE_ATOMIC_O_TRUNC: truncate to 0 atomically inside FUSE_OPEN!
                if (extra.coherence) |c| {
                    try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
                    try c.acquireToken(io, in_hdr.nodeid, .dw, .whole_file);
                }
                _ = try fs.setattr(io, in_hdr.nodeid, .{ .valid = posix_fs.FATTR_SIZE, .size = 0 });
            }
            const open_out: abi.fuse_open_out = .{ .fh = in_hdr.nodeid, .open_flags = 0, .backing_id = 0 };
            break :blk writeReplyStruct(reply_payload, open_out);
        },
        .opendir => blk: {
            _ = try fs.getattr(io, in_hdr.nodeid);
            const open_out: abi.fuse_open_out = .{ .fh = in_hdr.nodeid, .open_flags = 0, .backing_id = 0 };
            break :blk writeReplyStruct(reply_payload, open_out);
        },
        .read => blk: {
            const rd = abi.decodePrefix(abi.fuse_read_in, op_in) orelse break :blk error.InvalidArgument;
            if (extra.coherence) |c| try c.acquireToken(io, in_hdr.nodeid, .dr, .{ .start = rd.offset, .end = rd.offset +| rd.size });
            const want: usize = @min(@as(usize, rd.size), reply_payload.len);
            const n = try fs.read(io, in_hdr.nodeid, rd.offset, reply_payload[0..want]);
            break :blk @intCast(n);
        },
        .write => blk: {
            const wr = abi.decodePrefix(abi.fuse_write_in, op_in) orelse break :blk error.InvalidArgument;
            if (wr.size > req_payload.len) break :blk error.InvalidArgument;
            if (extra.coherence) |c| {
                try c.acquireToken(io, in_hdr.nodeid, .dw, .{ .start = wr.offset, .end = wr.offset +| wr.size });
                try c.acquireToken(io, in_hdr.nodeid, .mx, .whole_file);
            }
            const kill_priv = (wr.write_flags & abi.FUSE_WRITE_KILL_SUIDGID) != 0;
            const n = try fs.write(io, in_hdr.nodeid, wr.offset, req_payload[0..wr.size], kill_priv);
            const out: abi.fuse_write_out = .{ .size = @intCast(n), .padding = 0 };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .flush => blk: {
            if (abi.decodePrefix(abi.fuse_flush_in, op_in)) |fl| {
                if (extra.coherence) |c| {
                    c.unlockOwner(io, in_hdr.nodeid, .posix, fl.lock_owner);
                } else if (extra.local_locks) |lm| {
                    lm.unlockOwner(io, in_hdr.nodeid, .posix, .{ .member_id = 0, .owner_id = fl.lock_owner });
                }
            }
            break :blk 0;
        },
        .getlk => blk: {
            const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse break :blk error.InvalidArgument;
            const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
            const res = if (extra.coherence) |c|
                try c.getLock(io, in_hdr.nodeid, req)
            else if (extra.local_locks) |lm|
                lm.getLock(io, in_hdr.nodeid, req)
            else
                break :blk error.NotImplemented;
            const out: abi.fuse_lk_out = .{
                .lk = .{ .start = res.start, .end = res.end, .type = res.lock_type, .pid = res.pid },
            };
            break :blk writeReplyStruct(reply_payload, out);
        },
        .setlk => blk: {
            const lk = abi.decodePrefix(abi.fuse_lk_in, op_in) orelse break :blk error.InvalidArgument;
            const req = lockReqFromFuse(lk, if (extra.coherence) |c| c.member_id else 0);
            if (extra.coherence) |c| {
                try c.setLock(io, in_hdr.nodeid, req);
            } else if (extra.local_locks) |lm| {
                try lm.setLock(io, in_hdr.nodeid, req);
            } else {
                break :blk error.NotImplemented;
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
            break :blk 0;
        },
        .releasedir, .fsyncdir, .syncfs, .access => 0,
        .release => blk: {
            if (abi.decodePrefix(abi.fuse_release_in, op_in)) |rel| {
                if ((rel.release_flags & abi.FUSE_RELEASE_FLOCK_UNLOCK) != 0) {
                    if (extra.coherence) |c| {
                        c.unlockOwner(io, in_hdr.nodeid, .flock, rel.lock_owner);
                    } else if (extra.local_locks) |lm| {
                        lm.unlockOwner(io, in_hdr.nodeid, .flock, .{ .member_id = 0, .owner_id = rel.lock_owner });
                    }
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
            var list = try fs.readdir(io, gpa, in_hdr.nodeid, rd.offset, 256);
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
            try fs.fallocate(io, in_hdr.nodeid, fa.mode, fa.offset, fa.length);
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
            const sx = abi.decodePrefix(abi.fuse_setxattr_in, op_in) orelse break :blk error.InvalidArgument;
            const np = extractCString(req_payload) orelse break :blk error.InvalidArgument;
            if (sx.size > np.rest.len) break :blk error.InvalidArgument;
            try fs.setxattr(io, in_hdr.nodeid, np.s, np.rest[0..sx.size], sx.flags);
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
        .statfs => blk: {
            const out: abi.fuse_statfs_out = .{
                .st = .{
                    .blocks = 1 << 30,
                    .bfree = 1 << 29,
                    .bavail = 1 << 29,
                    .files = 1 << 24,
                    .ffree = 1 << 23,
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
    unique: u64,
    req: coherence_mod.locks.LockReq,
};

const QueueWorker = struct {
    session: *FuseSession,
    qid: u16,
    depth: u32,
    pool_mmap: []align(std.heap.page_size_min) u8,
    headers: []abi.fuse_uring_req_header,
    iovs: [][2]RegIov,
    thread: ?std.Thread = null,
    pending_mu: Io.Mutex = .init,
    pending_replies: std.ArrayList(AsyncReply) = .empty,
    in_flight_async: std.atomic.Value(u32) = .init(0),

    fn start(self: *QueueWorker) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *QueueWorker) void {
        var name_buf: [15]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "gfs-fuse-ur{d}", .{self.qid}) catch "gfs-fuse-ur";
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, name);

        const sq_entries: u16 = @intCast(derive.clamp(derive.nextPow2(self.depth * 2 + 8), 16, 4096));
        var ring = uring128.Ring128.init(sq_entries, linux.IORING_SETUP_SINGLE_ISSUER | linux.IORING_SETUP_DEFER_TASKRUN) catch
            (uring128.Ring128.init(sq_entries, linux.IORING_SETUP_SINGLE_ISSUER) catch {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            });
        defer ring.deinit();

        ring.registerFiles(&.{self.session.fuse_fd}) catch {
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
            uring128.prepUringCmd(s1, .{ .fixed = 0 }, abi.FUSE_IO_URING_CMD_ADD_QUEUE, &c1);
            s1.flags |= linux.IOSQE_IO_LINK;
            s1.user_data = 0xFFFF_0001;

            const s2 = ring.getSqe() orelse {
                self.session.setup_failed.store(true, .release);
                _ = self.session.armed_queues.fetchAdd(1, .acq_rel);
                return;
            };
            const c2 = cmdBytes(abi.fuse_uring_cmd_req.addBufpool(self.qid, @intFromPtr(self.pool_mmap.ptr), @intCast(self.pool_mmap.len)));
            uring128.prepUringCmd(s2, .{ .fixed = 0 }, abi.FUSE_IO_URING_CMD_ADD_BUFPOOL, &c2);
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

        // 2. Arm `depth` REGISTER SQEs so the kernel can route deliveries onto this queue.
        for (0..self.depth) |ent| {
            self.iovs[ent] = .{
                .{ .base = @ptrCast(&self.headers[ent]), .len = HEADER_STRIDE },
                .{ .base = null, .len = 0 },
            };
            self.pushRegister(&ring, @intCast(ent));
        }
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
            const wait_ns: u64 = if (self.in_flight_async.load(.acquire) > 0)
                5 * std.time.ns_per_ms
            else
                200 * std.time.ns_per_ms;
            _ = ring.submitAndWaitTimed(1, wait_ns) catch |e| switch (e) {
                error.Interrupted => continue,
                else => break,
            };
            self.drainAsyncReplies(&ring);
            const n = ring.copyCqes(&cqes, 0) catch break;
            for (cqes[0..n]) |cqe| {
                const ent: u32 = @truncate(cqe.user_data);
                if (ent >= self.depth) continue;
                if (cqe.res < 0) {
                    const e = cqe.err();
                    if (e == .NOTCONN or e == .CONNABORTED or e == .NODEV or e == .PIPE or e == .BADF or e == .SHUTDOWN) {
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
                self.pushCommit(&ring, ent, ent_io.commit_id);
                stats.fuse_uring_commits.inc();
            }
        }
        // Wait for any in-flight async SETLKW helpers before tearing down.
        while (self.in_flight_async.load(.acquire) > 0) {
            self.session.io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn drainAsyncReplies(self: *QueueWorker, ring: *uring128.Ring128) void {
        if (self.in_flight_async.load(.acquire) == 0) return;
        self.pending_mu.lockUncancelable(self.session.io);
        defer self.pending_mu.unlock(self.session.io);
        for (self.pending_replies.items) |r| {
            const hdr = &self.headers[r.ent];
            hdr.in_out[0..@sizeOf(abi.fuse_out_header)].* = abi.encode(r.header);
            hdr.ring_ent_in_out.payload_sz = 0;
            self.pushCommit(ring, r.ent, r.commit_id);
            stats.fuse_uring_commits.inc();
            _ = self.in_flight_async.fetchSub(1, .acq_rel);
        }
        self.pending_replies.clearRetainingCapacity();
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
            const hdr = &self.headers[ent];
            hdr.in_out[0..@sizeOf(abi.fuse_out_header)].* = abi.encode(abi.fuse_out_header{
                .len = @sizeOf(abi.fuse_out_header),
                .@"error" = 0,
                .unique = in_hdr.unique,
            });
            hdr.ring_ent_in_out.payload_sz = 0;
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
        const extra = self.session.dispatchExtra();
        const res = if (extra.coherence) |c|
            c.setLockWait(self.session.io, task.ino, task.req, task.unique)
        else if (extra.local_locks) |lm|
            lm.setLockWait(self.session.io, task.ino, task.req, task.unique)
        else
            error.NotImplemented;

        const err_val: i32 = if (res) |_| 0 else |e| blk: {
            stats.fuse_errors.inc();
            break :blk -@as(i32, @intCast(@backingInt(errors.toErrno(e))));
        };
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
        self.pending_mu.unlock(self.session.io);
        self.session.gpa.destroy(task);
    }

    fn pushRegister(self: *QueueWorker, ring: *uring128.Ring128, ent: u32) void {
        const sqe = ring.getSqe() orelse return;
        const c = cmdBytes(abi.fuse_uring_cmd_req.register(self.qid, 0));
        uring128.prepUringCmd(sqe, .{ .fixed = 0 }, abi.FUSE_IO_URING_CMD_REGISTER, &c);
        sqe.addr = @intFromPtr(&self.iovs[ent]);
        sqe.len = abi.REGISTER_IOVEC_COUNT;
        sqe.rw_flags = abi.IORING_URING_CMD_FIXED;
        sqe.buf_index = POOL_INDEX;
        sqe.user_data = ent;
    }

    fn pushCommit(self: *QueueWorker, ring: *uring128.Ring128, ent: u32, commit_id: u64) void {
        const sqe = ring.getSqe() orelse return;
        const c = cmdBytes(abi.fuse_uring_cmd_req.commit(self.qid, commit_id));
        uring128.prepUringCmd(sqe, .{ .fixed = 0 }, abi.FUSE_IO_URING_CMD_COMMIT_AND_FETCH, &c);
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
    mountpoint: []u8,
    fuse_fd: linux.fd_t,
    workers: []QueueWorker,
    sideband_thread: ?std.Thread = null,
    notify_thread: ?std.Thread = null,
    ntf_mu: Io.Mutex = .init,
    ntf_cond: Io.Condition = .init,
    ntf_queue: std.ArrayList(NotifyItem) = .empty,
    stop: std.atomic.Value(bool) = .init(false),
    armed_queues: std.atomic.Value(u32) = .init(0),
    setup_failed: std.atomic.Value(bool) = .init(false),

    fn dispatchExtra(self: *FuseSession) DispatchExtra {
        return .{ .coherence = self.coherence, .local_locks = &self.local_locks };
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

        const mflags: u32 = linux.MS.NOSUID | linux.MS.NODEV | (if (cfg.read_only) @as(u32, linux.MS.RDONLY) else 0);
        const mrc = linux.mount("dgfs", @ptrCast(&mp_z), "fuse.dgfs", mflags, @intFromPtr(&opt_buf));
        if (linux.errno(mrc) != .SUCCESS) return errors.fromErrno(linux.errno(mrc));
        errdefer _ = linux.umount2(@ptrCast(&mp_z), linux.MNT.DETACH);

        // Perform synchronous FUSE_INIT exchange on /dev/fuse.
        try performInitHandshake(fuse_fd);

        const nqueues: u32 = @max(1, derive.facts().possible_cpus);
        const depth: u32 = @intCast(derive.clamp(cfg.depth, 4, 32));
        const queue_span: usize = @as(usize, depth) * PAYLOAD_SZ;

        const self = gpa.create(FuseSession) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        const mp_dup = gpa.dupe(u8, cfg.mountpoint) catch return error.OutOfMemory;
        errdefer gpa.free(mp_dup);
        const workers = gpa.alloc(QueueWorker, nqueues) catch return error.OutOfMemory;
        errdefer gpa.free(workers);

        self.* = .{
            .gpa = gpa,
            .io = io,
            .fs = fs,
            .coherence = cfg.coherence,
            .local_locks = coherence_mod.LockManager.init(gpa),
            .mountpoint = mp_dup,
            .fuse_fd = fuse_fd,
            .workers = workers,
        };
        if (cfg.coherence) |c| c.setInvalidateCallback(self, onTokenInvalidate);

        var built: usize = 0;
        errdefer {
            self.stop.store(true, .release);
            for (workers[0..built]) |*w| {
                if (w.thread) |t| t.join();
                _ = linux.munmap(w.pool_mmap.ptr, w.pool_mmap.len);
                gpa.free(w.headers);
                gpa.free(w.iovs);
            }
        }

        for (0..nqueues) |q| {
            const m = linux.mmap(null, queue_span, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
            if (linux.errno(m) != .SUCCESS) return errors.fromErrno(linux.errno(m));
            const pool_ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(m);
            const headers = gpa.alloc(abi.fuse_uring_req_header, depth) catch {
                _ = linux.munmap(pool_ptr, queue_span);
                return error.OutOfMemory;
            };
            @memset(std.mem.sliceAsBytes(headers), 0);
            const iovs = gpa.alloc([2]RegIov, depth) catch {
                gpa.free(headers);
                _ = linux.munmap(pool_ptr, queue_span);
                return error.OutOfMemory;
            };
            workers[q] = .{
                .session = self,
                .qid = @intCast(q),
                .depth = depth,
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
        if (self.coherence) |c| c.clearInvalidateCallback();
        self.stop.store(true, .release);
        self.ntf_mu.lockUncancelable(self.io);
        self.ntf_cond.signal(self.io);
        self.ntf_mu.unlock(self.io);

        var mp_z: [linux.PATH_MAX]u8 = undefined;
        @memcpy(mp_z[0..self.mountpoint.len], self.mountpoint);
        mp_z[self.mountpoint.len] = 0;
        const urc = linux.umount2(@ptrCast(&mp_z), 0);
        if (linux.errno(urc) != .SUCCESS) {
            _ = linux.umount2(@ptrCast(&mp_z), linux.MNT.DETACH);
        }
        _ = linux.close(self.fuse_fd);

        for (self.workers) |*w| {
            if (w.thread) |t| t.join();
            w.pending_replies.deinit(self.gpa);
            _ = linux.munmap(w.pool_mmap.ptr, w.pool_mmap.len);
            self.gpa.free(w.headers);
            self.gpa.free(w.iovs);
        }
        if (self.sideband_thread) |t| t.join();
        if (self.notify_thread) |t| t.join();
        self.ntf_queue.deinit(self.gpa);
        self.local_locks.deinit();
        self.gpa.free(self.workers);
        self.gpa.free(self.mountpoint);
        self.gpa.destroy(self);
    }

    fn notifyLoop(self: *FuseSession) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-fuse-ntf");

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

    fn sidebandLoop(self: *FuseSession) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-fuse-sb");
        const buf = self.gpa.alloc(u8, 128 * 1024) catch return;
        defer self.gpa.free(buf);
        const reply_buf = self.gpa.alloc(u8, 128 * 1024) catch return;
        defer self.gpa.free(reply_buf);

        while (!self.stop.load(.acquire)) {
            var pfd = [_]linux.pollfd{.{ .fd = self.fuse_fd, .events = linux.POLL.IN, .revents = 0 }};
            const prc = linux.poll(&pfd, 1, 200);
            if (linux.errno(prc) == .INTR) continue;
            if (prc == 0) continue;
            if ((pfd[0].revents & (linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL)) != 0) break;

            const nrc = linux.read(self.fuse_fd, buf.ptr, buf.len);
            const e = linux.errno(nrc);
            if (e == .INTR or e == .AGAIN) continue;
            if (e != .SUCCESS or nrc < @sizeOf(abi.fuse_in_header)) break;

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
        abi.FUSE_BIG_WRITES |
        abi.FUSE_DONT_MASK |
        abi.FUSE_ATOMIC_O_TRUNC |
        abi.FUSE_EXPORT_SUPPORT |
        abi.FUSE_PARALLEL_DIROPS |
        abi.FUSE_MAX_PAGES |
        abi.FUSE_ABORT_ERROR |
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
}
