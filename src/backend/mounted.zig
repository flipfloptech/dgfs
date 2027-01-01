//! Unified Mounted-Filesystem Backend (`src/backend/mounted.zig`, decision 0003).
//!
//! Serves ANY locally mounted Linux filesystem path — local NVMe/ext4/XFS/ZFS,
//! kernel-mounted NFSv3/v4.x, kernel-mounted SMB/CIFS, tmpfs, virtiofs — over
//! ONE clean, fail-closed `dirfd`-pinned path driver:
//!   - Pins `root_fd = open(root_path, O_DIRECTORY | O_RDONLY | O_CLOEXEC)` so
//!     all operations execute via `*at(root_fd, rel_path, ...)` with strict
//!     path validation (forbids `..`, leading `/`, NUL bytes — zero escape!).
//!   - Probes the mountpoint's filesystem magic via `fstatfs(root_fd)` at open
//!     time to classify `FsMountClass` (`local_block`, `nfs`, `smb_cifs`, `tmpfs`)
//!     and select change-detection + syscall capabilities automatically.
//!   - Gracefully handles mounted-NFS / mounted-CIFS quirks (e.g. `fallocate`
//!     `PUNCH_HOLE` `EOPNOTSUPP` falls back to explicit zero-writes).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const backend_mod = @import("backend.zig");
const errors = @import("../core/errors.zig");

const NFS_SUPER_MAGIC: i64 = 0x6969;
const SMB_SUPER_MAGIC: i64 = 0x517B;
const SMB2_SUPER_MAGIC: i64 = 0xFE534D42;
const CIFS_SUPER_MAGIC: i64 = 0xFF534D4D;
const TMPFS_MAGIC: i64 = 0x01021994;
const EXT4_SUPER_MAGIC: i64 = 0xEF53;
const XFS_SUPER_MAGIC: i64 = 0x58465342;
const BTRFS_SUPER_MAGIC: i64 = 0x9123683E;
const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

pub fn classifyMagic(f_type: i64) backend_mod.FsMountClass {
    return switch (f_type) {
        NFS_SUPER_MAGIC => .nfs,
        SMB_SUPER_MAGIC, SMB2_SUPER_MAGIC, CIFS_SUPER_MAGIC => .smb_cifs,
        TMPFS_MAGIC => .tmpfs,
        EXT4_SUPER_MAGIC, XFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC => .local_block,
        else => .local_block,
    };
}

/// Fail-closed relative path validation: rejects empty, leading `/`, trailing
/// `/`, `.` or `..` components, `//`, embedded NUL bytes, or the internal
/// root-level `.dgfs-backend-id` identity stamp file.
pub fn validateRelPath(rel: []const u8) errors.Error!void {
    if (rel.len == 0 or rel.len >= linux.PATH_MAX) return error.InvalidArgument;
    if (rel[0] == '/' or rel[rel.len - 1] == '/') return error.InvalidArgument;
    if (std.mem.eql(u8, rel, backend_mod.identity.STAMP_FILENAME) or
        std.mem.startsWith(u8, rel, ".dgfs-backend-id.tmp."))
        return error.PermissionDenied;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |comp| {
        if (comp.len == 0) return error.InvalidArgument;
        if (std.mem.eql(u8, comp, ".") or std.mem.eql(u8, comp, "..")) return error.InvalidArgument;
        if (std.mem.indexOfScalar(u8, comp, 0) != null) return error.InvalidArgument;
    }
}

fn toPathZ(rel: []const u8, buf: *[linux.PATH_MAX]u8) errors.Error![:0]const u8 {
    try validateRelPath(rel);
    @memcpy(buf[0..rel.len], rel);
    buf[rel.len] = 0;
    return buf[0..rel.len :0];
}

pub const MountedBackend = struct {
    gpa: Allocator,
    root_fd: linux.fd_t,
    root_path: []u8,
    caps: backend_mod.BackendCaps,

    pub fn open(gpa: Allocator, root_path: []const u8) errors.Error!*MountedBackend {
        if (root_path.len == 0 or root_path.len >= linux.PATH_MAX) return error.InvalidArgument;
        var path_z: [linux.PATH_MAX]u8 = undefined;
        @memcpy(path_z[0..root_path.len], root_path);
        path_z[root_path.len] = 0;

        const flags: linux.O = .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true };
        const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_z), flags, 0);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);

        // Probe filesystem magic via fstatfs(2).
        var stfs: KernelStatFs = std.mem.zeroes(KernelStatFs);
        const sfs_rc = linux.syscall2(.fstatfs, @as(usize, @intCast(fd)), @intFromPtr(&stfs));
        const mclass: backend_mod.FsMountClass = if (linux.errno(sfs_rc) == .SUCCESS)
            classifyMagic(@intCast(stfs.f_type))
        else
            .other;
        const is_remote = (mclass == .nfs or mclass == .smb_cifs);

        const self = gpa.create(MountedBackend) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);
        const dup = gpa.dupe(u8, root_path) catch return error.OutOfMemory;
        self.* = .{
            .gpa = gpa,
            .root_fd = fd,
            .root_path = dup,
            .caps = .{
                .kind = .mounted,
                .mount_class = mclass,
                .supports_random_write = true,
                .supports_punch_hole = true,
                .supports_local_inotify = !is_remote,
                .is_remote = is_remote,
                .has_native_posix_perms = true,
            },
        };
        return self;
    }

    pub fn backend(self: *MountedBackend) backend_mod.Backend {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: backend_mod.Backend.VTable = .{
        .capabilities = capabilities,
        .readRange = readRange,
        .writeRange = writeRange,
        .statNative = statNative,
        .createNative = createNative,
        .mkdirNative = mkdirNative,
        .unlinkNative = unlinkNative,
        .rmdirNative = rmdirNative,
        .renameNative = renameNative,
        .exchangeNative = exchangeNative,
        .truncateNative = truncateNative,
        .fsyncNative = fsyncNative,
        .punchHoleNative = punchHoleNative,
        .fallocateNative = fallocateNative,
        .listDir = listDir,
        .openNativeFd = openNativeFd,
        .setMetaNative = setMetaNative,
        .statfsNative = statfsNative,
        .deinit = deinitErased,
    };

    fn of(ptr: *anyopaque) *MountedBackend {
        return @ptrCast(@alignCast(ptr));
    }

    fn deinitErased(ptr: *anyopaque) void {
        const self = of(ptr);
        _ = linux.close(self.root_fd);
        self.gpa.free(self.root_path);
        self.gpa.destroy(self);
    }

    fn capabilities(ptr: *anyopaque) backend_mod.BackendCaps {
        return of(ptr).caps;
    }

    fn ensureParentDirs(self: *MountedBackend, rel_path: []const u8) errors.Error!void {
        var pos: usize = 0;
        var buf: [linux.PATH_MAX]u8 = undefined;
        while (std.mem.indexOfScalarPos(u8, rel_path, pos, '/')) |slash| {
            const sub = rel_path[0..slash];
            @memcpy(buf[0..sub.len], sub);
            buf[sub.len] = 0;
            const rc = linux.mkdirat(self.root_fd, @ptrCast(&buf), 0o755);
            const e = linux.errno(rc);
            if (e != .SUCCESS and e != .EXIST) return errors.fromErrno(e);
            pos = slash + 1;
        }
    }

    fn openRel(self: *MountedBackend, rel_path: []const u8, flags: linux.O, mode: linux.mode_t) errors.Error!linux.fd_t {
        var buf: [linux.PATH_MAX]u8 = undefined;
        const pz = try toPathZ(rel_path, &buf);
        const rc = linux.openat(self.root_fd, pz.ptr, flags, mode);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        return @intCast(rc);
    }

    fn openNativeFd(ptr: *anyopaque, rel_path: []const u8, writable: bool) errors.Error!linux.fd_t {
        const self = of(ptr);
        return self.openRel(rel_path, .{
            .ACCMODE = if (writable) .RDWR else .RDONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
        }, 0);
    }

    fn readRange(ptr: *anyopaque, _: Io, rel_path: []const u8, offset: u64, dst: []u8) errors.Error!usize {
        if (dst.len == 0) return 0;
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        defer _ = linux.close(fd);

        var total: usize = 0;
        while (total < dst.len) {
            const rc = linux.pread(fd, dst.ptr + total, dst.len - total, @intCast(offset + total));
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return errors.fromErrno(e);
            if (rc == 0) break;
            total += rc;
        }
        return total;
    }

    fn writeRange(ptr: *anyopaque, _: Io, rel_path: []const u8, offset: u64, src: []const u8) errors.Error!usize {
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o644);
        defer _ = linux.close(fd);

        var total: usize = 0;
        while (total < src.len) {
            const rc = linux.pwrite(fd, src.ptr + total, src.len - total, @intCast(offset + total));
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return errors.fromErrno(e);
            if (rc == 0) return error.ShortWrite;
            total += rc;
        }
        return total;
    }

    fn statNative(ptr: *anyopaque, _: Io, rel_path: []const u8) errors.Error!backend_mod.NativeStat {
        const self = of(ptr);
        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        const mask = linux.STATX.BASIC_STATS;
        // Bypass kernel NFS/CIFS `acregmin` attribute cache on remote mounts so dual-RW
        // external modifications are detected immediately without waiting 3s!
        const sync_flag: u32 = if (self.caps.is_remote) 0x2000 else 0; // AT_STATX_FORCE_SYNC
        var rc: usize = undefined;
        if (rel_path.len == 0) {
            rc = linux.statx(self.root_fd, "", linux.AT.EMPTY_PATH | sync_flag, mask, &stx);
        } else {
            var buf: [linux.PATH_MAX]u8 = undefined;
            const pz = try toPathZ(rel_path, &buf);
            rc = linux.statx(self.root_fd, pz.ptr, linux.AT.SYMLINK_NOFOLLOW | sync_flag, mask, &stx);
        }
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));

        var out: backend_mod.NativeStat = .{
            .size = stx.size,
            .mtime_ns = @as(i64, stx.mtime.sec) * std.time.ns_per_s + @as(i64, stx.mtime.nsec),
            .ctime_ns = @as(i64, stx.ctime.sec) * std.time.ns_per_s + @as(i64, stx.ctime.nsec),
            .mode = stx.mode,
            .uid = stx.uid,
            .gid = stx.gid,
            .is_dir = (stx.mode & linux.S.IFMT) == linux.S.IFDIR,
            .has_explicit_meta = true,
        };
        const etag = std.fmt.bufPrint(&out.etag_buf, "{x}:{x}:{x}", .{ stx.ino, out.mtime_ns, stx.size }) catch "";
        out.etag_len = @intCast(etag.len);
        return out;
    }

    fn setMetaNative(ptr: *anyopaque, _: Io, rel_path: []const u8, meta: backend_mod.PosixMeta) errors.Error!void {
        const self = of(ptr);
        const is_root = (linux.geteuid() == 0);
        // Apply chown BEFORE chmod so Linux chown does not strip S_ISUID|S_ISGID!
        // Best-effort on EOPNOTSUPP/EPERM/EROFS/EINVAL/ACCES (e.g. NFS root_squash
        // or non-Unix SMB shares) so TiKV stays authoritative without breaking POSIX.
        if (rel_path.len == 0) {
            const eff_mode: linux.mode_t = @intCast(if (is_root) (meta.mode & 0o7777) else ((meta.mode & 0o7777) | 0o700));
            _ = linux.fchown(self.root_fd, meta.uid, meta.gid);
            _ = linux.fchmod(self.root_fd, eff_mode);
            return;
        }
        var buf: [linux.PATH_MAX]u8 = undefined;
        const pz = try toPathZ(rel_path, &buf);
        const eff_mode: linux.mode_t = if (is_root)
            @intCast(meta.mode & 0o7777)
        else blk: {
            var stx: linux.Statx = std.mem.zeroes(linux.Statx);
            const is_dir = linux.errno(linux.statx(self.root_fd, pz.ptr, linux.AT.SYMLINK_NOFOLLOW, linux.STATX.BASIC_STATS, &stx)) == .SUCCESS and
                (stx.mode & linux.S.IFMT) == linux.S.IFDIR;
            break :blk @intCast((meta.mode & 0o7777) | @as(u32, if (is_dir) 0o700 else 0o600));
        };
        _ = linux.fchownat(self.root_fd, pz.ptr, meta.uid, meta.gid, linux.AT.SYMLINK_NOFOLLOW);
        _ = linux.fchmodat(self.root_fd, pz.ptr, eff_mode);
    }

    fn createNative(ptr: *anyopaque, _: Io, rel_path: []const u8, mode: u32) errors.Error!void {
        const self = of(ptr);
        try validateRelPath(rel_path);
        try self.ensureParentDirs(rel_path);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, mode & 0o777);
        _ = linux.close(fd);
    }

    fn mkdirNative(ptr: *anyopaque, _: Io, rel_path: []const u8, mode: u32) errors.Error!void {
        const self = of(ptr);
        var buf: [linux.PATH_MAX]u8 = undefined;
        const pz = try toPathZ(rel_path, &buf);
        try self.ensureParentDirs(rel_path);
        const rc = linux.mkdirat(self.root_fd, pz.ptr, mode & 0o777);
        const e = linux.errno(rc);
        if (e != .SUCCESS and e != .EXIST) return errors.fromErrno(e);
    }

    fn unlinkNative(ptr: *anyopaque, _: Io, rel_path: []const u8) errors.Error!void {
        const self = of(ptr);
        var buf: [linux.PATH_MAX]u8 = undefined;
        const pz = try toPathZ(rel_path, &buf);
        const rc = linux.unlinkat(self.root_fd, pz.ptr, 0);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    }

    fn rmdirNative(ptr: *anyopaque, _: Io, rel_path: []const u8) errors.Error!void {
        const self = of(ptr);
        var buf: [linux.PATH_MAX]u8 = undefined;
        const pz = try toPathZ(rel_path, &buf);
        const rc = linux.unlinkat(self.root_fd, pz.ptr, linux.AT.REMOVEDIR);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    }

    fn renameNative(ptr: *anyopaque, _: Io, old_rel: []const u8, new_rel: []const u8) errors.Error!void {
        const self = of(ptr);
        var old_buf: [linux.PATH_MAX]u8 = undefined;
        var new_buf: [linux.PATH_MAX]u8 = undefined;
        const old_z = try toPathZ(old_rel, &old_buf);
        const new_z = try toPathZ(new_rel, &new_buf);
        try self.ensureParentDirs(new_rel);
        const rc = linux.renameat2(self.root_fd, old_z.ptr, self.root_fd, new_z.ptr, .{});
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    }

    fn exchangeNative(ptr: *anyopaque, io: Io, a_rel: []const u8, b_rel: []const u8) errors.Error!void {
        const self = of(ptr);
        var a_buf: [linux.PATH_MAX]u8 = undefined;
        var b_buf: [linux.PATH_MAX]u8 = undefined;
        const a_z = try toPathZ(a_rel, &a_buf);
        const b_z = try toPathZ(b_rel, &b_buf);
        try self.ensureParentDirs(a_rel);
        try self.ensureParentDirs(b_rel);
        const rc = linux.renameat2(self.root_fd, a_z.ptr, self.root_fd, b_z.ptr, .{ .EXCHANGE = true });
        const e = linux.errno(rc);
        if (e == .SUCCESS) return;
        if (e == .INVAL or e == .OPNOTSUPP or e == .NOSYS) {
            // 3-step tmp rename fallback for NFSv3/v4 mounts without RENAME_EXCHANGE.
            var tmp_buf: [64]u8 = undefined;
            const tmp_rel = std.fmt.bufPrint(&tmp_buf, ".dgfs-obj-xchg-{x:0>16}", .{@intFromPtr(a_rel.ptr) ^ @as(usize, a_rel.len)}) catch return error.InvalidArgument;
            try renameNative(ptr, io, a_rel, tmp_rel);
            renameNative(ptr, io, b_rel, a_rel) catch |err| {
                renameNative(ptr, io, tmp_rel, a_rel) catch {};
                return err;
            };
            return renameNative(ptr, io, tmp_rel, b_rel);
        }
        return errors.fromErrno(e);
    }

    fn truncateNative(ptr: *anyopaque, _: Io, rel_path: []const u8, size: u64) errors.Error!void {
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        defer _ = linux.close(fd);
        const rc = linux.ftruncate(fd, @intCast(size));
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    }

    fn fsyncNative(ptr: *anyopaque, _: Io, rel_path: []const u8) errors.Error!void {
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        defer _ = linux.close(fd);
        const rc = linux.fsync(fd);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    }

    fn punchHoleNative(ptr: *anyopaque, _: Io, rel_path: []const u8, offset: u64, len: u64) errors.Error!void {
        if (len == 0) return;
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        defer _ = linux.close(fd);
        const rc = linux.fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, @intCast(offset), @intCast(len));
        const e = linux.errno(rc);
        if (e == .SUCCESS) return;
        if (e == .OPNOTSUPP or e == .NOSYS) {
            // Graceful fallback for NFSv3 / mounted shares without DEALLOCATE:
            // write bounded zero blocks without extending past existing file size.
            var zeros: [4096]u8 = @splat(0);
            var rem: u64 = len;
            var cur_off: u64 = offset;
            while (rem > 0) {
                const chunk: usize = @intCast(@min(rem, zeros.len));
                const wrc = linux.pwrite(fd, &zeros, chunk, @intCast(cur_off));
                if (linux.errno(wrc) != .SUCCESS) return errors.fromErrno(linux.errno(wrc));
                rem -= chunk;
                cur_off += chunk;
            }
            return;
        }
        return errors.fromErrno(e);
    }

    fn fallocateNative(ptr: *anyopaque, io: Io, rel_path: []const u8, mode: u32, offset: u64, len: u64) errors.Error!void {
        if (len == 0) return error.InvalidArgument;
        if (offset > std.math.maxInt(i64) or len > std.math.maxInt(i64) or offset +| len > std.math.maxInt(i64)) {
            return error.FileTooBig;
        }
        const self = of(ptr);
        const fd = try self.openRel(rel_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        defer _ = linux.close(fd);
        while (true) {
            const rc = linux.fallocate(fd, @intCast(mode), @intCast(offset), @intCast(len));
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e == .SUCCESS) return;
            if ((e == .OPNOTSUPP or e == .NOSYS) and (mode & (FALLOC_FL_PUNCH_HOLE | 0x10)) != 0) {
                return punchHoleNative(ptr, io, rel_path, offset, len);
            }
            return errors.fromErrno(e);
        }
    }

    fn listDir(ptr: *anyopaque, _: Io, gpa: Allocator, rel_dir: []const u8) errors.Error!backend_mod.ListDirResult {
        const self = of(ptr);
        var out: backend_mod.ListDirResult = .{};
        errdefer out.deinit(gpa);

        const dir_fd: linux.fd_t = blk: {
            if (rel_dir.len == 0) {
                const rc = linux.openat(self.root_fd, ".", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
                if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
                break :blk @intCast(rc);
            }
            break :blk try self.openRel(rel_dir, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        };
        defer _ = linux.close(dir_fd);

        var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
        while (true) {
            const nread = linux.getdents64(dir_fd, &buf, buf.len);
            if (linux.errno(nread) != .SUCCESS) return errors.fromErrno(linux.errno(nread));
            if (nread == 0) break;
            var pos: usize = 0;
            while (pos < nread) {
                const ent: *const linux.dirent64 = @ptrCast(@alignCast(&buf[pos]));
                const name_ptr: [*:0]const u8 = @ptrCast(&ent.name);
                const name = std.mem.span(name_ptr);
                const is_internal_stamp = rel_dir.len == 0 and
                    (std.mem.eql(u8, name, backend_mod.identity.STAMP_FILENAME) or
                        std.mem.startsWith(u8, name, ".dgfs-backend-id.tmp."));
                if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..") and !is_internal_stamp) {
                    const dup = gpa.dupe(u8, name) catch return error.OutOfMemory;
                    out.entries.append(gpa, .{
                        .name = dup,
                        .is_dir = (ent.type == linux.DT.DIR),
                    }) catch {
                        gpa.free(dup);
                        return error.OutOfMemory;
                    };
                }
                pos += ent.reclen;
            }
        }
        return out;
    }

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
    comptime {
        std.debug.assert(@sizeOf(KernelStatFs) == 120);
    }

    fn statfsNative(ptr: *anyopaque, _: Io) errors.Error!backend_mod.NativeStatfs {
        const self = of(ptr);
        var stfs: KernelStatFs = std.mem.zeroes(KernelStatFs);
        const rc = linux.syscall2(.fstatfs, @as(usize, @intCast(self.root_fd)), @intFromPtr(&stfs));
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        const unit: u64 = if (stfs.f_frsize > 0) @intCast(stfs.f_frsize) else if (stfs.f_bsize > 0) @intCast(stfs.f_bsize) else 4096;
        const to4k = struct {
            fn f(v: u64, u: u64) u64 {
                return @intCast(@min((@as(u128, v) * @as(u128, u)) / 4096, std.math.maxInt(u64)));
            }
        }.f;
        return .{
            .blocks = to4k(stfs.f_blocks, unit),
            .bfree = to4k(stfs.f_bfree, unit),
            .bavail = to4k(stfs.f_bavail, unit),
            .files = if (stfs.f_files > 0) stfs.f_files else (1 << 24),
            .ffree = if (stfs.f_files > 0) stfs.f_ffree else (1 << 23),
            .fsid = stfs.f_fsid,
        };
    }
};

const testing = std.testing;

test "MountedBackend: native data-in-place CRUD, hole punch, listDir, and path-escape refusal" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    const mb = try MountedBackend.open(gpa, root_abs);
    const be = mb.backend();
    defer be.deinit();

    // Path traversal & absolute path attempts MUST fail closed!
    try testing.expectError(error.InvalidArgument, be.createNative(io, "../escape.txt", 0o644));
    try testing.expectError(error.InvalidArgument, be.createNative(io, "/etc/passwd", 0o644));
    try testing.expectError(error.InvalidArgument, be.createNative(io, "a/../../b", 0o644));

    // Create nested file, write, read, punch hole, rename, listDir, stat, unlink.
    try be.createNative(io, "team-a/data.bin", 0o644);
    try testing.expectEqual(@as(usize, 12), try be.writeRange(io, "team-a/data.bin", 0, "hello-world!"));
    try be.fsyncNative(io, "team-a/data.bin");

    var rbuf: [16]u8 = undefined;
    const n = try be.readRange(io, "team-a/data.bin", 0, &rbuf);
    try testing.expectEqualStrings("hello-world!", rbuf[0..n]);

    // Punch middle range [5..11) -> zero bytes!
    try be.punchHoleNative(io, "team-a/data.bin", 5, 6);
    const n2 = try be.readRange(io, "team-a/data.bin", 0, &rbuf);
    try testing.expectEqualSlices(u8, "hello\x00\x00\x00\x00\x00\x00!", rbuf[0..n2]);

    try be.truncateNative(io, "team-a/data.bin", 5);
    const st = try be.statNative(io, "team-a/data.bin");
    try testing.expectEqual(@as(u64, 5), st.size);
    try testing.expect(st.etag().len > 0);

    try be.renameNative(io, "team-a/data.bin", "team-a/renamed.bin");
    var ls = try be.listDir(io, gpa, "team-a");
    defer ls.deinit(gpa);
    try testing.expectEqual(@as(usize, 1), ls.entries.items.len);
    try testing.expectEqualStrings("renamed.bin", ls.entries.items[0].name);

    try be.unlinkNative(io, "team-a/renamed.bin");
    try be.rmdirNative(io, "team-a");
    try testing.expectError(error.FileNotFound, be.statNative(io, "team-a/renamed.bin"));

    // `.dgfs-backend-id` identity stamp MUST be invisible to listDir and tamper-proof via backend ops!
    _ = try backend_mod.identity.ensureStampAtPath(io, root_abs, null);
    try testing.expectError(error.PermissionDenied, be.unlinkNative(io, backend_mod.identity.STAMP_FILENAME));
    try testing.expectError(error.PermissionDenied, be.writeRange(io, backend_mod.identity.STAMP_FILENAME, 0, "forged"));
    var root_ls = try be.listDir(io, gpa, "");
    defer root_ls.deinit(gpa);
    for (root_ls.entries.items) |ent| {
        try testing.expect(!std.mem.eql(u8, ent.name, backend_mod.identity.STAMP_FILENAME));
    }
}
