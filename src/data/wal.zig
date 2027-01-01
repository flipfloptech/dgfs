//! Local NVMe `O_DIRECT` Write-Ahead Log (`src/data/wal.zig`; charter §7.3).
//!
//! Provides sub-millisecond crash-safe durability for random/partial POSIX writes,
//! `fallocate(PUNCH_HOLE)`, and `truncate` against immutable object storage (S3/RustFS)
//! without synchronously rewriting multi-GiB objects.
//!
//! On-Disk Format (4 KiB sector-aligned frames):
//!   - `WalFrameHeaderWire` (`extern struct`, 64 bytes, explicit little-endian,
//!     `sqzhash128` low-64 header checksum + separate payload checksum).
//!   - Payload bytes follow immediately at `frame_offset + 64`.
//!   - Zero-padded to `SECTOR_SIZE (4096)` boundary (`O_DIRECT` sector-pad law).
//!   - Crash replay walks strictly forward from offset 0, verifying both header
//!     and payload checksums, and stops cleanly at any torn/truncated tail.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const checksum = @import("../core/checksum.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

pub const stats = struct {
    pub var wal_appends: counters.ShardedCounter = .{};
    pub var wal_bytes_written: counters.ShardedCounter = .{};
    pub var wal_reads: counters.ShardedCounter = .{};
    pub var wal_fsyncs: counters.ShardedCounter = .{};
    pub var wal_replayed_frames: counters.ShardedCounter = .{};
};

pub const WAL_MAGIC: u32 = 0x4457_414C; // "DWAL"
pub const WAL_VERSION: u8 = 1;
pub const SECTOR_SIZE: usize = 4096;
pub const MAX_FRAME_DATA: usize = 16 * 1024 * 1024; // 16 MiB bounded frame cap

pub const WalOp = enum(u8) {
    write = 1,
    punch_hole = 2,
    truncate = 3,

    pub fn fromByte(b: u8) ?WalOp {
        return switch (b) {
            1 => .write,
            2 => .punch_hole,
            3 => .truncate,
            else => null,
        };
    }
};

pub const WalFrameHeaderWire = extern struct {
    magic_le: [4]u8,
    version: u8,
    op: u8,
    reserved0: [2]u8,
    lsn_le: [8]u8,
    ino_le: [8]u8,
    file_offset_le: [8]u8,
    data_len_le: [8]u8,
    mat_gen_le: [8]u8,
    payload_csum_le: [8]u8,
    header_csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(WalFrameHeaderWire) == 64);
    std.debug.assert(@offsetOf(WalFrameHeaderWire, "header_csum_le") == 56);
}

pub const WalFrameHeader = struct {
    op: WalOp,
    lsn: u64,
    ino: u64,
    file_offset: u64,
    data_len: u64,
    mat_gen: u64,
    payload_csum: u64,

    pub fn encode(self: WalFrameHeader, out: *[@sizeOf(WalFrameHeaderWire)]u8) void {
        var w: WalFrameHeaderWire = .{
            .magic_le = intToLe(u32, WAL_MAGIC),
            .version = WAL_VERSION,
            .op = @backingInt(self.op),
            .reserved0 = @splat(0),
            .lsn_le = intToLe(u64, self.lsn),
            .ino_le = intToLe(u64, self.ino),
            .file_offset_le = intToLe(u64, self.file_offset),
            .data_len_le = intToLe(u64, self.data_len),
            .mat_gen_le = intToLe(u64, self.mat_gen),
            .payload_csum_le = intToLe(u64, self.payload_csum),
            .header_csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(WalFrameHeaderWire, "header_csum_le"));
    }

    pub fn decode(bytes: []const u8) errors.Error!WalFrameHeader {
        if (bytes.len < @sizeOf(WalFrameHeaderWire)) return error.Corrupt;
        const slice = bytes[0..@sizeOf(WalFrameHeaderWire)];
        if (!checksum.verify(slice, @offsetOf(WalFrameHeaderWire, "header_csum_le"))) return error.Corrupt;
        var w: WalFrameHeaderWire = undefined;
        @memcpy(std.mem.asBytes(&w), slice);
        if (std.mem.readInt(u32, &w.magic_le, .little) != WAL_MAGIC) return error.Corrupt;
        if (w.version != WAL_VERSION) return error.Corrupt;
        if (w.reserved0[0] != 0 or w.reserved0[1] != 0) return error.Corrupt;
        const op = WalOp.fromByte(w.op) orelse return error.Corrupt;
        const dlen = std.mem.readInt(u64, &w.data_len_le, .little);
        if (op == .write and dlen > MAX_FRAME_DATA) return error.Corrupt;
        return .{
            .op = op,
            .lsn = std.mem.readInt(u64, &w.lsn_le, .little),
            .ino = std.mem.readInt(u64, &w.ino_le, .little),
            .file_offset = std.mem.readInt(u64, &w.file_offset_le, .little),
            .data_len = dlen,
            .mat_gen = std.mem.readInt(u64, &w.mat_gen_le, .little),
            .payload_csum = std.mem.readInt(u64, &w.payload_csum_le, .little),
        };
    }

    pub fn diskFrameLen(self: WalFrameHeader) usize {
        const payload_bytes: usize = if (self.op == .write) @intCast(self.data_len) else 0;
        return alignUp(@sizeOf(WalFrameHeaderWire) + payload_bytes, SECTOR_SIZE);
    }
};

pub const WalExtentRef = struct {
    wal_node_id: u64,
    lsn: u64,
    wal_frame_offset: u64,
    wal_data_offset: u64,
    len: u64,
};

pub const ReplayedFrame = struct {
    header: WalFrameHeader,
    wal_frame_offset: u64,
    wal_data_offset: u64,
};

pub inline fn alignUp(n: usize, a: usize) usize {
    return (n + a - 1) & ~(a - 1);
}

pub inline fn alignDownU64(n: u64, a: u64) u64 {
    return n & ~(a - 1);
}

/// Crash-safe Local NVMe `O_DIRECT` WAL segment.
pub const LocalWal = struct {
    gpa: Allocator,
    node_id: u64,
    fd: linux.fd_t,
    o_direct: bool,
    mu: Io.Mutex = .init,
    write_pos: u64 = 0,
    next_lsn: u64 = 1,
    dirty: bool = false,

    /// Open (or create) `wal_dir/dgfs-wal.seg` with `O_DIRECT` (falling back
    /// cleanly to buffered+`fdatasync` if the filesystem rejects `O_DIRECT`, e.g. tmpfs).
    pub fn open(gpa: Allocator, wal_dir: []const u8, node_id: u64) errors.Error!*LocalWal {
        if (wal_dir.len == 0 or wal_dir.len + 32 >= linux.PATH_MAX) return error.InvalidArgument;

        // Ensure directory exists.
        var dir_z: [linux.PATH_MAX]u8 = undefined;
        @memcpy(dir_z[0..wal_dir.len], wal_dir);
        dir_z[wal_dir.len] = 0;
        _ = linux.mkdirat(linux.AT.FDCWD, @ptrCast(&dir_z), 0o700);

        var path_buf: [linux.PATH_MAX]u8 = undefined;
        const p = std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], "{s}/dgfs-wal.seg", .{std.mem.trimEnd(u8, wal_dir, "/")}) catch return error.InvalidArgument;
        path_buf[p.len] = 0;

        var o_direct = true;
        var rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_buf), .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .CLOEXEC = true,
            .DIRECT = true,
        }, 0o600);
        if (linux.errno(rc) == .INVAL) {
            o_direct = false;
            rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_buf), .{
                .ACCMODE = .RDWR,
                .CREAT = true,
                .CLOEXEC = true,
            }, 0o600);
        }
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));

        const self = gpa.create(LocalWal) catch {
            _ = linux.close(@intCast(rc));
            return error.OutOfMemory;
        };
        self.* = .{
            .gpa = gpa,
            .node_id = node_id,
            .fd = @intCast(rc),
            .o_direct = o_direct,
        };
        return self;
    }

    pub fn close(self: *LocalWal) void {
        _ = linux.close(self.fd);
        self.gpa.destroy(self);
    }

    fn allocAligned(self: *const LocalWal, len: usize) errors.Error![]align(SECTOR_SIZE) u8 {
        return self.gpa.alignedAlloc(u8, .fromByteUnits(SECTOR_SIZE), len) catch return error.OutOfMemory;
    }

    fn pwriteAll(fd: linux.fd_t, data: []const u8, offset: u64) errors.Error!void {
        var done: usize = 0;
        while (done < data.len) {
            const rc = linux.pwrite(fd, data[done..].ptr, data.len - done, @intCast(offset + done));
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return errors.fromErrno(e);
            if (rc == 0) return error.InputOutput;
            done += rc;
        }
    }

    fn preadExact(fd: linux.fd_t, dst: []u8, offset: u64) errors.Error!usize {
        var got: usize = 0;
        while (got < dst.len) {
            const rc = linux.pread(fd, dst[got..].ptr, dst.len - got, @intCast(offset + got));
            const e = linux.errno(rc);
            if (e == .INTR) continue;
            if (e != .SUCCESS) return errors.fromErrno(e);
            if (rc == 0) break;
            got += rc;
        }
        return got;
    }

    /// Append a `WAL_OP_WRITE` extent frame with 4 KiB `O_DIRECT` alignment
    /// WITHOUT issuing an immediate per-frame `fdatasync`. Caller MUST invoke
    /// `sync(io)` before publishing the returned `WalExtentRef` to TiKV so crash
    /// durability is preserved while allowing batched open-file writes!
    pub fn appendWriteNoSync(self: *LocalWal, io: Io, ino: u64, file_offset: u64, data: []const u8, mat_gen: u64) errors.Error!WalExtentRef {
        if (data.len > MAX_FRAME_DATA) return error.ValueTooLarge;
        const disk_len = alignUp(@sizeOf(WalFrameHeaderWire) + data.len, SECTOR_SIZE);
        const buf = try self.allocAligned(disk_len);
        defer self.gpa.free(buf);
        @memset(buf, 0);

        const payload_csum = checksum.hash64(data);

        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        const lsn = self.next_lsn;
        const frame_off = self.write_pos;
        const hdr: WalFrameHeader = .{
            .op = .write,
            .lsn = lsn,
            .ino = ino,
            .file_offset = file_offset,
            .data_len = data.len,
            .mat_gen = mat_gen,
            .payload_csum = payload_csum,
        };
        hdr.encode(buf[0..@sizeOf(WalFrameHeaderWire)]);
        if (data.len > 0) @memcpy(buf[@sizeOf(WalFrameHeaderWire)..][0..data.len], data);

        try pwriteAll(self.fd, buf, frame_off);

        self.next_lsn += 1;
        self.write_pos += disk_len;
        self.dirty = true;
        stats.wal_appends.inc();
        stats.wal_bytes_written.add(data.len);

        return .{
            .wal_node_id = self.node_id,
            .lsn = lsn,
            .wal_frame_offset = frame_off,
            .wal_data_offset = frame_off + @sizeOf(WalFrameHeaderWire),
            .len = data.len,
        };
    }

    /// Flush all un-synced WAL frames durably to NVMe (`fdatasync`).
    pub fn sync(self: *LocalWal, io: Io) errors.Error!void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (!self.dirty) return;
        const frc = linux.fdatasync(self.fd);
        if (linux.errno(frc) != .SUCCESS) return errors.fromErrno(linux.errno(frc));
        self.dirty = false;
        stats.wal_fsyncs.inc();
    }

    /// Append a `WAL_OP_WRITE` extent frame with 4 KiB `O_DIRECT` alignment + `fdatasync`.
    pub fn appendWrite(self: *LocalWal, io: Io, ino: u64, file_offset: u64, data: []const u8, mat_gen: u64) errors.Error!WalExtentRef {
        const ref = try self.appendWriteNoSync(io, ino, file_offset, data, mat_gen);
        try self.sync(io);
        return ref;
    }

    /// Append a metadata-only WAL control record (`punch_hole` or `truncate`).
    pub fn appendControl(self: *LocalWal, io: Io, op: WalOp, ino: u64, file_offset: u64, len_or_size: u64, mat_gen: u64) errors.Error!u64 {
        std.debug.assert(op != .write);
        const buf = try self.allocAligned(SECTOR_SIZE);
        defer self.gpa.free(buf);
        @memset(buf, 0);

        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        const lsn = self.next_lsn;
        const frame_off = self.write_pos;
        const hdr: WalFrameHeader = .{
            .op = op,
            .lsn = lsn,
            .ino = ino,
            .file_offset = file_offset,
            .data_len = len_or_size,
            .mat_gen = mat_gen,
            .payload_csum = 0,
        };
        hdr.encode(buf[0..@sizeOf(WalFrameHeaderWire)]);
        try pwriteAll(self.fd, buf, frame_off);
        const frc = linux.fdatasync(self.fd);
        if (linux.errno(frc) != .SUCCESS) return errors.fromErrno(linux.errno(frc));

        self.next_lsn += 1;
        self.write_pos += SECTOR_SIZE;
        stats.wal_appends.inc();
        stats.wal_fsyncs.inc();
        return lsn;
    }

    /// Read payload bytes from any committed WAL data offset (handles `O_DIRECT`
    /// 4 KiB sector alignment transparently).
    pub fn readPayload(self: *const LocalWal, wal_data_offset: u64, dst: []u8) errors.Error!usize {
        if (dst.len == 0) return 0;
        const aligned_start = alignDownU64(wal_data_offset, SECTOR_SIZE);
        const lead: usize = @intCast(wal_data_offset - aligned_start);
        const aligned_len = alignUp(lead + dst.len, SECTOR_SIZE);

        const bounce = try self.allocAligned(aligned_len);
        defer self.gpa.free(bounce);

        const got = try preadExact(self.fd, bounce, aligned_start);
        if (got <= lead) return 0;
        const avail = @min(dst.len, got - lead);
        @memcpy(dst[0..avail], bounce[lead..][0..avail]);
        stats.wal_reads.inc();
        return avail;
    }

    /// Deterministic crash replay from offset 0: validates header + payload
    /// checksums and stops cleanly at any torn/truncated tail!
    pub fn replay(self: *LocalWal, io: Io, gpa: Allocator) errors.Error!std.ArrayList(ReplayedFrame) {
        var out: std.ArrayList(ReplayedFrame) = .empty;
        errdefer out.deinit(gpa);

        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        if (linux.errno(linux.statx(self.fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx)) != .SUCCESS) {
            return error.InputOutput;
        }
        const file_len = stx.size;

        const head_sector = try self.allocAligned(SECTOR_SIZE);
        defer self.gpa.free(head_sector);

        var pos: u64 = 0;
        var last_lsn: u64 = 0;
        while (pos + SECTOR_SIZE <= file_len) {
            const got = try preadExact(self.fd, head_sector, pos);
            if (got < SECTOR_SIZE) break;

            const hdr = WalFrameHeader.decode(head_sector) catch break;
            if (hdr.lsn == 0 or hdr.lsn <= last_lsn) break;
            const disk_len = hdr.diskFrameLen();
            if (pos + disk_len > file_len) break; // torn/truncated tail!

            if (hdr.op == .write and hdr.data_len > 0) {
                const full = try self.allocAligned(disk_len);
                defer self.gpa.free(full);
                const ngot = try preadExact(self.fd, full, pos);
                if (ngot < disk_len) break;
                const payload = full[@sizeOf(WalFrameHeaderWire)..][0..@intCast(hdr.data_len)];
                if (checksum.hash64(payload) != hdr.payload_csum) break; // torn payload!
            }

            out.append(gpa, .{
                .header = hdr,
                .wal_frame_offset = pos,
                .wal_data_offset = pos + @sizeOf(WalFrameHeaderWire),
            }) catch return error.OutOfMemory;
            last_lsn = hdr.lsn;
            pos += disk_len;
            stats.wal_replayed_frames.inc();
        }

        self.write_pos = pos;
        self.next_lsn = last_lsn + 1;
        return out;
    }

    /// Reclaim WAL space once all dirty overlays have been materialized.
    pub fn resetIfClean(self: *LocalWal, io: Io) errors.Error!void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        const rc = linux.ftruncate(self.fd, 0);
        if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
        _ = linux.fdatasync(self.fd);
        self.write_pos = 0;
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

test "LocalWal: O_DIRECT 4 KiB append, payload read, simulated torn-tail crash replay, and clean continuation" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_abs);

    // 1. Append 2 write frames + 1 punch_hole frame.
    {
        const wal = try LocalWal.open(gpa, dir_abs, 100);
        defer wal.close();

        const r1 = try wal.appendWrite(io, 42, 0, "hello-nvme-wal-frame-1", 1);
        const r2 = try wal.appendWrite(io, 42, 4096, "second-patch-extent", 2);
        const lsn3 = try wal.appendControl(io, .punch_hole, 42, 8192, 4096, 3);
        try testing.expectEqual(@as(u64, 1), r1.lsn);
        try testing.expectEqual(@as(u64, 2), r2.lsn);
        try testing.expectEqual(@as(u64, 3), lsn3);

        var rbuf: [64]u8 = undefined;
        const n1 = try wal.readPayload(r1.wal_data_offset, rbuf[0..r1.len]);
        try testing.expectEqualStrings("hello-nvme-wal-frame-1", rbuf[0..n1]);
        const n2 = try wal.readPayload(r2.wal_data_offset, rbuf[0..r2.len]);
        try testing.expectEqualStrings("second-patch-extent", rbuf[0..n2]);

        // Simulate power-loss torn tail: append 1024 bytes of garbage past the last committed sector!
        const garbage: [1024]u8 = @splat(0xDE);
        var pz: [linux.PATH_MAX]u8 = undefined;
        const p = try std.fmt.bufPrint(pz[0 .. pz.len - 1], "{s}/dgfs-wal.seg", .{dir_abs});
        pz[p.len] = 0;
        const gfd: linux.fd_t = @intCast(linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .WRONLY, .APPEND = true }, 0));
        defer _ = linux.close(gfd);
        _ = linux.write(gfd, &garbage, garbage.len);
    }

    // 2. Reopen & replay -> MUST recover all 3 committed frames cleanly, ignoring torn tail!
    {
        const wal = try LocalWal.open(gpa, dir_abs, 100);
        defer wal.close();

        var frames = try wal.replay(io, gpa);
        defer frames.deinit(gpa);
        try testing.expectEqual(@as(usize, 3), frames.items.len);
        try testing.expectEqual(@as(u64, 1), frames.items[0].header.lsn);
        try testing.expectEqual(@as(u64, 2), frames.items[1].header.lsn);
        try testing.expectEqual(WalOp.punch_hole, frames.items[2].header.op);

        var rbuf: [64]u8 = undefined;
        const n = try wal.readPayload(frames.items[1].wal_data_offset, rbuf[0..@intCast(frames.items[1].header.data_len)]);
        try testing.expectEqualStrings("second-patch-extent", rbuf[0..n]);

        // Appending frame 4 overwrites the torn tail seamlessly!
        const r4 = try wal.appendWrite(io, 42, 16384, "post-crash-write", 4);
        try testing.expectEqual(@as(u64, 4), r4.lsn);
    }
}

fn walHeaderFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    _ = WalFrameHeader.decode(buf[0..len]) catch {};
}

test "fuzz: WalFrameHeader decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, walHeaderFuzz, .{
        .corpus = &.{ fuzzkit.slice("DWAL-corrupt"), fuzzkit.slice(&.{ 0x4C, 0x41, 0x57, 0x44, 1, 1 }) },
    });
}

test {
    _ = @import("wal_model.zig");
}
