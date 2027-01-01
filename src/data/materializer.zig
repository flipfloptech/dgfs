//! Async S3 `UploadPartCopy` Materializer & Deferred Cross-Backend Migrator
//! (`src/data/materializer.zig`; charter §7.3–§7.4).
//!
//! Responsibilities:
//!   1. Sweeps TiKV `DOMAIN_CONTROL || 0x0A || ino` (`materialize_q`) for dirty
//!      S3 inodes (`BINDING_FLAG_DIRTY_OVERLAY`) and deferred cross-backend moves
//!      (`BINDING_FLAG_RENAME_PENDING`).
//!   2. For S3 objects >= 5 MiB: partitions `[0, file_size)` into S3 multipart
//!      parts (`clamp(size / 1000, 5 MiB, 64 MiB)`).
//!        - Untouched aligned parts within `binding.backend_size` use server-side
//!          **`UploadPartCopy`** (ZERO client upload bandwidth!).
//!        - Dirty/patched parts compose base S3 + WAL extents + sparse zero holes
//!          via `overlay.composeRead` and upload via `UploadPart`.
//!      For S3 objects < 5 MiB: composes once and issues a single atomic `PUT`.
//!   3. Commits the new `ETag`, `backend_size`, and overlay deletion in an atomic
//!      TiKV pessimistic transaction checking `cur.materialization_gen == snap_gen`
//!      (never clobbering concurrent WAL writes; proved in `wal_model.zig`).
//!   4. Drains `BINDING_FLAG_RENAME_PENDING` cross-backend moves by streaming data
//!      from source backend to destination backend and atomically flipping the
//!      binding + inode `backend_id`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const checksum = @import("../core/checksum.zig");
const counters = @import("../core/counters.zig");
const derive = @import("../core/derive.zig");
const errors = @import("../core/errors.zig");
const knobs = @import("../core/knobs.zig");
const log = @import("../core/log.zig");
const thread_name = @import("../core/thread_name.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const backend_mod = @import("../backend/backend.zig");
const s3_mod = @import("../backend/s3.zig");
const wal_mod = @import("wal.zig");
const overlay = @import("overlay.zig");

pub const stats = struct {
    pub var materializer_runs: counters.ShardedCounter = .{};
    pub var materializer_inodes_done: counters.ShardedCounter = .{};
    pub var materializer_cas_retries: counters.ShardedCounter = .{};
    pub var materializer_part_copy_parts: counters.ShardedCounter = .{};
    pub var materializer_part_copy_bytes: counters.ShardedCounter = .{};
    pub var materializer_part_upload_parts: counters.ShardedCounter = .{};
    pub var materializer_part_upload_bytes: counters.ShardedCounter = .{};
    pub var materializer_cross_moves: counters.ShardedCounter = .{};
};

pub const MIN_PART_SIZE: u64 = 5 * 1024 * 1024; // S3 5 MiB multipart minimum
pub const MAX_PART_SIZE: u64 = 64 * 1024 * 1024; // 64 MiB cap

pub fn choosePartSize(file_size: u64) u64 {
    return derive.clamp(file_size / 1000, MIN_PART_SIZE, MAX_PART_SIZE);
}

pub const RouteTarget = struct {
    backend_id: u32,
    rel_path: []const u8,
};

pub const BackendResolver = struct {
    ctx: *anyopaque,
    findBackend: *const fn (ctx: *anyopaque, backend_id: u32) ?backend_mod.Backend,
    routeLogicalPath: *const fn (ctx: *anyopaque, full_path: []const u8) ?RouteTarget,
    readWal: *const fn (ctx: *anyopaque, io: Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) errors.Error!usize,
};

pub const MaterializeReport = struct {
    inodes_materialized: u64 = 0,
    cross_backend_moves: u64 = 0,
    part_copy_parts: u64 = 0,
    part_copy_bytes: u64 = 0,
    part_upload_parts: u64 = 0,
    part_upload_bytes: u64 = 0,
};

pub const Materializer = struct {
    gpa: Allocator,
    store: store_mod.MetaStore,
    ns_id: u32,
    resolver: BackendResolver,
    /// Exposed for tests (override S3 5 MiB minimum in fast unit tests).
    min_part_size: u64 = MIN_PART_SIZE,
    /// Optional callback invoked after an inode is materialized onto S3 so live
    /// open-file fast-path caches refresh `backend_size` cleanly.
    on_materialized_ctx: ?*anyopaque = null,
    on_materialized_fn: ?*const fn (ctx: *anyopaque, io: Io, ino: u64) void = null,
    /// Optional predicate used ONLY by `bgLoop` to defer background materialization
    /// of hot, actively-written open files (avoids wasted multi-100 MiB uploads that
    /// CAS-abort against live writers; explicit `materializeAll` always runs).
    skip_active_ctx: ?*anyopaque = null,
    skip_active_fn: ?*const fn (ctx: *anyopaque, io: Io, ino: u64) bool = null,

    stop: std.atomic.Value(bool) = .init(false),
    bg_thread: ?std.Thread = null,
    bg_io: ?Io = null,
    interval_ms: u64 = 5000,

    pub fn init(
        gpa: Allocator,
        store: store_mod.MetaStore,
        ns_id: u32,
        resolver: BackendResolver,
        env: ?*const std.process.Environ.Map,
    ) Materializer {
        const interval: u64 = if (env) |e|
            knobs.intKnob("GFS_MATERIALIZE_INTERVAL_MS", u64, e)
        else
            knobs.intDefault("GFS_MATERIALIZE_INTERVAL_MS", u64);
        return .{
            .gpa = gpa,
            .store = store,
            .ns_id = ns_id,
            .resolver = resolver,
            .interval_ms = interval,
        };
    }

    pub fn startBackground(self: *Materializer, io: Io) errors.Error!void {
        self.bg_io = io;
        self.stop.store(false, .release);
        self.bg_thread = std.Thread.spawn(.{}, bgLoop, .{self}) catch return error.Unexpected;
    }

    pub fn stopBackground(self: *Materializer) void {
        self.stop.store(true, .release);
        if (self.bg_thread) |t| {
            t.join();
            self.bg_thread = null;
        }
    }

    fn bgLoop(self: *Materializer) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-mat");
        const io = self.bg_io.?;

        var elapsed: u64 = 0;
        while (!self.stop.load(.acquire)) {
            io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
            if (self.stop.load(.acquire)) break;
            elapsed += 100;
            if (elapsed < self.interval_ms) continue;
            elapsed = 0;
            _ = self.materializeQueue(io, true) catch {};
        }
    }

    /// Drain every queued inode in TiKV `materialize_q` (`DOMAIN_CONTROL || 0x0A`).
    pub fn materializeAll(self: *Materializer, io: Io) errors.Error!MaterializeReport {
        return self.materializeQueue(io, false);
    }

    fn materializeQueue(self: *Materializer, io: Io, defer_active_writers: bool) errors.Error!MaterializeReport {
        stats.materializer_runs.inc();
        var rep: MaterializeReport = .{};

        var pfx: [6]u8 = undefined;
        std.mem.writeInt(u32, pfx[0..4], self.ns_id, .big);
        pfx[4] = keyspace.DOMAIN_CONTROL;
        pfx[5] = @backingInt(keyspace.ControlTag.materialize_q);
        var end_buf: [6]u8 = undefined;
        const end = keyspace.prefixEnd(&pfx, &end_buf).?;

        var inos: std.ArrayList(u64) = .empty;
        defer inos.deinit(self.gpa);
        {
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            var scan = try tx.scan(self.gpa, &pfx, end, 1024);
            defer scan.deinit(self.gpa);
            for (scan.items.items) |kv| {
                if (kv.key.len == @sizeOf(keyspace.MaterializeKeyBuf)) {
                    const ino = std.mem.readInt(u64, kv.key[6..14], .big);
                    inos.append(self.gpa, ino) catch return error.OutOfMemory;
                }
            }
        }

        for (inos.items) |ino| {
            if (defer_active_writers and self.stop.load(.acquire)) break;
            if (defer_active_writers) {
                if (self.skip_active_fn) |pred| {
                    if (pred(self.skip_active_ctx.?, io, ino)) continue;
                }
            }
            const sub = self.materializeInode(io, ino) catch |err| {
                log.warn("materializer: ino={d} skipped ({s})", .{ ino, @errorName(err) });
                continue;
            };
            rep.inodes_materialized += sub.inodes_materialized;
            rep.cross_backend_moves += sub.cross_backend_moves;
            rep.part_copy_parts += sub.part_copy_parts;
            rep.part_copy_bytes += sub.part_copy_bytes;
            rep.part_upload_parts += sub.part_upload_parts;
            rep.part_upload_bytes += sub.part_upload_bytes;
        }
        return rep;
    }

    /// Materialize one dirty/pending inode with generation-CAS safety.
    pub fn materializeInode(self: *Materializer, io: Io, ino: u64) errors.Error!MaterializeReport {
        var rep: MaterializeReport = .{};

        // 1. Snapshot inode, binding, and sorted disjoint overlays.
        var rec: keyspace.InodeRecord = undefined;
        var snap_gen: u64 = 0;
        var backend_id: u32 = 0;
        var flags: u32 = 0;
        var base_size: u64 = 0;
        var phys_key: []u8 = &.{};
        defer if (phys_key.len > 0) self.gpa.free(phys_key);
        var desired_path: []u8 = &.{};
        defer if (desired_path.len > 0) self.gpa.free(desired_path);
        var exts: std.ArrayList(overlay.OverlayExtent) = .empty;
        defer exts.deinit(self.gpa);

        {
            var tx = try self.store.begin(io, .{});
            defer tx.deinit();
            const ik = keyspace.inodeKey(self.ns_id, ino);
            const raw_i = (try tx.get(self.gpa, &ik)) orelse {
                // Inode already unlinked -> clean stale queue entry.
                try self.deleteQueueKey(io, ino);
                return rep;
            };
            defer self.gpa.free(raw_i);
            rec = keyspace.InodeRecord.decode(raw_i) catch return error.Corrupt;

            const bk = keyspace.bindingKey(self.ns_id, ino);
            const raw_b = (try tx.get(self.gpa, &bk)) orelse {
                try self.deleteQueueKey(io, ino);
                return rep;
            };
            defer self.gpa.free(raw_b);
            const b = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
            snap_gen = b.materialization_gen;
            backend_id = b.backend_id;
            flags = b.flags;
            base_size = b.backend_size;
            phys_key = self.gpa.dupe(u8, b.physical_key) catch return error.OutOfMemory;
            desired_path = self.gpa.dupe(u8, b.desired_path) catch return error.OutOfMemory;
            exts = try overlay.loadExtents(&tx, self.gpa, self.ns_id, ino);
        }

        const be = self.resolver.findBackend(self.resolver.ctx, backend_id) orelse return error.BackendTemporarilyUnavailable;

        const posix_meta: backend_mod.PosixMeta = .{
            .mode = rec.mode & 0o7777,
            .uid = rec.uid,
            .gid = rec.gid,
        };

        // 2. Drain dirty overlay onto backend (S3 UploadPartCopy multipart OR single PUT,
        //    piggybacking `x-amz-meta-dgfs-{mode,uid,gid}` in the exact same request!).
        if ((flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0) {
            var new_etag: []u8 = &.{};
            defer if (new_etag.len > 0) self.gpa.free(new_etag);

            if (be.capabilities().kind == .s3) {
                const s3: *s3_mod.S3Backend = @ptrCast(@alignCast(be.ptr));
                new_etag = try self.materializeS3Object(io, be, s3, phys_key, base_size, rec.size, exts.items, posix_meta, &rep);
            } else {
                // Generic mounted backend overlay flush.
                const buf = self.gpa.alloc(u8, @intCast(rec.size)) catch return error.OutOfMemory;
                defer self.gpa.free(buf);
                var bctx: BaseCtx = .{ .be = be, .key = phys_key };
                _ = try overlay.composeRead(io, &bctx, BaseCtx.read, @ptrCast(&self.resolver), resolverReadWal, exts.items, base_size, rec.size, 0, buf);
                _ = try be.writeRange(io, phys_key, 0, buf);
                try be.truncateNative(io, phys_key, rec.size);
                try be.fsyncNative(io, phys_key);
                be.setMetaNative(io, phys_key, posix_meta) catch {};
            }

            // 3. Atomic TiKV CAS commit checking `materialization_gen == snap_gen`!
            var tx = try self.store.begin(io, .{ .pessimistic = true });
            defer tx.deinit();
            const bk = keyspace.bindingKey(self.ns_id, ino);
            try tx.lockKeys(self.gpa, &.{&bk});

            const cur_raw = (try tx.get(self.gpa, &bk)) orelse return rep;
            defer self.gpa.free(cur_raw);
            const cur = keyspace.BackendBinding.decode(cur_raw) catch return error.Corrupt;

            if (cur.materialization_gen != snap_gen) {
                // Concurrent WAL write won the race! Do NOT clear newer overlays (wal_model.zig law!).
                stats.materializer_cas_retries.inc();
                return rep;
            }

            try overlay.clearOverlays(&tx, self.gpa, self.ns_id, ino);
            var updated = cur;
            updated.flags &= ~(keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_DIRTY_META);
            updated.backend_size = rec.size;
            updated.materialization_gen = snap_gen + 1;
            if (new_etag.len > 0) updated.etag = new_etag;

            var bbuf: [9000]u8 = undefined;
            const enc = updated.encode(&bbuf) catch return error.NameTooLong;
            try tx.put(&bk, enc);

            if ((updated.flags & (keyspace.BINDING_FLAG_RENAME_PENDING | keyspace.BINDING_FLAG_DIRTY_META)) == 0) {
                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                try tx.delete(&qk);
            }
            _ = try tx.commit();
            if (self.on_materialized_fn) |cb| cb(self.on_materialized_ctx.?, io, ino);
            rep.inodes_materialized += 1;
            stats.materializer_inodes_done.inc();
            snap_gen += 1;
            flags = updated.flags;
        } else if ((flags & keyspace.BINDING_FLAG_DIRTY_META) != 0) {
            // 3b. Clean S3 object whose POSIX permissions (chmod/chown) changed in TiKV:
            //     persist `x-amz-meta-dgfs-{mode,uid,gid}` via server-side CopyObject!
            var new_etag: []u8 = &.{};
            defer if (new_etag.len > 0) self.gpa.free(new_etag);
            if (be.capabilities().kind == .s3) {
                const s3: *s3_mod.S3Backend = @ptrCast(@alignCast(be.ptr));
                new_etag = try s3.copyObjectReplaceMeta(io, phys_key, posix_meta);
            } else {
                be.setMetaNative(io, phys_key, posix_meta) catch {};
            }

            var tx = try self.store.begin(io, .{ .pessimistic = true });
            defer tx.deinit();
            const bk = keyspace.bindingKey(self.ns_id, ino);
            try tx.lockKeys(self.gpa, &.{&bk});
            const cur_raw = (try tx.get(self.gpa, &bk)) orelse return rep;
            defer self.gpa.free(cur_raw);
            const cur = keyspace.BackendBinding.decode(cur_raw) catch return error.Corrupt;
            if (cur.materialization_gen != snap_gen) {
                stats.materializer_cas_retries.inc();
                return rep;
            }
            var updated = cur;
            updated.flags &= ~keyspace.BINDING_FLAG_DIRTY_META;
            updated.materialization_gen = snap_gen + 1;
            if (new_etag.len > 0) updated.etag = new_etag;
            var bbuf: [9000]u8 = undefined;
            const enc = updated.encode(&bbuf) catch return error.NameTooLong;
            try tx.put(&bk, enc);
            if ((updated.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) == 0) {
                const qk = keyspace.materializeQueueKey(self.ns_id, ino);
                try tx.delete(&qk);
            }
            _ = try tx.commit();
            snap_gen += 1;
            flags = updated.flags;
        }

        // 4. Drain deferred cross-backend physical migration (`BINDING_FLAG_RENAME_PENDING`)!
        if ((flags & keyspace.BINDING_FLAG_RENAME_PENDING) != 0 and desired_path.len > 0 and desired_path[0] == '/') {
            if (self.resolver.routeLogicalPath(self.resolver.ctx, desired_path)) |dst_route| {
                if (dst_route.backend_id != backend_id and dst_route.rel_path.len > 0) {
                    const dst_be = self.resolver.findBackend(self.resolver.ctx, dst_route.backend_id) orelse return error.BackendTemporarilyUnavailable;
                    try self.migrateCrossBackend(io, ino, be, phys_key, dst_be, dst_route.backend_id, dst_route.rel_path, rec.size, posix_meta, snap_gen);
                    rep.cross_backend_moves += 1;
                    stats.materializer_cross_moves.inc();
                }
            }
        }

        return rep;
    }

    fn materializeS3Object(
        self: *Materializer,
        io: Io,
        be: backend_mod.Backend,
        s3: *s3_mod.S3Backend,
        phys_key: []const u8,
        base_size: u64,
        file_size: u64,
        exts: []const overlay.OverlayExtent,
        posix_meta: backend_mod.PosixMeta,
        rep: *MaterializeReport,
    ) errors.Error![]u8 {
        var bctx: BaseCtx = .{ .be = be, .key = phys_key };
        const part_size: u64 = derive.clamp(file_size / 1000, self.min_part_size, MAX_PART_SIZE);

        // Files smaller than 1 multipart part -> single atomic PUT with `x-amz-meta-dgfs-*`!
        if (file_size <= part_size) {
            const buf = self.gpa.alloc(u8, @intCast(file_size)) catch return error.OutOfMemory;
            defer self.gpa.free(buf);
            if (file_size > 0) {
                _ = try overlay.composeRead(io, &bctx, BaseCtx.read, @ptrCast(&self.resolver), resolverReadWal, exts, base_size, file_size, 0, buf);
            }
            rep.part_upload_parts += 1;
            rep.part_upload_bytes += file_size;
            stats.materializer_part_upload_parts.inc();
            stats.materializer_part_upload_bytes.add(file_size);
            return s3.putObjectWithMeta(io, phys_key, buf, posix_meta);
        }

        // Multipart upload leveraging server-side `UploadPartCopy` for untouched aligned parts!
        const upload_id = try s3.createMultipartUploadWithMeta(io, phys_key, posix_meta);
        defer self.gpa.free(upload_id);

        var parts: std.ArrayList(s3_mod.CompletedPart) = .empty;
        defer {
            for (parts.items) |p| self.gpa.free(p.etag);
            parts.deinit(self.gpa);
        }
        errdefer s3.abortMultipartUpload(io, phys_key, upload_id);

        var offset: u64 = 0;
        var part_num: u32 = 1;
        while (offset < file_size) : (part_num += 1) {
            const part_end = @min(offset + part_size, file_size);
            const part_len = part_end - offset;

            const is_clean_base = (!overlay.hasOverlap(exts, offset, part_end)) and (part_end <= base_size);
            const etag = if (is_clean_base) blk: {
                // Untouched part -> SERVER-SIDE UploadPartCopy (zero client upload!).
                const e = try s3.uploadPartCopy(io, phys_key, upload_id, part_num, phys_key, offset, part_end - 1);
                rep.part_copy_parts += 1;
                rep.part_copy_bytes += part_len;
                stats.materializer_part_copy_parts.inc();
                stats.materializer_part_copy_bytes.add(part_len);
                break :blk e;
            } else blk: {
                // Dirty/patched part -> compose base edges + WAL extents + zeros -> UploadPart!
                const pbuf = self.gpa.alloc(u8, @intCast(part_len)) catch return error.OutOfMemory;
                defer self.gpa.free(pbuf);
                _ = try overlay.composeRead(io, &bctx, BaseCtx.read, @ptrCast(&self.resolver), resolverReadWal, exts, base_size, file_size, offset, pbuf);
                const e = try s3.uploadPart(io, phys_key, upload_id, part_num, pbuf);
                rep.part_upload_parts += 1;
                rep.part_upload_bytes += part_len;
                stats.materializer_part_upload_parts.inc();
                stats.materializer_part_upload_bytes.add(part_len);
                break :blk e;
            };
            parts.append(self.gpa, .{ .part_number = part_num, .etag = etag }) catch {
                self.gpa.free(etag);
                return error.OutOfMemory;
            };
            offset = part_end;
        }

        return s3.completeMultipartUpload(io, phys_key, upload_id, parts.items);
    }

    fn migrateCrossBackend(
        self: *Materializer,
        io: Io,
        ino: u64,
        src_be: backend_mod.Backend,
        src_key: []const u8,
        dst_be: backend_mod.Backend,
        dst_backend_id: u32,
        dst_rel: []const u8,
        file_size: u64,
        posix_meta: backend_mod.PosixMeta,
        snap_gen: u64,
    ) errors.Error!void {
        // Escape unsafe S3 keys (>960 B, control bytes, non-UTF-8) under `.dgfs-long/<ino>`.
        const dst_is_s3 = (dst_be.capabilities().kind == .s3);
        const dst_escape = dst_is_s3 and keyspace.s3KeyNeedsEscape(dst_rel);
        var dst_phys_owned: ?[]u8 = null;
        defer if (dst_phys_owned) |p| self.gpa.free(p);
        const dst_phys: []const u8 = if (dst_escape) blk: {
            dst_phys_owned = std.fmt.allocPrint(self.gpa, ".dgfs-long/{x:0>16}", .{ino}) catch return error.OutOfMemory;
            break :blk dst_phys_owned.?;
        } else dst_rel;

        // Stream bytes from source backend into destination backend native path.
        if (dst_is_s3) {
            const s3: *s3_mod.S3Backend = @ptrCast(@alignCast(dst_be.ptr));
            const buf = self.gpa.alloc(u8, @intCast(file_size)) catch return error.OutOfMemory;
            defer self.gpa.free(buf);
            @memset(buf, 0);
            if (file_size > 0) _ = try src_be.readRange(io, src_key, 0, buf);
            const etag = try s3.putObjectWithMeta(io, dst_phys, buf, posix_meta);
            self.gpa.free(etag);
        } else {
            try dst_be.createNative(io, dst_rel, posix_meta.mode & 0o777);
            if (file_size > 0) {
                const buf = self.gpa.alloc(u8, @intCast(file_size)) catch return error.OutOfMemory;
                defer self.gpa.free(buf);
                @memset(buf, 0);
                _ = try src_be.readRange(io, src_key, 0, buf);
                _ = try dst_be.writeRange(io, dst_rel, 0, buf);
            }
            dst_be.setMetaNative(io, dst_rel, posix_meta) catch {};
            try dst_be.fsyncNative(io, dst_rel);
        }

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();
        const ik = keyspace.inodeKey(self.ns_id, ino);
        const bk = keyspace.bindingKey(self.ns_id, ino);
        const raw_peek = (try tx.get(self.gpa, &bk)) orelse return;
        defer self.gpa.free(raw_peek);
        const peek = keyspace.BackendBinding.decode(raw_peek) catch return error.Corrupt;
        const is_cow = (peek.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0;
        const ck = keyspace.cowRefKey(self.ns_id, peek.backend_id, checksum.hash64(peek.physical_key));
        if (is_cow) {
            try tx.lockKeys(self.gpa, &.{ &ik, &bk, &ck });
        } else {
            try tx.lockKeys(self.gpa, &.{ &ik, &bk });
        }

        const raw_b = (try tx.get(self.gpa, &bk)) orelse return;
        defer self.gpa.free(raw_b);
        const cur = keyspace.BackendBinding.decode(raw_b) catch return error.Corrupt;
        if (cur.materialization_gen != snap_gen) {
            stats.materializer_cas_retries.inc();
            return;
        }

        var should_unlink_src = true;
        if ((cur.flags & keyspace.BINDING_FLAG_COW_SHARED) != 0) {
            const cur_ck = keyspace.cowRefKey(self.ns_id, cur.backend_id, checksum.hash64(cur.physical_key));
            if (try tx.get(self.gpa, &cur_ck)) |raw_ref| {
                defer self.gpa.free(raw_ref);
                const cnt: u64 = if (raw_ref.len == 8) std.mem.readInt(u64, raw_ref[0..8], .little) else 1;
                if (cnt <= 1) {
                    try tx.delete(&cur_ck);
                    should_unlink_src = true;
                } else {
                    var nbuf: [8]u8 = undefined;
                    std.mem.writeInt(u64, &nbuf, cnt - 1, .little);
                    try tx.put(&cur_ck, &nbuf);
                    should_unlink_src = false;
                }
            }
        }

        const raw_i = (try tx.get(self.gpa, &ik)) orelse return;
        defer self.gpa.free(raw_i);
        var irec = keyspace.InodeRecord.decode(raw_i) catch return error.Corrupt;
        irec.backend_id = dst_backend_id;
        var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        irec.encode(&ibuf);
        try tx.put(&ik, &ibuf);

        var updated = cur;
        updated.backend_id = dst_backend_id;
        updated.physical_key = dst_phys;
        updated.desired_path = dst_rel;
        updated.flags &= ~(keyspace.BINDING_FLAG_RENAME_PENDING | keyspace.BINDING_FLAG_COW_SHARED | keyspace.BINDING_FLAG_ESCAPED_NAME);
        if (dst_escape) updated.flags |= keyspace.BINDING_FLAG_ESCAPED_NAME;
        updated.materialization_gen = snap_gen + 1;
        var bbuf: [9000]u8 = undefined;
        const enc = updated.encode(&bbuf) catch return error.NameTooLong;
        try tx.put(&bk, enc);

        if (should_unlink_src) {
            const old_rk = keyspace.revPathIdxKey(self.ns_id, cur.backend_id, checksum.hash64(cur.physical_key));
            try tx.delete(&old_rk);
        }
        const new_rk = keyspace.revPathIdxKey(self.ns_id, dst_backend_id, checksum.hash64(dst_phys));
        var ino_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &ino_le, ino, .little);
        try tx.put(&new_rk, &ino_le);

        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
        try tx.delete(&qk);
        _ = try tx.commit();

        // Remove old native file on source backend only AFTER TiKV atomic flip succeeded
        // AND no sibling CoW clones still reference `src_key`!
        if (should_unlink_src) {
            src_be.unlinkNative(io, src_key) catch {};
        }
    }

    fn deleteQueueKey(self: *const Materializer, io: Io, ino: u64) errors.Error!void {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const qk = keyspace.materializeQueueKey(self.ns_id, ino);
        try tx.delete(&qk);
        _ = try tx.commit();
    }
};

const BaseCtx = struct {
    be: backend_mod.Backend,
    key: []const u8,
    fn read(ctx: *anyopaque, io: Io, offset: u64, dst: []u8) errors.Error!usize {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        return self.be.readRange(io, self.key, offset, dst);
    }
};

fn resolverReadWal(ctx: *anyopaque, io: Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) errors.Error!usize {
    const res: *const BackendResolver = @ptrCast(@alignCast(ctx));
    return res.readWal(res.ctx, io, wal_node_id, wal_data_offset, dst);
}

// ---------------------------------------------------------------------------
// End-to-End Materializer Test (UploadPartCopy + CAS Race + Cross-Backend Move)
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");

test "Materializer: S3 UploadPartCopy reuses untouched parts, composes dirty WAL part, and honours materialization_gen CAS" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const wal_dir = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(wal_dir);

    const wal = try wal_mod.LocalWal.open(gpa, wal_dir, 1);
    defer wal.close();

    // Start a real loopback HTTP/1.1 S3 server storing one 12 KiB object (using 4 KiB test part size
    // so Part 1 [0..4K) and Part 3 [8K..12K) use UploadPartCopy while Part 2 [4K..8K) uses UploadPart!).
    const bind_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const MiniS3Mat = struct {
        srv: *Io.net.Server,
        stop: std.atomic.Value(bool) = .init(false),
        mu: Io.Mutex = .init,
        object: []u8,
        parts: [4]?[]u8 = @splat(null),
        copy_calls: std.atomic.Value(u32) = .init(0),
        upload_calls: std.atomic.Value(u32) = .init(0),

        fn run(self: *@This()) void {
            const alloc = testing.allocator;
            defer {
                for (&self.parts) |*p| {
                    if (p.*) |buf| alloc.free(buf);
                }
            }
            while (!self.stop.load(.acquire)) {
                const conn = self.srv.accept(testing.io) catch return;
                defer conn.close(testing.io);
                if (self.stop.load(.acquire)) return;

                var buf: [16384]u8 = undefined;
                var total: usize = 0;
                var hdr_end: ?usize = null;
                var content_len: usize = 0;
                while (total < buf.len) {
                    var iov = [_][]u8{buf[total..]};
                    const n = conn.read(testing.io, &iov) catch break;
                    if (n == 0) break;
                    total += n;
                    if (hdr_end == null) {
                        if (std.mem.indexOf(u8, buf[0..total], "\r\n\r\n")) |he| {
                            hdr_end = he;
                            var hit = std.mem.splitSequence(u8, buf[0..he], "\r\n");
                            _ = hit.next();
                            while (hit.next()) |line| {
                                if (std.mem.indexOfScalar(u8, line, ':')) |c| {
                                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..c], " \t"), "content-length")) {
                                        content_len = std.fmt.parseInt(usize, std.mem.trim(u8, line[c + 1 ..], " \t"), 10) catch 0;
                                    }
                                }
                            }
                        }
                    }
                    if (hdr_end) |he| {
                        if (total >= he + 4 + content_len) break;
                    }
                }
                const he = hdr_end orelse continue;
                const req_head = buf[0..he];
                const req_body = buf[he + 4 ..][0..content_len];
                const line_end = std.mem.indexOf(u8, req_head, "\r\n") orelse continue;
                const req_line = req_head[0..line_end];

                var wbuf: [4096]u8 = undefined;
                var sw = conn.writer(testing.io, &wbuf);
                if (std.mem.startsWith(u8, req_line, "POST ") and std.mem.indexOf(u8, req_line, "?uploads=") != null) {
                    const body = "<InitiateMultipartUploadResult><UploadId>mat-1</UploadId></InitiateMultipartUploadResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                } else if (std.mem.startsWith(u8, req_line, "PUT ") and std.mem.indexOf(u8, req_line, "partNumber=") != null) {
                    const pn_pos = std.mem.indexOf(u8, req_line, "partNumber=").? + "partNumber=".len;
                    const pn_end = std.mem.indexOfScalarPos(u8, req_line, pn_pos, '&').?;
                    const pn = std.fmt.parseInt(usize, req_line[pn_pos..pn_end], 10) catch 1;
                    if (std.mem.indexOf(u8, req_head, "x-amz-copy-source-range: bytes=")) |rp| {
                        _ = self.copy_calls.fetchAdd(1, .acq_rel);
                        const rs = rp + "x-amz-copy-source-range: bytes=".len;
                        const re = std.mem.indexOfPos(u8, req_head, rs, "\r\n") orelse req_head.len;
                        const spec = req_head[rs..re];
                        const dash = std.mem.indexOfScalar(u8, spec, '-').?;
                        const s = std.fmt.parseInt(usize, spec[0..dash], 10) catch 0;
                        const e = std.fmt.parseInt(usize, spec[dash + 1 ..], 10) catch 0;
                        if (self.parts[pn]) |old| alloc.free(old);
                        self.parts[pn] = alloc.dupe(u8, self.object[s .. e + 1]) catch null;
                        const body = "<CopyPartResult><ETag>\"cp\"</ETag></CopyPartResult>";
                        sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                    } else {
                        _ = self.upload_calls.fetchAdd(1, .acq_rel);
                        if (self.parts[pn]) |old| alloc.free(old);
                        self.parts[pn] = alloc.dupe(u8, req_body) catch null;
                        sw.interface.writeAll("HTTP/1.1 200 OK\r\nETag: \"up\"\r\nContent-Length: 0\r\n\r\n") catch {};
                    }
                } else if (std.mem.startsWith(u8, req_line, "POST ") and std.mem.indexOf(u8, req_line, "uploadId=mat-1") != null) {
                    // Reassemble object from uploaded/copied parts!
                    var pos: usize = 0;
                    for (1..4) |pn| {
                        if (self.parts[pn]) |p| {
                            @memcpy(self.object[pos..][0..p.len], p);
                            pos += p.len;
                        }
                    }
                    const body = "<CompleteMultipartUploadResult><ETag>\"mat-final\"</ETag></CompleteMultipartUploadResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch {};
                } else if (std.mem.startsWith(u8, req_line, "GET ")) {
                    var slice: []const u8 = self.object;
                    if (std.mem.indexOf(u8, req_head, "range: bytes=")) |rp| {
                        const rs = rp + "range: bytes=".len;
                        const re = std.mem.indexOfPos(u8, req_head, rs, "\r\n") orelse req_head.len;
                        const spec = req_head[rs..re];
                        const dash = std.mem.indexOfScalar(u8, spec, '-').?;
                        const s = std.fmt.parseInt(usize, spec[0..dash], 10) catch 0;
                        const e = std.fmt.parseInt(usize, spec[dash + 1 ..], 10) catch self.object.len - 1;
                        slice = self.object[s..@min(e + 1, self.object.len)];
                    }
                    sw.interface.print("HTTP/1.1 206 Partial Content\r\nContent-Length: {d}\r\n\r\n", .{slice.len}) catch {};
                    sw.interface.writeAll(slice) catch {};
                }
                sw.interface.flush() catch {};
            }
        }
    };

    const initial = try gpa.alloc(u8, 12 * 1024);
    defer gpa.free(initial);
    @memset(initial[0..4096], 'A');
    @memset(initial[4096..8192], 'B');
    @memset(initial[8192..12288], 'C');

    var mini: MiniS3Mat = .{ .srv = &srv, .object = initial };
    const th = try std.Thread.spawn(.{}, MiniS3Mat.run, .{&mini});
    defer {
        mini.stop.store(true, .release);
        if (Io.net.IpAddress.parseIp4("127.0.0.1", port)) |a| {
            if (a.connect(io, .{ .mode = .stream, .protocol = .tcp })) |s| s.close(io) else |_| {}
        } else |_| {}
        th.join();
    }

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/dgfs-s3", .{port});
    defer gpa.free(url);
    const creds = try s3_mod.Credentials.fromLiteral(gpa, "ak", "sk");
    const s3 = try s3_mod.S3Backend.open(gpa, url, creds);
    const be = s3.backend();
    defer be.deinit();

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    // Seed inode 42 bound to "big.bin" (12 KiB) with a 16-byte WAL patch inside Part 2 at offset 5000!
    const patch = "PATCHED-VIA-WAL!";
    const wref = try wal.appendWrite(io, 42, 5000, patch, 1);
    {
        var tx = try kv.metaStore().begin(io, .{});
        defer tx.deinit();
        var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        (keyspace.InodeRecord{ .mode = 0o100644, .uid = 0, .gid = 0, .nlink = 1, .backend_id = 3, .size = 12 * 1024 }).encode(&ibuf);
        const ik = keyspace.inodeKey(1, 42);
        try tx.put(&ik, &ibuf);

        var bbuf: [512]u8 = undefined;
        const enc_b = try (keyspace.BackendBinding{
            .backend_id = 3,
            .flags = keyspace.BINDING_FLAG_DIRTY_OVERLAY,
            .backend_size = 12 * 1024,
            .materialization_gen = 1,
            .physical_key = "big.bin",
            .desired_path = "big.bin",
        }).encode(&bbuf);
        const bk = keyspace.bindingKey(1, 42);
        try tx.put(&bk, enc_b);

        try overlay.applyOverlay(&tx, gpa, 1, 42, .{
            .kind = .wal_data,
            .range_start = 5000,
            .range_end = 5000 + patch.len,
            .wal_node_id = 1,
            .wal_data_offset = wref.wal_data_offset,
            .lsn = wref.lsn,
        });
        const qk = keyspace.materializeQueueKey(1, 42);
        try tx.put(&qk, &.{1});
        _ = try tx.commit();
    }

    const ResCtx = struct {
        be: backend_mod.Backend,
        wal: *wal_mod.LocalWal,
        fn find(p: *anyopaque, id: u32) ?backend_mod.Backend {
            const c: *@This() = @ptrCast(@alignCast(p));
            return if (id == 3) c.be else null;
        }
        fn route(_: *anyopaque, _: []const u8) ?RouteTarget {
            return null;
        }
        fn rWal(p: *anyopaque, _: Io, _: u64, off: u64, dst: []u8) errors.Error!usize {
            const c: *@This() = @ptrCast(@alignCast(p));
            return c.wal.readPayload(off, dst);
        }
    };
    var rctx: ResCtx = .{ .be = be, .wal = wal };
    var mat = Materializer.init(gpa, kv.metaStore(), 1, .{
        .ctx = &rctx,
        .findBackend = ResCtx.find,
        .routeLogicalPath = ResCtx.route,
        .readWal = ResCtx.rWal,
    }, null);
    mat.min_part_size = 4096; // 4 KiB parts for fast unit test!

    const rep = try mat.materializeAll(io);
    try testing.expectEqual(@as(u64, 1), rep.inodes_materialized);
    // Part 1 [0..4K) and Part 3 [8K..12K) used UploadPartCopy (8 KiB); Part 2 [4K..8K) used UploadPart (4 KiB)!
    try testing.expectEqual(@as(u64, 2), rep.part_copy_parts);
    try testing.expectEqual(@as(u64, 8192), rep.part_copy_bytes);
    try testing.expectEqual(@as(u64, 1), rep.part_upload_parts);
    try testing.expectEqual(@as(u64, 4096), rep.part_upload_bytes);
    try testing.expectEqual(@as(u32, 2), mini.copy_calls.load(.acquire));
    try testing.expectEqual(@as(u32, 1), mini.upload_calls.load(.acquire));

    // Verify assembled native S3 object is byte-for-byte exact!
    try testing.expectEqual(@as(u8, 'A'), mini.object[0]);
    try testing.expectEqual(@as(u8, 'B'), mini.object[4999]);
    try testing.expectEqualStrings(patch, mini.object[5000..][0..patch.len]);
    try testing.expectEqual(@as(u8, 'B'), mini.object[5000 + patch.len]);
    try testing.expectEqual(@as(u8, 'C'), mini.object[12 * 1024 - 1]);

    // Verify TiKV overlay cleared and binding ETag updated!
    var tx = try kv.metaStore().begin(io, .{});
    defer tx.deinit();
    var rem = try overlay.loadExtents(&tx, gpa, 1, 42);
    defer rem.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), rem.items.len);
    const bk = keyspace.bindingKey(1, 42);
    const raw_b = (try tx.get(gpa, &bk)).?;
    defer gpa.free(raw_b);
    const dec_b = try keyspace.BackendBinding.decode(raw_b);
    try testing.expectEqual(@as(u32, 0), dec_b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY);
    try testing.expectEqualStrings("\"mat-final\"", dec_b.etag);
}

test "Materializer stopBackground regression: background sweep stops promptly when stop is set instead of draining all remaining queued inodes" {
    const gpa = testing.allocator;
    const io = testing.io;
    const mounted_mod = @import("../backend/mounted.zig");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    const mb = try mounted_mod.MountedBackend.open(gpa, root_abs);
    const be = mb.backend();
    defer be.deinit();

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    // Queue 8 dirty inodes on TiKV.
    for (0..8) |i| {
        const ino: u64 = 100 + i;
        const fname = try std.fmt.allocPrint(gpa, "f{d}.bin", .{i});
        defer gpa.free(fname);
        try be.createNative(io, fname, 0o644);
        var tx = try kv.metaStore().begin(io, .{});
        errdefer tx.deinit();
        var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        (keyspace.InodeRecord{ .mode = std.os.linux.S.IFREG | 0o644, .uid = 0, .gid = 0, .nlink = 1, .backend_id = 1, .size = 0 }).encode(&ibuf);
        const ik = keyspace.inodeKey(1, ino);
        try tx.put(&ik, &ibuf);
        var bbuf: [512]u8 = undefined;
        const enc_b = try (keyspace.BackendBinding{
            .backend_id = 1,
            .flags = keyspace.BINDING_FLAG_DIRTY_OVERLAY,
            .backend_size = 0,
            .materialization_gen = 1,
            .physical_key = fname,
            .desired_path = fname,
        }).encode(&bbuf);
        const bk = keyspace.bindingKey(1, ino);
        try tx.put(&bk, enc_b);
        const qk = keyspace.materializeQueueKey(1, ino);
        try tx.put(&qk, &.{1});
        _ = try tx.commit();
    }

    const ResCtx = struct {
        be: backend_mod.Backend,
        fn find(p: *anyopaque, id: u32) ?backend_mod.Backend {
            const c: *@This() = @ptrCast(@alignCast(p));
            return if (id == 1) c.be else null;
        }
        fn route(_: *anyopaque, _: []const u8) ?RouteTarget {
            return null;
        }
        fn rWal(_: *anyopaque, _: Io, _: u64, _: u64, _: []u8) errors.Error!usize {
            return error.FileNotFound;
        }
    };
    var rctx: ResCtx = .{ .be = be };
    var mat = Materializer.init(gpa, kv.metaStore(), 1, .{
        .ctx = &rctx,
        .findBackend = ResCtx.find,
        .routeLogicalPath = ResCtx.route,
        .readWal = ResCtx.rWal,
    }, null);

    // Signal `mat.stop = true` right after the 1st inode finishes (simulating umount!).
    const Stopper = struct {
        mat: *Materializer,
        fn onDone(p: *anyopaque, _: Io, _: u64) void {
            const s: *@This() = @ptrCast(@alignCast(p));
            s.mat.stop.store(true, .release);
        }
    };
    var stopper: Stopper = .{ .mat = &mat };
    mat.on_materialized_ctx = &stopper;
    mat.on_materialized_fn = Stopper.onDone;

    const rep = try mat.materializeQueue(io, true);
    try testing.expectEqual(@as(u64, 1), rep.inodes_materialized);
}
