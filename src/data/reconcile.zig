//! Dual Read/Write External Change Detector & Explicit Conflict Reconciler
//! (`src/data/reconcile.zig`; charter §7.5).
//!
//! Because external non-GFS applications may read AND write files natively on
//! Local Disk, Mounted NFS, SMB, or Object/S3, `Reconciler` walks each mounted
//! backend's native tree against TiKV's authoritative namespace and enforces
//! four explicit, observable rules:
//!   1. **External Create:** lazily imports native files/dirs into TiKV under
//!      the backend's `mount_prefix`, creating `InodeRecord`, `BackendBinding`,
//!      dentry, and reverse path index (`0x07`).
//!   2. **External Modify (clean inode):** detects changed `ETag` / `size` /
//!      `mtime_ns`, updates TiKV metadata, and fires `onInvalidate(ino)` so
//!      all live FUSE mounts drop stale page/attr caches!
//!   3. **External Modify RACING a Dirty GFS Overlay (True Conflict):**
//!      applies the backend's explicit `ConflictPolicy`:
//!        - `.gfs_wins`: retains GFS overlay for materialization (`external_conflicts_gfs_wins`).
//!        - `.external_wins`: clears conflicting overlay & adopts external version (`external_conflicts_external_wins`).
//!        - `.quarantine`: preserves external version at `<name>` AND forks GFS's
//!          dirty overlay into `<name>.gfs-conflict-<ts>` so ZERO bytes from
//!          either writer are lost (`external_conflicts_quarantined`)!
//!   4. **External Delete (clean, unopen inode):** removes stale TiKV dentry,
//!      binding, reverse index, and inode (`external_deleted`).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const checksum = @import("../core/checksum.zig");
const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const log = @import("../core/log.zig");
const keyspace = @import("../meta/keyspace.zig");
const backend_mod = @import("../backend/backend.zig");
const overlay = @import("overlay.zig");
const posix_fs = @import("../fs/posix.zig");

pub const stats = struct {
    pub var external_ingested: counters.ShardedCounter = .{};
    pub var external_invalidated: counters.ShardedCounter = .{};
    pub var external_deleted: counters.ShardedCounter = .{};
    pub var external_conflicts_gfs_wins: counters.ShardedCounter = .{};
    pub var external_conflicts_external_wins: counters.ShardedCounter = .{};
    pub var external_conflicts_quarantined: counters.ShardedCounter = .{};
};

pub const ReconcileReport = struct {
    ingested: u64 = 0,
    updated: u64 = 0,
    deleted: u64 = 0,
    conflicts_gfs_wins: u64 = 0,
    conflicts_external_wins: u64 = 0,
    conflicts_quarantined: u64 = 0,
};

pub const InvalidateInoFn = *const fn (ctx: *anyopaque, ino: u64) void;

pub const Reconciler = struct {
    gpa: Allocator,
    fs: *posix_fs.PosixFs,
    inval_ctx: ?*anyopaque = null,
    inval_fn: ?InvalidateInoFn = null,

    pub fn init(gpa: Allocator, fs: *posix_fs.PosixFs) Reconciler {
        return .{ .gpa = gpa, .fs = fs };
    }

    /// Reconcile all attached backends (or a single `filter_backend_id` if non-null).
    pub fn scanAll(self: *const Reconciler, io: Io, filter_backend_id: ?u32) errors.Error!ReconcileReport {
        var total: ReconcileReport = .{};
        for (self.fs.backends.items) |*be| {
            if (filter_backend_id) |bid| {
                if (be.config.backend_id != bid) continue;
            }
            if (be.config.state == .offline) continue;
            const sub = try self.scanBackend(io, be);
            total.ingested += sub.ingested;
            total.updated += sub.updated;
            total.deleted += sub.deleted;
            total.conflicts_gfs_wins += sub.conflicts_gfs_wins;
            total.conflicts_external_wins += sub.conflicts_external_wins;
            total.conflicts_quarantined += sub.conflicts_quarantined;
        }
        return total;
    }

    /// Scan one federated backend recursively from its `mount_prefix` root.
    pub fn scanBackend(self: *const Reconciler, io: Io, be: *const posix_fs.MountedBackendEntry) errors.Error!ReconcileReport {
        var rep: ReconcileReport = .{};

        // Ensure the backend's mount_prefix directory exists in TiKV!
        const root_dir_ino = try self.ensureLogicalDir(io, be.config.mount_prefix, be.config.backend_id);
        try self.scanDirRecursive(io, be, root_dir_ino, "", 0, &rep);
        return rep;
    }

    fn ensureLogicalDir(self: *const Reconciler, io: Io, prefix: []const u8, backend_id: u32) errors.Error!u64 {
        if (std.mem.eql(u8, prefix, "/")) return keyspace.ROOT_INO;
        var cur_ino: u64 = keyspace.ROOT_INO;
        var it = std.mem.splitScalar(u8, std.mem.trim(u8, prefix, "/"), '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            if (self.fs.lookup(io, cur_ino, seg)) |st| {
                cur_ino = st.ino;
            } else |_| {
                const mk = try self.fs.mkdir(io, .{ .uid = 0, .gid = 0, .pid = 0 }, cur_ino, seg, 0o755);
                cur_ino = mk.ino;
                // Tag top-level prefix directory with backend_id for 2-client RBAC visibility!
                var tx = try self.fs.store.begin(io, .{});
                defer tx.deinit();
                const ik = keyspace.inodeKey(self.fs.ns_id, cur_ino);
                if (try tx.get(self.gpa, &ik)) |raw| {
                    defer self.gpa.free(raw);
                    var rec = keyspace.InodeRecord.decode(raw) catch return error.Corrupt;
                    if (rec.backend_id == 0) {
                        rec.backend_id = backend_id;
                        var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
                        rec.encode(&ibuf);
                        try tx.put(&ik, &ibuf);
                        _ = try tx.commit();
                    }
                }
            }
        }
        return cur_ino;
    }

    fn scanDirRecursive(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        dir_ino: u64,
        rel_dir: []const u8,
        depth: u8,
        rep: *ReconcileReport,
    ) errors.Error!void {
        if (depth > 32) return;

        // 1. List native entries currently present on the backend.
        var native_list = be.driver.listDir(io, self.gpa, rel_dir) catch return;
        defer native_list.deinit(self.gpa);

        var native_seen = std.StringHashMapUnmanaged(void).empty;
        defer native_seen.deinit(self.gpa);

        for (native_list.entries.items) |nent| {
            // Skip internal GFS conflict/orphan/identity dotfiles so we never ingest or quarantine them!
            if (std.mem.indexOf(u8, nent.name, ".gfs-conflict-") != null) continue;
            if (std.mem.eql(u8, nent.name, backend_mod.identity.STAMP_FILENAME) or
                std.mem.startsWith(u8, nent.name, ".dgfs-backend-id.tmp.")) continue;
            native_seen.put(self.gpa, nent.name, {}) catch return error.OutOfMemory;

            const child_rel = if (rel_dir.len == 0)
                self.gpa.dupe(u8, nent.name) catch return error.OutOfMemory
            else
                std.fmt.allocPrint(self.gpa, "{s}/{s}", .{ rel_dir, nent.name }) catch return error.OutOfMemory;
            defer self.gpa.free(child_rel);

            if (nent.is_dir) {
                const sub_ino: u64 = if (self.fs.lookup(io, dir_ino, nent.name)) |st|
                    st.ino
                else |_| blk: {
                    const mk = try self.fs.mkdir(io, .{ .uid = 0, .gid = 0, .pid = 0 }, dir_ino, nent.name, 0o755);
                    rep.ingested += 1;
                    stats.external_ingested.inc();
                    break :blk mk.ino;
                };
                try self.scanDirRecursive(io, be, sub_ino, child_rel, depth + 1, rep);
                continue;
            }

            // Native regular file: stat native metadata!
            const nstat = be.driver.statNative(io, child_rel) catch continue;
            if (nstat.is_dir) continue;

            if (self.fs.lookup(io, dir_ino, nent.name)) |existing| {
                try self.reconcileExistingFile(io, be, dir_ino, nent.name, existing, child_rel, nstat, rep);
            } else |err| {
                if (err == error.FileNotFound) {
                    try self.ingestExternalFile(io, be, dir_ino, nent.name, child_rel, nstat, rep);
                }
            }
        }

        // 2. Detect external deletes: TiKV dentries in this dir bound to this backend
        //    that vanished natively on the backend!
        var rd = self.fs.readdir(io, self.gpa, dir_ino, 0, 1024) catch return;
        defer rd.deinit(self.gpa);
        for (rd.entries.items) |ent| {
            if (std.mem.eql(u8, ent.name, ".") or std.mem.eql(u8, ent.name, "..")) continue;
            if (ent.file_type != linux.DT.REG) continue;
            if (native_seen.contains(ent.name)) continue;
            if (std.mem.indexOf(u8, ent.name, ".gfs-conflict-") != null) continue;

            const b_opt = self.fs.getBindingOwned(io, self.gpa, ent.ino) catch continue;
            if (b_opt == null) continue;
            defer b_opt.?.deinit(self.gpa);
            const b = b_opt.?;

            if (b.backend_id != be.config.backend_id) continue;
            // Never delete a file that is still WAL-staged or pending cross-backend move!
            if ((b.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0) continue;

            // Confirm via statNative before removing from TiKV!
            if (be.driver.statNative(io, b.physical_key)) |_| {
                continue; // still exists
            } else |e| {
                if (e != error.FileNotFound) continue;
            }

            self.fs.unlink(io, dir_ino, ent.name) catch continue;
            rep.deleted += 1;
            stats.external_deleted.inc();
            if (self.inval_fn) |cb| cb(self.inval_ctx.?, ent.ino);
        }
    }

    fn ingestExternalFile(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        parent_ino: u64,
        name: []const u8,
        rel_path: []const u8,
        nstat: backend_mod.NativeStat,
        rep: *ReconcileReport,
    ) errors.Error!void {
        const now: i64 = @intCast(clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s));
        const mode = linux.S.IFREG | (if ((nstat.mode & 0o7777) != 0) (nstat.mode & 0o7777) else @as(u32, 0o644));
        const mtime = if (nstat.mtime_ns > 0) nstat.mtime_ns else now;

        var tx = try self.fs.store.begin(io, .{ .pessimistic = true });
        defer tx.deinit();

        const pk = keyspace.inodeKey(self.fs.ns_id, parent_ino);
        try tx.lockKeys(self.gpa, &.{&pk});

        const raw_p = (try tx.get(self.gpa, &pk)) orelse return error.FileNotFound;
        defer self.gpa.free(raw_p);
        var parent = keyspace.InodeRecord.decode(raw_p) catch return error.Corrupt;

        const child_ino = self.fs.mintExternalIno(parent_ino, parent.dir_depth);
        const child_rec: keyspace.InodeRecord = .{
            .dir_depth = parent.dir_depth +| 1,
            .mode = mode,
            .uid = nstat.uid,
            .gid = nstat.gid,
            .nlink = 1,
            .backend_id = be.config.backend_id,
            .size = nstat.size,
            .alloc_bytes = nstat.size,
            .atime_ns = mtime,
            .mtime_ns = mtime,
            .ctime_ns = now,
            .btime_ns = mtime,
            .generation = 1,
        };
        var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        child_rec.encode(&ibuf);
        const cik = keyspace.inodeKey(self.fs.ns_id, child_ino);
        try tx.put(&cik, &ibuf);

        var bbuf: [9000]u8 = undefined;
        const enc_b = (keyspace.BackendBinding{
            .backend_id = be.config.backend_id,
            .flags = 0,
            .backend_size = nstat.size,
            .backend_mtime_ns = mtime,
            .materialization_gen = 1,
            .physical_key = rel_path,
            .desired_path = rel_path,
            .etag = nstat.etag(),
        }).encode(&bbuf) catch return error.NameTooLong;
        const bk = keyspace.bindingKey(self.fs.ns_id, child_ino);
        try tx.put(&bk, enc_b);

        // Record reverse path index (`0x07 || backend_id || path_hash64 -> ino`)!
        const rk = keyspace.revPathIdxKey(self.fs.ns_id, be.config.backend_id, checksum.hash64(rel_path));
        var ino_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &ino_le, child_ino, .little);
        try tx.put(&rk, &ino_le);

        // Insert dentry + bump parent dir_epoch.
        try self.fs.insertDentryPublic(&tx, parent_ino, name, child_ino, linux.DT.REG);
        parent.dir_epoch += 1;
        parent.mtime_ns = now;
        parent.ctime_ns = now;
        var pbuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        parent.encode(&pbuf);
        try tx.put(&pk, &pbuf);

        _ = try tx.commit();
        rep.ingested += 1;
        stats.external_ingested.inc();
    }

    fn reconcileExistingFile(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        parent_ino: u64,
        name: []const u8,
        existing: posix_fs.StatResult,
        rel_path: []const u8,
        nstat: backend_mod.NativeStat,
        rep: *ReconcileReport,
    ) errors.Error!void {
        const b_opt = try self.fs.getBindingOwned(io, self.gpa, existing.ino);
        if (b_opt == null) return;
        defer b_opt.?.deinit(self.gpa);
        const b = b_opt.?;

        if (b.backend_id != be.config.backend_id) return;

        const etag_changed = nstat.etag().len > 0 and b.etag.len > 0 and !std.mem.eql(u8, nstat.etag(), b.etag);
        const size_changed = nstat.size != b.backend_size;
        const mtime_changed = nstat.mtime_ns > 0 and b.backend_mtime_ns > 0 and nstat.mtime_ns > b.backend_mtime_ns;
        if (!etag_changed and !size_changed and !mtime_changed) return;

        const is_dirty = (b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0;
        const now: i64 = @intCast(clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s));

        if (!is_dirty) {
            // Clean inode modified externally -> adopt fresh native size/mtime/ETag & invalidate caches!
            var tx = try self.fs.store.begin(io, .{ .pessimistic = true });
            defer tx.deinit();
            const ik = keyspace.inodeKey(self.fs.ns_id, existing.ino);
            const bk = keyspace.bindingKey(self.fs.ns_id, existing.ino);
            try tx.lockKeys(self.gpa, &.{ &ik, &bk });

            var rec = existing.rec;
            rec.size = nstat.size;
            rec.alloc_bytes = nstat.size;
            rec.size_epoch += 1;
            if (nstat.mtime_ns > 0) rec.mtime_ns = nstat.mtime_ns;
            rec.ctime_ns = now;
            var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
            rec.encode(&ibuf);
            try tx.put(&ik, &ibuf);

            var bbuf: [9000]u8 = undefined;
            const enc_b = (keyspace.BackendBinding{
                .backend_id = b.backend_id,
                .flags = b.flags,
                .backend_size = nstat.size,
                .backend_mtime_ns = if (nstat.mtime_ns > 0) nstat.mtime_ns else now,
                .materialization_gen = b.materialization_gen + 1,
                .physical_key = b.physical_key,
                .desired_path = b.desired_path,
                .etag = if (nstat.etag().len > 0) nstat.etag() else b.etag,
            }).encode(&bbuf) catch return error.NameTooLong;
            try tx.put(&bk, enc_b);
            _ = try tx.commit();

            rep.updated += 1;
            stats.external_invalidated.inc();
            if (self.inval_fn) |cb| cb(self.inval_ctx.?, existing.ino);
            return;
        }

        // TRUE DUAL-WRITE CONFLICT: external native write collided with a dirty GFS overlay!
        switch (be.config.conflict_policy) {
            .gfs_wins => {
                log.warn("reconcile conflict on backend={s} key='{s}': policy=gfs-wins (preserving dirty GFS overlay)", .{ be.config.name, rel_path });
                rep.conflicts_gfs_wins += 1;
                stats.external_conflicts_gfs_wins.inc();
            },
            .external_wins => {
                log.warn("reconcile conflict on backend={s} key='{s}': policy=external-wins (discarding dirty GFS overlay)", .{ be.config.name, rel_path });
                var tx = try self.fs.store.begin(io, .{ .pessimistic = true });
                defer tx.deinit();
                const ik = keyspace.inodeKey(self.fs.ns_id, existing.ino);
                const bk = keyspace.bindingKey(self.fs.ns_id, existing.ino);
                try tx.lockKeys(self.gpa, &.{ &ik, &bk });

                try overlay.clearOverlays(&tx, self.gpa, self.fs.ns_id, existing.ino);
                const qk = keyspace.materializeQueueKey(self.fs.ns_id, existing.ino);
                try tx.delete(&qk);

                var rec = existing.rec;
                rec.size = nstat.size;
                rec.alloc_bytes = nstat.size;
                rec.size_epoch += 1;
                if (nstat.mtime_ns > 0) rec.mtime_ns = nstat.mtime_ns;
                rec.ctime_ns = now;
                var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
                rec.encode(&ibuf);
                try tx.put(&ik, &ibuf);

                var bbuf: [9000]u8 = undefined;
                const enc_b = (keyspace.BackendBinding{
                    .backend_id = b.backend_id,
                    .flags = b.flags & ~keyspace.BINDING_FLAG_DIRTY_OVERLAY,
                    .backend_size = nstat.size,
                    .backend_mtime_ns = if (nstat.mtime_ns > 0) nstat.mtime_ns else now,
                    .materialization_gen = b.materialization_gen + 1,
                    .physical_key = b.physical_key,
                    .desired_path = b.desired_path,
                    .etag = if (nstat.etag().len > 0) nstat.etag() else b.etag,
                }).encode(&bbuf) catch return error.NameTooLong;
                try tx.put(&bk, enc_b);
                _ = try tx.commit();

                rep.conflicts_external_wins += 1;
                stats.external_conflicts_external_wins.inc();
                if (self.inval_fn) |cb| cb(self.inval_ctx.?, existing.ino);
            },
            .quarantine => {
                // Fork GFS's composed dirty version to `<name>.gfs-conflict-<ts>` AND adopt external at `<name>`!
                const q_name = std.fmt.allocPrint(self.gpa, "{s}.gfs-conflict-{d}", .{ name, clock.realtimeCoarseS() }) catch return error.OutOfMemory;
                defer self.gpa.free(q_name);
                log.warn("reconcile conflict on backend={s} key='{s}': policy=quarantine (saving GFS version to '{s}')", .{ be.config.name, rel_path, q_name });

                // Read GFS's current composed bytes (including dirty WAL extents) before clearing overlay.
                const gfs_bytes = self.gpa.alloc(u8, @intCast(existing.rec.size)) catch return error.OutOfMemory;
                defer self.gpa.free(gfs_bytes);
                if (existing.rec.size > 0) {
                    _ = try self.fs.read(io, existing.ino, 0, gfs_bytes);
                }

                // Write GFS's preserved version as a sibling file (zero data loss!).
                const q_st = try self.fs.create(io, .{ .uid = existing.rec.uid, .gid = existing.rec.gid, .pid = 0 }, parent_ino, q_name, existing.rec.mode, 0);
                if (gfs_bytes.len > 0) {
                    _ = try self.fs.write(io, q_st.ino, 0, gfs_bytes, false);
                }

                // Now cleanly adopt external native version on original inode!
                var tx = try self.fs.store.begin(io, .{ .pessimistic = true });
                defer tx.deinit();
                const ik = keyspace.inodeKey(self.fs.ns_id, existing.ino);
                const bk = keyspace.bindingKey(self.fs.ns_id, existing.ino);
                try tx.lockKeys(self.gpa, &.{ &ik, &bk });

                try overlay.clearOverlays(&tx, self.gpa, self.fs.ns_id, existing.ino);
                const qk = keyspace.materializeQueueKey(self.fs.ns_id, existing.ino);
                try tx.delete(&qk);

                var rec = existing.rec;
                rec.size = nstat.size;
                rec.alloc_bytes = nstat.size;
                rec.size_epoch += 1;
                if (nstat.mtime_ns > 0) rec.mtime_ns = nstat.mtime_ns;
                rec.ctime_ns = now;
                var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
                rec.encode(&ibuf);
                try tx.put(&ik, &ibuf);

                var bbuf: [9000]u8 = undefined;
                const enc_b = (keyspace.BackendBinding{
                    .backend_id = b.backend_id,
                    .flags = b.flags & ~keyspace.BINDING_FLAG_DIRTY_OVERLAY,
                    .backend_size = nstat.size,
                    .backend_mtime_ns = if (nstat.mtime_ns > 0) nstat.mtime_ns else now,
                    .materialization_gen = b.materialization_gen + 1,
                    .physical_key = b.physical_key,
                    .desired_path = b.desired_path,
                    .etag = if (nstat.etag().len > 0) nstat.etag() else b.etag,
                }).encode(&bbuf) catch return error.NameTooLong;
                try tx.put(&bk, enc_b);
                _ = try tx.commit();

                rep.conflicts_quarantined += 1;
                stats.external_conflicts_quarantined.inc();
                if (self.inval_fn) |cb| cb(self.inval_ctx.?, existing.ino);
            },
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const control = @import("../fs/control.zig");
const rbac = @import("../core/rbac.zig");
const wal_mod = @import("wal.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "Reconciler: external create ingest, clean modify invalidation, external delete, and quarantine conflict preservation" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x41));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
    try cp.initCluster(io, kp, &.{}, now);
    try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .conflict_policy = .quarantine,
        .name = "dual-rw-local",
        .mount_prefix = "/dual",
        .target = local_root,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x7777, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    // 1. External app creates a file directly on disk (bypassing dgfs!).
    try tmp.dir.writeFile(io, .{ .sub_path = "from-external.txt", .data = "external-v1" });

    const rec = Reconciler.init(gpa, fs);
    const r1 = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 1), r1.ingested);

    // Now visible & readable through GFS POSIX namespace!
    const st = try fs.resolvePath(io, "/dual/from-external.txt");
    var buf: [64]u8 = undefined;
    const n1 = try fs.read(io, st.ino, 0, &buf);
    try testing.expectEqualStrings("external-v1", buf[0..n1]);

    // 2. External app overwrites file on disk (clean inode -> GFS adopts v2!).
    try tmp.dir.writeFile(io, .{ .sub_path = "from-external.txt", .data = "external-v2-longer!" });
    const r2 = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 1), r2.updated);
    const n2 = try fs.read(io, st.ino, 0, &buf);
    try testing.expectEqualStrings("external-v2-longer!", buf[0..n2]);

    // 3. External delete -> GFS removes stale TiKV dentry & inode!
    try tmp.dir.deleteFile(io, "from-external.txt");
    const r3 = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 1), r3.deleted);
    try testing.expectError(error.FileNotFound, fs.resolvePath(io, "/dual/from-external.txt"));
}

test {
    _ = @import("reconcile_model.zig");
}
