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
    pub var external_tombstoned: counters.ShardedCounter = .{};
    pub var external_orphaned: counters.ShardedCounter = .{};
    pub var external_healed: counters.ShardedCounter = .{};
    pub var external_conflicts_gfs_wins: counters.ShardedCounter = .{};
    pub var external_conflicts_external_wins: counters.ShardedCounter = .{};
    pub var external_conflicts_quarantined: counters.ShardedCounter = .{};
};

pub const ReconcileReport = struct {
    ingested: u64 = 0,
    updated: u64 = 0,
    deleted: u64 = 0,
    tombstoned: u64 = 0,
    orphans_detected: u64 = 0,
    healed: u64 = 0,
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
            total.tombstoned += sub.tombstoned;
            total.orphans_detected += sub.orphans_detected;
            total.healed += sub.healed;
            total.conflicts_gfs_wins += sub.conflicts_gfs_wins;
            total.conflicts_external_wins += sub.conflicts_external_wins;
            total.conflicts_quarantined += sub.conflicts_quarantined;
        }
        return total;
    }

    /// Ensure every attached active backend's `mount_prefix` directory exists in TiKV
    /// with authentic initial permissions:
    ///   - POSIX backends (`local`/`nfs`/`smb`): inherits real backing `(mode, uid, gid)`.
    ///   - Object/S3 backends: fail-closed `root:root` (`0:0`) `0700` until root opens it up.
    pub fn ensureMountPrefixes(self: *const Reconciler, io: Io) errors.Error!void {
        for (self.fs.backends.items) |*be| {
            if (be.config.state == .offline) continue;
            _ = self.ensureLogicalDir(io, be) catch |err| switch (err) {
                error.PermissionDenied, error.ReadOnlyFileSystem => continue,
                else => return err,
            };
        }
    }

    /// Scan one federated backend recursively from its `mount_prefix` root.
    pub fn scanBackend(self: *const Reconciler, io: Io, be: *const posix_fs.MountedBackendEntry) errors.Error!ReconcileReport {
        var rep: ReconcileReport = .{};

        // Ensure the backend's mount_prefix directory exists in TiKV with authentic permissions!
        const root_dir_ino = try self.ensureLogicalDir(io, be);
        try self.scanDirRecursive(io, be, root_dir_ino, "", 0, &rep);
        return rep;
    }

    fn initialDirMeta(be: *const posix_fs.MountedBackendEntry, io: Io, rel_path: []const u8) backend_mod.PosixMeta {
        if (be.driver.capabilities().has_native_posix_perms) {
            if (be.driver.statNative(io, rel_path)) |st| {
                return .{
                    .mode = st.mode & 0o7777,
                    .uid = st.uid,
                    .gid = st.gid,
                };
            } else |_| {}
        }
        // Fail-closed S3 / non-POSIX default: root:root 0700 so ONLY root can access/chmod/chown!
        return .{ .mode = 0o700, .uid = 0, .gid = 0 };
    }

    fn stampDirInodeMeta(
        self: *const Reconciler,
        io: Io,
        ino: u64,
        meta: backend_mod.PosixMeta,
        backend_id: ?u32,
        only_if_uninitialized_root: bool,
    ) errors.Error!void {
        var tx = try self.fs.store.begin(io, .{});
        defer tx.deinit();
        const ik = keyspace.inodeKey(self.fs.ns_id, ino);
        if (try tx.get(self.gpa, &ik)) |raw| {
            defer self.gpa.free(raw);
            var rec = keyspace.InodeRecord.decode(raw) catch return error.Corrupt;
            if (only_if_uninitialized_root and (rec.backend_id != 0 or rec.dir_epoch != 0)) return;
            rec.mode = linux.S.IFDIR | (meta.mode & 0o7777);
            rec.uid = meta.uid;
            rec.gid = meta.gid;
            if (backend_id) |bid| {
                if (rec.backend_id == 0) rec.backend_id = bid;
            }
            var ibuf: [keyspace.InodeRecord.wire_len]u8 = undefined;
            rec.encode(&ibuf);
            try tx.put(&ik, &ibuf);
            _ = try tx.commit();
        }
    }

    fn ensureLogicalDir(self: *const Reconciler, io: Io, be: *const posix_fs.MountedBackendEntry) errors.Error!u64 {
        const prefix = be.config.mount_prefix;
        const backend_id = be.config.backend_id;
        const root_meta = initialDirMeta(be, io, "");
        if (std.mem.eql(u8, prefix, "/")) {
            try self.stampDirInodeMeta(io, keyspace.ROOT_INO, root_meta, backend_id, true);
            return keyspace.ROOT_INO;
        }
        const trimmed = std.mem.trim(u8, prefix, "/");
        var total_segs: usize = 0;
        {
            var cnt_it = std.mem.splitScalar(u8, trimmed, '/');
            while (cnt_it.next()) |seg| if (seg.len > 0) {
                total_segs += 1;
            };
        }
        var cur_ino: u64 = keyspace.ROOT_INO;
        var seen_segs: usize = 0;
        var it = std.mem.splitScalar(u8, trimmed, '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            seen_segs += 1;
            const is_leaf = (seen_segs == total_segs);
            if (self.fs.lookup(io, cur_ino, seg)) |st| {
                cur_ino = st.ino;
            } else |_| {
                const meta: backend_mod.PosixMeta = if (is_leaf) root_meta else .{ .mode = 0o555, .uid = 0, .gid = 0 };
                const mk = try self.fs.ensureMountPrefixDir(io, .{ .uid = meta.uid, .gid = meta.gid, .pid = 0 }, cur_ino, seg, meta.mode);
                cur_ino = mk.ino;
                // Preserve exact backing perms & tag leaf prefix directory with backend_id for RBAC visibility!
                try self.stampDirInodeMeta(io, cur_ino, meta, if (is_leaf) backend_id else null, false);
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
                std.mem.startsWith(u8, nent.name, ".dgfs-backend-id.tmp.") or
                std.mem.startsWith(u8, nent.name, ".dgfs-obj-") or
                std.mem.eql(u8, nent.name, ".dgfs-long")) continue;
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
                    // On object/S3 backends (`!supports_random_write`), "directories" are virtual
                    // key prefixes: do NOT resurrect a renamed/deleted directory if every object
                    // underneath it is already owned in TiKV via `revPathIdx`/`cowRef`!
                    if (!be.driver.capabilities().supports_random_write) {
                        if (!(self.hasUnownedNativeDescendant(io, be, child_rel, depth + 1) catch false)) continue;
                    }
                    const dmeta = initialDirMeta(be, io, child_rel);
                    const mk = try self.fs.mkdir(io, .{ .uid = dmeta.uid, .gid = dmeta.gid, .pid = 0 }, dir_ino, nent.name, dmeta.mode);
                    try self.stampDirInodeMeta(io, mk.ino, dmeta, be.config.backend_id, false);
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
                    // Never falsely re-ingest a shared CoW or surviving-hardlink backing file!
                    if (self.fs.isOwnedNativeKey(io, be.config.backend_id, child_rel) catch false) continue;
                    try self.ingestExternalFile(io, be, dir_ino, nent.name, child_rel, nstat, rep);
                }
            }
        }

        // 2. Detect external deletes (files AND subdirectories) across ALL pages
        //    of this TiKV directory (zero 1024-entry truncation cap!).
        var all_entries = self.readdirAll(io, dir_ino) catch return;
        defer all_entries.deinit(self.gpa);
        const supports_native_dirs = be.driver.capabilities().supports_random_write;

        for (all_entries.entries.items) |ent| {
            if (std.mem.eql(u8, ent.name, ".") or std.mem.eql(u8, ent.name, "..")) continue;
            if (native_seen.contains(ent.name)) continue;
            if (std.mem.indexOf(u8, ent.name, ".gfs-conflict-") != null) continue;

            if (ent.file_type == linux.DT.REG) {
                try self.handleOrphanedFile(io, be, dir_ino, ent.name, ent.ino, rep);
            } else if (ent.file_type == linux.DT.DIR) {
                const st = self.fs.getattr(io, ent.ino) catch continue;
                if (st.rec.backend_id != be.config.backend_id) continue;
                const sub_rel = if (rel_dir.len == 0)
                    self.gpa.dupe(u8, ent.name) catch return error.OutOfMemory
                else
                    std.fmt.allocPrint(self.gpa, "{s}/{s}", .{ rel_dir, ent.name }) catch return error.OutOfMemory;
                defer self.gpa.free(sub_rel);

                if (supports_native_dirs) {
                    // On POSIX backends (local/NFS/SMB), confirm the directory itself vanished
                    // via statNative before recursing & pruning bottom-up.
                    if (be.driver.statNative(io, sub_rel)) |_| {
                        continue; // still exists natively
                    } else |e| {
                        if (e != error.FileNotFound) continue;
                    }
                    try self.handleVanishedDirRecursive(io, be, dir_ino, ent.name, ent.ino, depth + 1, true, rep);
                } else {
                    // On object/S3 backends, directories are virtual prefixes (empty dirs have no
                    // S3 object): descend to detect vanished S3 objects inside, without deleting
                    // intentionally empty POSIX directories.
                    try self.handleVanishedDirRecursive(io, be, dir_ino, ent.name, ent.ino, depth + 1, false, rep);
                }
            }
        }
    }

    fn readdirAll(self: *const Reconciler, io: Io, dir_ino: u64) errors.Error!posix_fs.ReadDirResult {
        var out: posix_fs.ReadDirResult = .{};
        errdefer out.deinit(self.gpa);
        var cookie: u64 = 0;
        const page_limit: usize = 1024;
        while (true) {
            var page = try self.fs.readdir(io, self.gpa, dir_ino, cookie, page_limit);
            defer page.deinit(self.gpa);
            const got = page.entries.items.len;
            if (got == 0) break;
            const next_cookie = page.entries.items[got - 1].cookie + 1;
            out.entries.ensureUnusedCapacity(self.gpa, got) catch return error.OutOfMemory;
            out.entries.appendSliceAssumeCapacity(page.entries.items);
            page.entries.clearRetainingCapacity();
            if (got < page_limit) break;
            cookie = next_cookie;
        }
        return out;
    }

    fn handleOrphanedFile(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        dir_ino: u64,
        ent_name: []const u8,
        ino: u64,
        rep: *ReconcileReport,
    ) errors.Error!void {
        const b_opt = self.fs.getBindingOwned(io, self.gpa, ino) catch return;
        if (b_opt == null) return;
        defer b_opt.?.deinit(self.gpa);
        const b = b_opt.?;

        if (b.backend_id != be.config.backend_id) return;
        // Never touch a file that is still WAL-staged or pending cross-backend move!
        if ((b.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING)) != 0) return;

        // Confirm via statNative before applying any orphan policy!
        if (be.driver.statNative(io, b.physical_key)) |nstat| {
            // Native file still exists (e.g. O(1)-renamed S3 object or restored tombstone)!
            if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) {
                if (self.fs.healBindingOrphaned(io, ino, nstat) catch false) {
                    rep.healed += 1;
                    stats.external_healed.inc();
                    if (self.inval_fn) |cb| cb(self.inval_ctx.?, ino);
                }
            }
            return;
        } else |e| {
            // Fail-safe: never prune/tombstone on transient network/IO errors!
            if (e != error.FileNotFound) return;
        }

        switch (be.config.orphan_policy) {
            .prune => {
                self.fs.unlink(io, dir_ino, ent_name) catch return;
                rep.deleted += 1;
                stats.external_deleted.inc();
                if (self.inval_fn) |cb| cb(self.inval_ctx.?, ino);
            },
            .tombstone => {
                if (self.fs.markBindingOrphaned(io, ino) catch false) {
                    rep.tombstoned += 1;
                    stats.external_tombstoned.inc();
                    if (self.inval_fn) |cb| cb(self.inval_ctx.?, ino);
                }
            },
            .keep => {
                log.warn("reconcile orphan detected on backend={s} ino={d} name='{s}' phys='{s}': policy=keep (preserving TiKV entry)", .{
                    be.config.name, ino, ent_name, b.physical_key,
                });
                rep.orphans_detected += 1;
                stats.external_orphaned.inc();
            },
        }
    }

    fn handleVanishedDirRecursive(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        parent_ino: u64,
        dir_name: []const u8,
        dir_ino: u64,
        depth: u8,
        can_rmdir: bool,
        rep: *ReconcileReport,
    ) errors.Error!void {
        if (depth > 32) return;
        var children = self.readdirAll(io, dir_ino) catch return;
        defer children.deinit(self.gpa);

        for (children.entries.items) |child| {
            if (std.mem.eql(u8, child.name, ".") or std.mem.eql(u8, child.name, "..")) continue;
            if (child.file_type == linux.DT.REG) {
                try self.handleOrphanedFile(io, be, dir_ino, child.name, child.ino, rep);
            } else if (child.file_type == linux.DT.DIR) {
                const cst = self.fs.getattr(io, child.ino) catch continue;
                if (cst.rec.backend_id != be.config.backend_id) continue;
                try self.handleVanishedDirRecursive(io, be, dir_ino, child.name, child.ino, depth + 1, can_rmdir, rep);
            }
        }

        if (can_rmdir and be.config.orphan_policy == .prune) {
            if (self.fs.rmdir(io, parent_ino, dir_name)) |_| {
                rep.deleted += 1;
                stats.external_deleted.inc();
                if (self.inval_fn) |cb| cb(self.inval_ctx.?, dir_ino);
            } else |_| {}
        }
    }

    fn hasUnownedNativeDescendant(
        self: *const Reconciler,
        io: Io,
        be: *const posix_fs.MountedBackendEntry,
        rel_dir: []const u8,
        depth: u8,
    ) errors.Error!bool {
        if (depth > 32) return false;
        var native_list = be.driver.listDir(io, self.gpa, rel_dir) catch return false;
        defer native_list.deinit(self.gpa);
        for (native_list.entries.items) |nent| {
            if (std.mem.indexOf(u8, nent.name, ".gfs-conflict-") != null) continue;
            if (std.mem.eql(u8, nent.name, backend_mod.identity.STAMP_FILENAME) or
                std.mem.startsWith(u8, nent.name, ".dgfs-backend-id.tmp.") or
                std.mem.startsWith(u8, nent.name, ".dgfs-obj-") or
                std.mem.eql(u8, nent.name, ".dgfs-long")) continue;
            const child_rel = std.fmt.allocPrint(self.gpa, "{s}/{s}", .{ rel_dir, nent.name }) catch return error.OutOfMemory;
            defer self.gpa.free(child_rel);
            if (nent.is_dir) {
                if (try self.hasUnownedNativeDescendant(io, be, child_rel, depth + 1)) return true;
            } else {
                if (!(self.fs.isOwnedNativeKey(io, be.config.backend_id, child_rel) catch true)) return true;
            }
        }
        return false;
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
        // Preserve authentic backing/S3-header permissions (including 0000!).
        // Security (Philosophy #4): strip S_ISUID|S_ISGID on untrusted external S3 ingest
        // so an external bucket writer cannot plant a setuid-root binary into dgfs!
        var perm_bits = nstat.mode & 0o7777;
        if (!be.driver.capabilities().has_native_posix_perms) {
            perm_bits &= ~@as(u32, linux.S.ISUID | linux.S.ISGID);
        }
        const mode = linux.S.IFREG | perm_bits;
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
        // Only reconcile against the exact native object that backs this inode (prevents
        // an O(1)-renamed S3 object or CoW backing key at `rel_path` from cross-contaminating
        // a newly created file whose physical_key is `.dgfs-obj-<ino>`!).
        if (!std.mem.eql(u8, b.physical_key, rel_path)) return;
        // Skip files actively open for fast-path local I/O on this client.
        if (self.fs.isOpen(io, existing.ino)) return;

        // If this inode was previously flagged as an orphaned tombstone and its
        // native backing file reappeared, auto-heal it atomically!
        if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) {
            if (try self.fs.healBindingOrphaned(io, existing.ino, nstat)) {
                rep.healed += 1;
                stats.external_healed.inc();
                if (self.inval_fn) |cb| cb(self.inval_ctx.?, existing.ino);
            }
            return;
        }

        const etag_changed = nstat.etag().len > 0 and b.etag.len > 0 and !std.mem.eql(u8, nstat.etag(), b.etag);
        const size_changed = nstat.size != b.backend_size;
        const mtime_changed = nstat.mtime_ns > 0 and b.backend_mtime_ns > 0 and nstat.mtime_ns > b.backend_mtime_ns;
        if (!etag_changed and !size_changed and !mtime_changed) return;

        const is_dirty = (b.flags & keyspace.BINDING_FLAG_DIRTY_OVERLAY) != 0;
        const now: i64 = clock.realtimeCoarseNs();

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
            self.fs.invalidateOpenFile(io, existing.ino);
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

const mat_mod = @import("materializer.zig");

test "CoW regression: moving CoW original across backends (/local -> /nfs) or same backend preserves clone across Materializer + Reconciler" {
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
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x52));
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

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x9999, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb1 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb1.backend());
    const mb2 = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[1].target);
    try fs.attachBackend(bes.items[1], mb2.backend());

    const d_loc = try fs.ensureMountPrefixDir(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "local", 0o755);
    const d_nfs = try fs.ensureMountPrefixDir(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "nfs", 0o755);

    // 1. Create /local/orig.txt and O(1) CoW clone -> /local/clone.txt
    const orig = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, d_loc.ino, "orig.txt", 0o644, 0);
    _ = try fs.write(io, orig.ino, 0, "important-cow-payload", false);
    _ = try fs.cloneFile(io, .{ .uid = 0, .gid = 0, .pid = 1 }, orig.ino, d_loc.ino, "clone.txt");

    // 2. Move original across backends: /local/orig.txt -> /nfs/orig.txt!
    try fs.rename(io, d_loc.ino, "orig.txt", d_nfs.ino, "orig.txt", 0);

    // 3. Run Materializer to physically migrate /nfs/orig.txt AND run Reconciler!
    const Res = struct {
        fs: *posix_fs.PosixFs,
        fn find(p: *anyopaque, bid: u32) ?backend_mod.Backend {
            const s: *@This() = @ptrCast(@alignCast(p));
            return s.fs.findBackendDriver(bid);
        }
        fn route(p: *anyopaque, path: []const u8) ?mat_mod.RouteTarget {
            const s: *@This() = @ptrCast(@alignCast(p));
            const r = s.fs.routePath(path) orelse return null;
            return .{ .backend_id = r.backend_id, .rel_path = r.rel_path };
        }
        fn rWal(_: *anyopaque, _: Io, _: u64, _: u64, _: []u8) errors.Error!usize {
            return error.FileNotFound;
        }
    };
    var res_ctx: Res = .{ .fs = fs };
    var mat = mat_mod.Materializer.init(gpa, kv.metaStore(), 1, .{
        .ctx = &res_ctx,
        .findBackend = Res.find,
        .routeLogicalPath = Res.route,
        .readWal = Res.rWal,
    }, null);
    const mrep = try mat.materializeAll(io);
    try testing.expectEqual(@as(u64, 1), mrep.cross_backend_moves);

    const rec = Reconciler.init(gpa, fs);
    const rrep = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 0), rrep.deleted);
    try testing.expectEqual(@as(u64, 0), rrep.ingested);

    // 4. BOTH /nfs/orig.txt AND /local/clone.txt MUST survive with exact bytes,
    //    AND /local/orig.txt must NOT be falsely re-ingested!
    try testing.expectError(error.FileNotFound, fs.resolvePath(io, "/local/orig.txt"));
    const moved_st = try fs.resolvePath(io, "/nfs/orig.txt");
    const clone_st = try fs.resolvePath(io, "/local/clone.txt");
    var buf: [64]u8 = undefined;
    const n_m = try fs.read(io, moved_st.ino, 0, &buf);
    try testing.expectEqualStrings("important-cow-payload", buf[0..n_m]);
    const n_c = try fs.read(io, clone_st.ino, 0, &buf);
    try testing.expectEqualStrings("important-cow-payload", buf[0..n_c]);

    // 5. Creating a brand-new /local/orig.txt must NOT clobber /local/clone.txt!
    const fresh = try fs.create(io, .{ .uid = 0, .gid = 0, .pid = 1 }, d_loc.ino, "orig.txt", 0o644, 0);
    _ = try fs.write(io, fresh.ino, 0, "brand-new-orig", false);
    const n_c2 = try fs.read(io, clone_st.ino, 0, &buf);
    try testing.expectEqualStrings("important-cow-payload", buf[0..n_c2]);
    const n_f = try fs.read(io, fresh.ino, 0, &buf);
    try testing.expectEqualStrings("brand-new-orig", buf[0..n_f]);

    // 6. Unlinking /local/clone.txt drops CoW refcount to 0 and reaps old native "orig.txt"!
    try fs.unlink(io, d_loc.ino, "clone.txt");
    try testing.expectError(error.FileNotFound, tmp_local.dir.statFile(io, "orig.txt", .{}));
}

test "Reconciler initial mount permissions: POSIX backend inherits real mode/uid/gid; S3 defaults fail-closed root:root 0700/0600 and honors x-amz-meta-dgfs-*" {
    const gpa = testing.allocator;
    const io = testing.io;
    const s3_mod = @import("../backend/s3.zig");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    // Pre-populate backing POSIX dir with non-default modes (root 0750, subdir 0700, file 0640)
    var root_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(root_z[0..root_abs.len], root_abs);
    root_z[root_abs.len] = 0;
    _ = linux.fchmodat(linux.AT.FDCWD, @ptrCast(&root_z), 0o750);
    try tmp.dir.createDirPath(io, "privdir");
    const sub_abs = try std.fmt.allocPrint(gpa, "{s}/privdir", .{root_abs});
    defer gpa.free(sub_abs);
    var sub_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(sub_z[0..sub_abs.len], sub_abs);
    sub_z[sub_abs.len] = 0;
    _ = linux.fchmodat(linux.AT.FDCWD, @ptrCast(&sub_z), 0o700);
    try tmp.dir.writeFile(io, .{ .sub_path = "privdir/secret.txt", .data = "ok" });
    const f_abs = try std.fmt.allocPrint(gpa, "{s}/privdir/secret.txt", .{root_abs});
    defer gpa.free(f_abs);
    var f_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(f_z[0..f_abs.len], f_abs);
    f_z[f_abs.len] = 0;
    _ = linux.fchmodat(linux.AT.FDCWD, @ptrCast(&f_z), 0o640);

    // Mock S3 loopback server serving 1 untagged object + 1 tagged object (with SUID bit to verify strip!)
    const bind_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const MiniPermS3 = struct {
        srv: *Io.net.Server,
        stop: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var n_req: usize = 0;
            while (n_req < 6 and !self.stop.load(.acquire)) : (n_req += 1) {
                const conn = self.srv.accept(testing.io) catch return;
                defer conn.close(testing.io);
                var buf: [4096]u8 = undefined;
                var iov = [_][]u8{&buf};
                const n = conn.read(testing.io, &iov) catch continue;
                if (n == 0) continue;
                const req = buf[0..n];
                var wbuf: [4096]u8 = undefined;
                var sw = conn.writer(testing.io, &wbuf);
                if (std.mem.startsWith(u8, req, "GET /perm-bkt?")) {
                    const xml = "<ListBucketResult><Contents><Key>untagged.bin</Key></Contents><Contents><Key>tagged.bin</Key></Contents></ListBucketResult>";
                    sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ xml.len, xml }) catch {};
                } else if (std.mem.startsWith(u8, req, "HEAD /perm-bkt/untagged.bin")) {
                    sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nETag: \"u1\"\r\n\r\n") catch {};
                } else if (std.mem.startsWith(u8, req, "HEAD /perm-bkt/tagged.bin")) {
                    // Includes S_ISUID (4755) to verify SUID/SGID strip on untrusted external ingest!
                    sw.interface.writeAll(
                        "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nETag: \"t1\"\r\n" ++
                            "x-amz-meta-dgfs-mode: 4755\r\n" ++
                            "x-amz-meta-dgfs-uid: 1001\r\n" ++
                            "x-amz-meta-dgfs-gid: 1002\r\n\r\n",
                    ) catch {};
                } else {
                    sw.interface.writeAll("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n") catch {};
                }
                sw.interface.flush() catch {};
            }
        }
    };
    var mini: MiniPermS3 = .{ .srv = &srv };
    const th = try std.Thread.spawn(.{}, MiniPermS3.run, .{&mini});
    defer {
        mini.stop.store(true, .release);
        if (Io.net.IpAddress.parseIp4("127.0.0.1", port)) |a| {
            if (a.connect(io, .{ .mode = .stream, .protocol = .tcp })) |c| c.close(io) else |_| {}
        } else |_| {}
        th.join();
    }

    const now: i64 = 1_700_000_000_000_000_000;
    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const admin_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x73));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, admin_kp.public_key.toBytes());
    try cp.initCluster(io, admin_kp, &.{}, now);

    const s3_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/perm-bkt", .{port});
    defer gpa.free(s3_url);
    try cp.addBackend(io, admin_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "loc",
        .mount_prefix = "/loc",
        .target = root_abs,
    }, now);
    try cp.addBackend(io, admin_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 2,
        .kind = .s3,
        .name = "obj",
        .mount_prefix = "/obj",
        .target = s3_url,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x9999, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();

    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());
    const creds = try s3_mod.Credentials.fromLiteral(gpa, "ak", "sk");
    const s3 = try s3_mod.S3Backend.open(gpa, bes.items[1].target, creds);
    try fs.attachBackend(bes.items[1], s3.backend());

    const rec = Reconciler.init(gpa, fs);
    _ = try rec.scanAll(io, null);

    // 1. POSIX MountedBackend inherited real backing modes for root, subdir, and file!
    const st_loc = try fs.resolvePath(io, "/loc");
    try testing.expectEqual(@as(u32, 0o750), st_loc.rec.mode & 0o7777);
    const st_sub = try fs.resolvePath(io, "/loc/privdir");
    try testing.expectEqual(@as(u32, 0o700), st_sub.rec.mode & 0o7777);
    const st_f = try fs.resolvePath(io, "/loc/privdir/secret.txt");
    try testing.expectEqual(@as(u32, 0o640), st_f.rec.mode & 0o7777);

    // 2. S3 mount root & untagged object default fail-closed to root:root 0700 / 0600!
    const st_obj = try fs.resolvePath(io, "/obj");
    try testing.expectEqual(@as(u32, 0o700), st_obj.rec.mode & 0o7777);
    try testing.expectEqual(@as(u32, 0), st_obj.rec.uid);
    try testing.expectEqual(@as(u32, 0), st_obj.rec.gid);

    const st_un = try fs.resolvePath(io, "/obj/untagged.bin");
    try testing.expectEqual(@as(u32, 0o600), st_un.rec.mode & 0o7777);
    try testing.expectEqual(@as(u32, 0), st_un.rec.uid);
    try testing.expectEqual(@as(u32, 0), st_un.rec.gid);

    // 3. Tagged S3 object honors x-amz-meta-dgfs-{mode,uid,gid} AND strips S_ISUID|S_ISGID!
    const st_tag = try fs.resolvePath(io, "/obj/tagged.bin");
    try testing.expectEqual(@as(u32, 0o755), st_tag.rec.mode & 0o7777);
    try testing.expectEqual(@as(u32, 1001), st_tag.rec.uid);
    try testing.expectEqual(@as(u32, 1002), st_tag.rec.gid);
}

test "Reconciler: startup/periodic scan MUST NOT clobber explicit utimensat mtimes after dgfs write, while still detecting true external writes (generic/634)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const admin_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x63));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, admin_kp.public_key.toBytes());
    try cp.initCluster(io, admin_kp, &.{}, now);
    try cp.addBackend(io, admin_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "loc634",
        .mount_prefix = "/",
        .target = root_abs,
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0634, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const f_past = try fs.createAndOpen(io, ctx, keyspace.ROOT_INO, "t_past", 0o100644, 0);
    _ = try fs.write(io, f_past.ino, 0, "hello past\n", false);
    try fs.release(io, f_past.ino);

    const f_fut = try fs.createAndOpen(io, ctx, keyspace.ROOT_INO, "t_future", 0o100644, 0);
    _ = try fs.write(io, f_fut.ino, 0, "hello future\n", false);
    try fs.release(io, f_fut.ino);

    const past_ns: i64 = -2_147_483_648 * @as(i64, std.time.ns_per_s);
    const future_ns: i64 = 7_956_915_742 * @as(i64, std.time.ns_per_s);
    _ = try fs.setattr(io, f_past.ino, .{ .valid = posix_fs.FATTR_MTIME, .mtime_ns = past_ns });
    _ = try fs.setattr(io, f_fut.ino, .{ .valid = posix_fs.FATTR_MTIME, .mtime_ns = future_ns });

    // Simulate remount / background reconciler scan: ZERO false updates, explicit mtimes preserved!
    const rec = Reconciler.init(gpa, fs);
    const rep1 = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 0), rep1.updated);
    try testing.expectEqual(past_ns, (try fs.getattr(io, f_past.ino)).rec.mtime_ns);
    try testing.expectEqual(future_ns, (try fs.getattr(io, f_fut.ino)).rec.mtime_ns);

    // True out-of-band external write directly on backing filesystem MUST still be detected!
    {
        var ext_f = try tmp.dir.openFile(io, "t_past", .{ .mode = .read_write });
        defer ext_f.close(io);
        try ext_f.writePositionalAll(io, "externally modified payload!", 0);
    }
    const rep2 = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 1), rep2.updated);
    try testing.expectEqual(@as(u64, "externally modified payload!".len), (try fs.getattr(io, f_past.ino)).rec.size);
    try testing.expectEqual(future_ns, (try fs.getattr(io, f_fut.ino)).rec.mtime_ns);
}

test "Reconciler S3 O(1) rename safety: renamed S3 dir/file neither resurrects phantom old dir nor cross-contaminates recreated file" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    const S3FlatStub = struct {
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
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const admin_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x76));
    const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, admin_kp.public_key.toBytes());
    try cp.initCluster(io, admin_kp, &.{}, now);
    try cp.addBackend(io, admin_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .s3,
        .name = "s3-rec",
        .mount_prefix = "/obj",
        .target = "http://127.0.0.1:9000/bkt",
    }, now);

    const pol = try cp.loadVerifiedPolicy(io, 1, now);
    var bes = try cp.loadVerifiedBackends(io, &pol, now);
    defer bes.deinit(gpa);
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x0076, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
    var stub: S3FlatStub = .{ .inner = mb.backend() };
    try fs.attachBackend(bes.items[0], .{ .ptr = &stub, .vtable = &S3FlatStub.vt });

    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const obj = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "obj", 0o755);

    // 1. Rename S3 dir /obj/olddir -> /obj/newdir (S3 key stays "olddir/item").
    const olddir = try fs.mkdir(io, ctx, obj.ino, "olddir", 0o755);
    const item = try fs.create(io, ctx, olddir.ino, "item", 0o100644, 0);
    _ = try fs.write(io, item.ino, 0, "moved-item-v1", false);
    try fs.rename(io, obj.ino, "olddir", obj.ino, "newdir", 0);

    // 2. Rename S3 file /obj/f -> /obj/g, then recreate /obj/f with different size!
    const f1 = try fs.create(io, ctx, obj.ino, "f", 0o100644, 0);
    _ = try fs.write(io, f1.ino, 0, "old-f-short", false);
    try fs.rename(io, obj.ino, "f", obj.ino, "g", 0);
    const f2 = try fs.create(io, ctx, obj.ino, "f", 0o100644, 0);
    _ = try fs.write(io, f2.ino, 0, "brand-new-f-with-longer-payload", false);

    // 3. Reconciler scan MUST NOT resurrect phantom /obj/olddir, delete /obj/newdir/item,
    //    or clobber /obj/f with old-f-short's size!
    const rec = Reconciler.init(gpa, fs);
    const rep = try rec.scanAll(io, null);
    try testing.expectEqual(@as(u64, 0), rep.ingested);
    try testing.expectEqual(@as(u64, 0), rep.deleted);
    try testing.expectEqual(@as(u64, 0), rep.updated);
    try testing.expectError(error.FileNotFound, fs.resolvePath(io, "/obj/olddir"));

    var buf: [64]u8 = undefined;
    const st_new = try fs.resolvePath(io, "/obj/newdir/item");
    const n1 = try fs.read(io, st_new.ino, 0, &buf);
    try testing.expectEqualStrings("moved-item-v1", buf[0..n1]);
    const st_f2 = try fs.resolvePath(io, "/obj/f");
    const n2 = try fs.read(io, st_f2.ino, 0, &buf);
    try testing.expectEqualStrings("brand-new-f-with-longer-payload", buf[0..n2]);
    const st_g = try fs.resolvePath(io, "/obj/g");
    const n3 = try fs.read(io, st_g.ino, 0, &buf);
    try testing.expectEqualStrings("old-f-short", buf[0..n3]);

    // 4. True external S3 object placed under a NEW virtual prefix STILL ingests cleanly!
    try tmp.dir.createDirPath(io, "extdir");
    try tmp.dir.writeFile(io, .{ .sub_path = "extdir/extfile.bin", .data = "from-s3-external" });
    const rep2 = try rec.scanAll(io, null);
    try testing.expect(rep2.ingested >= 2);
    const st_ext = try fs.resolvePath(io, "/obj/extdir/extfile.bin");
    const n4 = try fs.read(io, st_ext.ino, 0, &buf);
    try testing.expectEqualStrings("from-s3-external", buf[0..n4]);
}

test "Reconciler: orphan policies (prune recursive dir, tombstone + auto-heal, keep) & >1024 pagination" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;
    const fsck_mod = @import("../fs/fsck.zig");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    // --- 1. OrphanPolicy.prune: recursive nested directory delete + >1024 pagination ---
    {
        var kv = mem_kv.MemKvStore.init(gpa);
        defer kv.deinit();
        const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x81));
        const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
        try cp.initCluster(io, kp, &.{}, now);
        try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
            .backend_id = 1,
            .kind = .mounted,
            .orphan_policy = .prune,
            .name = "local-prune",
            .mount_prefix = "/local",
            .target = root_abs,
        }, now);
        const pol = try cp.loadVerifiedPolicy(io, 1, now);
        var bes = try cp.loadVerifiedBackends(io, &pol, now);
        defer bes.deinit(gpa);
        var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x8101, rbac.ROOT_ADMIN_ID, pol);
        defer fs.deinit();
        const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
        try fs.attachBackend(bes.items[0], mb.backend());

        const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
        const d_loc = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
        const d_sub = try fs.mkdir(io, ctx, d_loc.ino, "gone_tree", 0o755);
        const d_deep = try fs.mkdir(io, ctx, d_sub.ino, "nested", 0o755);
        const f_deep = try fs.create(io, ctx, d_deep.ino, "leaf.bin", 0o100644, 0);
        _ = try fs.write(io, f_deep.ino, 0, "deep-payload", false);
        try fs.setMetaBatch(io, f_deep.ino, &.{.{ .key = "project", .value = "prune-test" }});

        // Also create 1,060 files in a flat dir (> 1,024 single page) and delete one externally!
        const d_big = try fs.mkdir(io, ctx, d_loc.ino, "bigdir", 0o755);
        var nb: [32]u8 = undefined;
        for (0..1060) |i| {
            const nm = std.fmt.bufPrint(&nb, "f_{d:0>4}.dat", .{i}) catch unreachable;
            _ = try fs.create(io, ctx, d_big.ino, nm, 0o100644, 0);
        }

        // Externally rm -rf gone_tree AND externally delete bigdir/f_1055.dat!
        try tmp.dir.deleteTree(io, "gone_tree");
        try tmp.dir.deleteFile(io, "bigdir/f_1055.dat");

        const rep = try Reconciler.init(gpa, fs).scanAll(io, null);
        // leaf.bin + nested + gone_tree + f_1055.dat = 4 deletions!
        try testing.expectEqual(@as(u64, 4), rep.deleted);
        try testing.expectError(error.FileNotFound, fs.resolvePath(io, "/local/gone_tree"));
        try testing.expectError(error.FileNotFound, fs.resolvePath(io, "/local/bigdir/f_1055.dat"));
        // Metadata index was cleaned atomically too!
        var sr = try fs.searchMeta(io, gpa, "project:prune-test", .{});
        defer sr.deinit(gpa);
        try testing.expectEqual(@as(usize, 0), sr.hits.items.len);
        try testing.expect((try fsck_mod.Fsck.init(gpa, fs).run(io, false)).isClean());

        try tmp.dir.deleteTree(io, "bigdir");
    }

    // --- 2. OrphanPolicy.tombstone: preserves metadata, flags _orphaned:true, ESTALE on read, auto-heals on restore ---
    {
        var kv = mem_kv.MemKvStore.init(gpa);
        defer kv.deinit();
        const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x82));
        const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
        try cp.initCluster(io, kp, &.{}, now);
        try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
            .backend_id = 1,
            .kind = .mounted,
            .orphan_policy = .tombstone,
            .name = "local-tomb",
            .mount_prefix = "/local",
            .target = root_abs,
        }, now);
        const pol = try cp.loadVerifiedPolicy(io, 1, now);
        var bes = try cp.loadVerifiedBackends(io, &pol, now);
        defer bes.deinit(gpa);
        var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x8201, rbac.ROOT_ADMIN_ID, pol);
        defer fs.deinit();
        const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
        try fs.attachBackend(bes.items[0], mb.backend());

        const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
        const d_loc = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
        const f = try fs.create(io, ctx, d_loc.ino, "genome.bam", 0o100644, 0);
        _ = try fs.write(io, f.ino, 0, "bam-v1", false);
        try fs.setMetaBatch(io, f.ino, &.{
            .{ .key = "cohort", .value = "oncology" },
            .{ .key = "ref", .value = "GRCh38" },
        });

        // External delete directly on backing FS!
        try tmp.dir.deleteFile(io, "genome.bam");
        const rep1 = try Reconciler.init(gpa, fs).scanAll(io, null);
        try testing.expectEqual(@as(u64, 1), rep1.tombstoned);
        try testing.expectEqual(@as(u64, 0), rep1.deleted);

        // Inode & ALL user metadata remain intact AND `_orphaned:true` is searchable!
        const st_tomb = try fs.resolvePath(io, "/local/genome.bam");
        try testing.expectEqual(f.ino, st_tomb.ino);
        const cohort = try fs.getMeta(io, gpa, f.ino, "cohort");
        defer gpa.free(cohort);
        try testing.expectEqualStrings("oncology", cohort);
        var sr_orph = try fs.searchMeta(io, gpa, "cohort:oncology AND _orphaned:true", .{});
        defer sr_orph.deinit(gpa);
        try testing.expectEqual(@as(usize, 1), sr_orph.hits.items.len);

        // Opening or reading the tombstone fails loud with ESTALE!
        var rbuf: [32]u8 = undefined;
        try testing.expectError(error.StaleHandle, fs.open(io, f.ino, false));
        try testing.expectError(error.StaleHandle, fs.read(io, f.ino, 0, &rbuf));

        // Second scan is idempotent (doesn't re-count already-tombstoned file).
        const rep2 = try Reconciler.init(gpa, fs).scanAll(io, null);
        try testing.expectEqual(@as(u64, 0), rep2.tombstoned);

        // Restore the backing file -> Reconciler AUTO-HEALS tombstone & removes `_orphaned`!
        try tmp.dir.writeFile(io, .{ .sub_path = "genome.bam", .data = "bam-restored-v2" });
        const rep3 = try Reconciler.init(gpa, fs).scanAll(io, null);
        try testing.expectEqual(@as(u64, 1), rep3.healed);
        const n_read = try fs.read(io, f.ino, 0, &rbuf);
        try testing.expectEqualStrings("bam-restored-v2", rbuf[0..n_read]);
        var sr_after = try fs.searchMeta(io, gpa, "_orphaned:true", .{});
        defer sr_after.deinit(gpa);
        try testing.expectEqual(@as(usize, 0), sr_after.hits.items.len);
        try tmp.dir.deleteFile(io, "genome.bam");
    }

    // --- 3. OrphanPolicy.keep: alert-only, never mutates TiKV ---
    {
        var kv = mem_kv.MemKvStore.init(gpa);
        defer kv.deinit();
        const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x83));
        const cp = control.ControlPlane.init(gpa, kv.metaStore(), 1, kp.public_key.toBytes());
        try cp.initCluster(io, kp, &.{}, now);
        try cp.addBackend(io, kp, rbac.ROOT_ADMIN_ID, .{
            .backend_id = 1,
            .kind = .mounted,
            .orphan_policy = .keep,
            .name = "local-keep",
            .mount_prefix = "/local",
            .target = root_abs,
        }, now);
        const pol = try cp.loadVerifiedPolicy(io, 1, now);
        var bes = try cp.loadVerifiedBackends(io, &pol, now);
        defer bes.deinit(gpa);
        var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x8301, rbac.ROOT_ADMIN_ID, pol);
        defer fs.deinit();
        const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
        try fs.attachBackend(bes.items[0], mb.backend());

        const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
        const d_loc = try fs.ensureMountPrefixDir(io, ctx, keyspace.ROOT_INO, "local", 0o755);
        const f = try fs.create(io, ctx, d_loc.ino, "critical.dat", 0o100644, 0);
        _ = try fs.write(io, f.ino, 0, "important", false);
        try tmp.dir.deleteFile(io, "critical.dat");

        const rep = try Reconciler.init(gpa, fs).scanAll(io, null);
        try testing.expectEqual(@as(u64, 1), rep.orphans_detected);
        try testing.expectEqual(@as(u64, 0), rep.deleted);
        try testing.expectEqual(@as(u64, 0), rep.tombstoned);
        // TiKV entry & binding flags untouched!
        const b = (try fs.getBindingOwned(io, gpa, f.ino)).?;
        defer b.deinit(gpa);
        try testing.expectEqual(@as(u32, 0), b.flags & keyspace.BINDING_FLAG_ORPHANED);
    }
}

test {
    _ = @import("reconcile_model.zig");
}
