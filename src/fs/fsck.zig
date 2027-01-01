//! Online & Offline Namespace / TiKV / Backend / Quota Integrity Checker
//! (`src/fs/fsck.zig`; charter §9).
//!
//! Verifies 7 cross-plane invariants without unmounting the cluster:
//!   1. Root inode (`ino == 1`) exists and is a valid directory (`nlink >= 2`).
//!   2. Dentry -> Inode referential integrity (detects dangling dentries).
//!   3. Exact `nlink` consistency (`C2`: incoming dentry refs == `inode.nlink`).
//!   4. Orphan Queue (`0x09`) consistency (missing/stale orphan markers).
//!   5. Backend Binding validity & native backend presence/size check (clean files).
//!   6. Dirty Overlay / Materialization Queue (`0x0A`) consistency.
//!   7. Quota `C18` accounting accuracy (with `--repair` auto-recount + stale queue cleanup).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const errors = @import("../core/errors.zig");
const log = @import("../core/log.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const posix_fs = @import("posix.zig");
const quota_mod = @import("quota.zig");

pub const FsckOptions = struct {
    repair: bool = false,
    /// Explicitly reap confirmed-`FileNotFound` dead bindings AND `BINDING_FLAG_ORPHANED`
    /// tombstones (cleaning dentries, inodes, bindings, xattrs, and metadata search indices).
    /// Never prunes on transient network/IO errors!
    prune_orphans: bool = false,
};

pub const FsckReport = struct {
    inodes_checked: u64 = 0,
    dentries_checked: u64 = 0,
    bindings_checked: u64 = 0,
    quotas_checked: u64 = 0,
    meta_idx_checked: u64 = 0,
    /// Informational count of intentional `OrphanPolicy.tombstone` entries (`BINDING_FLAG_ORPHANED`).
    orphaned_tombstones: u64 = 0,

    dangling_dentries: u64 = 0,
    nlink_mismatches: u64 = 0,
    orphan_anomalies: u64 = 0,
    binding_anomalies: u64 = 0,
    materialize_q_anomalies: u64 = 0,
    quota_mismatches: u64 = 0,
    meta_idx_anomalies: u64 = 0,
    orphans_pruned: u64 = 0,
    repairs_applied: u64 = 0,

    pub fn isClean(self: FsckReport) bool {
        return self.totalIssues() == 0;
    }

    pub fn totalIssues(self: FsckReport) u64 {
        return self.dangling_dentries + self.nlink_mismatches + self.orphan_anomalies +
            self.binding_anomalies + self.materialize_q_anomalies + self.quota_mismatches +
            self.meta_idx_anomalies;
    }
};

pub const Fsck = struct {
    gpa: Allocator,
    fs: *posix_fs.PosixFs,

    pub fn init(gpa: Allocator, fs: *posix_fs.PosixFs) Fsck {
        return .{ .gpa = gpa, .fs = fs };
    }

    pub fn run(self: *const Fsck, io: Io, repair: bool) errors.Error!FsckReport {
        return self.runWithOptions(io, .{ .repair = repair });
    }

    pub fn runWithOptions(self: *const Fsck, io: Io, opts: FsckOptions) errors.Error!FsckReport {
        const repair = opts.repair;
        var rep: FsckReport = .{};

        var inodes: std.AutoHashMapUnmanaged(u64, keyspace.InodeRecord) = .empty;
        defer inodes.deinit(self.gpa);
        var ref_counts: std.AutoHashMapUnmanaged(u64, u32) = .empty;
        defer ref_counts.deinit(self.gpa);
        var child_subdirs: std.AutoHashMapUnmanaged(u64, u32) = .empty;
        defer child_subdirs.deinit(self.gpa);
        var dirty_inos: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer dirty_inos.deinit(self.gpa);
        var prune_candidates: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer prune_candidates.deinit(self.gpa);
        var exp_meta_key: std.AutoHashMapUnmanaged(keyspace.MetaIdxKeyBuf, keyspace.MetaIndexRecord) = .empty;
        defer exp_meta_key.deinit(self.gpa);
        var exp_meta_kv: std.AutoHashMapUnmanaged(keyspace.MetaIdxKeyBuf, keyspace.MetaIndexRecord) = .empty;
        defer exp_meta_kv.deinit(self.gpa);

        // 1. Paginated scan of ALL DOMAIN_SLOT keys (inodes, dentries, bindings) —
        //    never truncates at 65,536 keys and keeps every TiKV RPC bounded!
        var slot_pfx: [5]u8 = undefined;
        std.mem.writeInt(u32, slot_pfx[0..4], self.fs.ns_id, .big);
        slot_pfx[4] = keyspace.DOMAIN_SLOT;
        var slot_end_buf: [5]u8 = undefined;
        const slot_end = keyspace.prefixEnd(&slot_pfx, &slot_end_buf).?;

        var tx = try self.fs.store.begin(io, .{});
        defer tx.deinit();
        var scan = try scanAllPrefix(&tx, self.gpa, &slot_pfx, slot_end, SCAN_PAGE_SIZE);
        defer scan.deinit(self.gpa);

        // First pass: collect all InodeRecords.
        for (scan.items.items) |kv| {
            if (kv.key.len == @sizeOf(keyspace.InodeKeyBuf) and kv.key[7] == @backingInt(keyspace.SlotKind.inode)) {
                const ino = std.mem.readInt(u64, kv.key[8..16], .big);
                const rec = keyspace.InodeRecord.decode(kv.value) catch {
                    rep.nlink_mismatches += 1;
                    continue;
                };
                inodes.put(self.gpa, ino, rec) catch return error.OutOfMemory;
                rep.inodes_checked += 1;
            }
        }

        // Check Root Inode (`ino == 1`).
        if (inodes.get(keyspace.ROOT_INO)) |root| {
            if ((root.mode & linux.S.IFMT) != linux.S.IFDIR or root.nlink < 2) rep.nlink_mismatches += 1;
        } else {
            rep.nlink_mismatches += 1;
        }

        // Second pass: verify Dentries & BackendBindings.
        for (scan.items.items) |kv| {
            if (kv.key.len == @sizeOf(keyspace.DentryKeyBuf) and kv.key[7] == @backingInt(keyspace.SlotKind.dentry)) {
                rep.dentries_checked += 1;
                const parent_ino = std.mem.readInt(u64, kv.key[8..16], .big);
                const dec = keyspace.DentryRecord.decode(kv.value) catch {
                    rep.dangling_dentries += 1;
                    continue;
                };
                if (inodes.get(dec.child_ino)) |child| {
                    const gop = ref_counts.getOrPut(self.gpa, dec.child_ino) catch return error.OutOfMemory;
                    gop.value_ptr.* = if (gop.found_existing) gop.value_ptr.* + 1 else 1;
                    if ((child.mode & linux.S.IFMT) == linux.S.IFDIR) {
                        const dgop = child_subdirs.getOrPut(self.gpa, parent_ino) catch return error.OutOfMemory;
                        dgop.value_ptr.* = if (dgop.found_existing) dgop.value_ptr.* + 1 else 1;
                    }
                } else {
                    rep.dangling_dentries += 1;
                }
            } else if (kv.key.len == @sizeOf(keyspace.BindingKeyBuf) and kv.key[7] == @backingInt(keyspace.SlotKind.binding)) {
                rep.bindings_checked += 1;
                const ino = std.mem.readInt(u64, kv.key[8..16], .big);
                const b = keyspace.BackendBinding.decode(kv.value) catch {
                    rep.binding_anomalies += 1;
                    continue;
                };
                if ((b.flags & (keyspace.BINDING_FLAG_DIRTY_OVERLAY | keyspace.BINDING_FLAG_RENAME_PENDING | keyspace.BINDING_FLAG_DIRTY_META)) != 0) {
                    dirty_inos.put(self.gpa, ino, {}) catch return error.OutOfMemory;
                } else if ((b.flags & keyspace.BINDING_FLAG_ORPHANED) != 0) {
                    rep.orphaned_tombstones += 1;
                    if (opts.prune_orphans) {
                        if (self.fs.findBackendDriver(b.backend_id)) |driver| {
                            if (driver.statNative(io, b.physical_key)) |_| {
                                // Native file actually returned — let `backend scan` auto-heal instead of deleting!
                            } else |e| {
                                if (e == error.FileNotFound) {
                                    prune_candidates.put(self.gpa, ino, {}) catch return error.OutOfMemory;
                                }
                            }
                        }
                    }
                } else if (self.fs.findBackendDriver(b.backend_id)) |driver| {
                    // Verify native file/object exists on attached clean backend!
                    if (driver.statNative(io, b.physical_key)) |_| {} else |e| {
                        log.warn("fsck binding anomaly: ino={d} backend={d} flags=0x{x} phys='{s}' desired='{s}' err={t}", .{
                            ino, b.backend_id, b.flags, b.physical_key, b.desired_path, e,
                        });
                        rep.binding_anomalies += 1;
                        // Only confirmed `FileNotFound` is eligible for `--prune-orphans` (never transient I/O errors!).
                        if (opts.prune_orphans and e == error.FileNotFound) {
                            prune_candidates.put(self.gpa, ino, {}) catch return error.OutOfMemory;
                        }
                    }
                }
            } else if (kv.key.len == @sizeOf(keyspace.XattrKeyBuf) and kv.key[7] == @backingInt(keyspace.SlotKind.xattr)) {
                const ino = std.mem.readInt(u64, kv.key[8..16], .big);
                if (!inodes.contains(ino)) continue;
                const dec = posix_fs.decodeXattr(kv.value) catch continue;
                if (std.mem.startsWith(u8, dec.name, keyspace.META_XATTR_PREFIX) and dec.name.len > keyspace.META_XATTR_PREFIX.len) {
                    const mk = dec.name[keyspace.META_XATTR_PREFIX.len..];
                    if (mk.len <= keyspace.MAX_META_KEY_LEN and dec.value.len <= keyspace.MAX_META_VAL_LEN) {
                        const kk = keyspace.metaKeyIdxKey(self.fs.ns_id, keyspace.metaKeyHash64(mk), ino);
                        const kvk = keyspace.metaKvIdxKey(self.fs.ns_id, keyspace.metaKvHash64(mk, dec.value), ino);
                        const rec: keyspace.MetaIndexRecord = .{ .key = mk, .value = dec.value };
                        exp_meta_key.put(self.gpa, kk, rec) catch return error.OutOfMemory;
                        exp_meta_kv.put(self.gpa, kvk, rec) catch return error.OutOfMemory;
                    }
                }
            }
        }

        // 3. Load Orphan Queue (`0x09`) first so live open-unlinked dirs (nlink==0)
        //    are distinguished from corrupt nlink mismatches, then verify both `C2` & `0x09`!
        var orph_pfx: [6]u8 = undefined;
        std.mem.writeInt(u32, orph_pfx[0..4], self.fs.ns_id, .big);
        orph_pfx[4] = keyspace.DOMAIN_CONTROL;
        orph_pfx[5] = @backingInt(keyspace.ControlTag.orphan);
        var orph_end_buf: [6]u8 = undefined;
        const orph_end = keyspace.prefixEnd(&orph_pfx, &orph_end_buf).?;
        var orph_scan = try scanAllPrefix(&tx, self.gpa, &orph_pfx, orph_end, SCAN_PAGE_SIZE);
        defer orph_scan.deinit(self.gpa);

        var orphan_set: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer orphan_set.deinit(self.gpa);
        for (orph_scan.items.items) |kv| {
            if (kv.key.len != @sizeOf(keyspace.OrphanKeyBuf)) continue;
            const ino = std.mem.readInt(u64, kv.key[6..14], .big);
            orphan_set.put(self.gpa, ino, {}) catch return error.OutOfMemory;
            if (inodes.get(ino)) |rec| {
                if (rec.nlink != 0) rep.orphan_anomalies += 1;
            } else {
                rep.orphan_anomalies += 1;
            }
        }

        // Verify exact `nlink` (`C2`) and missing orphan markers for every inode.
        var iit = inodes.iterator();
        while (iit.next()) |entry| {
            const ino = entry.key_ptr.*;
            const rec = entry.value_ptr.*;
            if ((rec.mode & linux.S.IFMT) == linux.S.IFDIR) {
                const sub = child_subdirs.get(ino) orelse 0;
                if (rec.nlink == 0 and sub == 0 and orphan_set.contains(ino)) {
                    // Valid live open-unlinked directory awaiting `releasedir`.
                } else if (rec.nlink != 2 + sub) {
                    rep.nlink_mismatches += 1;
                }
            } else {
                const expected: u32 = ref_counts.get(ino) orelse 0;
                if (rec.nlink != expected) rep.nlink_mismatches += 1;
            }
            if (rec.nlink == 0 and !orphan_set.contains(ino)) {
                rep.orphan_anomalies += 1;
            }
        }

        // 5. Verify Materialize Queue (`0x0A`) hygiene.
        var mat_pfx: [6]u8 = undefined;
        std.mem.writeInt(u32, mat_pfx[0..4], self.fs.ns_id, .big);
        mat_pfx[4] = keyspace.DOMAIN_CONTROL;
        mat_pfx[5] = @backingInt(keyspace.ControlTag.materialize_q);
        var mat_end_buf: [6]u8 = undefined;
        const mat_end = keyspace.prefixEnd(&mat_pfx, &mat_end_buf).?;
        var mat_scan = try scanAllPrefix(&tx, self.gpa, &mat_pfx, mat_end, SCAN_PAGE_SIZE);
        defer mat_scan.deinit(self.gpa);

        var queued_inos: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer queued_inos.deinit(self.gpa);
        for (mat_scan.items.items) |kv| {
            if (kv.key.len != @sizeOf(keyspace.MaterializeKeyBuf)) continue;
            const ino = std.mem.readInt(u64, kv.key[6..14], .big);
            queued_inos.put(self.gpa, ino, {}) catch return error.OutOfMemory;
            if (!dirty_inos.contains(ino)) rep.materialize_q_anomalies += 1;
        }
        var dit = dirty_inos.keyIterator();
        while (dit.next()) |dino| {
            if (!queued_inos.contains(dino.*)) rep.materialize_q_anomalies += 1;
        }

        // 6. Verify Quota `C18` accounting accuracy!
        const qm = quota_mod.QuotaManager.init(self.gpa, self.fs.store, self.fs.ns_id);
        var exact = try qm.computeExactUsage(io, self.gpa);
        defer exact.deinit(self.gpa);
        var quotas = try qm.listQuotas(io, self.gpa);
        defer quotas.deinit(self.gpa);
        for (quotas.items) |q| {
            rep.quotas_checked += 1;
            const u = exact.get(quota_mod.QuotaManager.usageKey(q.quota_type, q.id)) orelse quota_mod.QuotaManager.UsageTotals{};
            if (q.bytes_used != u.bytes or q.inodes_used != u.inodes) {
                rep.quota_mismatches += 1;
            }
        }

        if (repair and rep.quota_mismatches > 0) {
            const fixed = try qm.recount(io);
            rep.repairs_applied += fixed;
        }

        // 7. Verify Metadata Inverted Indices (`0x0D` meta_key_idx & `0x0E` meta_kv_idx)
        //    bidirectionally against live `user.dgfs.meta.*` xattrs!
        var stale_idx_keys: std.ArrayList([]u8) = .empty;
        defer {
            for (stale_idx_keys.items) |k| self.gpa.free(k);
            stale_idx_keys.deinit(self.gpa);
        }
        const BackfillOp = struct { key: keyspace.MetaIdxKeyBuf, rec: keyspace.MetaIndexRecord };
        var backfill_ops: std.ArrayList(BackfillOp) = .empty;
        defer backfill_ops.deinit(self.gpa);

        const idx_tables = [_]struct {
            pfx: [6]u8,
            expected: *std.AutoHashMapUnmanaged(keyspace.MetaIdxKeyBuf, keyspace.MetaIndexRecord),
        }{
            .{ .pfx = keyspace.metaKeyIdxAllPrefix(self.fs.ns_id), .expected = &exp_meta_key },
            .{ .pfx = keyspace.metaKvIdxAllPrefix(self.fs.ns_id), .expected = &exp_meta_kv },
        };

        for (idx_tables) |tbl| {
            var idx_end_buf: [6]u8 = undefined;
            const idx_end = keyspace.prefixEnd(&tbl.pfx, &idx_end_buf).?;
            var idx_scan = try scanAllPrefix(&tx, self.gpa, &tbl.pfx, idx_end, SCAN_PAGE_SIZE);
            defer idx_scan.deinit(self.gpa);

            var seen: std.AutoHashMapUnmanaged(keyspace.MetaIdxKeyBuf, void) = .empty;
            defer seen.deinit(self.gpa);

            for (idx_scan.items.items) |kv| {
                rep.meta_idx_checked += 1;
                if (kv.key.len != @sizeOf(keyspace.MetaIdxKeyBuf)) {
                    rep.meta_idx_anomalies += 1;
                    if (repair) {
                        const kd = self.gpa.dupe(u8, kv.key) catch return error.OutOfMemory;
                        stale_idx_keys.append(self.gpa, kd) catch {
                            self.gpa.free(kd);
                            return error.OutOfMemory;
                        };
                    }
                    continue;
                }
                const kbuf: keyspace.MetaIdxKeyBuf = kv.key[0..@sizeOf(keyspace.MetaIdxKeyBuf)].*;
                const dec_opt = keyspace.MetaIndexRecord.decode(kv.value) catch null;
                const exp_opt = tbl.expected.get(kbuf);
                if (dec_opt != null and exp_opt != null and
                    std.mem.eql(u8, dec_opt.?.key, exp_opt.?.key) and
                    std.mem.eql(u8, dec_opt.?.value, exp_opt.?.value))
                {
                    seen.put(self.gpa, kbuf, {}) catch return error.OutOfMemory;
                } else {
                    rep.meta_idx_anomalies += 1;
                    if (repair) {
                        if (exp_opt) |exp_rec| {
                            backfill_ops.append(self.gpa, .{ .key = kbuf, .rec = exp_rec }) catch return error.OutOfMemory;
                            seen.put(self.gpa, kbuf, {}) catch return error.OutOfMemory;
                        } else {
                            const kd = self.gpa.dupe(u8, kv.key) catch return error.OutOfMemory;
                            stale_idx_keys.append(self.gpa, kd) catch {
                                self.gpa.free(kd);
                                return error.OutOfMemory;
                            };
                        }
                    }
                }
            }

            var eit = tbl.expected.iterator();
            while (eit.next()) |entry| {
                if (!seen.contains(entry.key_ptr.*)) {
                    rep.meta_idx_anomalies += 1;
                    if (repair) {
                        backfill_ops.append(self.gpa, .{ .key = entry.key_ptr.*, .rec = entry.value_ptr.* }) catch return error.OutOfMemory;
                    }
                }
            }
        }

        if (repair and (stale_idx_keys.items.len > 0 or backfill_ops.items.len > 0)) {
            const CHUNK: usize = 256;
            var di: usize = 0;
            while (di < stale_idx_keys.items.len) {
                const end = @min(di + CHUNK, stale_idx_keys.items.len);
                var rtx = try self.fs.store.begin(io, .{});
                defer rtx.deinit();
                for (stale_idx_keys.items[di..end]) |k| try rtx.delete(k);
                _ = try rtx.commit();
                rep.repairs_applied += (end - di);
                di = end;
            }
            var bi: usize = 0;
            while (bi < backfill_ops.items.len) {
                const end = @min(bi + CHUNK, backfill_ops.items.len);
                var rtx = try self.fs.store.begin(io, .{});
                defer rtx.deinit();
                for (backfill_ops.items[bi..end]) |op| {
                    const enc = op.rec.encodeAlloc(self.gpa) catch return error.OutOfMemory;
                    defer self.gpa.free(enc);
                    try rtx.put(&op.key, enc);
                }
                _ = try rtx.commit();
                rep.repairs_applied += (end - bi);
                bi = end;
            }
        }
        if (opts.prune_orphans and prune_candidates.count() > 0) {
            // Reap every dentry pointing to a confirmed-missing orphan or tombstone via `fs.unlink`
            // (atomically removing dentries, inodes, bindings, xattrs, and meta_key/kv search indices!).
            for (scan.items.items) |kv| {
                if (kv.key.len != @sizeOf(keyspace.DentryKeyBuf) or kv.key[7] != @backingInt(keyspace.SlotKind.dentry)) continue;
                const parent_ino = std.mem.readInt(u64, kv.key[8..16], .big);
                const dec = keyspace.DentryRecord.decode(kv.value) catch continue;
                if (!prune_candidates.contains(dec.child_ino)) continue;
                if (self.fs.unlink(io, parent_ino, dec.name)) |_| {
                    rep.orphans_pruned += 1;
                    rep.repairs_applied += 1;
                } else |err| {
                    log.warn("fsck prune-orphans unlink failed: parent={d} name='{s}' ino={d} err={t}", .{
                        parent_ino, dec.name, dec.child_ino, err,
                    });
                }
            }
        }
        return rep;
    }

    pub const SCAN_PAGE_SIZE: u32 = 4096;

    fn scanAllPrefix(tx: *store_mod.Tx, gpa: Allocator, start_pfx: []const u8, end_key: []const u8, page_size: u32) errors.Error!store_mod.ScanResult {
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

            // Advance cursor = last_key || 0x00 BEFORE transferring ownership of page items!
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
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const control = @import("control.zig");
const rbac = @import("../core/rbac.zig");
const backend_mod = @import("../backend/backend.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "Fsck: verifies clean namespace, catches quota C18 drift + missing native file, and repairs quota drift" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(local_root);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x73));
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

    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x8888, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, bes.items[0].target);
    try fs.attachBackend(bes.items[0], mb.backend());

    const d = try fs.ensureMountPrefixDir(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, keyspace.ROOT_INO, "local", 0o755);
    const f = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d.ino, "ok.txt", 0o100644, 0);
    _ = try fs.write(io, f.ino, 0, "hello-fsck", false);

    // 1. Clean namespace -> 0 issues!
    const checker = Fsck.init(gpa, fs);
    const clean = try checker.run(io, false);
    try testing.expect(clean.isClean());
    try testing.expectEqual(@as(u64, 3), clean.inodes_checked);
    try testing.expectEqual(@as(u64, 2), clean.dentries_checked);

    // 2. Add a quota after file creation (bytes_used=0 vs exact=10) -> fsck detects C18 mismatch & --repair fixes it!
    const qm = quota_mod.QuotaManager.init(gpa, kv.metaStore(), 1);
    _ = try qm.setLimit(io, &fs.policy, kp, rbac.ROOT_ADMIN_ID, .user, 1000, 1024 * 1024, 0, 100, 0, now);
    const drift = try checker.run(io, false);
    try testing.expectEqual(@as(u64, 1), drift.quota_mismatches);

    const repaired = try checker.run(io, true);
    try testing.expectEqual(@as(u64, 1), repaired.repairs_applied);
    const after = try checker.run(io, false);
    try testing.expect(after.isClean());

    // 3. Orphaned backing files (both raw missing binding & `.tombstone`):
    //    `fsck` reports both clearly and `--prune-orphans` reaps them + cleans meta_idx!
    const f_dead = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d.ino, "dead.bin", 0o100644, 0);
    _ = try fs.write(io, f_dead.ino, 0, "bye", false);
    try fs.setMetaBatch(io, f_dead.ino, &.{.{ .key = "tag", .value = "orphan-test" }});
    const f_tomb = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d.ino, "tomb.bin", 0o100644, 0);
    _ = try fs.write(io, f_tomb.ino, 0, "bye2", false);
    try fs.setMetaBatch(io, f_tomb.ino, &.{.{ .key = "tag", .value = "orphan-test" }});

    try tmp.dir.deleteFile(io, "dead.bin");
    try tmp.dir.deleteFile(io, "tomb.bin");
    try testing.expect(try fs.markBindingOrphaned(io, f_tomb.ino));

    const pre_prune = try checker.run(io, false);
    try testing.expectEqual(@as(u64, 1), pre_prune.binding_anomalies);
    try testing.expectEqual(@as(u64, 1), pre_prune.orphaned_tombstones);

    const pruned = try checker.runWithOptions(io, .{ .prune_orphans = true });
    try testing.expectEqual(@as(u64, 2), pruned.orphans_pruned);

    const post_prune = try checker.run(io, false);
    try testing.expect(post_prune.isClean());
    try testing.expectEqual(@as(u64, 0), post_prune.orphaned_tombstones);
    try testing.expectEqual(@as(u64, 0), post_prune.binding_anomalies);
    var sr = try fs.searchMeta(io, gpa, "tag:orphan-test", .{});
    defer sr.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), sr.hits.items.len);

    // 4. Cold-cache regression (fresh `dgfs fsck --prune-orphans` CLI process with empty `dir_paths`):
    //    must resolve nested parent directory path from TiKV instead of hitting EROFS on `/`!
    const sub = try fs.mkdir(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, d.ino, "nested_cold", 0o755);
    const f_cold = try fs.create(io, .{ .uid = 1000, .gid = 1000, .pid = 1 }, sub.ino, "cold_dead.bin", 0o100644, 0);
    _ = try fs.write(io, f_cold.ino, 0, "cold", false);
    try tmp.dir.deleteFile(io, "nested_cold/cold_dead.bin");

    const pol_cold = try cp.loadVerifiedPolicy(io, 1, now);
    var bes_cold = try cp.loadVerifiedBackends(io, &pol_cold, now);
    defer bes_cold.deinit(gpa);
    var fs_cold = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x8888, rbac.ROOT_ADMIN_ID, pol_cold);
    defer fs_cold.deinit();
    const mb_cold = try backend_mod.mounted.MountedBackend.open(gpa, bes_cold.items[0].target);
    try fs_cold.attachBackend(bes_cold.items[0], mb_cold.backend());

    const cold_checker = Fsck.init(gpa, fs_cold);
    const cold_pruned = try cold_checker.runWithOptions(io, .{ .prune_orphans = true });
    try testing.expectEqual(@as(u64, 1), cold_pruned.orphans_pruned);
    try testing.expect((try cold_checker.run(io, false)).isClean());
}
