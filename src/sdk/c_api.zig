//! Direct-Bypass C Client SDK (`src/sdk/c_api.zig`, `sdk/dgfs.h`; charter §12 Rung 10).
//!
//! Exports a clean, stable C ABI (`libdgfs.so` via `zig build sdk`) providing
//! FUSE-bypass TiKV + native backend access, instant O(1) CoW cloning
//! (`dgfs_clone`), and physical placement inspection (`dgfs_fiemap`) for
//! HPC, MPI-IO, and AI training DataLoaders.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const clock = @import("../core/clock.zig");
const errors = @import("../core/errors.zig");
const rbac = @import("../core/rbac.zig");
const meta = @import("../meta/meta.zig");
const backend = @import("../backend/backend.zig");
const fs_mod = @import("../fs/fs.zig");

pub const DgfsStat = extern struct {
    ino: u64,
    size: u64,
    alloc_bytes: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    backend_id: u32,
    atime_ns: i64,
    mtime_ns: i64,
    ctime_ns: i64,
};

pub const DgfsBindingInfo = extern struct {
    backend_id: u32,
    backend_kind: u32,
    flags: u32,
    reserved0: u32,
    backend_size: u64,
    materialization_gen: u64,
    physical_key: [512]u8,
    etag: [128]u8,
};

comptime {
    std.debug.assert(@sizeOf(DgfsStat) == 72);
    std.debug.assert(@sizeOf(DgfsBindingInfo) == 672);
}

pub const DgfsClient = struct {
    gpa: Allocator,
    threaded: *Io.Threaded,
    io: Io,
    tikv: ?*meta.TiKvStore,
    fs: *fs_mod.PosixFs,
    owns_fs: bool,
};

fn errnoNeg(err: errors.Error) c_int {
    return -@as(c_int, @intCast(@backingInt(errors.toErrno(err))));
}

fn decodePubkeyHex(hex: []const u8) ?[32]u8 {
    if (hex.len != 64) return null;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        out[i] = std.fmt.parseInt(u8, hex[i * 2 ..][0..2], 16) catch return null;
    }
    return out;
}

pub export fn dgfs_version() callconv(.c) [*:0]const u8 {
    return "dgfs-sdk-0.1.0";
}

pub export fn dgfs_connect(
    pd_addr_z: ?[*:0]const u8,
    cluster_pubkey_hex_z: ?[*:0]const u8,
    ns_id: u32,
    principal_id: u64,
) callconv(.c) ?*DgfsClient {
    const pd_ptr = pd_addr_z orelse return null;
    const pk_ptr = cluster_pubkey_hex_z orelse return null;
    const pd_addr = std.mem.span(pd_ptr);
    const root_pk = decodePubkeyHex(std.mem.span(pk_ptr)) orelse return null;

    const gpa = std.heap.c_allocator;
    const threaded = gpa.create(Io.Threaded) catch return null;
    threaded.* = Io.Threaded.init(gpa, .{});
    errdefer {
        threaded.deinit();
        gpa.destroy(threaded);
    }
    const io = threaded.io();

    const tikv = meta.TiKvStore.init(gpa, io, pd_addr) catch return null;
    errdefer tikv.deinit(io);

    const now: i64 = @intCast(clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s));
    const cp = fs_mod.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
    const policy = cp.loadVerifiedPolicy(io, 1, now) catch return null;
    policy.authorize(principal_id, rbac.PERM_MOUNT_RO, now) catch {
        var mp = policy;
        mp.deinit(gpa);
        return null;
    };

    var bes = cp.loadVerifiedBackends(io, &policy, now) catch {
        var mp = policy;
        mp.deinit(gpa);
        return null;
    };
    defer bes.deinit(gpa);

    const fs = fs_mod.PosixFs.init(gpa, tikv.metaStore(), ns_id, 0xD6F5_5D40_0001, principal_id, policy) catch {
        for (bes.items) |b| b.deinit(gpa);
        var mp = policy;
        mp.deinit(gpa);
        return null;
    };
    errdefer fs.deinit();

    var mount_tbl = backend.identity.readSystemMountTable(gpa) catch backend.identity.MountTable{};
    defer mount_tbl.deinit(gpa);

    for (bes.items) |cfg_orig| {
        var cfg = cfg_orig;
        if (fs.policy.findPrincipal(principal_id)) |pr| {
            if (!pr.allowsBackend(cfg.backend_id)) {
                cfg.deinit(gpa);
                continue;
            }
        }
        const drv: backend.Backend = switch (cfg.kind) {
            .mounted => blk: {
                const outcome = backend.identity.resolveMountedBackend(gpa, &mount_tbl, cfg, &.{}) catch {
                    cfg.deinit(gpa);
                    continue;
                };
                switch (outcome) {
                    .not_present => {
                        cfg.deinit(gpa);
                        continue;
                    },
                    .attached => |res| {
                        defer res.deinit(gpa);
                        const mb = backend.mounted.MountedBackend.open(gpa, res.local_path) catch {
                            cfg.deinit(gpa);
                            continue;
                        };
                        break :blk mb.backend();
                    },
                }
            },
            .s3 => blk: {
                const creds = (if (cfg.cred_ref.len > 0)
                    backend.s3.Credentials.loadFile(gpa, cfg.cred_ref)
                else
                    backend.s3.Credentials.fromLiteral(gpa, "rustfsadmin", "rustfsadmin")) catch {
                    cfg.deinit(gpa);
                    continue;
                };
                const s3b = backend.s3.S3Backend.open(gpa, cfg.target, creds) catch {
                    cfg.deinit(gpa);
                    continue;
                };
                break :blk s3b.backend();
            },
        };
        fs.attachBackend(cfg, drv) catch {
            drv.deinit();
            cfg.deinit(gpa);
            continue;
        };
    }

    const client = gpa.create(DgfsClient) catch return null;
    client.* = .{
        .gpa = gpa,
        .threaded = threaded,
        .io = io,
        .tikv = tikv,
        .fs = fs,
        .owns_fs = true,
    };
    return client;
}

pub export fn dgfs_close(client_opt: ?*DgfsClient) callconv(.c) void {
    const c = client_opt orelse return;
    if (c.owns_fs) c.fs.deinit();
    if (c.tikv) |t| t.deinit(c.io);
    c.threaded.deinit();
    c.gpa.destroy(c.threaded);
    c.gpa.destroy(c);
}

pub export fn dgfs_stat(client_opt: ?*DgfsClient, path_z: ?[*:0]const u8, out_opt: ?*DgfsStat) callconv(.c) c_int {
    const c = client_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const p = path_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const out = out_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));

    const st = c.fs.resolvePath(c.io, std.mem.span(p)) catch |err| return errnoNeg(err);
    out.* = .{
        .ino = st.ino,
        .size = st.rec.size,
        .alloc_bytes = st.rec.alloc_bytes,
        .mode = st.rec.mode,
        .uid = st.rec.uid,
        .gid = st.rec.gid,
        .nlink = st.rec.nlink,
        .backend_id = st.rec.backend_id,
        .atime_ns = st.rec.atime_ns,
        .mtime_ns = st.rec.mtime_ns,
        .ctime_ns = st.rec.ctime_ns,
    };
    return 0;
}

pub export fn dgfs_pread(
    client_opt: ?*DgfsClient,
    path_z: ?[*:0]const u8,
    offset: u64,
    buf_opt: ?*anyopaque,
    len: usize,
    out_read_opt: ?*usize,
) callconv(.c) c_int {
    const c = client_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const p = path_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const buf_ptr = buf_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const dst: [*]u8 = @ptrCast(buf_ptr);

    const st = c.fs.resolvePath(c.io, std.mem.span(p)) catch |err| return errnoNeg(err);
    const n = c.fs.read(c.io, st.ino, offset, dst[0..len]) catch |err| return errnoNeg(err);
    if (out_read_opt) |o| o.* = n;
    return 0;
}

pub export fn dgfs_pwrite(
    client_opt: ?*DgfsClient,
    path_z: ?[*:0]const u8,
    offset: u64,
    buf_opt: ?*const anyopaque,
    len: usize,
    out_written_opt: ?*usize,
) callconv(.c) c_int {
    const c = client_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const p = path_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const buf_ptr = buf_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const src: [*]const u8 = @ptrCast(buf_ptr);
    const path = std.mem.span(p);

    const st = c.fs.resolvePath(c.io, path) catch |err| blk: {
        if (err != error.FileNotFound) return errnoNeg(err);
        const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
        const dir_path = if (slash == 0) "/" else path[0..slash];
        const fname = path[slash + 1 ..];
        const parent = c.fs.resolvePath(c.io, dir_path) catch |e2| return errnoNeg(e2);
        break :blk c.fs.create(c.io, .{ .uid = 0, .gid = 0, .pid = 0 }, parent.ino, fname, 0o644, 0) catch |e3| return errnoNeg(e3);
    };
    const w = c.fs.write(c.io, st.ino, offset, src[0..len], false) catch |err| return errnoNeg(err);
    if (out_written_opt) |o| o.* = w;
    return 0;
}

pub export fn dgfs_clone(client_opt: ?*DgfsClient, src_z: ?[*:0]const u8, dst_z: ?[*:0]const u8) callconv(.c) c_int {
    const c = client_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const sp = src_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const dp = dst_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));

    const dst_path = std.mem.span(dp);
    const slash = std.mem.lastIndexOfScalar(u8, dst_path, '/') orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const dst_dir = if (slash == 0) "/" else dst_path[0..slash];
    const dst_name = dst_path[slash + 1 ..];

    const src_st = c.fs.resolvePath(c.io, std.mem.span(sp)) catch |err| return errnoNeg(err);
    const parent = c.fs.resolvePath(c.io, dst_dir) catch |err| return errnoNeg(err);
    _ = c.fs.cloneFile(c.io, .{ .uid = 0, .gid = 0, .pid = 0 }, src_st.ino, parent.ino, dst_name) catch |err| return errnoNeg(err);
    return 0;
}

pub export fn dgfs_fiemap(client_opt: ?*DgfsClient, path_z: ?[*:0]const u8, out_opt: ?*DgfsBindingInfo) callconv(.c) c_int {
    const c = client_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const p = path_z orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));
    const out = out_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.INVAL)));

    const st = c.fs.resolvePath(c.io, std.mem.span(p)) catch |err| return errnoNeg(err);
    const b_opt = c.fs.getBindingOwned(c.io, c.gpa, st.ino) catch |err| return errnoNeg(err);
    const b = b_opt orelse return -@as(c_int, @intCast(@backingInt(linux.E.NOENT)));
    defer b.deinit(c.gpa);

    const be_meta = c.fs.backendMetaById(b.backend_id);
    out.* = std.mem.zeroes(DgfsBindingInfo);
    out.backend_id = b.backend_id;
    out.backend_kind = if (be_meta) |m| @backingInt(m.kind) else 0;
    out.flags = b.flags;
    out.backend_size = b.backend_size;
    out.materialization_gen = b.materialization_gen;
    const pk_len = @min(b.physical_key.len, out.physical_key.len - 1);
    @memcpy(out.physical_key[0..pk_len], b.physical_key[0..pk_len]);
    const et_len = @min(b.etag.len, out.etag.len - 1);
    @memcpy(out.etag[0..et_len], b.etag[0..et_len]);
    return 0;
}

// ---------------------------------------------------------------------------
// C ABI Integration Test (pwrite, stat, fiemap, O(1) CoW clone, pread)
// ---------------------------------------------------------------------------

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

test "sdk: C ABI dgfs_pwrite, dgfs_stat, dgfs_fiemap, dgfs_clone, and dgfs_pread round-trip" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = meta.MemKvStore.init(gpa);
    defer kv.deinit();
    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x88));
    const cp = fs_mod.ControlPlane.init(gpa, kv.metaStore(), 1, root_kp.public_key.toBytes());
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
    var fs = try fs_mod.PosixFs.init(gpa, kv.metaStore(), 1, 0x5D40001, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend.mounted.MountedBackend.open(gpa, root_abs);
    try fs.attachBackend(bes.items[0], mb.backend());
    _ = try fs.ensureMountPrefixDir(io, .{ .uid = 0, .gid = 0, .pid = 1 }, meta.keyspace.ROOT_INO, "local", 0o755);

    var dummy_threaded = Io.Threaded.init(gpa, .{});
    defer dummy_threaded.deinit();
    var client: DgfsClient = .{
        .gpa = gpa,
        .threaded = &dummy_threaded,
        .io = io,
        .tikv = null,
        .fs = fs,
        .owns_fs = false,
    };

    try testing.expectEqualStrings("dgfs-sdk-0.1.0", std.mem.span(dgfs_version()));

    const payload = "sdk-direct-bypass-payload!";
    var wrote: usize = 0;
    try testing.expectEqual(@as(c_int, 0), dgfs_pwrite(&client, "/local/tensor.bin", 0, payload.ptr, payload.len, &wrote));
    try testing.expectEqual(payload.len, wrote);

    // Instant O(1) CoW clone via C ABI!
    try testing.expectEqual(@as(c_int, 0), dgfs_clone(&client, "/local/tensor.bin", "/local/tensor-snap.bin"));

    var st: DgfsStat = undefined;
    try testing.expectEqual(@as(c_int, 0), dgfs_stat(&client, "/local/tensor-snap.bin", &st));
    try testing.expectEqual(@as(u64, payload.len), st.size);
    try testing.expectEqual(@as(u32, 1), st.backend_id);

    var fiemap: DgfsBindingInfo = undefined;
    try testing.expectEqual(@as(c_int, 0), dgfs_fiemap(&client, "/local/tensor-snap.bin", &fiemap));
    try testing.expectEqual(@as(u32, 1), fiemap.backend_id);
    try testing.expect((fiemap.flags & meta.keyspace.BINDING_FLAG_COW_SHARED) != 0);
    try testing.expectEqualStrings("tensor.bin", std.mem.sliceTo(&fiemap.physical_key, 0));

    var rbuf: [64]u8 = undefined;
    var rlen: usize = 0;
    try testing.expectEqual(@as(c_int, 0), dgfs_pread(&client, "/local/tensor-snap.bin", 0, &rbuf, rbuf.len, &rlen));
    try testing.expectEqualStrings(payload, rbuf[0..rlen]);
}
