//! Real-Time External Change Watcher (`src/data/watcher.zig`; charter §7.5).
//!
//! Runs on a dedicated low-overhead `gfs-watch` background thread:
//!   - Subscribes to Linux kernel `inotify` events (`IN_CLOSE_WRITE`,
//!     `IN_MOVED_TO`, `IN_DELETE`, `IN_CREATE`, `IN_MOVED_FROM`) on every
//!     attached local `MountedBackend` root (`!caps.is_remote`).
//!   - Triggers targeted `Reconciler.scanAll(io, backend_id)` within milliseconds
//!     of external native mutations and invokes `inval_fn` (GPFS peer recall +
//!     `FUSE_NOTIFY_INVAL_INODE`).
//!   - Optionally runs a bounded periodic remote sweep across all backends
//!     (NFS/SMB/S3) when `GFS_WATCH_INTERVAL_MS > 0` (default `0`: pure event-
//!     driven local watching with zero idle remote network traffic).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const knobs = @import("../core/knobs.zig");
const log = @import("../core/log.zig");
const thread_name = @import("../core/thread_name.zig");
const posix_fs = @import("../fs/posix.zig");
const reconcile_mod = @import("reconcile.zig");
const identity_mod = @import("../backend/identity.zig");

pub const stats = struct {
    pub var watch_inotify_events: counters.ShardedCounter = .{};
    pub var watch_sweeps: counters.ShardedCounter = .{};
};

const MAX_INOTIFY_WATCHES: usize = 4096;
const MAX_WATCH_DEPTH: u8 = 32;
const WATCH_MASK: u32 = linux.IN.CLOSE_WRITE | linux.IN.MOVED_TO | linux.IN.MOVED_FROM | linux.IN.DELETE | linux.IN.CREATE;

const WatchMap = struct {
    wd: i32,
    backend_id: u32,
    dir_path: []u8,
};

pub const ExternalWatcher = struct {
    gpa: Allocator,
    io: Io,
    fs: *posix_fs.PosixFs,
    inval_ctx: ?*anyopaque = null,
    inval_fn: ?reconcile_mod.InvalidateInoFn = null,
    periodic_interval_ms: u64 = 0,

    inotify_fd: linux.fd_t = -1,
    watches: std.ArrayList(WatchMap) = .empty,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    pub fn init(
        gpa: Allocator,
        io: Io,
        fs: *posix_fs.PosixFs,
        env: ?*const std.process.Environ.Map,
    ) ExternalWatcher {
        var interval_ms: u64 = 0;
        if (env) |m| {
            switch (knobs.parseIntIn(u64, "GFS_WATCH_INTERVAL_MS", m.get("GFS_WATCH_INTERVAL_MS"), 0, @intCast(knobs.MS_MAX))) {
                .value => |v| interval_ms = v,
                .absent, .invalid => {},
            }
        }
        return .{
            .gpa = gpa,
            .io = io,
            .fs = fs,
            .periodic_interval_ms = interval_ms,
        };
    }

    pub fn start(self: *ExternalWatcher) errors.Error!void {
        const ifd_rc = linux.inotify_init1(linux.IN.NONBLOCK | linux.IN.CLOEXEC);
        if (linux.errno(ifd_rc) == .SUCCESS) {
            self.inotify_fd = @intCast(ifd_rc);
            for (self.fs.backends.items) |be| {
                if (be.config.kind != .mounted) continue;
                if (be.driver.capabilities().is_remote) continue;
                if (be.config.target.len == 0 or be.config.target.len >= linux.PATH_MAX) continue;
                self.addWatchRecursive(be.config.backend_id, be.config.target, 0);
            }
        }

        // Only spawn thread when there is at least one local watch OR periodic sweep enabled!
        if (self.watches.items.len == 0 and self.periodic_interval_ms == 0) {
            if (self.inotify_fd >= 0) {
                _ = linux.close(self.inotify_fd);
                self.inotify_fd = -1;
            }
            return;
        }

        self.stop_flag.store(false, .release);
        self.thread = std.Thread.spawn(.{}, runLoop, .{self}) catch return error.Unexpected;
    }

    pub fn stop(self: *ExternalWatcher) void {
        self.stop_flag.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.inotify_fd >= 0) {
            _ = linux.close(self.inotify_fd);
            self.inotify_fd = -1;
        }
        for (self.watches.items) |w| self.gpa.free(w.dir_path);
        self.watches.deinit(self.gpa);
        self.watches = .empty;
    }

    fn findWatchIndex(self: *const ExternalWatcher, wd: i32) ?usize {
        for (self.watches.items, 0..) |w, i| if (w.wd == wd) return i;
        return null;
    }

    fn isPathWatched(self: *const ExternalWatcher, path: []const u8) bool {
        for (self.watches.items) |w| if (std.mem.eql(u8, w.dir_path, path)) return true;
        return false;
    }

    fn isInternalName(name: []const u8) bool {
        return std.mem.eql(u8, name, ".") or
            std.mem.eql(u8, name, "..") or
            std.mem.eql(u8, name, identity_mod.STAMP_FILENAME) or
            std.mem.startsWith(u8, name, ".dgfs-backend-id.tmp.") or
            std.mem.startsWith(u8, name, ".dgfs-obj-") or
            std.mem.eql(u8, name, ".dgfs-long") or
            std.mem.indexOf(u8, name, ".gfs-conflict-") != null;
    }

    fn addWatchRecursive(self: *ExternalWatcher, backend_id: u32, dir_path: []const u8, depth: u8) void {
        if (self.inotify_fd < 0) return;
        if (depth > MAX_WATCH_DEPTH or self.watches.items.len >= MAX_INOTIFY_WATCHES) return;
        if (dir_path.len == 0 or dir_path.len >= linux.PATH_MAX) return;
        if (self.isPathWatched(dir_path)) return;

        var pz: [linux.PATH_MAX]u8 = undefined;
        @memcpy(pz[0..dir_path.len], dir_path);
        pz[dir_path.len] = 0;

        const wd_rc = linux.inotify_add_watch(self.inotify_fd, @ptrCast(&pz), WATCH_MASK);
        if (linux.errno(wd_rc) != .SUCCESS) return;
        const wd: i32 = @intCast(wd_rc);

        if (self.findWatchIndex(wd) == null) {
            const dup = self.gpa.dupe(u8, dir_path) catch return;
            self.watches.append(self.gpa, .{
                .wd = wd,
                .backend_id = backend_id,
                .dir_path = dup,
            }) catch {
                self.gpa.free(dup);
                return;
            };
        }

        // Recursively descend into existing subdirectories (`O_NOFOLLOW` prevents symlink loops!).
        const fd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        }, 0);
        if (linux.errno(fd_rc) != .SUCCESS) return;
        const dir_fd: linux.fd_t = @intCast(fd_rc);
        defer _ = linux.close(dir_fd);

        var subdirs: std.ArrayList([]u8) = .empty;
        defer {
            for (subdirs.items) |s| self.gpa.free(s);
            subdirs.deinit(self.gpa);
        }

        var buf: [8192]u8 align(@alignOf(linux.dirent64)) = undefined;
        while (true) {
            const nread = linux.getdents64(dir_fd, &buf, buf.len);
            if (linux.errno(nread) != .SUCCESS or nread == 0) break;
            var pos: usize = 0;
            while (pos < nread) {
                const ent: *const linux.dirent64 = @ptrCast(@alignCast(&buf[pos]));
                const name_ptr: [*:0]const u8 = @ptrCast(&ent.name);
                const name = std.mem.span(name_ptr);
                var is_dir = (ent.type == linux.DT.DIR);
                if (ent.type == linux.DT.UNKNOWN and !isInternalName(name)) {
                    var stx: linux.Statx = std.mem.zeroes(linux.Statx);
                    if (linux.errno(linux.statx(dir_fd, name_ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &stx)) == .SUCCESS) {
                        is_dir = (stx.mode & linux.S.IFMT) == linux.S.IFDIR;
                    }
                }
                if (is_dir and !isInternalName(name)) {
                    const child_path = std.fmt.allocPrint(self.gpa, "{s}/{s}", .{ std.mem.trimEnd(u8, dir_path, "/"), name }) catch break;
                    subdirs.append(self.gpa, child_path) catch {
                        self.gpa.free(child_path);
                        break;
                    };
                }
                pos += ent.reclen;
            }
        }

        for (subdirs.items) |sub| {
            if (self.watches.items.len >= MAX_INOTIFY_WATCHES) break;
            self.addWatchRecursive(backend_id, sub, depth + 1);
        }
    }

    fn runLoop(self: *ExternalWatcher) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-watch");

        var last_periodic_ns: u64 = clock.monotonicNs();
        var ev_buf: [8192]u8 align(@alignOf(linux.inotify_event)) = undefined;

        while (!self.stop_flag.load(.acquire)) {
            if (self.inotify_fd >= 0 and self.watches.items.len > 0) {
                var pfds = [_]linux.pollfd{.{
                    .fd = self.inotify_fd,
                    .events = linux.POLL.IN,
                    .revents = 0,
                }};
                const prc = linux.poll(&pfds, 1, 100);
                if (linux.errno(prc) == .SUCCESS and prc > 0 and (pfds[0].revents & linux.POLL.IN) != 0) {
                    var triggered: [16]u32 = undefined;
                    var triggered_len: usize = 0;

                    while (true) {
                        const n = linux.read(self.inotify_fd, &ev_buf, ev_buf.len);
                        const re = linux.errno(n);
                        if (re == .AGAIN or re == .INTR or n == 0) break;
                        if (re != .SUCCESS) break;

                        var pos: usize = 0;
                        while (pos + @sizeOf(linux.inotify_event) <= n) {
                            const ev: *const linux.inotify_event = @ptrCast(@alignCast(&ev_buf[pos]));
                            const step = @sizeOf(linux.inotify_event) + ev.len;
                            if (pos + step > n) break;

                            if ((ev.mask & linux.IN.IGNORED) != 0) {
                                if (self.findWatchIndex(ev.wd)) |wi| {
                                    self.gpa.free(self.watches.items[wi].dir_path);
                                    _ = self.watches.swapRemove(wi);
                                }
                                pos += step;
                                continue;
                            }

                            var skip = false;
                            const wi_opt = self.findWatchIndex(ev.wd);
                            const bid_opt: ?u32 = if (wi_opt) |wi| self.watches.items[wi].backend_id else null;
                            var name_slice: []const u8 = "";
                            if (ev.len > 0) {
                                const name_raw = ev_buf[pos + @sizeOf(linux.inotify_event) .. pos + step];
                                const nul = std.mem.indexOfScalar(u8, name_raw, 0) orelse name_raw.len;
                                name_slice = name_raw[0..nul];
                                if (isInternalName(name_slice)) {
                                    skip = true;
                                } else if (bid_opt) |bid| {
                                    // Dynamically watch newly created subdirectories even when created by dgfs!
                                    if ((ev.mask & linux.IN.ISDIR) != 0 and (ev.mask & (linux.IN.CREATE | linux.IN.MOVED_TO)) != 0) {
                                        if (wi_opt) |wi| {
                                            const sub_path = std.fmt.allocPrint(self.gpa, "{s}/{s}", .{
                                                std.mem.trimEnd(u8, self.watches.items[wi].dir_path, "/"),
                                                name_slice,
                                            }) catch null;
                                            if (sub_path) |sp| {
                                                defer self.gpa.free(sp);
                                                self.addWatchRecursive(bid, sp, 0);
                                            }
                                        }
                                    }
                                    if (self.fs.wasRecentlyMutatedByGfs(bid, name_slice)) skip = true;
                                }
                            }
                            if (!skip) {
                                stats.watch_inotify_events.inc();
                                if (bid_opt) |bid| {
                                    var seen = false;
                                    for (triggered[0..triggered_len]) |t| if (t == bid) {
                                        seen = true;
                                        break;
                                    };
                                    if (!seen and triggered_len < triggered.len) {
                                        triggered[triggered_len] = bid;
                                        triggered_len += 1;
                                    }
                                }
                            }
                            pos += step;
                        }
                    }

                    for (triggered[0..triggered_len]) |bid| {
                        var rec = reconcile_mod.Reconciler.init(self.gpa, self.fs);
                        rec.inval_ctx = self.inval_ctx;
                        rec.inval_fn = self.inval_fn;
                        _ = rec.scanAll(self.io, bid) catch |err| {
                            log.warn("watcher: inotify reconcile backend={d} failed ({s})", .{ bid, @errorName(err) });
                        };
                        stats.watch_sweeps.inc();
                    }
                }
            } else {
                self.io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
            }

            if (self.periodic_interval_ms > 0) {
                const now = clock.monotonicNs();
                if (now -| last_periodic_ns >= self.periodic_interval_ms * std.time.ns_per_ms) {
                    last_periodic_ns = now;
                    var rec = reconcile_mod.Reconciler.init(self.gpa, self.fs);
                    rec.inval_ctx = self.inval_ctx;
                    rec.inval_fn = self.inval_fn;
                    _ = rec.scanAll(self.io, null) catch {};
                    stats.watch_sweeps.inc();
                }
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Live Linux inotify Event-Driven Ingest Test
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const control = @import("../fs/control.zig");
const backend_mod = @import("../backend/backend.zig");
const rbac = @import("../core/rbac.zig");
const keyspace = @import("../meta/keyspace.zig");
const Ed25519 = std.crypto.sign.Ed25519;

test "ExternalWatcher: real Linux inotify detects native external write and ingests into TiKV automatically" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();
    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x75));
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
    var fs = try posix_fs.PosixFs.init(gpa, kv.metaStore(), 1, 0x1071F001, rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    const mb = try backend_mod.mounted.MountedBackend.open(gpa, root_abs);
    try fs.attachBackend(bes.items[0], mb.backend());
    const d = try fs.ensureMountPrefixDir(io, .{ .uid = 0, .gid = 0, .pid = 1 }, keyspace.ROOT_INO, "local", 0o755);

    var watcher = ExternalWatcher.init(gpa, io, fs, null);
    try watcher.start();
    defer watcher.stop();
    try testing.expectEqual(@as(usize, 1), watcher.watches.items.len);

    // Native external process writes directly into `root_abs/born-by-inotify.txt`!
    const native_path = try std.fmt.allocPrint(gpa, "{s}/born-by-inotify.txt", .{root_abs});
    defer gpa.free(native_path);
    var pz: [linux.PATH_MAX]u8 = undefined;
    @memcpy(pz[0..native_path.len], native_path);
    pz[native_path.len] = 0;
    const fd = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(fd));
    const msg = "detected-via-linux-inotify!";
    _ = linux.write(@intCast(fd), msg.ptr, msg.len);
    _ = linux.close(@intCast(fd));

    // Wait boundedly (<= 2s) for gfs-watch inotify callback to ingest it into TiKV!
    var found = false;
    for (0..40) |_| {
        if (fs.lookup(io, d.ino, "born-by-inotify.txt")) |st| {
            var rbuf: [64]u8 = undefined;
            const n = try fs.read(io, st.ino, 0, &rbuf);
            try testing.expectEqualStrings(msg, rbuf[0..n]);
            found = true;
            break;
        } else |_| {
            io.sleep(Io.Duration.fromMilliseconds(50), .awake) catch {};
        }
    }
    try testing.expect(found);

    // Recursive subdirectory watch: create nested dir/file via dgfs, then delete natively ->
    // watcher automatically registers nested watch and prunes vanished file from TiKV!
    const ctx: posix_fs.CallerCtx = .{ .uid = 0, .gid = 0, .pid = 1 };
    const sub = try fs.mkdir(io, ctx, d.ino, "subwatch", 0o755);
    const f_sub = try fs.create(io, ctx, sub.ino, "vanish.bin", 0o100644, 0);
    _ = try fs.write(io, f_sub.ino, 0, "soon-gone", false);
    // Give watcher a moment to pick up the IN_CREATE|IN_ISDIR event on subwatch.
    io.sleep(Io.Duration.fromMilliseconds(150), .awake) catch {};
    try tmp.dir.deleteFile(io, "subwatch/vanish.bin");

    var pruned = false;
    for (0..40) |_| {
        if (fs.lookup(io, sub.ino, "vanish.bin")) |_| {
            io.sleep(Io.Duration.fromMilliseconds(50), .awake) catch {};
        } else |err| {
            if (err == error.FileNotFound) {
                pruned = true;
                break;
            }
        }
    }
    try testing.expect(pruned);
}
