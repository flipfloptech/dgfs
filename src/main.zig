//! dgfs CLI entry point (`dgfs`).
//!
//! Startup runs the ONE knob validation gate (`core/knobs.zig`) before opening
//! any socket, device, or mount (charter §1.6: malformed knobs refuse loudly).
//!
//! Control-plane commands (`init`, `rbac grant/revoke`, `backend add/remove`)
//! enforce cryptographic Ed25519 RBAC signatures (`core/rbac.zig`, decision 0003).

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const build_options = @import("build_options");
const gfs = @import("gfs");
const Ed25519 = std.crypto.sign.Ed25519;

pub const std_options: std.Options = .{
    .log_level = .info,
};

var g_stop_signal: std.atomic.Value(bool) = .init(false);

fn handleSignal(_: linux.SIG) callconv(.c) void {
    g_stop_signal.store(true, .release);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var stderr_buf: [4096]u8 = undefined;
    var stderr_writer = std.Io.File.stderr().writerStreaming(io, &stderr_buf);
    const stderr = &stderr_writer.interface;

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writerStreaming(io, &stdout_buf);
    const stdout = &stdout_writer.interface;

    // Validate all GFS_* env knobs before doing any work.
    if (try gfs.core.knobs.refusalReport(gpa, init.environ_map, stderr)) |report| {
        defer gpa.free(report);
        try stderr.print("Error: {s}\n", .{report});
        try stderr.flush();
        std.process.exit(1);
    }
    try stderr.flush();

    if (args.len < 2) {
        try printUsage(stdout);
        try stdout.flush();
        return;
    }

    const verb = args[1];
    if (std.mem.eql(u8, verb, "--version") or std.mem.eql(u8, verb, "-V") or std.mem.eql(u8, verb, "version")) {
        try stdout.print("dgfs {s} ({s}, {s} profile, zig {s})\n", .{
            build_options.train,
            build_options.git_commit,
            build_options.profile,
            builtin.zig_version_string,
        });
        try stdout.flush();
        return;
    }
    if (std.mem.eql(u8, verb, "--help") or std.mem.eql(u8, verb, "-h") or std.mem.eql(u8, verb, "help")) {
        try printUsage(stdout);
        try stdout.flush();
        return;
    }

    const rest = args[2..];
    const cmd_res = blk: {
        if (std.mem.eql(u8, verb, "keygen")) break :blk cmdKeygen(io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "init")) break :blk cmdInit(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "rbac")) break :blk cmdRbac(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "backend")) break :blk cmdBackend(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "quota")) break :blk cmdQuota(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "fsck")) break :blk cmdFsck(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "status")) break :blk cmdStatus(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "bench")) break :blk cmdBench(gpa, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "clone")) break :blk cmdClone(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "meta")) break :blk cmdMeta(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "search") or std.mem.eql(u8, verb, "find")) break :blk cmdSearch(gpa, io, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "mount")) break :blk cmdMount(gpa, io, init.environ_map, rest, stdout, stderr);
        if (std.mem.eql(u8, verb, "materialize")) break :blk cmdMaterialize(gpa, io, init.environ_map, rest, stdout, stderr);
        try stderr.print("Error: unknown command '{s}'\n\n", .{verb});
        try printUsage(stderr);
        try stderr.flush();
        std.process.exit(2);
    };

    cmd_res catch |err| {
        try stderr.print("Error: {s}\n", .{@errorName(err)});
        try stderr.flush();
        std.process.exit(1);
    };
    try stdout.flush();
    try stderr.flush();
}

// ---------------------------------------------------------------------------
// Key & hex helpers (0600, O_NOFOLLOW, zeroized)
// ---------------------------------------------------------------------------

fn hexEncode(bytes: []const u8, out: []u8) []const u8 {
    const alpha = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = alpha[b >> 4];
        out[i * 2 + 1] = alpha[b & 0x0F];
    }
    return out[0 .. bytes.len * 2];
}

fn hexDecode32(hex: []const u8) ![32]u8 {
    const trimmed = std.mem.trim(u8, hex, " \t\r\n");
    if (trimmed.len != 64) return error.InvalidArgument;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        out[i] = std.fmt.parseInt(u8, trimmed[i * 2 ..][0..2], 16) catch return error.InvalidArgument;
    }
    return out;
}

fn loadKeypair0600(path: []const u8) !Ed25519.KeyPair {
    if (path.len == 0 or path.len >= linux.PATH_MAX) return error.InvalidArgument;
    var pz: [linux.PATH_MAX]u8 = undefined;
    @memcpy(pz[0..path.len], path);
    pz[path.len] = 0;

    const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.FileNotFound;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var stx: linux.Statx = std.mem.zeroes(linux.Statx);
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx)) == .SUCCESS) {
        if ((stx.mode & 0o077) != 0) return error.PermissionDenied;
    }

    var buf: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const nrc = linux.read(fd, &buf, buf.len);
    if (linux.errno(nrc) != .SUCCESS or nrc < 64) return error.MalformedKey;
    const seed = try hexDecode32(buf[0..nrc]);
    return Ed25519.KeyPair.generateDeterministic(seed) catch return error.MalformedKey;
}

fn getFlag(args: []const []const u8, name: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], name)) return args[i + 1];
    }
    return null;
}

fn hasFlag(args: []const []const u8, name: []const u8) bool {
    for (args) |a| if (std.mem.eql(u8, a, name)) return true;
    return false;
}

fn nowNs() i64 {
    return @intCast(gfs.core.clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s));
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

fn cmdKeygen(io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const out_path = getFlag(args, "--out") orelse {
        try stderr.writeAll("Usage: dgfs keygen --out <keyfile>\n");
        return error.InvalidArgument;
    };
    const kp = Ed25519.KeyPair.generate(io);
    const seed = kp.secret_key.seed();
    var seed_hex: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed_hex);
    _ = hexEncode(&seed, &seed_hex);

    var pz: [linux.PATH_MAX]u8 = undefined;
    if (out_path.len >= pz.len) return error.InvalidArgument;
    @memcpy(pz[0..out_path.len], out_path);
    pz[out_path.len] = 0;

    const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) return error.PathAlreadyExists;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    const wrc = linux.write(fd, &seed_hex, seed_hex.len);
    if (linux.errno(wrc) != .SUCCESS) return error.InputOutput;
    const nl = "\n";
    _ = linux.write(fd, nl.ptr, 1);

    var pub_hex: [64]u8 = undefined;
    const pk = kp.public_key.toBytes();
    _ = hexEncode(&pk, &pub_hex);
    try stdout.print("Wrote 0600 Ed25519 private key: {s}\nPublic key: {s}\n", .{ out_path, pub_hex });
}

fn cmdInit(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const pd = getFlag(args, "--pd") orelse {
        try stderr.writeAll("Usage: dgfs init --pd <ip:port> --admin-key <0600-keyfile> [--ns <id>]\n");
        return error.InvalidArgument;
    };
    const key_path = getFlag(args, "--admin-key") orelse return error.InvalidArgument;
    const ns_id: u32 = if (getFlag(args, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else 1;
    const root_kp = try loadKeypair0600(key_path);

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_kp.public_key.toBytes());
    try cp.initCluster(io, root_kp, &.{}, nowNs());

    var pub_hex: [64]u8 = undefined;
    const pk = root_kp.public_key.toBytes();
    _ = hexEncode(&pk, &pub_hex);
    try stdout.print("Initialized dgfs namespace {d} on PD {s}\nCluster root pubkey: {s}\n", .{ ns_id, pd, pub_hex });
}

fn cmdRbac(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0) {
        try stderr.writeAll("Usage: dgfs rbac <grant|revoke|list> ...\n");
        return error.InvalidArgument;
    }
    const sub = args[0];
    const rest = args[1..];
    const pd = getFlag(rest, "--pd") orelse return error.InvalidArgument;
    const ns_id: u32 = if (getFlag(rest, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else 1;

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);

    if (std.mem.eql(u8, sub, "list")) {
        const pk_hex = getFlag(rest, "--cluster-pubkey") orelse return error.InvalidArgument;
        const root_pk = try hexDecode32(pk_hex);
        const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
        var pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
        defer pol.deinit(gpa);
        try stdout.print("RBAC Policy Epoch: {d}  Principals: {d}\n", .{ pol.policy_epoch, pol.principals.len });
        for (pol.principals) |p| {
            try stdout.print("  id={d:<6} name={s:<18} perms=0x{x:<4} revoked={}\n", .{ p.id, p.name, p.perms, p.revoked });
        }
        return;
    }

    const key_path = getFlag(rest, "--admin-key") orelse return error.InvalidArgument;
    const signer_kp = try loadKeypair0600(key_path);
    const signer_id: u64 = if (getFlag(rest, "--signer-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
    const root_pk = if (getFlag(rest, "--cluster-pubkey")) |h| try hexDecode32(h) else signer_kp.public_key.toBytes();
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);

    var cur = try cp.loadVerifiedPolicy(io, 1, nowNs());
    defer cur.deinit(gpa);

    var next_list: std.ArrayList(gfs.core.rbac.Principal) = .empty;
    defer next_list.deinit(gpa);

    if (std.mem.eql(u8, sub, "grant")) {
        const id_s = getFlag(rest, "--id") orelse return error.InvalidArgument;
        const pid = try std.fmt.parseInt(u64, id_s, 10);
        const pname = getFlag(rest, "--name") orelse return error.InvalidArgument;
        const role_s = getFlag(rest, "--role") orelse return error.InvalidArgument;
        const perms = gfs.core.rbac.parseRoleName(role_s) orelse return error.InvalidArgument;
        const pk_hex = getFlag(rest, "--pubkey") orelse return error.InvalidArgument;
        const pk = try hexDecode32(pk_hex);

        var pfx_list: std.ArrayList([]const u8) = .empty;
        defer pfx_list.deinit(gpa);
        if (getFlag(rest, "--prefix")) |ps| {
            var it = std.mem.splitScalar(u8, ps, ',');
            while (it.next()) |item| {
                const t = std.mem.trim(u8, item, " \t");
                if (t.len > 0) try pfx_list.append(gpa, t);
            }
        }
        var be_list: std.ArrayList(u32) = .empty;
        defer be_list.deinit(gpa);
        if (getFlag(rest, "--backend")) |bs| {
            var it = std.mem.splitScalar(u8, bs, ',');
            while (it.next()) |item| {
                const t = std.mem.trim(u8, item, " \t");
                if (t.len > 0) try be_list.append(gpa, try std.fmt.parseInt(u32, t, 10));
            }
        }

        for (cur.principals) |op| {
            if (op.id != pid) try next_list.append(gpa, op.view());
        }
        try next_list.append(gpa, .{
            .id = pid,
            .name = pname,
            .pubkey = pk,
            .perms = perms,
            .allowed_backends = be_list.items,
            .allowed_prefixes = pfx_list.items,
        });
        const ep = try cp.publishPolicy(io, signer_kp, signer_id, next_list.items, nowNs());
        try stdout.print("Granted principal id={d} ({s}) role={s} (policy epoch {d})\n", .{ pid, pname, role_s, ep });
        return;
    }

    if (std.mem.eql(u8, sub, "revoke")) {
        const id_s = getFlag(rest, "--id") orelse return error.InvalidArgument;
        const pid = try std.fmt.parseInt(u64, id_s, 10);
        for (cur.principals) |op| {
            var v = op.view();
            if (v.id == pid) v.revoked = true;
            try next_list.append(gpa, v);
        }
        const ep = try cp.publishPolicy(io, signer_kp, signer_id, next_list.items, nowNs());
        try stdout.print("Revoked principal id={d} (policy epoch {d})\n", .{ pid, ep });
        return;
    }

    return error.InvalidArgument;
}

/// Parse repeatable `--map <id|name>=<local_path>` (and comma-separated lists).
fn parseMapOverrides(gpa: std.mem.Allocator, args: []const []const u8) !std.ArrayList(gfs.backend.identity.LocalMapOverride) {
    var out: std.ArrayList(gfs.backend.identity.LocalMapOverride) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--map")) {
            var it = std.mem.splitScalar(u8, args[i + 1], ',');
            while (it.next()) |part| {
                const trimmed = std.mem.trim(u8, part, " \t");
                if (trimmed.len == 0) continue;
                const ov = gfs.backend.identity.LocalMapOverride.parse(trimmed) orelse return error.InvalidArgument;
                try out.append(gpa, ov);
            }
            i += 1;
        }
    }
    return out;
}

/// Fail-closed multi-client backend attacher shared by `mount`, `backend scan`,
/// `materialize`, and `fsck`:
///   - Enforces principal RBAC backend scope (when `enforce_principal_scope` is true).
///   - For `.mounted` backends, resolves the local mountpoint via explicit `--map`,
///     default `target`, or `/proc/self/mountinfo` auto-discovery AND strictly
///     verifies BOTH `.dgfs-backend-id` UUID AND canonical shared mount source!
fn attachVerifiedBackends(
    gpa: std.mem.Allocator,
    fs: *gfs.fs.PosixFs,
    bes: *std.ArrayList(gfs.backend.OwnedBackendConfig),
    overrides: []const gfs.backend.identity.LocalMapOverride,
    principal_id: u64,
    enforce_principal_scope: bool,
    stderr: ?*std.Io.Writer,
) !void {
    return attachVerifiedBackendsEx(gpa, fs, bes, overrides, principal_id, enforce_principal_scope, false, stderr);
}

fn attachVerifiedBackendsEx(
    gpa: std.mem.Allocator,
    fs: *gfs.fs.PosixFs,
    bes: *std.ArrayList(gfs.backend.OwnedBackendConfig),
    overrides: []const gfs.backend.identity.LocalMapOverride,
    principal_id: u64,
    enforce_principal_scope: bool,
    metadata_only: bool,
    stderr: ?*std.Io.Writer,
) !void {
    var mount_tbl = gfs.backend.identity.readSystemMountTable(gpa) catch gfs.backend.identity.MountTable{};
    defer mount_tbl.deinit(gpa);

    var idx: usize = 0;
    errdefer {
        for (bes.items[idx..]) |b| b.deinit(gpa);
    }
    while (idx < bes.items.len) {
        var cfg = bes.items[idx];
        idx += 1;
        if (enforce_principal_scope) {
            if (fs.policy.findPrincipal(principal_id)) |pr| {
                if (!pr.allowsBackend(cfg.backend_id)) {
                    if (stderr) |w| try w.print("Info: skipping backend id={d} ({s}) — outside principal {d} RBAC scope\n", .{ cfg.backend_id, cfg.name, principal_id });
                    cfg.deinit(gpa);
                    continue;
                }
            }
        }
        const driver: gfs.backend.Backend = switch (cfg.kind) {
            .mounted => blk: {
                const outcome = gfs.backend.identity.resolveMountedBackend(gpa, &mount_tbl, cfg, overrides) catch |err| {
                    cfg.deinit(gpa);
                    return err;
                };
                switch (outcome) {
                    .not_present => {
                        if (stderr) |w| try w.print("Info: skipping mounted backend id={d} ({s}) — no locally mounted volume matched uuid/source on this node\n", .{
                            cfg.backend_id,
                            cfg.name,
                        });
                        cfg.deinit(gpa);
                        continue;
                    },
                    .attached => |res| {
                        defer res.deinit(gpa);
                        const mb = gfs.backend.mounted.MountedBackend.open(gpa, res.local_path) catch |err| {
                            if (stderr) |w| try w.print("Info: skipping mounted backend id={d} ({s}) at '{s}' ({s})\n", .{
                                cfg.backend_id,
                                cfg.name,
                                res.local_path,
                                @errorName(err),
                            });
                            cfg.deinit(gpa);
                            continue;
                        };
                        if (res.method != .default_target) {
                            if (stderr) |w| try w.print("Info: attached backend id={d} ({s}) at '{s}' via {s}\n", .{
                                cfg.backend_id,
                                cfg.name,
                                res.local_path,
                                @tagName(res.method),
                            });
                            // Reflect this node's actual resolved local path in live diagnostics & Web UI!
                            const new_target = gpa.dupe(u8, res.local_path) catch |err| {
                                mb.backend().deinit();
                                cfg.deinit(gpa);
                                return err;
                            };
                            gpa.free(cfg.target);
                            cfg.target = new_target;
                        }
                        break :blk mb.backend();
                    },
                }
            },
            .s3 => blk: {
                const creds = (if (cfg.cred_ref.len > 0)
                    gfs.backend.s3.Credentials.loadFile(gpa, cfg.cred_ref) catch |err| if (metadata_only)
                        gfs.backend.s3.Credentials.fromLiteral(gpa, "", "")
                    else
                        return err
                else
                    gfs.backend.s3.Credentials.fromLiteral(gpa, "rustfsadmin", "rustfsadmin")) catch |err| {
                    cfg.deinit(gpa);
                    return err;
                };
                const s3b = gfs.backend.s3.S3Backend.open(gpa, cfg.target, creds) catch |err| {
                    cfg.deinit(gpa);
                    return err;
                };
                break :blk s3b.backend();
            },
        };
        try fs.attachBackend(cfg, driver);
    }
    if (stderr) |w| try w.flush();
}

fn cmdBackend(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0) {
        try stderr.writeAll("Usage: dgfs backend <add|policy|remove|list|scan> ...\n");
        return error.InvalidArgument;
    }
    const sub = args[0];
    const rest = args[1..];

    if (std.mem.eql(u8, sub, "list") or std.mem.eql(u8, sub, "scan")) {
        const conn = resolveClusterConn(gpa, rest, null) catch {
            try stderr.writeAll("Usage: dgfs backend <list|scan> [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]] [--backend <id>]\n");
            return error.InvalidArgument;
        };
        defer conn.deinit(gpa);
        const root_pk = try hexDecode32(conn.pk_hex);
        const ns_id = conn.ns_id;
        const tikv = try gfs.meta.TiKvStore.init(gpa, io, conn.pd);
        defer tikv.deinit(io);
        const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);

        if (std.mem.eql(u8, sub, "list")) {
            var pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
            defer pol.deinit(gpa);
            var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
            defer {
                for (bes.items) |b| b.deinit(gpa);
                bes.deinit(gpa);
            }
            try stdout.print("Verified Federated Backends ({d}):\n", .{bes.items.len});
            for (bes.items) |b| {
                const uuid_buf = gfs.backend.identity.formatUuid(b.backend_uuid);
                const uuid_short: []const u8 = if (gfs.backend.identity.isZeroUuid(b.backend_uuid)) "unpinned" else uuid_buf[0..8];
                const src_disp: []const u8 = if (b.mount_source.len > 0) b.mount_source else "-";
                try stdout.print("  id={d:<4} kind={s:<8} prefix={s:<14} target={s:<28} uuid={s:<8} source={s:<24} conflict={s:<13} orphan={s}\n", .{
                    b.backend_id,
                    @tagName(b.kind),
                    b.mount_prefix,
                    b.target,
                    uuid_short,
                    src_disp,
                    @tagName(b.conflict_policy),
                    @tagName(b.orphan_policy),
                });
            }
            return;
        }

        const principal_id: u64 = if (getFlag(rest, "--principal-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
        const filter_be: ?u32 = if (getFlag(rest, "--backend")) |s| try std.fmt.parseInt(u32, s, 10) else null;
        var map_overrides = try parseMapOverrides(gpa, rest);
        defer map_overrides.deinit(gpa);

        const pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
        var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
        defer bes.deinit(gpa);

        var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), ns_id, 0xD6F5_5700_0001, principal_id, pol);
        defer fs.deinit();
        try attachVerifiedBackends(gpa, fs, &bes, map_overrides.items, principal_id, false, stderr);

        const rec = gfs.data.Reconciler.init(gpa, fs);
        const rep = try rec.scanAll(io, filter_be);
        try stdout.print("Reconciled ingested={d} updated={d} deleted={d} tombstoned={d} orphans={d} healed={d} conflicts(gfs={d} external={d} quarantined={d})\n", .{
            rep.ingested,
            rep.updated,
            rep.deleted,
            rep.tombstoned,
            rep.orphans_detected,
            rep.healed,
            rep.conflicts_gfs_wins,
            rep.conflicts_external_wins,
            rep.conflicts_quarantined,
        });
        return;
    }

    const disc = discoverMountConfig(gpa, null);
    defer if (disc) |d| d.deinit(gpa);
    const pd = getFlag(rest, "--pd") orelse (if (disc) |d| d.pd else return error.InvalidArgument);
    const ns_id: u32 = if (getFlag(rest, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else (if (disc) |d| d.ns_id else 1);

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);

    const key_path = getFlag(rest, "--admin-key") orelse return error.InvalidArgument;
    const signer_kp = try loadKeypair0600(key_path);
    const signer_id: u64 = if (getFlag(rest, "--signer-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
    const root_pk = if (getFlag(rest, "--cluster-pubkey")) |h| try hexDecode32(h) else signer_kp.public_key.toBytes();
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);

    if (std.mem.eql(u8, sub, "add")) {
        const id = try std.fmt.parseInt(u32, getFlag(rest, "--id") orelse return error.InvalidArgument, 10);
        const name = getFlag(rest, "--name") orelse return error.InvalidArgument;
        const kind = gfs.backend.BackendKind.parseName(getFlag(rest, "--kind") orelse return error.InvalidArgument) orelse return error.InvalidArgument;
        const prefix = getFlag(rest, "--prefix") orelse return error.InvalidArgument;
        const target = getFlag(rest, "--target") orelse return error.InvalidArgument;
        const cred_ref = getFlag(rest, "--cred") orelse "";
        const conflict = if (getFlag(rest, "--conflict")) |c| (gfs.backend.ConflictPolicy.parseName(c) orelse return error.InvalidArgument) else .gfs_wins;
        const orphan_pol = if (getFlag(rest, "--orphan-policy")) |op| (gfs.backend.OrphanPolicy.parseName(op) orelse return error.InvalidArgument) else .prune;
        const req_uuid: ?[16]u8 = if (getFlag(rest, "--uuid")) |u_str|
            (gfs.backend.identity.parseUuid(u_str) orelse return error.InvalidArgument)
        else
            null;

        // Authorize signer BEFORE stamping any filesystem root so unauthorized callers cannot mutate disk!
        {
            var pre_pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
            defer pre_pol.deinit(gpa);
            try pre_pol.authorize(signer_id, gfs.core.rbac.PERM_BACKEND_ADMIN, nowNs());
        }

        var backend_uuid: [16]u8 = req_uuid orelse @splat(0);
        var detected_source: ?[]u8 = null;
        defer if (detected_source) |s| gpa.free(s);

        if (kind == .mounted) {
            backend_uuid = try gfs.backend.identity.ensureStampAtPath(io, target, req_uuid);
            var mtbl = gfs.backend.identity.readSystemMountTable(gpa) catch gfs.backend.identity.MountTable{};
            defer mtbl.deinit(gpa);
            detected_source = try gfs.backend.identity.detectCanonicalNetworkSource(gpa, &mtbl, target);
        }

        try cp.addBackend(io, signer_kp, signer_id, .{
            .backend_id = id,
            .kind = kind,
            .conflict_policy = conflict,
            .orphan_policy = orphan_pol,
            .backend_uuid = backend_uuid,
            .name = name,
            .mount_prefix = prefix,
            .target = target,
            .cred_ref = cred_ref,
            .mount_source = detected_source orelse "",
        }, nowNs());
        if (!gfs.backend.identity.isZeroUuid(backend_uuid)) {
            const ustr = gfs.backend.identity.formatUuid(backend_uuid);
            try stdout.print("Registered signed backend id={d} ({s}) kind={s} prefix={s} -> {s} uuid={s} source={s} conflict={s} orphan={s}\n", .{
                id,
                name,
                @tagName(kind),
                prefix,
                target,
                &ustr,
                detected_source orelse "local",
                @tagName(conflict),
                @tagName(orphan_pol),
            });
        } else {
            try stdout.print("Registered signed backend id={d} ({s}) kind={s} prefix={s} -> {s} conflict={s} orphan={s}\n", .{
                id,
                name,
                @tagName(kind),
                prefix,
                target,
                @tagName(conflict),
                @tagName(orphan_pol),
            });
        }
        return;
    }

    if (std.mem.eql(u8, sub, "policy")) {
        const id = try std.fmt.parseInt(u32, getFlag(rest, "--id") orelse {
            try stderr.writeAll("Usage: dgfs backend policy --pd <ip:port> --admin-key <keyfile> [--ns <id>] --id <id> [--orphan-policy prune|tombstone|keep] [--conflict gfs-wins|external-wins|quarantine]\n");
            return error.InvalidArgument;
        }, 10);
        const new_orphan: ?gfs.backend.OrphanPolicy = if (getFlag(rest, "--orphan-policy")) |op|
            (gfs.backend.OrphanPolicy.parseName(op) orelse return error.InvalidArgument)
        else
            null;
        const new_conflict: ?gfs.backend.ConflictPolicy = if (getFlag(rest, "--conflict")) |c|
            (gfs.backend.ConflictPolicy.parseName(c) orelse return error.InvalidArgument)
        else
            null;
        if (new_orphan == null and new_conflict == null) {
            try stderr.writeAll("Error: specify at least one of --orphan-policy or --conflict\n");
            return error.InvalidArgument;
        }

        var pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
        defer pol.deinit(gpa);
        var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
        defer {
            for (bes.items) |b| b.deinit(gpa);
            bes.deinit(gpa);
        }
        var found: ?*gfs.backend.OwnedBackendConfig = null;
        for (bes.items) |*b| {
            if (b.backend_id == id) {
                found = b;
                break;
            }
        }
        const target_be = found orelse return error.FileNotFound;
        if (new_orphan) |op| target_be.orphan_policy = op;
        if (new_conflict) |cp_val| target_be.conflict_policy = cp_val;

        try cp.addBackend(io, signer_kp, signer_id, target_be.view(), nowNs());
        try stdout.print("Updated signed policy for backend id={d} ({s}): conflict={s} orphan={s}\n", .{
            target_be.backend_id,
            target_be.name,
            @tagName(target_be.conflict_policy),
            @tagName(target_be.orphan_policy),
        });
        return;
    }

    if (std.mem.eql(u8, sub, "remove")) {
        const id = try std.fmt.parseInt(u32, getFlag(rest, "--id") orelse return error.InvalidArgument, 10);
        try cp.removeBackend(io, signer_kp, signer_id, id, nowNs());
        try stdout.print("Removed backend id={d}\n", .{id});
        return;
    }

    return error.InvalidArgument;
}

fn localWalReadBridge(ctx: *anyopaque, wal_data_offset: u64, dst: []u8) gfs.core.errors.Error!usize {
    const wal: *gfs.data.LocalWal = @ptrCast(@alignCast(ctx));
    return wal.readPayload(wal_data_offset, dst);
}

fn peerWalReadBridge(ctx: *anyopaque, io: std.Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) gfs.core.errors.Error!usize {
    const c: *gfs.coherence.CoherenceNode = @ptrCast(@alignCast(ctx));
    return c.readPeerWal(io, wal_node_id, wal_data_offset, dst);
}

fn fsFindBackendBridge(ctx: *anyopaque, backend_id: u32) ?gfs.backend.Backend {
    const fs: *gfs.fs.PosixFs = @ptrCast(@alignCast(ctx));
    return fs.findBackendDriver(backend_id);
}

fn fsRouteLogicalBridge(ctx: *anyopaque, full_path: []const u8) ?gfs.data.materializer.RouteTarget {
    const fs: *gfs.fs.PosixFs = @ptrCast(@alignCast(ctx));
    const r = fs.routeLogicalPath(full_path) orelse return null;
    return .{ .backend_id = r.backend_id, .rel_path = r.rel_path };
}

fn fsReadWalBridge(ctx: *anyopaque, io: std.Io, wal_node_id: u64, wal_data_offset: u64, dst: []u8) gfs.core.errors.Error!usize {
    const fs: *gfs.fs.PosixFs = @ptrCast(@alignCast(ctx));
    return fs.readWalExtent(io, wal_node_id, wal_data_offset, dst);
}

fn fsOnMaterializedBridge(ctx: *anyopaque, io: std.Io, ino: u64) void {
    const fs: *gfs.fs.PosixFs = @ptrCast(@alignCast(ctx));
    fs.invalidateOpenFile(io, ino);
}

fn fsIsActivelyOpenBridge(ctx: *anyopaque, io: std.Io, ino: u64) bool {
    const fs: *gfs.fs.PosixFs = @ptrCast(@alignCast(ctx));
    return fs.isActivelyOpenForWrite(io, ino);
}

const WatcherInvalCtx = struct {
    coherence: *gfs.coherence.CoherenceNode,
    io: std.Io,
};

fn watcherInvalBridge(ctx: *anyopaque, ino: u64) void {
    const wc: *WatcherInvalCtx = @ptrCast(@alignCast(ctx));
    wc.coherence.acquireToken(wc.io, ino, .mx, .whole_file) catch {};
    wc.coherence.acquireToken(wc.io, ino, .dw, .whole_file) catch {};
    wc.coherence.invalidateLocal(ino);
}

fn raiseSoftNofileLimit() void {
    var rl: linux.rlimit = .{ .cur = 0, .max = 0 };
    if (linux.errno(linux.prlimit(0, .NOFILE, null, &rl)) != .SUCCESS) return;
    const target: u64 = @min(rl.max, 65536);
    if (target > rl.cur) {
        var next = rl;
        next.cur = target;
        _ = linux.prlimit(0, .NOFILE, &next, null);
    }
}

fn cmdMount(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    raiseSoftNofileLimit();
    _ = gfs.core.harden.setIoFlusher();
    const pd = getFlag(args, "--pd") orelse {
        try stderr.writeAll("Usage: dgfs mount --pd <ip:port> --cluster-pubkey <hex> [--principal-id <id>] [--peer-listen <ip:port> --member-key <0600-keyfile>] [--wal-dir <dir>] [--ro] <mountpoint>\n");
        return error.InvalidArgument;
    };
    const pk_hex = getFlag(args, "--cluster-pubkey") orelse return error.InvalidArgument;
    const root_pk = try hexDecode32(pk_hex);
    const ns_id: u32 = if (getFlag(args, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else 1;
    const principal_id: u64 = if (getFlag(args, "--principal-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
    const peer_listen = getFlag(args, "--peer-listen");
    const peer_advertise = getFlag(args, "--peer-advertise");
    const member_id: u64 = if (getFlag(args, "--member-id")) |s| try std.fmt.parseInt(u64, s, 10) else principal_id;
    const member_key_path = getFlag(args, "--member-key");
    const wal_dir = getFlag(args, "--wal-dir") orelse gfs.core.knobs.parseStr(env.get("GFS_WAL_DIR"));
    const fsname = getFlag(args, "--fsname") orelse "dgfs";
    var read_only = hasFlag(args, "--ro");
    var no_dev = hasFlag(args, "--nodev");
    var no_suid = hasFlag(args, "--nosuid");
    var atime_mode: gfs.fs.posix.AtimeMode = .relatime;
    var no_dir_atime = hasFlag(args, "--nodiratime");
    if (getFlag(args, "--atime")) |am| {
        if (std.mem.eql(u8, am, "noatime")) {
            atime_mode = .noatime;
        } else if (std.mem.eql(u8, am, "strictatime")) {
            atime_mode = .strictatime;
        } else if (std.mem.eql(u8, am, "relatime")) {
            atime_mode = .relatime;
        } else return error.InvalidArgument;
    }

    // Harden daemon process against core-dump / ptrace key leaks (charter §9).
    _ = gfs.core.harden.hardenDaemonProcess();

    // Parse opt-in Web UI mount options (`--webui` / `-o webui,...` / `GFS_WEBUI=1`; zero-cost when off!).
    var webui_enabled = hasFlag(args, "--webui") or gfs.core.knobs.boolKnob("GFS_WEBUI", env);
    var webui_bind: []const u8 = getFlag(args, "--webui-bind") orelse (gfs.core.knobs.parseStr(env.get("GFS_WEBUI_BIND")) orelse "127.0.0.1:9443");
    var webui_ro = hasFlag(args, "--webui-ro") or gfs.core.knobs.boolKnob("GFS_WEBUI_RO", env) or read_only;
    var webui_insecure_nonloopback = hasFlag(args, "--webui-insecure-nonloopback") or gfs.core.knobs.boolKnob("GFS_WEBUI_INSECURE_NONLOOPBACK", env);
    var webui_tls_mode: gfs.webui.server.TlsMode = if (getFlag(args, "--webui-tls") orelse gfs.core.knobs.parseStr(env.get("GFS_WEBUI_TLS"))) |tm|
        (gfs.webui.server.TlsMode.parse(tm) orelse return error.InvalidArgument)
    else
        .off;
    var webui_tls_cert: []const u8 = getFlag(args, "--webui-tls-cert") orelse (gfs.core.knobs.parseStr(env.get("GFS_WEBUI_TLS_CERT")) orelse "");
    var webui_tls_key: []const u8 = getFlag(args, "--webui-tls-key") orelse (gfs.core.knobs.parseStr(env.get("GFS_WEBUI_TLS_KEY")) orelse "");
    var webui_token_file: ?[]const u8 = getFlag(args, "--webui-token-file");
    var webui_uid: u32 = if (getFlag(args, "--webui-uid")) |s| try std.fmt.parseInt(u32, s, 10) else 1000;
    var webui_gid: u32 = if (getFlag(args, "--webui-gid")) |s| try std.fmt.parseInt(u32, s, 10) else 1000;
    if (getFlag(args, "-o")) |opts| {
        var oit = std.mem.splitScalar(u8, opts, ',');
        while (oit.next()) |opt| {
            if (std.mem.eql(u8, opt, "webui")) {
                webui_enabled = true;
            } else if (std.mem.eql(u8, opt, "webui_ro")) {
                webui_ro = true;
            } else if (std.mem.eql(u8, opt, "webui_insecure_nonloopback")) {
                webui_insecure_nonloopback = true;
            } else if (std.mem.startsWith(u8, opt, "webui_bind=")) {
                webui_enabled = true;
                webui_bind = opt["webui_bind=".len..];
            } else if (std.mem.startsWith(u8, opt, "webui_tls=")) {
                webui_enabled = true;
                webui_tls_mode = gfs.webui.server.TlsMode.parse(opt["webui_tls=".len..]) orelse return error.InvalidArgument;
            } else if (std.mem.startsWith(u8, opt, "webui_tls_cert=")) {
                webui_enabled = true;
                webui_tls_cert = opt["webui_tls_cert=".len..];
            } else if (std.mem.startsWith(u8, opt, "webui_tls_key=")) {
                webui_enabled = true;
                webui_tls_key = opt["webui_tls_key=".len..];
            } else if (std.mem.startsWith(u8, opt, "webui_token_file=")) {
                webui_token_file = opt["webui_token_file=".len..];
            } else if (std.mem.startsWith(u8, opt, "webui_uid=")) {
                webui_uid = try std.fmt.parseInt(u32, opt["webui_uid=".len..], 10);
            } else if (std.mem.startsWith(u8, opt, "webui_gid=")) {
                webui_gid = try std.fmt.parseInt(u32, opt["webui_gid=".len..], 10);
            } else if (std.mem.eql(u8, opt, "ro")) {
                read_only = true;
                webui_ro = true;
            } else if (std.mem.eql(u8, opt, "noatime")) {
                atime_mode = .noatime;
            } else if (std.mem.eql(u8, opt, "strictatime")) {
                atime_mode = .strictatime;
            } else if (std.mem.eql(u8, opt, "relatime")) {
                atime_mode = .relatime;
            } else if (std.mem.eql(u8, opt, "nodiratime")) {
                no_dir_atime = true;
            } else if (std.mem.eql(u8, opt, "nodev")) {
                no_dev = true;
            } else if (std.mem.eql(u8, opt, "nosuid")) {
                no_suid = true;
            }
        }
    }

    const mountpoint = args[args.len - 1];
    if (std.mem.startsWith(u8, mountpoint, "--")) return error.InvalidArgument;

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);

    const policy = try cp.loadVerifiedPolicy(io, 1, nowNs());
    const need_perm = if (read_only) gfs.core.rbac.PERM_MOUNT_RO else gfs.core.rbac.PERM_MOUNT_RW;
    try policy.authorize(principal_id, need_perm, nowNs());

    var bes = try cp.loadVerifiedBackends(io, &policy, nowNs());
    defer bes.deinit(gpa);

    var coherence_node: ?*gfs.coherence.CoherenceNode = null;
    defer if (coherence_node) |c| c.deinit();
    if (peer_listen) |listen| {
        const key_path = member_key_path orelse {
            try stderr.writeAll("Error: --peer-listen requires --member-key <0600-keyfile> for mutual Ed25519 peer authentication\n");
            return error.AuthRequired;
        };
        const member_kp = try loadKeypair0600(key_path);
        const peer_pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
        coherence_node = try gfs.coherence.CoherenceNode.init(gpa, io, tikv.metaStore(), peer_pol, .{
            .member_id = member_id,
            .principal_id = principal_id,
            .identity_kp = member_kp,
            .listen_addr = listen,
            .advertise_addr = peer_advertise,
            .ns_id = ns_id,
        });
    }

    var local_wal: ?*gfs.data.LocalWal = null;
    defer if (local_wal) |w| w.close();
    if (wal_dir) |wdir| {
        const w = try gfs.data.LocalWal.open(gpa, wdir, member_id);
        var replayed = try w.replay(io, gpa);
        replayed.deinit(gpa);
        local_wal = w;
    }

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), ns_id, 0xD6F5_5700_0001, principal_id, policy);
    defer fs.deinit();
    fs.atime_mode = atime_mode;
    fs.no_dir_atime = no_dir_atime;
    fs.read_only = read_only;
    if (local_wal) |w| {
        fs.attachWal(w);
        if (coherence_node) |c| c.setWalReadCallback(w, localWalReadBridge);
    }
    if (coherence_node) |c| {
        fs.attachRemoteWal(c, peerWalReadBridge);
    }
    defer if (coherence_node) |c| c.clearWalReadCallback();

    var map_overrides = try parseMapOverrides(gpa, args);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackends(gpa, fs, &bes, map_overrides.items, principal_id, true, stderr);
    if (!read_only) {
        gfs.data.Reconciler.init(gpa, fs).ensureMountPrefixes(io) catch {};
    }

    // Install SIGINT/SIGTERM handlers for clean unmount.
    const sa: linux.Sigaction = .{
        .handler = .{ .handler = handleSignal },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(.INT, &sa, null);
    _ = linux.sigaction(.TERM, &sa, null);

    // Start background S3 UploadPartCopy materializer when WAL is enabled!
    var mat = gfs.data.Materializer.init(gpa, tikv.metaStore(), ns_id, .{
        .ctx = fs,
        .findBackend = fsFindBackendBridge,
        .routeLogicalPath = fsRouteLogicalBridge,
        .readWal = fsReadWalBridge,
    }, env);
    mat.on_materialized_ctx = fs;
    mat.on_materialized_fn = fsOnMaterializedBridge;
    mat.skip_active_ctx = fs;
    mat.skip_active_fn = fsIsActivelyOpenBridge;
    if (local_wal != null) try mat.startBackground(io);
    defer mat.stopBackground();

    // Start real-time Linux inotify external drift watcher (plus optional periodic sweep via GFS_WATCH_INTERVAL_MS).
    var watcher_inval: WatcherInvalCtx = undefined;
    var ext_watcher = gfs.data.ExternalWatcher.init(gpa, io, fs, env);
    if (coherence_node) |c| {
        watcher_inval = .{ .coherence = c, .io = io };
        ext_watcher.inval_ctx = &watcher_inval;
        ext_watcher.inval_fn = watcherInvalBridge;
    }
    try ext_watcher.start();
    defer ext_watcher.stop();

    const peer_str: []const u8 = if (coherence_node) |c| c.advertise_addr else "standalone";
    const config_json = try std.fmt.allocPrint(
        gpa,
        "{{\"pd\":\"{s}\",\"ns\":{d},\"cluster_pubkey\":\"{s}\",\"principal_id\":{d},\"mountpoint\":\"{s}\",\"peer_addr\":\"{s}\"}}\n",
        .{ pd, ns_id, pk_hex, principal_id, mountpoint, peer_str },
    );
    defer gpa.free(config_json);

    const session = try gfs.fuse.FuseSession.mount(gpa, io, fs, .{
        .mountpoint = mountpoint,
        .fsname = fsname,
        .read_only = read_only,
        .no_dev = no_dev,
        .no_suid = no_suid,
        .atime_mode = atime_mode,
        .no_dir_atime = no_dir_atime,
        .coherence = coherence_node,
        .config_json = config_json,
    });
    defer session.unmount();

    // Opt-in Embedded Web UI & Global POSIX File Manager (zero sockets/threads/RAM when disabled!).
    var webui_auth: ?*gfs.webui.AuthManager = null;
    defer if (webui_auth) |a| a.deinit();
    var webui_srv: ?*gfs.webui.WebServer = null;
    defer if (webui_srv) |s| s.deinit();
    if (webui_enabled) {
        const am = if (webui_token_file) |tf|
            try gfs.webui.AuthManager.loadTokenFile(gpa, tf, webui_ro, webui_uid, webui_gid)
        else
            try gfs.webui.AuthManager.initBootstrap(gpa, io, webui_ro, webui_uid, webui_gid, true);
        webui_auth = am;
        const srv = try gfs.webui.WebServer.start(gpa, io, fs, am, &mat, .{
            .bind_addr = webui_bind,
            .read_only = webui_ro,
            .insecure_nonloopback = webui_insecure_nonloopback,
            .tls_mode = webui_tls_mode,
            .tls_cert_path = webui_tls_cert,
            .tls_key_path = webui_tls_key,
            .mountpoint = mountpoint,
            .wal_dir = wal_dir orelse "",
            .peer_addr = if (coherence_node) |c| c.advertise_addr else "standalone",
            .version = build_options.train,
            .profile = build_options.profile,
            .member_id = member_id,
            .principal_id = principal_id,
            .coherence = coherence_node,
        });
        webui_srv = srv;
        const scheme: []const u8 = if (srv.isTls()) "https" else "http";
        if (webui_token_file == null) {
            try stdout.print("dgfs Web UI ready at {s}://{s} (bootstrap token: {s})\n", .{ scheme, srv.listen_addr_str, am.primaryBootstrapToken() });
        } else {
            try stdout.print("dgfs Web UI ready at {s}://{s} (auth: {s})\n", .{ scheme, srv.listen_addr_str, webui_token_file.? });
        }
    }

    try stdout.print("dgfs mounted at {s} (principal={d}, backends={d}, ro={}, peer={s}, wal={s}, webui={s})\n", .{
        mountpoint,
        principal_id,
        fs.backends.items.len,
        read_only,
        if (coherence_node) |c| c.advertise_addr else "standalone",
        wal_dir orelse "off",
        if (webui_srv) |s| s.listen_addr_str else "off",
    });
    try stdout.flush();
    try stderr.flush();

    while (!g_stop_signal.load(.acquire) and !session.isStopped()) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
}

fn cmdMaterialize(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const pd = getFlag(args, "--pd") orelse {
        try stderr.writeAll("Usage: dgfs materialize --pd <ip:port> --cluster-pubkey <hex> [--principal-id <id>] [--wal-dir <dir>] [--member-id <id>]\n");
        return error.InvalidArgument;
    };
    const pk_hex = getFlag(args, "--cluster-pubkey") orelse return error.InvalidArgument;
    const root_pk = try hexDecode32(pk_hex);
    const ns_id: u32 = if (getFlag(args, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else 1;
    const principal_id: u64 = if (getFlag(args, "--principal-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
    const member_id: u64 = if (getFlag(args, "--member-id")) |s| try std.fmt.parseInt(u64, s, 10) else principal_id;
    const wal_dir = getFlag(args, "--wal-dir") orelse gfs.core.knobs.parseStr(env.get("GFS_WAL_DIR"));

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
    const policy = try cp.loadVerifiedPolicy(io, 1, nowNs());
    try policy.authorize(principal_id, gfs.core.rbac.PERM_MOUNT_RW, nowNs());

    var bes = try cp.loadVerifiedBackends(io, &policy, nowNs());
    defer bes.deinit(gpa);

    var local_wal: ?*gfs.data.LocalWal = null;
    defer if (local_wal) |w| w.close();
    if (wal_dir) |wdir| {
        local_wal = try gfs.data.LocalWal.open(gpa, wdir, member_id);
    }

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), ns_id, 0xD6F5_5700_0001, principal_id, policy);
    defer fs.deinit();
    if (local_wal) |w| fs.attachWal(w);

    var map_overrides = try parseMapOverrides(gpa, args);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackends(gpa, fs, &bes, map_overrides.items, principal_id, true, stderr);

    var mat = gfs.data.Materializer.init(gpa, tikv.metaStore(), ns_id, .{
        .ctx = fs,
        .findBackend = fsFindBackendBridge,
        .routeLogicalPath = fsRouteLogicalBridge,
        .readWal = fsReadWalBridge,
    }, env);
    const rep = try mat.materializeAll(io);
    try stdout.print("Materialized inodes={d} cross_moves={d} part_copy={d} ({d} B) part_upload={d} ({d} B)\n", .{
        rep.inodes_materialized,
        rep.cross_backend_moves,
        rep.part_copy_parts,
        rep.part_copy_bytes,
        rep.part_upload_parts,
        rep.part_upload_bytes,
    });
}

fn cmdQuota(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0) {
        try stderr.writeAll("Usage: dgfs quota <set|list|recount> --pd <ip:port> ...\n");
        return error.InvalidArgument;
    }
    const sub = args[0];
    const rest = args[1..];
    const pd = getFlag(rest, "--pd") orelse return error.InvalidArgument;
    const ns_id: u32 = if (getFlag(rest, "--ns")) |s| try std.fmt.parseInt(u32, s, 10) else 1;

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const qm = gfs.fs.QuotaManager.init(gpa, tikv.metaStore(), ns_id);

    if (std.mem.eql(u8, sub, "list")) {
        var list = try qm.listQuotas(io, gpa);
        defer list.deinit(gpa);
        try stdout.print("Distributed Quotas ({d}):\n", .{list.items.len});
        for (list.items) |q| {
            try stdout.print("  type={s:<8} id={d:<6} bytes={d}/{d} inodes={d}/{d}\n", .{
                @tagName(q.quota_type),
                q.id,
                q.bytes_used,
                q.bytes_hard,
                q.inodes_used,
                q.inodes_hard,
            });
        }
        return;
    }

    if (std.mem.eql(u8, sub, "recount")) {
        const updated = try qm.recount(io);
        try stdout.print("Quota recount complete (reconciled={d})\n", .{updated});
        return;
    }

    if (std.mem.eql(u8, sub, "set")) {
        const key_path = getFlag(rest, "--admin-key") orelse return error.InvalidArgument;
        const signer_kp = try loadKeypair0600(key_path);
        const signer_id: u64 = if (getFlag(rest, "--signer-id")) |s| try std.fmt.parseInt(u64, s, 10) else gfs.core.rbac.ROOT_ADMIN_ID;
        const root_pk = if (getFlag(rest, "--cluster-pubkey")) |h| try hexDecode32(h) else signer_kp.public_key.toBytes();

        const qt = gfs.fs.quota.QuotaType.parseName(getFlag(rest, "--type") orelse return error.InvalidArgument) orelse return error.InvalidArgument;
        const id = try std.fmt.parseInt(u32, getFlag(rest, "--id") orelse return error.InvalidArgument, 10);
        const bytes_hard: u64 = if (getFlag(rest, "--bytes-hard")) |s| try std.fmt.parseInt(u64, s, 10) else 0;
        const bytes_soft: u64 = if (getFlag(rest, "--bytes-soft")) |s| try std.fmt.parseInt(u64, s, 10) else 0;
        const inodes_hard: u64 = if (getFlag(rest, "--inodes-hard")) |s| try std.fmt.parseInt(u64, s, 10) else 0;
        const inodes_soft: u64 = if (getFlag(rest, "--inodes-soft")) |s| try std.fmt.parseInt(u64, s, 10) else 0;

        const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
        var pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
        defer pol.deinit(gpa);

        const rec = try qm.setLimit(io, &pol, signer_kp, signer_id, qt, id, bytes_hard, bytes_soft, inodes_hard, inodes_soft, nowNs());
        try stdout.print("Set {s} quota id={d} bytes_hard={d} inodes_hard={d} (used={d} B, {d} inodes)\n", .{
            @tagName(rec.quota_type),
            rec.id,
            rec.bytes_hard,
            rec.inodes_hard,
            rec.bytes_used,
            rec.inodes_used,
        });
        return;
    }

    return error.InvalidArgument;
}

const DiscoveredConn = struct {
    pd: []u8,
    pk_hex: []u8,
    ns_id: u32,
    principal_id: u64,
    mount_root: ?[]u8 = null,

    fn deinit(self: DiscoveredConn, gpa: std.mem.Allocator) void {
        gpa.free(self.pd);
        gpa.free(self.pk_hex);
        if (self.mount_root) |m| gpa.free(m);
    }
};

fn getCwdAlloc(gpa: std.mem.Allocator) ![]u8 {
    var buf: [linux.PATH_MAX]u8 = undefined;
    const rc = linux.getcwd(&buf, buf.len);
    if (linux.errno(rc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(rc));
    const s = std.mem.sliceTo(&buf, 0);
    return gpa.dupe(u8, s);
}

fn normalizeAbsPath(gpa: std.mem.Allocator, input: []const u8) ![]u8 {
    const joined = if (input.len > 0 and input[0] == '/')
        try gpa.dupe(u8, input)
    else blk: {
        const cwd = try getCwdAlloc(gpa);
        defer gpa.free(cwd);
        if (input.len == 0 or std.mem.eql(u8, input, ".")) break :blk try gpa.dupe(u8, cwd);
        break :blk try std.fmt.allocPrint(gpa, "{s}/{s}", .{ std.mem.trimEnd(u8, cwd, "/"), input });
    };
    defer gpa.free(joined);

    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(gpa);
    var it = std.mem.splitScalar(u8, joined, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            _ = parts.pop();
            continue;
        }
        try parts.append(gpa, seg);
    }
    if (parts.items.len == 0) return gpa.dupe(u8, "/");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (parts.items) |p| {
        try out.append(gpa, '/');
        try out.appendSlice(gpa, p);
    }
    return out.toOwnedSlice(gpa);
}

fn readSmallFileAlloc(gpa: std.mem.Allocator, path: []const u8) ?[]u8 {
    if (path.len == 0 or path.len >= linux.PATH_MAX) return null;
    var pz: [linux.PATH_MAX]u8 = undefined;
    @memcpy(pz[0..path.len], path);
    pz[path.len] = 0;
    const fd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);

    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const rc = linux.read(fd, buf[total..].ptr, buf.len - total);
        if (linux.errno(rc) != .SUCCESS) return null;
        if (rc == 0) break;
        total += rc;
    }
    if (total == 0) return null;
    return gpa.dupe(u8, buf[0..total]) catch null;
}

/// Walk up parent directories from `hint_path` (or cwd) looking for a mounted
/// dgfs root containing virtual `.config` (`<mountpoint>/.config`).
fn discoverMountConfig(gpa: std.mem.Allocator, hint_path: ?[]const u8) ?DiscoveredConn {
    const start_abs = normalizeAbsPath(gpa, hint_path orelse ".") catch return null;
    defer gpa.free(start_abs);

    const CfgJson = struct {
        pd: []const u8,
        ns: u32 = 1,
        cluster_pubkey: []const u8,
        principal_id: u64 = gfs.core.rbac.ROOT_ADMIN_ID,
        mountpoint: ?[]const u8 = null,
    };

    var cur: []const u8 = start_abs;
    while (true) {
        const probe = if (std.mem.eql(u8, cur, "/"))
            gpa.dupe(u8, "/.config") catch return null
        else
            std.fmt.allocPrint(gpa, "{s}/.config", .{cur}) catch return null;
        defer gpa.free(probe);

        if (readSmallFileAlloc(gpa, probe)) |raw| {
            defer gpa.free(raw);
            if (std.json.parseFromSlice(CfgJson, gpa, raw, .{ .ignore_unknown_fields = true })) |parsed| {
                defer parsed.deinit();
                const pd_d = gpa.dupe(u8, parsed.value.pd) catch return null;
                errdefer gpa.free(pd_d);
                const pk_d = gpa.dupe(u8, parsed.value.cluster_pubkey) catch return null;
                errdefer gpa.free(pk_d);
                const mnt_d = gpa.dupe(u8, cur) catch return null;
                return .{
                    .pd = pd_d,
                    .pk_hex = pk_d,
                    .ns_id = parsed.value.ns,
                    .principal_id = parsed.value.principal_id,
                    .mount_root = mnt_d,
                };
            } else |_| {}
        }

        if (std.mem.eql(u8, cur, "/")) break;
        const slash = std.mem.lastIndexOfScalar(u8, cur, '/') orelse break;
        cur = if (slash == 0) "/" else cur[0..slash];
    }
    return null;
}

/// Resolve cluster connection parameters: explicit CLI flags override `.config`
/// auto-discovered from `hint_path` (or cwd).
fn resolveClusterConn(gpa: std.mem.Allocator, args: []const []const u8, hint_path: ?[]const u8) !DiscoveredConn {
    const disc = discoverMountConfig(gpa, hint_path);
    errdefer if (disc) |d| d.deinit(gpa);

    const pd_flag = getFlag(args, "--pd");
    const pk_flag = getFlag(args, "--cluster-pubkey");
    const ns_flag = getFlag(args, "--ns");
    const pr_flag = getFlag(args, "--principal-id");

    const pd_src = pd_flag orelse (if (disc) |d| d.pd else return error.InvalidArgument);
    const pk_src = pk_flag orelse (if (disc) |d| d.pk_hex else return error.InvalidArgument);
    const ns_id: u32 = if (ns_flag) |s| try std.fmt.parseInt(u32, s, 10) else (if (disc) |d| d.ns_id else 1);
    const principal_id: u64 = if (pr_flag) |s| try std.fmt.parseInt(u64, s, 10) else (if (disc) |d| d.principal_id else gfs.core.rbac.ROOT_ADMIN_ID);

    const pd_out = try gpa.dupe(u8, pd_src);
    errdefer gpa.free(pd_out);
    const pk_out = try gpa.dupe(u8, pk_src);
    errdefer gpa.free(pk_out);
    const mnt_out: ?[]u8 = if (disc) |d| (if (d.mount_root) |m| try gpa.dupe(u8, m) else null) else null;

    if (disc) |d| d.deinit(gpa);
    return .{
        .pd = pd_out,
        .pk_hex = pk_out,
        .ns_id = ns_id,
        .principal_id = principal_id,
        .mount_root = mnt_out,
    };
}

/// Convert a user-supplied filesystem path (relative or mounted absolute path)
/// to a dgfs global logical path (e.g. `/mnt/dgfs/local/a.txt` -> `/local/a.txt`).
fn toLogicalPath(gpa: std.mem.Allocator, mount_root: ?[]const u8, input: []const u8) ![]u8 {
    if (mount_root) |root| {
        const abs = try normalizeAbsPath(gpa, input);
        defer gpa.free(abs);
        const trim_root = std.mem.trimEnd(u8, root, "/");
        if (std.mem.eql(u8, abs, trim_root)) return gpa.dupe(u8, "/");
        if (abs.len > trim_root.len and std.mem.startsWith(u8, abs, trim_root) and abs[trim_root.len] == '/') {
            return gpa.dupe(u8, abs[trim_root.len..]);
        }
        // Also accept explicit logical paths (e.g. `/local/a.txt`) if caller passed them directly.
        if (input.len > 0 and input[0] == '/') return gpa.dupe(u8, input);
        return error.InvalidArgument;
    }
    if (input.len == 0 or input[0] != '/') return error.InvalidArgument;
    return gpa.dupe(u8, input);
}

fn cmdFsck(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const conn = resolveClusterConn(gpa, args, null) catch {
        try stderr.writeAll("Usage: dgfs fsck [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]] [--repair] [--prune-orphans]\n  (Run inside a mounted dgfs tree to auto-discover .config, or pass --pd/--cluster-pubkey.)\n");
        return error.InvalidArgument;
    };
    defer conn.deinit(gpa);
    const root_pk = try hexDecode32(conn.pk_hex);
    const ns_id = conn.ns_id;
    const pd = conn.pd;
    const repair = hasFlag(args, "--repair");
    const prune_orphans = hasFlag(args, "--prune-orphans");

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
    const pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
    var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
    defer bes.deinit(gpa);

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), ns_id, 0xD6F5_5700_0001, gfs.core.rbac.ROOT_ADMIN_ID, pol);
    defer fs.deinit();
    var map_overrides = try parseMapOverrides(gpa, args);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackends(gpa, fs, &bes, map_overrides.items, gfs.core.rbac.ROOT_ADMIN_ID, false, stderr);

    const checker = gfs.fs.Fsck.init(gpa, fs);
    const rep = try checker.runWithOptions(io, .{ .repair = repair, .prune_orphans = prune_orphans });
    try stdout.print("fsck clean={} inodes={d} dentries={d} bindings={d} quotas={d} meta_idx={d} tombstones={d} issues(dangling={d} nlink={d} orphan={d} binding={d} mat_q={d} quota={d} meta_idx={d}) pruned={d} repairs={d}\n", .{
        rep.isClean(),
        rep.inodes_checked,
        rep.dentries_checked,
        rep.bindings_checked,
        rep.quotas_checked,
        rep.meta_idx_checked,
        rep.orphaned_tombstones,
        rep.dangling_dentries,
        rep.nlink_mismatches,
        rep.orphan_anomalies,
        rep.binding_anomalies,
        rep.materialize_q_anomalies,
        rep.quota_mismatches,
        rep.meta_idx_anomalies,
        rep.orphans_pruned,
        rep.repairs_applied,
    });
    try stdout.flush();
    if (!rep.isClean() and rep.repairs_applied == 0) return error.Corrupt;
}

fn cmdStatus(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    const conn = resolveClusterConn(gpa, args, null) catch {
        try stderr.writeAll("Usage: dgfs status [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]]\n  (Run inside a mounted dgfs tree to auto-discover .config, or pass --pd/--cluster-pubkey.)\n");
        return error.InvalidArgument;
    };
    defer conn.deinit(gpa);
    const root_pk = try hexDecode32(conn.pk_hex);
    const ns_id = conn.ns_id;
    const pd = conn.pd;

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), ns_id, root_pk);
    var pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
    defer pol.deinit(gpa);
    var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
    defer {
        for (bes.items) |b| b.deinit(gpa);
        bes.deinit(gpa);
    }
    const qm = gfs.fs.QuotaManager.init(gpa, tikv.metaStore(), ns_id);
    var quotas = try qm.listQuotas(io, gpa);
    defer quotas.deinit(gpa);

    try stdout.print("dgfs Cluster Status (ns={d}, pd={s})\n", .{ ns_id, pd });
    try stdout.print("  RBAC Policy:  epoch={d}, principals={d}\n", .{ pol.policy_epoch, pol.principals.len });
    try stdout.print("  Backends:     {d}\n", .{bes.items.len});
    for (bes.items) |b| {
        const ubuf = gfs.backend.identity.formatUuid(b.backend_uuid);
        const ushort: []const u8 = if (gfs.backend.identity.isZeroUuid(b.backend_uuid)) "unpinned" else ubuf[0..8];
        const src_disp: []const u8 = if (b.mount_source.len > 0) b.mount_source else "-";
        try stdout.print("    #{d:<3} {s:<12} kind={s:<8} prefix={s:<10} uuid={s:<8} orphan={s:<9} source={s}\n", .{
            b.backend_id,
            b.name,
            @tagName(b.kind),
            b.mount_prefix,
            ushort,
            @tagName(b.orphan_policy),
            src_disp,
        });
    }
    try stdout.print("  Quotas:       {d}\n", .{quotas.items.len});
}

fn cmdBench(gpa: std.mem.Allocator, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0) {
        try stderr.writeAll("Usage: dgfs bench <target-dir> [--files <N>] [--size-mb <M>]\n");
        return error.InvalidArgument;
    }
    const target_dir = args[0];
    const n_files: usize = if (getFlag(args[1..], "--files")) |s| try std.fmt.parseInt(usize, s, 10) else 100;
    const size_mb: usize = if (getFlag(args[1..], "--size-mb")) |s| try std.fmt.parseInt(usize, s, 10) else 16;

    var dp_z: [linux.PATH_MAX]u8 = undefined;
    if (target_dir.len == 0 or target_dir.len >= dp_z.len) return error.InvalidArgument;
    @memcpy(dp_z[0..target_dir.len], target_dir);
    dp_z[target_dir.len] = 0;

    const dfd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&dp_z), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dfd_rc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(dfd_rc));
    const dfd: linux.fd_t = @intCast(dfd_rc);
    defer _ = linux.close(dfd);

    try stdout.print("dgfs Benchmark Suite: dir={s} files={d} seq_size={d} MiB\n", .{ target_dir, n_files, size_mb });

    // 1. Metadata create + stat + unlink latency & ops/s!
    const lats = try gpa.alloc(u64, n_files);
    defer gpa.free(lats);
    const t_create0 = gfs.core.clock.monotonicNs();
    var name_buf: [64]u8 = undefined;
    for (0..n_files) |i| {
        const nm = std.fmt.bufPrint(name_buf[0 .. name_buf.len - 1], ".dgfs-bench-{d}.tmp", .{i}) catch unreachable;
        name_buf[nm.len] = 0;
        const nmz: [:0]const u8 = name_buf[0..nm.len :0];
        const op0 = gfs.core.clock.monotonicNs();
        const fd_rc = linux.openat(dfd, nmz.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
        if (linux.errno(fd_rc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(fd_rc));
        _ = linux.close(@intCast(fd_rc));
        lats[i] = gfs.core.clock.monotonicNs() -| op0;
    }
    const dt_create_ns = @max(@as(u64, 1), gfs.core.clock.monotonicNs() -| t_create0);
    std.mem.sort(u64, lats, {}, std.sort.asc(u64));
    const create_ops_s = (@as(u128, n_files) * std.time.ns_per_s) / dt_create_ns;
    const p50_us = lats[n_files / 2] / 1000;
    const p99_us = lats[@min(n_files - 1, (n_files * 99) / 100)] / 1000;

    // Stat pass
    const t_stat0 = gfs.core.clock.monotonicNs();
    var stx: linux.Statx = std.mem.zeroes(linux.Statx);
    for (0..n_files) |i| {
        const nm = std.fmt.bufPrint(name_buf[0 .. name_buf.len - 1], ".dgfs-bench-{d}.tmp", .{i}) catch unreachable;
        name_buf[nm.len] = 0;
        const nmz: [:0]const u8 = name_buf[0..nm.len :0];
        _ = linux.statx(dfd, nmz.ptr, 0, linux.STATX.BASIC_STATS, &stx);
    }
    const dt_stat_ns = @max(@as(u64, 1), gfs.core.clock.monotonicNs() -| t_stat0);
    const stat_ops_s = (@as(u128, n_files) * std.time.ns_per_s) / dt_stat_ns;

    // Unlink pass
    const t_unlink0 = gfs.core.clock.monotonicNs();
    for (0..n_files) |i| {
        const nm = std.fmt.bufPrint(name_buf[0 .. name_buf.len - 1], ".dgfs-bench-{d}.tmp", .{i}) catch unreachable;
        name_buf[nm.len] = 0;
        const nmz: [:0]const u8 = name_buf[0..nm.len :0];
        _ = linux.unlinkat(dfd, nmz.ptr, 0);
    }
    const dt_unlink_ns = @max(@as(u64, 1), gfs.core.clock.monotonicNs() -| t_unlink0);
    const unlink_ops_s = (@as(u128, n_files) * std.time.ns_per_s) / dt_unlink_ns;

    try stdout.print("  Metadata create: {d:>7} ops/s  (p50={d} us, p99={d} us)\n", .{ create_ops_s, p50_us, p99_us });
    try stdout.print("  Metadata stat:   {d:>7} ops/s\n", .{stat_ops_s});
    try stdout.print("  Metadata unlink: {d:>7} ops/s\n", .{unlink_ops_s});

    // 2. Sequential 1 MiB write + fsync + read throughput!
    const buf = try gpa.alloc(u8, 1024 * 1024);
    defer gpa.free(buf);
    @memset(buf, 0xA5);

    const io_fd_rc = linux.openat(dfd, ".dgfs-bench-seq.bin", .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o644);
    if (linux.errno(io_fd_rc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(io_fd_rc));
    const io_fd: linux.fd_t = @intCast(io_fd_rc);
    defer {
        _ = linux.close(io_fd);
        _ = linux.unlinkat(dfd, ".dgfs-bench-seq.bin", 0);
    }

    const total_bytes: u64 = @as(u64, size_mb) * 1024 * 1024;
    const t_w0 = gfs.core.clock.monotonicNs();
    var off: u64 = 0;
    while (off < total_bytes) : (off += buf.len) {
        const wrc = linux.pwrite(io_fd, buf.ptr, buf.len, @intCast(off));
        if (linux.errno(wrc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(wrc));
    }
    _ = linux.fsync(io_fd);
    const dt_w_ns = @max(@as(u64, 1), gfs.core.clock.monotonicNs() -| t_w0);
    const write_mbs = (@as(u128, total_bytes) * std.time.ns_per_s) / (dt_w_ns * 1024 * 1024);

    const t_r0 = gfs.core.clock.monotonicNs();
    off = 0;
    while (off < total_bytes) : (off += buf.len) {
        const rrc = linux.pread(io_fd, buf.ptr, buf.len, @intCast(off));
        if (linux.errno(rrc) != .SUCCESS) return gfs.core.errors.fromErrno(linux.errno(rrc));
    }
    const dt_r_ns = @max(@as(u64, 1), gfs.core.clock.monotonicNs() -| t_r0);
    const read_mbs = (@as(u128, total_bytes) * std.time.ns_per_s) / (dt_r_ns * 1024 * 1024);

    try stdout.print("  Seq Write+fsync: {d:>7} MiB/s  ({d} MiB in {d} ms)\n", .{ write_mbs, size_mb, dt_w_ns / std.time.ns_per_ms });
    try stdout.print("  Seq Read:        {d:>7} MiB/s  ({d} MiB in {d} ms)\n", .{ read_mbs, size_mb, dt_r_ns / std.time.ns_per_ms });
}

fn cmdClone(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len < 2) {
        try stderr.writeAll("Usage: dgfs clone [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>] [--principal-id <id>]] <src_path> <dst_path>\n  (Inside a dgfs mount, cluster settings are auto-discovered from <mount>/.config.)\n");
        return error.InvalidArgument;
    }
    const raw_src = args[args.len - 2];
    const raw_dst = args[args.len - 1];
    if (std.mem.startsWith(u8, raw_src, "--") or std.mem.startsWith(u8, raw_dst, "--")) {
        try stderr.writeAll("Usage: dgfs clone [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>] [--principal-id <id>]] <src_path> <dst_path>\n");
        return error.InvalidArgument;
    }

    const conn = resolveClusterConn(gpa, args[0 .. args.len - 2], raw_src) catch {
        try stderr.writeAll("Error: could not locate <mount>/.config from source path or cwd — pass --pd <ip:port> --cluster-pubkey <hex> or run against a mounted dgfs path.\n");
        return error.InvalidArgument;
    };
    defer conn.deinit(gpa);
    const root_pk = try hexDecode32(conn.pk_hex);

    const src_path = try toLogicalPath(gpa, conn.mount_root, raw_src);
    defer gpa.free(src_path);
    const dst_path = try toLogicalPath(gpa, conn.mount_root, raw_dst);
    defer gpa.free(dst_path);

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, conn.pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), conn.ns_id, root_pk);
    const pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
    var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
    defer bes.deinit(gpa);

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), conn.ns_id, 0xD6F5_5700_0001, conn.principal_id, pol);
    defer fs.deinit();
    var map_overrides = try parseMapOverrides(gpa, args[0 .. args.len - 2]);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackends(gpa, fs, &bes, map_overrides.items, conn.principal_id, true, stderr);

    const src_st = try fs.resolvePath(io, src_path);
    const slash = std.mem.lastIndexOfScalar(u8, dst_path, '/') orelse return error.InvalidArgument;
    const dst_dir = if (slash == 0) "/" else dst_path[0..slash];
    const dst_name = dst_path[slash + 1 ..];
    const dst_parent = try fs.resolvePath(io, dst_dir);

    const t0 = gfs.core.clock.monotonicNs();
    const res = try fs.cloneFile(io, .{ .uid = linux.getuid(), .gid = linux.getgid(), .pid = @intCast(linux.getpid()) }, src_st.ino, dst_parent.ino, dst_name);
    const dt_us = (gfs.core.clock.monotonicNs() -| t0) / 1000;
    try stdout.print("Cloned {s} -> {s} (ino={d}, size={d} B, {d} us)\n", .{ src_path, dst_path, res.ino, res.rec.size, dt_us });
}

fn writeJsonString(w: *std.Io.Writer, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => if (c < 0x20) {
                try w.print("\\u{x:0>4}", .{c});
            } else {
                try w.writeByte(c);
            },
        }
    }
    try w.writeByte('"');
}

fn formatHumanSize(bytes: u64, buf: *[32]u8) []const u8 {
    const units = [_][]const u8{ "B", "KiB", "MiB", "GiB", "TiB" };
    if (bytes < 1024) return std.fmt.bufPrint(buf, "{d} B", .{bytes}) catch "?";
    var val: f64 = @floatFromInt(bytes);
    var u: usize = 0;
    while (val >= 1024.0 and u + 1 < units.len) {
        val /= 1024.0;
        u += 1;
    }
    return std.fmt.bufPrint(buf, "{d:.1} {s}", .{ val, units[u] }) catch "?";
}

fn splitMetaPair(raw: []const u8) ?gfs.fs.posix.MetaPair {
    var split_at: ?usize = null;
    for (raw, 0..) |c, i| {
        if (c == ':' or c == '=') {
            split_at = i;
            break;
        }
    }
    const idx = split_at orelse return null;
    if (idx == 0) return null;
    return .{ .key = raw[0..idx], .value = raw[idx + 1 ..] };
}

fn formatDisplayPath(gpa: std.mem.Allocator, mount_root: ?[]const u8, logical: []const u8) ![]u8 {
    if (mount_root) |root| {
        const trim_root = std.mem.trimEnd(u8, root, "/");
        if (std.mem.eql(u8, logical, "/")) return gpa.dupe(u8, if (trim_root.len == 0) "/" else trim_root);
        return std.fmt.allocPrint(gpa, "{s}{s}", .{ trim_root, logical });
    }
    return gpa.dupe(u8, logical);
}

fn printMetaUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  dgfs meta set  <path> <key:value> [key2:value2 ...]
        \\  dgfs meta get  <path> [key ...] [--json]
        \\  dgfs meta list <path> [--json]               (alias: ls)
        \\  dgfs meta rm   <path> <key ...> | --all      (aliases: del, unset)
        \\
        \\Optional cluster flags (auto-discovered from <mount>/.config when inside a mount):
        \\  --pd <ip:port> --cluster-pubkey <hex> [--ns <id>] [--principal-id <id>]
        \\
    );
}

fn printSearchUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\Usage:
        \\  dgfs search [options] <query...>             (alias: find)
        \\
        \\Options:
        \\  -p, --path <dir>            Scope search to a directory subtree
        \\  -t, --type <file|dir|any>   Filter by entry type (default: any)
        \\  -n, --limit <N>             Maximum number of results to display
        \\  -m, --show-meta             Display metadata key:value attributes per match
        \\  -q, --paths-only            Print one path per line (for pipes/xargs)
        \\      --json                  Emit machine-readable JSON output
        \\
        \\Query syntax:
        \\  key:value, key=value        Exact match (supports * and ? wildcards)
        \\  key!=value, key!:value      Negated match
        \\  key>N, key>=N, key<N, <=N   Numeric (int/float) or lexicographic compare
        \\  key                         Attribute existence check
        \\  AND / && / <space>          Logical AND (implicit between adjacent terms)
        \\  OR  / ||                    Logical OR
        \\  NOT / !                     Logical NOT
        \\  ( ... )                     Arbitrary boolean grouping
        \\
        \\Examples:
        \\  dgfs search 'project:apollo AND (tier:hot OR tier:warm) AND !archived:true'
        \\  dgfs search 'score>=90 format:*.parquet !deprecated' --path /mnt/dgfs/nfs -m
        \\
    );
}

fn cmdMeta(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "-h")) {
        try printMetaUsage(if (args.len == 0) stderr else stdout);
        if (args.len == 0) return error.InvalidArgument;
        return;
    }
    const sub = args[0];
    const rest = args[1..];

    const is_set = std.mem.eql(u8, sub, "set");
    const is_get = std.mem.eql(u8, sub, "get");
    const is_list = std.mem.eql(u8, sub, "list") or std.mem.eql(u8, sub, "ls");
    const is_rm = std.mem.eql(u8, sub, "rm") or std.mem.eql(u8, sub, "del") or std.mem.eql(u8, sub, "unset");
    if (!is_set and !is_get and !is_list and !is_rm) {
        try stderr.print("Error: unknown meta subcommand '{s}'\n\n", .{sub});
        try printMetaUsage(stderr);
        return error.InvalidArgument;
    }

    var json_out = false;
    var remove_all = false;
    var pos: std.ArrayList([]const u8) = .empty;
    defer pos.deinit(gpa);

    var i: usize = 0;
    var end_flags = false;
    while (i < rest.len) : (i += 1) {
        const a = rest[i];
        if (!end_flags) {
            if (std.mem.eql(u8, a, "--")) {
                end_flags = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
                try printMetaUsage(stdout);
                return;
            }
            if (std.mem.eql(u8, a, "--json")) {
                json_out = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--all")) {
                remove_all = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--pd") or std.mem.eql(u8, a, "--cluster-pubkey") or
                std.mem.eql(u8, a, "--ns") or std.mem.eql(u8, a, "--principal-id") or
                std.mem.eql(u8, a, "--map"))
            {
                if (i + 1 >= rest.len) return error.InvalidArgument;
                i += 1;
                continue;
            }
        }
        try pos.append(gpa, a);
    }

    if (pos.items.len == 0) {
        try printMetaUsage(stderr);
        return error.InvalidArgument;
    }
    const raw_path = pos.items[0];
    const tail = pos.items[1..];

    const conn = resolveClusterConn(gpa, rest, raw_path) catch {
        try stderr.writeAll("Error: could not locate <mount>/.config from path or cwd — pass --pd <ip:port> --cluster-pubkey <hex> or run inside a mounted dgfs tree.\n");
        return error.InvalidArgument;
    };
    defer conn.deinit(gpa);
    const root_pk = try hexDecode32(conn.pk_hex);

    const logical_path = try toLogicalPath(gpa, conn.mount_root, raw_path);
    defer gpa.free(logical_path);

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, conn.pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), conn.ns_id, root_pk);
    const pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
    var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
    defer bes.deinit(gpa);

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), conn.ns_id, 0xD6F5_5700_0001, conn.principal_id, pol);
    defer fs.deinit();
    var map_overrides = try parseMapOverrides(gpa, rest);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackendsEx(gpa, fs, &bes, map_overrides.items, conn.principal_id, true, true, null);

    const st = try fs.resolvePath(io, logical_path);

    if (is_set) {
        if (tail.len == 0) {
            try stderr.writeAll("Usage: dgfs meta set <path> <key:value> [key2:value2 ...]\n");
            return error.InvalidArgument;
        }
        var pairs: std.ArrayList(gfs.fs.posix.MetaPair) = .empty;
        defer pairs.deinit(gpa);
        for (tail) |arg| {
            const p = splitMetaPair(arg) orelse {
                try stderr.print("Error: invalid metadata pair '{s}' (expected key:value)\n", .{arg});
                return error.InvalidArgument;
            };
            try pairs.append(gpa, p);
        }
        try fs.setMetaBatch(io, st.ino, pairs.items);
        try stdout.print("Set {d} attribute(s) on {s}\n", .{ pairs.items.len, logical_path });
        return;
    }

    if (is_rm) {
        if (!remove_all and tail.len == 0) {
            try stderr.writeAll("Usage: dgfs meta rm <path> <key ...> | --all\n");
            return error.InvalidArgument;
        }
        const removed = try fs.removeMetaBatch(io, st.ino, tail, remove_all);
        try stdout.print("Removed {d} attribute(s) from {s}\n", .{ removed, logical_path });
        return;
    }

    if (is_get and tail.len > 0) {
        if (tail.len == 1 and !json_out) {
            const val = try fs.getMeta(io, gpa, st.ino, tail[0]);
            defer gpa.free(val);
            try stdout.print("{s}\n", .{val});
            return;
        }
        if (json_out) {
            try stdout.writeAll("{\"path\":");
            try writeJsonString(stdout, logical_path);
            try stdout.print(",\"ino\":{d},\"attributes\":{{", .{st.ino});
            for (tail, 0..) |k, ki| {
                const val = try fs.getMeta(io, gpa, st.ino, k);
                defer gpa.free(val);
                if (ki > 0) try stdout.writeByte(',');
                try writeJsonString(stdout, k);
                try stdout.writeByte(':');
                try writeJsonString(stdout, val);
            }
            try stdout.writeAll("}}\n");
            return;
        }
        var max_k: usize = 0;
        for (tail) |k| max_k = @max(max_k, k.len);
        for (tail) |k| {
            const val = try fs.getMeta(io, gpa, st.ino, k);
            defer gpa.free(val);
            try stdout.writeAll(k);
            var pad = max_k - k.len;
            while (pad > 0) : (pad -= 1) try stdout.writeByte(' ');
            try stdout.print(" : {s}\n", .{val});
        }
        return;
    }

    // `dgfs meta list <path>` (or `dgfs meta get <path>` with 0 keys)
    var attrs = try fs.listMeta(io, gpa, st.ino);
    defer {
        for (attrs.items) |x| x.deinit(gpa);
        attrs.deinit(gpa);
    }
    if (json_out) {
        try stdout.writeAll("{\"path\":");
        try writeJsonString(stdout, logical_path);
        try stdout.print(",\"ino\":{d},\"count\":{d},\"attributes\":{{", .{ st.ino, attrs.items.len });
        for (attrs.items, 0..) |a, ai| {
            if (ai > 0) try stdout.writeByte(',');
            try writeJsonString(stdout, a.name);
            try stdout.writeByte(':');
            try writeJsonString(stdout, a.value);
        }
        try stdout.writeAll("}}\n");
        return;
    }
    if (attrs.items.len == 0) {
        try stdout.print("(no metadata attributes on {s})\n", .{logical_path});
        return;
    }
    var max_k: usize = 0;
    for (attrs.items) |a| max_k = @max(max_k, a.name.len);
    for (attrs.items) |a| {
        try stdout.writeAll(a.name);
        var pad = max_k - a.name.len;
        while (pad > 0) : (pad -= 1) try stdout.writeByte(' ');
        try stdout.print(" : {s}\n", .{a.value});
    }
}

fn cmdSearch(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !void {
    if (args.len == 0) {
        try printSearchUsage(stderr);
        return error.InvalidArgument;
    }

    var raw_scope_path: ?[]const u8 = null;
    var ftype: gfs.fs.posix.SearchFileType = .any;
    var limit: usize = 0;
    var show_meta = false;
    var paths_only = false;
    var json_out = false;
    var q_parts: std.ArrayList([]const u8) = .empty;
    defer q_parts.deinit(gpa);

    var i: usize = 0;
    var end_flags = false;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (!end_flags) {
            if (std.mem.eql(u8, a, "--")) {
                end_flags = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
                try printSearchUsage(stdout);
                return;
            }
            if (std.mem.eql(u8, a, "--path") or std.mem.eql(u8, a, "-p")) {
                if (i + 1 >= args.len) return error.InvalidArgument;
                i += 1;
                raw_scope_path = args[i];
                continue;
            }
            if (std.mem.eql(u8, a, "--type") or std.mem.eql(u8, a, "-t")) {
                if (i + 1 >= args.len) return error.InvalidArgument;
                i += 1;
                if (std.mem.eql(u8, args[i], "file") or std.mem.eql(u8, args[i], "f")) {
                    ftype = .file;
                } else if (std.mem.eql(u8, args[i], "dir") or std.mem.eql(u8, args[i], "d")) {
                    ftype = .dir;
                } else if (std.mem.eql(u8, args[i], "any")) {
                    ftype = .any;
                } else {
                    try stderr.print("Error: invalid --type '{s}' (expected file, dir, or any)\n", .{args[i]});
                    return error.InvalidArgument;
                }
                continue;
            }
            if (std.mem.eql(u8, a, "--limit") or std.mem.eql(u8, a, "-n")) {
                if (i + 1 >= args.len) return error.InvalidArgument;
                i += 1;
                limit = try std.fmt.parseInt(usize, args[i], 10);
                continue;
            }
            if (std.mem.eql(u8, a, "--show-meta") or std.mem.eql(u8, a, "-m")) {
                show_meta = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--paths-only") or std.mem.eql(u8, a, "-q")) {
                paths_only = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--json")) {
                json_out = true;
                continue;
            }
            if (std.mem.eql(u8, a, "--pd") or std.mem.eql(u8, a, "--cluster-pubkey") or
                std.mem.eql(u8, a, "--ns") or std.mem.eql(u8, a, "--principal-id") or
                std.mem.eql(u8, a, "--map"))
            {
                if (i + 1 >= args.len) return error.InvalidArgument;
                i += 1;
                continue;
            }
        }
        try q_parts.append(gpa, a);
    }

    if (q_parts.items.len == 0) {
        try printSearchUsage(stderr);
        return error.InvalidArgument;
    }

    const query_str = try std.mem.join(gpa, " ", q_parts.items);
    defer gpa.free(query_str);

    // Parse query locally first so syntax errors report immediately before touching TiKV!
    const parsed_q = gfs.fs.meta_query.parse(gpa, query_str) catch |err| {
        try stderr.print("Error: invalid metadata query ({s}): {s}\n", .{ @errorName(err), query_str });
        return error.InvalidArgument;
    };
    defer parsed_q.deinit(gpa);

    const conn = resolveClusterConn(gpa, args, raw_scope_path) catch {
        try stderr.writeAll("Error: could not locate <mount>/.config from --path or cwd — pass --pd <ip:port> --cluster-pubkey <hex> or run inside a mounted dgfs tree.\n");
        return error.InvalidArgument;
    };
    defer conn.deinit(gpa);
    const root_pk = try hexDecode32(conn.pk_hex);

    var scope_logical_owned: ?[]u8 = null;
    defer if (scope_logical_owned) |sl| gpa.free(sl);
    if (raw_scope_path) |sp| {
        scope_logical_owned = try toLogicalPath(gpa, conn.mount_root, sp);
    }

    const tikv = try gfs.meta.TiKvStore.init(gpa, io, conn.pd);
    defer tikv.deinit(io);
    const cp = gfs.fs.ControlPlane.init(gpa, tikv.metaStore(), conn.ns_id, root_pk);
    const pol = try cp.loadVerifiedPolicy(io, 1, nowNs());
    var bes = try cp.loadVerifiedBackends(io, &pol, nowNs());
    defer bes.deinit(gpa);

    var fs = try gfs.fs.PosixFs.init(gpa, tikv.metaStore(), conn.ns_id, 0xD6F5_5700_0001, conn.principal_id, pol);
    defer fs.deinit();
    var map_overrides = try parseMapOverrides(gpa, args);
    defer map_overrides.deinit(gpa);
    try attachVerifiedBackendsEx(gpa, fs, &bes, map_overrides.items, conn.principal_id, true, true, null);

    const t0 = gfs.core.clock.monotonicNs();
    var res = try fs.searchMetaParsed(io, gpa, parsed_q.root, .{
        .path_prefix = scope_logical_owned,
        .file_type = ftype,
        .limit = limit,
        .include_meta = show_meta or json_out,
    });
    defer res.deinit(gpa);
    const dt_us = (gfs.core.clock.monotonicNs() -| t0) / 1000;

    if (json_out) {
        try stdout.writeAll("{\"query\":");
        try writeJsonString(stdout, query_str);
        try stdout.print(",\"total\":{d},\"shown\":{d},\"indexed\":{},\"elapsed_us\":{d},\"hits\":[", .{
            res.total_matched,
            res.hits.items.len,
            !res.used_universe_scan,
            dt_us,
        });
        for (res.hits.items, 0..) |hit, hi| {
            if (hi > 0) try stdout.writeByte(',');
            const kind_s: []const u8 = switch (hit.mode & linux.S.IFMT) {
                linux.S.IFDIR => "dir",
                linux.S.IFREG => "file",
                linux.S.IFLNK => "symlink",
                else => "other",
            };
            try stdout.print("{{\"ino\":{d},\"type\":\"{s}\",\"size\":{d},\"mode\":{d},\"uid\":{d},\"gid\":{d},\"backend_id\":{d},\"path\":", .{
                hit.ino, kind_s, hit.size, hit.mode & 0o7777, hit.uid, hit.gid, hit.backend_id,
            });
            try writeJsonString(stdout, hit.path);
            if (conn.mount_root != null) {
                const disp = try formatDisplayPath(gpa, conn.mount_root, hit.path);
                defer gpa.free(disp);
                try stdout.writeAll(",\"mounted_path\":");
                try writeJsonString(stdout, disp);
            }
            try stdout.writeAll(",\"meta\":{");
            for (hit.meta.items, 0..) |m, mi| {
                if (mi > 0) try stdout.writeByte(',');
                try writeJsonString(stdout, m.name);
                try stdout.writeByte(':');
                try writeJsonString(stdout, m.value);
            }
            try stdout.writeAll("}}");
        }
        try stdout.writeAll("]}\n");
        return;
    }

    if (paths_only) {
        for (res.hits.items) |hit| {
            const disp = try formatDisplayPath(gpa, conn.mount_root, hit.path);
            defer gpa.free(disp);
            try stdout.print("{s}\n", .{disp});
        }
        return;
    }

    if (res.hits.items.len == 0) {
        const mode_s: []const u8 = if (res.used_universe_scan) "scoped scan" else "indexed";
        try stdout.print("No matches ({s}, {d} us)\n", .{ mode_s, dt_us });
        return;
    }

    try stdout.writeAll("TYPE  SIZE        PATH\n");
    for (res.hits.items) |hit| {
        const ftype_s: []const u8 = switch (hit.mode & linux.S.IFMT) {
            linux.S.IFDIR => "dir ",
            linux.S.IFREG => "file",
            linux.S.IFLNK => "link",
            else => "node",
        };
        var sbuf: [32]u8 = undefined;
        const size_s: []const u8 = if ((hit.mode & linux.S.IFMT) == linux.S.IFDIR)
            "-"
        else
            formatHumanSize(hit.size, &sbuf);
        const disp = try formatDisplayPath(gpa, conn.mount_root, hit.path);
        defer gpa.free(disp);
        try stdout.print("{s}  {s:<10}  {s}\n", .{ ftype_s, size_s, disp });
        if (show_meta and hit.meta.items.len > 0) {
            try stdout.writeAll("      ");
            for (hit.meta.items, 0..) |m, mi| {
                if (mi > 0) try stdout.writeAll("  ");
                try stdout.print("{s}:{s}", .{ m.name, m.value });
            }
            try stdout.writeByte('\n');
        }
    }
    const mode_s: []const u8 = if (res.used_universe_scan) "scoped scan" else "indexed";
    if (res.total_matched > res.hits.items.len) {
        try stdout.print("\nShowing {d} of {d} match(es) ({s}, {d} us)\n", .{ res.hits.items.len, res.total_matched, mode_s, dt_us });
    } else {
        try stdout.print("\n{d} match(es) ({s}, {d} us)\n", .{ res.hits.items.len, mode_s, dt_us });
    }
}

fn printUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\dgfs — Distributed Global File System (TiKV + Mounted Local/NFS/SMB + S3/RustFS)
        \\
        \\Usage:
        \\  dgfs keygen  --out <0600-keyfile>
        \\  dgfs init    --pd <ip:port> --admin-key <keyfile> [--ns <id>]
        \\  dgfs rbac    <grant|revoke|list> --pd <ip:port> ...
        \\  dgfs backend <add|policy|remove|list|scan> --pd <ip:port> ...
        \\  dgfs quota   <set|list|recount>     --pd <ip:port> ...
        \\  dgfs meta    <set|get|list|rm> <path> [key:value ...]
        \\  dgfs search  [options] <query...>            (alias: find)
        \\  dgfs fsck    [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]] [--repair] [--prune-orphans]
        \\  dgfs status  [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]]
        \\  dgfs clone   [--pd <ip:port> --cluster-pubkey <hex> [--ns <id>]] <src_path> <dst_path>
        \\  dgfs bench   <mounted-dir> [--files <N>] [--size-mb <M>]
        \\  dgfs mount   --pd <ip:port> --cluster-pubkey <hex> [--principal-id <id>]
        \\               [--map <id|name>=<local_path>] [--peer-listen <ip:port> --member-key <0600-keyfile>]
        \\               [--wal-dir <dir>] [--webui | -o webui,webui_bind=...,webui_tls=auto|pem,webui_tls_cert=...,webui_tls_key=...] [--ro] <mountpoint>
        \\  dgfs materialize --pd <ip:port> --cluster-pubkey <hex> [--wal-dir <dir>] [--member-id <id>]
        \\  dgfs --version
        \\  dgfs --help
        \\
        \\Tip: Mounted filesystems expose public cluster settings read-only at <mount>/.config,
        \\     so `dgfs meta`, `dgfs search`, `dgfs clone`, `dgfs status`, and `dgfs fsck` work with zero cluster flags!
        \\
        \\Philosophies: 1. KISS  2. Performant  3. Beautiful  4. Secure
        \\
    );
}
