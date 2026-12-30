//! RBAC-Enforced Cluster Control Plane over `MetaStore` (decision 0003;
//! charter §5.2, §9).
//!
//! Every control-plane record in TiKV (`rbac_policy`, `backend`) is wrapped in
//! an Ed25519 `rbac.SignedControlEnvelope`. Every mount pins the Cluster Root
//! Public Key, verifies `PolicyTable` monotonicity against rollback, and
//! cryptographically verifies every `BackendConfig` against `PERM_BACKEND_ADMIN`
//! before admitting it to the mount's backend router.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const rbac = @import("../core/rbac.zig");
const errors = @import("../core/errors.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const backend_mod = @import("../backend/backend.zig");

pub const RouteMatch = struct {
    backend_id: u32,
    /// Relative native path inside that backend (empty for backend mount root).
    rel_path: []const u8,
};

pub const ControlPlane = struct {
    gpa: Allocator,
    store: store_mod.MetaStore,
    ns_id: u32,
    root_pubkey: [Ed25519.PublicKey.encoded_length]u8,

    pub fn init(gpa: Allocator, store: store_mod.MetaStore, ns_id: u32, root_pubkey: [32]u8) ControlPlane {
        return .{
            .gpa = gpa,
            .store = store,
            .ns_id = ns_id,
            .root_pubkey = root_pubkey,
        };
    }

    /// Bootstrap a new namespace: writes genesis RBAC policy (epoch 1) signed by
    /// the Cluster Root keypair and creates the root directory inode (`ino = 1`).
    pub fn initCluster(
        self: *const ControlPlane,
        io: Io,
        root_kp: Ed25519.KeyPair,
        initial_principals: []const rbac.Principal,
        now_ns: i64,
    ) errors.Error!void {
        if (!std.mem.eql(u8, &root_kp.public_key.toBytes(), &self.root_pubkey)) return error.PermissionDenied;

        const pol_payload = rbac.encodePolicy(self.gpa, self.root_pubkey, 1, initial_principals) catch |e| return mapRbacErr(e);
        defer self.gpa.free(pol_payload);
        const pol_signed = rbac.signControlRecord(self.gpa, root_kp, rbac.ROOT_ADMIN_ID, 1, rbac.PERM_RBAC_ADMIN, now_ns, pol_payload) catch |e| return mapRbacErr(e);
        defer self.gpa.free(pol_signed);

        var root_ino_buf: [keyspace.InodeRecord.wire_len]u8 = undefined;
        const root_ino: keyspace.InodeRecord = .{
            .mode = 0o040755,
            .uid = 0,
            .gid = 0,
            .nlink = 2,
            .atime_ns = now_ns,
            .mtime_ns = now_ns,
            .ctime_ns = now_ns,
            .btime_ns = now_ns,
            .generation = 1,
        };
        root_ino.encode(&root_ino_buf);

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const pk = keyspace.rbacPolicyKey(self.ns_id);
        const rk = keyspace.inodeKey(self.ns_id, keyspace.ROOT_INO);
        try tx.put(&pk, pol_signed);
        try tx.put(&rk, &root_ino_buf);
        _ = try tx.commit();
    }

    /// Load and cryptographically verify the active `PolicyTable` from TiKV.
    pub fn loadVerifiedPolicy(self: *const ControlPlane, io: Io, min_epoch: u64, now_ns: i64) errors.Error!rbac.PolicyTable {
        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        const pk = keyspace.rbacPolicyKey(self.ns_id);
        const raw = (try tx.get(self.gpa, &pk)) orelse return error.FileNotFound;
        defer self.gpa.free(raw);

        var bootstrap = rbac.PolicyTable.initRootOnly(self.root_pubkey);
        defer bootstrap.deinit(self.gpa);
        bootstrap.policy_epoch = if (min_epoch > 0) min_epoch - 1 else 0;
        return rbac.applySignedPolicyUpdate(self.gpa, &bootstrap, raw, now_ns) catch |e| return mapRbacErr(e);
    }

    /// Publish a new RBAC policy epoch (`prev.policy_epoch + 1`). Signer MUST
    /// hold `PERM_RBAC_ADMIN` in the currently verified policy!
    pub fn publishPolicy(
        self: *const ControlPlane,
        io: Io,
        signer_kp: Ed25519.KeyPair,
        signer_id: u64,
        principals: []const rbac.Principal,
        now_ns: i64,
    ) errors.Error!u64 {
        var cur = try self.loadVerifiedPolicy(io, 1, now_ns);
        defer cur.deinit(self.gpa);

        try cur.authorize(signer_id, rbac.PERM_RBAC_ADMIN, now_ns);
        const new_epoch = cur.policy_epoch + 1;
        const payload = rbac.encodePolicy(self.gpa, self.root_pubkey, new_epoch, principals) catch |e| return mapRbacErr(e);
        defer self.gpa.free(payload);
        const signed = rbac.signControlRecord(self.gpa, signer_kp, signer_id, new_epoch, rbac.PERM_RBAC_ADMIN, now_ns, payload) catch |e| return mapRbacErr(e);
        defer self.gpa.free(signed);

        // Self-verify before committing so malformed keys fail before touching TiKV.
        var check = rbac.applySignedPolicyUpdate(self.gpa, &cur, signed, now_ns) catch |e| return mapRbacErr(e);
        check.deinit(self.gpa);

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const pk = keyspace.rbacPolicyKey(self.ns_id);
        try tx.lockKeys(self.gpa, &.{&pk});
        try tx.put(&pk, signed);
        _ = try tx.commit();
        return new_epoch;
    }

    /// Add or update a storage backend in TiKV. Signer MUST hold `PERM_BACKEND_ADMIN`!
    pub fn addBackend(
        self: *const ControlPlane,
        io: Io,
        signer_kp: Ed25519.KeyPair,
        signer_id: u64,
        cfg: backend_mod.BackendConfig,
        now_ns: i64,
    ) errors.Error!void {
        var policy = try self.loadVerifiedPolicy(io, 1, now_ns);
        defer policy.deinit(self.gpa);
        try policy.authorize(signer_id, rbac.PERM_BACKEND_ADMIN, now_ns);

        const payload = cfg.encode(self.gpa) catch |e| return mapCfgErr(e);
        defer self.gpa.free(payload);
        const signed = rbac.signControlRecord(self.gpa, signer_kp, signer_id, policy.policy_epoch, rbac.PERM_BACKEND_ADMIN, now_ns, payload) catch |e| return mapRbacErr(e);
        defer self.gpa.free(signed);

        // Verify signature before writing to TiKV.
        _ = rbac.verifyControlRecord(self.gpa, &policy, signed, rbac.PERM_BACKEND_ADMIN, policy.policy_epoch, now_ns) catch |e| return mapRbacErr(e);

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const bk = keyspace.backendRegistryKey(self.ns_id, cfg.backend_id);
        try tx.lockKeys(self.gpa, &.{&bk});
        try tx.put(&bk, signed);
        _ = try tx.commit();
    }

    /// Remove a storage backend from TiKV. Signer MUST hold `PERM_BACKEND_ADMIN`!
    pub fn removeBackend(
        self: *const ControlPlane,
        io: Io,
        signer_kp: Ed25519.KeyPair,
        signer_id: u64,
        backend_id: u32,
        now_ns: i64,
    ) errors.Error!void {
        var policy = try self.loadVerifiedPolicy(io, 1, now_ns);
        defer policy.deinit(self.gpa);
        try policy.authorize(signer_id, rbac.PERM_BACKEND_ADMIN, now_ns);

        // Verify signer actually owns the private key matching its policy pubkey!
        const proof = rbac.signControlRecord(self.gpa, signer_kp, signer_id, policy.policy_epoch, rbac.PERM_BACKEND_ADMIN, now_ns, "remove-backend") catch |e| return mapRbacErr(e);
        defer self.gpa.free(proof);
        _ = rbac.verifyControlRecord(self.gpa, &policy, proof, rbac.PERM_BACKEND_ADMIN, policy.policy_epoch, now_ns) catch |e| return mapRbacErr(e);

        var tx = try self.store.begin(io, .{ .pessimistic = true });
        errdefer tx.deinit();
        const bk = keyspace.backendRegistryKey(self.ns_id, backend_id);
        try tx.lockKeys(self.gpa, &.{&bk});
        try tx.delete(&bk);
        _ = try tx.commit();
    }

    /// Load ALL storage backends from TiKV, cryptographically verifying EVERY
    /// record's Ed25519 signature and `PERM_BACKEND_ADMIN` capability against
    /// `policy`. Any unsigned or unauthorized backend record written directly
    /// into TiKV fails loud with `error.PermissionDenied` / `error.Corrupt`!
    pub fn loadVerifiedBackends(
        self: *const ControlPlane,
        io: Io,
        policy: *const rbac.PolicyTable,
        now_ns: i64,
    ) errors.Error!std.ArrayList(backend_mod.OwnedBackendConfig) {
        var out: std.ArrayList(backend_mod.OwnedBackendConfig) = .empty;
        errdefer {
            for (out.items) |b| b.deinit(self.gpa);
            out.deinit(self.gpa);
        }

        var prefix: [6]u8 = undefined;
        std.mem.writeInt(u32, prefix[0..4], self.ns_id, .big);
        prefix[4] = keyspace.DOMAIN_CONTROL;
        prefix[5] = @backingInt(keyspace.ControlTag.backend);
        var end_buf: [6]u8 = undefined;
        const end = keyspace.prefixEnd(&prefix, &end_buf).?;

        var tx = try self.store.begin(io, .{});
        defer tx.deinit();
        var scan = try tx.scan(self.gpa, &prefix, end, 1024);
        defer scan.deinit(self.gpa);

        for (scan.items.items) |kv| {
            const verified = rbac.verifyControlRecord(self.gpa, policy, kv.value, rbac.PERM_BACKEND_ADMIN, 1, now_ns) catch |e| return mapRbacErr(e);
            const view = backend_mod.BackendConfig.decode(verified.payload) catch |e| return mapCfgErr(e);
            const owned = backend_mod.OwnedBackendConfig.fromView(self.gpa, view) catch return error.OutOfMemory;
            out.append(self.gpa, owned) catch {
                owned.deinit(self.gpa);
                return error.OutOfMemory;
            };
        }
        return out;
    }
};

/// Longest-prefix `/` boundary-aware backend router mapping a global POSIX path
/// (e.g. `/local/a.bin`, `/nfs/report.csv`, `/s3/ckpt.pt`) to its hosting backend
/// and native relative path (`a.bin`, `report.csv`, `ckpt.pt`).
pub fn routePathToBackend(backends: []const backend_mod.OwnedBackendConfig, full_path: []const u8) ?RouteMatch {
    var best_idx: ?usize = null;
    var best_len: usize = 0;

    for (backends, 0..) |b, i| {
        if (b.state == .offline) continue;
        const pfx = b.mount_prefix;
        if (std.mem.eql(u8, pfx, "/")) {
            if (best_idx == null or best_len < 1) {
                best_idx = i;
                best_len = 1;
            }
            continue;
        }
        const trimmed = std.mem.trimEnd(u8, pfx, "/");
        const exact = std.mem.eql(u8, full_path, trimmed);
        const child = full_path.len > trimmed.len and std.mem.startsWith(u8, full_path, trimmed) and full_path[trimmed.len] == '/';
        if ((exact or child) and trimmed.len > best_len) {
            best_idx = i;
            best_len = trimmed.len;
        }
    }

    const idx = best_idx orelse return null;
    const matched = backends[idx];
    if (std.mem.eql(u8, matched.mount_prefix, "/")) {
        const rel = std.mem.trimStart(u8, full_path, "/");
        return .{ .backend_id = matched.backend_id, .rel_path = rel };
    }
    const trimmed = std.mem.trimEnd(u8, matched.mount_prefix, "/");
    if (full_path.len <= trimmed.len) {
        return .{ .backend_id = matched.backend_id, .rel_path = "" };
    }
    return .{ .backend_id = matched.backend_id, .rel_path = full_path[trimmed.len + 1 ..] };
}

fn mapRbacErr(e: rbac.RbacError) errors.Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.PermissionDenied, error.PolicyRollback => error.PermissionDenied,
        error.InvalidSignature, error.ChecksumMismatch, error.Truncated, error.TrailingBytes, error.UnsupportedVersion, error.MalformedPolicy => error.Corrupt,
    };
}

fn mapCfgErr(e: backend_mod.ConfigError) errors.Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Corrupt,
    };
}

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");
const log = @import("../core/log.zig");

test "ControlPlane: admin registers Local + NFS + RustFS S3 backends; non-admin & forged TiKV records are refused loud" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x01));
    const client_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x02));

    const cp = ControlPlane.init(gpa, kv.metaStore(), 1, root_kp.public_key.toBytes());
    try cp.initCluster(io, root_kp, &.{.{
        .id = 100,
        .name = "compute-client",
        .pubkey = client_kp.public_key.toBytes(),
        .perms = rbac.ROLE_CLIENT_RW,
    }}, now);

    // 1. Cluster root registers 3 federated backends: Local FS, Mounted NFS, and RustFS S3!
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 1,
        .kind = .mounted,
        .name = "local-fs",
        .mount_prefix = "/local",
        .target = "/var/lib/dgfs-local",
    }, now);
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 2,
        .kind = .mounted,
        .name = "nfs-mounted",
        .mount_prefix = "/nfs",
        .target = "/mnt/nfs-backend",
    }, now);
    try cp.addBackend(io, root_kp, rbac.ROOT_ADMIN_ID, .{
        .backend_id = 3,
        .kind = .s3,
        .name = "rustfs-obj",
        .mount_prefix = "/s3",
        .target = "http://dgfs-rustfs:9000/dgfs-s3",
    }, now);

    // 2. Non-admin `client-rw` CANNOT add a backend!
    try testing.expectError(error.PermissionDenied, cp.addBackend(io, client_kp, 100, .{
        .backend_id = 4,
        .kind = .mounted,
        .name = "sneaky",
        .mount_prefix = "/sneaky",
        .target = "/tmp/sneaky",
    }, now));

    // 3. Honest mounts verify all 3 backends and route paths cleanly.
    var policy = try cp.loadVerifiedPolicy(io, 1, now);
    defer policy.deinit(gpa);
    var backends = try cp.loadVerifiedBackends(io, &policy, now);
    defer {
        for (backends.items) |b| b.deinit(gpa);
        backends.deinit(gpa);
    }
    try testing.expectEqual(@as(usize, 3), backends.items.len);

    const r1 = routePathToBackend(backends.items, "/local/models/a.bin").?;
    try testing.expectEqual(@as(u32, 1), r1.backend_id);
    try testing.expectEqualStrings("models/a.bin", r1.rel_path);

    const r2 = routePathToBackend(backends.items, "/nfs/shared/report.csv").?;
    try testing.expectEqual(@as(u32, 2), r2.backend_id);
    try testing.expectEqualStrings("shared/report.csv", r2.rel_path);

    const r3 = routePathToBackend(backends.items, "/s3/archive/ckpt.pt").?;
    try testing.expectEqual(@as(u32, 3), r3.backend_id);
    try testing.expectEqualStrings("archive/ckpt.pt", r3.rel_path);

    try testing.expect(routePathToBackend(backends.items, "/local-other/x") == null);

    // 4. Even if a rogue client writes directly to TiKV bypassing the CLI,
    //    `loadVerifiedBackends` catches the unauthorized record loud!
    {
        const rogue_payload = try (backend_mod.BackendConfig{
            .backend_id = 99,
            .kind = .mounted,
            .name = "rogue",
            .mount_prefix = "/rogue",
            .target = "/etc",
        }).encode(gpa);
        defer gpa.free(rogue_payload);
        const rogue_signed = try rbac.signControlRecord(gpa, client_kp, 100, 1, rbac.PERM_BACKEND_ADMIN, now, rogue_payload);
        defer gpa.free(rogue_signed);

        var raw_tx = try kv.metaStore().begin(io, .{});
        const rk = keyspace.backendRegistryKey(1, 99);
        try raw_tx.put(&rk, rogue_signed);
        _ = try raw_tx.commit();
    }
    rbac.stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PermissionDenied, cp.loadVerifiedBackends(io, &policy, now));
    try log.testing.expectAllFired();
}
