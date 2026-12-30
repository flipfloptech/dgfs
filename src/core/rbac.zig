//! Cluster & Namespace RBAC + Ed25519 Signed Control Plane (decision 0003;
//! charter §5.2, §9, §10).
//!
//! Because `dgfs` mounts connect directly to TiKV (no MDS gatekeeper), every
//! control-plane mutation (`add/remove backend`, `set conflict policy`,
//! `set quota`, `update RBAC policy`) MUST be wrapped in a `SignedControlEnvelope`
//! signed with an authorized principal's Ed25519 private key.
//!
//! Every mount pins the Cluster Root Public Key from its bootstrap config,
//! verifies `RbacPolicyRecord` (enforcing monotonic `policy_epoch` anti-rollback),
//! and verifies every control-plane record loaded from TiKV:
//!   - A `client-rw` mount or `storage-operator` CANNOT add or remove backends
//!     even with direct TiKV network access — unsigned or under-privileged
//!     records are rejected loud and fire `security_unauthorized_control_record`.
//!   - Zero overhead on POSIX read/write/stat hot paths (verified once on load /
//!     epoch refresh and published via immutable snapshot).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const checksum = @import("checksum.zig");
const counters = @import("counters.zig");
const fuzzkit = @import("fuzzkit.zig");
const log = @import("log.zig");

pub const stats = struct {
    pub var security_unauthorized_control_record: counters.Tripwire = .init("security_unauthorized_control_record");
    pub var rbac_denials: counters.ShardedCounter = .{};
    pub var rbac_verifications: counters.ShardedCounter = .{};
};

// ---------------------------------------------------------------------------
// Capability bitmask & built-in role presets
// ---------------------------------------------------------------------------

pub const PERM_MOUNT_RO: u64 = 1 << 0;
pub const PERM_MOUNT_RW: u64 = 1 << 1;
pub const PERM_BACKEND_ADMIN: u64 = 1 << 2;
pub const PERM_POLICY_ADMIN: u64 = 1 << 3;
pub const PERM_QUOTA_ADMIN: u64 = 1 << 4;
pub const PERM_RBAC_ADMIN: u64 = 1 << 5;
pub const PERM_OPS_ADMIN: u64 = 1 << 6;
pub const PERM_WEBUI_VIEW: u64 = 1 << 7;
pub const PERM_WEBUI_FILES: u64 = 1 << 8;
pub const PERM_WEBUI_ADMIN: u64 = 1 << 9;

pub const PERM_ALL: u64 = (1 << 10) - 1;

pub const ROLE_CLUSTER_ADMIN: u64 = PERM_ALL;
pub const ROLE_STORAGE_OPERATOR: u64 =
    PERM_MOUNT_RO | PERM_MOUNT_RW | PERM_POLICY_ADMIN | PERM_QUOTA_ADMIN |
    PERM_OPS_ADMIN | PERM_WEBUI_VIEW | PERM_WEBUI_FILES | PERM_WEBUI_ADMIN;
pub const ROLE_CLIENT_RW: u64 = PERM_MOUNT_RO | PERM_MOUNT_RW | PERM_WEBUI_VIEW | PERM_WEBUI_FILES;
pub const ROLE_CLIENT_RO: u64 = PERM_MOUNT_RO | PERM_WEBUI_VIEW;
pub const ROLE_AUDITOR: u64 = PERM_WEBUI_VIEW;

/// Reserved `signer_id` for the Cluster Root Admin Ed25519 key pinned at bootstrap.
pub const ROOT_ADMIN_ID: u64 = 0;

pub fn parseRoleName(name: []const u8) ?u64 {
    if (std.ascii.eqlIgnoreCase(name, "cluster-admin")) return ROLE_CLUSTER_ADMIN;
    if (std.ascii.eqlIgnoreCase(name, "storage-operator")) return ROLE_STORAGE_OPERATOR;
    if (std.ascii.eqlIgnoreCase(name, "client-rw")) return ROLE_CLIENT_RW;
    if (std.ascii.eqlIgnoreCase(name, "client-ro")) return ROLE_CLIENT_RO;
    if (std.ascii.eqlIgnoreCase(name, "auditor")) return ROLE_AUDITOR;
    return null;
}

// ---------------------------------------------------------------------------
// Principals & Policy Table (in-memory + canonical wire codec)
// ---------------------------------------------------------------------------

pub const MAX_PRINCIPALS: usize = 4096;
pub const MAX_PRINCIPAL_NAME: usize = 64;
pub const MAX_PREFIXES_PER_PRINCIPAL: usize = 32;
pub const MAX_BACKENDS_PER_PRINCIPAL: usize = 64;
pub const MAX_PREFIX_LEN: usize = 512;

pub const Principal = struct {
    id: u64,
    name: []const u8,
    pubkey: [Ed25519.PublicKey.encoded_length]u8,
    perms: u64,
    /// Expiry UNIX nanoseconds (`0` = never expires).
    not_after_ns: i64 = 0,
    revoked: bool = false,
    /// Optional backend ID allow-list (empty = unrestricted).
    allowed_backends: []const u32 = &.{},
    /// Optional namespace path prefix allow-list (empty = unrestricted).
    allowed_prefixes: []const []const u8 = &.{},

    pub fn isActive(self: Principal, now_ns: i64) bool {
        if (self.revoked) return false;
        if (self.not_after_ns != 0 and now_ns > self.not_after_ns) return false;
        return true;
    }

    pub fn hasPerm(self: Principal, perm: u64, now_ns: i64) bool {
        return self.isActive(now_ns) and (self.perms & perm) == perm;
    }

    pub fn allowsBackend(self: Principal, backend_id: u32) bool {
        if (self.allowed_backends.len == 0) return true;
        for (self.allowed_backends) |b| if (b == backend_id) return true;
        return false;
    }

    /// `/` boundary-aware prefix match so `/datasets/team-a` allows
    /// `/datasets/team-a` and `/datasets/team-a/x` but DENIES `/datasets/team-a2`.
    pub fn allowsPath(self: Principal, path: []const u8) bool {
        if (self.allowed_prefixes.len == 0) return true;
        for (self.allowed_prefixes) |pfx| {
            if (std.mem.eql(u8, pfx, "/")) return true;
            const trimmed = std.mem.trimEnd(u8, pfx, "/");
            if (std.mem.eql(u8, path, trimmed)) return true;
            if (path.len > trimmed.len and
                std.mem.startsWith(u8, path, trimmed) and
                path[trimmed.len] == '/')
            {
                return true;
            }
        }
        return false;
    }
};

pub const OwnedPrincipal = struct {
    id: u64,
    name: []u8,
    pubkey: [Ed25519.PublicKey.encoded_length]u8,
    perms: u64,
    not_after_ns: i64 = 0,
    revoked: bool = false,
    allowed_backends: []u32 = &.{},
    allowed_prefixes: [][]u8 = &.{},

    pub fn view(self: OwnedPrincipal) Principal {
        return .{
            .id = self.id,
            .name = self.name,
            .pubkey = self.pubkey,
            .perms = self.perms,
            .not_after_ns = self.not_after_ns,
            .revoked = self.revoked,
            .allowed_backends = self.allowed_backends,
            .allowed_prefixes = self.allowed_prefixes,
        };
    }

    pub fn deinit(self: OwnedPrincipal, gpa: Allocator) void {
        gpa.free(self.name);
        if (self.allowed_backends.len > 0) gpa.free(self.allowed_backends);
        if (self.allowed_prefixes.len > 0) {
            for (self.allowed_prefixes) |p| gpa.free(p);
            gpa.free(self.allowed_prefixes);
        }
    }
};

pub const PolicyTable = struct {
    root_pubkey: [Ed25519.PublicKey.encoded_length]u8,
    policy_epoch: u64,
    principals: []OwnedPrincipal = &.{},

    pub fn initRootOnly(root_pubkey: [Ed25519.PublicKey.encoded_length]u8) PolicyTable {
        return .{ .root_pubkey = root_pubkey, .policy_epoch = 0, .principals = &.{} };
    }

    pub fn deinit(self: *PolicyTable, gpa: Allocator) void {
        for (self.principals) |p| p.deinit(gpa);
        if (self.principals.len > 0) gpa.free(self.principals);
        self.principals = &.{};
    }

    pub fn findPrincipal(self: *const PolicyTable, principal_id: u64) ?Principal {
        if (principal_id == ROOT_ADMIN_ID) {
            return .{
                .id = ROOT_ADMIN_ID,
                .name = "cluster-root",
                .pubkey = self.root_pubkey,
                .perms = ROLE_CLUSTER_ADMIN,
            };
        }
        for (self.principals) |p| {
            if (p.id == principal_id) return p.view();
        }
        return null;
    }

    /// Check whether `principal_id` holds `required_perm` right now.
    pub fn authorize(self: *const PolicyTable, principal_id: u64, required_perm: u64, now_ns: i64) error{PermissionDenied}!void {
        const p = self.findPrincipal(principal_id) orelse {
            stats.rbac_denials.inc();
            return error.PermissionDenied;
        };
        if (!p.hasPerm(required_perm, now_ns)) {
            stats.rbac_denials.inc();
            return error.PermissionDenied;
        }
    }

    /// Check capability + optional backend ID + optional namespace path prefix.
    pub fn authorizeAccess(
        self: *const PolicyTable,
        principal_id: u64,
        required_perm: u64,
        path: ?[]const u8,
        backend_id: ?u32,
        now_ns: i64,
    ) error{PermissionDenied}!void {
        const p = self.findPrincipal(principal_id) orelse {
            stats.rbac_denials.inc();
            return error.PermissionDenied;
        };
        if (!p.hasPerm(required_perm, now_ns)) {
            stats.rbac_denials.inc();
            return error.PermissionDenied;
        }
        if (backend_id) |bid| {
            if (!p.allowsBackend(bid)) {
                stats.rbac_denials.inc();
                return error.PermissionDenied;
            }
        }
        if (path) |pth| {
            if (!p.allowsPath(pth)) {
                stats.rbac_denials.inc();
                return error.PermissionDenied;
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Canonical PolicyTable wire codec (stored inside a SignedControlEnvelope)
// ---------------------------------------------------------------------------

pub const RbacError = error{
    Truncated,
    TrailingBytes,
    UnsupportedVersion,
    ChecksumMismatch,
    MalformedPolicy,
    InvalidSignature,
    PermissionDenied,
    PolicyRollback,
    OutOfMemory,
};

pub const POLICY_FORMAT_VERSION: u8 = 1;

const PolicyHeaderWire = extern struct {
    version: u8,
    reserved0: [3]u8,
    count_le: [4]u8,
    policy_epoch_le: [8]u8,
    root_pubkey: [32]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(PolicyHeaderWire) == 56);
    std.debug.assert(@offsetOf(PolicyHeaderWire, "csum_le") == 48);
}

pub fn encodePolicy(gpa: Allocator, root_pubkey: [32]u8, policy_epoch: u64, principals: []const Principal) RbacError![]u8 {
    if (principals.len > MAX_PRINCIPALS) return error.MalformedPolicy;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    var hdr: PolicyHeaderWire = .{
        .version = POLICY_FORMAT_VERSION,
        .reserved0 = @splat(0),
        .count_le = intToLe(u32, @intCast(principals.len)),
        .policy_epoch_le = intToLe(u64, policy_epoch),
        .root_pubkey = root_pubkey,
        .csum_le = @splat(0),
    };
    try out.appendSlice(gpa, std.mem.asBytes(&hdr));

    for (principals) |p| {
        if (p.id == ROOT_ADMIN_ID) return error.MalformedPolicy;
        if (p.name.len == 0 or p.name.len > MAX_PRINCIPAL_NAME) return error.MalformedPolicy;
        if (p.allowed_backends.len > MAX_BACKENDS_PER_PRINCIPAL) return error.MalformedPolicy;
        if (p.allowed_prefixes.len > MAX_PREFIXES_PER_PRINCIPAL) return error.MalformedPolicy;

        try out.appendSlice(gpa, &intToLe(u64, p.id));
        try out.appendSlice(gpa, &p.pubkey);
        try out.appendSlice(gpa, &intToLe(u64, p.perms));
        try out.appendSlice(gpa, &intToLe(i64, p.not_after_ns));
        try out.append(gpa, if (p.revoked) 1 else 0);
        try out.append(gpa, @intCast(p.name.len));
        try out.append(gpa, @intCast(p.allowed_backends.len));
        try out.append(gpa, @intCast(p.allowed_prefixes.len));
        try out.appendSlice(gpa, p.name);
        for (p.allowed_backends) |bid| try out.appendSlice(gpa, &intToLe(u32, bid));
        for (p.allowed_prefixes) |pfx| {
            if (pfx.len == 0 or pfx.len > MAX_PREFIX_LEN) return error.MalformedPolicy;
            try out.appendSlice(gpa, &intToLe(u16, @intCast(pfx.len)));
            try out.appendSlice(gpa, pfx);
        }
    }

    const owned = try out.toOwnedSlice(gpa);
    checksum.stamp(owned, @offsetOf(PolicyHeaderWire, "csum_le"));
    return owned;
}

pub fn decodePolicy(gpa: Allocator, bytes: []const u8) RbacError!PolicyTable {
    if (bytes.len < @sizeOf(PolicyHeaderWire)) return error.Truncated;
    if (!checksum.verify(bytes, @offsetOf(PolicyHeaderWire, "csum_le"))) return error.ChecksumMismatch;

    var hdr: PolicyHeaderWire = undefined;
    @memcpy(std.mem.asBytes(&hdr), bytes[0..@sizeOf(PolicyHeaderWire)]);
    if (hdr.version != POLICY_FORMAT_VERSION) return error.UnsupportedVersion;
    if (hdr.reserved0[0] != 0 or hdr.reserved0[1] != 0 or hdr.reserved0[2] != 0) return error.MalformedPolicy;

    const count: usize = leToInt(u32, hdr.count_le);
    if (count > MAX_PRINCIPALS) return error.MalformedPolicy;
    // Minimum per-principal wire size is 60 bytes; fail fast before allocating!
    if (bytes.len - @sizeOf(PolicyHeaderWire) < count * 60) return error.Truncated;

    var list: std.ArrayList(OwnedPrincipal) = .empty;
    errdefer {
        for (list.items) |p| p.deinit(gpa);
        list.deinit(gpa);
    }

    var pos: usize = @sizeOf(PolicyHeaderWire);
    for (0..count) |_| {
        if (bytes.len - pos < 60) return error.Truncated;
        const id = std.mem.readInt(u64, bytes[pos..][0..8], .little);
        pos += 8;
        if (id == ROOT_ADMIN_ID) return error.MalformedPolicy;
        const pubkey = bytes[pos..][0..32].*;
        pos += 32;
        const perms = std.mem.readInt(u64, bytes[pos..][0..8], .little);
        pos += 8;
        const not_after_ns = std.mem.readInt(i64, bytes[pos..][0..8], .little);
        pos += 8;
        const rev_byte = bytes[pos];
        if (rev_byte > 1) return error.MalformedPolicy;
        const revoked = rev_byte == 1;
        const name_len: usize = bytes[pos + 1];
        const be_count: usize = bytes[pos + 2];
        const pfx_count: usize = bytes[pos + 3];
        pos += 4;

        if (name_len == 0 or name_len > MAX_PRINCIPAL_NAME) return error.MalformedPolicy;
        if (be_count > MAX_BACKENDS_PER_PRINCIPAL or pfx_count > MAX_PREFIXES_PER_PRINCIPAL) return error.MalformedPolicy;
        if (bytes.len - pos < name_len + be_count * 4) return error.Truncated;

        const name = try gpa.dupe(u8, bytes[pos..][0..name_len]);
        errdefer gpa.free(name);
        pos += name_len;

        const backends: []u32 = if (be_count > 0) try gpa.alloc(u32, be_count) else &.{};
        errdefer if (backends.len > 0) gpa.free(backends);
        for (0..be_count) |bi| {
            backends[bi] = std.mem.readInt(u32, bytes[pos..][0..4], .little);
            pos += 4;
        }

        const prefixes: [][]u8 = if (pfx_count > 0) try gpa.alloc([]u8, pfx_count) else &.{};
        var pfx_built: usize = 0;
        errdefer {
            for (prefixes[0..pfx_built]) |p| gpa.free(p);
            if (prefixes.len > 0) gpa.free(prefixes);
        }
        for (0..pfx_count) |pi| {
            if (bytes.len - pos < 2) return error.Truncated;
            const plen: usize = std.mem.readInt(u16, bytes[pos..][0..2], .little);
            pos += 2;
            if (plen == 0 or plen > MAX_PREFIX_LEN) return error.MalformedPolicy;
            if (bytes.len - pos < plen) return error.Truncated;
            prefixes[pi] = try gpa.dupe(u8, bytes[pos..][0..plen]);
            pfx_built += 1;
            pos += plen;
        }

        try list.append(gpa, .{
            .id = id,
            .name = name,
            .pubkey = pubkey,
            .perms = perms,
            .not_after_ns = not_after_ns,
            .revoked = revoked,
            .allowed_backends = backends,
            .allowed_prefixes = prefixes,
        });
    }
    if (pos != bytes.len) return error.TrailingBytes;

    return .{
        .root_pubkey = hdr.root_pubkey,
        .policy_epoch = leToInt(u64, hdr.policy_epoch_le),
        .principals = try list.toOwnedSlice(gpa),
    };
}

// ---------------------------------------------------------------------------
// Cryptographic `SignedControlEnvelope` (Ed25519 + sqzhash128 + epoch fence)
// ---------------------------------------------------------------------------

pub const ENVELOPE_VERSION: u8 = 1;
const SIGN_DOMAIN = "DGFS CTRL01";

pub const SignedEnvelopeWire = extern struct {
    version: u8,
    reserved0: [3]u8,
    payload_len_le: [4]u8,
    required_perm_le: [8]u8,
    policy_epoch_le: [8]u8,
    signer_id_le: [8]u8,
    signed_at_ns_le: [8]u8,
    signature: [Ed25519.Signature.encoded_length]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(SignedEnvelopeWire) == 112);
    std.debug.assert(@offsetOf(SignedEnvelopeWire, "csum_le") == 104);
}

pub const VerifiedControl = struct {
    signer_id: u64,
    policy_epoch: u64,
    required_perm: u64,
    signed_at_ns: i64,
    payload: []const u8,
};

fn buildSigningTranscript(
    gpa: Allocator,
    required_perm: u64,
    policy_epoch: u64,
    signer_id: u64,
    signed_at_ns: i64,
    payload: []const u8,
) Allocator.Error![]u8 {
    const total = SIGN_DOMAIN.len + 32 + payload.len;
    var buf = try gpa.alloc(u8, total);
    var pos: usize = 0;
    @memcpy(buf[pos..][0..SIGN_DOMAIN.len], SIGN_DOMAIN);
    pos += SIGN_DOMAIN.len;
    @memcpy(buf[pos..][0..8], &intToLe(u64, required_perm));
    pos += 8;
    @memcpy(buf[pos..][0..8], &intToLe(u64, policy_epoch));
    pos += 8;
    @memcpy(buf[pos..][0..8], &intToLe(u64, signer_id));
    pos += 8;
    @memcpy(buf[pos..][0..8], &intToLe(i64, signed_at_ns));
    pos += 8;
    @memcpy(buf[pos..][0..payload.len], payload);
    return buf;
}

/// Sign a control-plane record payload (`BackendRegistryRecord`, `PolicyTable`,
/// `QuotaRecord`, `NsConfig`) using the caller's Ed25519 keypair.
pub fn signControlRecord(
    gpa: Allocator,
    keypair: Ed25519.KeyPair,
    signer_id: u64,
    policy_epoch: u64,
    required_perm: u64,
    signed_at_ns: i64,
    payload: []const u8,
) RbacError![]u8 {
    if (payload.len > std.math.maxInt(u32)) return error.MalformedPolicy;
    const transcript = try buildSigningTranscript(gpa, required_perm, policy_epoch, signer_id, signed_at_ns, payload);
    defer gpa.free(transcript);

    const sig = keypair.sign(transcript, null) catch return error.InvalidSignature;

    const total = @sizeOf(SignedEnvelopeWire) + payload.len;
    const out = try gpa.alloc(u8, total);
    var hdr: SignedEnvelopeWire = .{
        .version = ENVELOPE_VERSION,
        .reserved0 = @splat(0),
        .payload_len_le = intToLe(u32, @intCast(payload.len)),
        .required_perm_le = intToLe(u64, required_perm),
        .policy_epoch_le = intToLe(u64, policy_epoch),
        .signer_id_le = intToLe(u64, signer_id),
        .signed_at_ns_le = intToLe(i64, signed_at_ns),
        .signature = sig.toBytes(),
        .csum_le = @splat(0),
    };
    @memcpy(out[0..@sizeOf(SignedEnvelopeWire)], std.mem.asBytes(&hdr));
    @memcpy(out[@sizeOf(SignedEnvelopeWire)..], payload);
    checksum.stamp(out, @offsetOf(SignedEnvelopeWire, "csum_le"));
    return out;
}

pub const DecodedEnvelope = struct {
    required_perm: u64,
    policy_epoch: u64,
    signer_id: u64,
    signed_at_ns: i64,
    signature: [Ed25519.Signature.encoded_length]u8,
    payload: []const u8,
};

/// Canonical total parser for `SignedControlEnvelope` (checks framing + `sqzhash128`).
pub fn decodeEnvelope(bytes: []const u8) RbacError!DecodedEnvelope {
    if (bytes.len < @sizeOf(SignedEnvelopeWire)) return error.Truncated;
    if (!checksum.verify(bytes, @offsetOf(SignedEnvelopeWire, "csum_le"))) return error.ChecksumMismatch;

    var hdr: SignedEnvelopeWire = undefined;
    @memcpy(std.mem.asBytes(&hdr), bytes[0..@sizeOf(SignedEnvelopeWire)]);
    if (hdr.version != ENVELOPE_VERSION) return error.UnsupportedVersion;
    if (hdr.reserved0[0] != 0 or hdr.reserved0[1] != 0 or hdr.reserved0[2] != 0) return error.MalformedPolicy;

    const payload_len: usize = leToInt(u32, hdr.payload_len_le);
    if (bytes.len - @sizeOf(SignedEnvelopeWire) < payload_len) return error.Truncated;
    if (bytes.len - @sizeOf(SignedEnvelopeWire) > payload_len) return error.TrailingBytes;

    return .{
        .required_perm = leToInt(u64, hdr.required_perm_le),
        .policy_epoch = leToInt(u64, hdr.policy_epoch_le),
        .signer_id = leToInt(u64, hdr.signer_id_le),
        .signed_at_ns = leToInt(i64, hdr.signed_at_ns_le),
        .signature = hdr.signature,
        .payload = bytes[@sizeOf(SignedEnvelopeWire)..][0..payload_len],
    };
}

/// Verify a `SignedControlEnvelope` against the active verified `PolicyTable`.
/// Enforces:
///   1. Structural checksum & canonical framing
///   2. `policy_epoch >= min_policy_epoch` (anti-rollback against revoked keys)
///   3. Signer exists, is non-revoked, unexpired, and possesses `expected_perm`
///   4. Envelope declares `required_perm == expected_perm` (no cross-record replay!)
///   5. Strict cofactorless Ed25519 signature verification (`verifyStrict`).
/// Any authorization or signature violation fires `security_unauthorized_control_record`.
pub fn verifyControlRecord(
    gpa: Allocator,
    policy: *const PolicyTable,
    bytes: []const u8,
    expected_perm: u64,
    min_policy_epoch: u64,
    now_ns: i64,
) RbacError!VerifiedControl {
    const env = try decodeEnvelope(bytes);
    const required_perm = env.required_perm;
    const policy_epoch = env.policy_epoch;
    const signer_id = env.signer_id;
    const signed_at_ns = env.signed_at_ns;
    const payload = env.payload;

    if (policy_epoch < min_policy_epoch) {
        stats.security_unauthorized_control_record.fire("control-plane record failed monotonic policy_epoch anti-rollback check");
        return error.PolicyRollback;
    }
    if (required_perm != expected_perm) {
        stats.security_unauthorized_control_record.fire("control-plane record signed for mismatched capability");
        return error.PermissionDenied;
    }

    const principal = policy.findPrincipal(signer_id) orelse {
        stats.security_unauthorized_control_record.fire("control-plane record signed by unknown principal");
        return error.PermissionDenied;
    };
    if (!principal.hasPerm(expected_perm, now_ns)) {
        stats.security_unauthorized_control_record.fire("control-plane record signed by revoked, expired, or under-privileged principal");
        return error.PermissionDenied;
    }

    const pubkey = Ed25519.PublicKey.fromBytes(principal.pubkey) catch {
        stats.security_unauthorized_control_record.fire("control-plane signer has non-canonical Ed25519 public key");
        return error.InvalidSignature;
    };
    const sig = Ed25519.Signature.fromBytes(env.signature);
    const transcript = try buildSigningTranscript(gpa, required_perm, policy_epoch, signer_id, signed_at_ns, payload);
    defer gpa.free(transcript);

    sig.verifyStrict(transcript, pubkey) catch {
        stats.security_unauthorized_control_record.fire("control-plane record failed strict Ed25519 signature verification");
        return error.InvalidSignature;
    };

    stats.rbac_verifications.inc();
    return .{
        .signer_id = signer_id,
        .policy_epoch = policy_epoch,
        .required_perm = required_perm,
        .signed_at_ns = signed_at_ns,
        .payload = payload,
    };
}

/// Verify and load an updated `PolicyTable` signed by Root Admin or `PERM_RBAC_ADMIN`,
/// enforcing strict epoch progression (`new_epoch > current.policy_epoch`) and
/// pinning `root_pubkey` immutable against tampering.
pub fn applySignedPolicyUpdate(
    gpa: Allocator,
    current: *const PolicyTable,
    signed_bytes: []const u8,
    now_ns: i64,
) RbacError!PolicyTable {
    const verified = try verifyControlRecord(gpa, current, signed_bytes, PERM_RBAC_ADMIN, current.policy_epoch + 1, now_ns);
    var next = try decodePolicy(gpa, verified.payload);
    errdefer next.deinit(gpa);
    if (!std.mem.eql(u8, &next.root_pubkey, &current.root_pubkey)) {
        stats.security_unauthorized_control_record.fire("signed RBAC policy attempted to alter pinned cluster root pubkey");
        return error.PermissionDenied;
    }
    if (next.policy_epoch != verified.policy_epoch) {
        stats.security_unauthorized_control_record.fire("signed RBAC policy epoch mismatch between envelope and payload");
        return error.PolicyRollback;
    }
    return next;
}

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

fn leToInt(comptime T: type, bytes: [@sizeOf(T)]u8) T {
    return std.mem.readInt(T, &bytes, .little);
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "RBAC cryptographic control plane: only PERM_BACKEND_ADMIN can sign backends; client-rw and storage-operator are refused loud" {
    const gpa = testing.allocator;
    const now: i64 = 1_700_000_000_000_000_000;

    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x11));
    const ops_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x22));
    const client_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x33));
    const admin2_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x44));

    var bootstrap = PolicyTable.initRootOnly(root_kp.public_key.toBytes());
    defer bootstrap.deinit(gpa);

    // 1. Root admin publishes epoch 1 RBAC policy granting roles & scoped prefixes.
    const principals_v1 = [_]Principal{
        .{
            .id = 10,
            .name = "ops-1",
            .pubkey = ops_kp.public_key.toBytes(),
            .perms = ROLE_STORAGE_OPERATOR,
        },
        .{
            .id = 20,
            .name = "compute-node-1",
            .pubkey = client_kp.public_key.toBytes(),
            .perms = ROLE_CLIENT_RW,
            .allowed_backends = &.{ 1, 2 },
            .allowed_prefixes = &.{"/datasets/team-a"},
        },
        .{
            .id = 30,
            .name = "admin-2",
            .pubkey = admin2_kp.public_key.toBytes(),
            .perms = ROLE_CLUSTER_ADMIN,
        },
    };
    const pol_v1_payload = try encodePolicy(gpa, root_kp.public_key.toBytes(), 1, &principals_v1);
    defer gpa.free(pol_v1_payload);
    const pol_v1_signed = try signControlRecord(gpa, root_kp, ROOT_ADMIN_ID, 1, PERM_RBAC_ADMIN, now, pol_v1_payload);
    defer gpa.free(pol_v1_signed);

    var policy = try applySignedPolicyUpdate(gpa, &bootstrap, pol_v1_signed, now);
    defer policy.deinit(gpa);
    try testing.expectEqual(@as(u64, 1), policy.policy_epoch);

    // 2. Delegated admin-2 CAN sign a Backend addition (`PERM_BACKEND_ADMIN`).
    const add_s3_signed = try signControlRecord(gpa, admin2_kp, 30, 1, PERM_BACKEND_ADMIN, now, "backend:rustfs:s3://dgfs-s3");
    defer gpa.free(add_s3_signed);
    const verified_be = try verifyControlRecord(gpa, &policy, add_s3_signed, PERM_BACKEND_ADMIN, 1, now);
    try testing.expectEqualStrings("backend:rustfs:s3://dgfs-s3", verified_be.payload);

    // 3. `storage-operator` CAN sign a quota update (`PERM_QUOTA_ADMIN`),
    //    but CANNOT add a backend (`PERM_BACKEND_ADMIN`)!
    const quota_signed = try signControlRecord(gpa, ops_kp, 10, 1, PERM_QUOTA_ADMIN, now, "quota:uid=1000:10TiB");
    defer gpa.free(quota_signed);
    _ = try verifyControlRecord(gpa, &policy, quota_signed, PERM_QUOTA_ADMIN, 1, now);

    const illegal_be_by_ops = try signControlRecord(gpa, ops_kp, 10, 1, PERM_BACKEND_ADMIN, now, "rogue-backend");
    defer gpa.free(illegal_be_by_ops);
    const before_tw = stats.security_unauthorized_control_record.load();
    stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PermissionDenied, verifyControlRecord(gpa, &policy, illegal_be_by_ops, PERM_BACKEND_ADMIN, 1, now));
    try log.testing.expectAllFired();

    // 4. `client-rw` CANNOT add a backend, AND is restricted to allowed prefixes & backends!
    const illegal_be_by_client = try signControlRecord(gpa, client_kp, 20, 1, PERM_BACKEND_ADMIN, now, "rogue-client-backend");
    defer gpa.free(illegal_be_by_client);
    stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PermissionDenied, verifyControlRecord(gpa, &policy, illegal_be_by_client, PERM_BACKEND_ADMIN, 1, now));
    try log.testing.expectAllFired();

    try policy.authorizeAccess(20, PERM_MOUNT_RW, "/datasets/team-a/weights.bin", 1, now);
    try testing.expectError(error.PermissionDenied, policy.authorizeAccess(20, PERM_MOUNT_RW, "/datasets/team-a-secret/x", 1, now));
    try testing.expectError(error.PermissionDenied, policy.authorizeAccess(20, PERM_MOUNT_RW, "/datasets/team-a/x", 99, now));
    try testing.expectError(error.PermissionDenied, policy.authorizeAccess(20, PERM_BACKEND_ADMIN, null, null, now));

    // 5. Tampering with 1 byte of signed payload or signature fails strict verification!
    var tampered = try gpa.dupe(u8, add_s3_signed);
    defer gpa.free(tampered);
    tampered[tampered.len - 1] ^= 0x01;
    checksum.stamp(tampered, @offsetOf(SignedEnvelopeWire, "csum_le")); // even if attacker recomputes checksum!
    stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.InvalidSignature, verifyControlRecord(gpa, &policy, tampered, PERM_BACKEND_ADMIN, 1, now));
    try log.testing.expectAllFired();

    // 6. Revoking admin-2 at epoch 2 immediately invalidates admin-2 and blocks epoch-1 rollback!
    const principals_v2 = [_]Principal{
        .{
            .id = 30,
            .name = "admin-2",
            .pubkey = admin2_kp.public_key.toBytes(),
            .perms = ROLE_CLUSTER_ADMIN,
            .revoked = true,
        },
    };
    const pol_v2_payload = try encodePolicy(gpa, root_kp.public_key.toBytes(), 2, &principals_v2);
    defer gpa.free(pol_v2_payload);
    const pol_v2_signed = try signControlRecord(gpa, root_kp, ROOT_ADMIN_ID, 2, PERM_RBAC_ADMIN, now, pol_v2_payload);
    defer gpa.free(pol_v2_signed);

    var policy2 = try applySignedPolicyUpdate(gpa, &policy, pol_v2_signed, now);
    defer policy2.deinit(gpa);

    // Revoked admin-2 signing at epoch 2 is refused!
    const revoked_be = try signControlRecord(gpa, admin2_kp, 30, 2, PERM_BACKEND_ADMIN, now, "after-revoke");
    defer gpa.free(revoked_be);
    stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PermissionDenied, verifyControlRecord(gpa, &policy2, revoked_be, PERM_BACKEND_ADMIN, 2, now));
    try log.testing.expectAllFired();

    // Replaying old epoch-1 policy fails PolicyRollback!
    stats.security_unauthorized_control_record.resetLogBudgetForTest();
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PolicyRollback, applySignedPolicyUpdate(gpa, &policy2, pol_v1_signed, now));
    try log.testing.expectAllFired();

    try testing.expectEqual(before_tw + 5, stats.security_unauthorized_control_record.load());
}

fn rbacDecodersFuzz(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];

    _ = decodeEnvelope(input) catch {};
    if (decodePolicy(gpa, input)) |*p| {
        var mut = p.*;
        mut.deinit(gpa);
    } else |_| {}
}

test "fuzz: RBAC policy decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, rbacDecodersFuzz, .{
        .corpus = &.{
            fuzzkit.slice(&.{ 1, 0, 0, 0, 0, 0, 0, 0 }),
            fuzzkit.slice("malformed-policy-record"),
        },
    });
}
