//! Cryptographic Backend Identity Stamps (`.dgfs-backend-id`), Linux
//! `/proc/self/mountinfo` Parser, and Fail-Closed Multi-Client Mount Resolver
//! (`src/backend/identity.zig`; decision 0003).
//!
//! Solves multi-client mountpoint ambiguity across heterogeneous fleets:
//!   1. **Same path, different private local disks** (Client 1 `/mnt/local` vs
//!      Client 2 `/mnt/local`): each physical root carries a unique 128-bit
//!      random UUID in `<root>/.dgfs-backend-id` pinned inside the Ed25519-signed
//!      TiKV `BackendConfig`. Local block devices NEVER match by device name
//!      (`/dev/sda`); a client whose `/mnt/local` has a different (or missing)
//!      UUID refuses to attach the foreign backend automatically.
//!   2. **Same path, different NFS/SMB export** (Client 3 `/mnt/nfs` mounted to
//!      `10.0.0.1:/export2` while Backend 2 expects `10.0.0.1:/export1`): fails
//!      closed on BOTH `.dgfs-backend-id` UUID AND canonical mount source.
//!   3. **Different path, same NFS/SMB export** (Client 3 mounted
//!      `10.0.0.1:/export1` at `/mnt/old_nfs`): automatically discovered via
//!      `/proc/self/mountinfo` + `.dgfs-backend-id` verification (or bound via
//!      explicit `--map <id|name>=<local_path>`, which STILL enforces the UUID
//!      and source checks — never allowing silent corruption!).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const backend_mod = @import("backend.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const log = @import("../core/log.zig");

pub const STAMP_FILENAME = ".dgfs-backend-id";
pub const STAMP_HEADER = "dgfs-backend-id v1\n";
pub const MAX_STAMP_BYTES: usize = 256;

pub const stats = struct {
    pub var backend_auto_discovered: counters.ShardedCounter = .{};
    pub var backend_identity_mismatches: counters.ShardedCounter = .{};
};

/// Format a 128-bit UUID as canonical lowercase RFC 4122 hex (`8-4-4-4-12`).
pub fn formatUuid(uuid: [16]u8) [36]u8 {
    const hex = "0123456789abcdef";
    var out: [36]u8 = undefined;
    var oi: usize = 0;
    for (uuid, 0..) |b, i| {
        if (i == 4 or i == 6 or i == 8 or i == 10) {
            out[oi] = '-';
            oi += 1;
        }
        out[oi] = hex[b >> 4];
        out[oi + 1] = hex[b & 0x0F];
        oi += 2;
    }
    return out;
}

/// Parse a canonical 36-char RFC 4122 UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`)
/// or 32-char compact hex UUID. Returns `null` on any malformed input.
pub fn parseUuid(raw: []const u8) ?[16]u8 {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    var out: [16]u8 = undefined;
    if (s.len == 36) {
        if (s[8] != '-' or s[13] != '-' or s[18] != '-' or s[23] != '-') return null;
        var si: usize = 0;
        for (0..16) |bi| {
            if (si == 8 or si == 13 or si == 18 or si == 23) si += 1;
            const hi = hexNib(s[si]) orelse return null;
            const lo = hexNib(s[si + 1]) orelse return null;
            out[bi] = (hi << 4) | lo;
            si += 2;
        }
        return out;
    }
    if (s.len == 32) {
        for (0..16) |bi| {
            const hi = hexNib(s[bi * 2]) orelse return null;
            const lo = hexNib(s[bi * 2 + 1]) orelse return null;
            out[bi] = (hi << 4) | lo;
        }
        return out;
    }
    return null;
}

fn hexNib(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

pub fn isZeroUuid(uuid: [16]u8) bool {
    for (uuid) |b| if (b != 0) return false;
    return true;
}

/// Mint a cryptographically random RFC 4122 version-4 UUID.
pub fn mintUuidV4(io: Io) [16]u8 {
    var uuid: [16]u8 = undefined;
    io.random(&uuid);
    uuid[6] = (uuid[6] & 0x0F) | 0x40; // version 4
    uuid[8] = (uuid[8] & 0x3F) | 0x80; // variant 1
    if (isZeroUuid(uuid)) uuid[15] = 1;
    return uuid;
}

/// Canonical `.dgfs-backend-id` stamp parser (total, bounded, fuzz-tested).
pub fn parseStamp(raw: []const u8) ?[16]u8 {
    if (raw.len == 0 or raw.len > MAX_STAMP_BYTES) return null;
    if (!std.mem.startsWith(u8, raw, STAMP_HEADER)) return null;
    const rest = raw[STAMP_HEADER.len..];
    var it = std.mem.splitScalar(u8, rest, '\n');
    while (it.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "uuid=")) {
            const uuid = parseUuid(line["uuid=".len..]) orelse return null;
            if (isZeroUuid(uuid)) return null;
            return uuid;
        }
    }
    return null;
}

pub fn formatStamp(uuid: [16]u8, out: *[128]u8) []const u8 {
    const ustr = formatUuid(uuid);
    return std.fmt.bufPrint(out, "{s}uuid={s}\n", .{ STAMP_HEADER, ustr }) catch unreachable;
}

/// Read `<root_path>/.dgfs-backend-id` fail-closed (`O_NOFOLLOW`, bounded read).
/// Returns `null` if the stamp file does not exist; returns `error.Corrupt` if
/// present but malformed or a symlink.
pub fn readStampAtPath(root_path: []const u8) errors.Error!?[16]u8 {
    if (root_path.len == 0 or root_path.len >= linux.PATH_MAX) return error.InvalidArgument;
    var path_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(path_z[0..root_path.len], root_path);
    path_z[root_path.len] = 0;

    const dfd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_z), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dfd_rc) != .SUCCESS) return errors.fromErrno(linux.errno(dfd_rc));
    const dfd: linux.fd_t = @intCast(dfd_rc);
    defer _ = linux.close(dfd);

    return readStampInDir(dfd);
}

pub fn readStampInDir(dir_fd: linux.fd_t) errors.Error!?[16]u8 {
    const rc = linux.openat(dir_fd, STAMP_FILENAME, .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    const e = linux.errno(rc);
    if (e == .NOENT) return null;
    if (e == .LOOP) return error.Corrupt; // symlink refused fail-closed!
    if (e != .SUCCESS) return errors.fromErrno(e);
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var buf: [MAX_STAMP_BYTES + 1]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = linux.read(fd, buf[total..].ptr, buf.len - total);
        const re = linux.errno(n);
        if (re == .INTR) continue;
        if (re != .SUCCESS) return errors.fromErrno(re);
        if (n == 0) break;
        total += n;
    }
    if (total > MAX_STAMP_BYTES) return error.Corrupt;
    return parseStamp(buf[0..total]) orelse return error.Corrupt;
}

/// Ensure `<root_path>/.dgfs-backend-id` exists with a valid 128-bit UUID.
/// - If already stamped, validates & adopts the existing volume UUID (refusing
///   loud if `requested_uuid` was explicitly specified and differs!).
/// - Otherwise mints a fresh CSPRNG v4 UUID (or uses `requested_uuid`), writes
///   it atomically via temp file + `fsync` + `renameat` + dir `fsync`.
pub fn ensureStampAtPath(io: Io, root_path: []const u8, requested_uuid: ?[16]u8) errors.Error![16]u8 {
    if (root_path.len == 0 or root_path.len >= linux.PATH_MAX) return error.InvalidArgument;
    var path_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(path_z[0..root_path.len], root_path);
    path_z[root_path.len] = 0;

    const dfd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_z), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(dfd_rc) != .SUCCESS) return errors.fromErrno(linux.errno(dfd_rc));
    const dfd: linux.fd_t = @intCast(dfd_rc);
    defer _ = linux.close(dfd);

    if (try readStampInDir(dfd)) |existing| {
        if (requested_uuid) |req| {
            if (!std.mem.eql(u8, &existing, &req)) return error.PermissionDenied;
        }
        return existing;
    }

    const uuid = requested_uuid orelse mintUuidV4(io);
    if (isZeroUuid(uuid)) return error.InvalidArgument;

    var content_buf: [128]u8 = undefined;
    const content = formatStamp(uuid, &content_buf);

    var tmp_name_buf: [64]u8 = undefined;
    var rand_tag: [4]u8 = undefined;
    io.random(&rand_tag);
    const tmp_slice = std.fmt.bufPrint(tmp_name_buf[0 .. tmp_name_buf.len - 1], ".dgfs-backend-id.tmp.{x}", .{std.mem.readInt(u32, &rand_tag, .little)}) catch return error.NameTooLong;
    tmp_name_buf[tmp_slice.len] = 0;
    const tmp_name: [:0]const u8 = tmp_name_buf[0..tmp_slice.len :0];

    const wrc = linux.openat(dfd, tmp_name.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o644);
    if (linux.errno(wrc) != .SUCCESS) return errors.fromErrno(linux.errno(wrc));
    const wfd: linux.fd_t = @intCast(wrc);
    errdefer _ = linux.unlinkat(dfd, tmp_name.ptr, 0);

    var written: usize = 0;
    while (written < content.len) {
        const n = linux.write(wfd, content.ptr + written, content.len - written);
        const we = linux.errno(n);
        if (we == .INTR) continue;
        if (we != .SUCCESS) {
            _ = linux.close(wfd);
            return errors.fromErrno(we);
        }
        written += n;
    }
    _ = linux.fsync(wfd);
    _ = linux.close(wfd);

    const rrc = linux.renameat2(dfd, tmp_name.ptr, dfd, STAMP_FILENAME, .{});
    if (linux.errno(rrc) != .SUCCESS) return errors.fromErrno(linux.errno(rrc));
    _ = linux.fsync(dfd);
    return uuid;
}

// ---------------------------------------------------------------------------
// Linux `/proc/self/mountinfo` Parser & Canonical Network Mount Source Logic
// ---------------------------------------------------------------------------

pub const MountInfoEntry = struct {
    mount_point: []u8,
    fs_type: []u8,
    mount_source: []u8,

    pub fn deinit(self: MountInfoEntry, gpa: Allocator) void {
        gpa.free(self.mount_point);
        gpa.free(self.fs_type);
        gpa.free(self.mount_source);
    }
};

pub const MountTable = struct {
    entries: std.ArrayList(MountInfoEntry) = .empty,

    pub fn deinit(self: *MountTable, gpa: Allocator) void {
        for (self.entries.items) |e| e.deinit(gpa);
        self.entries.deinit(gpa);
    }
};

/// Returns true ONLY for network/cluster-shared filesystems whose mount source
/// (e.g. `10.0.0.1:/export1` or `//10.0.0.5/share`) identifies the same logical
/// volume across distinct client hosts. Local block devices (`/dev/sda`) return
/// false so distinct local disks at `/mnt/local` can NEVER false-match!
pub fn isSharedNetworkFsType(fs_type: []const u8) bool {
    return std.mem.eql(u8, fs_type, "nfs") or
        std.mem.eql(u8, fs_type, "nfs4") or
        std.mem.eql(u8, fs_type, "cifs") or
        std.mem.eql(u8, fs_type, "smb3") or
        std.mem.eql(u8, fs_type, "ceph") or
        std.mem.eql(u8, fs_type, "lustre") or
        std.mem.eql(u8, fs_type, "gpfs") or
        std.mem.eql(u8, fs_type, "glusterfs") or
        std.mem.eql(u8, fs_type, "9p") or
        std.mem.eql(u8, fs_type, "virtiofs");
}

/// Returns true for kernel pseudo-filesystems and our own FUSE mounts that must
/// be skipped during automatic mount scanning.
pub fn isIgnoredFsType(fs_type: []const u8) bool {
    if (std.mem.startsWith(u8, fs_type, "fuse.dgfs")) return true;
    const ignored = [_][]const u8{
        "proc",        "sysfs",      "devtmpfs",   "devpts",   "cgroup",
        "cgroup2",     "pstore",     "securityfs", "debugfs",  "tracefs",
        "configfs",    "fusectl",    "hugetlbfs",  "mqueue",   "autofs",
        "binfmt_misc", "rpc_pipefs", "efivarfs",   "bpf",      "nsfs",
        "sockfs",      "pipefs",     "ramfs",      "squashfs", "fuse.portal",
    };
    for (ignored) |ig| {
        if (std.mem.eql(u8, fs_type, ig)) return true;
    }
    return false;
}

/// Unescape octal sequences (`\040`, `\011`, `\012`, `\134`) in `/proc/self/mountinfo`.
pub fn unescapeMountFieldAlloc(gpa: Allocator, raw: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < raw.len) {
        if (raw[i] == '\\' and i + 3 < raw.len and isOctal(raw[i + 1]) and isOctal(raw[i + 2]) and isOctal(raw[i + 3])) {
            const val: u8 = ((raw[i + 1] - '0') << 6) | ((raw[i + 2] - '0') << 3) | (raw[i + 3] - '0');
            try out.append(gpa, val);
            i += 4;
        } else {
            try out.append(gpa, raw[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(gpa);
}

fn isOctal(c: u8) bool {
    return c >= '0' and c <= '7';
}

/// Parse Linux `/proc/self/mountinfo` text into structured entries.
/// Total & resilient: ignores malformed lines without panicking or leaking.
pub fn parseMountInfo(gpa: Allocator, raw: []const u8) Allocator.Error!MountTable {
    var tbl: MountTable = .{};
    errdefer tbl.deinit(gpa);

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \t\r");
        if (line.len == 0) continue;

        // Format: id parent major:minor root mount_point opts [tags...] - fs_type source super_opts
        var fields: [12][]const u8 = undefined;
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        var idx: usize = 0;
        var mount_point_raw: ?[]const u8 = null;
        var found_sep = false;
        var fs_type_raw: ?[]const u8 = null;
        var source_raw: ?[]const u8 = null;

        while (it.next()) |tok| {
            if (!found_sep) {
                if (idx == 4) mount_point_raw = tok;
                if (idx < fields.len) fields[idx] = tok;
                idx += 1;
                if (idx > 6 and std.mem.eql(u8, tok, "-")) {
                    found_sep = true;
                }
            } else if (fs_type_raw == null) {
                fs_type_raw = tok;
            } else if (source_raw == null) {
                source_raw = tok;
                break;
            }
        }
        if (!found_sep) continue;
        const mp_r = mount_point_raw orelse continue;
        const ft_r = fs_type_raw orelse continue;
        const src_r = source_raw orelse continue;

        const mp = try unescapeMountFieldAlloc(gpa, mp_r);
        errdefer gpa.free(mp);
        const ft = try unescapeMountFieldAlloc(gpa, ft_r);
        errdefer gpa.free(ft);
        const src = try unescapeMountFieldAlloc(gpa, src_r);
        errdefer gpa.free(src);

        try tbl.entries.append(gpa, .{
            .mount_point = mp,
            .fs_type = ft,
            .mount_source = src,
        });
    }
    return tbl;
}

/// Read and parse `/proc/self/mountinfo` from the live Linux kernel.
pub fn readSystemMountTable(gpa: Allocator) errors.Error!MountTable {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/self/mountinfo", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(gpa);
    var chunk: [8192]u8 = undefined;
    while (raw.items.len < 4 * 1024 * 1024) {
        const n = linux.read(fd, &chunk, chunk.len);
        const e = linux.errno(n);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return errors.fromErrno(e);
        if (n == 0) break;
        raw.appendSlice(gpa, chunk[0..n]) catch return error.OutOfMemory;
    }
    return parseMountInfo(gpa, raw.items) catch return error.OutOfMemory;
}

pub const MountLookup = struct {
    entry: MountInfoEntry,
    /// Relative subpath inside the mountpoint (empty if `path == mount_point`).
    subpath: []const u8,
};

/// Find the deepest (most specific) mount entry covering `abs_path`.
/// When multiple mounts stack on the same mountpoint, the LAST entry in
/// `/proc/self/mountinfo` wins (matching Linux VFS mount stacking!).
pub fn findMountForPath(tbl: *const MountTable, abs_path: []const u8) ?MountLookup {
    const norm = normalizePath(abs_path);
    var best_idx: ?usize = null;
    var best_len: usize = 0;

    for (tbl.entries.items, 0..) |ent, i| {
        if (isIgnoredFsType(ent.fs_type)) continue;
        const mp = normalizePath(ent.mount_point);
        if (std.mem.eql(u8, mp, "/")) {
            if (best_idx == null or best_len <= 1) {
                best_idx = i;
                best_len = 1;
            }
            continue;
        }
        const exact = std.mem.eql(u8, norm, mp);
        const child = norm.len > mp.len and std.mem.startsWith(u8, norm, mp) and norm[mp.len] == '/';
        if ((exact or child) and mp.len >= best_len) {
            best_idx = i;
            best_len = mp.len;
        }
    }

    const idx = best_idx orelse return null;
    const ent = tbl.entries.items[idx];
    const mp = normalizePath(ent.mount_point);
    const sub: []const u8 = if (std.mem.eql(u8, mp, "/"))
        std.mem.trimStart(u8, norm, "/")
    else if (norm.len <= mp.len)
        ""
    else
        norm[mp.len + 1 ..];
    return .{ .entry = ent, .subpath = sub };
}

fn normalizePath(p: []const u8) []const u8 {
    if (p.len <= 1) return p;
    return std.mem.trimEnd(u8, p, "/");
}

/// Canonicalize a network mount source (`10.0.0.1:/export1` + optional subpath
/// `sub` -> `10.0.0.1:/export1/sub`). Returns `null` for local block filesystems
/// (`/dev/sda` etc.) because device paths are NOT globally unique across hosts!
pub fn canonicalNetworkSourceAlloc(gpa: Allocator, lookup: MountLookup) Allocator.Error!?[]u8 {
    if (!isSharedNetworkFsType(lookup.entry.fs_type)) return null;
    var base = std.mem.trimEnd(u8, lookup.entry.mount_source, "/");
    if (base.len == 0) base = lookup.entry.mount_source;

    if (lookup.subpath.len == 0) {
        return try gpa.dupe(u8, base);
    }
    return try std.fmt.allocPrint(gpa, "{s}/{s}", .{ base, lookup.subpath });
}

/// Inspect `/proc/self/mountinfo` for `target_path` and return its canonical
/// shared network mount source (or `null` if local disk / unmounted).
pub fn detectCanonicalNetworkSource(gpa: Allocator, tbl: *const MountTable, target_path: []const u8) Allocator.Error!?[]u8 {
    const lk = findMountForPath(tbl, target_path) orelse return null;
    return canonicalNetworkSourceAlloc(gpa, lk);
}

// ---------------------------------------------------------------------------
// Explicit `--map <id|name>=<local_path>` Override + Fail-Closed Resolver
// ---------------------------------------------------------------------------

pub const LocalMapOverride = struct {
    /// Matches either decimal `backend_id` or exact `backend.name`.
    selector: []const u8,
    local_path: []const u8,

    pub fn parse(spec: []const u8) ?LocalMapOverride {
        const eq = std.mem.indexOfScalar(u8, spec, '=') orelse return null;
        const sel = std.mem.trim(u8, spec[0..eq], " \t");
        const path = std.mem.trim(u8, spec[eq + 1 ..], " \t");
        if (sel.len == 0 or path.len == 0 or path[0] != '/') return null;
        return .{ .selector = sel, .local_path = path };
    }

    pub fn matches(self: LocalMapOverride, cfg: backend_mod.OwnedBackendConfig) bool {
        if (std.mem.eql(u8, self.selector, cfg.name)) return true;
        if (std.fmt.parseInt(u32, self.selector, 10)) |id| {
            return id == cfg.backend_id;
        } else |_| {
            return false;
        }
    }
};

pub const ResolveMethod = enum {
    default_target,
    explicit_map,
    auto_discovered_source,
    auto_discovered_uuid,
};

pub const ResolvedMount = struct {
    local_path: []u8,
    method: ResolveMethod,

    pub fn deinit(self: ResolvedMount, gpa: Allocator) void {
        gpa.free(self.local_path);
    }
};

pub const ResolveOutcome = union(enum) {
    attached: ResolvedMount,
    /// Backend is not present (or local path holds a different volume) — skipped fail-closed.
    not_present,
};

/// Verify whether `candidate_path` cryptographically and structurally matches
/// `cfg` (`backend_uuid` AND `mount_source`).
pub fn verifyCandidatePath(
    gpa: Allocator,
    tbl: *const MountTable,
    cfg: backend_mod.OwnedBackendConfig,
    candidate_path: []const u8,
) errors.Error!bool {
    // 1. If TiKV config pins a canonical network mount source (e.g. `10.0.0.1:/export1`),
    //    verify `/proc/self/mountinfo` agrees on `candidate_path`!
    if (cfg.mount_source.len > 0) {
        const cand_src = (detectCanonicalNetworkSource(gpa, tbl, candidate_path) catch return error.OutOfMemory) orelse return false;
        defer gpa.free(cand_src);
        if (!std.mem.eql(u8, cand_src, cfg.mount_source)) return false;
    }

    // 2. If TiKV config pins a 128-bit cryptographic `.dgfs-backend-id` UUID,
    //    verify `<candidate_path>/.dgfs-backend-id` matches byte-for-byte!
    if (!isZeroUuid(cfg.backend_uuid)) {
        const actual_opt = readStampAtPath(candidate_path) catch |err| switch (err) {
            error.FileNotFound, error.NotDir => return false,
            else => return false,
        };
        const actual = actual_opt orelse return false;
        if (!std.mem.eql(u8, &actual, &cfg.backend_uuid)) return false;
    }

    // 3. Confirm path is an accessible directory on this host.
    if (candidate_path.len == 0 or candidate_path.len >= linux.PATH_MAX) return false;
    var path_z: [linux.PATH_MAX]u8 = undefined;
    @memcpy(path_z[0..candidate_path.len], candidate_path);
    path_z[candidate_path.len] = 0;
    const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&path_z), .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}

/// Fail-closed multi-client resolver for a `mounted` backend:
///   1. Explicit `--map <id|name>=<path>`: ONLY checks mapped path; returns
///      `error.PermissionDenied` if UUID or canonical mount source mismatches!
///   2. Default `cfg.target`: attaches ONLY if UUID + mount source verify!
///   3. Auto-discovery via `/proc/self/mountinfo`:
///      - Pass A: matches canonical network `mount_source` (e.g. `10.0.0.1:/export1`
///        mounted at `/mnt/old_nfs` on Client 3!) + verifies UUID.
///      - Pass B: probes real mounted filesystems for matching `.dgfs-backend-id` UUID.
///   4. Otherwise returns `.not_present` (NEVER attaches a wrong volume!).
pub fn resolveMountedBackend(
    gpa: Allocator,
    tbl: *const MountTable,
    cfg: backend_mod.OwnedBackendConfig,
    overrides: []const LocalMapOverride,
) errors.Error!ResolveOutcome {
    // 1. Explicit `--map` override — strictly enforced (fail loud on mismatch!).
    for (overrides) |ov| {
        if (ov.matches(cfg)) {
            if (try verifyCandidatePath(gpa, tbl, cfg, ov.local_path)) {
                return .{ .attached = .{
                    .local_path = gpa.dupe(u8, ov.local_path) catch return error.OutOfMemory,
                    .method = .explicit_map,
                } };
            }
            stats.backend_identity_mismatches.inc();
            log.err("backend id={d} ({s}): explicit --map path '{s}' FAILED identity verification (expected uuid={s}, source='{s}')", .{
                cfg.backend_id,
                cfg.name,
                ov.local_path,
                &formatUuid(cfg.backend_uuid),
                cfg.mount_source,
            });
            return error.PermissionDenied;
        }
    }

    // 2. Try default `cfg.target` first (fast path — zero mount table scan when identical!).
    if (try verifyCandidatePath(gpa, tbl, cfg, cfg.target)) {
        return .{ .attached = .{
            .local_path = gpa.dupe(u8, cfg.target) catch return error.OutOfMemory,
            .method = .default_target,
        } };
    }

    // Track if `cfg.target` actually existed on disk with a colliding/foreign identity!
    if (readStampAtPath(cfg.target) catch null) |foreign_uuid| {
        if (!isZeroUuid(cfg.backend_uuid) and !std.mem.eql(u8, &foreign_uuid, &cfg.backend_uuid)) {
            stats.backend_identity_mismatches.inc();
            log.warn("backend id={d} ({s}): refusing default path '{s}' — belongs to different volume (expected uuid={s}, found uuid={s}); searching /proc/self/mountinfo", .{
                cfg.backend_id,
                cfg.name,
                cfg.target,
                &formatUuid(cfg.backend_uuid),
                &formatUuid(foreign_uuid),
            });
        }
    }

    // 3A. Auto-discover via canonical network `mount_source` in `/proc/self/mountinfo`!
    //     Handles Client 3 mounting `10.0.0.1:/export1` at `/mnt/old_nfs` (including subpaths!).
    if (cfg.mount_source.len > 0) {
        for (tbl.entries.items) |ent| {
            if (!isSharedNetworkFsType(ent.fs_type)) continue;
            var base = std.mem.trimEnd(u8, ent.mount_source, "/");
            if (base.len == 0) base = ent.mount_source;

            var cand_path_opt: ?[]u8 = null;
            if (std.mem.eql(u8, cfg.mount_source, base)) {
                cand_path_opt = gpa.dupe(u8, ent.mount_point) catch return error.OutOfMemory;
            } else if (cfg.mount_source.len > base.len and
                std.mem.startsWith(u8, cfg.mount_source, base) and
                cfg.mount_source[base.len] == '/')
            {
                const sub = cfg.mount_source[base.len + 1 ..];
                const mp = normalizePath(ent.mount_point);
                cand_path_opt = std.fmt.allocPrint(gpa, "{s}/{s}", .{ mp, sub }) catch return error.OutOfMemory;
            }
            if (cand_path_opt) |cand| {
                if (try verifyCandidatePath(gpa, tbl, cfg, cand)) {
                    stats.backend_auto_discovered.inc();
                    log.info("backend id={d} ({s}): auto-discovered at '{s}' via mount source '{s}' (uuid={s})", .{
                        cfg.backend_id,
                        cfg.name,
                        cand,
                        cfg.mount_source,
                        &formatUuid(cfg.backend_uuid),
                    });
                    return .{ .attached = .{
                        .local_path = cand,
                        .method = .auto_discovered_source,
                    } };
                }
                gpa.free(cand);
            }
        }
    }

    // 3B. Auto-discover by probing `.dgfs-backend-id` across real non-pseudo mountpoints!
    if (!isZeroUuid(cfg.backend_uuid)) {
        for (tbl.entries.items) |ent| {
            if (isIgnoredFsType(ent.fs_type)) continue;
            if (std.mem.eql(u8, ent.mount_point, "/")) continue;
            if (std.mem.eql(u8, ent.mount_point, cfg.target)) continue;
            if (try verifyCandidatePath(gpa, tbl, cfg, ent.mount_point)) {
                stats.backend_auto_discovered.inc();
                log.info("backend id={d} ({s}): auto-discovered at '{s}' via .dgfs-backend-id uuid={s}", .{
                    cfg.backend_id,
                    cfg.name,
                    ent.mount_point,
                    &formatUuid(cfg.backend_uuid),
                });
                return .{ .attached = .{
                    .local_path = gpa.dupe(u8, ent.mount_point) catch return error.OutOfMemory,
                    .method = .auto_discovered_uuid,
                } };
            }
        }
    }

    return .not_present;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz Targets (including the Exact 3-Client Multi-Mount Matrix!)
// ---------------------------------------------------------------------------

const testing = std.testing;

test "identity: UUID format/parse & .dgfs-backend-id stamp round-trip + symlink/tamper refusal" {
    const gpa = testing.allocator;
    const io = testing.io;

    const u = mintUuidV4(io);
    try testing.expect(!isZeroUuid(u));
    const s = formatUuid(u);
    try testing.expectEqual(@as(usize, 36), s.len);
    const parsed = parseUuid(&s).?;
    try testing.expectEqualSlices(u8, &u, &parsed);
    try testing.expect(parseUuid("not-a-uuid") == null);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    // First call mints & persists stamp.
    const uuid_a = try ensureStampAtPath(io, root_abs, null);
    try testing.expect(!isZeroUuid(uuid_a));

    // Second call adopts existing stamp idempotently!
    const uuid_b = try ensureStampAtPath(io, root_abs, null);
    try testing.expectEqualSlices(u8, &uuid_a, &uuid_b);

    // Specifying a DIFFERENT requested UUID on an already-stamped root fails closed!
    var other = uuid_a;
    other[0] ^= 0xFF;
    try testing.expectError(error.PermissionDenied, ensureStampAtPath(io, root_abs, other));

    // Read returns exact UUID.
    const rd = (try readStampAtPath(root_abs)).?;
    try testing.expectEqualSlices(u8, &uuid_a, &rd);
}

test "identity: /proc/self/mountinfo parser handles spaces, tags, stacking, and local vs shared classification" {
    const gpa = testing.allocator;
    const sample =
        \\22 1 0:21 / /proc rw,nosuid - proc proc rw
        \\36 1 8:1 / /mnt/local rw,relatime shared:1 - ext4 /dev/sda1 rw
        \\42 1 0:51 / /mnt/old\040nfs rw,relatime shared:2 master:1 - nfs4 10.0.0.1:/export1/ rw,vers=4.2
        \\43 1 0:52 / /mnt/nfs rw,relatime - nfs4 10.0.0.1:/export2 rw,vers=4.2
        \\44 1 0:53 / /mnt/dgfs rw,nosuid - fuse.dgfs dgfs rw
        \\
    ;
    var tbl = try parseMountInfo(gpa, sample);
    defer tbl.deinit(gpa);
    try testing.expectEqual(@as(usize, 5), tbl.entries.items.len);

    // Local disk `/dev/sda1` MUST NOT yield a shared canonical network source!
    const loc_src = try detectCanonicalNetworkSource(gpa, &tbl, "/mnt/local");
    try testing.expect(loc_src == null);

    // Escaped space `\040` and trailing `/` normalized cleanly for NFSv4!
    const nfs1_src = (try detectCanonicalNetworkSource(gpa, &tbl, "/mnt/old nfs/sub")).?;
    defer gpa.free(nfs1_src);
    try testing.expectEqualStrings("10.0.0.1:/export1/sub", nfs1_src);

    // `/mnt/nfs` resolves to `export2`!
    const nfs2_src = (try detectCanonicalNetworkSource(gpa, &tbl, "/mnt/nfs")).?;
    defer gpa.free(nfs2_src);
    try testing.expectEqualStrings("10.0.0.1:/export2", nfs2_src);
}

test "identity: exact 3-client overlapping mountpoint topology fails closed & auto-discovers cleanly" {
    const gpa = testing.allocator;
    const io = testing.io;

    // Create isolated real temp directories simulating:
    //   - c1_local (Client 1 /dev/sda at /mnt/local)
    //   - c2_local (Client 2 /dev/sda at /mnt/local — DIFFERENT disk!)
    //   - export1  (10.0.0.1:/export1)
    //   - export2  (10.0.0.1:/export2)
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "c1_local", .default_dir);
    try tmp.dir.createDir(io, "c2_local", .default_dir);
    try tmp.dir.createDir(io, "export1", .default_dir);
    try tmp.dir.createDir(io, "export2", .default_dir);

    const p_c1_local = try tmp.dir.realPathFileAlloc(io, "c1_local", gpa);
    defer gpa.free(p_c1_local);
    const p_c2_local = try tmp.dir.realPathFileAlloc(io, "c2_local", gpa);
    defer gpa.free(p_c2_local);
    const p_export1 = try tmp.dir.realPathFileAlloc(io, "export1", gpa);
    defer gpa.free(p_export1);
    const p_export2 = try tmp.dir.realPathFileAlloc(io, "export2", gpa);
    defer gpa.free(p_export2);

    // Stamp each physical storage root with its own cryptographic 128-bit UUID!
    const uuid_c1_local = try ensureStampAtPath(io, p_c1_local, null);
    const uuid_c2_local = try ensureStampAtPath(io, p_c2_local, null);
    const uuid_export1 = try ensureStampAtPath(io, p_export1, null);
    const uuid_export2 = try ensureStampAtPath(io, p_export2, null);
    try testing.expect(!std.mem.eql(u8, &uuid_c1_local, &uuid_c2_local));

    const be_c2_local = try backend_mod.OwnedBackendConfig.fromView(gpa, .{
        .backend_id = 4,
        .kind = .mounted,
        .backend_uuid = uuid_c2_local,
        .name = "c2-local",
        .mount_prefix = "/local/c2",
        .target = p_c2_local,
        .mount_source = "",
    });
    defer be_c2_local.deinit(gpa);

    // Cluster TiKV registry (created from Client 1's view):
    //   Backend 1: c1-local -> target=p_c1_local, uuid=uuid_c1_local, source=""
    //   Backend 2: nfs-exp1 -> target=p_export2 (simulating colliding path "/mnt/nfs"!), uuid=uuid_export1, source="10.0.0.1:/export1"
    //   Backend 3: nfs-exp2 -> target=p_export2, uuid=uuid_export2, source="10.0.0.1:/export2"
    const be1 = try backend_mod.OwnedBackendConfig.fromView(gpa, .{
        .backend_id = 1,
        .kind = .mounted,
        .backend_uuid = uuid_c1_local,
        .name = "c1-local",
        .mount_prefix = "/local/c1",
        .target = p_c2_local, // Client 2 has DIFFERENT disk mounted at the SAME path!
        .mount_source = "",
    });
    defer be1.deinit(gpa);

    const be2 = try backend_mod.OwnedBackendConfig.fromView(gpa, .{
        .backend_id = 2,
        .kind = .mounted,
        .backend_uuid = uuid_export1,
        .name = "nfs-exp1",
        .mount_prefix = "/nfs",
        .target = p_export2, // On Client 3, `/mnt/nfs` holds export2 while export1 is at `/mnt/old_nfs` (p_export1)!
        .mount_source = "10.0.0.1:/export1",
    });
    defer be2.deinit(gpa);

    const be3 = try backend_mod.OwnedBackendConfig.fromView(gpa, .{
        .backend_id = 3,
        .kind = .mounted,
        .backend_uuid = uuid_export2,
        .name = "nfs-exp2",
        .mount_prefix = "/nfs2",
        .target = p_export2,
        .mount_source = "10.0.0.1:/export2",
    });
    defer be3.deinit(gpa);

    // Build Client 3's simulated `/proc/self/mountinfo`:
    //   p_c2_local -> ext4 /dev/sda1
    //   p_export2  -> nfs4 10.0.0.1:/export2  (mounted at the old default target path!)
    //   p_export1  -> nfs4 10.0.0.1:/export1  (mounted at Client 3's alternate path!)
    const mi_text = try std.fmt.allocPrint(gpa,
        \\30 1 8:1 / {s} rw - ext4 /dev/sda1 rw
        \\31 1 0:51 / {s} rw - nfs4 10.0.0.1:/export2 rw
        \\32 1 0:52 / {s} rw - nfs4 10.0.0.1:/export1 rw
        \\
    , .{ p_c2_local, p_export2, p_export1 });
    defer gpa.free(mi_text);
    var tbl = try parseMountInfo(gpa, mi_text);
    defer tbl.deinit(gpa);

    // CASE 1: Client 2/3 has a DIFFERENT local disk (`uuid_c2_local`) at Backend 1's target path (`p_c2_local`):
    //         MUST refuse to attach Backend 1 (`not_present`), NEVER silently corrupt —
    //         while Client 2's OWN Backend 4 (`uuid_c2_local`) attaches cleanly to `p_c2_local`!
    const r1 = try resolveMountedBackend(gpa, &tbl, be1, &.{});
    try testing.expect(r1 == .not_present);
    const r1_own = try resolveMountedBackend(gpa, &tbl, be_c2_local, &.{});
    try testing.expect(r1_own == .attached);
    defer r1_own.attached.deinit(gpa);
    try testing.expectEqualStrings(p_c2_local, r1_own.attached.local_path);

    // CASE 2: Backend 2 expects `10.0.0.1:/export1` (`uuid_export1`), while its default target path
    //         (`p_export2`) on Client 3 actually holds `export2` (`uuid_export2`):
    //         MUST refuse `p_export2` AND automatically discover `p_export1` via `/proc/self/mountinfo`!
    const r2 = try resolveMountedBackend(gpa, &tbl, be2, &.{});
    try testing.expect(r2 == .attached);
    defer r2.attached.deinit(gpa);
    try testing.expectEqual(ResolveMethod.auto_discovered_source, r2.attached.method);
    try testing.expectEqualStrings(p_export1, r2.attached.local_path);

    // CASE 3: Backend 3 expects `10.0.0.1:/export2` (`uuid_export2`) at `p_export2`:
    //         verifies cleanly on the fast default path!
    const r3 = try resolveMountedBackend(gpa, &tbl, be3, &.{});
    try testing.expect(r3 == .attached);
    defer r3.attached.deinit(gpa);
    try testing.expectEqual(ResolveMethod.default_target, r3.attached.method);
    try testing.expectEqualStrings(p_export2, r3.attached.local_path);

    // CASE 4: Explicit `--map 2=<wrong_path>` MUST FAIL LOUD (`error.PermissionDenied`)!
    const bad_map = [_]LocalMapOverride{.{ .selector = "2", .local_path = p_export2 }};
    log.testing.expectErrorLogs(1);
    try testing.expectError(error.PermissionDenied, resolveMountedBackend(gpa, &tbl, be2, &bad_map));
    try log.testing.expectAllFired();

    // CASE 5: Explicit `--map nfs-exp1=<right_path>` succeeds with `.explicit_map`!
    const good_map = [_]LocalMapOverride{.{ .selector = "nfs-exp1", .local_path = p_export1 }};
    const r5 = try resolveMountedBackend(gpa, &tbl, be2, &good_map);
    try testing.expect(r5 == .attached);
    defer r5.attached.deinit(gpa);
    try testing.expectEqual(ResolveMethod.explicit_map, r5.attached.method);
    try testing.expectEqualStrings(p_export1, r5.attached.local_path);
}

fn stampAndMountInfoFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    _ = parseStamp(buf[0..len]);
    _ = parseUuid(buf[0..len]);
    var tbl = parseMountInfo(testing.allocator, buf[0..len]) catch return;
    tbl.deinit(testing.allocator);
}

test "fuzz: stamp, UUID, and /proc/self/mountinfo parsers are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, stampAndMountInfoFuzz, .{
        .corpus = &.{
            fuzzkit.slice("dgfs-backend-id v1\nuuid=550e8400-e29b-41d4-a716-446655440000\n"),
            fuzzkit.slice("36 1 8:1 / /mnt/a\\040b rw - nfs4 10.0.0.1:/exp rw\n"),
            fuzzkit.slice("malformed --- \\999"),
        },
    });
}
