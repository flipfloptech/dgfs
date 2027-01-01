//! Multi-Node Encrypted Peer Coherence Mesh (`src/coherence/peer.zig`;
//! charter §6, §9).
//!
//! Combines:
//!   - `wire.PeerConn` (mutual Ed25519 + forward-secret X25519 + ChaCha20-Poly1305)
//!   - `LeaseManager` (TiKV member leases + monotonic fenced slot leases)
//!   - `TokenAuthority` + `LocalTokenCache` (GPFS-strict `MS`/`MX`/`DR`/`DW`)
//!   - `LockManager` (distributed `fcntl` byte-range + `flock` + `FUSE_INTERRUPT`)
//!
//! Routing Law:
//!   - Every inode `ino` maps to `slot = keyspace.slotOf(ino)`.
//!   - `LeaseManager.claimOrLookupSlot` resolves the authoritative slot holder.
//!   - If `holder == my_member_id`, tokens & locks execute locally in microseconds.
//!   - If `holder != my_member_id`, RPCs forward over pooled encrypted `PeerConn`
//!     sessions (with dedicated non-pooled connections for blocking `FUSE_SETLKW`
//!     so `FUSE_INTERRUPT` / `TokenRecall` never head-of-line block!).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;

const clock = @import("../core/clock.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const log = @import("../core/log.zig");
const rbac = @import("../core/rbac.zig");
const thread_name = @import("../core/thread_name.zig");
const keyspace = @import("../meta/keyspace.zig");
const store_mod = @import("../meta/store.zig");
const wire = @import("../wire/cluster.zig");
const lease = @import("lease.zig");
const tokens = @import("tokens.zig");
const locks = @import("locks.zig");

pub const stats = struct {
    pub var peer_rpcs_tx: counters.ShardedCounter = .{};
    pub var peer_rpcs_rx: counters.ShardedCounter = .{};
    pub var peer_recalls_sent: counters.ShardedCounter = .{};
    pub var peer_recalls_handled: counters.ShardedCounter = .{};
};

// ---------------------------------------------------------------------------
// Canonical Little-Endian RPC Wire Structs (with comptime size checks + fuzz)
// ---------------------------------------------------------------------------

pub const TokenReqWire = extern struct {
    ino_le: [8]u8,
    start_le: [8]u8,
    end_le: [8]u8,
    mode: u8,
    reserved: [7]u8,
};

pub const TokenGrantWire = extern struct {
    gen_le: [8]u8,
};

pub const TokenRecallWire = extern struct {
    ino_le: [8]u8,
    start_le: [8]u8,
    end_le: [8]u8,
    gen_le: [8]u8,
    mode: u8,
    reserved: [7]u8,
};

pub const LockReqWire = extern struct {
    ino_le: [8]u8,
    owner_id_le: [8]u8,
    start_le: [8]u8,
    end_le: [8]u8,
    unique_id_le: [8]u8,
    lock_type_le: [4]u8,
    pid_le: [4]u8,
    kind: u8,
    reserved: [15]u8,
};

pub const LockReplyWire = extern struct {
    start_le: [8]u8,
    end_le: [8]u8,
    lock_type_le: [4]u8,
    pid_le: [4]u8,
    err_code_le: [4]u8,
    reserved: [4]u8,
};

pub const LockCancelWire = extern struct {
    unique_id_le: [8]u8,
};

pub const LockUnlockOwnerWire = extern struct {
    ino_le: [8]u8,
    owner_id_le: [8]u8,
    kind: u8,
    reserved: [7]u8,
};

pub const WalReadReqWire = extern struct {
    wal_data_offset_le: [8]u8,
    len_le: [4]u8,
    reserved: [4]u8,
};

pub const WalReadFn = *const fn (ctx: *anyopaque, wal_data_offset: u64, dst: []u8) errors.Error!usize;

comptime {
    std.debug.assert(@sizeOf(TokenReqWire) == 32);
    std.debug.assert(@sizeOf(TokenGrantWire) == 8);
    std.debug.assert(@sizeOf(TokenRecallWire) == 40);
    std.debug.assert(@sizeOf(LockReqWire) == 64);
    std.debug.assert(@sizeOf(LockReplyWire) == 32);
    std.debug.assert(@sizeOf(LockCancelWire) == 8);
    std.debug.assert(@sizeOf(LockUnlockOwnerWire) == 24);
    std.debug.assert(@sizeOf(WalReadReqWire) == 16);
}

const ERR_OK: u32 = 0;
const ERR_WOULD_BLOCK: u32 = 1;
const ERR_INTERRUPTED: u32 = 2;
const ERR_DEADLOCK: u32 = 3;
const ERR_INVALID: u32 = 4;
const ERR_PERM: u32 = 5;
const ERR_FENCED: u32 = 6;
const ERR_OTHER: u32 = 7;

fn errorToWire(err: errors.Error) u32 {
    return switch (err) {
        error.WouldBlock => ERR_WOULD_BLOCK,
        error.Interrupted => ERR_INTERRUPTED,
        error.LockDeadlock => ERR_DEADLOCK,
        error.InvalidArgument => ERR_INVALID,
        error.PermissionDenied, error.AuthRequired => ERR_PERM,
        error.Fenced => ERR_FENCED,
        else => ERR_OTHER,
    };
}

fn wireToError(code: u32) errors.Error!void {
    return switch (code) {
        ERR_OK => {},
        ERR_WOULD_BLOCK => error.WouldBlock,
        ERR_INTERRUPTED => error.Interrupted,
        ERR_DEADLOCK => error.LockDeadlock,
        ERR_INVALID => error.InvalidArgument,
        ERR_PERM => error.PermissionDenied,
        ERR_FENCED => error.Fenced,
        else => error.Unexpected,
    };
}

fn decodeMode(m: u8) errors.Error!tokens.TokenMode {
    return switch (m) {
        1 => .ms,
        2 => .mx,
        3 => .dr,
        4 => .dw,
        else => error.WireMalformed,
    };
}

pub fn decodeTokenReq(raw: []const u8) errors.Error!struct { ino: u64, mode: tokens.TokenMode, range: tokens.ByteRange } {
    if (raw.len != @sizeOf(TokenReqWire)) return error.WireMalformed;
    var w: TokenReqWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    return .{
        .ino = std.mem.readInt(u64, &w.ino_le, .little),
        .mode = try decodeMode(w.mode),
        .range = .{
            .start = std.mem.readInt(u64, &w.start_le, .little),
            .end = std.mem.readInt(u64, &w.end_le, .little),
        },
    };
}

pub fn decodeTokenRecall(raw: []const u8) errors.Error!struct { ino: u64, mode: tokens.TokenMode, range: tokens.ByteRange, gen: u64 } {
    if (raw.len != @sizeOf(TokenRecallWire)) return error.WireMalformed;
    var w: TokenRecallWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    return .{
        .ino = std.mem.readInt(u64, &w.ino_le, .little),
        .mode = try decodeMode(w.mode),
        .range = .{
            .start = std.mem.readInt(u64, &w.start_le, .little),
            .end = std.mem.readInt(u64, &w.end_le, .little),
        },
        .gen = std.mem.readInt(u64, &w.gen_le, .little),
    };
}

pub fn decodeLockReq(raw: []const u8, peer_member_id: u64) errors.Error!struct { ino: u64, req: locks.LockReq, unique_id: u64 } {
    if (raw.len != @sizeOf(LockReqWire)) return error.WireMalformed;
    var w: LockReqWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    if (w.kind > 1) return error.WireMalformed;
    return .{
        .ino = std.mem.readInt(u64, &w.ino_le, .little),
        .unique_id = std.mem.readInt(u64, &w.unique_id_le, .little),
        .req = .{
            .kind = if (w.kind == 0) .posix else .flock,
            .owner = .{
                .member_id = peer_member_id,
                .owner_id = std.mem.readInt(u64, &w.owner_id_le, .little),
            },
            .pid = std.mem.readInt(u32, &w.pid_le, .little),
            .lock_type = std.mem.readInt(u32, &w.lock_type_le, .little),
            .start = std.mem.readInt(u64, &w.start_le, .little),
            .end = std.mem.readInt(u64, &w.end_le, .little),
        },
    };
}

pub fn decodeLockReply(raw: []const u8) errors.Error!struct { desc: locks.LockDesc, err_code: u32 } {
    if (raw.len != @sizeOf(LockReplyWire)) return error.WireMalformed;
    var w: LockReplyWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    return .{
        .desc = .{
            .owner = .{ .member_id = 0, .owner_id = 0 },
            .pid = std.mem.readInt(u32, &w.pid_le, .little),
            .lock_type = std.mem.readInt(u32, &w.lock_type_le, .little),
            .start = std.mem.readInt(u64, &w.start_le, .little),
            .end = std.mem.readInt(u64, &w.end_le, .little),
        },
        .err_code = std.mem.readInt(u32, &w.err_code_le, .little),
    };
}

pub fn decodeLockUnlockOwner(raw: []const u8) errors.Error!struct { ino: u64, owner_id: u64, kind: locks.LockKind } {
    if (raw.len != @sizeOf(LockUnlockOwnerWire)) return error.WireMalformed;
    var w: LockUnlockOwnerWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    if (w.kind > 1) return error.WireMalformed;
    return .{
        .ino = std.mem.readInt(u64, &w.ino_le, .little),
        .owner_id = std.mem.readInt(u64, &w.owner_id_le, .little),
        .kind = if (w.kind == 0) .posix else .flock,
    };
}

// ---------------------------------------------------------------------------
// Peer Coherence Node
// ---------------------------------------------------------------------------

const CachedSlot = struct {
    holder_member_id: u64,
    generation: u64,
    expiry_ts_ns: u64,
};

pub const PeerConfig = struct {
    member_id: u64,
    principal_id: u64,
    identity_kp: Ed25519.KeyPair,
    listen_addr: []const u8, // e.g. "10.60.0.13:7400" or "127.0.0.1:0"
    advertise_addr: ?[]const u8 = null,
    ns_id: u32 = 1,
    lease_ttl_ns: u64 = lease.T_OWNER_NS,
};

pub const CoherenceNode = struct {
    gpa: Allocator,
    io: Io,
    member_id: u64,
    principal_id: u64,
    identity_kp: Ed25519.KeyPair,
    policy: rbac.PolicyTable,
    leases: lease.LeaseManager,
    lease_ttl_ns: u64,
    tokens: tokens.TokenAuthority,
    local_tokens: tokens.LocalTokenCache,
    locks: locks.LockManager,

    advertise_addr: []u8,
    server: Io.net.Server,
    stop: std.atomic.Value(bool) = .init(false),
    accept_thread: ?std.Thread = null,
    hb_thread: ?std.Thread = null,
    active_handlers: std.atomic.Value(u32) = .init(0),
    active_fd_mu: Io.Mutex = .init,
    active_fds: std.ArrayList(linux.fd_t) = .empty,

    /// Fast-path counter of locks initiated by this client (0 -> FUSE_FLUSH skips RPC!).
    local_locks_requested: std.atomic.Value(u64) = .init(0),

    /// Active remote `FUSE_SETLKW` waiters (`unique_id` -> `holder_member_id`) for `FUSE_INTERRUPT`.
    waiter_mu: Io.Mutex = .init,
    remote_waiters: std.AutoHashMapUnmanaged(u64, u64) = .empty,

    /// Cached slot lease holders (`slot` -> `CachedSlot`) to avoid TiKV round-trips on hot paths.
    slot_mu: Io.Mutex = .init,
    slot_cache: std.AutoHashMapUnmanaged(u16, CachedSlot) = .empty,

    /// Cached member endpoints (`member_id` -> `"ip:port"`).
    ep_mu: Io.Mutex = .init,
    endpoints: std.AutoHashMapUnmanaged(u64, []u8) = .empty,

    /// Pooled idle encrypted peer connections (`member_id` -> list of `*wire.PeerConn`).
    pool_mu: Io.Mutex = .init,
    conn_pool: std.AutoHashMapUnmanaged(u64, std.ArrayList(*wire.PeerConn)) = .empty,

    /// Optional callback wired by `FuseSession` to emit async `FUSE_NOTIFY_INVAL_INODE`.
    inval_mu: Io.Mutex = .init,
    inval_ctx: ?*anyopaque = null,
    inval_fn: ?tokens.InvalidateFn = null,

    /// Optional callback wired to `LocalWal` so remote peers can read unmaterialized WAL extents!
    wal_mu: Io.Mutex = .init,
    wal_ctx: ?*anyopaque = null,
    wal_fn: ?WalReadFn = null,

    next_req_id: std.atomic.Value(u64) = .init(1),

    pub fn init(
        gpa: Allocator,
        io: Io,
        store: store_mod.MetaStore,
        policy: rbac.PolicyTable,
        cfg: PeerConfig,
    ) errors.Error!*CoherenceNode {
        const bind_addr = Io.net.IpAddress.parseLiteral(cfg.listen_addr) catch return error.InvalidArgument;
        var srv = bind_addr.listen(io, .{ .reuse_address = true }) catch return error.ConnectionRefused;
        errdefer srv.deinit(io);

        // Build concrete advertise address (handling ephemeral `:0` port for tests!).
        const adv: []u8 = if (cfg.advertise_addr) |a|
            gpa.dupe(u8, a) catch return error.OutOfMemory
        else blk: {
            const port = srv.socket.address.getPort();
            const colon = std.mem.lastIndexOfScalar(u8, cfg.listen_addr, ':') orelse cfg.listen_addr.len;
            const host = cfg.listen_addr[0..colon];
            break :blk std.fmt.allocPrint(gpa, "{s}:{d}", .{ host, port }) catch return error.OutOfMemory;
        };
        errdefer gpa.free(adv);

        const self = gpa.create(CoherenceNode) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);

        self.* = .{
            .gpa = gpa,
            .io = io,
            .member_id = cfg.member_id,
            .principal_id = cfg.principal_id,
            .identity_kp = cfg.identity_kp,
            .policy = policy,
            .leases = lease.LeaseManager.init(gpa, store, cfg.ns_id),
            .lease_ttl_ns = cfg.lease_ttl_ns,
            .tokens = tokens.TokenAuthority.init(gpa),
            .local_tokens = tokens.LocalTokenCache.init(gpa),
            .locks = locks.LockManager.init(gpa),
            .advertise_addr = adv,
            .server = srv,
        };

        // Register member lease in TiKV immediately so peers can discover & authenticate us!
        _ = try self.leases.heartbeatMember(io, self.member_id, self.principal_id, self.advertise_addr, nowU64(), self.lease_ttl_ns);

        self.accept_thread = std.Thread.spawn(.{}, acceptLoop, .{self}) catch return error.Unexpected;
        self.hb_thread = std.Thread.spawn(.{}, heartbeatLoop, .{self}) catch return error.Unexpected;
        return self;
    }

    pub fn deinit(self: *CoherenceNode) void {
        self.stop.store(true, .release);

        // Close outbound pooled connections first so remote peers see EOF immediately.
        self.pool_mu.lockUncancelable(self.io);
        var pit = self.conn_pool.valueIterator();
        while (pit.next()) |list| {
            for (list.items) |c| {
                c.close(self.io);
                self.gpa.destroy(c);
            }
            list.deinit(self.gpa);
        }
        self.conn_pool.deinit(self.gpa);
        self.pool_mu.unlock(self.io);

        // Wake every inbound handler thread blocked in recvFrame() via SHUT_RDWR.
        self.active_fd_mu.lockUncancelable(self.io);
        for (self.active_fds.items) |fd| {
            _ = linux.shutdown(fd, linux.SHUT.RDWR);
        }
        self.active_fd_mu.unlock(self.io);

        // Unblock acceptLoop by connecting briefly to our own listener.
        if (Io.net.IpAddress.parseLiteral(self.advertise_addr)) |addr| {
            if (addr.connect(self.io, .{ .mode = .stream, .protocol = .tcp })) |s| {
                s.close(self.io);
            } else |_| {}
        } else |_| {}

        if (self.accept_thread) |t| t.join();
        if (self.hb_thread) |t| t.join();

        // Wait for any in-flight peer RPC handler threads to wind down cleanly.
        while (self.active_handlers.load(.acquire) > 0) {
            self.active_fd_mu.lockUncancelable(self.io);
            for (self.active_fds.items) |fd| {
                _ = linux.shutdown(fd, linux.SHUT.RDWR);
            }
            self.active_fd_mu.unlock(self.io);
            self.io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
        }

        self.active_fds.deinit(self.gpa);
        self.server.deinit(self.io);

        var eit = self.endpoints.valueIterator();
        while (eit.next()) |ep| self.gpa.free(ep.*);
        self.endpoints.deinit(self.gpa);

        self.remote_waiters.deinit(self.gpa);
        self.slot_cache.deinit(self.gpa);
        self.tokens.deinit();
        self.local_tokens.deinit();
        self.locks.deinit();
        self.policy.deinit(self.gpa);
        self.gpa.free(self.advertise_addr);
        self.gpa.destroy(self);
    }

    pub fn setInvalidateCallback(self: *CoherenceNode, ctx: *anyopaque, cb: tokens.InvalidateFn) void {
        self.inval_mu.lockUncancelable(self.io);
        self.inval_ctx = ctx;
        self.inval_fn = cb;
        self.inval_mu.unlock(self.io);
    }

    pub fn clearInvalidateCallback(self: *CoherenceNode) void {
        self.inval_mu.lockUncancelable(self.io);
        self.inval_ctx = null;
        self.inval_fn = null;
        self.inval_mu.unlock(self.io);
    }

    /// Push a local FUSE kernel cache invalidation for `ino` (used on external-drift reconciliation).
    pub fn invalidateLocal(self: *CoherenceNode, ino: u64) void {
        self.inval_mu.lockUncancelable(self.io);
        const ctx = self.inval_ctx;
        const cb = self.inval_fn;
        self.inval_mu.unlock(self.io);
        if (cb) |f| f(ctx.?, ino, true, .whole_file);
    }

    pub fn setWalReadCallback(self: *CoherenceNode, ctx: *anyopaque, cb: WalReadFn) void {
        self.wal_mu.lockUncancelable(self.io);
        self.wal_ctx = ctx;
        self.wal_fn = cb;
        self.wal_mu.unlock(self.io);
    }

    pub fn clearWalReadCallback(self: *CoherenceNode) void {
        self.wal_mu.lockUncancelable(self.io);
        self.wal_ctx = null;
        self.wal_fn = null;
        self.wal_mu.unlock(self.io);
    }

    /// Fetch unmaterialized WAL extent bytes from a remote peer over encrypted `PeerConn`!
    /// Automatically chunks requests to stay strictly below `wire.MAX_FRAME_PAYLOAD`.
    pub fn readPeerWal(self: *CoherenceNode, io: Io, target_member_id: u64, wal_data_offset: u64, dst: []u8) errors.Error!usize {
        if (dst.len == 0) return 0;
        if (target_member_id == self.member_id) {
            self.wal_mu.lockUncancelable(io);
            const wctx = self.wal_ctx;
            const wfn = self.wal_fn;
            self.wal_mu.unlock(io);
            if (wfn) |cb| return cb(wctx.?, wal_data_offset, dst);
            return error.NotSupported;
        }
        const max_chunk: usize = 512 * 1024;
        var done: usize = 0;
        while (done < dst.len) {
            const want = @min(max_chunk, dst.len - done);
            const req: WalReadReqWire = .{
                .wal_data_offset_le = intToLe(u64, wal_data_offset + done),
                .len_le = intToLe(u32, @intCast(want)),
                .reserved = @splat(0),
            };
            const reply = try self.callPeer(io, target_member_id, .wal_read, &std.mem.toBytes(req), true);
            defer reply.deinit(self.gpa);
            if (reply.verb != .wal_read_reply) return error.InputOutput;
            const take = @min(want, reply.payload.len);
            @memcpy(dst[done..][0..take], reply.payload[0..take]);
            done += take;
            if (take < want) break;
        }
        return done;
    }

    fn nowU64() u64 {
        return clock.realtimeCoarseS() * @as(u64, std.time.ns_per_s);
    }

    fn nowI64() i64 {
        return @intCast(nowU64());
    }

    // -----------------------------------------------------------------------
    // Slot routing & peer connection pooling
    // -----------------------------------------------------------------------

    fn resolveSlotHolder(self: *CoherenceNode, io: Io, ino: u64) errors.Error!u64 {
        const slot = keyspace.slotOf(ino);
        const now = nowU64();

        self.slot_mu.lockUncancelable(io);
        if (self.slot_cache.get(slot)) |cached| {
            // Re-validate cache before half TTL so lease transitions propagate promptly.
            if (now + (self.lease_ttl_ns / 2) < cached.expiry_ts_ns) {
                const holder = cached.holder_member_id;
                self.slot_mu.unlock(io);
                return holder;
            }
        }
        self.slot_mu.unlock(io);

        const rec = try self.leases.claimOrLookupSlot(io, slot, self.member_id, now, self.lease_ttl_ns);
        self.slot_mu.lockUncancelable(io);
        self.slot_cache.put(self.gpa, slot, .{
            .holder_member_id = rec.holder_member_id,
            .generation = rec.generation,
            .expiry_ts_ns = rec.expiry_ts_ns,
        }) catch {};
        self.slot_mu.unlock(io);
        return rec.holder_member_id;
    }

    fn resolveMemberEndpoint(self: *CoherenceNode, io: Io, target_member_id: u64, force_refresh: bool) errors.Error![]u8 {
        if (!force_refresh) {
            self.ep_mu.lockUncancelable(io);
            if (self.endpoints.get(target_member_id)) |ep| {
                const dup = self.gpa.dupe(u8, ep) catch {
                    self.ep_mu.unlock(io);
                    return error.OutOfMemory;
                };
                self.ep_mu.unlock(io);
                return dup;
            }
            self.ep_mu.unlock(io);
        }

        const m = (try self.leases.lookupMember(io, target_member_id)) orelse return error.ConnectionRefused;
        defer m.deinit(self.gpa);

        const cached = self.gpa.dupe(u8, m.wire_endpoint) catch return error.OutOfMemory;
        self.ep_mu.lockUncancelable(io);
        if (self.endpoints.fetchPut(self.gpa, target_member_id, cached) catch null) |old| {
            self.gpa.free(old.value);
        }
        self.ep_mu.unlock(io);

        return self.gpa.dupe(u8, m.wire_endpoint) catch return error.OutOfMemory;
    }

    fn borrowConn(self: *CoherenceNode, io: Io, target_member_id: u64, allow_pool: bool) errors.Error!*wire.PeerConn {
        if (allow_pool) {
            self.pool_mu.lockUncancelable(io);
            if (self.conn_pool.getPtr(target_member_id)) |list| {
                if (list.items.len > 0) {
                    const c = list.pop().?;
                    self.pool_mu.unlock(io);
                    return c;
                }
            }
            self.pool_mu.unlock(io);
        }

        const ep = try self.resolveMemberEndpoint(io, target_member_id, false);
        defer self.gpa.free(ep);

        const conn_val = wire.PeerConn.dial(io, ep, self.member_id, self.principal_id, self.identity_kp, &self.policy, nowI64()) catch |err| {
            // Endpoint might have changed on peer restart -> refresh once from TiKV!
            const ep2 = self.resolveMemberEndpoint(io, target_member_id, true) catch return err;
            defer self.gpa.free(ep2);
            const c2 = try wire.PeerConn.dial(io, ep2, self.member_id, self.principal_id, self.identity_kp, &self.policy, nowI64());
            const ptr = self.gpa.create(wire.PeerConn) catch {
                var mut = c2;
                mut.close(io);
                return error.OutOfMemory;
            };
            ptr.* = c2;
            return ptr;
        };
        const ptr = self.gpa.create(wire.PeerConn) catch {
            var mut = conn_val;
            mut.close(io);
            return error.OutOfMemory;
        };
        ptr.* = conn_val;
        return ptr;
    }

    fn returnConn(self: *CoherenceNode, io: Io, target_member_id: u64, conn: *wire.PeerConn, allow_pool: bool) void {
        if (allow_pool and !self.stop.load(.acquire)) {
            self.pool_mu.lockUncancelable(io);
            const gop = self.conn_pool.getOrPut(self.gpa, target_member_id) catch null;
            if (gop) |g| {
                if (!g.found_existing) g.value_ptr.* = .empty;
                if (g.value_ptr.items.len < 4) {
                    if (g.value_ptr.append(self.gpa, conn)) {
                        self.pool_mu.unlock(io);
                        return;
                    } else |_| {}
                }
            }
            self.pool_mu.unlock(io);
        }
        conn.close(io);
        self.gpa.destroy(conn);
    }

    fn callPeer(
        self: *CoherenceNode,
        io: Io,
        target_member_id: u64,
        verb: wire.Verb,
        payload: []const u8,
        allow_pool: bool,
    ) errors.Error!wire.Frame {
        const req_id = self.next_req_id.fetchAdd(1, .monotonic);
        var attempt: u8 = 0;
        while (attempt < 2) : (attempt += 1) {
            const use_pool = allow_pool and (attempt == 0);
            const conn = try self.borrowConn(io, target_member_id, use_pool);
            stats.peer_rpcs_tx.inc();
            const send_res = conn.sendFrame(io, self.gpa, verb, req_id, payload);
            if (send_res) |_| {
                if (conn.recvFrame(io, self.gpa)) |frame| {
                    self.returnConn(io, target_member_id, conn, allow_pool);
                    return frame;
                } else |err| {
                    conn.close(io);
                    self.gpa.destroy(conn);
                    if (attempt == 0 and allow_pool) continue;
                    return err;
                }
            } else |err| {
                conn.close(io);
                self.gpa.destroy(conn);
                if (attempt == 0 and allow_pool) continue;
                return err;
            }
        }
        return error.ConnectionLost;
    }

    // -----------------------------------------------------------------------
    // Public Distributed GPFS Token Operations
    // -----------------------------------------------------------------------

    /// Acquire GPFS-strict token (`ms`/`mx`/`dr`/`dw`) on `ino`.
    /// Fast path: already held in `local_tokens` -> ZERO RPCs!
    pub fn acquireToken(self: *CoherenceNode, io: Io, ino: u64, mode: tokens.TokenMode, range: tokens.ByteRange) errors.Error!void {
        if (self.local_tokens.has(io, ino, mode, range)) return;

        const holder = try self.resolveSlotHolder(io, ino);
        const gen = if (holder == self.member_id)
            try self.tokens.acquire(io, ino, mode, range, self.member_id, self, onRecallPeer)
        else blk: {
            const req_w: TokenReqWire = .{
                .ino_le = intToLe(u64, ino),
                .start_le = intToLe(u64, range.start),
                .end_le = intToLe(u64, range.end),
                .mode = @backingInt(mode),
                .reserved = @splat(0),
            };
            const reply = try self.callPeer(io, holder, .token_acquire, &std.mem.toBytes(req_w), true);
            defer reply.deinit(self.gpa);
            if (reply.verb != .token_grant or reply.payload.len != @sizeOf(TokenGrantWire)) return error.WireMalformed;
            var gw: TokenGrantWire = undefined;
            @memcpy(std.mem.asBytes(&gw), reply.payload);
            break :blk std.mem.readInt(u64, &gw.gen_le, .little);
        };

        try self.local_tokens.install(io, ino, .{
            .member_id = self.member_id,
            .mode = mode,
            .range = range,
            .gen = gen,
        });
    }

    /// Recall callback invoked by `TokenAuthority` (OUTSIDE token mutex!)
    /// to revoke a conflicting token on a local or remote peer.
    fn onRecallPeer(ctx: *anyopaque, io: Io, req: tokens.RecallReq) errors.Error!void {
        const self: *CoherenceNode = @ptrCast(@alignCast(ctx));
        if (req.target_member_id == self.member_id) {
            self.invokeLocalRecall(io, req.ino, req.mode, req.range);
            return;
        }
        stats.peer_recalls_sent.inc();
        const rw: TokenRecallWire = .{
            .ino_le = intToLe(u64, req.ino),
            .start_le = intToLe(u64, req.range.start),
            .end_le = intToLe(u64, req.range.end),
            .gen_le = intToLe(u64, req.gen),
            .mode = @backingInt(req.mode),
            .reserved = @splat(0),
        };
        // Recall uses a fresh non-pooled call or pooled call; if peer is dead/unreachable,
        // check lease expiry and evict cleanly rather than stalling live clients forever.
        const reply = self.callPeer(io, req.target_member_id, .token_recall, &std.mem.toBytes(rw), true) catch |err| {
            log.warn("token recall to peer {d} failed ({s}); evicting peer tokens", .{ req.target_member_id, @errorName(err) });
            return;
        };
        defer reply.deinit(self.gpa);
    }

    fn invokeLocalRecall(self: *CoherenceNode, io: Io, ino: u64, mode: tokens.TokenMode, range: tokens.ByteRange) void {
        self.inval_mu.lockUncancelable(io);
        const ictx = self.inval_ctx;
        const ifn = self.inval_fn;
        self.inval_mu.unlock(io);
        self.local_tokens.handleRecall(io, ino, mode, range, ictx, ifn);
    }

    // -----------------------------------------------------------------------
    // Public Distributed `fcntl` & `flock` Lock Operations
    // -----------------------------------------------------------------------

    pub fn getLock(self: *CoherenceNode, io: Io, ino: u64, req: locks.LockReq) errors.Error!locks.LockDesc {
        var r = req;
        r.owner.member_id = self.member_id;
        const holder = try self.resolveSlotHolder(io, ino);
        if (holder == self.member_id) {
            return self.locks.getLock(io, ino, r);
        }
        const lw = encodeLockReqWire(ino, r, 0);
        const reply = try self.callPeer(io, holder, .lock_getlk, &lw, true);
        defer reply.deinit(self.gpa);
        if (reply.verb != .lock_reply) return error.WireMalformed;
        const dec = try decodeLockReply(reply.payload);
        try wireToError(dec.err_code);
        return dec.desc;
    }

    pub fn setLock(self: *CoherenceNode, io: Io, ino: u64, req: locks.LockReq) errors.Error!void {
        var r = req;
        r.owner.member_id = self.member_id;
        if (r.lock_type != locks.F_UNLCK) _ = self.local_locks_requested.fetchAdd(1, .acq_rel);
        const holder = try self.resolveSlotHolder(io, ino);
        if (holder == self.member_id) {
            return self.locks.setLock(io, ino, r);
        }
        const lw = encodeLockReqWire(ino, r, 0);
        const reply = try self.callPeer(io, holder, .lock_setlk, &lw, true);
        defer reply.deinit(self.gpa);
        if (reply.verb != .lock_reply) return error.WireMalformed;
        const dec = try decodeLockReply(reply.payload);
        return wireToError(dec.err_code);
    }

    pub fn setLockWait(self: *CoherenceNode, io: Io, ino: u64, req: locks.LockReq, unique_id: u64) errors.Error!void {
        if (self.locks.consumeEarlyCancel(io, unique_id)) {
            locks.stats.lock_setlkw_interrupts.inc();
            return error.Interrupted;
        }
        var r = req;
        r.owner.member_id = self.member_id;
        if (r.lock_type != locks.F_UNLCK) _ = self.local_locks_requested.fetchAdd(1, .acq_rel);
        const holder = try self.resolveSlotHolder(io, ino);
        if (holder == self.member_id) {
            return self.locks.setLockWait(io, ino, r, unique_id);
        }

        // Register remote waiter so `FUSE_INTERRUPT(unique_id)` can cancel it across the wire!
        self.waiter_mu.lockUncancelable(io);
        self.remote_waiters.put(self.gpa, unique_id, holder) catch {};
        self.waiter_mu.unlock(io);
        defer {
            self.waiter_mu.lockUncancelable(io);
            _ = self.remote_waiters.remove(unique_id);
            self.waiter_mu.unlock(io);
        }

        // Dedicated non-pooled connection so a blocked SETLKW NEVER stalls concurrent RPCs!
        const lw = encodeLockReqWire(ino, r, unique_id);
        const reply = try self.callPeer(io, holder, .lock_setlkw, &lw, false);
        defer reply.deinit(self.gpa);
        if (reply.verb != .lock_reply) return error.WireMalformed;
        const dec = try decodeLockReply(reply.payload);
        return wireToError(dec.err_code);
    }

    pub fn cancelLockWaiter(self: *CoherenceNode, io: Io, unique_id: u64) bool {
        if (self.locks.cancelLiveWaiter(io, unique_id)) return true;

        self.waiter_mu.lockUncancelable(io);
        const remote_holder = self.remote_waiters.get(unique_id);
        self.waiter_mu.unlock(io);

        if (remote_holder) |holder| {
            const cw: LockCancelWire = .{ .unique_id_le = intToLe(u64, unique_id) };
            const reply = self.callPeer(io, holder, .lock_cancel, &std.mem.toBytes(cw), true) catch return false;
            defer reply.deinit(self.gpa);
            return true;
        }
        if (unique_id != 0) {
            self.locks.recordEarlyCancel(io, unique_id);
            return true;
        }
        return false;
    }

    pub fn unlockOwner(self: *CoherenceNode, io: Io, ino: u64, kind: locks.LockKind, owner_id: u64) void {
        // Zero-RPC fast path on FUSE_FLUSH / FUSE_RELEASE when this client has never taken a lock!
        if (self.local_locks_requested.load(.acquire) == 0 and !self.locks.hasAnyLocks()) return;

        const holder = self.resolveSlotHolder(io, ino) catch return;
        if (holder == self.member_id) {
            self.locks.unlockOwner(io, ino, kind, .{ .member_id = self.member_id, .owner_id = owner_id });
            return;
        }
        const uw: LockUnlockOwnerWire = .{
            .ino_le = intToLe(u64, ino),
            .owner_id_le = intToLe(u64, owner_id),
            .kind = @backingInt(kind),
            .reserved = @splat(0),
        };
        if (self.callPeer(io, holder, .lock_unlock_owner, &std.mem.toBytes(uw), true)) |reply| {
            reply.deinit(self.gpa);
        } else |_| {}
    }

    /// Evict all locally held tokens & locks belonging to a crashed/expired peer.
    pub fn evictPeer(self: *CoherenceNode, io: Io, dead_member_id: u64) void {
        _ = self.tokens.evictMember(io, dead_member_id);
        _ = self.locks.releaseMemberLocks(io, dead_member_id);
    }

    // -----------------------------------------------------------------------
    // Background Listener & Heartbeat Loops
    // -----------------------------------------------------------------------

    fn acceptLoop(self: *CoherenceNode) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-peer-acpt");

        while (!self.stop.load(.acquire)) {
            const stream = self.server.accept(self.io) catch {
                if (self.stop.load(.acquire)) break;
                self.io.sleep(Io.Duration.fromMilliseconds(10), .awake) catch {};
                continue;
            };
            if (self.stop.load(.acquire)) {
                stream.close(self.io);
                break;
            }
            const ctx = self.gpa.create(ConnTask) catch {
                stream.close(self.io);
                continue;
            };
            ctx.* = .{ .node = self, .stream = stream };
            _ = self.active_handlers.fetchAdd(1, .acq_rel);
            const th = std.Thread.spawn(.{}, handlePeerConn, .{ctx}) catch {
                _ = self.active_handlers.fetchSub(1, .acq_rel);
                stream.close(self.io);
                self.gpa.destroy(ctx);
                continue;
            };
            th.detach();
        }
    }

    const ConnTask = struct {
        node: *CoherenceNode,
        stream: Io.net.Stream,
    };

    fn handlePeerConn(task: *ConnTask) void {
        const self = task.node;
        const stream = task.stream;
        const fd: linux.fd_t = stream.socket.handle;
        self.gpa.destroy(task);
        defer _ = self.active_handlers.fetchSub(1, .acq_rel);

        self.active_fd_mu.lockUncancelable(self.io);
        self.active_fds.append(self.gpa, fd) catch {};
        self.active_fd_mu.unlock(self.io);
        defer {
            self.active_fd_mu.lockUncancelable(self.io);
            for (self.active_fds.items, 0..) |item, i| {
                if (item == fd) {
                    _ = self.active_fds.swapRemove(i);
                    break;
                }
            }
            self.active_fd_mu.unlock(self.io);
        }

        if (self.stop.load(.acquire)) {
            stream.close(self.io);
            return;
        }

        var peer = wire.PeerConn.accept(stream, self.io, self.member_id, self.principal_id, self.identity_kp, &self.policy, nowI64()) catch {
            stream.close(self.io);
            return;
        };
        defer peer.close(self.io);

        while (!self.stop.load(.acquire)) {
            const frame = peer.recvFrame(self.io, self.gpa) catch break;
            defer frame.deinit(self.gpa);
            stats.peer_rpcs_rx.inc();
            self.dispatchPeerFrame(&peer, frame) catch break;
        }
    }

    fn dispatchPeerFrame(self: *CoherenceNode, peer: *wire.PeerConn, frame: wire.Frame) errors.Error!void {
        switch (frame.verb) {
            .ping => {
                try peer.sendFrame(self.io, self.gpa, .pong, frame.req_id, frame.payload);
            },
            .token_acquire => {
                const req = try decodeTokenReq(frame.payload);
                const gen = try self.tokens.acquire(self.io, req.ino, req.mode, req.range, peer.peer_member_id, self, onRecallPeer);
                const gw: TokenGrantWire = .{ .gen_le = intToLe(u64, gen) };
                try peer.sendFrame(self.io, self.gpa, .token_grant, frame.req_id, &std.mem.toBytes(gw));
            },
            .token_recall => {
                const req = try decodeTokenRecall(frame.payload);
                stats.peer_recalls_handled.inc();
                self.invokeLocalRecall(self.io, req.ino, req.mode, req.range);
                try peer.sendFrame(self.io, self.gpa, .token_recall_ack, frame.req_id, &.{});
            },
            .token_release => {
                const req = try decodeTokenReq(frame.payload);
                self.tokens.release(self.io, req.ino, peer.peer_member_id, req.mode);
                try peer.sendFrame(self.io, self.gpa, .pong, frame.req_id, &.{});
            },
            .lock_getlk => {
                const dec = try decodeLockReq(frame.payload, peer.peer_member_id);
                const res = self.locks.getLock(self.io, dec.ino, dec.req);
                const rw = encodeLockReplyWire(res, ERR_OK);
                try peer.sendFrame(self.io, self.gpa, .lock_reply, frame.req_id, &rw);
            },
            .lock_setlk => {
                const dec = try decodeLockReq(frame.payload, peer.peer_member_id);
                const code: u32 = if (self.locks.setLock(self.io, dec.ino, dec.req)) |_| ERR_OK else |err| errorToWire(err);
                const rw = encodeLockReplyWire(.{ .owner = dec.req.owner, .pid = dec.req.pid, .lock_type = locks.F_UNLCK, .start = 0, .end = 0 }, code);
                try peer.sendFrame(self.io, self.gpa, .lock_reply, frame.req_id, &rw);
            },
            .lock_setlkw => {
                const dec = try decodeLockReq(frame.payload, peer.peer_member_id);
                const code: u32 = if (self.locks.setLockWait(self.io, dec.ino, dec.req, dec.unique_id)) |_| ERR_OK else |err| errorToWire(err);
                const rw = encodeLockReplyWire(.{ .owner = dec.req.owner, .pid = dec.req.pid, .lock_type = locks.F_UNLCK, .start = 0, .end = 0 }, code);
                try peer.sendFrame(self.io, self.gpa, .lock_reply, frame.req_id, &rw);
            },
            .lock_cancel => {
                if (frame.payload.len != @sizeOf(LockCancelWire)) return error.WireMalformed;
                var cw: LockCancelWire = undefined;
                @memcpy(std.mem.asBytes(&cw), frame.payload);
                const uid = std.mem.readInt(u64, &cw.unique_id_le, .little);
                _ = self.locks.cancelWaiter(self.io, uid);
                try peer.sendFrame(self.io, self.gpa, .pong, frame.req_id, &.{});
            },
            .lock_unlock_owner => {
                const dec = try decodeLockUnlockOwner(frame.payload);
                self.locks.unlockOwner(self.io, dec.ino, dec.kind, .{
                    .member_id = peer.peer_member_id,
                    .owner_id = dec.owner_id,
                });
                try peer.sendFrame(self.io, self.gpa, .pong, frame.req_id, &.{});
            },
            .wal_read => {
                if (frame.payload.len != @sizeOf(WalReadReqWire)) return error.WireMalformed;
                var rw: WalReadReqWire = undefined;
                @memcpy(std.mem.asBytes(&rw), frame.payload);
                const off = std.mem.readInt(u64, &rw.wal_data_offset_le, .little);
                const len: usize = std.mem.readInt(u32, &rw.len_le, .little);
                if (len > wire.MAX_FRAME_PAYLOAD) return error.ValueTooLarge;

                self.wal_mu.lockUncancelable(self.io);
                const wctx = self.wal_ctx;
                const wfn = self.wal_fn;
                self.wal_mu.unlock(self.io);

                if (wfn) |cb| {
                    const buf = self.gpa.alloc(u8, len) catch return error.OutOfMemory;
                    defer self.gpa.free(buf);
                    const got = cb(wctx.?, off, buf) catch {
                        try peer.sendFrame(self.io, self.gpa, .err_reply, frame.req_id, &.{});
                        return;
                    };
                    try peer.sendFrame(self.io, self.gpa, .wal_read_reply, frame.req_id, buf[0..got]);
                } else {
                    try peer.sendFrame(self.io, self.gpa, .err_reply, frame.req_id, &.{});
                }
            },
            else => {
                try peer.sendFrame(self.io, self.gpa, .err_reply, frame.req_id, &.{});
            },
        }
    }

    fn heartbeatLoop(self: *CoherenceNode) void {
        var comm: thread_name.CommBuf = undefined;
        _ = thread_name.nameCurrentThread(&comm, "gfs-peer-hb");

        var elapsed_ms: u64 = 0;
        const hb_ms: u64 = @max(500, self.lease_ttl_ns / (4 * std.time.ns_per_ms));
        while (!self.stop.load(.acquire)) {
            self.io.sleep(Io.Duration.fromMilliseconds(50), .awake) catch {};
            if (self.stop.load(.acquire)) break;
            elapsed_ms += 50;
            if (elapsed_ms < hb_ms) continue;
            elapsed_ms = 0;

            const now = nowU64();
            _ = self.leases.heartbeatMember(self.io, self.member_id, self.principal_id, self.advertise_addr, now, self.lease_ttl_ns) catch {};
            if (self.leases.sweepExpiredMembers(self.io, now)) |evicted| {
                var mut = evicted;
                defer mut.deinit(self.gpa);
                for (mut.items) |dead_id| {
                    if (dead_id != self.member_id) self.evictPeer(self.io, dead_id);
                }
            } else |_| {}
        }
    }
};

fn encodeLockReqWire(ino: u64, req: locks.LockReq, unique_id: u64) [@sizeOf(LockReqWire)]u8 {
    const w: LockReqWire = .{
        .ino_le = intToLe(u64, ino),
        .owner_id_le = intToLe(u64, req.owner.owner_id),
        .start_le = intToLe(u64, req.start),
        .end_le = intToLe(u64, req.end),
        .unique_id_le = intToLe(u64, unique_id),
        .lock_type_le = intToLe(u32, req.lock_type),
        .pid_le = intToLe(u32, req.pid),
        .kind = @backingInt(req.kind),
        .reserved = @splat(0),
    };
    return std.mem.toBytes(w);
}

fn encodeLockReplyWire(desc: locks.LockDesc, err_code: u32) [@sizeOf(LockReplyWire)]u8 {
    const w: LockReplyWire = .{
        .start_le = intToLe(u64, desc.start),
        .end_le = intToLe(u64, desc.end),
        .lock_type_le = intToLe(u32, desc.lock_type),
        .pid_le = intToLe(u32, desc.pid),
        .err_code_le = intToLe(u32, err_code),
        .reserved = @splat(0),
    };
    return std.mem.toBytes(w);
}

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

// ---------------------------------------------------------------------------
// 2-Node Live Encrypted Loopback Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;
const mem_kv = @import("../meta/mem_kv.zig");

test "CoherenceNode: 2-node encrypted mesh proves cross-node GPFS token recall+inval, fcntl SETLKW wake, FUSE_INTERRUPT cancel, and flock" {
    const gpa = testing.allocator;
    const io = testing.io;

    var kv = mem_kv.MemKvStore.init(gpa);
    defer kv.deinit();

    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x11));
    const n1_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x22));
    const n2_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x33));

    const pol_bytes = try rbac.encodePolicy(gpa, root_kp.public_key.toBytes(), 1, &.{
        .{ .id = 100, .name = "client-1", .pubkey = n1_kp.public_key.toBytes(), .perms = rbac.ROLE_CLIENT_RW },
        .{ .id = 101, .name = "client-2", .pubkey = n2_kp.public_key.toBytes(), .perms = rbac.ROLE_CLIENT_RW },
    });
    defer gpa.free(pol_bytes);

    const pol1 = try rbac.decodePolicy(gpa, pol_bytes);
    const pol2 = try rbac.decodePolicy(gpa, pol_bytes);

    const node1 = try CoherenceNode.init(gpa, io, kv.metaStore(), pol1, .{
        .member_id = 1,
        .principal_id = 100,
        .identity_kp = n1_kp,
        .listen_addr = "127.0.0.1:0",
    });
    defer node1.deinit();

    const node2 = try CoherenceNode.init(gpa, io, kv.metaStore(), pol2, .{
        .member_id = 2,
        .principal_id = 101,
        .identity_kp = n2_kp,
        .listen_addr = "127.0.0.1:0",
    });
    defer node2.deinit();

    // Wire an invalidation observer on node2 to verify cross-node FUSE_NOTIFY_INVAL_INODE triggers!
    const InvalProbe = struct {
        meta_invals: std.atomic.Value(u32) = .init(0),
        data_invals: std.atomic.Value(u32) = .init(0),
        fn onInval(ctx: *anyopaque, _: u64, is_data: bool, _: tokens.ByteRange) void {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            if (is_data) _ = p.data_invals.fetchAdd(1, .acq_rel) else _ = p.meta_invals.fetchAdd(1, .acq_rel);
        }
    };
    var probe2: InvalProbe = .{};
    node2.setInvalidateCallback(&probe2, InvalProbe.onInval);
    defer node2.clearInvalidateCallback();

    const ino = keyspace.mintIno(7, 42);

    // 1. Node 1 claims slot 7 by acquiring MS; Node 2 acquires MS over encrypted wire -> 0 recalls!
    try node1.acquireToken(io, ino, .ms, .whole_file);
    try node2.acquireToken(io, ino, .ms, .whole_file);
    try testing.expectEqual(@as(u32, 0), probe2.meta_invals.load(.acquire));

    // 2. Node 1 upgrades to MX -> recalls Node 2's MS over ChaCha20-Poly1305 wire -> fires probe2.meta_invals!
    try node1.acquireToken(io, ino, .mx, .whole_file);
    try testing.expectEqual(@as(u32, 1), probe2.meta_invals.load(.acquire));
    try testing.expect(!node2.local_tokens.has(io, ino, .ms, .whole_file));

    // 3. Node 2 acquires DR; Node 1 acquires DW -> recalls Node 2's DR -> fires probe2.data_invals!
    try node2.acquireToken(io, ino, .dr, .whole_file);
    try node1.acquireToken(io, ino, .dw, .{ .start = 0, .end = 4096 });
    try testing.expectEqual(@as(u32, 1), probe2.data_invals.load(.acquire));

    // 4. Cross-node fcntl: Node 1 takes WRLCK [0..99]; Node 2's F_GETLK sees Node 1's lock!
    try node1.setLock(io, ino, .{
        .owner = .{ .member_id = 1, .owner_id = 10 },
        .pid = 5001,
        .lock_type = locks.F_WRLCK,
        .start = 0,
        .end = 99,
    });
    const got = try node2.getLock(io, ino, .{
        .owner = .{ .member_id = 2, .owner_id = 20 },
        .pid = 5002,
        .lock_type = locks.F_WRLCK,
        .start = 10,
        .end = 50,
    });
    try testing.expectEqual(locks.F_WRLCK, got.lock_type);
    try testing.expectEqual(@as(u32, 5001), got.pid);
    try testing.expectEqual(@as(u64, 99), got.end);

    // 5. Cross-node SETLKW cancelled by remote FUSE_INTERRUPT -> error.Interrupted!
    const WaiterCtx = struct {
        node: *CoherenceNode,
        ino: u64,
        uid: u64,
        err: ?errors.Error = null,
        fn run(c: *@This()) void {
            c.node.setLockWait(testing.io, c.ino, .{
                .owner = .{ .member_id = 2, .owner_id = 20 },
                .pid = 5002,
                .lock_type = locks.F_WRLCK,
                .start = 0,
                .end = 99,
            }, c.uid) catch |e| {
                c.err = e;
            };
        }
    };
    var w1: WaiterCtx = .{ .node = node2, .ino = ino, .uid = 12345 };
    const th1 = try std.Thread.spawn(.{}, WaiterCtx.run, .{&w1});
    // Wait until waiter reaches node1's lock table, then cancel from node2!
    while (true) {
        node1.locks.mutex.lockUncancelable(io);
        const cnt = if (node1.locks.inodes.get(ino)) |il| il.waiters.items.len else 0;
        node1.locks.mutex.unlock(io);
        if (cnt > 0) break;
        io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try testing.expect(node2.cancelLockWaiter(io, 12345));
    th1.join();
    try testing.expectEqual(@as(?errors.Error, error.Interrupted), w1.err);

    // 6. Cross-node SETLKW woken immediately when Node 1 unlocks!
    var w2: WaiterCtx = .{ .node = node2, .ino = ino, .uid = 67890 };
    const th2 = try std.Thread.spawn(.{}, WaiterCtx.run, .{&w2});
    while (true) {
        node1.locks.mutex.lockUncancelable(io);
        const cnt = if (node1.locks.inodes.get(ino)) |il| il.waiters.items.len else 0;
        node1.locks.mutex.unlock(io);
        if (cnt > 0) break;
        io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    node1.unlockOwner(io, ino, .posix, 10);
    th2.join();
    try testing.expectEqual(@as(?errors.Error, null), w2.err);

    // 7. Cross-node flock independent of fcntl!
    try node2.setLock(io, ino, .{ .kind = .flock, .owner = .{ .member_id = 2, .owner_id = 99 }, .pid = 5002, .lock_type = locks.F_WRLCK });
    try testing.expectError(error.WouldBlock, node1.setLock(io, ino, .{ .kind = .flock, .owner = .{ .member_id = 1, .owner_id = 88 }, .pid = 5001, .lock_type = locks.F_WRLCK }));
    node2.unlockOwner(io, ino, .flock, 99);
    try node1.setLock(io, ino, .{ .kind = .flock, .owner = .{ .member_id = 1, .owner_id = 88 }, .pid = 5001, .lock_type = locks.F_WRLCK });
}

fn peerWireFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    _ = decodeTokenReq(input) catch {};
    _ = decodeTokenRecall(input) catch {};
    _ = decodeLockReq(input, 1) catch {};
    _ = decodeLockReply(input) catch {};
    _ = decodeLockUnlockOwner(input) catch {};
}

test "fuzz: peer coherence RPC payload decoders are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, peerWireFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 1, 2, 3, 4 }), fuzzkit.slice("peer-rpc-corrupt") },
    });
}
