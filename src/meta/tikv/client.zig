//! Pure-Zig Native TiKV + PD `MetaStore` Client over HTTP/2 gRPC (charter §5.1).
//!
//! Zero Rust/Go/C++ FFI bridges. Speaks upstream `pdpb` + `kvrpcpb` wire format
//! directly over persistent HTTP/2 connections (`http2.zig`) using:
//!   - `TsoBatcher` (`tso.zig`) to coalesce concurrent timestamp requests.
//!   - Lock-free `ArcSwap` `RegionCache` (`region_cache.zig`) for zero-lock
//!     Region routing and automatic split/leader refresh on `EpochNotMatch` /
//!     `NotLeader` / `ServerIsBusy`.
//!   - TiKV **1PC** (`try_one_pc = true`) whenever all mutations fall in one
//!     Region (the common case under our Slot Forest keyspace).
//!   - TiKV **Async Commit** (`use_async_commit = true`) for multi-region txns,
//!     with automatic **2PC fallback** if any Region returns `min_commit_ts == 0`.
//!   - Sorted **Pessimistic Locking** (`KvPessimisticLock` / `KVPessimisticRollback`)
//!     enforcing Charter §2 Level 7 deadlock-free ascending key order.
//!   - Automatic `KeyIsLocked` resolution via `KvCheckTxnStatus` + `KvResolveLock`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const store_mod = @import("../store.zig");
const errors = @import("../../core/errors.zig");
const clock = @import("../../core/clock.zig");
const proto = @import("proto.zig");
const http2 = @import("http2.zig");
const region_cache = @import("region_cache.zig");
const tso = @import("tso.zig");

const MAX_RETRIES: usize = 16;
const MAX_LOCK_ROUNDS: usize = 64;
const LOCK_WAIT_BUDGET_MS: u64 = 35_000;
const DEFAULT_LOCK_TTL_MS: u64 = 3000;
const PESSIMISTIC_LOCK_TTL_MS: u64 = 30_000;
/// Official TiKV batch caps (matching client-go): keep every KvPrewrite / KvCommit /
/// KvBatchRollback / KvPessimisticLock RPC well below TiKV's 8 MiB raft-entry-max-size!
const MAX_ONE_PC_KEYS: usize = 64;
const MAX_ONE_PC_BYTES: usize = 64 * 1024;
const MAX_ASYNC_COMMIT_KEYS: usize = 256;
const MAX_BATCH_KEYS: usize = 512;
const MAX_BATCH_BYTES: usize = 256 * 1024;

const StagedOp = union(enum) {
    put: []u8,
    delete,
};

const StagedEntry = struct {
    key: []u8,
    op: StagedOp,

    fn wireBytes(self: StagedEntry) usize {
        return self.key.len + 16 + switch (self.op) {
            .put => |v| v.len,
            .delete => 0,
        };
    }

    fn deinit(self: StagedEntry, gpa: Allocator) void {
        gpa.free(self.key);
        switch (self.op) {
            .put => |v| gpa.free(v),
            .delete => {},
        }
    }
};

const TiKvTx = struct {
    start_ts: u64,
    for_update_ts: u64,
    opts: store_mod.TxOptions,
    started_ns: u64,
    staged: std.ArrayList(StagedEntry) = .empty,
    locked_keys: std.ArrayList([]u8) = .empty,
    primary_key: ?[]u8 = null,

    fn deinit(self: *TiKvTx, gpa: Allocator) void {
        for (self.staged.items) |s| s.deinit(gpa);
        self.staged.deinit(gpa);
        for (self.locked_keys.items) |k| gpa.free(k);
        self.locked_keys.deinit(gpa);
        if (self.primary_key) |pk| gpa.free(pk);
        gpa.destroy(self);
    }

    fn findStaged(self: *const TiKvTx, key: []const u8) ?StagedOp {
        for (self.staged.items) |s| {
            if (std.mem.eql(u8, s.key, key)) return s.op;
        }
        return null;
    }

    fn isKeyLocked(self: *const TiKvTx, key: []const u8) bool {
        for (self.locked_keys.items) |k| {
            if (std.mem.eql(u8, k, key)) return true;
        }
        return false;
    }
};

const ConnEntry = struct {
    addr: []u8,
    conn: *http2.H2ClientConn,
};

const StoreAddrEntry = struct {
    store_id: u64,
    addr: []u8,
};

pub const TiKvStore = struct {
    gpa: Allocator,
    pd_addr: []u8,
    cluster_id: u64 = 0,
    regions: region_cache.RegionCache,
    tso_batcher: tso.TsoBatcher,

    conn_mu: Io.Mutex = .init,
    conns: std.ArrayList(ConnEntry) = .empty,

    store_mu: Io.Mutex = .init,
    stores: std.ArrayList(StoreAddrEntry) = .empty,

    pub fn init(gpa: Allocator, io: Io, pd_addr: []const u8) errors.Error!*TiKvStore {
        const self = gpa.create(TiKvStore) catch return error.OutOfMemory;
        errdefer gpa.destroy(self);

        const pd_dup = gpa.dupe(u8, pd_addr) catch return error.OutOfMemory;
        errdefer gpa.free(pd_dup);

        const regions = region_cache.RegionCache.init(gpa) catch return error.OutOfMemory;
        self.* = .{
            .gpa = gpa,
            .pd_addr = pd_dup,
            .regions = regions,
            .tso_batcher = undefined,
        };
        errdefer self.deinit(io);
        self.tso_batcher = tso.TsoBatcher.init(self, fetchTsoCallback);

        // Bootstrap cluster_id from PD GetMembers.
        try self.bootstrapClusterId(io);
        return self;
    }

    pub fn deinit(self: *TiKvStore, io: Io) void {
        self.regions.deinit();
        for (self.conns.items) |c| {
            c.conn.close(io);
            self.gpa.free(c.addr);
        }
        self.conns.deinit(self.gpa);
        for (self.stores.items) |s| self.gpa.free(s.addr);
        self.stores.deinit(self.gpa);
        self.gpa.free(self.pd_addr);
        self.gpa.destroy(self);
    }

    pub fn metaStore(self: *TiKvStore) store_mod.MetaStore {
        return .{ .ptr = self, .vtable = &vtable };
    }

    const vtable: store_mod.MetaStore.VTable = .{
        .beginTx = beginTx,
        .get = get,
        .batchGet = batchGet,
        .scan = scan,
        .put = put,
        .delete = delete,
        .lockKeys = lockKeys,
        .commit = commit,
        .rollback = rollback,
    };

    fn of(ptr: *anyopaque) *TiKvStore {
        return @ptrCast(@alignCast(ptr));
    }

    fn txOf(h: store_mod.MetaStore.TxHandle) *TiKvTx {
        return @ptrCast(@alignCast(h));
    }

    // -----------------------------------------------------------------------
    // HTTP/2 connection pool + PD RPCs
    // -----------------------------------------------------------------------

    fn getOrConnect(self: *TiKvStore, io: Io, addr: []const u8) errors.Error!*http2.H2ClientConn {
        self.conn_mu.lockUncancelable(io);
        defer self.conn_mu.unlock(io);
        for (self.conns.items) |c| {
            if (std.mem.eql(u8, c.addr, addr)) return c.conn;
        }
        const conn = http2.H2ClientConn.connect(self.gpa, io, addr) catch |e| return mapH2Error(e);
        errdefer conn.close(io);
        const dup = self.gpa.dupe(u8, addr) catch return error.OutOfMemory;
        errdefer self.gpa.free(dup);
        self.conns.append(self.gpa, .{ .addr = dup, .conn = conn }) catch return error.OutOfMemory;
        return conn;
    }

    fn evictConn(self: *TiKvStore, io: Io, addr: []const u8) void {
        self.conn_mu.lockUncancelable(io);
        defer self.conn_mu.unlock(io);
        for (self.conns.items, 0..) |c, i| {
            if (std.mem.eql(u8, c.addr, addr)) {
                c.conn.close(io);
                self.gpa.free(c.addr);
                _ = self.conns.swapRemove(i);
                return;
            }
        }
    }

    fn callGrpc(self: *TiKvStore, io: Io, addr: []const u8, path: []const u8, req_bytes: []const u8) errors.Error![]u8 {
        var attempt: u32 = 0;
        while (attempt < 8) : (attempt += 1) {
            const conn = self.getOrConnect(io, addr) catch |e| {
                if (attempt + 1 < 8) {
                    const ms: i64 = @min(500, 25 * (@as(i64, 1) << @min(attempt, 4)));
                    io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
                    continue;
                }
                return e;
            };
            const res = conn.unaryCall(io, self.gpa, path, req_bytes) catch |e| {
                self.evictConn(io, addr);
                if (attempt + 1 < 8) {
                    const ms: i64 = @min(500, 25 * (@as(i64, 1) << @min(attempt, 4)));
                    io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
                    continue;
                }
                return mapH2Error(e);
            };
            if (res.grpc_status != 0) {
                const st = res.grpc_status;
                res.deinit(self.gpa);
                // Retry transient gRPC status (4=DEADLINE_EXCEEDED, 8=RESOURCE_EXHAUSTED,
                // 10=ABORTED, 14=UNAVAILABLE — e.g. PD/TiKV leader election!).
                if ((st == 4 or st == 8 or st == 10 or st == 14) and attempt + 1 < 8) {
                    self.evictConn(io, addr);
                    const ms: i64 = @min(500, 50 * (@as(i64, 1) << @min(attempt, 3)));
                    io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
                    continue;
                }
                return error.BackendTemporarilyUnavailable;
            }
            return res.payload;
        }
        return error.ConnectionLost;
    }

    fn bootstrapClusterId(self: *TiKvStore, io: Io) errors.Error!void {
        const req = (proto.GetMembersRequest{}).encode(self.gpa) catch return error.OutOfMemory;
        defer self.gpa.free(req);
        const resp_bytes = try self.callGrpc(io, self.pd_addr, "/pdpb.PD/GetMembers", req);
        defer self.gpa.free(resp_bytes);
        const resp = proto.GetMembersResponse.decode(resp_bytes) catch return error.WireMalformed;
        if (resp.header.has_error) return error.BackendTemporarilyUnavailable;
        self.cluster_id = resp.header.cluster_id;
    }

    fn fetchTsoCallback(ctx: *anyopaque, io: Io, count: u32) errors.Error!tso.BatchResult {
        const self: *TiKvStore = @ptrCast(@alignCast(ctx));
        const req = (proto.TsoRequest{
            .header = .{ .cluster_id = self.cluster_id },
            .count = count,
        }).encode(self.gpa) catch return error.OutOfMemory;
        defer self.gpa.free(req);

        var attempt: u32 = 0;
        while (attempt < 8) : (attempt += 1) {
            const resp_bytes = try self.callGrpc(io, self.pd_addr, "/pdpb.PD/Tso", req);
            defer self.gpa.free(resp_bytes);
            const resp = proto.TsoResponse.decode(resp_bytes) catch return error.WireMalformed;
            if (!resp.header.has_error and resp.count > 0) {
                return .{
                    .physical = resp.timestamp.physical,
                    .last_logical = resp.timestamp.logical,
                };
            }
            if (attempt + 1 < 8) {
                const ms: i64 = @min(500, 50 * (@as(i64, 1) << @min(attempt, 3)));
                io.sleep(Io.Duration.fromMilliseconds(ms), .awake) catch {};
            }
        }
        return error.BackendTemporarilyUnavailable;
    }

    fn resolveStoreAddr(self: *TiKvStore, io: Io, store_id: u64) errors.Error![]u8 {
        {
            self.store_mu.lockUncancelable(io);
            defer self.store_mu.unlock(io);
            for (self.stores.items) |s| {
                if (s.store_id == store_id) return self.gpa.dupe(u8, s.addr) catch return error.OutOfMemory;
            }
        }
        const req = (proto.GetStoreRequest{
            .header = .{ .cluster_id = self.cluster_id },
            .store_id = store_id,
        }).encode(self.gpa) catch return error.OutOfMemory;
        defer self.gpa.free(req);
        const resp_bytes = try self.callGrpc(io, self.pd_addr, "/pdpb.PD/GetStore", req);
        defer self.gpa.free(resp_bytes);
        const resp = proto.GetStoreResponse.decode(resp_bytes) catch return error.WireMalformed;
        const st = resp.store orelse return error.BackendTemporarilyUnavailable;
        if (st.address.len == 0) return error.BackendTemporarilyUnavailable;

        const addr_cache = self.gpa.dupe(u8, st.address) catch return error.OutOfMemory;
        errdefer self.gpa.free(addr_cache);
        const addr_ret = self.gpa.dupe(u8, st.address) catch return error.OutOfMemory;

        self.store_mu.lockUncancelable(io);
        defer self.store_mu.unlock(io);
        self.stores.append(self.gpa, .{ .store_id = store_id, .addr = addr_cache }) catch {
            self.gpa.free(addr_cache);
            self.gpa.free(addr_ret);
            return error.OutOfMemory;
        };
        return addr_ret;
    }

    /// Locate the Region covering `raw_key` (latch-free `RegionCache` hit or PD lookup).
    fn locateRegion(self: *TiKvStore, io: Io, raw_key: []const u8) errors.Error!region_cache.RegionEntry {
        {
            const snap = self.regions.loadSnapshot();
            defer snap.release();
            if (snap.value.find(raw_key)) |entry| {
                return entry.clone(self.gpa) catch return error.OutOfMemory;
            }
        }

        const comp_key = proto.encodeComparableKey(self.gpa, raw_key) catch return error.OutOfMemory;
        defer self.gpa.free(comp_key);
        const req = (proto.GetRegionRequest{
            .header = .{ .cluster_id = self.cluster_id },
            .region_key = comp_key,
        }).encode(self.gpa) catch return error.OutOfMemory;
        defer self.gpa.free(req);

        const resp_bytes = try self.callGrpc(io, self.pd_addr, "/pdpb.PD/GetRegion", req);
        defer self.gpa.free(resp_bytes);
        var resp = proto.GetRegionResponse.decode(self.gpa, resp_bytes) catch return error.WireMalformed;
        defer resp.deinit(self.gpa);

        const reg = resp.region orelse return error.BackendTemporarilyUnavailable;
        const leader = resp.leader orelse (if (reg.peers.items.len > 0) reg.peers.items[0] else return error.NotLeader);

        const raw_start = proto.decodeComparableKey(self.gpa, reg.start_key) catch return error.WireMalformed;
        defer self.gpa.free(raw_start);
        const raw_end = proto.decodeComparableKey(self.gpa, reg.end_key) catch return error.WireMalformed;
        defer self.gpa.free(raw_end);

        const store_addr = try self.resolveStoreAddr(io, leader.store_id);
        defer self.gpa.free(store_addr);

        self.regions.upsert(io, reg.id, raw_start, raw_end, reg.epoch, leader, store_addr) catch return error.OutOfMemory;
        return .{
            .id = reg.id,
            .start_key = self.gpa.dupe(u8, raw_start) catch return error.OutOfMemory,
            .end_key = self.gpa.dupe(u8, raw_end) catch return error.OutOfMemory,
            .epoch = reg.epoch,
            .leader = leader,
            .store_addr = self.gpa.dupe(u8, store_addr) catch return error.OutOfMemory,
        };
    }

    fn handleRegionError(self: *TiKvStore, io: Io, region_id: u64, re: proto.RegionError) errors.Error!void {
        if (re.kind == .disk_full) return error.NoSpaceLeft;
        if (re.kind == .raft_entry_too_large) return error.ValueTooLarge;
        store_mod.stats.tikv_region_retries.inc();
        self.regions.invalidate(io, region_id) catch return error.OutOfMemory;
        if (re.kind == .server_is_busy and re.backoff_ms > 0) {
            const ms = @min(re.backoff_ms, 50);
            io.sleep(Io.Duration.fromMilliseconds(@intCast(ms)), .awake) catch {};
        }
    }

    /// Resolve a blocking TiKV lock via `KvCheckTxnStatus` on its primary key
    /// followed by `KvResolveLock` on the locked key's Region.
    /// Waits with bounded backoff up to `LOCK_WAIT_BUDGET_MS` (covering full 30s
    /// pessimistic TTLs from SIGKILL'd peers) instead of aborting early with a
    /// misleading `RegionEpochMismatch`!
    fn resolveLock(self: *TiKvStore, io: Io, lock: proto.LockInfo, caller_start_ts: u64) errors.Error!void {
        store_mod.stats.tikv_lock_resolutions.inc();

        // 1. CheckTxnStatus on primary lock's Region (waiting cleanly if TTL is still
        //    live, and forcing sync fallback once an async-commit lock's TTL expires).
        var commit_ver: u64 = 0;
        var waited_ms: u64 = 0;
        var backoff_ms: u64 = 10;
        while (true) {
            const current_ts = try self.tso_batcher.getTs(io);
            var ttl: u64 = 0;
            var force_sync = false;
            var attempt: usize = 0;
            while (attempt < MAX_RETRIES) : (attempt += 1) {
                const preg = try self.locateRegion(io, lock.primary_lock);
                defer preg.deinit(self.gpa);

                const req = (proto.CheckTxnStatusRequest{
                    .context = preg.context(),
                    .primary_key = lock.primary_lock,
                    .lock_ts = lock.lock_version,
                    .caller_start_ts = caller_start_ts,
                    .current_ts = current_ts,
                    .rollback_if_not_exist = true,
                    .force_sync_commit = force_sync,
                }).encode(self.gpa) catch return error.OutOfMemory;
                defer self.gpa.free(req);

                const rb = try self.callGrpc(io, preg.store_addr, "/tikvpb.Tikv/KvCheckTxnStatus", req);
                defer self.gpa.free(rb);
                const resp = proto.CheckTxnStatusResponse.decode(rb) catch return error.WireMalformed;
                if (resp.region_error) |re| {
                    if (re.kind != .none) {
                        try self.handleRegionError(io, preg.id, re);
                        continue;
                    }
                }
                ttl = resp.lock_ttl;
                commit_ver = resp.commit_version;
                if (ttl > 0 and !force_sync) {
                    const lock_phys_ms = lock.lock_version >> 18;
                    const now_phys_ms = current_ts >> 18;
                    if (now_phys_ms > lock_phys_ms +| ttl) {
                        // Expired async-commit lock from a crashed/stopped client: force sync fallback!
                        force_sync = true;
                        continue;
                    }
                }
                break;
            }
            if (attempt >= MAX_RETRIES) return error.RegionEpochMismatch;

            if (ttl > 0) {
                if (waited_ms >= LOCK_WAIT_BUDGET_MS) return error.KeyIsLocked;
                const sleep_ms = @max(@as(u64, 1), @min(ttl, @min(backoff_ms, LOCK_WAIT_BUDGET_MS - waited_ms)));
                io.sleep(Io.Duration.fromMilliseconds(@intCast(sleep_ms)), .awake) catch {};
                waited_ms += sleep_ms;
                backoff_ms = @min(backoff_ms * 2, 200);
                continue;
            }
            break;
        }

        // 2. ResolveLock on the locked key's Region (`commit_ver == 0` rolls back,
        //    `commit_ver > 0` commits).
        var attempt: usize = 0;
        while (attempt < MAX_RETRIES) : (attempt += 1) {
            const kreg = try self.locateRegion(io, lock.key);
            defer kreg.deinit(self.gpa);
            const keys = [_][]const u8{lock.key};
            const req = (proto.ResolveLockRequest{
                .context = kreg.context(),
                .start_version = lock.lock_version,
                .commit_version = commit_ver,
                .keys = &keys,
            }).encode(self.gpa) catch return error.OutOfMemory;
            defer self.gpa.free(req);

            const rb = try self.callGrpc(io, kreg.store_addr, "/tikvpb.Tikv/KvResolveLock", req);
            defer self.gpa.free(rb);
            const resp = proto.SimpleKvResponse.decode(rb) catch return error.WireMalformed;
            if (resp.region_error) |re| {
                if (re.kind != .none) {
                    try self.handleRegionError(io, kreg.id, re);
                    continue;
                }
            }
            return;
        }
        return error.RegionEpochMismatch;
    }

    // -----------------------------------------------------------------------
    // MetaStore VTable implementation
    // -----------------------------------------------------------------------

    fn beginTx(ptr: *anyopaque, io: Io, opts: store_mod.TxOptions) errors.Error!store_mod.MetaStore.TxHandle {
        const self = of(ptr);
        const start_ts = try self.tso_batcher.getTs(io);
        const tx = self.gpa.create(TiKvTx) catch return error.OutOfMemory;
        tx.* = .{
            .start_ts = start_ts,
            .for_update_ts = start_ts,
            .opts = opts,
            .started_ns = clock.phaseNs(),
        };
        return tx;
    }

    fn get(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, gpa: Allocator, key: []const u8) errors.Error!?[]u8 {
        const self = of(ptr);
        const tx = txOf(h);
        if (tx.findStaged(key)) |op| {
            return switch (op) {
                .put => |v| gpa.dupe(u8, v) catch return error.OutOfMemory,
                .delete => null,
            };
        }

        var attempt: usize = 0;
        var lock_rounds: usize = 0;
        while (attempt < MAX_RETRIES) {
            const reg = try self.locateRegion(io, key);
            defer reg.deinit(self.gpa);

            const req = (proto.GetRequest{
                .context = reg.context(),
                .key = key,
                .version = tx.start_ts,
            }).encode(self.gpa) catch return error.OutOfMemory;
            defer self.gpa.free(req);

            const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvGet", req);
            defer self.gpa.free(rb);
            const resp = proto.GetResponse.decode(rb) catch return error.WireMalformed;
            if (resp.region_error) |re| {
                if (re.kind != .none) {
                    try self.handleRegionError(io, reg.id, re);
                    attempt += 1;
                    continue;
                }
            }
            if (resp.key_error) |ke| {
                if (ke.locked) |lk| {
                    if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                    lock_rounds += 1;
                    try self.resolveLock(io, lk, tx.start_ts);
                    continue;
                }
                if (!ke.isEmpty()) return mapKeyError(ke);
            }
            if (resp.not_found or resp.value.len == 0) return null;
            return gpa.dupe(u8, resp.value) catch return error.OutOfMemory;
        }
        return error.RegionEpochMismatch;
    }

    fn batchGet(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, gpa: Allocator, keys: []const []const u8) errors.Error!store_mod.BatchGetResult {
        const self = of(ptr);
        const tx = txOf(h);
        const vals = gpa.alloc(?[]u8, keys.len) catch return error.OutOfMemory;
        @memset(vals, null);
        errdefer {
            for (vals) |v| if (v) |s| gpa.free(s);
            gpa.free(vals);
        }
        if (keys.len == 0) return .{ .values = vals };

        const resolved = self.gpa.alloc(bool, keys.len) catch return error.OutOfMemory;
        defer self.gpa.free(resolved);
        @memset(resolved, false);

        // 1. Resolve staged read-your-own-writes locally first.
        for (keys, 0..) |k, i| {
            if (tx.findStaged(k)) |op| {
                vals[i] = switch (op) {
                    .put => |v| gpa.dupe(u8, v) catch return error.OutOfMemory,
                    .delete => null,
                };
                resolved[i] = true;
            }
        }

        // 2. Group remaining keys by TiKV Region and execute 1 KvBatchGet RPC per region!
        var req_keys: std.ArrayList([]const u8) = .empty;
        defer req_keys.deinit(self.gpa);
        var req_idxs: std.ArrayList(usize) = .empty;
        defer req_idxs.deinit(self.gpa);

        while (true) {
            var first_idx: ?usize = null;
            for (resolved, 0..) |done, i| {
                if (!done) {
                    first_idx = i;
                    break;
                }
            }
            const start_i = first_idx orelse break;

            var attempt: usize = 0;
            var lock_rounds: usize = 0;
            while (attempt < MAX_RETRIES) {
                const reg = try self.locateRegion(io, keys[start_i]);
                defer reg.deinit(self.gpa);

                req_keys.clearRetainingCapacity();
                req_idxs.clearRetainingCapacity();
                for (start_i..keys.len) |i| {
                    if (resolved[i]) continue;
                    const k = keys[i];
                    if (std.mem.order(u8, k, reg.start_key) != .lt and
                        (reg.end_key.len == 0 or std.mem.order(u8, k, reg.end_key) == .lt))
                    {
                        req_keys.append(self.gpa, k) catch return error.OutOfMemory;
                        req_idxs.append(self.gpa, i) catch return error.OutOfMemory;
                        if (req_keys.items.len >= MAX_BATCH_KEYS) break;
                    }
                }

                const req = (proto.BatchGetRequest{
                    .context = reg.context(),
                    .keys = req_keys.items,
                    .version = tx.start_ts,
                }).encode(self.gpa) catch return error.OutOfMemory;
                defer self.gpa.free(req);

                const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvBatchGet", req);
                defer self.gpa.free(rb);
                var resp = proto.BatchGetResponse.decode(self.gpa, rb) catch return error.WireMalformed;
                defer resp.deinit(self.gpa);

                if (resp.region_error) |re| {
                    if (re.kind != .none) {
                        try self.handleRegionError(io, reg.id, re);
                        attempt += 1;
                        continue;
                    }
                }
                if (resp.key_error) |ke| {
                    if (ke.locked) |lk| {
                        if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                        lock_rounds += 1;
                        try self.resolveLock(io, lk, tx.start_ts);
                        continue;
                    }
                    if (!ke.isEmpty()) return mapKeyError(ke);
                }

                var resolved_any_lock = false;
                for (resp.pairs.items) |p| {
                    if (p.err) |ke| {
                        if (ke.locked) |lk| {
                            try self.resolveLock(io, lk, tx.start_ts);
                            resolved_any_lock = true;
                            continue;
                        }
                        if (!ke.isEmpty()) return mapKeyError(ke);
                    }
                }
                if (resolved_any_lock) {
                    if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                    lock_rounds += 1;
                    continue;
                }

                for (resp.pairs.items) |p| {
                    if (p.value.len == 0) continue;
                    for (req_idxs.items) |orig_i| {
                        if (std.mem.eql(u8, keys[orig_i], p.key)) {
                            if (vals[orig_i]) |old| gpa.free(old);
                            vals[orig_i] = gpa.dupe(u8, p.value) catch return error.OutOfMemory;
                        }
                    }
                }
                for (req_idxs.items) |orig_i| resolved[orig_i] = true;
                break;
            }
            if (attempt >= MAX_RETRIES) return error.RegionEpochMismatch;
        }
        return .{ .values = vals };
    }

    fn scan(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, gpa: Allocator, start_key: []const u8, end_key: []const u8, limit: u32) errors.Error!store_mod.ScanResult {
        const self = of(ptr);
        const tx = txOf(h);
        var res: store_mod.ScanResult = .{};
        errdefer res.deinit(gpa);
        if (limit == 0) return res;

        var merged: std.ArrayList(store_mod.KvPair) = .empty;
        errdefer {
            for (merged.items) |kv| kv.deinit(gpa);
            merged.deinit(gpa);
        }

        var cursor = self.gpa.dupe(u8, start_key) catch return error.OutOfMemory;
        defer self.gpa.free(cursor);

        while (merged.items.len < limit) {
            if (end_key.len > 0 and std.mem.order(u8, cursor, end_key) != .lt) break;

            var attempt: usize = 0;
            var lock_rounds: usize = 0;
            var next_cursor: ?[]u8 = null;
            defer if (next_cursor) |nc| self.gpa.free(nc);

            while (attempt < MAX_RETRIES) {
                const reg = try self.locateRegion(io, cursor);
                defer reg.deinit(self.gpa);

                const effective_end = if (end_key.len == 0)
                    reg.end_key
                else if (reg.end_key.len == 0)
                    end_key
                else if (std.mem.order(u8, reg.end_key, end_key) == .lt)
                    reg.end_key
                else
                    end_key;

                const req = (proto.ScanRequest{
                    .context = reg.context(),
                    .start_key = cursor,
                    .end_key = effective_end,
                    .limit = limit - @as(u32, @intCast(merged.items.len)),
                    .version = tx.start_ts,
                }).encode(self.gpa) catch return error.OutOfMemory;
                defer self.gpa.free(req);

                const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvScan", req);
                defer self.gpa.free(rb);
                var resp = proto.ScanResponse.decode(self.gpa, rb) catch return error.WireMalformed;
                defer resp.deinit(self.gpa);

                if (resp.region_error) |re| {
                    if (re.kind != .none) {
                        try self.handleRegionError(io, reg.id, re);
                        attempt += 1;
                        continue;
                    }
                }
                if (resp.key_error) |ke| {
                    if (ke.locked) |lk| {
                        if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                        lock_rounds += 1;
                        try self.resolveLock(io, lk, tx.start_ts);
                        continue;
                    }
                    if (!ke.isEmpty()) return mapKeyError(ke);
                }

                var resolved_any_lock = false;
                for (resp.pairs.items) |p| {
                    if (p.err) |ke| {
                        if (ke.locked) |lk| {
                            try self.resolveLock(io, lk, tx.start_ts);
                            resolved_any_lock = true;
                            continue;
                        }
                        if (!ke.isEmpty()) return mapKeyError(ke);
                    }
                }
                if (resolved_any_lock) {
                    if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                    lock_rounds += 1;
                    continue;
                }

                for (resp.pairs.items) |p| {
                    if (end_key.len > 0 and std.mem.order(u8, p.key, end_key) != .lt) continue;
                    if (tx.findStaged(p.key)) |op| {
                        switch (op) {
                            .put => |v| try appendPair(&merged, gpa, p.key, v),
                            .delete => {},
                        }
                    } else {
                        try appendPair(&merged, gpa, p.key, p.value);
                    }
                }

                if (reg.end_key.len > 0 and (end_key.len == 0 or std.mem.order(u8, reg.end_key, end_key) == .lt)) {
                    next_cursor = self.gpa.dupe(u8, reg.end_key) catch return error.OutOfMemory;
                }
                break;
            }
            if (attempt >= MAX_RETRIES) return error.RegionEpochMismatch;
            if (next_cursor) |nc| {
                self.gpa.free(cursor);
                cursor = nc;
                next_cursor = null;
            } else {
                break;
            }
        }

        // Overlay any staged puts that did not appear in durable scan results.
        for (tx.staged.items) |s| {
            if (std.mem.order(u8, s.key, start_key) == .lt) continue;
            if (end_key.len > 0 and std.mem.order(u8, s.key, end_key) != .lt) continue;
            var present = false;
            for (merged.items) |kv| {
                if (std.mem.eql(u8, kv.key, s.key)) {
                    present = true;
                    break;
                }
            }
            if (!present) {
                switch (s.op) {
                    .put => |v| try appendPair(&merged, gpa, s.key, v),
                    .delete => {},
                }
            }
        }

        std.mem.sort(store_mod.KvPair, merged.items, {}, struct {
            fn lessThan(_: void, a: store_mod.KvPair, b: store_mod.KvPair) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.lessThan);

        const take = @min(merged.items.len, @as(usize, limit));
        for (merged.items[0..take]) |kv| {
            res.items.append(gpa, kv) catch return error.OutOfMemory;
        }
        for (merged.items[take..]) |kv| kv.deinit(gpa);
        merged.deinit(gpa);
        return res;
    }

    fn stageOp(self: *TiKvStore, tx: *TiKvTx, key: []const u8, op: StagedOp) errors.Error!void {
        for (tx.staged.items) |*s| {
            if (std.mem.eql(u8, s.key, key)) {
                switch (s.op) {
                    .put => |old| self.gpa.free(old),
                    .delete => {},
                }
                s.op = op;
                return;
            }
        }
        const kd = self.gpa.dupe(u8, key) catch {
            switch (op) {
                .put => |v| self.gpa.free(v),
                .delete => {},
            }
            return error.OutOfMemory;
        };
        tx.staged.append(self.gpa, .{ .key = kd, .op = op }) catch {
            self.gpa.free(kd);
            switch (op) {
                .put => |v| self.gpa.free(v),
                .delete => {},
            }
            return error.OutOfMemory;
        };
    }

    fn put(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, key: []const u8, value: []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        const vd = self.gpa.dupe(u8, value) catch return error.OutOfMemory;
        return self.stageOp(tx, key, .{ .put = vd });
    }

    fn delete(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, key: []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        return self.stageOp(tx, key, .delete);
    }

    fn lockKeys(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io, sorted_keys: []const []const u8) errors.Error!void {
        const self = of(ptr);
        const tx = txOf(h);
        if (sorted_keys.len == 0) return;
        if (!store_mod.isStrictlySorted(sorted_keys)) {
            store_mod.stats.tikv_unsorted_pessimistic_locks.fire("TiKvStore.lockKeys called with unsorted key set");
            return error.InvalidArgument;
        }
        if (tx.primary_key == null) {
            tx.primary_key = self.gpa.dupe(u8, sorted_keys[0]) catch return error.OutOfMemory;
        }
        tx.for_update_ts = try self.tso_batcher.getTs(io);

        // Lock each key (grouped per Region) in strict ascending key order.
        var idx: usize = 0;
        while (idx < sorted_keys.len) {
            var attempt: usize = 0;
            var lock_rounds: usize = 0;
            while (attempt < MAX_RETRIES) {
                const reg = try self.locateRegion(io, sorted_keys[idx]);
                defer reg.deinit(self.gpa);

                // Collect consecutive keys belonging to this Region (bounded to MAX_BATCH_KEYS/BYTES).
                var end_idx = idx + 1;
                var batch_bytes: usize = sorted_keys[idx].len + 16;
                while (end_idx < sorted_keys.len and
                    (end_idx - idx) < MAX_BATCH_KEYS and
                    reg.containsKey(sorted_keys[end_idx]))
                {
                    const nb = sorted_keys[end_idx].len + 16;
                    if (batch_bytes + nb > MAX_BATCH_BYTES) break;
                    batch_bytes += nb;
                    end_idx += 1;
                }
                const slice = sorted_keys[idx..end_idx];

                var muts = self.gpa.alloc(proto.Mutation, slice.len) catch return error.OutOfMemory;
                defer self.gpa.free(muts);
                for (slice, 0..) |k, i| {
                    muts[i] = .{ .op = .pessimistic_lock, .key = k, .value = "" };
                }

                const req = (proto.PessimisticLockRequest{
                    .context = reg.context(),
                    .mutations = muts,
                    .primary_lock = tx.primary_key.?,
                    .start_version = tx.start_ts,
                    .lock_ttl = PESSIMISTIC_LOCK_TTL_MS,
                    .for_update_ts = tx.for_update_ts,
                    .is_first_lock = (tx.locked_keys.items.len == 0),
                }).encode(self.gpa) catch return error.OutOfMemory;
                defer self.gpa.free(req);

                const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvPessimisticLock", req);
                defer self.gpa.free(rb);
                var resp = proto.PessimisticLockResponse.decode(self.gpa, rb) catch return error.WireMalformed;
                defer resp.deinit(self.gpa);

                if (resp.region_error) |re| {
                    if (re.kind != .none) {
                        try self.handleRegionError(io, reg.id, re);
                        attempt += 1;
                        continue;
                    }
                }
                var resolved_any_lock = false;
                for (resp.errors.items) |ke| {
                    if (ke.locked) |lk| {
                        try self.resolveLock(io, lk, tx.start_ts);
                        resolved_any_lock = true;
                        continue;
                    }
                    if (!ke.isEmpty()) return mapKeyError(ke);
                }
                if (resolved_any_lock) {
                    if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                    lock_rounds += 1;
                    continue;
                }

                for (slice) |k| {
                    if (!tx.isKeyLocked(k)) {
                        const kd = self.gpa.dupe(u8, k) catch return error.OutOfMemory;
                        tx.locked_keys.append(self.gpa, kd) catch {
                            self.gpa.free(kd);
                            return error.OutOfMemory;
                        };
                        store_mod.stats.tikv_pessimistic_locks.inc();
                    }
                }
                idx = end_idx;
                break;
            }
            if (attempt >= MAX_RETRIES) return error.RegionEpochMismatch;
        }
    }

    const KeyGroup = struct {
        start_idx: usize,
        end_idx: usize,
    };

    fn prewriteGroup(
        self: *TiKvStore,
        io: Io,
        tx: *TiKvTx,
        sorted_staged: []const StagedEntry,
        start_idx: usize,
        end_idx: usize,
        primary_key: []const u8,
        secondaries: []const []const u8,
        try_one_pc: bool,
        use_async_commit: bool,
    ) errors.Error!struct { min_commit_ts: u64, one_pc_commit_ts: u64, consumed_end: usize } {
        var attempt: usize = 0;
        var lock_rounds: usize = 0;
        while (attempt < MAX_RETRIES) {
            const reg = try self.locateRegion(io, sorted_staged[start_idx].key);
            defer reg.deinit(self.gpa);

            // Clamp batch to keys inside `reg` AND within MAX_BATCH_KEYS / MAX_BATCH_BYTES
            // so even 250k-key overlay clears never exceed TiKV's 8 MiB raft-entry-max-size!
            var actual_end = start_idx + 1;
            var batch_bytes: usize = sorted_staged[start_idx].wireBytes();
            while (actual_end < end_idx and
                (actual_end - start_idx) < MAX_BATCH_KEYS and
                reg.containsKey(sorted_staged[actual_end].key))
            {
                const nb = sorted_staged[actual_end].wireBytes();
                if (batch_bytes + nb > MAX_BATCH_BYTES) break;
                batch_bytes += nb;
                actual_end += 1;
            }
            const split_happened = (actual_end < end_idx);
            const effective_one_pc = try_one_pc and !split_happened and start_idx == 0 and actual_end == sorted_staged.len;
            const effective_async = use_async_commit and !effective_one_pc;
            const lock_ttl: u64 = @min(@as(u64, 60_000), DEFAULT_LOCK_TTL_MS +| (@as(u64, sorted_staged.len / 256) * 500));

            const slice = sorted_staged[start_idx..actual_end];
            var muts = self.gpa.alloc(proto.Mutation, slice.len) catch return error.OutOfMemory;
            defer self.gpa.free(muts);
            var is_pess = self.gpa.alloc(bool, slice.len) catch return error.OutOfMemory;
            defer self.gpa.free(is_pess);

            for (slice, 0..) |s, i| {
                muts[i] = switch (s.op) {
                    .put => |v| .{ .op = .put, .key = s.key, .value = v },
                    .delete => .{ .op = .del, .key = s.key, .value = "" },
                };
                is_pess[i] = tx.isKeyLocked(s.key);
            }

            const has_primary = for (slice) |s| {
                if (std.mem.eql(u8, s.key, primary_key)) break true;
            } else false;

            const req = (proto.PrewriteRequest{
                .context = reg.context(),
                .mutations = muts,
                .primary_lock = primary_key,
                .start_version = tx.start_ts,
                .lock_ttl = lock_ttl,
                .is_pessimistic_lock = if (tx.locked_keys.items.len > 0) is_pess else &.{},
                .txn_size = sorted_staged.len,
                .for_update_ts = if (tx.locked_keys.items.len > 0) tx.for_update_ts else 0,
                .min_commit_ts = if (effective_one_pc or effective_async) tx.start_ts + 1 else 0,
                .use_async_commit = effective_async,
                .secondaries = if (has_primary and effective_async) secondaries else &.{},
                .try_one_pc = effective_one_pc,
                .max_commit_ts = if (effective_one_pc or effective_async) tx.start_ts +| (@as(u64, 30_000) << 18) else 0,
            }).encode(self.gpa) catch return error.OutOfMemory;
            defer self.gpa.free(req);

            const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvPrewrite", req);
            defer self.gpa.free(rb);
            var resp = proto.PrewriteResponse.decode(self.gpa, rb) catch return error.WireMalformed;
            defer resp.deinit(self.gpa);

            if (resp.region_error) |re| {
                if (re.kind != .none) {
                    try self.handleRegionError(io, reg.id, re);
                    attempt += 1;
                    continue;
                }
            }
            var resolved_any_lock = false;
            for (resp.errors.items) |ke| {
                if (ke.locked) |lk| {
                    try self.resolveLock(io, lk, tx.start_ts);
                    resolved_any_lock = true;
                    continue;
                }
                if (!ke.isEmpty()) return mapKeyError(ke);
            }
            if (resolved_any_lock) {
                if (lock_rounds >= MAX_LOCK_ROUNDS) return error.KeyIsLocked;
                lock_rounds += 1;
                continue;
            }
            return .{
                .min_commit_ts = resp.min_commit_ts,
                .one_pc_commit_ts = resp.one_pc_commit_ts,
                .consumed_end = actual_end,
            };
        }
        return error.RegionEpochMismatch;
    }

    fn commitKeysBatch(self: *TiKvStore, io: Io, start_ts: u64, commit_ts: u64, keys: []const []const u8) errors.Error!void {
        var idx: usize = 0;
        while (idx < keys.len) {
            var attempt: usize = 0;
            while (attempt < MAX_RETRIES) : (attempt += 1) {
                const reg = try self.locateRegion(io, keys[idx]);
                defer reg.deinit(self.gpa);
                var end_idx = idx + 1;
                var batch_bytes: usize = keys[idx].len + 8;
                while (end_idx < keys.len and
                    (end_idx - idx) < MAX_BATCH_KEYS and
                    reg.containsKey(keys[end_idx]))
                {
                    const nb = keys[end_idx].len + 8;
                    if (batch_bytes + nb > MAX_BATCH_BYTES) break;
                    batch_bytes += nb;
                    end_idx += 1;
                }
                const req = (proto.CommitRequest{
                    .context = reg.context(),
                    .start_version = start_ts,
                    .keys = keys[idx..end_idx],
                    .commit_version = commit_ts,
                }).encode(self.gpa) catch return error.OutOfMemory;
                defer self.gpa.free(req);

                const rb = try self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvCommit", req);
                defer self.gpa.free(rb);
                const resp = proto.CommitResponse.decode(rb) catch return error.WireMalformed;
                if (resp.region_error) |re| {
                    if (re.kind != .none) {
                        try self.handleRegionError(io, reg.id, re);
                        continue;
                    }
                }
                if (resp.key_error) |ke| {
                    if (!ke.isEmpty()) return mapKeyError(ke);
                }
                idx = end_idx;
                break;
            }
            if (attempt >= MAX_RETRIES) return error.RegionEpochMismatch;
        }
    }

    fn rollbackKeysBestEffort(self: *TiKvStore, io: Io, start_ts: u64, keys: []const []const u8) void {
        var idx: usize = 0;
        while (idx < keys.len) {
            const reg = self.locateRegion(io, keys[idx]) catch return;
            defer reg.deinit(self.gpa);
            var end_idx = idx + 1;
            var batch_bytes: usize = keys[idx].len + 8;
            while (end_idx < keys.len and
                (end_idx - idx) < MAX_BATCH_KEYS and
                reg.containsKey(keys[end_idx]))
            {
                const nb = keys[end_idx].len + 8;
                if (batch_bytes + nb > MAX_BATCH_BYTES) break;
                batch_bytes += nb;
                end_idx += 1;
            }
            const req = (proto.BatchRollbackRequest{
                .context = reg.context(),
                .start_version = start_ts,
                .keys = keys[idx..end_idx],
            }).encode(self.gpa) catch return;
            defer self.gpa.free(req);
            if (self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KvBatchRollback", req)) |rb| {
                self.gpa.free(rb);
            } else |_| {}
            idx = end_idx;
        }
    }

    fn rollbackPessimisticBestEffort(self: *TiKvStore, io: Io, tx: *TiKvTx) void {
        if (tx.locked_keys.items.len == 0) return;
        const keys = self.gpa.alloc([]const u8, tx.locked_keys.items.len) catch return;
        defer self.gpa.free(keys);
        for (tx.locked_keys.items, 0..) |k, i| keys[i] = k;

        var idx: usize = 0;
        while (idx < keys.len) {
            const reg = self.locateRegion(io, keys[idx]) catch return;
            defer reg.deinit(self.gpa);
            var end_idx = idx + 1;
            var batch_bytes: usize = keys[idx].len + 8;
            while (end_idx < keys.len and
                (end_idx - idx) < MAX_BATCH_KEYS and
                reg.containsKey(keys[end_idx]))
            {
                const nb = keys[end_idx].len + 8;
                if (batch_bytes + nb > MAX_BATCH_BYTES) break;
                batch_bytes += nb;
                end_idx += 1;
            }
            const req = (proto.PessimisticRollbackRequest{
                .context = reg.context(),
                .start_version = tx.start_ts,
                .for_update_ts = tx.for_update_ts,
                .keys = keys[idx..end_idx],
            }).encode(self.gpa) catch return;
            defer self.gpa.free(req);
            if (self.callGrpc(io, reg.store_addr, "/tikvpb.Tikv/KVPessimisticRollback", req)) |rb| {
                self.gpa.free(rb);
            } else |_| {}
            idx = end_idx;
        }
    }

    fn commit(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io) errors.Error!store_mod.CommitResult {
        const self = of(ptr);
        const tx = txOf(h);
        defer tx.deinit(self.gpa);

        if (tx.staged.items.len == 0) {
            self.rollbackPessimisticBestEffort(io, tx);
            return .{ .commit_ts = tx.start_ts, .mode = .empty };
        }

        // Canonical ascending key order: primary = first key (or existing pessimistic primary).
        std.mem.sort(StagedEntry, tx.staged.items, {}, struct {
            fn lessThan(_: void, a: StagedEntry, b: StagedEntry) bool {
                return std.mem.order(u8, a.key, b.key) == .lt;
            }
        }.lessThan);

        const primary_key: []const u8 = tx.primary_key orelse tx.staged.items[0].key;

        // Warm region cache for first and last keys to check 1PC eligibility accurately.
        const first_reg = try self.locateRegion(io, tx.staged.items[0].key);
        defer first_reg.deinit(self.gpa);

        var single_region = true;
        for (tx.staged.items[1..]) |s| {
            if (!first_reg.containsKey(s.key)) {
                single_region = false;
                break;
            }
        }

        // Collect all keys, total payload size, and secondary keys list.
        const all_keys = self.gpa.alloc([]const u8, tx.staged.items.len) catch return error.OutOfMemory;
        defer self.gpa.free(all_keys);
        var secondaries: std.ArrayList([]const u8) = .empty;
        defer secondaries.deinit(self.gpa);
        var total_bytes: usize = 0;
        for (tx.staged.items, 0..) |s, i| {
            all_keys[i] = s.key;
            total_bytes += s.wireBytes();
            if (!std.mem.eql(u8, s.key, primary_key)) {
                secondaries.append(self.gpa, s.key) catch return error.OutOfMemory;
            }
        }

        const want_one_pc = single_region and tx.opts.try_one_pc and tx.staged.items.len <= MAX_ONE_PC_KEYS and total_bytes <= MAX_ONE_PC_BYTES;
        const want_async = !want_one_pc and tx.opts.use_async_commit and tx.staged.items.len <= MAX_ASYNC_COMMIT_KEYS and total_bytes <= MAX_ONE_PC_BYTES;

        // Prewrite every Region batch sequentially (primary region first if single/sorted).
        var pos: usize = 0;
        var all_async_ok = want_async;
        var max_min_commit_ts: u64 = tx.start_ts + 1;
        var one_pc_ts: u64 = 0;
        var groups_prewritten: usize = 0;

        while (pos < tx.staged.items.len) {
            const pr = self.prewriteGroup(
                io,
                tx,
                tx.staged.items,
                pos,
                tx.staged.items.len,
                primary_key,
                secondaries.items,
                want_one_pc and pos == 0,
                want_async,
            ) catch |e| {
                if (pos > 0) self.rollbackKeysBestEffort(io, tx.start_ts, all_keys[0..pos]);
                self.rollbackPessimisticBestEffort(io, tx);
                return e;
            };
            groups_prewritten += 1;
            if (pr.one_pc_commit_ts > 0) {
                one_pc_ts = pr.one_pc_commit_ts;
            }
            if (pr.min_commit_ts == 0) {
                all_async_ok = false;
            } else if (pr.min_commit_ts > max_min_commit_ts) {
                max_min_commit_ts = pr.min_commit_ts;
            }
            pos = pr.consumed_end;
        }

        // Path 1: 1PC succeeded in a single Prewrite RTT!
        if (groups_prewritten == 1 and one_pc_ts > 0) {
            store_mod.stats.tikv_1pc_commits.inc();
            store_mod.stats.tikv_tx_ns.record(clock.phaseNs() -| tx.started_ns);
            return .{ .commit_ts = one_pc_ts, .mode = .one_pc };
        }

        // Path 2: Multi-Region Async Commit succeeded (every region returned min_commit_ts > 0)!
        // Commit all locked keys at `max_min_commit_ts` (zero second TSO RTT!) so
        // Lock CF entries are cleared immediately instead of forcing readers into resolveLock.
        if (all_async_ok) {
            self.commitKeysBatch(io, tx.start_ts, max_min_commit_ts, all_keys) catch {};
            store_mod.stats.tikv_async_commits.inc();
            store_mod.stats.tikv_tx_ns.record(clock.phaseNs() -| tx.started_ns);
            return .{ .commit_ts = max_min_commit_ts, .mode = .async_commit };
        }

        // Path 3: 2PC Commit phase (explicit 2PC or automatic fallback when min_commit_ts == 0).
        const commit_ts = try self.tso_batcher.getTs(io);
        const primary_slice = [_][]const u8{primary_key};
        try self.commitKeysBatch(io, tx.start_ts, commit_ts, &primary_slice);
        if (secondaries.items.len > 0) {
            // Once primary commits, transaction is committed; secondaries commit best-effort.
            self.commitKeysBatch(io, tx.start_ts, commit_ts, secondaries.items) catch {};
        }

        store_mod.stats.tikv_2pc_fallbacks.inc();
        store_mod.stats.tikv_tx_ns.record(clock.phaseNs() -| tx.started_ns);
        return .{ .commit_ts = commit_ts, .mode = .two_pc };
    }

    fn rollback(ptr: *anyopaque, h: store_mod.MetaStore.TxHandle, io: Io) void {
        const self = of(ptr);
        const tx = txOf(h);
        self.rollbackPessimisticBestEffort(io, tx);
        tx.deinit(self.gpa);
    }
};

fn appendPair(list: *std.ArrayList(store_mod.KvPair), gpa: Allocator, key: []const u8, val: []const u8) errors.Error!void {
    const kd = gpa.dupe(u8, key) catch return error.OutOfMemory;
    errdefer gpa.free(kd);
    const vd = gpa.dupe(u8, val) catch return error.OutOfMemory;
    list.append(gpa, .{ .key = kd, .value = vd }) catch {
        gpa.free(vd);
        return error.OutOfMemory;
    };
}

fn mapH2Error(e: http2.H2Error) errors.Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Truncated, error.FrameTooLarge, error.ProtocolError, error.InvalidPreface, error.HpackMalformed => error.WireMalformed,
        error.EndOfStream, error.IoFailed, error.GoAway, error.StreamReset => error.ConnectionLost,
        error.GrpcError, error.GrpcCompressedUnsupported => error.BackendTemporarilyUnavailable,
    };
}

fn mapKeyError(ke: proto.KeyError) errors.Error {
    if (ke.has_deadlock) return error.LockDeadlock;
    if (ke.has_conflict) {
        store_mod.stats.tikv_write_conflicts.inc();
        return error.WriteConflict;
    }
    if (ke.already_exist) return error.PathAlreadyExists;
    if (ke.locked != null) return error.KeyIsLocked;
    if (ke.retryable.len > 0) return error.WriteConflict;
    return error.InputOutput;
}

// ---------------------------------------------------------------------------
// End-to-End Loopback TCP HTTP/2 gRPC PD + TiKV Wire Test Suite
// ---------------------------------------------------------------------------

const testing = std.testing;
const keyspace = @import("../keyspace.zig");

const LoopbackServer = struct {
    gpa: Allocator,
    server: Io.net.Server,
    addr_str: []u8,
    stop: std.atomic.Value(bool) = .init(false),
    mu: Io.Mutex = .init,

    next_logical: i64 = 10,
    split_key: ?[]u8 = null,
    epoch_version: u64 = 1,
    inject_epoch_mismatch_once: bool = false,
    inject_lock_once_key: ?[]u8 = null,
    inject_live_ttl_polls: u32 = 0,
    inject_scan_locked_keys: std.ArrayList([]u8) = .empty,
    force_min_commit_ts_zero: bool = false,

    tso_rpc_count: std.atomic.Value(u32) = .init(0),
    one_pc_hits: std.atomic.Value(u32) = .init(0),
    async_commit_hits: std.atomic.Value(u32) = .init(0),
    two_pc_commit_hits: std.atomic.Value(u32) = .init(0),
    check_txn_hits: std.atomic.Value(u32) = .init(0),
    resolve_lock_hits: std.atomic.Value(u32) = .init(0),
    pess_rollback_hits: std.atomic.Value(u32) = .init(0),

    kv_keys: std.ArrayList([]u8) = .empty,
    kv_vals: std.ArrayList([]u8) = .empty,
    prewritten_keys: std.ArrayList([]u8) = .empty,
    prewritten_vals: std.ArrayList([]u8) = .empty,

    fn start(gpa: Allocator, io: Io) !*LoopbackServer {
        const bind_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
        const srv = try bind_addr.listen(io, .{ .reuse_address = true });
        const port = srv.socket.address.getPort();
        const addr_str = try std.fmt.allocPrint(gpa, "127.0.0.1:{d}", .{port});
        const self = try gpa.create(LoopbackServer);
        self.* = .{
            .gpa = gpa,
            .server = srv,
            .addr_str = addr_str,
        };
        return self;
    }

    fn deinit(self: *LoopbackServer, io: Io) void {
        self.server.deinit(io);
        self.gpa.free(self.addr_str);
        if (self.split_key) |sk| self.gpa.free(sk);
        if (self.inject_lock_once_key) |lk| self.gpa.free(lk);
        for (self.inject_scan_locked_keys.items) |k| self.gpa.free(k);
        self.inject_scan_locked_keys.deinit(self.gpa);
        for (self.kv_keys.items) |k| self.gpa.free(k);
        for (self.kv_vals.items) |v| self.gpa.free(v);
        self.kv_keys.deinit(self.gpa);
        self.kv_vals.deinit(self.gpa);
        for (self.prewritten_keys.items) |k| self.gpa.free(k);
        for (self.prewritten_vals.items) |v| self.gpa.free(v);
        self.prewritten_keys.deinit(self.gpa);
        self.prewritten_vals.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn putCommittedLocked(self: *LoopbackServer, key: []const u8, val: []const u8) !void {
        for (self.kv_keys.items, 0..) |k, i| {
            if (std.mem.eql(u8, k, key)) {
                self.gpa.free(self.kv_vals.items[i]);
                self.kv_vals.items[i] = try self.gpa.dupe(u8, val);
                return;
            }
        }
        try self.kv_keys.append(self.gpa, try self.gpa.dupe(u8, key));
        try self.kv_vals.append(self.gpa, try self.gpa.dupe(u8, val));
    }

    fn delCommittedLocked(self: *LoopbackServer, key: []const u8) void {
        for (self.kv_keys.items, 0..) |k, i| {
            if (std.mem.eql(u8, k, key)) {
                self.gpa.free(self.kv_keys.swapRemove(i));
                self.gpa.free(self.kv_vals.swapRemove(i));
                return;
            }
        }
    }

    fn getCommittedLocked(self: *LoopbackServer, key: []const u8) ?[]const u8 {
        for (self.kv_keys.items, 0..) |k, i| {
            if (std.mem.eql(u8, k, key)) return self.kv_vals.items[i];
        }
        return null;
    }

    fn serveConn(self: *LoopbackServer, io: Io, stream: Io.net.Stream) void {
        defer stream.close(io);
        var preface: [http2.CLIENT_PREFACE.len]u8 = undefined;
        http2.readExactStream(&stream, io, &preface) catch return;
        if (!std.mem.eql(u8, &preface, http2.CLIENT_PREFACE)) return;

        // Send empty server SETTINGS.
        http2.writeFrame(&stream, io, .{
            .length = 0,
            .frame_type = .settings,
            .flags = 0,
            .stream_id = 0,
        }, &.{}) catch return;

        var hpack = http2.HpackDecoder.init(self.gpa);
        defer hpack.deinit();

        var cur_path: []u8 = self.gpa.alloc(u8, 0) catch return;
        defer self.gpa.free(cur_path);
        var req_data: std.ArrayList(u8) = .empty;
        defer req_data.deinit(self.gpa);

        while (!self.stop.load(.acquire)) {
            const frame = http2.readFrame(&stream, io, self.gpa) catch return;
            defer frame.deinit(self.gpa);

            switch (frame.header.frame_type) {
                .settings => {
                    if ((frame.header.flags & http2.FLAG_ACK) == 0) {
                        http2.writeFrame(&stream, io, .{
                            .length = 0,
                            .frame_type = .settings,
                            .flags = http2.FLAG_ACK,
                            .stream_id = 0,
                        }, &.{}) catch return;
                    }
                },
                .window_update, .ping => {},
                .headers => {
                    const block = http2.stripHeaderPaddingAndPriority(frame.header.flags, frame.payload) catch return;
                    var hdrs = hpack.decodeBlock(self.gpa, block) catch return;
                    defer {
                        for (hdrs.items) |h| h.deinit(self.gpa);
                        hdrs.deinit(self.gpa);
                    }
                    for (hdrs.items) |h| {
                        if (std.mem.eql(u8, h.name, ":path")) {
                            self.gpa.free(cur_path);
                            cur_path = self.gpa.dupe(u8, h.value) catch return;
                        }
                    }
                    req_data.clearRetainingCapacity();
                },
                .data => {
                    const chunk = http2.stripDataPadding(frame.header.flags, frame.payload) catch return;
                    req_data.appendSlice(self.gpa, chunk) catch return;
                    if ((frame.header.flags & http2.FLAG_END_STREAM) != 0) {
                        const dec = http2.decodeGrpcMessage(req_data.items) catch return;
                        const resp_proto = self.handleRpc(io, cur_path, dec.payload) catch return;
                        defer self.gpa.free(resp_proto);

                        const rh = http2.encodeGrpcResponseHeaders(self.gpa) catch return;
                        defer self.gpa.free(rh);
                        http2.writeFrame(&stream, io, .{
                            .length = @intCast(rh.len),
                            .frame_type = .headers,
                            .flags = http2.FLAG_END_HEADERS,
                            .stream_id = frame.header.stream_id,
                        }, rh) catch return;

                        const grpc_resp = http2.encodeGrpcMessage(self.gpa, resp_proto) catch return;
                        defer self.gpa.free(grpc_resp);
                        http2.writeFrame(&stream, io, .{
                            .length = @intCast(grpc_resp.len),
                            .frame_type = .data,
                            .flags = 0,
                            .stream_id = frame.header.stream_id,
                        }, grpc_resp) catch return;

                        const trailers = http2.encodeGrpcTrailers(self.gpa, 0, "") catch return;
                        defer self.gpa.free(trailers);
                        http2.writeFrame(&stream, io, .{
                            .length = @intCast(trailers.len),
                            .frame_type = .headers,
                            .flags = http2.FLAG_END_HEADERS | http2.FLAG_END_STREAM,
                            .stream_id = frame.header.stream_id,
                        }, trailers) catch return;
                    }
                },
                else => {},
            }
        }
    }

    fn handleRpc(self: *LoopbackServer, io: Io, path: []const u8, payload: []const u8) ![]u8 {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);

        if (std.mem.eql(u8, path, "/pdpb.PD/GetMembers")) {
            return (proto.GetMembersResponse{ .header = .{ .cluster_id = 777 } }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/pdpb.PD/Tso")) {
            _ = self.tso_rpc_count.fetchAdd(1, .monotonic);
            const req = try proto.TsoRequest.decode(payload);
            self.next_logical += @as(i64, @max(req.count, 1));
            return (proto.TsoResponse{
                .header = .{ .cluster_id = 777 },
                .count = @max(req.count, 1),
                .timestamp = .{ .physical = 1_700_000_000_000, .logical = self.next_logical },
            }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/pdpb.PD/GetStore")) {
            const req = try proto.GetStoreRequest.decode(payload);
            return (proto.GetStoreResponse{
                .header = .{ .cluster_id = 777 },
                .store = .{ .id = req.store_id, .address = self.addr_str },
            }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/pdpb.PD/GetRegion")) {
            const req = try proto.GetRegionRequest.decode(payload);
            const raw_key = try proto.decodeComparableKey(self.gpa, req.region_key);
            defer self.gpa.free(raw_key);

            var reg: proto.Region = .{ .epoch = .{ .conf_ver = 1, .version = self.epoch_version } };
            defer reg.deinit(self.gpa);
            try reg.peers.append(self.gpa, .{ .id = 101, .store_id = 1 });

            var sk_enc: []u8 = try self.gpa.alloc(u8, 0);
            defer self.gpa.free(sk_enc);
            var ek_enc: []u8 = try self.gpa.alloc(u8, 0);
            defer self.gpa.free(ek_enc);

            if (self.split_key) |sk| {
                if (std.mem.order(u8, raw_key, sk) == .lt) {
                    reg.id = 1;
                    self.gpa.free(ek_enc);
                    ek_enc = try proto.encodeComparableKey(self.gpa, sk);
                } else {
                    reg.id = 2;
                    self.gpa.free(sk_enc);
                    sk_enc = try proto.encodeComparableKey(self.gpa, sk);
                }
            } else {
                reg.id = 1;
            }
            reg.start_key = sk_enc;
            reg.end_key = ek_enc;
            const resp: proto.GetRegionResponse = .{
                .header = .{ .cluster_id = 777 },
                .region = reg,
                .leader = .{ .id = 101, .store_id = 1 },
            };
            return resp.encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvGet")) {
            const req = try proto.GetRequest.decode(payload);
            if (self.inject_epoch_mismatch_once) {
                self.inject_epoch_mismatch_once = false;
                return (proto.GetResponse{ .region_error = .{ .kind = .epoch_not_match } }).encode(self.gpa);
            }
            if (self.inject_lock_once_key) |lk| {
                if (std.mem.eql(u8, lk, req.key)) {
                    return (proto.GetResponse{
                        .key_error = .{ .locked = .{
                            .primary_lock = lk,
                            .lock_version = 5,
                            .key = lk,
                            .lock_ttl = 0,
                        } },
                    }).encode(self.gpa);
                }
            }
            if (self.getCommittedLocked(req.key)) |val| {
                return (proto.GetResponse{ .value = val }).encode(self.gpa);
            }
            return (proto.GetResponse{ .not_found = true }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvBatchGet")) {
            var req = try proto.DecodedBatchGetRequest.decode(self.gpa, payload);
            defer req.deinit(self.gpa);
            var resp: proto.BatchGetResponse = .{};
            defer resp.deinit(self.gpa);
            for (req.keys.items) |k| {
                if (self.getCommittedLocked(k)) |val| {
                    try resp.pairs.append(self.gpa, .{ .key = k, .value = val });
                }
            }
            return resp.encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvScan")) {
            const req = try proto.ScanRequest.decode(payload);
            var resp: proto.ScanResponse = .{};
            defer resp.deinit(self.gpa);
            for (self.kv_keys.items, 0..) |k, i| {
                if (std.mem.order(u8, k, req.start_key) == .lt) continue;
                if (req.end_key.len > 0 and std.mem.order(u8, k, req.end_key) != .lt) continue;
                var is_locked = false;
                for (self.inject_scan_locked_keys.items) |lk| {
                    if (std.mem.eql(u8, lk, k)) {
                        is_locked = true;
                        break;
                    }
                }
                if (is_locked) {
                    try resp.pairs.append(self.gpa, .{
                        .key = k,
                        .err = .{ .locked = .{
                            .primary_lock = k,
                            .lock_version = 5,
                            .key = k,
                            .lock_ttl = if (self.inject_live_ttl_polls > 0) 500 else 0,
                        } },
                    });
                } else {
                    try resp.pairs.append(self.gpa, .{ .key = k, .value = self.kv_vals.items[i] });
                }
            }
            return resp.encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvPrewrite")) {
            var req = try proto.DecodedPrewriteRequest.decode(self.gpa, payload);
            defer req.deinit(self.gpa);
            if (req.context.region_epoch.version < self.epoch_version) {
                const resp: proto.PrewriteResponse = .{ .region_error = .{ .kind = .epoch_not_match } };
                return resp.encode(self.gpa);
            }
            if (req.try_one_pc) {
                _ = self.one_pc_hits.fetchAdd(1, .monotonic);
                for (req.mutations.items) |m| {
                    if (m.op == .put) try self.putCommittedLocked(m.key, m.value) else self.delCommittedLocked(m.key);
                }
                self.next_logical += 1;
                const ts = (proto.Timestamp{ .physical = 1_700_000_000_000, .logical = self.next_logical }).compose();
                const resp: proto.PrewriteResponse = .{ .one_pc_commit_ts = ts };
                return resp.encode(self.gpa);
            }
            if (req.use_async_commit and !self.force_min_commit_ts_zero) {
                _ = self.async_commit_hits.fetchAdd(1, .monotonic);
                for (req.mutations.items) |m| {
                    if (m.op == .put) try self.putCommittedLocked(m.key, m.value) else self.delCommittedLocked(m.key);
                }
                const resp: proto.PrewriteResponse = .{ .min_commit_ts = req.start_version + 5 };
                return resp.encode(self.gpa);
            }
            // Stage in prewritten buffer for 2PC KvCommit!
            for (req.mutations.items) |m| {
                try self.prewritten_keys.append(self.gpa, try self.gpa.dupe(u8, m.key));
                try self.prewritten_vals.append(self.gpa, try self.gpa.dupe(u8, m.value));
            }
            const resp: proto.PrewriteResponse = .{ .min_commit_ts = 0 };
            return resp.encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvCommit")) {
            var req = try proto.DecodedCommitRequest.decode(self.gpa, payload);
            defer req.deinit(self.gpa);
            _ = self.two_pc_commit_hits.fetchAdd(1, .monotonic);
            for (req.keys.items) |k| {
                for (self.prewritten_keys.items, 0..) |pk, i| {
                    if (std.mem.eql(u8, pk, k)) {
                        try self.putCommittedLocked(pk, self.prewritten_vals.items[i]);
                    }
                }
            }
            return (proto.CommitResponse{ .commit_version = req.commit_version }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvPessimisticLock")) {
            const resp: proto.PessimisticLockResponse = .{};
            return resp.encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KVPessimisticRollback")) {
            _ = self.pess_rollback_hits.fetchAdd(1, .monotonic);
            return (proto.SimpleKvResponse{}).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvCheckTxnStatus")) {
            _ = self.check_txn_hits.fetchAdd(1, .monotonic);
            if (self.inject_live_ttl_polls > 0) {
                self.inject_live_ttl_polls -= 1;
                return (proto.CheckTxnStatusResponse{ .lock_ttl = 15, .commit_version = 0 }).encode(self.gpa);
            }
            return (proto.CheckTxnStatusResponse{ .lock_ttl = 0, .commit_version = 0 }).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvResolveLock")) {
            _ = self.resolve_lock_hits.fetchAdd(1, .monotonic);
            if (self.inject_lock_once_key) |lk| {
                self.gpa.free(lk);
                self.inject_lock_once_key = null;
            }
            // Remove resolved key(s) from `inject_scan_locked_keys` (single key or all if empty).
            var r = proto.Reader.init(payload);
            var removed_any = false;
            while (!r.eof()) {
                const tag = r.readTag() catch break;
                if (tag.field == 5) {
                    const rk = r.readBytes() catch break;
                    var j: usize = 0;
                    while (j < self.inject_scan_locked_keys.items.len) {
                        if (std.mem.eql(u8, self.inject_scan_locked_keys.items[j], rk)) {
                            self.gpa.free(self.inject_scan_locked_keys.swapRemove(j));
                            removed_any = true;
                        } else {
                            j += 1;
                        }
                    }
                } else {
                    r.skipField(tag.wt, 1) catch break;
                }
            }
            if (!removed_any and self.inject_scan_locked_keys.items.len > 0) {
                for (self.inject_scan_locked_keys.items) |k| self.gpa.free(k);
                self.inject_scan_locked_keys.clearRetainingCapacity();
            }
            return (proto.SimpleKvResponse{}).encode(self.gpa);
        }
        if (std.mem.eql(u8, path, "/tikvpb.Tikv/KvBatchRollback")) {
            return (proto.SimpleKvResponse{}).encode(self.gpa);
        }
        return error.Unexpected;
    }
};

test "TiKvStore end-to-end HTTP/2 gRPC wire test: 1PC, Region split retry, Async Commit, 2PC fallback, Lock resolution, and Pessimistic Rollback" {
    const gpa = testing.allocator;
    const io = testing.io;

    const srv = try LoopbackServer.start(gpa, io);
    defer srv.deinit(io);

    // Accept one persistent HTTP/2 connection from TiKvStore on a background server thread.
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *LoopbackServer) void {
            const conn = s.server.accept(testing.io) catch return;
            s.serveConn(testing.io, conn);
        }
    }.run, .{srv});

    var client = try TiKvStore.init(gpa, io, srv.addr_str);
    const ms = client.metaStore();

    // 1. Single-region Slot-Forest colocated transaction -> TiKV 1PC (1 RTT)!
    const k_parent = keyspace.inodeKey(1, keyspace.mintIno(10, 2));
    const k_child = keyspace.inodeKey(1, keyspace.mintIno(10, 3));
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        try tx.put(&k_parent, "dir-inode");
        try tx.put(&k_child, "file-inode");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.one_pc, res.mode);
        try testing.expectEqual(@as(u32, 1), srv.one_pc_hits.load(.monotonic));
    }

    // 2. Inject EpochNotMatch + live Region split at slot 50 -> transparent cache refresh & retry!
    const split_key = keyspace.slotPrefix(1, 50);
    {
        srv.mu.lockUncancelable(io);
        srv.split_key = try gpa.dupe(u8, &split_key);
        srv.epoch_version = 2;
        srv.inject_epoch_mismatch_once = true;
        srv.mu.unlock(io);

        var tx = try ms.begin(io, .{});
        defer tx.deinit();
        const val = (try tx.get(gpa, &k_parent)).?;
        defer gpa.free(val);
        try testing.expectEqualStrings("dir-inode", val);
    }

    // 3. Cross-region transaction (slot 10 -> slot 80) -> TiKV Async Commit!
    const k_other_slot = keyspace.inodeKey(1, keyspace.mintIno(80, 2));
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        try tx.put(&k_child, "moved-src");
        try tx.put(&k_other_slot, "moved-dst");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.async_commit, res.mode);
        try testing.expect(srv.async_commit_hits.load(.monotonic) >= 2);
    }

    // 4. Multi-region ordered Scan spanning both Regions (slot 10 .. slot 90)!
    {
        var tx = try ms.begin(io, .{});
        defer tx.deinit();
        const pfx_start = keyspace.slotPrefix(1, 10);
        const pfx_end = keyspace.slotPrefix(1, 90);
        var sr = try tx.scan(gpa, &pfx_start, &pfx_end, 16);
        defer sr.deinit(gpa);
        try testing.expectEqual(@as(usize, 3), sr.items.items.len);
        try testing.expectEqualStrings("dir-inode", sr.items.items[0].value);
        try testing.expectEqualStrings("moved-src", sr.items.items[1].value);
        try testing.expectEqualStrings("moved-dst", sr.items.items[2].value);
    }

    // 5. Forced min_commit_ts == 0 -> automatic 2PC fallback via KvCommit!
    {
        srv.mu.lockUncancelable(io);
        srv.force_min_commit_ts_zero = true;
        srv.mu.unlock(io);

        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        const k_a = keyspace.inodeKey(1, keyspace.mintIno(11, 2));
        const k_b = keyspace.inodeKey(1, keyspace.mintIno(81, 2));
        try tx.put(&k_a, "two-pc-a");
        try tx.put(&k_b, "two-pc-b");
        const res = try tx.commit();
        try testing.expectEqual(store_mod.CommitMode.two_pc, res.mode);
        try testing.expect(srv.two_pc_commit_hits.load(.monotonic) >= 2);

        var verify_tx = try ms.begin(io, .{});
        defer verify_tx.deinit();
        const va = (try verify_tx.get(gpa, &k_a)).?;
        defer gpa.free(va);
        try testing.expectEqualStrings("two-pc-a", va);
    }

    // 6. KeyIsLocked on KvGet -> automatic CheckTxnStatus + ResolveLock + retry!
    {
        srv.mu.lockUncancelable(io);
        srv.inject_lock_once_key = try gpa.dupe(u8, &k_parent);
        srv.mu.unlock(io);

        var tx = try ms.begin(io, .{});
        defer tx.deinit();
        const val = (try tx.get(gpa, &k_parent)).?;
        defer gpa.free(val);
        try testing.expectEqualStrings("dir-inode", val);
        try testing.expectEqual(@as(u32, 1), srv.check_txn_hits.load(.monotonic));
        try testing.expectEqual(@as(u32, 1), srv.resolve_lock_hits.load(.monotonic));
    }

    // 7. Sorted Pessimistic Lock + clean KVPessimisticRollback on rollback!
    {
        var tx = try ms.begin(io, .{ .pessimistic = true });
        try tx.lockKeys(gpa, &.{ &k_other_slot, &k_parent });
        tx.rollback();
        try testing.expect(srv.pess_rollback_hits.load(.monotonic) >= 2);
    }

    // 8. KvBatchGet across multiple regions + missing key + read-your-own-writes overlay!
    {
        var tx = try ms.begin(io, .{});
        defer tx.deinit();
        const k_missing = keyspace.inodeKey(1, keyspace.mintIno(10, 9999));
        const k_staged = keyspace.inodeKey(1, keyspace.mintIno(10, 8888));
        try tx.put(&k_staged, "staged-val");
        var bg = try tx.batchGet(gpa, &.{ &k_parent, &k_missing, &k_other_slot, &k_staged });
        defer bg.deinit(gpa);
        try testing.expectEqualStrings("dir-inode", bg.values[0].?);
        try testing.expect(bg.values[1] == null);
        try testing.expectEqualStrings("moved-dst", bg.values[2].?);
        try testing.expectEqualStrings("staged-val", bg.values[3].?);
    }

    srv.stop.store(true, .release);
    client.deinit(io);
    accept_thread.join();
}

test "TiKvStore lock resolution regression: KvScan waits past 16 TTL polls and resolves >16 locked keys without fake RegionEpochMismatch" {
    const gpa = testing.allocator;
    const io = testing.io;

    const srv = try LoopbackServer.start(gpa, io);
    defer srv.deinit(io);

    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *LoopbackServer) void {
            const conn = s.server.accept(testing.io) catch return;
            s.serveConn(testing.io, conn);
        }
    }.run, .{srv});

    var client = try TiKvStore.init(gpa, io, srv.addr_str);
    defer {
        srv.stop.store(true, .release);
        client.deinit(io);
        accept_thread.join();
    }
    const ms = client.metaStore();

    // Seed 20 keys in slot 10 and lock ALL 20 of them, plus require 20 TTL polls on the first lock!
    {
        var tx = try ms.begin(io, .{});
        errdefer tx.deinit();
        for (0..20) |i| {
            const k = keyspace.inodeKey(1, keyspace.mintIno(10, @intCast(100 + i)));
            try tx.put(&k, "val");
        }
        _ = try tx.commit();
    }
    {
        srv.mu.lockUncancelable(io);
        srv.inject_live_ttl_polls = 20;
        for (0..20) |i| {
            const k = keyspace.inodeKey(1, keyspace.mintIno(10, @intCast(100 + i)));
            try srv.inject_scan_locked_keys.append(gpa, try gpa.dupe(u8, &k));
        }
        srv.mu.unlock(io);
    }

    var tx = try ms.begin(io, .{});
    defer tx.deinit();
    const pfx_start = keyspace.slotPrefix(1, 10);
    const pfx_end = keyspace.slotPrefix(1, 11);
    var sr = try tx.scan(gpa, &pfx_start, &pfx_end, 64);
    defer sr.deinit(gpa);
    try testing.expectEqual(@as(usize, 20), sr.items.items.len);
}
