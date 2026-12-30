//! PD TSO (Timestamp Oracle) Request Batcher (charter §5.1).
//!
//! Coalesces concurrent transaction `getTs` callers into a single PD
//! `TsoRequest{count = N}` RPC per flight, returning strictly increasing,
//! unique 64-bit timestamps `(physical_ms << 18) | (logical_base + idx)`.
//!
//! Leader-follower state machine (exhaustively model-checked in `tso_model.zig`):
//!   - First arriving caller when `rpc_in_flight == false` becomes the LEADER:
//!     takes all currently queued waiters (`batch_size`), marks `rpc_in_flight = true`,
//!     releases the mutex, and executes ONE PD `Tso(count = batch_size)` RPC.
//!   - Concurrent callers arriving while `rpc_in_flight == true` push onto the
//!     `pending` waiter list and park on their per-waiter `Io.Condition` (under
//!     `GfsIo`, this parks the fiber via `Io.futexWaitUncancelable` — never
//!     blocking an OS lane thread).
//!   - Upon RPC completion, the leader re-acquires the mutex, delivers contiguous
//!     unique timestamps `[base .. base + N)` (or propagates RPC error) to every
//!     waiter in its batch, and if new `pending` waiters arrived during the RPC,
//!     hands off leadership cleanly by waking the next batch leader (or keeping
//!     `rpc_in_flight = false` when empty).

const std = @import("std");
const Io = std.Io;
const errors = @import("../../core/errors.zig");
const store_mod = @import("../store.zig");

pub const BatchResult = struct {
    /// Physical millisecond component from PD.
    physical: i64,
    /// Inclusive highest logical value returned by PD for `count` timestamps
    /// (PD returns the *last* logical value in `[logical - count + 1 .. logical]`).
    last_logical: i64,
};

pub const FetchFn = *const fn (ctx: *anyopaque, io: Io, count: u32) errors.Error!BatchResult;

const Waiter = struct {
    next: ?*Waiter = null,
    done: bool = false,
    promoted_leader: bool = false,
    ts: u64 = 0,
    err: ?errors.Error = null,
    cond: Io.Condition = .init,
};

pub const TsoBatcher = struct {
    ctx: *anyopaque,
    fetch_fn: FetchFn,
    mutex: Io.Mutex = .init,
    rpc_in_flight: bool = false,
    /// Waiters waiting for the NEXT batch (FIFO intrusive queue).
    pending_head: ?*Waiter = null,
    pending_tail: ?*Waiter = null,
    pending_count: u32 = 0,
    /// Monotonic floor enforcing strict timestamp progression even if PD
    /// physical clock ticks backwards slightly across failovers.
    last_emitted_ts: u64 = 0,

    pub fn init(ctx: *anyopaque, fetch_fn: FetchFn) TsoBatcher {
        return .{ .ctx = ctx, .fetch_fn = fetch_fn };
    }

    pub fn getTs(self: *TsoBatcher, io: Io) errors.Error!u64 {
        var self_waiter: Waiter = .{};

        self.mutex.lockUncancelable(io);
        var is_leader = false;
        if (!self.rpc_in_flight) {
            self.rpc_in_flight = true;
            is_leader = true;
        } else {
            // Enqueue onto pending list and park until either served or
            // promoted to next batch leader.
            self.enqueueLocked(&self_waiter);
            while (!self_waiter.done and !self_waiter.promoted_leader) {
                self_waiter.cond.waitUncancelable(io, &self.mutex);
            }
            if (self_waiter.done) {
                const err = self_waiter.err;
                const ts = self_waiter.ts;
                self.mutex.unlock(io);
                if (err) |e| return e;
                return ts;
            }
            // Promoted: `rpc_in_flight` was handed directly to us!
            is_leader = true;
        }
        std.debug.assert(is_leader);

        // Drain all currently queued followers into THIS batch.
        const batch_head = self.pending_head;
        const followers = self.pending_count;
        self.pending_head = null;
        self.pending_tail = null;
        self.pending_count = 0;
        self.mutex.unlock(io);

        const batch_count: u32 = 1 + followers;
        store_mod.stats.tikv_tso_batches.inc();

        const rpc_res = self.fetch_fn(self.ctx, io, batch_count);

        self.mutex.lockUncancelable(io);
        var my_ts: u64 = 0;
        var my_err: ?errors.Error = null;

        if (rpc_res) |br| {
            // PD returns `last_logical` covering `batch_count` timestamps:
            // logical values are `[last_logical - batch_count + 1 .. last_logical]`.
            const phys_bits: u64 = @as(u64, @bitCast(br.physical)) << 18;
            const first_logical: i64 = br.last_logical - @as(i64, batch_count) + 1;
            var idx: u32 = 0;
            // Leader takes slot 0.
            my_ts = self.monotonicTsLocked(phys_bits | (@as(u64, @bitCast(first_logical + idx)) & ((@as(u64, 1) << 18) - 1)));
            idx += 1;

            // Followers take slots [1 .. batch_count - 1].
            var cur = batch_head;
            while (cur) |w| {
                const next = w.next;
                w.ts = self.monotonicTsLocked(phys_bits | (@as(u64, @bitCast(first_logical + idx)) & ((@as(u64, 1) << 18) - 1)));
                w.done = true;
                w.cond.signal(io);
                idx += 1;
                cur = next;
            }
        } else |e| {
            my_err = e;
            var cur = batch_head;
            while (cur) |w| {
                const next = w.next;
                w.err = e;
                w.done = true;
                w.cond.signal(io);
                cur = next;
            }
        }

        // Handoff leadership if new waiters queued while our RPC was in flight!
        if (self.pending_head) |next_leader| {
            self.pending_head = next_leader.next;
            if (self.pending_head == null) self.pending_tail = null;
            next_leader.next = null;
            self.pending_count -= 1;
            next_leader.promoted_leader = true;
            // `rpc_in_flight` stays true and transfers directly to `next_leader`.
            next_leader.cond.signal(io);
        } else {
            self.rpc_in_flight = false;
        }
        self.mutex.unlock(io);

        if (my_err) |e| return e;
        return my_ts;
    }

    fn enqueueLocked(self: *TsoBatcher, w: *Waiter) void {
        w.next = null;
        if (self.pending_tail) |t| {
            t.next = w;
        } else {
            self.pending_head = w;
        }
        self.pending_tail = w;
        self.pending_count += 1;
    }

    fn monotonicTsLocked(self: *TsoBatcher, candidate: u64) u64 {
        const ts = if (candidate > self.last_emitted_ts) candidate else self.last_emitted_ts + 1;
        self.last_emitted_ts = ts;
        return ts;
    }
};

const testing = std.testing;

test "TsoBatcher coalesces concurrent callers into batched RPCs with unique monotonic timestamps" {
    const MockPd = struct {
        mu: Io.Mutex = .init,
        rpc_calls: std.atomic.Value(u32) = .init(0),
        logical: i64 = 0,
        gate_first: bool = true,
        first_entered: std.atomic.Value(bool) = .init(false),
        release_first: std.atomic.Value(bool) = .init(false),

        fn fetch(ctx: *anyopaque, io: Io, count: u32) errors.Error!BatchResult {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const call_no = self.rpc_calls.fetchAdd(1, .acq_rel);
            if (call_no == 0 and self.gate_first) {
                self.first_entered.store(true, .release);
                while (!self.release_first.load(.acquire)) {
                    std.atomic.spinLoopHint();
                }
            }
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            self.logical += @as(i64, count);
            return .{ .physical = 1_700_000_000_000, .last_logical = self.logical };
        }
    };

    var pd: MockPd = .{};
    var batcher = TsoBatcher.init(&pd, MockPd.fetch);

    const N = 8;
    var results: [N]u64 = @splat(0);
    const Ctx = struct { batcher: *TsoBatcher, out: *u64 };
    var threads: [N]std.Thread = undefined;
    var ctxs: [N]Ctx = undefined;

    for (0..N) |i| {
        ctxs[i] = .{ .batcher = &batcher, .out = &results[i] };
        threads[i] = try std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                c.out.* = c.batcher.getTs(testing.io) catch unreachable;
            }
        }.run, .{&ctxs[i]});
    }

    // Wait until leader enters first RPC and several followers queue behind it.
    while (!pd.first_entered.load(.acquire)) std.atomic.spinLoopHint();
    while (true) {
        batcher.mutex.lockUncancelable(testing.io);
        const queued = batcher.pending_count;
        batcher.mutex.unlock(testing.io);
        if (queued == N - 1) break;
        std.atomic.spinLoopHint();
    }
    pd.release_first.store(true, .release);

    for (threads) |t| t.join();

    // Expect exactly 2 RPCs: 1 for leader, 1 batched RPC for all N-1 queued followers!
    try testing.expectEqual(@as(u32, 2), pd.rpc_calls.load(.acquire));

    // All N timestamps must be strictly distinct and non-zero.
    std.mem.sort(u64, &results, {}, std.sort.asc(u64));
    for (0..N) |i| {
        try testing.expect(results[i] > 0);
        if (i > 0) try testing.expect(results[i] > results[i - 1]);
    }
}

test {
    _ = @import("tso_model.zig");
}
