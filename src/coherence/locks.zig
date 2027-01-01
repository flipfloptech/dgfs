//! Distributed Cross-Node `fcntl` (POSIX Byte-Range) & `flock` (BSD OFD)
//! Lock Manager (`src/coherence/locks.zig`; charter §6.3).
//!
//! Full POSIX & BSD lock semantics:
//!   - Independent POSIX byte-range (`F_RDLCK`/`F_WRLCK`/`F_UNLCK`, keyed by
//!     `(member_id, lk_owner)`) and BSD `flock` (`kind = .flock`) tables.
//!   - Exact POSIX byte-range splitting, merging, upgrading, and downgrading.
//!   - Wait-for graph deadlock detection (`EDEADLK`) BEFORE parking `FUSE_SETLKW`.
//!   - Interruptibility (`FUSE_INTERRUPT` -> `EINTR`) model-checked against the
//!     grant/cancel race in `locks_model.zig`.
//!   - Zero-RPC fast path on `FUSE_FLUSH`/`FUSE_RELEASE` when `hasAnyLocks() == false`.
//!   - Crash cleanup (`releaseMemberLocks`) & failover Lock Grace Period
//!     (`startGracePeriod` / `reclaimLock` / `endGracePeriod`).
//!   - Canonical `LockJournalRecord` wire codec for TiKV `0x08` crash recovery
//!     + `fuzzkit.fuzz`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const checksum = @import("../core/checksum.zig");
const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");
const keyspace = @import("../meta/keyspace.zig");

pub const stats = struct {
    pub var lock_fcntl_acquires: counters.ShardedCounter = .{};
    pub var lock_flock_acquires: counters.ShardedCounter = .{};
    pub var lock_setlkw_waits: counters.ShardedCounter = .{};
    pub var lock_setlkw_interrupts: counters.ShardedCounter = .{};
    pub var lock_deadlocks: counters.ShardedCounter = .{};
    pub var lock_grace_reclaims: counters.ShardedCounter = .{};
};

pub const F_RDLCK: u32 = 0;
pub const F_WRLCK: u32 = 1;
pub const F_UNLCK: u32 = 2;

pub const LockKind = enum(u8) {
    posix = 0,
    flock = 1,
};

pub const LockOwner = struct {
    member_id: u64,
    owner_id: u64,

    pub fn eql(a: LockOwner, b: LockOwner) bool {
        return a.member_id == b.member_id and a.owner_id == b.owner_id;
    }
};

/// Inclusive `[start, end]` byte range (matching FUSE `fuse_file_lock` / Linux `struct flock`).
pub const LockReq = struct {
    kind: LockKind = .posix,
    owner: LockOwner,
    pid: u32 = 0,
    lock_type: u32, // F_RDLCK | F_WRLCK | F_UNLCK
    start: u64 = 0,
    end: u64 = std.math.maxInt(u64),
};

pub const LockDesc = struct {
    owner: LockOwner,
    pid: u32,
    lock_type: u32,
    start: u64,
    end: u64,

    pub fn overlaps(self: LockDesc, start: u64, end: u64) bool {
        return self.start <= end and start <= self.end;
    }
};

const Waiter = struct {
    ino: u64,
    req: LockReq,
    unique_id: u64,
    /// Owner currently blocking this waiter (for wait-for cycle / EDEADLK detection).
    blocking_owner: LockOwner,
    done: bool = false,
    cancelled: bool = false,
    granted: bool = false,
    cond: Io.Condition = .init,
};

const InodeLocks = struct {
    posix_locks: std.ArrayList(LockDesc) = .empty,
    flock_locks: std.ArrayList(LockDesc) = .empty,
    waiters: std.ArrayList(*Waiter) = .empty,

    fn deinit(self: *InodeLocks, gpa: Allocator) void {
        self.posix_locks.deinit(gpa);
        self.flock_locks.deinit(gpa);
        self.waiters.deinit(gpa);
    }

    fn listFor(self: *InodeLocks, kind: LockKind) *std.ArrayList(LockDesc) {
        return switch (kind) {
            .posix => &self.posix_locks,
            .flock => &self.flock_locks,
        };
    }

    fn listForConst(self: *const InodeLocks, kind: LockKind) []const LockDesc {
        return switch (kind) {
            .posix => self.posix_locks.items,
            .flock => self.flock_locks.items,
        };
    }
};

pub const LockManager = struct {
    gpa: Allocator,
    mutex: Io.Mutex = .init,
    inodes: std.AutoHashMapUnmanaged(u64, InodeLocks) = .empty,
    /// Atomic fast-path flag: when 0, `FUSE_FLUSH` / `FUSE_RELEASE` skip lock table completely!
    active_count: std.atomic.Value(u64) = .init(0),
    /// Bounded ring of `FUSE_INTERRUPT(unique)` ids that arrived before an async
    /// `FUSE_SETLKW` worker thread entered `setLockWait` (protected by `mutex`).
    early_cancels: [EARLY_CANCEL_CAP]u64 = @splat(0),
    early_cancel_next: usize = 0,
    /// Failover Lock Grace Period: refuses new conflicting locks until grace ends;
    /// live clients call `reclaimLock` during grace to restore TiKV-persisted locks.
    in_grace_period: bool = false,

    const EARLY_CANCEL_CAP: usize = 128;

    pub fn init(gpa: Allocator) LockManager {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *LockManager) void {
        var it = self.inodes.valueIterator();
        while (it.next()) |il| il.deinit(self.gpa);
        self.inodes.deinit(self.gpa);
    }

    /// Zero-mutex fast path for `FUSE_FLUSH` / `FUSE_RELEASE` when no locks exist.
    pub inline fn hasAnyLocks(self: *const LockManager) bool {
        return self.active_count.load(.acquire) > 0;
    }

    pub fn startGracePeriod(self: *LockManager, io: Io) void {
        self.mutex.lockUncancelable(io);
        self.in_grace_period = true;
        self.mutex.unlock(io);
    }

    pub fn endGracePeriod(self: *LockManager, io: Io) void {
        self.mutex.lockUncancelable(io);
        self.in_grace_period = false;
        self.wakeAllWaitersLocked(io);
        self.mutex.unlock(io);
    }

    /// Reclaim a pre-existing lock during the failover grace period.
    pub fn reclaimLock(self: *LockManager, io: Io, ino: u64, req: LockReq) errors.Error!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (req.lock_type == F_UNLCK) return;
        const il = try self.getOrCreateInodeLocked(ino);
        if (findConflict(il.listForConst(req.kind), req) != null) return error.WouldBlock;
        try self.applyLockLocked(il, req);
        stats.lock_grace_reclaims.inc();
    }

    /// `FUSE_GETLK`: returns the first conflicting lock, or `F_UNLCK` if none.
    pub fn getLock(self: *LockManager, io: Io, ino: u64, req: LockReq) LockDesc {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (req.lock_type == F_UNLCK) {
            return .{ .owner = req.owner, .pid = req.pid, .lock_type = F_UNLCK, .start = req.start, .end = req.end };
        }
        if (self.inodes.get(ino)) |il| {
            if (findConflict(il.listForConst(req.kind), req)) |c| return c;
        }
        return .{ .owner = req.owner, .pid = 0, .lock_type = F_UNLCK, .start = req.start, .end = req.end };
    }

    /// `FUSE_SETLK` (non-blocking): acquires/updates/unlocks immediately or returns `WouldBlock`.
    pub fn setLock(self: *LockManager, io: Io, ino: u64, req: LockReq) errors.Error!void {
        if (req.start > req.end) return error.InvalidArgument;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (req.lock_type != F_UNLCK and self.in_grace_period) return error.WouldBlock;

        const il = try self.getOrCreateInodeLocked(ino);
        if (req.lock_type == F_UNLCK) {
            try self.removeRangeLocked(il, req.kind, req.owner, req.start, req.end);
            self.wakeInodeWaitersLocked(io, il);
            return;
        }
        if (findConflict(il.listForConst(req.kind), req) != null) return error.WouldBlock;
        try self.applyLockLocked(il, req);
        if (req.kind == .posix) stats.lock_fcntl_acquires.inc() else stats.lock_flock_acquires.inc();
    }

    /// `FUSE_SETLKW` (blocking): checks wait-for graph for `EDEADLK`, parks until
    /// conflict clears OR `cancelWaiter(unique_id)` fires `FUSE_INTERRUPT` (`EINTR`)!
    pub fn setLockWait(self: *LockManager, io: Io, ino: u64, req: LockReq, unique_id: u64) errors.Error!void {
        if (req.start > req.end) return error.InvalidArgument;
        if (req.lock_type == F_UNLCK) return self.setLock(io, ino, req);

        var waiter: Waiter = .{
            .ino = ino,
            .req = req,
            .unique_id = unique_id,
            .blocking_owner = req.owner,
        };

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (self.consumeEarlyCancelLocked(unique_id)) {
            stats.lock_setlkw_interrupts.inc();
            return error.Interrupted;
        }

        while (true) {
            const il = try self.getOrCreateInodeLocked(ino);
            const conflict = if (self.in_grace_period) null else findConflict(il.listForConst(req.kind), req);
            if (!self.in_grace_period and conflict == null) {
                try self.applyLockLocked(il, req);
                if (req.kind == .posix) stats.lock_fcntl_acquires.inc() else stats.lock_flock_acquires.inc();
                return;
            }
            if (conflict) |c| {
                // Deadlock detection: does `c.owner` transitively wait on `req.owner`?
                if (self.wouldDeadlockLocked(req.owner, c.owner)) {
                    stats.lock_deadlocks.inc();
                    return error.LockDeadlock;
                }
                waiter.blocking_owner = c.owner;
            }

            waiter.done = false;
            waiter.cancelled = false;
            waiter.granted = false;
            il.waiters.append(self.gpa, &waiter) catch return error.OutOfMemory;
            stats.lock_setlkw_waits.inc();

            while (!waiter.done and !waiter.cancelled) {
                waiter.cond.waitUncancelable(io, &self.mutex);
            }

            // Ensure waiter is removed from the inode's wait list before returning or re-checking.
            if (self.inodes.getPtr(ino)) |il_now| {
                for (il_now.waiters.items, 0..) |w, idx| {
                    if (w == &waiter) {
                        _ = il_now.waiters.orderedRemove(idx);
                        break;
                    }
                }
            }
            if (waiter.cancelled) {
                stats.lock_setlkw_interrupts.inc();
                return error.Interrupted;
            }
            // Woken because conflicting lock released (or grace ended): loop & try to acquire!
        }
    }

    /// Cancel an already-parked `FUSE_SETLKW` waiter without recording an early cancel.
    pub fn cancelLiveWaiter(self: *LockManager, io: Io, unique_id: u64) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.cancelLiveWaiterLocked(io, unique_id);
    }

    /// Record a `FUSE_INTERRUPT(unique_id)` that arrived before `setLockWait` entered.
    pub fn recordEarlyCancel(self: *LockManager, io: Io, unique_id: u64) void {
        if (unique_id == 0) return;
        self.mutex.lockUncancelable(io);
        self.recordEarlyCancelLocked(unique_id);
        self.mutex.unlock(io);
    }

    /// Consume a previously recorded early `FUSE_INTERRUPT(unique_id)`.
    pub fn consumeEarlyCancel(self: *LockManager, io: Io, unique_id: u64) bool {
        if (unique_id == 0) return false;
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.consumeEarlyCancelLocked(unique_id);
    }

    /// `FUSE_INTERRUPT(unique_id)`: cancel a blocked `FUSE_SETLKW` waiter -> `EINTR`,
    /// or remember `unique_id` if the interrupt beat an async worker thread into `setLockWait`.
    pub fn cancelWaiter(self: *LockManager, io: Io, unique_id: u64) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.cancelLiveWaiterLocked(io, unique_id)) return true;
        if (unique_id != 0) {
            self.recordEarlyCancelLocked(unique_id);
            return true;
        }
        return false;
    }

    /// Cancel and wake every blocked waiter across all inodes (used on unmount shutdown).
    pub fn cancelAllWaiters(self: *LockManager, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var it = self.inodes.valueIterator();
        while (it.next()) |il| {
            for (il.waiters.items) |w| {
                w.cancelled = true;
                w.cond.signal(io);
            }
        }
    }

    fn cancelLiveWaiterLocked(self: *LockManager, io: Io, unique_id: u64) bool {
        var it = self.inodes.valueIterator();
        while (it.next()) |il| {
            for (il.waiters.items) |w| {
                if (w.unique_id == unique_id) {
                    w.cancelled = true;
                    w.cond.signal(io);
                    return true;
                }
            }
        }
        return false;
    }

    fn recordEarlyCancelLocked(self: *LockManager, unique_id: u64) void {
        if (unique_id == 0) return;
        for (self.early_cancels) |existing| {
            if (existing == unique_id) return;
        }
        self.early_cancels[self.early_cancel_next] = unique_id;
        self.early_cancel_next = (self.early_cancel_next + 1) % EARLY_CANCEL_CAP;
    }

    fn consumeEarlyCancelLocked(self: *LockManager, unique_id: u64) bool {
        if (unique_id == 0) return false;
        for (&self.early_cancels) |*slot| {
            if (slot.* == unique_id) {
                slot.* = 0;
                return true;
            }
        }
        return false;
    }

    /// Release all locks of `kind` held by `owner` on `ino` (`FUSE_FLUSH` / `FUSE_RELEASE`).
    pub fn unlockOwner(self: *LockManager, io: Io, ino: u64, kind: LockKind, owner: LockOwner) void {
        if (!self.hasAnyLocks()) return; // zero-lock fast path!
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.inodes.getPtr(ino)) |il| {
            self.removeRangeLocked(il, kind, owner, 0, std.math.maxInt(u64)) catch {};
            self.wakeInodeWaitersLocked(io, il);
        }
    }

    /// Release EVERY POSIX and BSD lock held by a crashed/evicted cluster member,
    /// waking all cross-node blocked waiters immediately!
    pub fn releaseMemberLocks(self: *LockManager, io: Io, member_id: u64) u64 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var released: u64 = 0;
        var it = self.inodes.valueIterator();
        while (it.next()) |il| {
            var changed = false;
            for ([_]LockKind{ .posix, .flock }) |kind| {
                const list = il.listFor(kind);
                var i: usize = 0;
                while (i < list.items.len) {
                    if (list.items[i].owner.member_id == member_id) {
                        _ = list.swapRemove(i);
                        _ = self.active_count.fetchSub(1, .acq_rel);
                        released += 1;
                        changed = true;
                    } else {
                        i += 1;
                    }
                }
            }
            if (changed) self.wakeInodeWaitersLocked(io, il);
        }
        return released;
    }

    fn getOrCreateInodeLocked(self: *LockManager, ino: u64) errors.Error!*InodeLocks {
        const gop = self.inodes.getOrPut(self.gpa, ino) catch return error.OutOfMemory;
        if (!gop.found_existing) gop.value_ptr.* = .{};
        return gop.value_ptr;
    }

    /// POSIX `F_GETLK` returns the conflicting lock with the LOWEST `start` offset.
    fn findConflict(locks: []const LockDesc, req: LockReq) ?LockDesc {
        var best: ?LockDesc = null;
        for (locks) |lk| {
            if (lk.owner.eql(req.owner)) continue;
            if (!lk.overlaps(req.start, req.end)) continue;
            if (lk.lock_type == F_RDLCK and req.lock_type == F_RDLCK) continue;
            if (best == null or lk.start < best.?.start) {
                best = lk;
            }
        }
        return best;
    }

    /// Exact POSIX range removal/splitting for `owner` over `[start, end]`.
    fn removeRangeLocked(self: *LockManager, il: *InodeLocks, kind: LockKind, owner: LockOwner, start: u64, end: u64) errors.Error!void {
        const list = il.listFor(kind);
        var i: usize = 0;
        while (i < list.items.len) {
            const lk = list.items[i];
            if (!lk.owner.eql(owner) or !lk.overlaps(start, end)) {
                i += 1;
                continue;
            }
            if (start <= lk.start and end >= lk.end) {
                // Entire existing lock covered -> remove.
                _ = list.swapRemove(i);
                _ = self.active_count.fetchSub(1, .acq_rel);
            } else if (start > lk.start and end < lk.end) {
                // Split in middle -> keep left `[lk.start, start - 1]` and right `[end + 1, lk.end]`!
                list.items[i].end = start - 1;
                var right = lk;
                right.start = end + 1;
                list.append(self.gpa, right) catch return error.OutOfMemory;
                _ = self.active_count.fetchAdd(1, .acq_rel);
                i += 1;
            } else if (start <= lk.start) {
                // Trim left edge.
                list.items[i].start = end + 1;
                i += 1;
            } else {
                // Trim right edge.
                list.items[i].end = start - 1;
                i += 1;
            }
        }
    }

    fn applyLockLocked(self: *LockManager, il: *InodeLocks, req: LockReq) errors.Error!void {
        // Replace any existing ranges belonging to this exact owner overlapping [start, end],
        // and coalesce adjacent locks of the same (owner, lock_type) per POSIX fcntl(2)!
        try self.removeRangeLocked(il, req.kind, req.owner, req.start, req.end);
        const list = il.listFor(req.kind);
        var merged_start = req.start;
        var merged_end = req.end;
        var i: usize = 0;
        while (i < list.items.len) {
            const lk = list.items[i];
            if (lk.owner.eql(req.owner) and lk.lock_type == req.lock_type) {
                const adj_left = (lk.end != std.math.maxInt(u64) and lk.end + 1 == merged_start);
                const adj_right = (merged_end != std.math.maxInt(u64) and merged_end + 1 == lk.start);
                if (adj_left or adj_right) {
                    merged_start = @min(merged_start, lk.start);
                    merged_end = @max(merged_end, lk.end);
                    _ = list.swapRemove(i);
                    _ = self.active_count.fetchSub(1, .acq_rel);
                    continue;
                }
            }
            i += 1;
        }
        list.append(self.gpa, .{
            .owner = req.owner,
            .pid = req.pid,
            .lock_type = req.lock_type,
            .start = merged_start,
            .end = merged_end,
        }) catch return error.OutOfMemory;
        _ = self.active_count.fetchAdd(1, .acq_rel);
    }

    /// Cycle check over the wait-for graph (bounded 64-hop walk).
    fn wouldDeadlockLocked(self: *const LockManager, requester: LockOwner, blocker: LockOwner) bool {
        var cur = blocker;
        var hops: usize = 0;
        while (hops < 64) : (hops += 1) {
            if (cur.eql(requester)) return true;
            var next: ?LockOwner = null;
            var it = self.inodes.valueIterator();
            outer: while (it.next()) |il| {
                for (il.waiters.items) |w| {
                    if (w.req.owner.eql(cur) and !w.cancelled and !w.done) {
                        next = w.blocking_owner;
                        break :outer;
                    }
                }
            }
            cur = next orelse return false;
        }
        return false;
    }

    fn wakeInodeWaitersLocked(_: *LockManager, io: Io, il: *InodeLocks) void {
        for (il.waiters.items) |w| {
            w.done = true;
            w.cond.signal(io);
        }
    }

    fn wakeAllWaitersLocked(self: *LockManager, io: Io) void {
        var it = self.inodes.valueIterator();
        while (it.next()) |il| self.wakeInodeWaitersLocked(io, il);
    }
};

// ---------------------------------------------------------------------------
// Canonical TiKV Lock Recovery Journal Wire Codec (`DOMAIN_CONTROL || 0x08`)
// ---------------------------------------------------------------------------

pub const LockJournalWire = extern struct {
    version: u8,
    kind: u8,
    reserved0: [2]u8,
    lock_type_le: [4]u8,
    member_id_le: [8]u8,
    owner_id_le: [8]u8,
    ino_le: [8]u8,
    start_le: [8]u8,
    end_le: [8]u8,
    pid_le: [4]u8,
    reserved1: [4]u8,
    csum_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(LockJournalWire) == 64);
    std.debug.assert(@offsetOf(LockJournalWire, "csum_le") == 56);
}

pub const LockJournalRecord = struct {
    ino: u64,
    req: LockReq,

    pub const wire_len = @sizeOf(LockJournalWire);

    pub fn encode(self: LockJournalRecord, out: *[wire_len]u8) void {
        var w: LockJournalWire = .{
            .version = keyspace.RECORD_VERSION,
            .kind = @backingInt(self.req.kind),
            .reserved0 = @splat(0),
            .lock_type_le = intToLe(u32, self.req.lock_type),
            .member_id_le = intToLe(u64, self.req.owner.member_id),
            .owner_id_le = intToLe(u64, self.req.owner.owner_id),
            .ino_le = intToLe(u64, self.ino),
            .start_le = intToLe(u64, self.req.start),
            .end_le = intToLe(u64, self.req.end),
            .pid_le = intToLe(u32, self.req.pid),
            .reserved1 = @splat(0),
            .csum_le = @splat(0),
        };
        @memcpy(out, std.mem.asBytes(&w));
        checksum.stamp(out, @offsetOf(LockJournalWire, "csum_le"));
    }

    pub fn decode(bytes: []const u8) errors.Error!LockJournalRecord {
        if (bytes.len != wire_len) return error.Corrupt;
        if (!checksum.verify(bytes, @offsetOf(LockJournalWire, "csum_le"))) return error.Corrupt;
        var w: LockJournalWire = undefined;
        @memcpy(std.mem.asBytes(&w), bytes);
        if (w.version != keyspace.RECORD_VERSION or w.kind > 1) return error.Corrupt;
        return .{
            .ino = std.mem.readInt(u64, &w.ino_le, .little),
            .req = .{
                .kind = if (w.kind == 0) .posix else .flock,
                .owner = .{
                    .member_id = std.mem.readInt(u64, &w.member_id_le, .little),
                    .owner_id = std.mem.readInt(u64, &w.owner_id_le, .little),
                },
                .pid = std.mem.readInt(u32, &w.pid_le, .little),
                .lock_type = std.mem.readInt(u32, &w.lock_type_le, .little),
                .start = std.mem.readInt(u64, &w.start_le, .little),
                .end = std.mem.readInt(u64, &w.end_le, .little),
            },
        };
    }
};

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "LockManager: POSIX byte-range splitting, F_GETLK, SETLKW wake, FUSE_INTERRUPT -> EINTR, EDEADLK, grace period, and crash release" {
    const gpa = testing.allocator;
    const io = testing.io;
    var lm = LockManager.init(gpa);
    defer lm.deinit();

    const o1: LockOwner = .{ .member_id = 1, .owner_id = 10 };
    const o2: LockOwner = .{ .member_id = 2, .owner_id = 20 };

    // 1. Owner 1 takes WRLCK [0..100], then unlocks [20..50] -> splits into [0..19] and [51..100]!
    try lm.setLock(io, 7, .{ .owner = o1, .pid = 1001, .lock_type = F_WRLCK, .start = 0, .end = 100 });
    try lm.setLock(io, 7, .{ .owner = o1, .pid = 1001, .lock_type = F_UNLCK, .start = 20, .end = 50 });

    // Owner 2 can lock middle hole [20..50], conflicts on [10..25] (returns o1 [0..19])!
    try lm.setLock(io, 7, .{ .owner = o2, .pid = 2002, .lock_type = F_WRLCK, .start = 20, .end = 50 });
    const conf = lm.getLock(io, 7, .{ .owner = o2, .pid = 2002, .lock_type = F_WRLCK, .start = 10, .end = 25 });
    try testing.expectEqual(F_WRLCK, conf.lock_type);
    try testing.expectEqual(@as(u64, 0), conf.start);
    try testing.expectEqual(@as(u64, 19), conf.end);
    try testing.expectEqual(@as(u32, 1001), conf.pid);

    // 2. BSD flock is independent from POSIX fcntl on the exact same inode!
    try lm.setLock(io, 7, .{ .kind = .flock, .owner = o2, .pid = 2002, .lock_type = F_WRLCK });
    try testing.expectError(error.WouldBlock, lm.setLock(io, 7, .{ .kind = .flock, .owner = o1, .pid = 1001, .lock_type = F_WRLCK }));

    // 3. FUSE_SETLKW blocked on o1, cancelled via FUSE_INTERRUPT(unique=777) -> error.Interrupted!
    const WaitCtx = struct {
        lm: *LockManager,
        res: ?errors.Error = null,
        fn run(c: *@This()) void {
            c.lm.setLockWait(testing.io, 7, .{ .owner = .{ .member_id = 2, .owner_id = 20 }, .pid = 2002, .lock_type = F_WRLCK, .start = 0, .end = 10 }, 777) catch |e| {
                c.res = e;
            };
        }
    };
    var wctx: WaitCtx = .{ .lm = &lm };
    const th = try std.Thread.spawn(.{}, WaitCtx.run, .{&wctx});
    while (!lm.cancelWaiter(io, 777)) {
        io.sleep(Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    th.join();
    try testing.expectEqual(@as(?errors.Error, error.Interrupted), wctx.res);

    // 4. Deadlock detection (EDEADLK): o2 waits on o1's [0..19], then o1 requests o2's [20..50]!
    var wctx2: WaitCtx = .{ .lm = &lm };
    const th2 = try std.Thread.spawn(.{}, struct {
        fn run(c: *WaitCtx) void {
            c.lm.setLockWait(testing.io, 7, .{ .owner = .{ .member_id = 2, .owner_id = 20 }, .pid = 2002, .lock_type = F_WRLCK, .start = 0, .end = 10 }, 888) catch |e| {
                c.res = e;
            };
        }
    }.run, .{&wctx2});
    // Wait until o2 enters wait queue.
    while (true) {
        lm.mutex.lockUncancelable(io);
        const wcnt = if (lm.inodes.get(7)) |il| il.waiters.items.len else 0;
        lm.mutex.unlock(io);
        if (wcnt > 0) break;
        io.sleep(Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try testing.expectError(error.LockDeadlock, lm.setLockWait(io, 7, .{ .owner = o1, .pid = 1001, .lock_type = F_WRLCK, .start = 20, .end = 50 }, 999));

    // Crash/evict member 1 -> releases o1's locks AND immediately wakes o2 so th2 succeeds!
    const rel = lm.releaseMemberLocks(io, 1);
    try testing.expect(rel >= 2);
    th2.join();
    try testing.expectEqual(@as(?errors.Error, null), wctx2.res);

    // 5. Grace period blocks new locks while allowing reclaim.
    lm.startGracePeriod(io);
    try testing.expectError(error.WouldBlock, lm.setLock(io, 99, .{ .owner = o1, .pid = 1, .lock_type = F_WRLCK, .start = 0, .end = 10 }));
    try lm.reclaimLock(io, 99, .{ .owner = o1, .pid = 1, .lock_type = F_WRLCK, .start = 0, .end = 10 });
    lm.endGracePeriod(io);

    // 6. Journal wire codec round-trip.
    var jbuf: [LockJournalRecord.wire_len]u8 = undefined;
    const jrec: LockJournalRecord = .{ .ino = 99, .req = .{ .owner = o1, .pid = 42, .lock_type = F_WRLCK, .start = 0, .end = 4095 } };
    jrec.encode(&jbuf);
    const jdec = try LockJournalRecord.decode(&jbuf);
    try testing.expectEqual(@as(u64, 99), jdec.ino);
    try testing.expectEqual(@as(u64, 4095), jdec.req.end);
}

test "LockManager fcntl11 regression: F_GETLK returns lowest-start conflict and coalesces adjacent same-type locks" {
    const gpa = testing.allocator;
    const io = testing.io;

    var lm = LockManager.init(gpa);
    defer lm.deinit();

    const p1: LockOwner = .{ .member_id = 1, .owner_id = 100 };
    const p2: LockOwner = .{ .member_id = 1, .owner_id = 200 };

    // 1. Block 1 (fcntl11): WRLCK [10..14], then RDLCK [1..5].
    //    F_GETLK(WRLCK, [0..∞]) from p2 MUST return RDLCK [1..5] (lowest start), NOT WRLCK [10..14]!
    try lm.setLock(io, 42, .{ .owner = p1, .pid = 100, .lock_type = F_WRLCK, .start = 10, .end = 14 });
    try lm.setLock(io, 42, .{ .owner = p1, .pid = 100, .lock_type = F_RDLCK, .start = 1, .end = 5 });

    const g1 = lm.getLock(io, 42, .{ .owner = p2, .pid = 200, .lock_type = F_WRLCK, .start = 0, .end = std.math.maxInt(u64) });
    try testing.expectEqual(F_RDLCK, g1.lock_type);
    try testing.expectEqual(@as(u64, 1), g1.start);
    try testing.expectEqual(@as(u64, 5), g1.end);

    const g2 = lm.getLock(io, 42, .{ .owner = p2, .pid = 200, .lock_type = F_WRLCK, .start = 6, .end = std.math.maxInt(u64) });
    try testing.expectEqual(F_WRLCK, g2.lock_type);
    try testing.expectEqual(@as(u64, 10), g2.start);
    try testing.expectEqual(@as(u64, 14), g2.end);

    // 2. Adjacent same-type locks MUST coalesce: [1..5] RDLCK + [6..9] RDLCK -> [1..9] RDLCK!
    try lm.setLock(io, 42, .{ .owner = p1, .pid = 100, .lock_type = F_RDLCK, .start = 6, .end = 9 });
    const g3 = lm.getLock(io, 42, .{ .owner = p2, .pid = 200, .lock_type = F_WRLCK, .start = 0, .end = std.math.maxInt(u64) });
    try testing.expectEqual(F_RDLCK, g3.lock_type);
    try testing.expectEqual(@as(u64, 1), g3.start);
    try testing.expectEqual(@as(u64, 9), g3.end);

    // 3. Block 3 (fcntl11): WRLCK [10..14], then overlapping RDLCK [5..10] -> RDLCK [1..10] + WRLCK [11..14]!
    try lm.setLock(io, 42, .{ .owner = p1, .pid = 100, .lock_type = F_RDLCK, .start = 5, .end = 10 });
    const g4 = lm.getLock(io, 42, .{ .owner = p2, .pid = 200, .lock_type = F_WRLCK, .start = 0, .end = std.math.maxInt(u64) });
    try testing.expectEqual(F_RDLCK, g4.lock_type);
    try testing.expectEqual(@as(u64, 1), g4.start);
    try testing.expectEqual(@as(u64, 10), g4.end);
    const g5 = lm.getLock(io, 42, .{ .owner = p2, .pid = 200, .lock_type = F_WRLCK, .start = 11, .end = std.math.maxInt(u64) });
    try testing.expectEqual(F_WRLCK, g5.lock_type);
    try testing.expectEqual(@as(u64, 11), g5.start);
    try testing.expectEqual(@as(u64, 14), g5.end);
}

test "LockManager fcntl34 regression: early FUSE_INTERRUPT before setLockWait is never lost, and 32-thread OFD contention never deadlocks" {
    const gpa = testing.allocator;
    const io = testing.io;

    var lm = LockManager.init(gpa);
    defer lm.deinit();

    const o1: LockOwner = .{ .member_id = 1, .owner_id = 1 };
    const o2: LockOwner = .{ .member_id = 1, .owner_id = 2 };

    // 1. Early FUSE_INTERRUPT(unique=999111) arrives BEFORE async setLockWait thread enters!
    try lm.setLock(io, 100, .{ .owner = o1, .pid = 0, .lock_type = F_WRLCK, .start = 0, .end = 0 });
    _ = lm.cancelWaiter(io, 999111);

    const EarlyCtx = struct {
        lm: *LockManager,
        res: ?errors.Error = null,
        fn run(c: *@This()) void {
            c.lm.setLockWait(testing.io, 100, .{
                .owner = .{ .member_id = 1, .owner_id = 2 },
                .pid = 0,
                .lock_type = F_WRLCK,
                .start = 0,
                .end = 0,
            }, 999111) catch |e| {
                c.res = e;
            };
        }
    };
    var ectx: EarlyCtx = .{ .lm = &lm };
    const eth = try std.Thread.spawn(.{}, EarlyCtx.run, .{&ectx});
    // Wait briefly, then release o1 so if the bug is present the test fails RED instead of hanging forever.
    io.sleep(Io.Duration.fromMilliseconds(25), .awake) catch {};
    lm.unlockOwner(io, 100, .posix, o1);
    eth.join();
    lm.unlockOwner(io, 100, .posix, o2);
    try testing.expectEqual(@as(?errors.Error, error.Interrupted), ectx.res);

    // 2. 32-thread OFD F_WRLCK/F_UNLCK contention (mirrors LTP fcntl34 / fcntl34_64):
    //    must enforce strict mutual exclusion with zero spurious EDEADLK and zero hang!
    const NTHREADS = 32;
    const ITERS = 40;
    const StressShared = struct {
        lm: *LockManager,
        active_holders: std.atomic.Value(u32) = .init(0),
        overlap_violations: std.atomic.Value(u32) = .init(0),
        completed: std.atomic.Value(u32) = .init(0),
        first_err: std.atomic.Value(u32) = .init(0),
    };
    const StressWorker = struct {
        shared: *StressShared,
        tid: u32,
        fn run(w: *@This()) void {
            const owner: LockOwner = .{ .member_id = 1, .owner_id = 1000 + w.tid };
            for (0..ITERS) |i| {
                const uniq: u64 = (@as(u64, w.tid) << 32) | (i + 1);
                w.shared.lm.setLockWait(testing.io, 200, .{
                    .owner = owner,
                    .pid = 0,
                    .lock_type = F_WRLCK,
                    .start = 0,
                    .end = 0,
                }, uniq) catch {
                    _ = w.shared.first_err.fetchAdd(1, .acq_rel);
                    return;
                };
                const prev = w.shared.active_holders.fetchAdd(1, .acq_rel);
                if (prev != 0) _ = w.shared.overlap_violations.fetchAdd(1, .acq_rel);
                _ = w.shared.active_holders.fetchSub(1, .acq_rel);
                w.shared.lm.setLock(testing.io, 200, .{
                    .owner = owner,
                    .pid = 0,
                    .lock_type = F_UNLCK,
                    .start = 0,
                    .end = 0,
                }) catch {
                    _ = w.shared.first_err.fetchAdd(1, .acq_rel);
                    return;
                };
                _ = w.shared.completed.fetchAdd(1, .acq_rel);
            }
        }
    };
    var shared: StressShared = .{ .lm = &lm };
    var workers: [NTHREADS]StressWorker = undefined;
    var threads: [NTHREADS]std.Thread = undefined;
    for (0..NTHREADS) |t| {
        workers[t] = .{ .shared = &shared, .tid = @intCast(t + 1) };
        threads[t] = try std.Thread.spawn(.{}, StressWorker.run, .{&workers[t]});
    }
    for (&threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), shared.first_err.load(.acquire));
    try testing.expectEqual(@as(u32, 0), shared.overlap_violations.load(.acquire));
    try testing.expectEqual(@as(u32, NTHREADS * ITERS), shared.completed.load(.acquire));
    try testing.expect(!lm.hasAnyLocks());
}

fn lockJournalFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [128]u8 = undefined;
    const len = smith.slice(&buf);
    _ = LockJournalRecord.decode(buf[0..len]) catch {};
}

test "fuzz: LockJournalRecord decoder is total on arbitrary bytes" {
    try fuzzkit.fuzz({}, lockJournalFuzz, .{
        .corpus = &.{ fuzzkit.slice(&.{ 1, 0, 0, 0 }), fuzzkit.slice("bad-lock-journal") },
    });
}

test {
    _ = @import("locks_model.zig");
}
