//! First-party concurrency primitives (charter §8) written over `std.Io`
//! futex ops with model-checked lock-free cores and 2 s ticked park backstops.

pub const futex = @import("futex.zig");
pub const tick = @import("tick.zig");
pub const spin_lock = @import("spin_lock.zig");
pub const wake_coalescer = @import("wake_coalescer.zig");
pub const mpmc = @import("mpmc.zig");
pub const completion = @import("completion.zig");
pub const rwlock = @import("rwlock.zig");
pub const mutex = @import("mutex.zig");
pub const notify = @import("notify.zig");
pub const semaphore = @import("semaphore.zig");
pub const flight = @import("flight.zig");
pub const once = @import("once.zig");
pub const channel = @import("channel.zig");
pub const taskset = @import("taskset.zig");
pub const arc_swap = @import("arc_swap.zig");
pub const lock_order = @import("lock_order.zig");

pub const SpinLock = spin_lock.SpinLock;
pub const WakeCoalescer = wake_coalescer.WakeCoalescer;
pub const RwLock = rwlock.RwLock;
pub const Mutex = mutex.Mutex;
pub const Notify = notify.Notify;
pub const Semaphore = semaphore.Semaphore;
pub const SingleFlight = flight.SingleFlight;
pub const OnceCell = once.OnceCell;
pub const Oneshot = channel.Oneshot;
pub const Mpsc = channel.Mpsc;
pub const Watch = channel.Watch;
pub const TaskSet = taskset.TaskSet;
pub const BoundedMpmc = mpmc.BoundedMpmc;
pub const Completion = completion.Completion;

test {
    _ = futex;
    _ = tick;
    _ = spin_lock;
    _ = wake_coalescer;
    _ = mpmc;
    _ = @import("mpmc_pool_model.zig");
    _ = completion;
    _ = rwlock;
    _ = @import("rwlock_model.zig");
    _ = mutex;
    _ = notify;
    _ = @import("notify_model.zig");
    _ = semaphore;
    _ = flight;
    _ = once;
    _ = channel;
    _ = taskset;
    _ = arc_swap;
    _ = @import("arc_swap_model.zig");
    _ = lock_order;
}
