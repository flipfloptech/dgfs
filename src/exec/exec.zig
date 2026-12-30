//! First-party `std.Io` fiber executor (`GfsIo`) over Linux `io_uring`
//! (charter §8; ADR 0001). Portable modules compile everywhere; Linux-only
//! fiber/lane/ring modules are gated on `builtin.os.tag == .linux`.

const builtin = @import("builtin");
const is_linux = builtin.os.tag == .linux;

// ---- portable ----
pub const task_state = @import("task_state.zig");
pub const task_state_model = @import("task_state_model.zig");
pub const timer_heap = @import("timer_heap.zig");
pub const placement = @import("placement.zig");
pub const cpu_class = @import("cpu_class.zig");
pub const stats = @import("stats.zig");
pub const futex_table_model = @import("futex_table_model.zig");
pub const group_model = @import("group_model.zig");
pub const wake_core_model = @import("wake_core_model.zig");
pub const slot_pool_model = @import("slot_pool_model.zig");
pub const fanout_slack_model = @import("fanout_slack_model.zig");

// ---- Linux only ----
pub const fiber = if (is_linux) @import("fiber.zig") else struct {};
pub const lane = if (is_linux) @import("lane.zig") else struct {};
pub const futex_table = if (is_linux) @import("futex_table.zig") else struct {};
pub const group = if (is_linux) @import("group.zig") else struct {};
pub const blocking = if (is_linux) @import("blocking.zig") else struct {};
pub const fdwatch = if (is_linux) @import("fdwatch.zig") else struct {};
pub const timer_thread = if (is_linux) @import("timer_thread.zig") else struct {};
pub const gfs_io = if (is_linux) @import("gfs_io.zig") else struct {};

pub const TaskState = task_state.TaskState;
pub const LaneClass = stats.LaneClass;
pub const GfsIo = if (is_linux) gfs_io.GfsIo else struct {};
pub const Lane = if (is_linux) lane.Lane else struct {};

test {
    _ = task_state;
    _ = task_state_model;
    _ = timer_heap;
    _ = placement;
    _ = cpu_class;
    _ = stats;
    _ = futex_table_model;
    _ = group_model;
    _ = wake_core_model;
    _ = slot_pool_model;
    _ = fanout_slack_model;
    if (is_linux) {
        _ = fiber;
        _ = lane;
        _ = futex_table;
        _ = group;
        _ = blocking;
        _ = fdwatch;
        _ = timer_thread;
        _ = gfs_io;
    }
}
