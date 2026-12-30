//! Core foundation primitives (charter §1, §9, §11).

pub const sqzhash = @import("sqzhash.zig");
pub const checksum = @import("checksum.zig");
pub const clock = @import("clock.zig");
pub const counters = @import("counters.zig");
pub const derive = @import("derive.zig");
pub const errors = @import("errors.zig");
pub const harden = @import("harden.zig");
pub const knobs = @import("knobs.zig");
pub const log = @import("log.zig");
pub const rbac = @import("rbac.zig");
pub const thread_name = @import("thread_name.zig");
pub const fuzzkit = if (@import("builtin").is_test) @import("fuzzkit.zig") else struct {};
pub const testkit = if (@import("builtin").is_test) @import("testkit.zig") else struct {};

test {
    _ = sqzhash;
    _ = checksum;
    _ = clock;
    _ = counters;
    _ = derive;
    _ = errors;
    _ = harden;
    _ = knobs;
    _ = log;
    _ = rbac;
    _ = thread_name;
    _ = fuzzkit;
    _ = testkit;
}
