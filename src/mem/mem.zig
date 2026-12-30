//! Memory budget authority (R5), lazy demand-paged tables, sizing derivations,
//! and the unified sharded LRU cache core (charter §7.3, §10.2).

pub const lazy = @import("lazy.zig");
pub const budget = @import("budget.zig");
pub const cache = @import("cache.zig");
pub const sizing = @import("sizing.zig");

pub const MemBudget = budget.MemBudget;
pub const Level = budget.Level;
pub const Cache = cache.Cache;

test {
    _ = lazy;
    _ = budget;
    _ = cache;
    _ = sizing;
}
