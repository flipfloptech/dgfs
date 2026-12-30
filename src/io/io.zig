//! Linux io_uring primitives (charter §1.2, §8).

const builtin = @import("builtin");

pub const ring_park = if (builtin.os.tag == .linux) @import("ring_park.zig") else struct {};
pub const uring128 = if (builtin.os.tag == .linux) @import("uring128.zig") else struct {};
pub const ParkedRing = if (builtin.os.tag == .linux) ring_park.ParkedRing else struct {};

test {
    if (builtin.os.tag == .linux) {
        _ = ring_park;
        _ = uring128;
    }
}
