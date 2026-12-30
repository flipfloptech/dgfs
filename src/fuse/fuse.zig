//! Linux >= 7.4 FUSE-over-io_uring frontend (`src/fuse/`).

const builtin = @import("builtin");

pub const abi = @import("abi.zig");
pub const slot_model = @import("slot_model.zig");
pub const session = if (builtin.os.tag == .linux) @import("session.zig") else struct {};

pub const FuseSession = if (builtin.os.tag == .linux) session.FuseSession else struct {};

test {
    _ = abi;
    _ = slot_model;
    if (builtin.os.tag == .linux) {
        _ = session;
    }
}
