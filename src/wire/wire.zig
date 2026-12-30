//! Authenticated encrypted peer-to-peer cluster wire (`src/wire/`).

pub const cluster = @import("cluster.zig");
pub const PeerConn = cluster.PeerConn;
pub const Verb = cluster.Verb;

test {
    _ = cluster;
}
