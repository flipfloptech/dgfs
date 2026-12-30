//! Multi-node coherence plane (`src/coherence/`): TiKV member/slot leases,
//! GPFS-strict tokens (`MS`/`MX`/`DR`/`DW`), distributed `fcntl`/`flock` locks,
//! and encrypted peer-to-peer routing (`peer.zig`).

pub const lease = @import("lease.zig");
pub const tokens = @import("tokens.zig");
pub const locks = @import("locks.zig");
pub const peer = @import("peer.zig");

pub const LeaseManager = lease.LeaseManager;
pub const TokenAuthority = tokens.TokenAuthority;
pub const LocalTokenCache = tokens.LocalTokenCache;
pub const LockManager = locks.LockManager;
pub const CoherenceNode = peer.CoherenceNode;

test {
    _ = lease;
    _ = tokens;
    _ = locks;
    _ = peer;
}
