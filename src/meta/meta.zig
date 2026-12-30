//! Metadata plane (`src/meta/`): 1PC Slot Forest keyspace, pluggable `MetaStore`,
//! in-process `MemKvStore` simulator, and pure-Zig native `TiKvStore` client.

pub const keyspace = @import("keyspace.zig");
pub const store = @import("store.zig");
pub const mem_kv = @import("mem_kv.zig");
pub const tikv = @import("tikv/tikv.zig");

pub const MetaStore = store.MetaStore;
pub const Tx = store.Tx;
pub const MemKvStore = mem_kv.MemKvStore;
pub const TiKvStore = tikv.TiKvStore;

test {
    _ = keyspace;
    _ = store;
    _ = mem_kv;
    _ = tikv;
}
