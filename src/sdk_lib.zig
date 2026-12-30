//! Shared-library entrypoint for `libdgfs.so` (`zig build sdk`).
//!
//! Lives at `src/` root so `src/sdk/c_api.zig` can import peer packages under
//! `src/` cleanly while referencing every exported `dgfs_*` C ABI symbol.

const c_api = @import("sdk/c_api.zig");

comptime {
    _ = &c_api.dgfs_version;
    _ = &c_api.dgfs_connect;
    _ = &c_api.dgfs_close;
    _ = &c_api.dgfs_stat;
    _ = &c_api.dgfs_pread;
    _ = &c_api.dgfs_pwrite;
    _ = &c_api.dgfs_clone;
    _ = &c_api.dgfs_fiemap;
}
