//! dgfs root library module.

pub const core = @import("core/core.zig");
pub const model = struct {
    pub const explorer = @import("model/explorer.zig");
};
pub const sync = @import("sync/sync.zig");
pub const io = @import("io/io.zig");
pub const exec = @import("exec/exec.zig");
pub const mem = @import("mem/mem.zig");
pub const meta = @import("meta/meta.zig");
pub const wire = @import("wire/wire.zig");
pub const coherence = @import("coherence/coherence.zig");
pub const backend = @import("backend/backend.zig");
pub const data = @import("data/data.zig");
pub const fs = @import("fs/fs.zig");
pub const fuse = @import("fuse/fuse.zig");
pub const webui = @import("webui/webui.zig");
pub const sdk = @import("sdk/c_api.zig");

test {
    _ = core;
    _ = model.explorer;
    _ = sync;
    _ = io;
    _ = exec;
    _ = mem;
    _ = meta;
    _ = wire;
    _ = coherence;
    _ = backend;
    _ = data;
    _ = fs;
    _ = fuse;
    _ = webui;
    _ = sdk;
}
