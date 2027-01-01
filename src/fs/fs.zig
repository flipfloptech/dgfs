//! Global POSIX Filesystem, Quotas, Fsck & RBAC Control Plane (`src/fs/`).

pub const acl = @import("acl.zig");
pub const control = @import("control.zig");
pub const posix = @import("posix.zig");
pub const quota = @import("quota.zig");
pub const fsck = @import("fsck.zig");
pub const cow_model = @import("cow_model.zig");

pub const ControlPlane = control.ControlPlane;
pub const PosixFs = posix.PosixFs;
pub const QuotaManager = quota.QuotaManager;
pub const Fsck = fsck.Fsck;

test {
    _ = acl;
    _ = control;
    _ = posix;
    _ = quota;
    _ = fsck;
    _ = cow_model;
}
