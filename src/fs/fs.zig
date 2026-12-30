//! Global POSIX Filesystem & RBAC Control Plane (`src/fs/`).

pub const control = @import("control.zig");
pub const posix = @import("posix.zig");

pub const ControlPlane = control.ControlPlane;
pub const PosixFs = posix.PosixFs;

test {
    _ = control;
    _ = posix;
}
