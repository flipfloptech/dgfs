//! Process Security Hardening (`src/core/harden.zig`; charter §9, Philosophy #4).
//!
//! Invoked at `dgfs mount` daemon startup to ensure secret cryptographic
//! material (Ed25519 identity keys, TLS private keys, Web UI session tokens,
//! S3 signing keys) can never be leaked via accidental core dumps or non-root
//! `ptrace` attachment:
//!   - `prctl(PR_SET_DUMPABLE, 0)` disables core dumps and non-privileged `ptrace`.
//!   - `prlimit64(0, RLIMIT_CORE, {0, 0})` hard-caps core file size to 0 bytes.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

pub const HardenReport = struct {
    dumpable_disabled: bool = false,
    rlimit_core_zeroed: bool = false,
};

const PR_GET_DUMPABLE: usize = 3;
const PR_SET_DUMPABLE: usize = 4;
const PR_SET_IO_FLUSHER: usize = 57;
const PR_GET_IO_FLUSHER: usize = 58;

/// Harden the running daemon process against core-dump and ptrace key leaks.
/// Non-fatal in unit tests / restricted containers; returns exact status flags.
pub fn hardenDaemonProcess() HardenReport {
    var rep: HardenReport = .{};
    if (builtin.os.tag != .linux) return rep;

    const pr_rc = linux.syscall5(.prctl, PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (linux.errno(pr_rc) == .SUCCESS) {
        rep.dumpable_disabled = true;
    }

    const rlim: linux.rlimit = .{ .cur = 0, .max = 0 };
    const rl_rc = linux.prlimit(0, linux.rlimit_resource.CORE, &rlim, null);
    if (linux.errno(rl_rc) == .SUCCESS) {
        rep.rlimit_core_zeroed = true;
    }
    return rep;
}

/// Query current `PR_GET_DUMPABLE` flag (0 = hardened, 1 = dumpable).
pub fn getDumpable() ?usize {
    if (builtin.os.tag != .linux) return null;
    const rc = linux.syscall5(.prctl, PR_GET_DUMPABLE, 0, 0, 0, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return rc;
}

/// Disable TCP Nagle's algorithm (`TCP_NODELAY = 1`) on RPC/protocol sockets so
/// small request/response frames never stall 40 ms on Linux Delayed ACK!
pub fn setTcpNoDelay(fd: linux.fd_t) void {
    if (builtin.os.tag != .linux) return;
    var one: i32 = 1;
    _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(i32));
}

/// Mark the calling FUSE / I/O worker thread as `PR_SET_IO_FLUSHER` (`PF_MEMALLOC_NOIO |
/// PF_LOCAL_THROTTLE`, Linux >= 5.6) so buffered backing writes NEVER deadlock inside
/// `balance_dirty_pages()` or direct memory reclaim waiting on our own FUSE writeback!
/// Returns `true` if enabled (requires `CAP_SYS_RESOURCE`, gracefully no-ops on `EPERM`).
pub fn setIoFlusher() bool {
    if (builtin.os.tag != .linux) return false;
    const rc = linux.syscall5(.prctl, PR_SET_IO_FLUSHER, 1, 0, 0, 0);
    return linux.errno(rc) == .SUCCESS;
}

pub fn getIoFlusher() ?usize {
    if (builtin.os.tag != .linux) return null;
    const rc = linux.syscall5(.prctl, PR_GET_IO_FLUSHER, 0, 0, 0, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return rc;
}

const testing = std.testing;

test "harden: PR_SET_DUMPABLE=0 disables dumpable cleanly (and restores for test runner)" {
    if (builtin.os.tag != .linux) return;
    const prev = getDumpable() orelse 1;
    defer _ = linux.syscall5(.prctl, PR_SET_DUMPABLE, prev, 0, 0, 0);

    const rc = linux.syscall5(.prctl, PR_SET_DUMPABLE, 0, 0, 0, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    try testing.expectEqual(@as(?usize, 0), getDumpable());
}

test "harden mkdir09 regression: PR_SET_IO_FLUSHER toggles cleanly under CAP_SYS_RESOURCE or degrades safely on EPERM" {
    if (builtin.os.tag != .linux) return;
    const prev = getIoFlusher() orelse return;
    defer _ = linux.syscall5(.prctl, PR_SET_IO_FLUSHER, prev, 0, 0, 0);
    if (setIoFlusher()) {
        try testing.expectEqual(@as(?usize, 1), getIoFlusher());
    }
}
