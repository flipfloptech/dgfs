//! ONE typed error set and ONE bidirectional errno table for dgfs
//! (charter §1.8: explicit error classes mapped in one table).
//!
//! Four classes:
//!   - `Retryable` (EAGAIN / EINTR / transient TiKV, token, lock, or backend backpressure)
//!   - `Conflict`  (TiKV write/lock conflict, external dual-write version mismatch, deadlock)
//!   - `Terminal`  (POSIX errnos, I/O, ENOSPC, EDQUOT, ESTALE, EACCES, EPERM)
//!   - `Refusal`   (caller/config/schema/security/fencing refusals — never retried)

const std = @import("std");
const linux = std.os.linux;
const log = @import("log.zig");

pub const Retryable = error{
    QueueFull,
    LaneQueueFull,
    Interrupted,
    WouldBlock,
    Deferred,
    SlotMoved,
    StaleHolderView,
    HolderUnreachable,
    TokenChannelStale,
    RegionEpochMismatch,
    NotLeader,
    ServerIsBusy,
    KeyIsLocked,
    BackendTemporarilyUnavailable,
};

pub const Conflict = error{
    WriteConflict,
    LockDeadlock,
    ExternalVersionConflict,
    MaterializationSuperseded,
};

pub const Terminal = error{
    InputOutput,
    NoSpaceLeft,
    QuotaExceeded,
    FileNotFound,
    AccessDenied,
    PermissionDenied,
    BadFileDescriptor,
    IsDir,
    NotDir,
    PathAlreadyExists,
    TooManyOpenFiles,
    NameTooLong,
    FileTooBig,
    ReadOnlyFileSystem,
    NotSupported,
    NotImplemented,
    NotATty,
    Canceled,
    OutOfMemory,
    InvalidArgument,
    DirectoryNotEmpty,
    TooManyLinks,
    CrossDeviceLink,
    TooManySymlinks,
    BufferTooSmall,
    NoAttribute,
    NoSuchDeviceOrAddress,
    StaleHandle,
    ShortWrite,
    ShortRead,
    RingFailed,
    WorkerClosed,
    ConnectionLost,
    ConnectionRefused,
    HostUnreachable,
    AddressNotAvailable,
    Unexpected,
};

pub const Refusal = error{
    UnalignedDirectWrite,
    Busy,
    Fenced,
    DismountRefused,
    UnsupportedFormat,
    MalformedKey,
    ValueTooLarge,
    Rejected,
    WireSchemaRefused,
    WireMalformed,
    AuthRequired,
    TlsRequired,
    Corrupt,
};

pub const Error = Retryable || Conflict || Terminal || Refusal;

pub const Class = enum { retryable, conflict, terminal, refusal };

pub fn classOf(err: Error) Class {
    return switch (err) {
        error.QueueFull,
        error.LaneQueueFull,
        error.Interrupted,
        error.WouldBlock,
        error.Deferred,
        error.SlotMoved,
        error.StaleHolderView,
        error.HolderUnreachable,
        error.TokenChannelStale,
        error.RegionEpochMismatch,
        error.NotLeader,
        error.ServerIsBusy,
        error.KeyIsLocked,
        error.BackendTemporarilyUnavailable,
        => .retryable,
        error.WriteConflict,
        error.LockDeadlock,
        error.ExternalVersionConflict,
        error.MaterializationSuperseded,
        => .conflict,
        error.UnalignedDirectWrite,
        error.Busy,
        error.Fenced,
        error.DismountRefused,
        error.UnsupportedFormat,
        error.MalformedKey,
        error.ValueTooLarge,
        error.Rejected,
        error.WireSchemaRefused,
        error.WireMalformed,
        error.AuthRequired,
        error.TlsRequired,
        error.Corrupt,
        => .refusal,
        else => .terminal,
    };
}

const Row = struct { e: linux.E, err: Error };

const table = [_]Row{
    .{ .e = .IO, .err = error.InputOutput },
    .{ .e = .NOSPC, .err = error.NoSpaceLeft },
    .{ .e = .DQUOT, .err = error.QuotaExceeded },
    .{ .e = .NOENT, .err = error.FileNotFound },
    .{ .e = .ACCES, .err = error.AccessDenied },
    .{ .e = .PERM, .err = error.AccessDenied },
    .{ .e = .BADF, .err = error.BadFileDescriptor },
    .{ .e = .ISDIR, .err = error.IsDir },
    .{ .e = .NOTDIR, .err = error.NotDir },
    .{ .e = .EXIST, .err = error.PathAlreadyExists },
    .{ .e = .MFILE, .err = error.TooManyOpenFiles },
    .{ .e = .NFILE, .err = error.TooManyOpenFiles },
    .{ .e = .NAMETOOLONG, .err = error.NameTooLong },
    .{ .e = .FBIG, .err = error.FileTooBig },
    .{ .e = .ROFS, .err = error.ReadOnlyFileSystem },
    .{ .e = .OPNOTSUPP, .err = error.NotSupported },
    .{ .e = .NOSYS, .err = error.NotImplemented },
    .{ .e = .NOTTY, .err = error.NotATty },
    .{ .e = .CANCELED, .err = error.Canceled },
    .{ .e = .NOMEM, .err = error.OutOfMemory },
    .{ .e = .INVAL, .err = error.InvalidArgument },
    .{ .e = .INTR, .err = error.Interrupted },
    .{ .e = .AGAIN, .err = error.WouldBlock },
    .{ .e = .BUSY, .err = error.Busy },
    .{ .e = .DEADLK, .err = error.LockDeadlock },
    .{ .e = .@"2BIG", .err = error.ValueTooLarge },
    .{ .e = .NOTEMPTY, .err = error.DirectoryNotEmpty },
    .{ .e = .MLINK, .err = error.TooManyLinks },
    .{ .e = .XDEV, .err = error.CrossDeviceLink },
    .{ .e = .LOOP, .err = error.TooManySymlinks },
    .{ .e = .RANGE, .err = error.BufferTooSmall },
    .{ .e = .NODATA, .err = error.NoAttribute },
    .{ .e = .NXIO, .err = error.NoSuchDeviceOrAddress },
    .{ .e = .STALE, .err = error.StaleHandle },
    .{ .e = .ADDRNOTAVAIL, .err = error.AddressNotAvailable },
    .{ .e = .CONNREFUSED, .err = error.ConnectionRefused },
    .{ .e = .HOSTUNREACH, .err = error.HostUnreachable },
    .{ .e = .PERM, .err = error.PermissionDenied },
};

pub fn fromErrno(e: linux.E) Error {
    for (table) |row| if (row.e == e) return row.err;
    log.warn("errno {d} ({t}) outside error table — mapped to Unexpected (EIO)", .{ @backingInt(e), e });
    return error.Unexpected;
}

pub fn fromCqeRes(res: i32) Error {
    return fromErrno(@fromBackingInt(@as(u16, @intCast(-res))));
}

pub fn toErrno(err: Error) linux.E {
    for (table) |row| if (row.err == err) return row.e;
    return switch (err) {
        error.QueueFull,
        error.LaneQueueFull,
        error.Deferred,
        error.SlotMoved,
        error.StaleHolderView,
        error.HolderUnreachable,
        error.TokenChannelStale,
        error.RegionEpochMismatch,
        error.NotLeader,
        error.ServerIsBusy,
        error.KeyIsLocked,
        error.BackendTemporarilyUnavailable,
        error.WriteConflict,
        error.MaterializationSuperseded,
        => .AGAIN,
        error.ExternalVersionConflict => .STALE,
        error.DismountRefused => .ROFS,
        error.AuthRequired, error.TlsRequired => .ACCES,
        error.UnalignedDirectWrite,
        error.UnsupportedFormat,
        error.MalformedKey,
        error.Rejected,
        error.WireSchemaRefused,
        error.WireMalformed,
        => .INVAL,
        error.Fenced,
        error.Corrupt,
        error.ShortWrite,
        error.ShortRead,
        error.RingFailed,
        error.WorkerClosed,
        error.ConnectionLost,
        error.Unexpected,
        => .IO,
        else => unreachable,
    };
}

const testing = std.testing;

test "toErrno and classOf are total over every Error member" {
    inline for (@typeInfo(Error).error_set.error_names.?) |name| {
        const err: Error = @field(Error, name);
        _ = toErrno(err);
        _ = classOf(err);
    }
}

test "POSIX and dgfs errno mappings" {
    try testing.expectEqual(linux.E.AGAIN, toErrno(error.QueueFull));
    try testing.expectEqual(linux.E.AGAIN, toErrno(error.RegionEpochMismatch));
    try testing.expectEqual(linux.E.DEADLK, toErrno(error.LockDeadlock));
    try testing.expectEqual(linux.E.STALE, toErrno(error.ExternalVersionConflict));
    try testing.expectEqual(linux.E.PERM, toErrno(error.PermissionDenied));
    try testing.expectEqual(linux.E.ACCES, toErrno(error.AuthRequired));
    try testing.expectEqual(linux.E.ROFS, toErrno(error.DismountRefused));
    try testing.expectEqual(linux.E.IO, toErrno(error.Fenced));
    try testing.expectEqual(error.InputOutput, fromCqeRes(-@as(i32, @backingInt(linux.E.IO))));
}
