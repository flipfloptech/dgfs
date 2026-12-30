//! ONE test kit for environment skips (charter §11): every skip is classified,
//! logged, and fails in `-Drelease-gate=true` mode (`GFS_TEST_RELEASE_GATE=1`).

const std = @import("std");
const builtin = @import("builtin");
const knobs = @import("knobs.zig");

comptime {
    std.debug.assert(builtin.is_test);
}

pub const Class = enum {
    no_linux,
    no_root,
    no_cap,
    no_device,
    no_kernel_feature,
    no_concurrency,
    no_service,
    debug_only,
    needs_reference_hardware,
    other_step,

    pub fn exemptFromReleaseGate(self: Class) bool {
        return self == .needs_reference_hardware or self == .other_step;
    }
};

pub const Error = error{ SkipZigTest, SkipRefusedByReleaseGate };

const release_gate_knob = "GFS_TEST_RELEASE_GATE";

pub fn skip(src: std.builtin.SourceLocation, class: Class, detail: []const u8) Error {
    const release_gate = switch (knobs.parseBool(release_gate_knob, std.testing.environ.getPosix(release_gate_knob))) {
        .value => |v| v,
        .absent, .invalid => false,
    };
    const verdict: Error = if (release_gate and !class.exemptFromReleaseGate()) error.SkipRefusedByReleaseGate else error.SkipZigTest;
    std.debug.print("skip[{t}] {s}:{d}: {s}{s}\n", .{
        class,
        src.file,
        src.line,
        detail,
        if (verdict == error.SkipRefusedByReleaseGate) " — REFUSED by release-gate" else "",
    });
    return verdict;
}

test "release gate knob is registered and exempt classes match contract" {
    try std.testing.expectEqual(knobs.Class.harness, knobs.lookup(release_gate_knob).?.class);
    try std.testing.expect(Class.needs_reference_hardware.exemptFromReleaseGate());
    try std.testing.expect(Class.other_step.exemptFromReleaseGate());
    try std.testing.expect(!Class.no_linux.exemptFromReleaseGate());
}
