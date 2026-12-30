//! SeqCst wake coalescer paired with eventfd ring parks (`io/ring_park.zig`):
//! N producer pushes between two lane passes pay ONE eventfd write, while
//! guaranteeing no push is ever missed when producer arms after pushing and
//! consumer disarms before scanning.

const std = @import("std");

pub const WakeCoalescer = struct {
    armed: std.atomic.Value(bool) = .init(false),

    /// True iff this caller flipped `false -> true` and must write the eventfd.
    pub fn arm(self: *WakeCoalescer) bool {
        // seq_cst pairs with consumer's seq_cst disarm before scanning queue.
        return !self.armed.swap(true, .seq_cst);
    }

    pub fn disarm(self: *WakeCoalescer) void {
        _ = self.armed.swap(false, .seq_cst);
    }
};

test "WakeCoalescer collapses duplicate arms until disarmed" {
    var wc: WakeCoalescer = .{};
    try std.testing.expect(wc.arm());
    try std.testing.expect(!wc.arm());
    try std.testing.expect(!wc.arm());
    wc.disarm();
    try std.testing.expect(wc.arm());
}
