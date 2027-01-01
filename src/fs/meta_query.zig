//! Boolean Metadata Query Parser, AST, Glob Matcher & Set-Algebra Evaluator
//! (`src/fs/meta_query.zig`).
//!
//! Supports full boolean expressions over unlimited `key:value` metadata attributes:
//!   - Grouping: `( ... )` (bounded nesting depth, never stack-overflows)
//!   - Negation: `NOT expr`, `!expr` (highest precedence after parens)
//!   - Conjunction: `a AND b`, `a && b`, or implicit whitespace `a b`
//!   - Disjunction: `a OR b`, `a || b` (lowest precedence)
//!   - Predicates:
//!       * `key:value`, `key=value`, `key==value` (exact match, or wildcard glob `*`/`?`)
//!       * `key!=value`, `key!:value` (desugars to `NOT (key:value)`)
//!       * `key>val`, `key>=val`, `key<val`, `key<=val` (numeric i64/f64, else lexicographic)
//!       * `key` (attribute existence check)
//!   - Quoted keys & values (`"..."` and `'...'` with `\\`, `\"`, `\'`, `\*`, `\?` escapes)
//!   - Total parser with explicit allocator and `fuzzkit.fuzz` target.

const std = @import("std");
const Allocator = std.mem.Allocator;
const fuzzkit = @import("../core/fuzzkit.zig");
const keyspace = @import("../meta/keyspace.zig");

pub const MAX_NESTING_DEPTH: usize = 64;
pub const MAX_QUERY_LEN: usize = 16 * 1024;

pub const ParseError = error{
    EmptyQuery,
    QueryTooLong,
    MaxDepthExceeded,
    UnterminatedQuote,
    UnexpectedToken,
    ExpectedClosingParen,
    ExpectedKey,
    ExpectedValue,
    KeyTooLong,
    OutOfMemory,
};

pub const PredOp = enum {
    exists,
    eq,
    glob,
    gt,
    ge,
    lt,
    le,
};

pub const Predicate = struct {
    key: []u8,
    op: PredOp,
    /// Empty when `op == .exists`. For `.glob`, escaped literals use `\`.
    value: []u8,

    pub fn deinit(self: Predicate, gpa: Allocator) void {
        gpa.free(self.key);
        gpa.free(self.value);
    }
};

pub const Expr = union(enum) {
    pred: Predicate,
    not_op: *Expr,
    and_op: Binary,
    or_op: Binary,

    pub const Binary = struct {
        lhs: *Expr,
        rhs: *Expr,
    };

    pub fn deinit(self: *Expr, gpa: Allocator) void {
        switch (self.*) {
            .pred => |p| p.deinit(gpa),
            .not_op => |c| c.deinit(gpa),
            .and_op => |b| {
                b.lhs.deinit(gpa);
                b.rhs.deinit(gpa);
            },
            .or_op => |b| {
                b.lhs.deinit(gpa);
                b.rhs.deinit(gpa);
            },
        }
        gpa.destroy(self);
    }
};

pub const Query = struct {
    root: *Expr,

    pub fn deinit(self: Query, gpa: Allocator) void {
        self.root.deinit(gpa);
    }
};

/// Parse a boolean metadata query string into an owned AST.
pub fn parse(gpa: Allocator, input: []const u8) ParseError!Query {
    if (input.len > MAX_QUERY_LEN) return error.QueryTooLong;
    var p: Parser = .{ .gpa = gpa, .src = input, .pos = 0, .depth = 0 };
    p.skipWs();
    if (p.eof()) return error.EmptyQuery;
    const root = try p.parseOr();
    errdefer root.deinit(gpa);
    p.skipWs();
    if (!p.eof()) return error.UnexpectedToken;
    return .{ .root = root };
}

/// Evaluate a parsed predicate against a single optional attribute value.
pub fn evalPredicate(pred: Predicate, actual: ?[]const u8) bool {
    const val = actual orelse return false;
    return switch (pred.op) {
        .exists => true,
        .eq => std.mem.eql(u8, val, pred.value),
        .glob => globMatch(pred.value, val),
        .gt => compareValues(val, pred.value) == .gt,
        .ge => compareValues(val, pred.value) != .lt,
        .lt => compareValues(val, pred.value) == .lt,
        .le => compareValues(val, pred.value) != .gt,
    };
}

/// Evaluate a parsed query directly against an in-memory map of `key -> value`.
pub fn evalOnMap(expr: *const Expr, attrs: *const std.StringHashMapUnmanaged([]const u8)) bool {
    return switch (expr.*) {
        .pred => |p| evalPredicate(p, attrs.get(p.key)),
        .not_op => |c| !evalOnMap(c, attrs),
        .and_op => |b| evalOnMap(b.lhs, attrs) and evalOnMap(b.rhs, attrs),
        .or_op => |b| evalOnMap(b.lhs, attrs) or evalOnMap(b.rhs, attrs),
    };
}

/// Compare two metadata values: exact `i64` if both parse as base-10 integers,
/// else finite `f64` if both parse as floats, else lexicographic byte order.
pub fn compareValues(a: []const u8, b: []const u8) std.math.Order {
    const ta = std.mem.trim(u8, a, " \t");
    const tb = std.mem.trim(u8, b, " \t");
    if (ta.len > 0 and tb.len > 0) {
        if (std.fmt.parseInt(i64, ta, 10)) |ia| {
            if (std.fmt.parseInt(i64, tb, 10)) |ib| {
                return std.math.order(ia, ib);
            } else |_| {}
        } else |_| {}
        if (std.fmt.parseFloat(f64, ta)) |fa| {
            if (std.fmt.parseFloat(f64, tb)) |fb| {
                if (std.math.isFinite(fa) and std.math.isFinite(fb)) {
                    return std.math.order(fa, fb);
                }
            } else |_| {}
        } else |_| {}
    }
    return std.mem.order(u8, a, b);
}

/// Iterative linear-space wildcard glob matcher supporting `*`, `?`, and `\` escapes.
/// Immune to catastrophic backtracking on adversarial patterns.
pub fn globMatch(pattern: []const u8, text: []const u8) bool {
    var pi: usize = 0;
    var ti: usize = 0;
    var star_pi: ?usize = null;
    var star_ti: usize = 0;

    while (ti < text.len) {
        if (pi < pattern.len and pattern[pi] == '\\' and pi + 1 < pattern.len) {
            if (pattern[pi + 1] == text[ti]) {
                pi += 2;
                ti += 1;
                continue;
            }
        } else if (pi < pattern.len and (pattern[pi] == '?' or pattern[pi] == text[ti])) {
            pi += 1;
            ti += 1;
            continue;
        } else if (pi < pattern.len and pattern[pi] == '*') {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
            continue;
        }

        if (star_pi) |sp| {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while (pi < pattern.len and pattern[pi] == '*') : (pi += 1) {}
    return pi == pattern.len;
}

/// Symbolic candidate set over inode IDs supporting exact De Morgan algebra so
/// `A AND NOT B`, `NOT A AND B`, `NOT (A OR B)`, etc. avoid universe scans
/// whenever possible.
pub const CandidateSet = struct {
    /// When `false`: represents `inos`. When `true`: represents `Universe \ inos`.
    inverted: bool = false,
    inos: std.AutoHashMapUnmanaged(u64, void) = .empty,

    pub fn deinit(self: *CandidateSet, gpa: Allocator) void {
        self.inos.deinit(gpa);
    }

    pub fn negate(self: *CandidateSet) void {
        self.inverted = !self.inverted;
    }

    /// Combine `lhs AND rhs`, consuming both operands and returning the result.
    pub fn combineAnd(gpa: Allocator, lhs: *CandidateSet, rhs: *CandidateSet) Allocator.Error!CandidateSet {
        if (!lhs.inverted and !rhs.inverted) {
            // A ∩ B
            const out = try intersect(gpa, &lhs.inos, &rhs.inos);
            lhs.deinit(gpa);
            rhs.deinit(gpa);
            return .{ .inverted = false, .inos = out };
        }
        if (!lhs.inverted and rhs.inverted) {
            // A ∩ (U \ B) = A \ B
            subtractInPlace(&lhs.inos, &rhs.inos);
            rhs.deinit(gpa);
            const res = lhs.*;
            lhs.* = .{};
            return res;
        }
        if (lhs.inverted and !rhs.inverted) {
            // (U \ A) ∩ B = B \ A
            subtractInPlace(&rhs.inos, &lhs.inos);
            lhs.deinit(gpa);
            const res = rhs.*;
            rhs.* = .{};
            return res;
        }
        // (U \ A) ∩ (U \ B) = U \ (A ∪ B)
        try unionInPlace(gpa, &lhs.inos, &rhs.inos);
        rhs.deinit(gpa);
        const res = lhs.*;
        lhs.* = .{};
        return res;
    }

    /// Combine `lhs OR rhs`, consuming both operands and returning the result.
    pub fn combineOr(gpa: Allocator, lhs: *CandidateSet, rhs: *CandidateSet) Allocator.Error!CandidateSet {
        if (!lhs.inverted and !rhs.inverted) {
            // A ∪ B
            try unionInPlace(gpa, &lhs.inos, &rhs.inos);
            rhs.deinit(gpa);
            const res = lhs.*;
            lhs.* = .{};
            return res;
        }
        if (!lhs.inverted and rhs.inverted) {
            // A ∪ (U \ B) = U \ (B \ A)
            subtractInPlace(&rhs.inos, &lhs.inos);
            lhs.deinit(gpa);
            const res = rhs.*;
            rhs.* = .{};
            return res;
        }
        if (lhs.inverted and !rhs.inverted) {
            // (U \ A) ∪ B = U \ (A \ B)
            subtractInPlace(&lhs.inos, &rhs.inos);
            rhs.deinit(gpa);
            const res = lhs.*;
            lhs.* = .{};
            return res;
        }
        // (U \ A) ∪ (U \ B) = U \ (A ∩ B)
        const out = try intersect(gpa, &lhs.inos, &rhs.inos);
        lhs.deinit(gpa);
        rhs.deinit(gpa);
        return .{ .inverted = true, .inos = out };
    }

    fn intersect(gpa: Allocator, a: *const std.AutoHashMapUnmanaged(u64, void), b: *const std.AutoHashMapUnmanaged(u64, void)) Allocator.Error!std.AutoHashMapUnmanaged(u64, void) {
        const small = if (a.count() <= b.count()) a else b;
        const large = if (a.count() <= b.count()) b else a;
        var out: std.AutoHashMapUnmanaged(u64, void) = .empty;
        errdefer out.deinit(gpa);
        var it = small.keyIterator();
        while (it.next()) |k| {
            if (large.contains(k.*)) try out.put(gpa, k.*, {});
        }
        return out;
    }

    fn subtractInPlace(dst: *std.AutoHashMapUnmanaged(u64, void), sub: *const std.AutoHashMapUnmanaged(u64, void)) void {
        if (sub.count() == 0 or dst.count() == 0) return;
        var it = sub.keyIterator();
        while (it.next()) |k| {
            _ = dst.remove(k.*);
        }
    }

    fn unionInPlace(gpa: Allocator, dst: *std.AutoHashMapUnmanaged(u64, void), src: *const std.AutoHashMapUnmanaged(u64, void)) Allocator.Error!void {
        var it = src.keyIterator();
        while (it.next()) |k| {
            try dst.put(gpa, k.*, {});
        }
    }
};

// ---------------------------------------------------------------------------
// Recursive-descent parser
// ---------------------------------------------------------------------------

const Parser = struct {
    gpa: Allocator,
    src: []const u8,
    pos: usize,
    depth: usize,

    fn eof(self: *const Parser) bool {
        return self.pos >= self.src.len;
    }

    fn peek(self: *const Parser) ?u8 {
        if (self.pos >= self.src.len) return null;
        return self.src[self.pos];
    }

    fn skipWs(self: *Parser) void {
        while (self.pos < self.src.len and isWs(self.src[self.pos])) : (self.pos += 1) {}
    }

    fn isWs(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\n' or c == '\r';
    }

    fn isBoundaryAfterKeyword(self: *const Parser, end_pos: usize) bool {
        if (end_pos >= self.src.len) return true;
        const c = self.src[end_pos];
        return isWs(c) or c == '(' or c == ')' or c == '!' or c == '"' or c == '\'';
    }

    fn matchKeyword(self: *Parser, kw: []const u8) bool {
        if (self.pos + kw.len > self.src.len) return false;
        if (!std.ascii.eqlIgnoreCase(self.src[self.pos..][0..kw.len], kw)) return false;
        if (!self.isBoundaryAfterKeyword(self.pos + kw.len)) return false;
        // If immediately followed by an operator like `not:true` or `or=1`, it is a key name, not a keyword!
        if (self.pos + kw.len < self.src.len) {
            const nxt = self.src[self.pos + kw.len];
            if (nxt == ':' or nxt == '=' or nxt == '<' or nxt == '>') return false;
        }
        self.pos += kw.len;
        return true;
    }

    fn matchStr(self: *Parser, s: []const u8) bool {
        if (self.pos + s.len > self.src.len) return false;
        if (!std.mem.eql(u8, self.src[self.pos..][0..s.len], s)) return false;
        self.pos += s.len;
        return true;
    }

    fn peekIsOr(self: *Parser) bool {
        const saved = self.pos;
        defer self.pos = saved;
        self.skipWs();
        if (self.matchStr("||")) return true;
        if (self.matchKeyword("OR")) return true;
        return false;
    }

    fn canStartPrimary(self: *Parser) bool {
        const saved = self.pos;
        defer self.pos = saved;
        self.skipWs();
        if (self.eof()) return false;
        const c = self.peek().?;
        if (c == ')') return false;
        if (self.matchStr("||") or self.matchStr("&&")) return false;
        if (self.matchKeyword("OR") or self.matchKeyword("AND")) return false;
        return true;
    }

    fn enterDepth(self: *Parser) ParseError!void {
        if (self.depth >= MAX_NESTING_DEPTH) return error.MaxDepthExceeded;
        self.depth += 1;
    }

    fn parseOr(self: *Parser) ParseError!*Expr {
        var left = try self.parseAnd();
        errdefer left.deinit(self.gpa);

        while (true) {
            self.skipWs();
            if (self.matchStr("||") or self.matchKeyword("OR")) {
                const right = try self.parseAnd();
                errdefer right.deinit(self.gpa);
                const node = try self.gpa.create(Expr);
                node.* = .{ .or_op = .{ .lhs = left, .rhs = right } };
                left = node;
            } else {
                break;
            }
        }
        return left;
    }

    fn parseAnd(self: *Parser) ParseError!*Expr {
        var left = try self.parseNot();
        errdefer left.deinit(self.gpa);

        while (true) {
            self.skipWs();
            const explicit_and = self.matchStr("&&") or self.matchKeyword("AND");
            if (explicit_and or (!self.peekIsOr() and self.canStartPrimary())) {
                const right = try self.parseNot();
                errdefer right.deinit(self.gpa);
                const node = try self.gpa.create(Expr);
                node.* = .{ .and_op = .{ .lhs = left, .rhs = right } };
                left = node;
            } else {
                break;
            }
        }
        return left;
    }

    fn parseNot(self: *Parser) ParseError!*Expr {
        self.skipWs();
        // Unary NOT: `!` (but not `!=` or `!:`), or keyword `NOT`.
        if (self.peek() == '!') {
            if (self.pos + 1 < self.src.len and (self.src[self.pos + 1] == '=' or self.src[self.pos + 1] == ':')) {
                return error.UnexpectedToken;
            }
            self.pos += 1;
            try self.enterDepth();
            defer self.depth -= 1;
            const child = try self.parseNot();
            errdefer child.deinit(self.gpa);
            const node = try self.gpa.create(Expr);
            node.* = .{ .not_op = child };
            return node;
        }
        if (self.matchKeyword("NOT")) {
            try self.enterDepth();
            defer self.depth -= 1;
            const child = try self.parseNot();
            errdefer child.deinit(self.gpa);
            const node = try self.gpa.create(Expr);
            node.* = .{ .not_op = child };
            return node;
        }
        return self.parsePrimary();
    }

    fn parsePrimary(self: *Parser) ParseError!*Expr {
        self.skipWs();
        if (self.eof()) return error.UnexpectedToken;
        if (self.peek() == '(') {
            self.pos += 1;
            try self.enterDepth();
            defer self.depth -= 1;
            const inner = try self.parseOr();
            errdefer inner.deinit(self.gpa);
            self.skipWs();
            if (self.peek() != ')') return error.ExpectedClosingParen;
            self.pos += 1;
            return inner;
        }
        if (self.peek() == ')') return error.UnexpectedToken;
        return self.parsePredicate();
    }

    fn parsePredicate(self: *Parser) ParseError!*Expr {
        self.skipWs();
        const key = try self.readKey();
        errdefer self.gpa.free(key);
        if (key.len == 0) return error.ExpectedKey;
        if (key.len > keyspace.MAX_META_KEY_LEN) return error.KeyTooLong;

        // Check for immediate `:` first (no space before `:`).
        if (self.peek() == ':') {
            self.pos += 1;
            // Disallow `key: something` with stray space after `:` unless quoted.
            if (self.eof() or isWs(self.src[self.pos]) or self.src[self.pos] == ')') return error.ExpectedValue;
            const pv = try self.readValue();
            errdefer self.gpa.free(pv.bytes);
            const node = try self.gpa.create(Expr);
            node.* = .{ .pred = .{
                .key = key,
                .op = if (pv.is_glob) .glob else .eq,
                .value = pv.bytes,
            } };
            return node;
        }

        // Check for comparison operators (`==`, `=`, `!=`, `!:`, `>=`, `<=`, `>`, `<`), allowing optional surrounding whitespace.
        const saved = self.pos;
        self.skipWs();
        const RawOp = enum { eq, ne, ge, le, gt, lt };
        const op_opt: ?RawOp = blk: {
            if (self.matchStr("==")) break :blk .eq;
            if (self.matchStr("!=")) break :blk .ne;
            if (self.matchStr("!:")) break :blk .ne;
            if (self.matchStr(">=")) break :blk .ge;
            if (self.matchStr("<=")) break :blk .le;
            if (self.matchStr("=")) break :blk .eq;
            if (self.matchStr(">")) break :blk .gt;
            if (self.matchStr("<")) break :blk .lt;
            break :blk null;
        };

        if (op_opt) |raw_op| {
            self.skipWs();
            if (self.eof() or self.peek() == ')') return error.ExpectedValue;
            const pv = try self.readValue();
            errdefer self.gpa.free(pv.bytes);

            if (raw_op == .ne) {
                const inner = try self.gpa.create(Expr);
                inner.* = .{ .pred = .{
                    .key = key,
                    .op = if (pv.is_glob) .glob else .eq,
                    .value = pv.bytes,
                } };
                errdefer inner.deinit(self.gpa);
                const outer = try self.gpa.create(Expr);
                outer.* = .{ .not_op = inner };
                return outer;
            }

            const pred_op: PredOp = switch (raw_op) {
                .eq => if (pv.is_glob) .glob else .eq,
                .gt => .gt,
                .ge => .ge,
                .lt => .lt,
                .le => .le,
                .ne => unreachable,
            };
            // For range ops (`>`, `>=`, `<`, `<=`), always store literal unescaped value (not glob-escaped).
            const final_val = if (pred_op == .glob) pv.bytes else blk: {
                if (pv.is_glob) {
                    const plain = try unescapeGlob(self.gpa, pv.bytes);
                    self.gpa.free(pv.bytes);
                    break :blk plain;
                }
                break :blk pv.bytes;
            };
            errdefer if (final_val.ptr != pv.bytes.ptr) self.gpa.free(final_val);

            const node = try self.gpa.create(Expr);
            node.* = .{ .pred = .{
                .key = key,
                .op = pred_op,
                .value = final_val,
            } };
            return node;
        }

        // No operator -> bare existence check (`key`).
        self.pos = saved;
        const empty_val = try self.gpa.alloc(u8, 0);
        const node = try self.gpa.create(Expr);
        node.* = .{ .pred = .{
            .key = key,
            .op = .exists,
            .value = empty_val,
        } };
        return node;
    }

    fn readKey(self: *Parser) ParseError![]u8 {
        const c0 = self.peek() orelse return error.ExpectedKey;
        if (c0 == '"' or c0 == '\'') {
            return self.readQuotedPlain();
        }
        const start = self.pos;
        while (self.pos < self.src.len) {
            const c = self.src[self.pos];
            if (isWs(c) or c == '(' or c == ')' or c == ':' or c == '=' or c == '<' or c == '>' or c == '!' or c == '"' or c == '\'') break;
            if (c == '&' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '&') break;
            if (c == '|' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '|') break;
            self.pos += 1;
        }
        if (self.pos == start) return error.ExpectedKey;
        const raw = self.src[start..self.pos];
        // Reject stray boolean keywords in key position (e.g. `a AND OR b`).
        if (std.ascii.eqlIgnoreCase(raw, "AND") or std.ascii.eqlIgnoreCase(raw, "OR") or std.ascii.eqlIgnoreCase(raw, "NOT")) {
            return error.UnexpectedToken;
        }
        return self.gpa.dupe(u8, raw);
    }

    fn readQuotedPlain(self: *Parser) ParseError![]u8 {
        const quote = self.src[self.pos];
        self.pos += 1;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.gpa);
        while (self.pos < self.src.len) {
            const c = self.src[self.pos];
            if (c == '\\' and self.pos + 1 < self.src.len) {
                try out.append(self.gpa, self.src[self.pos + 1]);
                self.pos += 2;
                continue;
            }
            if (c == quote) {
                self.pos += 1;
                return out.toOwnedSlice(self.gpa);
            }
            try out.append(self.gpa, c);
            self.pos += 1;
        }
        return error.UnterminatedQuote;
    }

    const ParsedValue = struct {
        bytes: []u8,
        is_glob: bool,
    };

    fn readValue(self: *Parser) ParseError!ParsedValue {
        const c0 = self.peek() orelse return error.ExpectedValue;
        var raw_out: std.ArrayList(u8) = .empty;
        errdefer raw_out.deinit(self.gpa);
        var glob_out: std.ArrayList(u8) = .empty;
        errdefer glob_out.deinit(self.gpa);
        var has_wildcard = false;

        if (c0 == '"' or c0 == '\'') {
            const quote = c0;
            self.pos += 1;
            var closed = false;
            while (self.pos < self.src.len) {
                const c = self.src[self.pos];
                if (c == '\\' and self.pos + 1 < self.src.len) {
                    const nxt = self.src[self.pos + 1];
                    try raw_out.append(self.gpa, nxt);
                    if (nxt == '*' or nxt == '?' or nxt == '\\') {
                        try glob_out.append(self.gpa, '\\');
                    }
                    try glob_out.append(self.gpa, nxt);
                    self.pos += 2;
                    continue;
                }
                if (c == quote) {
                    self.pos += 1;
                    closed = true;
                    break;
                }
                try raw_out.append(self.gpa, c);
                if (c == '*' or c == '?') {
                    has_wildcard = true;
                    try glob_out.append(self.gpa, c);
                } else {
                    try glob_out.append(self.gpa, c);
                }
                self.pos += 1;
            }
            if (!closed) return error.UnterminatedQuote;
        } else {
            const start = self.pos;
            while (self.pos < self.src.len) {
                const c = self.src[self.pos];
                if (isWs(c) or c == '(' or c == ')') break;
                if (c == '&' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '&') break;
                if (c == '|' and self.pos + 1 < self.src.len and self.src[self.pos + 1] == '|') break;
                if (c == '\\' and self.pos + 1 < self.src.len) {
                    const nxt = self.src[self.pos + 1];
                    try raw_out.append(self.gpa, nxt);
                    if (nxt == '*' or nxt == '?' or nxt == '\\') {
                        try glob_out.append(self.gpa, '\\');
                    }
                    try glob_out.append(self.gpa, nxt);
                    self.pos += 2;
                    continue;
                }
                try raw_out.append(self.gpa, c);
                if (c == '*' or c == '?') {
                    has_wildcard = true;
                }
                try glob_out.append(self.gpa, c);
                self.pos += 1;
            }
            if (self.pos == start) return error.ExpectedValue;
        }

        if (has_wildcard) {
            raw_out.deinit(self.gpa);
            return .{ .bytes = try glob_out.toOwnedSlice(self.gpa), .is_glob = true };
        }
        glob_out.deinit(self.gpa);
        return .{ .bytes = try raw_out.toOwnedSlice(self.gpa), .is_glob = false };
    }

    fn unescapeGlob(gpa: Allocator, pat: []const u8) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        var i: usize = 0;
        while (i < pat.len) {
            if (pat[i] == '\\' and i + 1 < pat.len) {
                try out.append(gpa, pat[i + 1]);
                i += 2;
            } else {
                try out.append(gpa, pat[i]);
                i += 1;
            }
        }
        return out.toOwnedSlice(gpa);
    }
};

// ---------------------------------------------------------------------------
// Tests & Fuzz Target
// ---------------------------------------------------------------------------

const testing = std.testing;

fn makeAttrs(gpa: Allocator, pairs: []const struct { []const u8, []const u8 }) !std.StringHashMapUnmanaged([]const u8) {
    var m: std.StringHashMapUnmanaged([]const u8) = .empty;
    for (pairs) |p| try m.put(gpa, p[0], p[1]);
    return m;
}

test "meta_query: precedence, implicit AND, NOT/!, quotes, wildcards, ranges, and existence" {
    const gpa = testing.allocator;
    var doc = try makeAttrs(gpa, &.{
        .{ "project", "apollo" },
        .{ "tier", "hot" },
        .{ "env", "prod" },
        .{ "score", "95" },
        .{ "version", "3.14" },
        .{ "created", "2026-05-01T12:30:00Z" },
        .{ "note", "hello world" },
        .{ "file", "model_v2.safetensors" },
        .{ "literal", "a*b" },
    });
    defer doc.deinit(gpa);

    // Exact match, AND, OR, parens, NOT, !
    const cases = [_]struct { q: []const u8, want: bool }{
        .{ .q = "project:apollo", .want = true },
        .{ .q = "project:gemini", .want = false },
        .{ .q = "project:apollo AND tier:hot", .want = true },
        .{ .q = "project:apollo && tier:warm", .want = false },
        .{ .q = "project:apollo tier:hot env:prod", .want = true }, // implicit AND
        .{ .q = "project:gemini OR tier:hot", .want = true },
        .{ .q = "project:gemini || tier:cold", .want = false },
        // Precedence: AND binds tighter than OR -> `false OR (true AND true)` == true
        .{ .q = "project:gemini OR project:apollo AND tier:hot", .want = true },
        // Precedence: `(false OR true) AND false` == false
        .{ .q = "(project:gemini OR project:apollo) AND tier:cold", .want = false },
        // Negation: `!` and `NOT`
        .{ .q = "!archived:true", .want = true },
        .{ .q = "NOT archived", .want = true },
        .{ .q = "project:apollo AND !archived", .want = true },
        .{ .q = "project:apollo !tier:hot", .want = false },
        .{ .q = "!(project:gemini OR tier:cold)", .want = true },
        .{ .q = "tier!=cold", .want = true },
        .{ .q = "tier!:hot", .want = false },
        // Existence check
        .{ .q = "project", .want = true },
        .{ .q = "missing_key", .want = false },
        // Colons inside value (ISO timestamps, host:port)
        .{ .q = "created:2026-05-01T12:30:00Z", .want = true },
        .{ .q = "created>=2026-01-01T00:00:00Z", .want = true },
        // Quotes & spaces
        .{ .q = "note:\"hello world\"", .want = true },
        .{ .q = "note:'hello *'", .want = true },
        // Wildcards & escaped literal `*`
        .{ .q = "file:model_v?.safetensors", .want = true },
        .{ .q = "file:*.parquet", .want = false },
        .{ .q = "literal:a\\*b", .want = true },
        .{ .q = "literal:a\\*c", .want = false },
        // Numeric integer & float comparisons
        .{ .q = "score > 20", .want = true }, // numeric 95 > 20 (NOT lex "95" vs "20")
        .{ .q = "score >= 95 AND score <= 100", .want = true },
        .{ .q = "score < 95", .want = false },
        .{ .q = "version > 3.1", .want = true },
        .{ .q = "version < 3.2", .want = true },
        .{ .q = "version > 3.2", .want = false },
        // Case-insensitive keywords & compact operators without spaces
        .{ .q = "project:apollo&&!archived||tier:cold", .want = true },
        .{ .q = "not (tier:cold or project:gemini)", .want = true },
    };

    for (cases) |c| {
        const parsed = try parse(gpa, c.q);
        defer parsed.deinit(gpa);
        try testing.expectEqual(c.want, evalOnMap(parsed.root, &doc));
    }
}

test "meta_query: rejects malformed queries cleanly without leaking" {
    const gpa = testing.allocator;
    const bad = [_][]const u8{
        "",
        "   ",
        "(",
        ")",
        "(project:apollo",
        "project:apollo)",
        "project:",
        "project: apollo",
        "AND project:apollo",
        "project:apollo OR",
        "project:apollo AND OR tier:hot",
        "project:\"unterminated",
        "!=",
        "key=",
        "key>=",
    };
    for (bad) |q| {
        try testing.expect(if (parse(gpa, q)) |ok| blk: {
            ok.deinit(gpa);
            break :blk false;
        } else |_| true);
    }
}

test "meta_query: CandidateSet De Morgan algebra matches exhaustive truth table" {
    const gpa = testing.allocator;
    // Universe U = {1, 2, 3, 4} covering all 4 (in A, in B) membership combinations:
    // 1: in A only, 2: in B only, 3: in both A & B, 4: in neither.
    const a_items = [_]u64{ 1, 3 };
    const b_items = [_]u64{ 2, 3 };

    for ([_]bool{ false, true }) |inv_a| {
        for ([_]bool{ false, true }) |inv_b| {
            // Test AND
            {
                var sa: CandidateSet = .{ .inverted = inv_a };
                for (a_items) |x| try sa.inos.put(gpa, x, {});
                var sb: CandidateSet = .{ .inverted = inv_b };
                for (b_items) |x| try sb.inos.put(gpa, x, {});
                var res = try CandidateSet.combineAnd(gpa, &sa, &sb);
                defer res.deinit(gpa);
                for ([_]u64{ 1, 2, 3, 4 }) |u| {
                    const in_a = (u == 1 or u == 3) != inv_a;
                    const in_b = (u == 2 or u == 3) != inv_b;
                    const in_res = res.inos.contains(u) != res.inverted;
                    try testing.expectEqual(in_a and in_b, in_res);
                }
            }
            // Test OR
            {
                var sa: CandidateSet = .{ .inverted = inv_a };
                for (a_items) |x| try sa.inos.put(gpa, x, {});
                var sb: CandidateSet = .{ .inverted = inv_b };
                for (b_items) |x| try sb.inos.put(gpa, x, {});
                var res = try CandidateSet.combineOr(gpa, &sa, &sb);
                defer res.deinit(gpa);
                for ([_]u64{ 1, 2, 3, 4 }) |u| {
                    const in_a = (u == 1 or u == 3) != inv_a;
                    const in_b = (u == 2 or u == 3) != inv_b;
                    const in_res = res.inos.contains(u) != res.inverted;
                    try testing.expectEqual(in_a or in_b, in_res);
                }
            }
        }
    }
}

test "meta_query: globMatch linear-time on adversarial backtracking pattern" {
    try testing.expect(!globMatch("*a*a*a*a*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    try testing.expect(globMatch("*a*a*a*a*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"));
    try testing.expect(globMatch("foo\\*bar*", "foo*bar123"));
    try testing.expect(!globMatch("foo\\*bar*", "fooXbar123"));
}

fn metaQueryParseFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    if (parse(testing.allocator, input)) |q| {
        defer q.deinit(testing.allocator);
        var empty: std.StringHashMapUnmanaged([]const u8) = .empty;
        _ = evalOnMap(q.root, &empty);
    } else |_| {}
}

test "fuzz: meta_query parser is total and leak-free on arbitrary bytes" {
    try fuzzkit.fuzz({}, metaQueryParseFuzz, .{ .corpus = &.{
        fuzzkit.slice("project:apollo AND (tier:hot OR !archived)"),
        fuzzkit.slice("score>=100 && file:*.parquet"),
        fuzzkit.slice("((((((((((a:1))))))))))"),
    } });
}
