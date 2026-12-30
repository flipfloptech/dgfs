//! Authenticated, Forward-Secret Peer-to-Peer Cluster Wire (`src/wire/cluster.zig`;
//! charter §6, §9).
//!
//! Zero external TLS/OpenSSL/C runtime dependencies — pure Zig stdlib:
//!   - Mutual Identity Authentication: both peers exchange ephemeral X25519
//!     public keys signed by their Ed25519 identity key (`principal_id`),
//!     strictly verified against the cluster's verified `rbac.PolicyTable`
//!     (`Ed25519.verifyStrict`). Unknown, revoked, or expired peers are refused
//!     loud before any protocol verb is processed (`error.AuthRequired`).
//!   - Forward-Secret AEAD Transport: X25519 ECDH shared secret -> SHA-256
//!     directional session keys (`tx_key`, `rx_key`) -> ChaCha20-Poly1305 AEAD
//!     with strict monotonic 64-bit frame nonces (preventing replay/reordering).
//!   - Canonical `extern struct` headers with `comptime` size assertions,
//!     hard `MAX_FRAME_PAYLOAD` safety cap, and `fuzzkit.fuzz` total decoders.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const X25519 = std.crypto.dh.X25519;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Sha256 = std.crypto.hash.sha2.Sha256;

const errors = @import("../core/errors.zig");
const harden = @import("../core/harden.zig");
const counters = @import("../core/counters.zig");
const rbac = @import("../core/rbac.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

pub const stats = struct {
    pub var wire_handshakes_ok: counters.ShardedCounter = .{};
    pub var wire_handshakes_refused: counters.ShardedCounter = .{};
    pub var wire_frames_tx: counters.ShardedCounter = .{};
    pub var wire_frames_rx: counters.ShardedCounter = .{};
    pub var wire_auth_tamper: counters.Tripwire = .init("wire_auth_tamper");
};

pub const WIRE_MAGIC: u32 = 0x4447_4653; // "DGFS"
pub const WIRE_VERSION: u16 = 1;
pub const MAX_FRAME_PAYLOAD: u32 = 1024 * 1024; // 1 MiB bounded wire cap

pub const Verb = enum(u16) {
    ping = 1,
    pong = 2,
    token_acquire = 10,
    token_grant = 11,
    token_recall = 12,
    token_recall_ack = 13,
    token_release = 14,
    lock_getlk = 20,
    lock_setlk = 21,
    lock_setlkw = 22,
    lock_reply = 23,
    lock_cancel = 24,
    lock_unlock_owner = 25,
    lock_reclaim = 26,
    slot_handover_req = 30,
    slot_handover_ack = 31,
    wal_replicate = 40,
    wal_replicate_ack = 41,
    wal_read = 42,
    wal_read_reply = 43,
    err_reply = 0xFFFE,
    _,

    pub fn fromInt(v: u16) Verb {
        return @fromBackingInt(v);
    }
};

// ---------------------------------------------------------------------------
// Mutual Auth Handshake Packet (`HelloWire`, 144 bytes)
// ---------------------------------------------------------------------------

const HANDSHAKE_DOMAIN = "DGFS WIRE01";

pub const HelloWire = extern struct {
    magic_le: [4]u8,
    version_le: [2]u8,
    role_flag: u8, // 0 = initiator, 1 = responder
    reserved0: u8,
    member_id_le: [8]u8,
    principal_id_le: [8]u8,
    eph_pubkey: [X25519.public_length]u8,
    nonce: [24]u8,
    signature: [Ed25519.Signature.encoded_length]u8,
};

comptime {
    std.debug.assert(@sizeOf(HelloWire) == 144);
}

pub const HelloDecoded = struct {
    role_flag: u8,
    member_id: u64,
    principal_id: u64,
    eph_pubkey: [X25519.public_length]u8,
    nonce: [24]u8,
    signature: [Ed25519.Signature.encoded_length]u8,
};

fn buildHelloTranscript(role_flag: u8, member_id: u64, principal_id: u64, eph_pk: [32]u8, nonce: [24]u8) [HANDSHAKE_DOMAIN.len + 1 + 16 + 32 + 24]u8 {
    var out: [HANDSHAKE_DOMAIN.len + 1 + 16 + 32 + 24]u8 = undefined;
    var pos: usize = 0;
    @memcpy(out[pos..][0..HANDSHAKE_DOMAIN.len], HANDSHAKE_DOMAIN);
    pos += HANDSHAKE_DOMAIN.len;
    out[pos] = role_flag;
    pos += 1;
    std.mem.writeInt(u64, out[pos..][0..8], member_id, .little);
    pos += 8;
    std.mem.writeInt(u64, out[pos..][0..8], principal_id, .little);
    pos += 8;
    @memcpy(out[pos..][0..32], &eph_pk);
    pos += 32;
    @memcpy(out[pos..][0..24], &nonce);
    return out;
}

pub fn encodeHello(
    role_flag: u8,
    member_id: u64,
    principal_id: u64,
    id_kp: Ed25519.KeyPair,
    eph_pk: [32]u8,
    nonce: [24]u8,
) errors.Error![@sizeOf(HelloWire)]u8 {
    const transcript = buildHelloTranscript(role_flag, member_id, principal_id, eph_pk, nonce);
    const sig = id_kp.sign(&transcript, null) catch return error.AuthRequired;
    const w: HelloWire = .{
        .magic_le = intToLe(u32, WIRE_MAGIC),
        .version_le = intToLe(u16, WIRE_VERSION),
        .role_flag = role_flag,
        .reserved0 = 0,
        .member_id_le = intToLe(u64, member_id),
        .principal_id_le = intToLe(u64, principal_id),
        .eph_pubkey = eph_pk,
        .nonce = nonce,
        .signature = sig.toBytes(),
    };
    return std.mem.toBytes(w);
}

pub fn decodeHello(raw: []const u8) errors.Error!HelloDecoded {
    if (raw.len != @sizeOf(HelloWire)) return error.WireMalformed;
    var w: HelloWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    if (std.mem.readInt(u32, &w.magic_le, .little) != WIRE_MAGIC) return error.WireMalformed;
    if (std.mem.readInt(u16, &w.version_le, .little) != WIRE_VERSION) return error.WireSchemaRefused;
    if (w.role_flag > 1 or w.reserved0 != 0) return error.WireMalformed;
    return .{
        .role_flag = w.role_flag,
        .member_id = std.mem.readInt(u64, &w.member_id_le, .little),
        .principal_id = std.mem.readInt(u64, &w.principal_id_le, .little),
        .eph_pubkey = w.eph_pubkey,
        .nonce = w.nonce,
        .signature = w.signature,
    };
}

pub fn verifyPeerHello(policy: *const rbac.PolicyTable, hello: HelloDecoded, expected_role: u8, now_ns: i64) errors.Error!void {
    if (hello.role_flag != expected_role) return error.WireMalformed;
    const principal = policy.findPrincipal(hello.principal_id) orelse {
        stats.wire_handshakes_refused.inc();
        return error.AuthRequired;
    };
    if (!principal.hasPerm(rbac.PERM_MOUNT_RO, now_ns)) {
        stats.wire_handshakes_refused.inc();
        return error.AuthRequired;
    }
    const pk = Ed25519.PublicKey.fromBytes(principal.pubkey) catch {
        stats.wire_handshakes_refused.inc();
        return error.AuthRequired;
    };
    const sig = Ed25519.Signature.fromBytes(hello.signature);
    const transcript = buildHelloTranscript(hello.role_flag, hello.member_id, hello.principal_id, hello.eph_pubkey, hello.nonce);
    sig.verifyStrict(&transcript, pk) catch {
        stats.wire_handshakes_refused.inc();
        return error.AuthRequired;
    };
}

// ---------------------------------------------------------------------------
// AEAD Encrypted Frame Envelope (`FrameHeaderWire`, 24 bytes + ciphertext + 16 B tag)
// ---------------------------------------------------------------------------

pub const FrameHeaderWire = extern struct {
    verb_le: [2]u8,
    flags_le: [2]u8,
    payload_len_le: [4]u8,
    req_id_le: [8]u8,
    seq_le: [8]u8,
};

comptime {
    std.debug.assert(@sizeOf(FrameHeaderWire) == 24);
}

pub const Frame = struct {
    verb: Verb,
    flags: u16 = 0,
    req_id: u64 = 0,
    payload: []u8,

    pub fn deinit(self: Frame, gpa: Allocator) void {
        gpa.free(self.payload);
    }
};

pub fn parseFrameHeader(raw: []const u8) errors.Error!struct { verb: Verb, flags: u16, payload_len: u32, req_id: u64, seq: u64 } {
    if (raw.len != @sizeOf(FrameHeaderWire)) return error.WireMalformed;
    var w: FrameHeaderWire = undefined;
    @memcpy(std.mem.asBytes(&w), raw);
    const plen = std.mem.readInt(u32, &w.payload_len_le, .little);
    if (plen > MAX_FRAME_PAYLOAD) return error.ValueTooLarge;
    return .{
        .verb = Verb.fromInt(std.mem.readInt(u16, &w.verb_le, .little)),
        .flags = std.mem.readInt(u16, &w.flags_le, .little),
        .payload_len = plen,
        .req_id = std.mem.readInt(u64, &w.req_id_le, .little),
        .seq = std.mem.readInt(u64, &w.seq_le, .little),
    };
}

fn deriveDirectionKey(shared: [32]u8, c_nonce: [24]u8, s_nonce: [24]u8, label: []const u8) [32]u8 {
    var h = Sha256.init(.{});
    h.update(&shared);
    h.update(&c_nonce);
    h.update(&s_nonce);
    h.update(label);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn seqToNonce(seq: u64) [ChaCha20Poly1305.nonce_length]u8 {
    var n: [12]u8 = @splat(0);
    std.mem.writeInt(u64, n[4..12], seq, .little);
    return n;
}

fn readExact(stream: *const Io.net.Stream, io: Io, dst: []u8) errors.Error!void {
    var got: usize = 0;
    while (got < dst.len) {
        var iov = [_][]u8{dst[got..]};
        const n = stream.read(io, &iov) catch return error.ConnectionLost;
        if (n == 0) return error.ConnectionLost;
        got += n;
    }
}

fn writeAll(stream: *const Io.net.Stream, io: Io, data: []const u8) errors.Error!void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    w.interface.writeAll(data) catch return error.ConnectionLost;
    w.interface.flush() catch return error.ConnectionLost;
}

/// Authenticated, forward-secret, ChaCha20-Poly1305 encrypted peer connection.
pub const PeerConn = struct {
    stream: Io.net.Stream,
    peer_member_id: u64,
    peer_principal_id: u64,
    tx_key: [32]u8,
    rx_key: [32]u8,
    tx_seq: u64 = 1,
    rx_seq: u64 = 1,
    tx_mu: Io.Mutex = .init,
    rx_mu: Io.Mutex = .init,

    /// Dial a peer and perform mutual Ed25519 + X25519 handshake.
    pub fn dial(
        io: Io,
        addr_str: []const u8,
        my_member_id: u64,
        my_principal_id: u64,
        my_kp: Ed25519.KeyPair,
        policy: *const rbac.PolicyTable,
        now_ns: i64,
    ) errors.Error!PeerConn {
        const addr = Io.net.IpAddress.parseLiteral(addr_str) catch return error.InvalidArgument;
        const stream = addr.connect(io, .{ .mode = .stream, .protocol = .tcp }) catch return error.ConnectionRefused;
        errdefer stream.close(io);
        harden.setTcpNoDelay(stream.socket.handle);
        return handshake(stream, io, true, my_member_id, my_principal_id, my_kp, policy, now_ns);
    }

    /// Accept an incoming stream and perform mutual Ed25519 + X25519 handshake.
    pub fn accept(
        stream: Io.net.Stream,
        io: Io,
        my_member_id: u64,
        my_principal_id: u64,
        my_kp: Ed25519.KeyPair,
        policy: *const rbac.PolicyTable,
        now_ns: i64,
    ) errors.Error!PeerConn {
        harden.setTcpNoDelay(stream.socket.handle);
        return handshake(stream, io, false, my_member_id, my_principal_id, my_kp, policy, now_ns);
    }

    fn handshake(
        stream: Io.net.Stream,
        io: Io,
        is_client: bool,
        my_member_id: u64,
        my_principal_id: u64,
        my_kp: Ed25519.KeyPair,
        policy: *const rbac.PolicyTable,
        now_ns: i64,
    ) errors.Error!PeerConn {
        const eph = X25519.KeyPair.generate(io);
        var my_nonce: [24]u8 = undefined;
        io.random(&my_nonce);

        const my_role: u8 = if (is_client) 0 else 1;
        const peer_role: u8 = if (is_client) 1 else 0;
        const my_hello = try encodeHello(my_role, my_member_id, my_principal_id, my_kp, eph.public_key, my_nonce);

        var peer_raw: [@sizeOf(HelloWire)]u8 = undefined;
        if (is_client) {
            try writeAll(&stream, io, &my_hello);
            try readExact(&stream, io, &peer_raw);
        } else {
            try readExact(&stream, io, &peer_raw);
            const decoded_check = try decodeHello(&peer_raw);
            try verifyPeerHello(policy, decoded_check, peer_role, now_ns);
            try writeAll(&stream, io, &my_hello);
        }

        const peer_hello = try decodeHello(&peer_raw);
        if (is_client) try verifyPeerHello(policy, peer_hello, peer_role, now_ns);

        var shared = X25519.scalarmult(eph.secret_key, peer_hello.eph_pubkey) catch return error.AuthRequired;
        defer std.crypto.secureZero(u8, &shared);

        const c_nonce = if (is_client) my_nonce else peer_hello.nonce;
        const s_nonce = if (is_client) peer_hello.nonce else my_nonce;
        const c2s = deriveDirectionKey(shared, c_nonce, s_nonce, "dgfs-c2s");
        const s2c = deriveDirectionKey(shared, c_nonce, s_nonce, "dgfs-s2c");

        stats.wire_handshakes_ok.inc();
        return .{
            .stream = stream,
            .peer_member_id = peer_hello.member_id,
            .peer_principal_id = peer_hello.principal_id,
            .tx_key = if (is_client) c2s else s2c,
            .rx_key = if (is_client) s2c else c2s,
        };
    }

    pub fn close(self: *PeerConn, io: Io) void {
        std.crypto.secureZero(u8, &self.tx_key);
        std.crypto.secureZero(u8, &self.rx_key);
        self.stream.close(io);
    }

    /// Encrypt and transmit one authenticated frame (header authenticated as AAD).
    pub fn sendFrame(self: *PeerConn, io: Io, gpa: Allocator, verb: Verb, req_id: u64, payload: []const u8) errors.Error!void {
        if (payload.len > MAX_FRAME_PAYLOAD) return error.ValueTooLarge;
        self.tx_mu.lockUncancelable(io);
        defer self.tx_mu.unlock(io);

        const seq = self.tx_seq;
        self.tx_seq += 1;

        const hdr: FrameHeaderWire = .{
            .verb_le = intToLe(u16, @backingInt(verb)),
            .flags_le = intToLe(u16, 0),
            .payload_len_le = intToLe(u32, @intCast(payload.len)),
            .req_id_le = intToLe(u64, req_id),
            .seq_le = intToLe(u64, seq),
        };
        const hdr_bytes = std.mem.toBytes(hdr);

        const ct = gpa.alloc(u8, payload.len) catch return error.OutOfMemory;
        defer gpa.free(ct);
        var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
        ChaCha20Poly1305.encrypt(ct, &tag, payload, &hdr_bytes, seqToNonce(seq), self.tx_key);

        var wbuf: [4096]u8 = undefined;
        var w = self.stream.writer(io, &wbuf);
        w.interface.writeAll(&hdr_bytes) catch return error.ConnectionLost;
        if (ct.len > 0) w.interface.writeAll(ct) catch return error.ConnectionLost;
        w.interface.writeAll(&tag) catch return error.ConnectionLost;
        w.interface.flush() catch return error.ConnectionLost;
        stats.wire_frames_tx.inc();
    }

    /// Receive, verify monotonic nonce, and AEAD-decrypt one authenticated frame.
    pub fn recvFrame(self: *PeerConn, io: Io, gpa: Allocator) errors.Error!Frame {
        self.rx_mu.lockUncancelable(io);
        defer self.rx_mu.unlock(io);

        var hdr_bytes: [@sizeOf(FrameHeaderWire)]u8 = undefined;
        try readExact(&self.stream, io, &hdr_bytes);
        const h = try parseFrameHeader(&hdr_bytes);
        if (h.seq != self.rx_seq) {
            stats.wire_auth_tamper.fire("cluster wire frame sequence mismatch (possible replay/drop)");
            return error.Corrupt;
        }
        self.rx_seq += 1;

        const ct = gpa.alloc(u8, h.payload_len) catch return error.OutOfMemory;
        defer gpa.free(ct);
        if (h.payload_len > 0) try readExact(&self.stream, io, ct);
        var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
        try readExact(&self.stream, io, &tag);

        const pt = gpa.alloc(u8, h.payload_len) catch return error.OutOfMemory;
        errdefer gpa.free(pt);
        ChaCha20Poly1305.decrypt(pt, ct, tag, &hdr_bytes, seqToNonce(h.seq), self.rx_key) catch {
            stats.wire_auth_tamper.fire("cluster wire ChaCha20-Poly1305 AEAD verification failed");
            return error.Corrupt;
        };
        stats.wire_frames_rx.inc();
        return .{ .verb = h.verb, .flags = h.flags, .req_id = h.req_id, .payload = pt };
    }
};

fn intToLe(comptime T: type, v: T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &out, v, .little);
    return out;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz
// ---------------------------------------------------------------------------

const testing = std.testing;

test "Cluster wire: mutual Ed25519 + X25519 + ChaCha20-Poly1305 encrypted RPC succeeds and rejects unauthenticated peers" {
    const gpa = testing.allocator;
    const io = testing.io;
    const now: i64 = 1_700_000_000_000_000_000;

    const root_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xA1));
    const node1_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xB2));
    const node2_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xC3));
    const rogue_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xD4));

    const pol_bytes = try rbac.encodePolicy(gpa, root_kp.public_key.toBytes(), 1, &.{
        .{ .id = 100, .name = "node-1", .pubkey = node1_kp.public_key.toBytes(), .perms = rbac.ROLE_CLIENT_RW },
        .{ .id = 101, .name = "node-2", .pubkey = node2_kp.public_key.toBytes(), .perms = rbac.ROLE_CLIENT_RW },
    });
    defer gpa.free(pol_bytes);
    var policy = try rbac.decodePolicy(gpa, pol_bytes);
    defer policy.deinit(gpa);

    const bind = try Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var srv = try bind.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const addr_str = try std.fmt.allocPrint(gpa, "127.0.0.1:{d}", .{srv.socket.address.getPort()});
    defer gpa.free(addr_str);

    const ServerCtx = struct {
        srv: *Io.net.Server,
        kp: Ed25519.KeyPair,
        policy: *const rbac.PolicyTable,
        now: i64,
        rogue_rejected: std.atomic.Value(bool) = .init(false),

        fn run(c: *@This()) void {
            // 1. Accept authentic node-1 and echo encrypted frame.
            const s1 = c.srv.accept(testing.io) catch return;
            var peer1 = PeerConn.accept(s1, testing.io, 2, 101, c.kp, c.policy, c.now) catch {
                s1.close(testing.io);
                return;
            };
            defer peer1.close(testing.io);
            const f = peer1.recvFrame(testing.io, testing.allocator) catch return;
            defer f.deinit(testing.allocator);
            peer1.sendFrame(testing.io, testing.allocator, .token_grant, f.req_id, f.payload) catch return;

            // 2. Accept rogue peer -> MUST refuse handshake!
            const s2 = c.srv.accept(testing.io) catch return;
            if (PeerConn.accept(s2, testing.io, 2, 101, c.kp, c.policy, c.now)) |*p2| {
                var mut = p2.*;
                mut.close(testing.io);
            } else |_| {
                s2.close(testing.io);
                c.rogue_rejected.store(true, .release);
            }
        }
    };

    var sctx: ServerCtx = .{ .srv = &srv, .kp = node2_kp, .policy = &policy, .now = now };
    const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

    // 1. Authentic node-1 connects and exchanges ChaCha20-Poly1305 encrypted token message.
    var c1 = try PeerConn.dial(io, addr_str, 1, 100, node1_kp, &policy, now);
    defer c1.close(io);
    try testing.expectEqual(@as(u64, 2), c1.peer_member_id);
    try c1.sendFrame(io, gpa, .token_acquire, 42, "ino=99,mode=MX");
    const reply = try c1.recvFrame(io, gpa);
    defer reply.deinit(gpa);
    try testing.expectEqual(Verb.token_grant, reply.verb);
    try testing.expectEqual(@as(u64, 42), reply.req_id);
    try testing.expectEqualStrings("ino=99,mode=MX", reply.payload);

    // 2. Rogue peer with unregistered key is rejected!
    try testing.expectError(error.ConnectionLost, PeerConn.dial(io, addr_str, 99, 999, rogue_kp, &policy, now));
    th.join();
    try testing.expect(sctx.rogue_rejected.load(.acquire));
}

fn wireDecodersFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len = smith.slice(&buf);
    const input = buf[0..len];
    _ = decodeHello(input) catch {};
    _ = parseFrameHeader(input) catch {};
}

test "fuzz: cluster wire hello and frame header decoders are total on arbitrary bytes" {
    try fuzzkit.fuzz({}, wireDecodersFuzz, .{
        .corpus = &.{ fuzzkit.slice("DGFS-hello"), fuzzkit.slice(&.{ 1, 0, 0, 0, 0, 0, 0, 0 }) },
    });
}
