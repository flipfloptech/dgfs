//! Pure-Zig RFC 8446 TLS 1.3 Server (`src/webui/tls.zig`; charter §10.1, Philosophy #4).
//!
//! Zero OpenSSL, zero BoringSSL, zero C FFI — built strictly on Zig 0.17 stdlib
//! cryptography:
//!   - Key exchange: X25519 (`0x001D`, handles hybrid ClientHellos such as OpenSSL 4 / Chrome).
//!   - Cipher suites: `TLS_AES_128_GCM_SHA256` (`0x1301`) and
//!     `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
//!   - Authentication: ECDSA P-256 (`ecdsa_secp256r1_sha256`, `0x0403`) and
//!     Ed25519 (`0x0807`), loaded from `0600` PEM files (`O_NOFOLLOW`, zeroized
//!     on drop) OR auto-generated ephemeral self-signed X.509 v3 DER certificate
//!     with SAN (`DNS:localhost`, `IP:127.0.0.1`, plus bind IPv4).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const tls = crypto.tls;
const Sha256 = crypto.hash.sha2.Sha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
const X25519 = crypto.dh.X25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const Ed25519 = crypto.sign.Ed25519;

const counters = @import("../core/counters.zig");
const errors = @import("../core/errors.zig");
const fuzzkit = @import("../core/fuzzkit.zig");

pub const stats = struct {
    pub var tls_handshakes_ok: counters.ShardedCounter = .{};
    pub var tls_handshakes_failed: counters.ShardedCounter = .{};
};

pub const Cipher = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    chacha20_poly1305_sha256 = 0x1303,

    fn keyLen(self: Cipher) usize {
        return switch (self) {
            .aes_128_gcm_sha256 => Aes128Gcm.key_length,
            .chacha20_poly1305_sha256 => ChaCha20Poly1305.key_length,
        };
    }
};

pub const SigningKey = union(enum) {
    p256: EcdsaP256.KeyPair,
    ed25519: Ed25519.KeyPair,

    pub fn zeroize(self: *SigningKey) void {
        switch (self.*) {
            .p256 => |*kp| crypto.secureZero(u8, std.mem.asBytes(kp)),
            .ed25519 => |*kp| crypto.secureZero(u8, std.mem.asBytes(kp)),
        }
    }

    pub fn sigScheme(self: SigningKey) u16 {
        return switch (self) {
            .p256 => 0x0403, // ecdsa_secp256r1_sha256
            .ed25519 => 0x0807, // ed25519
        };
    }

    pub fn signCertVerify(self: SigningKey, msg: []const u8, out_buf: *[128]u8) errors.Error![]const u8 {
        switch (self) {
            .p256 => |kp| {
                const sig = kp.sign(msg, null) catch return error.Corrupt;
                var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                const der = sig.toDer(&der_buf);
                @memcpy(out_buf[0..der.len], der);
                return out_buf[0..der.len];
            },
            .ed25519 => |kp| {
                const sig = kp.sign(msg, null) catch return error.Corrupt;
                const raw = sig.toBytes();
                @memcpy(out_buf[0..raw.len], &raw);
                return out_buf[0..raw.len];
            },
        }
    }
};

pub const ServerIdentity = struct {
    gpa: Allocator,
    cert_chain: [][]u8,
    key: SigningKey,
    self_signed: bool,

    pub fn deinit(self: *ServerIdentity) void {
        self.key.zeroize();
        for (self.cert_chain) |c| self.gpa.free(c);
        self.gpa.free(self.cert_chain);
        self.gpa.destroy(self);
    }

    /// Auto-generate a standards-compliant self-signed ECDSA P-256 X.509 v3 DER
    /// certificate valid for `localhost`, `127.0.0.1`, and optional `bind_ipv4`.
    pub fn generateSelfSigned(gpa: Allocator, io: Io, bind_ipv4: ?[4]u8) errors.Error!*ServerIdentity {
        const kp = EcdsaP256.KeyPair.generate(io);
        const cert_der = buildSelfSignedP256CertDer(gpa, io, kp, bind_ipv4) catch return error.OutOfMemory;
        errdefer gpa.free(cert_der);

        const chain = gpa.alloc([]u8, 1) catch return error.OutOfMemory;
        chain[0] = cert_der;

        const self = gpa.create(ServerIdentity) catch {
            gpa.free(chain);
            return error.OutOfMemory;
        };
        self.* = .{
            .gpa = gpa,
            .cert_chain = chain,
            .key = .{ .p256 = kp },
            .self_signed = true,
        };
        return self;
    }

    /// Load PEM certificate chain + `0600` (`O_NOFOLLOW`, zeroized) PEM private key
    /// (supports PKCS#8 P-256 / Ed25519 and SEC1 EC P-256 private keys).
    pub fn loadPemFiles(gpa: Allocator, cert_path: []const u8, key_path: []const u8) errors.Error!*ServerIdentity {
        const cert_pem = try readBoundedFile(gpa, cert_path, 65536, false);
        defer gpa.free(cert_pem);

        const key_pem = try readBoundedFile(gpa, key_path, 16384, true);
        defer {
            crypto.secureZero(u8, key_pem);
            gpa.free(key_pem);
        }

        const chain = try decodeAllPemBlocks(gpa, cert_pem, "CERTIFICATE");
        errdefer {
            for (chain) |c| gpa.free(c);
            gpa.free(chain);
        }
        if (chain.len == 0) return error.Corrupt;

        var key = try parsePrivateKeyPem(gpa, key_pem);
        errdefer key.zeroize();

        const self = gpa.create(ServerIdentity) catch return error.OutOfMemory;
        self.* = .{
            .gpa = gpa,
            .cert_chain = chain,
            .key = key,
            .self_signed = false,
        };
        return self;
    }
};

/// Parse IPv4 address from a `host:port` string (returns `null` if IPv6/hostname/wildcard).
pub fn parseBindIpv4(bind_addr: []const u8) ?[4]u8 {
    const colon = std.mem.lastIndexOfScalar(u8, bind_addr, ':') orelse bind_addr.len;
    const host = bind_addr[0..colon];
    var parts: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, host, '.');
    var i: usize = 0;
    while (it.next()) |p| : (i += 1) {
        if (i >= 4) return null;
        parts[i] = std.fmt.parseInt(u8, p, 10) catch return null;
    }
    if (i != 4) return null;
    if (parts[0] == 0 and parts[1] == 0 and parts[2] == 0 and parts[3] == 0) return null;
    return parts;
}

// ---------------------------------------------------------------------------
// Minimal DER / X.509 v3 Self-Signed ECDSA P-256 Generator + PEM/Key Parser
// ---------------------------------------------------------------------------

fn derAppendLen(buf: *std.ArrayList(u8), gpa: Allocator, len: usize) Allocator.Error!void {
    if (len < 0x80) {
        try buf.append(gpa, @intCast(len));
    } else if (len < 0x100) {
        try buf.appendSlice(gpa, &.{ 0x81, @intCast(len) });
    } else {
        try buf.appendSlice(gpa, &.{ 0x82, @intCast((len >> 8) & 0xFF), @intCast(len & 0xFF) });
    }
}

fn derWrap(gpa: Allocator, tag: u8, body: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.append(gpa, tag);
    try derAppendLen(&out, gpa, body.len);
    try out.appendSlice(gpa, body);
    return out.toOwnedSlice(gpa);
}

fn derBitString(gpa: Allocator, bits: []const u8) Allocator.Error![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    try body.append(gpa, 0); // 0 unused bits
    try body.appendSlice(gpa, bits);
    return derWrap(gpa, 0x03, body.items);
}

fn buildSelfSignedP256CertDer(gpa: Allocator, io: Io, kp: EcdsaP256.KeyPair, bind_ipv4: ?[4]u8) ![]u8 {
    // 1. Version [0] EXPLICIT INTEGER 2 (X.509 v3)
    const ver_der = [_]u8{ 0xA0, 0x03, 0x02, 0x01, 0x02 };

    // 2. Positive random 8-byte serialNumber
    var serial: [8]u8 = undefined;
    io.random(&serial);
    serial[0] = (serial[0] & 0x7F) | 0x01; // positive, non-zero
    const serial_der = try derWrap(gpa, 0x02, &serial);
    defer gpa.free(serial_der);

    // 3. AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    const sig_alg_der = [_]u8{ 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };

    // 4. Issuer & Subject: CN=dgfs-webui
    const cn_val = "dgfs-webui";
    var dn_attr: std.ArrayList(u8) = .empty;
    defer dn_attr.deinit(gpa);
    try dn_attr.appendSlice(gpa, &.{ 0x06, 0x03, 0x55, 0x04, 0x03 }); // OID commonName 2.5.4.3
    const cn_utf8 = try derWrap(gpa, 0x0C, cn_val);
    defer gpa.free(cn_utf8);
    try dn_attr.appendSlice(gpa, cn_utf8);
    const atv = try derWrap(gpa, 0x30, dn_attr.items);
    defer gpa.free(atv);
    const rdn = try derWrap(gpa, 0x31, atv);
    defer gpa.free(rdn);
    const name_der = try derWrap(gpa, 0x30, rdn);
    defer gpa.free(name_der);

    // 5. Validity: UTCTime 2025-01-01 to 2035-01-01 (works cleanly across lab/dev clocks!)
    const t_from = "250101000000Z";
    const t_to = "350101000000Z";
    var val_body: std.ArrayList(u8) = .empty;
    defer val_body.deinit(gpa);
    const from_d = try derWrap(gpa, 0x17, t_from);
    defer gpa.free(from_d);
    const to_d = try derWrap(gpa, 0x17, t_to);
    defer gpa.free(to_d);
    try val_body.appendSlice(gpa, from_d);
    try val_body.appendSlice(gpa, to_d);
    const validity_der = try derWrap(gpa, 0x30, val_body.items);
    defer gpa.free(validity_der);

    // 6. SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    const ec_alg_der = [_]u8{
        0x30, 0x13,
        0x06, 0x07,
        0x2A, 0x86,
        0x48, 0xCE,
        0x3D, 0x02,
        0x01, 0x06,
        0x08, 0x2A,
        0x86, 0x48,
        0xCE, 0x3D,
        0x03, 0x01,
        0x07,
    };
    const pub_sec1 = kp.public_key.toUncompressedSec1();
    const pub_bs = try derBitString(gpa, &pub_sec1);
    defer gpa.free(pub_bs);
    var spki_body: std.ArrayList(u8) = .empty;
    defer spki_body.deinit(gpa);
    try spki_body.appendSlice(gpa, &ec_alg_der);
    try spki_body.appendSlice(gpa, pub_bs);
    const spki_der = try derWrap(gpa, 0x30, spki_body.items);
    defer gpa.free(spki_der);

    // 7. Extensions [3] EXPLICIT SEQUENCE OF Extension: BasicConstraints + SAN
    var san_items: std.ArrayList(u8) = .empty;
    defer san_items.deinit(gpa);
    // dNSName [2] "localhost"
    const dns_lh = try derWrap(gpa, 0x82, "localhost");
    defer gpa.free(dns_lh);
    try san_items.appendSlice(gpa, dns_lh);
    // iPAddress [7] 127.0.0.1
    const ip_lh = try derWrap(gpa, 0x87, &.{ 127, 0, 0, 1 });
    defer gpa.free(ip_lh);
    try san_items.appendSlice(gpa, ip_lh);
    if (bind_ipv4) |ip| {
        if (!(ip[0] == 127 and ip[1] == 0 and ip[2] == 0 and ip[3] == 1)) {
            const ip_b = try derWrap(gpa, 0x87, &ip);
            defer gpa.free(ip_b);
            try san_items.appendSlice(gpa, ip_b);
        }
    }
    const san_seq = try derWrap(gpa, 0x30, san_items.items);
    defer gpa.free(san_seq);
    const san_oct = try derWrap(gpa, 0x04, san_seq);
    defer gpa.free(san_oct);
    var san_ext_body: std.ArrayList(u8) = .empty;
    defer san_ext_body.deinit(gpa);
    try san_ext_body.appendSlice(gpa, &.{ 0x06, 0x03, 0x55, 0x1D, 0x11 }); // OID subjectAltName 2.5.29.17
    try san_ext_body.appendSlice(gpa, san_oct);
    const san_ext = try derWrap(gpa, 0x30, san_ext_body.items);
    defer gpa.free(san_ext);

    // BasicConstraints (OID 2.5.29.19, critical=true, empty SEQUENCE -> CA=false)
    const bc_ext = [_]u8{ 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00 };
    var exts_body: std.ArrayList(u8) = .empty;
    defer exts_body.deinit(gpa);
    try exts_body.appendSlice(gpa, &bc_ext);
    try exts_body.appendSlice(gpa, san_ext);
    const exts_seq = try derWrap(gpa, 0x30, exts_body.items);
    defer gpa.free(exts_seq);
    const exts_ctx = try derWrap(gpa, 0xA3, exts_seq);
    defer gpa.free(exts_ctx);

    // Assemble TBSCertificate
    var tbs_body: std.ArrayList(u8) = .empty;
    defer tbs_body.deinit(gpa);
    try tbs_body.appendSlice(gpa, &ver_der);
    try tbs_body.appendSlice(gpa, serial_der);
    try tbs_body.appendSlice(gpa, &sig_alg_der);
    try tbs_body.appendSlice(gpa, name_der);
    try tbs_body.appendSlice(gpa, validity_der);
    try tbs_body.appendSlice(gpa, name_der);
    try tbs_body.appendSlice(gpa, spki_der);
    try tbs_body.appendSlice(gpa, exts_ctx);
    const tbs_der = try derWrap(gpa, 0x30, tbs_body.items);
    defer gpa.free(tbs_der);

    // Sign TBSCertificate with ECDSA P-256 SHA-256
    const sig = kp.sign(tbs_der, null) catch return error.Corrupt;
    var sig_der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_der_buf);
    const sig_bs = try derBitString(gpa, sig_der);
    defer gpa.free(sig_bs);

    var cert_body: std.ArrayList(u8) = .empty;
    defer cert_body.deinit(gpa);
    try cert_body.appendSlice(gpa, tbs_der);
    try cert_body.appendSlice(gpa, &sig_alg_der);
    try cert_body.appendSlice(gpa, sig_bs);
    return derWrap(gpa, 0x30, cert_body.items);
}

fn readBoundedFile(gpa: Allocator, path: []const u8, max_bytes: usize, require_0600: bool) errors.Error![]u8 {
    if (path.len == 0 or path.len >= linux.PATH_MAX) return error.InvalidArgument;
    var pz: [linux.PATH_MAX]u8 = undefined;
    @memcpy(pz[0..path.len], path);
    pz[path.len] = 0;

    const rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return errors.fromErrno(linux.errno(rc));
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    if (require_0600) {
        var stx: linux.Statx = std.mem.zeroes(linux.Statx);
        const src = linux.statx(fd, "", linux.AT.EMPTY_PATH, linux.STATX.BASIC_STATS, &stx);
        if (linux.errno(src) != .SUCCESS) return errors.fromErrno(linux.errno(src));
        if ((stx.mode & 0o077) != 0) return error.PermissionDenied;
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var chunk: [4096]u8 = undefined;
    while (out.items.len <= max_bytes) {
        const n = linux.read(fd, &chunk, chunk.len);
        const e = linux.errno(n);
        if (e == .INTR) continue;
        if (e != .SUCCESS) return errors.fromErrno(e);
        if (n == 0) break;
        if (out.items.len + n > max_bytes) return error.FileTooBig;
        out.appendSlice(gpa, chunk[0..n]) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

pub fn decodeAllPemBlocks(gpa: Allocator, pem: []const u8, label: []const u8) errors.Error![][]u8 {
    var begin_buf: [64]u8 = undefined;
    var end_buf: [64]u8 = undefined;
    const begin_hdr = std.fmt.bufPrint(&begin_buf, "-----BEGIN {s}-----", .{label}) catch return error.InvalidArgument;
    const end_hdr = std.fmt.bufPrint(&end_buf, "-----END {s}-----", .{label}) catch return error.InvalidArgument;

    var blocks: std.ArrayList([]u8) = .empty;
    errdefer {
        for (blocks.items) |b| gpa.free(b);
        blocks.deinit(gpa);
    }

    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, pem, pos, begin_hdr)) |start| {
        const body_start = start + begin_hdr.len;
        const end = std.mem.indexOfPos(u8, pem, body_start, end_hdr) orelse return error.Corrupt;
        const b64_raw = pem[body_start..end];
        var clean: std.ArrayList(u8) = .empty;
        defer clean.deinit(gpa);
        for (b64_raw) |c| {
            if (c != '\r' and c != '\n' and c != ' ' and c != '\t') {
                clean.append(gpa, c) catch return error.OutOfMemory;
            }
        }
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(clean.items) catch return error.Corrupt;
        const der = gpa.alloc(u8, dec_len) catch return error.OutOfMemory;
        errdefer gpa.free(der);
        std.base64.standard.Decoder.decode(der, clean.items) catch return error.Corrupt;
        blocks.append(gpa, der) catch return error.OutOfMemory;
        pos = end + end_hdr.len;
    }
    return blocks.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

/// Parse PEM private key (`PRIVATE KEY` PKCS#8 for Ed25519 or P-256, or `EC PRIVATE KEY` SEC1 P-256).
pub fn parsePrivateKeyPem(gpa: Allocator, pem: []const u8) errors.Error!SigningKey {
    // 1. PKCS#8 `PRIVATE KEY`
    const pkcs8_blocks = try decodeAllPemBlocks(gpa, pem, "PRIVATE KEY");
    defer {
        for (pkcs8_blocks) |b| {
            crypto.secureZero(u8, b);
            gpa.free(b);
        }
        gpa.free(pkcs8_blocks);
    }
    if (pkcs8_blocks.len > 0) {
        return parsePkcs8KeyDer(pkcs8_blocks[0]);
    }

    // 2. SEC1 `EC PRIVATE KEY` (P-256)
    const ec_blocks = try decodeAllPemBlocks(gpa, pem, "EC PRIVATE KEY");
    defer {
        for (ec_blocks) |b| {
            crypto.secureZero(u8, b);
            gpa.free(b);
        }
        gpa.free(ec_blocks);
    }
    if (ec_blocks.len > 0) {
        return parseSec1P256Der(ec_blocks[0]);
    }

    return error.Corrupt;
}

fn parsePkcs8KeyDer(der: []const u8) errors.Error!SigningKey {
    // Ed25519 PKCS#8 OID: 06 03 2B 65 70 -> OCTET STRING(04 22 04 20 <32-byte seed>)
    const ed25519_oid = [_]u8{ 0x06, 0x03, 0x2B, 0x65, 0x70 };
    if (std.mem.indexOf(u8, der, &ed25519_oid)) |oid_pos| {
        const tail = der[oid_pos + ed25519_oid.len ..];
        const marker = [_]u8{ 0x04, 0x22, 0x04, 0x20 };
        if (std.mem.indexOf(u8, tail, &marker)) |mpos| {
            if (mpos + marker.len + 32 <= tail.len) {
                var seed: [32]u8 = tail[mpos + marker.len ..][0..32].*;
                defer crypto.secureZero(u8, &seed);
                const kp = Ed25519.KeyPair.generateDeterministic(seed) catch return error.Corrupt;
                return .{ .ed25519 = kp };
            }
        }
        return error.Corrupt;
    }

    // P-256 PKCS#8 OID: prime256v1 (06 08 2A 86 48 CE 3D 03 01 07) -> inner SEC1 ECPrivateKey
    const p256_oid = [_]u8{ 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
    if (std.mem.indexOf(u8, der, &p256_oid)) |oid_pos| {
        const tail = der[oid_pos + p256_oid.len ..];
        return parseSec1P256Der(tail);
    }

    return error.Corrupt;
}

fn parseSec1P256Der(der: []const u8) errors.Error!SigningKey {
    // SEC1 ECPrivateKey contains INTEGER(1) followed by OCTET STRING(32 bytes): 02 01 01 04 20 <32-byte scalar>
    const marker = [_]u8{ 0x02, 0x01, 0x01, 0x04, 0x20 };
    const pos = std.mem.indexOf(u8, der, &marker) orelse return error.Corrupt;
    if (pos + marker.len + 32 > der.len) return error.Corrupt;
    var scalar: [32]u8 = der[pos + marker.len ..][0..32].*;
    defer crypto.secureZero(u8, &scalar);
    const sk = EcdsaP256.SecretKey.fromBytes(scalar) catch return error.Corrupt;
    const kp = EcdsaP256.KeyPair.fromSecretKey(sk) catch return error.Corrupt;
    return .{ .p256 = kp };
}

// ---------------------------------------------------------------------------
// RFC 8446 ClientHello Parser (total, bounded, fuzz-tested)
// ---------------------------------------------------------------------------

pub const ParsedClientHello = struct {
    session_id_buf: [32]u8 = @splat(0),
    session_id_len: u8 = 0,
    supports_tls13: bool = false,
    chosen_cipher: ?Cipher = null,
    client_x25519_pub: ?[32]u8 = null,
    offers_http11_alpn: bool = false,

    pub fn sessionId(self: *const ParsedClientHello) []const u8 {
        return self.session_id_buf[0..self.session_id_len];
    }
};

/// Parse a TLS 1.3 ClientHello handshake body (bytes AFTER the 4-byte Handshake header).
pub fn parseClientHelloBody(body: []const u8) ?ParsedClientHello {
    var out: ParsedClientHello = .{};
    var pos: usize = 0;

    // legacy_version (2) + random (32)
    if (body.len < 34) return null;
    pos += 34;

    // legacy_session_id<0..32>
    if (pos >= body.len) return null;
    const sid_len = body[pos];
    pos += 1;
    if (sid_len > 32 or pos + sid_len > body.len) return null;
    @memcpy(out.session_id_buf[0..sid_len], body[pos..][0..sid_len]);
    out.session_id_len = sid_len;
    pos += sid_len;

    // cipher_suites<2..2^16-2>
    if (pos + 2 > body.len) return null;
    const cs_len = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (cs_len == 0 or (cs_len & 1) != 0 or pos + cs_len > body.len) return null;
    var ci: usize = 0;
    while (ci < cs_len) : (ci += 2) {
        const cs = std.mem.readInt(u16, body[pos + ci ..][0..2], .big);
        if (cs == @backingInt(Cipher.aes_128_gcm_sha256)) {
            if (out.chosen_cipher == null) out.chosen_cipher = .aes_128_gcm_sha256;
        } else if (cs == @backingInt(Cipher.chacha20_poly1305_sha256)) {
            if (out.chosen_cipher == null) out.chosen_cipher = .chacha20_poly1305_sha256;
        }
    }
    pos += cs_len;

    // legacy_compression_methods<1..2^8-1>
    if (pos >= body.len) return null;
    const comp_len = body[pos];
    pos += 1;
    if (comp_len == 0 or pos + comp_len > body.len) return null;
    pos += comp_len;

    // extensions<0..2^16-1>
    if (pos + 2 > body.len) return null;
    const ext_total = std.mem.readInt(u16, body[pos..][0..2], .big);
    pos += 2;
    if (pos + ext_total > body.len) return null;
    const ext_end = pos + ext_total;

    while (pos + 4 <= ext_end) {
        const ext_type = std.mem.readInt(u16, body[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, body[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > ext_end) return null;
        const ed = body[pos..][0..ext_len];
        pos += ext_len;

        switch (ext_type) {
            // supported_versions (43): length (1) + list of u16 versions
            43 => {
                if (ed.len >= 3 and ed[0] + 1 == ed.len and (ed[0] & 1) == 0) {
                    var vi: usize = 1;
                    while (vi + 1 < ed.len) : (vi += 2) {
                        if (std.mem.readInt(u16, ed[vi..][0..2], .big) == 0x0304) {
                            out.supports_tls13 = true;
                        }
                    }
                }
            },
            // key_share (51): client_shares_len (2) + list of { group (2), key_len (2), key }
            51 => {
                if (ed.len >= 2) {
                    const ks_len = std.mem.readInt(u16, ed[0..2], .big);
                    if (2 + ks_len <= ed.len) {
                        var ki: usize = 2;
                        const kend = 2 + ks_len;
                        while (ki + 4 <= kend) {
                            const grp = std.mem.readInt(u16, ed[ki..][0..2], .big);
                            const klen = std.mem.readInt(u16, ed[ki + 2 ..][0..2], .big);
                            ki += 4;
                            if (ki + klen > kend) break;
                            if (grp == 0x001D and klen == 32) {
                                out.client_x25519_pub = ed[ki..][0..32].*;
                            }
                            ki += klen;
                        }
                    }
                }
            },
            // ALPN (16): list_len (2) + list of { len (1), proto }
            16 => {
                if (ed.len >= 2) {
                    const al_len = std.mem.readInt(u16, ed[0..2], .big);
                    if (2 + al_len <= ed.len) {
                        var ai: usize = 2;
                        const aend = 2 + al_len;
                        while (ai < aend) {
                            const plen = ed[ai];
                            ai += 1;
                            if (ai + plen > aend) break;
                            if (std.mem.eql(u8, ed[ai..][0..plen], "http/1.1")) {
                                out.offers_http11_alpn = true;
                            }
                            ai += plen;
                        }
                    }
                }
            },
            else => {},
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// RFC 8446 TLS 1.3 Server Connection (AEAD Record Framing + Key Schedule)
// ---------------------------------------------------------------------------

const TrafficKeys = struct {
    cipher: Cipher,
    key: [32]u8 = @splat(0),
    iv: [12]u8 = @splat(0),
    seq: u64 = 0,

    fn derive(cipher: Cipher, secret: [32]u8) TrafficKeys {
        var tk: TrafficKeys = .{ .cipher = cipher };
        switch (cipher) {
            .aes_128_gcm_sha256 => {
                const k = tls.hkdfExpandLabel(HkdfSha256, secret, "key", "", Aes128Gcm.key_length);
                @memcpy(tk.key[0..Aes128Gcm.key_length], &k);
            },
            .chacha20_poly1305_sha256 => {
                tk.key = tls.hkdfExpandLabel(HkdfSha256, secret, "key", "", ChaCha20Poly1305.key_length);
            },
        }
        tk.iv = tls.hkdfExpandLabel(HkdfSha256, secret, "iv", "", 12);
        return tk;
    }

    fn nextNonce(self: *TrafficKeys) [12]u8 {
        var nonce = self.iv;
        var seq_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_be, self.seq, .big);
        for (0..8) |i| nonce[4 + i] ^= seq_be[i];
        self.seq += 1;
        return nonce;
    }

    fn zeroize(self: *TrafficKeys) void {
        crypto.secureZero(u8, &self.key);
        crypto.secureZero(u8, &self.iv);
    }

    fn encryptRecord(
        self: *TrafficKeys,
        inner_type: u8,
        plaintext: []const u8,
        out_record: []u8,
    ) usize {
        const inner_len = plaintext.len + 1;
        const ct_len = inner_len + 16;
        out_record[0] = 23; // application_data
        out_record[1] = 0x03;
        out_record[2] = 0x03;
        std.mem.writeInt(u16, out_record[3..5], @intCast(ct_len), .big);

        const aad = out_record[0..5];
        const ct_slice = out_record[5..][0..inner_len];
        const tag_slice = out_record[5 + inner_len ..][0..16];

        // Copy plaintext + inner content type into staging buffer (or encrypt in place).
        @memcpy(ct_slice[0..plaintext.len], plaintext);
        ct_slice[plaintext.len] = inner_type;

        const nonce = self.nextNonce();
        switch (self.cipher) {
            .aes_128_gcm_sha256 => {
                var tag: [16]u8 = undefined;
                Aes128Gcm.encrypt(ct_slice, &tag, ct_slice, aad, nonce, self.key[0..16].*);
                tag_slice.* = tag;
            },
            .chacha20_poly1305_sha256 => {
                var tag: [16]u8 = undefined;
                ChaCha20Poly1305.encrypt(ct_slice, &tag, ct_slice, aad, nonce, self.key);
                tag_slice.* = tag;
            },
        }
        return 5 + ct_len;
    }

    fn decryptRecord(
        self: *TrafficKeys,
        record_hdr: [5]u8,
        ciphertext_with_tag: []const u8,
        out_plain: []u8,
    ) errors.Error!struct { inner_type: u8, payload_len: usize } {
        if (ciphertext_with_tag.len < 17) return error.Corrupt;
        const inner_len = ciphertext_with_tag.len - 16;
        if (inner_len > out_plain.len) return error.Corrupt;
        const ct = ciphertext_with_tag[0..inner_len];
        const tag: [16]u8 = ciphertext_with_tag[inner_len..][0..16].*;
        const dst = out_plain[0..inner_len];

        const nonce = self.nextNonce();
        switch (self.cipher) {
            .aes_128_gcm_sha256 => {
                Aes128Gcm.decrypt(dst, ct, tag, &record_hdr, nonce, self.key[0..16].*) catch return error.Corrupt;
            },
            .chacha20_poly1305_sha256 => {
                ChaCha20Poly1305.decrypt(dst, ct, tag, &record_hdr, nonce, self.key) catch return error.Corrupt;
            },
        }

        // RFC 8446 §5.4: strip trailing 0x00 padding bytes; last non-zero byte is inner ContentType!
        var end = inner_len;
        while (end > 0 and dst[end - 1] == 0) end -= 1;
        if (end == 0) return error.Corrupt;
        return .{ .inner_type = dst[end - 1], .payload_len = end - 1 };
    }
};

pub const Tls13Conn = struct {
    stream: Io.net.Stream,
    io: Io,
    c_app: TrafficKeys,
    s_app: TrafficKeys,
    cipher: Cipher,

    plain_buf: [tls.max_ciphertext_len]u8 = undefined,
    plain_pos: usize = 0,
    plain_len: usize = 0,
    eof: bool = false,

    pub fn deinit(self: *Tls13Conn) void {
        self.c_app.zeroize();
        self.s_app.zeroize();
        crypto.secureZero(u8, &self.plain_buf);
    }

    /// Perform complete server-side RFC 8446 TLS 1.3 handshake over `stream`.
    pub fn accept(gpa: Allocator, io: Io, stream: Io.net.Stream, id: *const ServerIdentity) errors.Error!Tls13Conn {
        errdefer stats.tls_handshakes_failed.inc();

        // 1. Read ClientHello TLS plaintext record.
        var rec_hdr: [5]u8 = undefined;
        try readExactRaw(stream, io, &rec_hdr);
        if (rec_hdr[0] != 22) return error.Corrupt; // must be Handshake (22)
        const rec_len = std.mem.readInt(u16, rec_hdr[3..5], .big);
        if (rec_len < 4 or rec_len > tls.max_ciphertext_inner_record_len) return error.Corrupt;

        const ch_rec = gpa.alloc(u8, rec_len) catch return error.OutOfMemory;
        defer gpa.free(ch_rec);
        try readExactRaw(stream, io, ch_rec);

        if (ch_rec[0] != @backingInt(tls.HandshakeType.client_hello)) return error.Corrupt;
        const ch_hs_len = (@as(usize, ch_rec[1]) << 16) | (@as(usize, ch_rec[2]) << 8) | ch_rec[3];
        if (4 + ch_hs_len != ch_rec.len) return error.Corrupt;

        const ch = parseClientHelloBody(ch_rec[4..]) orelse return error.Corrupt;
        if (!ch.supports_tls13) return error.NotSupported;
        const cipher = ch.chosen_cipher orelse return error.NotSupported;
        const client_pub = ch.client_x25519_pub orelse return error.NotSupported;

        // Transcript hash starts with exact ClientHello handshake message!
        var transcript = Sha256.init(.{});
        transcript.update(ch_rec);

        // 2. Generate ephemeral X25519 server keypair & shared secret.
        var eph_seed: [32]u8 = undefined;
        io.random(&eph_seed);
        defer crypto.secureZero(u8, &eph_seed);
        const srv_kp = X25519.KeyPair.generateDeterministic(eph_seed);
        var shared_secret = X25519.scalarmult(srv_kp.secret_key, client_pub) catch return error.Corrupt;
        defer crypto.secureZero(u8, &shared_secret);

        // 3. Build & send ServerHello.
        var sh_msg: std.ArrayList(u8) = .empty;
        defer sh_msg.deinit(gpa);
        var srv_rand: [32]u8 = undefined;
        io.random(&srv_rand);
        // Reserve 4-byte handshake header.
        sh_msg.appendSlice(gpa, &.{ @backingInt(tls.HandshakeType.server_hello), 0, 0, 0 }) catch return error.OutOfMemory;
        sh_msg.appendSlice(gpa, &.{ 0x03, 0x03 }) catch return error.OutOfMemory; // legacy_version
        sh_msg.appendSlice(gpa, &srv_rand) catch return error.OutOfMemory;
        const sid = ch.sessionId();
        sh_msg.append(gpa, @intCast(sid.len)) catch return error.OutOfMemory;
        sh_msg.appendSlice(gpa, sid) catch return error.OutOfMemory;
        var cs_be: [2]u8 = undefined;
        std.mem.writeInt(u16, &cs_be, @backingInt(cipher), .big);
        sh_msg.appendSlice(gpa, &cs_be) catch return error.OutOfMemory;
        sh_msg.append(gpa, 0) catch return error.OutOfMemory; // compression = null

        // Extensions: supported_versions (6B) + key_share X25519 (40B) = 46 bytes!
        const sh_exts_len: u16 = 6 + 40;
        sh_msg.appendSlice(gpa, &.{ @intCast(sh_exts_len >> 8), @intCast(sh_exts_len & 0xFF) }) catch return error.OutOfMemory;
        // supported_versions (0x002B): len=2, version=0x0304
        sh_msg.appendSlice(gpa, &.{ 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04 }) catch return error.OutOfMemory;
        // key_share (0x0033): len=36, group=0x001D, key_len=32, pub(32)
        sh_msg.appendSlice(gpa, &.{ 0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20 }) catch return error.OutOfMemory;
        sh_msg.appendSlice(gpa, &srv_kp.public_key) catch return error.OutOfMemory;

        const sh_body_len = sh_msg.items.len - 4;
        sh_msg.items[1] = @intCast((sh_body_len >> 16) & 0xFF);
        sh_msg.items[2] = @intCast((sh_body_len >> 8) & 0xFF);
        sh_msg.items[3] = @intCast(sh_body_len & 0xFF);

        transcript.update(sh_msg.items);
        const hello_hash = transcript.peek();

        // 4. Derive RFC 8446 Handshake & Master Secrets!
        const zeroes: [32]u8 = @splat(0);
        const empty_hash = tls.emptyHash(Sha256);
        var early_secret = HkdfSha256.extract(&.{0}, &zeroes);
        defer crypto.secureZero(u8, &early_secret);
        var hs_derived = tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &empty_hash, 32);
        defer crypto.secureZero(u8, &hs_derived);
        var hs_secret = HkdfSha256.extract(&hs_derived, &shared_secret);
        defer crypto.secureZero(u8, &hs_secret);

        var c_hs_secret = tls.hkdfExpandLabel(HkdfSha256, hs_secret, "c hs traffic", &hello_hash, 32);
        var s_hs_secret = tls.hkdfExpandLabel(HkdfSha256, hs_secret, "s hs traffic", &hello_hash, 32);
        defer crypto.secureZero(u8, &c_hs_secret);
        defer crypto.secureZero(u8, &s_hs_secret);

        var c_hs_keys = TrafficKeys.derive(cipher, c_hs_secret);
        var s_hs_keys = TrafficKeys.derive(cipher, s_hs_secret);
        defer c_hs_keys.zeroize();
        defer s_hs_keys.zeroize();

        var s_fin_key = tls.hkdfExpandLabel(HkdfSha256, s_hs_secret, "finished", "", 32);
        var c_fin_key = tls.hkdfExpandLabel(HkdfSha256, c_hs_secret, "finished", "", 32);
        defer crypto.secureZero(u8, &s_fin_key);
        defer crypto.secureZero(u8, &c_fin_key);

        // 5. Build encrypted server handshake flight:
        //    EncryptedExtensions + Certificate + CertificateVerify + Finished
        var flight: std.ArrayList(u8) = .empty;
        defer flight.deinit(gpa);

        // 5a. EncryptedExtensions (with http/1.1 ALPN if offered)
        {
            const start = flight.items.len;
            if (ch.offers_http11_alpn) {
                // ext_total=15: ALPN(0x0010), len=11, list_len=9, proto_len=8, "http/1.1"
                flight.appendSlice(gpa, &.{
                    @backingInt(tls.HandshakeType.encrypted_extensions), 0,    0,    17,
                    0,                                                   15,   0x00, 0x10,
                    0x00,                                                0x0B, 0x00, 0x09,
                    0x08,                                                'h',  't',  't',
                    'p',                                                 '/',  '1',  '.',
                    '1',
                }) catch return error.OutOfMemory;
            } else {
                flight.appendSlice(gpa, &.{
                    @backingInt(tls.HandshakeType.encrypted_extensions), 0, 0, 2,
                    0,                                                   0,
                }) catch return error.OutOfMemory;
            }
            transcript.update(flight.items[start..]);
        }

        // 5b. Certificate message
        {
            const start = flight.items.len;
            var list_len: usize = 0;
            for (id.cert_chain) |c| list_len += 3 + c.len + 2;
            const body_len = 1 + 3 + list_len;
            flight.appendSlice(gpa, &.{
                @backingInt(tls.HandshakeType.certificate),
                @intCast((body_len >> 16) & 0xFF),
                @intCast((body_len >> 8) & 0xFF),
                @intCast(body_len & 0xFF),
                0, // empty certificate_request_context
                @intCast((list_len >> 16) & 0xFF),
                @intCast((list_len >> 8) & 0xFF),
                @intCast(list_len & 0xFF),
            }) catch return error.OutOfMemory;
            for (id.cert_chain) |c| {
                flight.appendSlice(gpa, &.{
                    @intCast((c.len >> 16) & 0xFF),
                    @intCast((c.len >> 8) & 0xFF),
                    @intCast(c.len & 0xFF),
                }) catch return error.OutOfMemory;
                flight.appendSlice(gpa, c) catch return error.OutOfMemory;
                flight.appendSlice(gpa, &.{ 0, 0 }) catch return error.OutOfMemory; // 0-len cert extensions
            }
            transcript.update(flight.items[start..]);
        }

        // 5c. CertificateVerify
        {
            const start = flight.items.len;
            const cv_hash = transcript.peek();
            var sign_input: [64 + 34 + 32]u8 = undefined;
            @memset(sign_input[0..64], ' ');
            const ctx_str = "TLS 1.3, server CertificateVerify\x00";
            @memcpy(sign_input[64..][0..ctx_str.len], ctx_str);
            @memcpy(sign_input[64 + ctx_str.len ..][0..32], &cv_hash);

            var sig_buf: [128]u8 = undefined;
            const sig = try id.key.signCertVerify(&sign_input, &sig_buf);
            const scheme = id.key.sigScheme();
            const body_len = 4 + sig.len;
            flight.appendSlice(gpa, &.{
                @backingInt(tls.HandshakeType.certificate_verify),
                @intCast((body_len >> 16) & 0xFF),
                @intCast((body_len >> 8) & 0xFF),
                @intCast(body_len & 0xFF),
                @intCast(scheme >> 8),
                @intCast(scheme & 0xFF),
                @intCast((sig.len >> 8) & 0xFF),
                @intCast(sig.len & 0xFF),
            }) catch return error.OutOfMemory;
            flight.appendSlice(gpa, sig) catch return error.OutOfMemory;
            transcript.update(flight.items[start..]);
        }

        // 5d. Server Finished
        {
            const start = flight.items.len;
            const pre_fin_hash = transcript.peek();
            var verify_data: [32]u8 = undefined;
            HmacSha256.create(&verify_data, &pre_fin_hash, &s_fin_key);
            flight.appendSlice(gpa, &.{ @backingInt(tls.HandshakeType.finished), 0, 0, 32 }) catch return error.OutOfMemory;
            flight.appendSlice(gpa, &verify_data) catch return error.OutOfMemory;
            transcript.update(flight.items[start..]);
        }

        // Derive Application Traffic Keys from transcript hash through Server Finished!
        const sf_hash = transcript.peek();
        var ap_derived = tls.hkdfExpandLabel(HkdfSha256, hs_secret, "derived", &empty_hash, 32);
        defer crypto.secureZero(u8, &ap_derived);
        var master_secret = HkdfSha256.extract(&ap_derived, &zeroes);
        defer crypto.secureZero(u8, &master_secret);

        var c_ap_secret = tls.hkdfExpandLabel(HkdfSha256, master_secret, "c ap traffic", &sf_hash, 32);
        var s_ap_secret = tls.hkdfExpandLabel(HkdfSha256, master_secret, "s ap traffic", &sf_hash, 32);
        defer crypto.secureZero(u8, &c_ap_secret);
        defer crypto.secureZero(u8, &s_ap_secret);

        var c_app = TrafficKeys.derive(cipher, c_ap_secret);
        errdefer c_app.zeroize();
        var s_app = TrafficKeys.derive(cipher, s_ap_secret);
        errdefer s_app.zeroize();

        // 6. Send ServerHello + optional CCS + Encrypted Server Flight!
        var wire_out: std.ArrayList(u8) = .empty;
        defer wire_out.deinit(gpa);
        wire_out.appendSlice(gpa, &.{
            22,                                       0x03,                              0x03,
            @intCast((sh_msg.items.len >> 8) & 0xFF), @intCast(sh_msg.items.len & 0xFF),
        }) catch return error.OutOfMemory;
        wire_out.appendSlice(gpa, sh_msg.items) catch return error.OutOfMemory;

        if (sid.len > 0) {
            // Middlebox compatibility ChangeCipherSpec
            wire_out.appendSlice(gpa, &.{ 20, 0x03, 0x03, 0x00, 0x01, 0x01 }) catch return error.OutOfMemory;
        }

        // Chunk flight into <= 16 KiB encrypted records.
        var fpos: usize = 0;
        var enc_rec: [tls.max_ciphertext_record_len]u8 = undefined;
        while (fpos < flight.items.len) {
            const chunk_len = @min(flight.items.len - fpos, tls.max_ciphertext_inner_record_len);
            const n = s_hs_keys.encryptRecord(22, flight.items[fpos..][0..chunk_len], &enc_rec);
            wire_out.appendSlice(gpa, enc_rec[0..n]) catch return error.OutOfMemory;
            fpos += chunk_len;
        }
        try writeAllRaw(stream, io, wire_out.items);

        // 7. Read Client Finished (skipping any middlebox ChangeCipherSpec).
        var expected_c_fin: [32]u8 = undefined;
        HmacSha256.create(&expected_c_fin, &sf_hash, &c_fin_key);

        var ct_buf: [tls.max_ciphertext_len]u8 = undefined;
        var dec_buf: [tls.max_ciphertext_len]u8 = undefined;
        while (true) {
            var chdr: [5]u8 = undefined;
            try readExactRaw(stream, io, &chdr);
            const clen = std.mem.readInt(u16, chdr[3..5], .big);
            if (clen > ct_buf.len) return error.Corrupt;
            try readExactRaw(stream, io, ct_buf[0..clen]);

            if (chdr[0] == 20) continue; // ignore middlebox ChangeCipherSpec
            if (chdr[0] != 23) return error.Corrupt;

            const dec = try c_hs_keys.decryptRecord(chdr, ct_buf[0..clen], &dec_buf);
            if (dec.inner_type == 21) return error.AuthRequired; // TLS alert from client
            if (dec.inner_type != 22) return error.Corrupt;
            const msg = dec_buf[0..dec.payload_len];
            if (msg.len != 36 or msg[0] != @backingInt(tls.HandshakeType.finished) or msg[1] != 0 or msg[2] != 0 or msg[3] != 32) {
                return error.Corrupt;
            }
            if (!crypto.timing_safe.eql([32]u8, msg[4..36].*, expected_c_fin)) {
                return error.AuthRequired;
            }
            break;
        }

        stats.tls_handshakes_ok.inc();
        return .{
            .stream = stream,
            .io = io,
            .c_app = c_app,
            .s_app = s_app,
            .cipher = cipher,
        };
    }

    pub fn writeAll(self: *Tls13Conn, data: []const u8) errors.Error!void {
        var enc_rec: [tls.max_ciphertext_record_len]u8 = undefined;
        var pos: usize = 0;
        while (pos < data.len) {
            const chunk_len = @min(data.len - pos, tls.max_ciphertext_inner_record_len);
            const n = self.s_app.encryptRecord(23, data[pos..][0..chunk_len], &enc_rec);
            try writeAllRaw(self.stream, self.io, enc_rec[0..n]);
            pos += chunk_len;
        }
    }

    pub fn read(self: *Tls13Conn, dst: []u8) errors.Error!usize {
        if (dst.len == 0) return 0;
        while (self.plain_pos >= self.plain_len) {
            if (self.eof) return 0;
            var hdr: [5]u8 = undefined;
            const got_hdr = try readExactOrEofRaw(self.stream, self.io, &hdr);
            if (!got_hdr) {
                self.eof = true;
                return 0;
            }
            const clen = std.mem.readInt(u16, hdr[3..5], .big);
            if (clen > tls.max_ciphertext_len) return error.Corrupt;
            var ct_buf: [tls.max_ciphertext_len]u8 = undefined;
            try readExactRaw(self.stream, self.io, ct_buf[0..clen]);

            if (hdr[0] == 20) continue; // ignore stray CCS
            if (hdr[0] == 21) {
                self.eof = true;
                return 0;
            }
            if (hdr[0] != 23) return error.Corrupt;

            const dec = try self.c_app.decryptRecord(hdr, ct_buf[0..clen], &self.plain_buf);
            switch (dec.inner_type) {
                23 => {
                    self.plain_pos = 0;
                    self.plain_len = dec.payload_len;
                },
                21 => {
                    // Alert (close_notify = 0, or fatal -> clean EOF)
                    self.eof = true;
                    return 0;
                },
                22 => continue, // ignore post-handshake messages (e.g. KeyUpdate/NewSessionTicket)
                else => return error.Corrupt,
            }
        }

        const avail = self.plain_len - self.plain_pos;
        const take = @min(avail, dst.len);
        @memcpy(dst[0..take], self.plain_buf[self.plain_pos..][0..take]);
        self.plain_pos += take;
        return take;
    }

    /// Best-effort TLS `close_notify` alert before TCP close.
    pub fn sendCloseNotify(self: *Tls13Conn) void {
        var enc_rec: [64]u8 = undefined;
        const n = self.s_app.encryptRecord(21, &tls.close_notify_alert, &enc_rec);
        writeAllRaw(self.stream, self.io, enc_rec[0..n]) catch {};
    }
};

fn readExactRaw(stream: Io.net.Stream, io: Io, dst: []u8) errors.Error!void {
    const ok = try readExactOrEofRaw(stream, io, dst);
    if (!ok) return error.ShortRead;
}

fn readExactOrEofRaw(stream: Io.net.Stream, io: Io, dst: []u8) errors.Error!bool {
    var total: usize = 0;
    while (total < dst.len) {
        var iov = [_][]u8{dst[total..]};
        const n = stream.read(io, &iov) catch return error.ConnectionLost;
        if (n == 0) return if (total == 0) false else error.ShortRead;
        total += n;
    }
    return true;
}

fn writeAllRaw(stream: Io.net.Stream, io: Io, data: []const u8) errors.Error!void {
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    w.interface.writeAll(data) catch return error.ConnectionLost;
    w.interface.flush() catch return error.ConnectionLost;
}

// ---------------------------------------------------------------------------
// Tests & Fuzz Targets (Real Loopback Zig std.crypto.tls.Client <-> Tls13Conn!)
// ---------------------------------------------------------------------------

const testing = std.testing;

test "tls13: self-signed P-256 X.509 v3 cert + full RFC 8446 handshake with Zig std.crypto.tls.Client" {
    const gpa = testing.allocator;
    const io = testing.io;

    const id = try ServerIdentity.generateSelfSigned(gpa, io, .{ 127, 0, 0, 1 });
    defer id.deinit();

    // Verify Zig's own X.509 parser accepts our generated DER certificate!
    const cert = std.crypto.Certificate{ .buffer = id.cert_chain[0], .index = 0 };
    const parsed = try cert.parse();
    try testing.expectEqual(std.crypto.Certificate.Version.v3, parsed.version);

    // Real loopback TCP listener + TLS 1.3 server thread!
    const addr = try Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    var srv = try addr.listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const Ctx = struct {
        srv: *Io.net.Server,
        id: *const ServerIdentity,
        gpa: Allocator,
        io: Io,
        failed: std.atomic.Value(bool) = .init(false),
    };
    var ctx: Ctx = .{ .srv = &srv, .id = id, .gpa = gpa, .io = io };

    const t = try std.Thread.spawn(.{}, struct {
        fn run(c: *Ctx) void {
            const s = c.srv.accept(c.io) catch {
                c.failed.store(true, .release);
                return;
            };
            defer s.close(c.io);
            var conn = Tls13Conn.accept(c.gpa, c.io, s, c.id) catch {
                c.failed.store(true, .release);
                return;
            };
            defer conn.deinit();
            var buf: [64]u8 = undefined;
            const n = conn.read(&buf) catch {
                c.failed.store(true, .release);
                return;
            };
            if (!std.mem.eql(u8, buf[0..n], "PING-TLS13")) {
                c.failed.store(true, .release);
                return;
            }
            conn.writeAll("PONG-TLS13-OK!") catch {
                c.failed.store(true, .release);
                return;
            };
            conn.sendCloseNotify();
        }
    }.run, .{&ctx});
    defer t.join();

    // Real Zig std.crypto.tls.Client connecting to our pure-Zig TLS 1.3 server!
    const connect_addr = try Io.net.IpAddress.parseIp4("127.0.0.1", port);
    const cstream = try connect_addr.connect(io, .{ .mode = .stream });
    defer cstream.close(io);

    var net_rbuf: [tls.Client.min_buffer_len]u8 = undefined;
    var net_wbuf: [tls.Client.min_buffer_len]u8 = undefined;
    var net_r = cstream.reader(io, &net_rbuf);
    var net_w = cstream.writer(io, &net_wbuf);

    var tls_rbuf: [tls.Client.min_buffer_len]u8 = undefined;
    var tls_wbuf: [tls.Client.min_buffer_len]u8 = undefined;
    var client = try tls.Client.init(&net_r.interface, &net_w.interface, .{
        .host = .{ .explicit = "localhost" },
        .ca = .self_signed,
        .read_buffer = &tls_rbuf,
        .write_buffer = &tls_wbuf,
        .entropy = blk: {
            var e: [tls.Client.Options.entropy_len]u8 = undefined;
            io.random(&e);
            break :blk &e;
        },
        .realtime_now = Io.Timestamp.fromNanoseconds(1_767_120_000 * std.time.ns_per_s),
    });

    try client.writer.writeAll("PING-TLS13");
    try client.writer.flush();
    try net_w.interface.flush();

    var resp: [64]u8 = undefined;
    const rn = try client.reader.readSliceShort(&resp);
    try testing.expectEqualStrings("PONG-TLS13-OK!", resp[0..rn]);
    try testing.expect(!ctx.failed.load(.acquire));
}

test "tls13: PEM cert + 0600 Ed25519 PKCS#8 key loader succeeds and refuses 0644 world-readable key" {
    const gpa = testing.allocator;
    const io = testing.io;

    const self_id = try ServerIdentity.generateSelfSigned(gpa, io, null);
    defer self_id.deinit();

    // Base64-encode our DER cert as PEM.
    const cert_b64_len = std.base64.standard.Encoder.calcSize(self_id.cert_chain[0].len);
    const cert_b64 = try gpa.alloc(u8, cert_b64_len);
    defer gpa.free(cert_b64);
    _ = std.base64.standard.Encoder.encode(cert_b64, self_id.cert_chain[0]);
    const cert_pem = try std.fmt.allocPrint(gpa, "-----BEGIN CERTIFICATE-----\n{s}\n-----END CERTIFICATE-----\n", .{cert_b64});
    defer gpa.free(cert_pem);

    // Build canonical PKCS#8 DER for an Ed25519 key (16-byte header + 32-byte seed = 48 bytes).
    var pkcs8_ed: [48]u8 = .{
        0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        0,    0,    0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,
    };
    io.random(pkcs8_ed[16..48]);
    var key_b64: [64]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&key_b64, &pkcs8_ed);
    const key_pem = try std.fmt.allocPrint(gpa, "-----BEGIN PRIVATE KEY-----\n{s}\n-----END PRIVATE KEY-----\n", .{key_b64});
    defer gpa.free(key_pem);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root_abs);

    const cert_path = try std.fmt.allocPrint(gpa, "{s}/srv.crt", .{root_abs});
    defer gpa.free(cert_path);
    const key_ok = try std.fmt.allocPrint(gpa, "{s}/srv.key", .{root_abs});
    defer gpa.free(key_ok);
    const key_bad = try std.fmt.allocPrint(gpa, "{s}/bad.key", .{root_abs});
    defer gpa.free(key_bad);

    try writeTmpFileMode(cert_path, cert_pem, 0o644);
    try writeTmpFileMode(key_ok, key_pem, 0o600);
    try writeTmpFileMode(key_bad, key_pem, 0o644);

    // 1. 0644 private key MUST be refused fail-closed!
    try testing.expectError(error.PermissionDenied, ServerIdentity.loadPemFiles(gpa, cert_path, key_bad));

    // 2. 0600 private key loads cleanly as Ed25519!
    const loaded = try ServerIdentity.loadPemFiles(gpa, cert_path, key_ok);
    defer loaded.deinit();
    try testing.expectEqual(@as(usize, 1), loaded.cert_chain.len);
    try testing.expectEqual(@as(u16, 0x0807), loaded.key.sigScheme());
}

fn writeTmpFileMode(path: []const u8, data: []const u8, mode: linux.mode_t) !void {
    var pz: [linux.PATH_MAX]u8 = undefined;
    @memcpy(pz[0..path.len], path);
    pz[path.len] = 0;
    const fd_rc = linux.openat(linux.AT.FDCWD, @ptrCast(&pz), .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, mode);
    if (linux.errno(fd_rc) != .SUCCESS) return error.Unexpected;
    const fd: linux.fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);
    _ = linux.fchmod(fd, mode);
    _ = linux.write(fd, data.ptr, data.len);
}

fn tlsParsersFuzz(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    _ = parseClientHelloBody(buf[0..len]);
    if (parsePrivateKeyPem(testing.allocator, buf[0..len])) |k| {
        var mk = k;
        mk.zeroize();
    } else |_| {}
}

test "fuzz: TLS 1.3 ClientHello and PEM/DER private key decoders are total" {
    try fuzzkit.fuzz({}, tlsParsersFuzz, .{
        .corpus = &.{
            fuzzkit.slice(&.{ 0x03, 0x03, 0, 0, 0, 0 }),
            fuzzkit.slice("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
        },
    });
}
