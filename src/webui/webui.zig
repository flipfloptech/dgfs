//! Embedded Web Management Console & Global POSIX File Manager (`src/webui/`).

pub const http = @import("http.zig");
pub const auth = @import("auth.zig");
pub const tls = @import("tls.zig");
pub const server = @import("server.zig");

pub const AuthManager = auth.AuthManager;
pub const WebServer = server.WebServer;

test {
    _ = http;
    _ = auth;
    _ = tls;
    _ = server;
}
