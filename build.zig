//! dgfs build graph.
//!
//! Two build profiles (charter §11):
//!   - `gate` (default): ReleaseSafe + thin LTO for the `dgfs` binary;
//!     tests default to Debug so the lock-order rail and fiber-stack canary
//!     stay armed.
//!   - `dist`: ReleaseSafe + fat LTO, debug info split into `dgfs.debug`
//!     with `.gnu_debuglink` via `zig build -Dprofile=dist dist`.
//!
//! Steps:
//!   zig build          — build and install `dgfs`
//!   zig build run      — run `dgfs` with passthrough args
//!   zig build test     — run unit, model, and fuzz-mirror tests
//!   zig build rails    — run static-rail convention checks
//!   zig build fmt      — check formatting (`zig fmt --check`)
//!   zig build gate     — fmt + test + rails (the per-commit gate)
//!   zig build dist     — dist artifact + split debug info (requires -Dprofile=dist)

const std = @import("std");

const Profile = enum { gate, dist };
const train_version = "0.1.0";

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const profile = b.option(
        Profile,
        "profile",
        "Build profile: gate (default, ReleaseSafe + thin LTO) or dist (ReleaseSafe + fat LTO + split debug)",
    ) orelse .gate;

    const explicit_optimize: ?std.builtin.Optimize = b.option(
        std.builtin.Optimize,
        "optimize",
        "Optimize mode for every artifact (default: binary ReleaseSafe, tests Debug)",
    ) orelse switch (b.graph.release_mode) {
        .off => null,
        .any, .safe => .safe,
        .fast => .fast,
        .small => .small,
    };
    const optimize: std.builtin.Optimize = explicit_optimize orelse .debug;
    const exe_optimize: std.builtin.Optimize = explicit_optimize orelse .safe;
    const release_gate = b.option(bool, "release-gate", "Release-gate mode: environment skips fail the gate") orelse false;
    const test_filters = b.option([]const []const u8, "test-filter", "Only run tests whose names contain this text (repeatable)") orelse &.{};

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "profile", @tagName(profile));
    build_options.addOption([]const u8, "train", train_version);
    build_options.addOption([]const u8, "git_commit", gitCommit(b));
    const build_options_mod = build_options.createModule();

    const gfs_mod = libraryModule(b, target, optimize, true);
    const gfs_exe_mod = if (exe_optimize == optimize) gfs_mod else libraryModule(b, target, exe_optimize, false);

    // ---- the one CLI binary (charter §9) ----
    const exe = b.addExecutable(.{
        .name = "dgfs",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = exe_optimize,
            .imports = &.{
                .{ .name = "gfs", .module = gfs_exe_mod },
                .{ .name = "build_options", .module = build_options_mod },
            },
        }),
    });
    if (target.result.os.tag == .linux) {
        exe.lto = switch (profile) {
            .gate => .thin,
            .dist => .full,
        };
    }
    b.installArtifact(exe);

    const run_step = b.step("run", "Run the dgfs binary");
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    run_step.dependOn(&run_cmd.step);

    // ---- Direct-Bypass C Client SDK (`libdgfs.so` + `sdk/dgfs.h`, charter §12 Rung 10) ----
    const sdk_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "dgfs",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/sdk_lib.zig"),
            .target = target,
            .optimize = exe_optimize,
            .link_libc = true,
        }),
    });
    const sdk_step = b.step("sdk", "Build libdgfs.so C Client SDK and install sdk/dgfs.h");
    sdk_step.dependOn(&b.addInstallArtifact(sdk_lib, .{}).step);
    sdk_step.dependOn(&b.addInstallHeaderFile(b.path("sdk/dgfs.h"), "dgfs.h").step);

    // ---- unit, model, and fuzz-mirror tests ----
    const unit_tests = b.addTest(.{
        .name = "dgfs-unit",
        .root_module = gfs_mod,
        .filters = test_filters,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    if (release_gate) run_unit_tests.setEnvironmentVariable("GFS_TEST_RELEASE_GATE", "1");
    if (b.graph.environ_map.get("GFS_TEST_FUZZ_REPLAY")) |p| {
        run_unit_tests.setEnvironmentVariable("GFS_TEST_FUZZ_REPLAY", p);
    }
    const test_step = b.step("test", "Run unit, model, and fuzz-mirror tests");
    test_step.dependOn(&run_unit_tests.step);

    // ---- static rails (charter §1.6, §11) ----
    const rails_tests = b.addTest(.{
        .name = "dgfs-rails",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/rails.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "gfs", .module = gfs_mod },
            },
        }),
    });
    const run_rails_tests = b.addRunArtifact(rails_tests);
    if (release_gate) run_rails_tests.setEnvironmentVariable("GFS_TEST_RELEASE_GATE", "1");
    run_rails_tests.setCwd(b.path("."));
    const rails_step = b.step("rails", "Run static-rail convention tests");
    rails_step.dependOn(&run_rails_tests.step);

    // ---- fmt check ----
    const fmt_step = b.step("fmt", "Check formatting (zig fmt --check)");
    const fmt = b.addFmt(.{
        .paths = &.{ b.path("build.zig"), b.path("src"), b.path("tests") },
        .check = true,
    });
    fmt_step.dependOn(&fmt.step);

    // ---- per-commit gate ----
    const gate_step = b.step("gate", "fmt + unit tests + static rails (per-commit gate)");
    gate_step.dependOn(fmt_step);
    gate_step.dependOn(test_step);
    gate_step.dependOn(rails_step);

    // ---- dist: split debug info with .gnu_debuglink ----
    const dist_step = b.step("dist", "Install dist artifact and split debug info (requires -Dprofile=dist)");
    if (profile == .dist) {
        const keep_debug = b.addSystemCommand(&.{ "objcopy", "--only-keep-debug" });
        keep_debug.addFileArg(exe.getEmittedBin());
        const debug_file = keep_debug.addOutputFileArg("dgfs.debug");
        const strip_link = b.addSystemCommand(&.{ "objcopy", "--strip-debug" });
        strip_link.addPrefixedFileArg("--add-gnu-debuglink=", debug_file);
        strip_link.addFileArg(exe.getEmittedBin());
        const stripped = strip_link.addOutputFileArg("dgfs");
        dist_step.dependOn(&b.addInstallBinFile(stripped, "dgfs").step);
        dist_step.dependOn(&b.addInstallBinFile(debug_file, "dgfs.debug").step);
    } else {
        const refuse = b.addFail("the dist step requires -Dprofile=dist");
        dist_step.dependOn(&refuse.step);
    }
}

fn libraryModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.Optimize, public: bool) *std.Build.Module {
    const options: std.Build.Module.CreateOptions = .{
        .root_source_file = b.path("src/gfs.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    };
    return if (public) b.addModule("gfs", options) else b.createModule(options);
}

fn gitCommit(b: *std.Build) []const u8 {
    var code: u8 = 0;
    const out = b.runAllowFail(&.{ "git", "rev-parse", "--short=12", "HEAD" }, &code, .ignore) catch return "uncommitted";
    if (code != 0) return "uncommitted";
    return std.mem.trim(u8, out, " \r\n\t");
}
