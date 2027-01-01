// ©AngelaMos | 2026
// build.zig
//
// Builds libhsm.so and has the steps for its tests and for the smoke run
//
// A plain zig build makes a Debug library, --release the ReleaseSafe one that ships.
// Zig 0.17.1 does not apply pkcs11.map to a Debug library, and there only the line
// sanitize_c = .trap keeps 34 symbols of the UBSan runtime out of the exports. The test
// step compiles only what a test reaches. That leaves out parts of the library: all of
// main.zig, util.zig, src/api, env.zig, lock.zig and state.zig, and functions like
// save() in token.zig. A wrong type there only shows in zig build and the smoke step.
//
// Connects to:
//   main.zig - root of the library, which links libcrypto for RSA
//   pkcs11.map - version script that exports C_GetFunctionList and nothing else
//   shim.h - leads translate-c to the OASIS headers for abi_test.zig
//   abi_test.zig, test_all.zig - the two programs of the test step
//   smoke.zig - loads the library that the install step has put into zig-out

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .safe });

    const lib = b.addLibrary(.{
        .name = "hsm",
        .linkage = .dynamic,
        .version = .{ .major = 0, .minor = 1, .patch = 0 },
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .sanitize_c = .trap,
        }),
    });
    lib.root_module.linkSystemLibrary("crypto", .{});
    lib.setVersionScript(b.path("pkcs11.map"));
    b.installArtifact(lib);

    const ck_module = b.createModule(.{
        .root_source_file = b.path("src/ck.zig"),
        .target = target,
        .optimize = optimize,
    });

    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("vendor/pkcs11/shim.h"),
        .target = target,
        .optimize = optimize,
    });
    translate_c.addIncludePath(b.path("vendor/pkcs11"));
    const p11c_module = translate_c.createModule();

    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/abi_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "ck", .module = ck_module },
                .{ .name = "p11c", .module = p11c_module },
            },
        }),
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run ABI and unit tests");
    test_step.dependOn(&run_tests.step);

    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test_all.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    unit_tests.root_module.linkSystemLibrary("crypto", .{});
    const run_unit_tests = b.addRunArtifact(unit_tests);
    test_step.dependOn(&run_unit_tests.step);

    const smoke = b.addExecutable(.{
        .name = "smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/smoke.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "ck", .module = ck_module },
            },
        }),
    });
    const run_smoke = b.addRunArtifact(smoke);
    run_smoke.step.dependOn(b.getInstallStep());
    run_smoke.addPassthruArgs();
    const smoke_step = b.step("smoke", "Load the built .so via dlopen and exercise the Cryptoki ABI");
    smoke_step.dependOn(&run_smoke.step);
}
