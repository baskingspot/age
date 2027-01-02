const std = @import("std");
const Build = std.Build;

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const crypto_dep = b.dependency("crypto", .{ .target = target, .optimize = optimize });
    const stdx_dep = b.dependency("stdx", .{ .target = target, .optimize = optimize });

    const mod = b.addModule("age", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "crypto", .module = crypto_dep.module("crypto") },
            .{ .name = "stdx", .module = stdx_dep.module("stdx") },
        },
    });

    if (b.pkg_hash.len != 0) return;

    const cli_dep = b.dependencyLazy("cli", .{
        .target = target,
        .optimize = optimize,
    }) catch null;
    if (cli_dep) |cli| {
        const exe = b.addExecutable(.{
            .name = "age",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "age", .module = mod },
                    .{ .name = "cli", .module = cli.module("cli") },
                    .{ .name = "stdx", .module = stdx_dep.module("stdx") },
                },
            }),
        });
        b.installArtifact(exe);

        const keygen = b.addExecutable(.{
            .name = "age-keygen",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/keygen.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "age", .module = mod },
                    .{ .name = "cli", .module = cli.module("cli") },
                    .{ .name = "stdx", .module = stdx_dep.module("stdx") },
                },
            }),
        });
        b.installArtifact(keygen);

        const run_step = b.step("run", "Run the age CLI");
        const run_cmd = b.addRunArtifact(exe);
        run_cmd.step.dependOn(b.getInstallStep());
        run_cmd.addPassthruArgs();
        run_step.dependOn(&run_cmd.step);
    }

    const testingx_dep = b.dependencyLazy("testingx", .{ .target = target }) catch null;
    const test_runner: ?Build.Step.Compile.TestRunner = if (testingx_dep) |dep|
        .{ .path = dep.path("src/runner.zig"), .mode = .simple }
    else
        null;

    const mod_tests = b.addTest(.{ .root_module = mod, .test_runner = test_runner });
    const run_mod_tests = b.addRunArtifact(mod_tests);
    run_mod_tests.addPassthruArgs();

    const testkit_mod = b.createModule(.{
        .root_source_file = b.path("tests/testkit.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "age", .module = mod },
            .{ .name = "testkit_vectors", .module = b.createModule(.{
                .root_source_file = b.path("testkit/vectors.zig"),
                .target = target,
                .optimize = optimize,
            }) },
        },
    });
    const testkit_tests = b.addTest(.{ .root_module = testkit_mod, .test_runner = test_runner });
    const run_testkit = b.addRunArtifact(testkit_tests);
    run_testkit.addPassthruArgs();

    const guide_mod = b.createModule(.{
        .root_source_file = b.path("docs/examples/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "age", .module = mod }},
    });
    const guide_tests = b.addTest(.{
        .root_module = guide_mod,
        .test_runner = test_runner,
    });
    const run_guide_tests = b.addRunArtifact(guide_tests);
    run_guide_tests.addPassthruArgs();

    const test_step = b.step(
        "test",
        "Run unit tests, the C2SP test vectors, and the guide examples",
    );
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_testkit.step);
    test_step.dependOn(&run_guide_tests.step);

    if (cli_dep) |cli| {
        const keygen_mod = b.createModule(.{
            .root_source_file = b.path("src/keygen.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "age", .module = mod },
                .{ .name = "cli", .module = cli.module("cli") },
                .{ .name = "stdx", .module = stdx_dep.module("stdx") },
            },
        });
        const keygen_tests = b.addTest(.{ .root_module = keygen_mod, .test_runner = test_runner });
        const run_keygen_tests = b.addRunArtifact(keygen_tests);
        run_keygen_tests.addPassthruArgs();
        test_step.dependOn(&run_keygen_tests.step);
    }
}
