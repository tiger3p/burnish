const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const bundle_models = b.option(bool, "bundle_models", "Bundle bmo-ko-models weights into the plugin library (default: true)") orelse true;

    const bmo_dep = b.dependency("bmo_ko", .{
        .target = target,
        .optimize = optimize,
        .bundle_models = bundle_models,
    });
    const bmo_mod = bmo_dep.module("bmo");

    const plugin_mod = b.createModule(.{
        .root_source_file = b.path("src/plugin.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    plugin_mod.addImport("bmo", bmo_mod);

    // Ensure `dlopen` from any working directory resolves the sibling `libbmo` next to `libburnish_bmo_ko`.
    switch (target.result.os.tag) {
        .macos => plugin_mod.addRPathSpecial("@loader_path"),
        .linux => plugin_mod.addRPathSpecial("$ORIGIN"),
        else => {},
    }

    const lib = b.addLibrary(.{
        .name = "burnish_bmo_ko",
        .linkage = .dynamic,
        .root_module = plugin_mod,
    });
    b.installArtifact(lib);

    // Co-install prebuilt `libbmo` alongside `libburnish_bmo_ko` in `zig-out/lib/`.
    const os_tag = target.result.os.tag;
    const arch = target.result.cpu.arch;
    const bin_dep_name: ?[]const u8 = switch (os_tag) {
        .macos => if (arch == .aarch64) "bmo_macos_arm64" else null,
        .linux => switch (arch) {
            .x86_64 => "bmo_linux_x86_64",
            .aarch64 => "bmo_linux_arm64",
            else => null,
        },
        .windows => if (arch == .x86_64) "bmo_windows_x86_64" else null,
        else => null,
    };
    const bmo_lib_filename: ?[]const u8 = switch (os_tag) {
        .macos => "libbmo.dylib",
        .linux => "libbmo.so",
        .windows => "bmo.dll",
        else => null,
    };
    if (bin_dep_name) |dname| {
        if (bmo_lib_filename) |fname| {
            if (bmo_dep.builder.lazyDependency(dname, .{})) |bin_dep| {
                const inst = b.addInstallLibFile(
                    bin_dep.path(b.fmt("lib/{s}", .{fname})),
                    fname,
                );
                b.getInstallStep().dependOn(&inst.step);
            }
        }
    }

    const unit_tests = b.addTest(.{
        .root_module = plugin_mod,
    });
    const run_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run burnish-bmo-ko plugin unit tests");
    test_step.dependOn(&run_tests.step);
}
