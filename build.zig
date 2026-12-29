const std = @import("std");

const test_c_plugins = [_]struct { name: []const u8, source: []const u8 }{
    .{ .name = "burnish_test_query_plugin", .source = "testdata/plugins/sample_query_plugin.c" },
    .{ .name = "burnish_test_bad_abi_plugin", .source = "testdata/plugins/bad_abi_plugin.c" },
    .{ .name = "wimble_test_tokenizer_plugin", .source = "testdata/plugins/sample_tokenizer_plugin.c" },
    .{ .name = "wimble_test_bad_abi_tokenizer_plugin", .source = "testdata/plugins/bad_abi_tokenizer_plugin.c" },
};

fn linkOpenSsl(mod: *std.Build.Module) void {
    mod.linkSystemLibrary("ssl", .{ .use_pkg_config = .force });
    mod.linkSystemLibrary("crypto", .{ .use_pkg_config = .force });
}

fn linkProductRuntimeDeps(
    b: *std.Build,
    mod: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    zstd_lib: ?*std.Build.Step.Compile,
    with_apple_marker: bool,
) void {
    linkOpenSsl(mod);
    if (zstd_lib) |lib| mod.linkLibrary(lib);
    if (with_apple_marker and target.result.os.tag == .macos) {
        mod.addCSourceFile(.{ .file = b.path("src/runtime/observation/apple_marker.c"), .flags = &.{} });
    }
}

fn addTestCPluginInstall(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    name: []const u8,
    source: []const u8,
) *std.Build.Step.InstallArtifact {
    const plugin = b.addLibrary(.{
        .linkage = .dynamic,
        .name = name,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    plugin.root_module.addIncludePath(b.path("include"));
    plugin.root_module.addCSourceFile(.{ .file = b.path(source), .flags = &.{ "-std=c99", "-Wall", "-Wextra" } });
    return b.addInstallArtifact(plugin, .{ .dest_dir = .{ .override = .{ .custom = "test-plugins" } } });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    // Linux ELF requires PIC when linking dynamic system libraries (`libssl`/`libcrypto`).
    const linux_pic: ?bool = if (target.result.os.tag == .linux) true else null;
    const debugger = b.option(bool, "debugger", "Preserve LLVM frames and error return traces for CLI debugging") orelse false;
    const strip = b.option(bool, "strip", "Omit DWARF debug info to reduce release build memory and binary size") orelse false;
    const strip_opt: ?bool = if (strip and !debugger) true else null;
    const test_filters = b.option([]const []const u8, "test-filter", "Run tests whose names contain any provided filter") orelse &.{};
    const dst_seeds = b.option(u64, "seeds", "Stage 1 Raft Core DST seed count for test-raft-dst (default: 100)") orelse 100;
    const dst_host_seeds = b.option(u64, "host-seeds", "Stage 2 RaftHost+SharedWal+HLC DST seed count for test-raft-dst (default: 32)") orelse 32;
    const dst_single_seed = b.option(u64, "seed", "Reproduce one exact deterministic DST seed (0 = run seeds range)") orelse 0;

    const wimble_dep = b.dependency("wimble", .{
        .target = target,
        .optimize = optimize,
    });
    const wimble_mod = wimble_dep.module("wimble");
    const wimble_kernel_mod = wimble_dep.module("wimble_kernel");

    const client_module = b.addModule("burnish_client", .{ .root_source_file = b.path("src/client.zig"), .target = target, .optimize = optimize, .link_libc = true, .pic = linux_pic, .strip = strip_opt });
    linkOpenSsl(client_module);

    // Standalone HTTP/JSON gateway consumes ONLY `burnish_client` (zero Core/product imports).
    const http_gateway_module = b.addModule("http_gateway", .{
        .root_source_file = b.path("src/http_gateway/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = linux_pic,
        .strip = strip_opt,
        .imports = &.{.{ .name = "burnish_client", .module = client_module }},
    });
    const heap_tune_module = b.createModule(.{
        .root_source_file = b.path("src/runtime/heap_tune.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = linux_pic,
        .strip = strip_opt,
    });
    const http_gateway_exe = b.addExecutable(.{
        .name = "burnish-http",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/http_gateway/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .strip = strip_opt,
            .imports = &.{
                .{ .name = "burnish_client", .module = client_module },
                .{ .name = "http_gateway", .module = http_gateway_module },
                .{ .name = "heap_tune", .module = heap_tune_module },
            },
        }),
    });
    const install_http_gateway = b.addInstallArtifact(http_gateway_exe, .{});
    b.getInstallStep().dependOn(&install_http_gateway.step);
    b.step("http-gateway", "Build and install the standalone burnish-http REST/JSON gateway").dependOn(&install_http_gateway.step);

    const http_gateway_tests = b.addTest(.{
        .filters = test_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/http_gateway/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .imports = &.{.{ .name = "burnish_client", .module = client_module }},
        }),
    });
    const run_http_gateway_tests = b.addRunArtifact(http_gateway_tests);
    b.step("test-http", "Run standalone HTTP/JSON gateway DSL, codec, and parser tests").dependOn(&run_http_gateway_tests.step);

    const c_client_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "burnish_client",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_client/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .strip = strip_opt,
            .imports = &.{
                .{ .name = "burnish_client", .module = client_module },
            },
        }),
    });
    c_client_lib.installHeader(b.path("include/burnish_client.h"), "burnish_client.h");
    b.installFile("include/burnish_plugin.h", "include/burnish_plugin.h");
    b.installFile("include/wimble_tokenizer_plugin.h", "include/wimble_tokenizer_plugin.h");
    const install_c_client = b.addInstallArtifact(c_client_lib, .{});
    b.getInstallStep().dependOn(&install_c_client.step);
    b.step("c-client", "Build and install libburnish_client shared library and C header").dependOn(&install_c_client.step);

    const c_client_tests = b.addTest(.{
        .filters = test_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_client/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .imports = &.{
                .{ .name = "burnish_client", .module = client_module },
            },
        }),
    });
    const run_c_client_tests = b.addRunArtifact(c_client_tests);
    b.step("test-c-client", "Run libburnish_client C ABI unit tests").dependOn(&run_c_client_tests.step);

    const process_usage = b.createModule(.{ .root_source_file = b.path("src/runtime/observation/process.zig"), .target = target, .optimize = optimize, .link_libc = true, .pic = linux_pic });
    const load = b.addExecutable(.{ .name = "burnish-load", .root_module = b.createModule(.{ .root_source_file = b.path("tools/performance/load.zig"), .target = target, .optimize = optimize, .pic = linux_pic, .imports = &.{ .{ .name = "burnish_client", .module = client_module }, .{ .name = "process_usage", .module = process_usage } } }) });
    b.step("performance-client", "Build and install the persistent native SDK diagnostic").dependOn(&b.addInstallArtifact(load, .{}).step);

    const fixture_source = b.createModule(.{ .root_source_file = b.path("tools/performance/source.zig"), .target = target, .optimize = optimize, .pic = linux_pic, .imports = &.{.{ .name = "burnish_client", .module = client_module }} });
    const fixture_exchange = b.createModule(.{ .root_source_file = b.path("tools/performance/exchange.zig"), .target = target, .optimize = optimize, .pic = linux_pic, .imports = &.{.{ .name = "burnish_client", .module = client_module }} });
    const wiki_import = b.addExecutable(.{ .name = "burnish-wiki-import", .root_module = b.createModule(.{ .root_source_file = b.path("tools/wiki/import.zig"), .target = target, .optimize = optimize, .pic = linux_pic, .imports = &.{ .{ .name = "burnish_client", .module = client_module }, .{ .name = "fixture_source", .module = fixture_source }, .{ .name = "fixture_exchange", .module = fixture_exchange }, .{ .name = "process_usage", .module = process_usage } } }) });
    b.step("wiki-import", "Build the offline wiki fixture SDK importer").dependOn(&b.addInstallArtifact(wiki_import, .{}).step);

    const zstd_lib: ?*std.Build.Step.Compile = if (b.lazyDependency("zstd", .{})) |zstd_dep| blk: {
        const zstd_mod = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
        });
        zstd_mod.addIncludePath(zstd_dep.path("lib"));
        zstd_mod.addIncludePath(zstd_dep.path("lib/common"));
        const is_x86_64 = target.result.cpu.arch == .x86_64;
        const zstd_flags: []const []const u8 = if (is_x86_64)
            &.{ "-O3", "-DZSTD_LEGACY_SUPPORT=0", "-DZSTD_DISABLE_ASM=0", "-fno-sanitize=undefined" }
        else
            &.{ "-O3", "-DZSTD_LEGACY_SUPPORT=0", "-DZSTD_DISABLE_ASM=1", "-fno-sanitize=undefined" };
        const zstd_sources = [_][]const u8{
            "lib/common/debug.c",
            "lib/common/entropy_common.c",
            "lib/common/error_private.c",
            "lib/common/fse_decompress.c",
            "lib/common/pool.c",
            "lib/common/threading.c",
            "lib/common/xxhash.c",
            "lib/common/zstd_common.c",
            "lib/compress/fse_compress.c",
            "lib/compress/hist.c",
            "lib/compress/huf_compress.c",
            "lib/compress/zstd_compress.c",
            "lib/compress/zstd_compress_literals.c",
            "lib/compress/zstd_compress_sequences.c",
            "lib/compress/zstd_compress_superblock.c",
            "lib/compress/zstd_double_fast.c",
            "lib/compress/zstd_fast.c",
            "lib/compress/zstd_lazy.c",
            "lib/compress/zstd_ldm.c",
            "lib/compress/zstd_opt.c",
            "lib/compress/zstd_preSplit.c",
            "lib/compress/zstdmt_compress.c",
            "lib/decompress/huf_decompress.c",
            "lib/decompress/zstd_ddict.c",
            "lib/decompress/zstd_decompress.c",
            "lib/decompress/zstd_decompress_block.c",
        };
        zstd_mod.addCSourceFiles(.{
            .root = zstd_dep.path("."),
            .files = &zstd_sources,
            .flags = zstd_flags,
        });
        if (is_x86_64) {
            zstd_mod.addCSourceFile(.{
                .file = zstd_dep.path("lib/decompress/huf_decompress_amd64.S"),
                .flags = zstd_flags,
            });
        }
        b.getInstallStep().dependOn(&b.addInstallFileWithDir(zstd_dep.path("LICENSE"), .prefix, "share/licenses/burnish/zstd/LICENSE").step);
        break :blk b.addLibrary(.{
            .linkage = .static,
            .name = "zstd",
            .root_module = zstd_mod,
        });
    } else null;
    if (zstd_lib) |lib| {
        http_gateway_module.linkLibrary(lib);
        http_gateway_tests.root_module.linkLibrary(lib);
    }

    const exe = b.addExecutable(.{
        .name = "burnish",
        .use_llvm = if (debugger) true else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .strip = strip_opt,
            .omit_frame_pointer = if (debugger) false else null,
            .error_tracing = if (debugger) true else null,
        }),
    });
    exe.root_module.addImport("burnish_client", exe.root_module);
    exe.root_module.addImport("wimble", wimble_mod);
    exe.root_module.addImport("wimble_kernel", wimble_kernel_mod);
    linkProductRuntimeDeps(b, exe.root_module, target, zstd_lib, true);
    const host_module = b.createModule(.{ .root_source_file = b.path("src/main.zig"), .target = target, .optimize = optimize, .link_libc = true, .pic = linux_pic });
    host_module.addImport("burnish_client", host_module);
    host_module.addImport("wimble", wimble_mod);
    host_module.addImport("wimble_kernel", wimble_kernel_mod);
    linkProductRuntimeDeps(b, host_module, target, zstd_lib, false);
    const evaluation_server = b.addExecutable(.{
        .name = "burnish-evaluation",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/performance/server.zig"),
            .target = target,
            .optimize = optimize,
            .pic = linux_pic,
            .imports = &.{.{ .name = "native_host", .module = host_module }},
        }),
    });
    b.step("performance-server", "Build the native host with explicit evaluation provider bindings").dependOn(&b.addInstallArtifact(evaluation_server, .{}).step);
    const install_server = b.addInstallArtifact(exe, .{});
    b.getInstallStep().dependOn(&install_server.step);
    b.step("native-server", "Build and install the native server executable").dependOn(&install_server.step);
    b.step("check-cli", "Compile the CLI without installing artifacts").dependOn(&exe.step);

    const korean_dictionary = b.option([]const u8, "korean-dictionary", "Install an immutable MeCab-ko dictionary directory for --korean");
    if (korean_dictionary) |path| {
        for ([_][]const u8{ "sys.dic", "unk.dic", "char.bin", "matrix.bin", "dicrc" }) |name| {
            const input = std.fs.path.join(b.allocator, &.{ path, name }) catch @panic("out of memory");
            const output = std.fs.path.join(b.allocator, &.{ "share", "burnish", "korean", name }) catch @panic("out of memory");
            b.getInstallStep().dependOn(&b.addInstallFileWithDir(.{ .cwd_relative = input }, .prefix, output).step);
        }
    }
    b.installFile("LICENSE", "share/licenses/burnish/LICENSE");
    b.installFile("LICENSING.md", "share/licenses/burnish/LICENSING.md");
    b.installFile("THIRD_PARTY_NOTICES.md", "share/licenses/burnish/THIRD_PARTY_NOTICES.md");
    b.installDirectory(.{ .source_dir = b.path("LICENSES"), .install_dir = .prefix, .install_subdir = "share/licenses/burnish/LICENSES" });
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(wimble_dep.path("LICENSE"), .prefix, "share/licenses/burnish/wimble/LICENSE").step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(wimble_dep.path("THIRD_PARTY_NOTICES.md"), .prefix, "share/licenses/burnish/wimble/THIRD_PARTY_NOTICES.md").step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(wimble_dep.path("src/vendor/mecab_ko/LICENSE"), .prefix, "share/licenses/burnish/mecab-ko-zig/LICENSE").step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(wimble_dep.path("src/vendor/mecab_ko/THIRD_PARTY.md"), .prefix, "share/licenses/burnish/mecab-ko-zig/THIRD_PARTY.md").step);
    b.getInstallStep().dependOn(&b.addInstallDirectory(.{ .source_dir = wimble_dep.path("src/vendor/mecab_ko/third_party/licenses"), .install_dir = .prefix, .install_subdir = "share/licenses/burnish/mecab-ko-zig/third_party/licenses" }).step);

    const run_step = b.step("run", "Run the CLI");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    if (target.result.os.tag == .macos) {
        evaluation_server.root_module.addCSourceFile(.{ .file = b.path("src/runtime/observation/apple_marker.c"), .flags = &.{} });
    }

    if (target.result.os.tag.isDarwin()) {
        const memory_runtime = b.addObject(.{
            .name = "darwin-memory",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/runtime/darwin.zig"),
                .target = target,
                .optimize = optimize,
            }),
        });
        for ([_]*std.Build.Step.Compile{ exe, evaluation_server }) |artifact| {
            artifact.root_module.addObject(memory_runtime);
        }
    }

    const check_examples = b.step("check-examples", "Compile the embedded benchmark targets against the wimble package");
    const embedded_wiki_exe = b.addExecutable(.{
        .name = "wimble-embedded-wiki-check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/performance/embedded-wiki/zig.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "wimble", .module = wimble_mod }},
        }),
    });
    check_examples.dependOn(&embedded_wiki_exe.step);
    const korean_bridge_lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "wimble-korean-bridge-check",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/performance/embedded-wiki/korean_bridge.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .imports = &.{.{ .name = "wimble", .module = wimble_mod }},
        }),
    });
    check_examples.dependOn(&korean_bridge_lib.step);

    const client_tests = b.addTest(.{
        .filters = test_filters,
        .root_module = b.createModule(.{ .root_source_file = b.path("src/client_tests.zig"), .target = target, .optimize = optimize, .link_libc = true, .pic = linux_pic }),
    });
    linkOpenSsl(client_tests.root_module);
    const test_client_step = b.step("test-client", "Run external protocol, client transport, HTTP gateway, and C ABI checks");
    test_client_step.dependOn(&b.addRunArtifact(client_tests).step);
    test_client_step.dependOn(&run_http_gateway_tests.step);
    test_client_step.dependOn(&run_c_client_tests.step);

    // Product tests share the `src/` root with `src/core/`, whose internal files
    // reference `core/root.zig` (already covered by `zig build test`).
    // Tier 1 (`test-product-unit`): fast pure unit/invariant tests with ZERO binary or C-plugin installs.
    // Tier 2 (`test-product-e2e`): live multi-node cluster, subprocess, C-plugin, and DST E2E suites.
    // Full gate (`test-product`): runs both tiers in sequence.
    const product_default_filters = [_][]const u8{ "product.", "runtime.", "protocol.", "net.", "cli." };
    const effective_product_filters = if (test_filters.len == 0) &product_default_filters else test_filters;

    const product_unit_tests = b.addTest(.{
        .filters = effective_product_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/product_unit_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
        }),
    });
    product_unit_tests.root_module.addImport("burnish_client", product_unit_tests.root_module);
    product_unit_tests.root_module.addImport("wimble", wimble_mod);
    product_unit_tests.root_module.addImport("wimble_kernel", wimble_kernel_mod);
    linkProductRuntimeDeps(b, product_unit_tests.root_module, target, zstd_lib, true);
    const run_product_unit_tests = b.addRunArtifact(product_unit_tests);
    b.step("test-product-unit", "Run fast product unit & architectural invariant tests (no binary/plugin builds)").dependOn(&run_product_unit_tests.step);

    const product_e2e_tests = b.addTest(.{
        .filters = effective_product_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/product_e2e_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
        }),
    });
    product_e2e_tests.root_module.addImport("burnish_client", product_e2e_tests.root_module);
    product_e2e_tests.root_module.addImport("wimble", wimble_mod);
    product_e2e_tests.root_module.addImport("wimble_kernel", wimble_kernel_mod);
    linkProductRuntimeDeps(b, product_e2e_tests.root_module, target, zstd_lib, true);

    const run_product_e2e_tests = b.addRunArtifact(product_e2e_tests);
    run_product_e2e_tests.step.dependOn(&install_server.step);
    run_product_e2e_tests.step.dependOn(&install_http_gateway.step);
    run_product_e2e_tests.step.dependOn(&install_c_client.step);
    for (test_c_plugins) |spec| {
        const inst = addTestCPluginInstall(b, target, optimize, spec.name, spec.source);
        run_product_e2e_tests.step.dependOn(&inst.step);
    }
    b.step("test-product-e2e", "Run live-cluster, subprocess, C-plugin, and Raft DST E2E product tests").dependOn(&run_product_e2e_tests.step);

    const product_step = b.step("test-product", "Run all product unit and E2E tests");
    product_step.dependOn(&run_product_unit_tests.step);
    product_step.dependOn(&run_product_e2e_tests.step);

    // Dedicated fast-compiling Multi-Raft / SharedWal / HLC Deterministic Simulator runner.
    const dst_opts = b.addOptions();
    dst_opts.addOption(u64, "seeds", dst_seeds);
    dst_opts.addOption(u64, "host_seeds", dst_host_seeds);
    dst_opts.addOption(u64, "single_seed", dst_single_seed);
    const dst_tests = b.addTest(.{
        .filters = test_filters,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/dst_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .imports = &.{
                .{ .name = "dst_options", .module = dst_opts.createModule() },
                .{ .name = "wimble", .module = wimble_mod },
                .{ .name = "wimble_kernel", .module = wimble_kernel_mod },
            },
        }),
    });
    linkProductRuntimeDeps(b, dst_tests.root_module, target, zstd_lib, false);
    const run_dst_tests = b.addRunArtifact(dst_tests);
    b.step("test-raft-dst", "Run deterministic Multi-Raft, SharedWal, and HLC DST (-Dseeds=N -Dhost-seeds=M -Dseed=S)").dependOn(&run_dst_tests.step);

    const product_module = b.createModule(.{
        .root_source_file = b.path("src/product_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .pic = linux_pic,
    });
    product_module.addImport("burnish_client", product_module);
    product_module.addImport("wimble", wimble_mod);
    product_module.addImport("wimble_kernel", wimble_kernel_mod);
    linkProductRuntimeDeps(b, product_module, target, zstd_lib, true);

    const live_cluster_bench = b.addExecutable(.{
        .name = "burnish-live-cluster-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/performance/live_cluster_bench.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = linux_pic,
            .imports = &.{
                .{ .name = "burnish_product", .module = product_module },
            },
        }),
    });
    b.step("live-cluster-bench", "Build the real live 4/10-node product.Node Multi-Raft benchmark and failover verifier").dependOn(&b.addInstallArtifact(live_cluster_bench, .{}).step);

    const test_step = b.step("test", "Run Burnish unit, client, HTTP, C ABI, and CLI compile tests");
    test_step.dependOn(&run_product_unit_tests.step);
    test_step.dependOn(test_client_step);
    test_step.dependOn(&exe.step);
    if (test_filters.len == 0) test_step.dependOn(check_examples);
}
