//! Product-layer External Tokenizer C ABI dynamic plugin loader (`.so` / `.dylib`).
//!
//! Strictly isolated in `src/product/analysis/` (`AGENTS.md §1`: `src/core/` remains
//! 100% pure Zig with 0 C deps). Loads operator-configured shared libraries conforming
//! to `include/wimble_tokenizer_plugin.h` (`WIMBLE_TOKENIZER_PLUGIN_ABI_VERSION == 1`)
//! and exposes standard `core/analysis/analyzer.Provider` descriptors with atomic
//! refcounting so `dlclose` (`std.DynLib.close`) never executes while any `Schema`,
//! `IndexReader`, or `ClusterNode` retains a provider handle.
const std = @import("std");
const A = std.mem.Allocator;
const analysis = @import("wimble_kernel").analysis.analyzer;

pub const abi_version: u32 = 1;
pub const max_tokenizers_per_plugin: u32 = 256;
pub const max_id_len: usize = 1024;
pub const max_normalizer_context_len: usize = 1024 * 1024;
pub const max_token_bytes: usize = 16 * 1024 * 1024;
pub const max_total_token_bytes: usize = 32 * 1024 * 1024;
pub const max_tokens_per_doc: usize = 1_000_000;

pub const Status = enum(i32) {
    ok = 0,
    failed = 1,
    invalid_input = 2,
    oom = 3,
    too_many_positions = 4,
    invalid_utf8 = 5,
    too_large = 6,
};

pub const CTokenSinkV1 = extern struct {
    ctx: ?*anyopaque,
    emit: *const fn (?*anyopaque, ?[*]const u8, usize, u32, u32, u32, u32, u8) callconv(.c) i32,
    set_end: *const fn (?*anyopaque, u32, u32) callconv(.c) i32,
};

pub const CNormalizeSinkV1 = extern struct {
    ctx: ?*anyopaque,
    set_output: *const fn (?*anyopaque, ?[*]const u8, usize) callconv(.c) i32,
};

pub const CTokenizerV1 = extern struct {
    struct_size: u32,
    version: u32,
    identity_normalizer: u8,
    _reserved: [7]u8,
    id: ?[*:0]const u8,
    default_normalizer_context_ptr: ?[*]const u8,
    default_normalizer_context_len: usize,
    create_instance: ?*const fn () callconv(.c) ?*anyopaque,
    destroy_instance: ?*const fn (?*anyopaque) callconv(.c) void,
    tokenize: ?*const fn (?*anyopaque, ?[*]const u8, usize, *const CTokenSinkV1) callconv(.c) i32,
    normalize: ?*const fn (?*anyopaque, ?[*]const u8, usize, ?[*]const u8, usize, *const CNormalizeSinkV1) callconv(.c) i32,
};

pub const CTokenizerPluginDescriptorV1 = extern struct {
    abi_version: u32,
    struct_size: u32,
    plugin_name: ?[*:0]const u8,
    tokenizer_count: u32,
    _reserved: u32,
    tokenizers: ?[*]const CTokenizerV1,
};

const DescribeFn = *const fn () callconv(.c) ?*const CTokenizerPluginDescriptorV1;
const dynlib_plugin = @import("../dynlib_plugin.zig");
const LibraryHandle = dynlib_plugin.LibraryHandle;
const TokenizerInstance = dynlib_plugin.Instance(CTokenizerV1);

/// One loaded dynamic external tokenizer plugin exposing validated `analysis.Provider` entries.
pub const LoadedTokenizerPlugin = struct {
    allocator: A,
    plugin_name: []const u8,
    library: *LibraryHandle,
    providers: []analysis.Provider,
    owned_contexts: [][]u8,

    pub fn load(a: A, path: []const u8) !LoadedTokenizerPlugin {
        if (path.len == 0) return error.InvalidPluginPath;
        var raw_lib = std.DynLib.open(path) catch return error.PluginOpenFailed;
        var lib_owned = true;
        errdefer if (lib_owned) raw_lib.close();

        const describe = raw_lib.lookup(DescribeFn, "wimble_tokenizer_plugin_describe_v1") orelse return error.MissingPluginSymbol;
        const desc = describe() orelse return error.InvalidPluginDescriptor;

        if (desc.abi_version != abi_version or desc.struct_size != @sizeOf(CTokenizerPluginDescriptorV1) or desc._reserved != 0) {
            return error.IncompatiblePluginAbi;
        }
        const pname = try dynlib_plugin.validateIdentifier(desc.plugin_name, max_id_len);
        if (desc.tokenizer_count > max_tokenizers_per_plugin) return error.InvalidPluginDescriptor;
        if (desc.tokenizer_count != 0 and desc.tokenizers == null) return error.InvalidPluginDescriptor;

        const tok_slice: []const CTokenizerV1 = if (desc.tokenizer_count != 0)
            desc.tokenizers.?[0..desc.tokenizer_count]
        else
            &.{};

        // Validate ALL descriptors before creating any plugin instances.
        for (tok_slice, 0..) |*tv, i| {
            if (tv.struct_size != @sizeOf(CTokenizerV1)) return error.IncompatiblePluginAbi;
            for (tv._reserved) |rb| if (rb != 0) return error.IncompatiblePluginAbi;
            if (tv.version == 0 or tv.identity_normalizer > 1) return error.InvalidPluginDescriptor;
            if (tv.normalize != null and tv.identity_normalizer != 0) return error.InvalidPluginDescriptor;
            if ((tv.create_instance == null) != (tv.destroy_instance == null)) return error.InvalidPluginDescriptor;
            if (tv.tokenize == null) return error.InvalidPluginDescriptor;
            if (tv.default_normalizer_context_len > max_normalizer_context_len) return error.InvalidPluginDescriptor;
            if (tv.default_normalizer_context_len != 0 and tv.default_normalizer_context_ptr == null) return error.InvalidPluginDescriptor;
            const tid = std.mem.sliceTo(tv.id orelse return error.InvalidPluginDescriptor, 0);
            if (tid.len == 0 or tid.len > max_id_len or !std.unicode.utf8ValidateSlice(tid)) {
                return error.InvalidPluginDescriptor;
            }
            for (tok_slice[0..i]) |prev| {
                const prev_id = std.mem.sliceTo(prev.id.?, 0);
                if (std.mem.eql(u8, prev_id, tid)) return error.DuplicateAnalyzerProvider;
            }
        }

        const library = try LibraryHandle.create(a, raw_lib);
        lib_owned = false;
        errdefer library.release();

        const owned_name = try a.dupe(u8, pname);
        errdefer a.free(owned_name);

        const provs = try a.alloc(analysis.Provider, tok_slice.len);
        errdefer a.free(provs);
        const ctxs = try a.alloc([]u8, tok_slice.len);
        errdefer a.free(ctxs);

        var built: usize = 0;
        errdefer {
            for (provs[0..built], ctxs[0..built]) |p, ctx_buf| {
                p.releaseFn(p.factory.ctx);
                a.free(p.spec.id);
                if (ctx_buf.len != 0) a.free(ctx_buf);
            }
        }

        for (tok_slice, provs, ctxs) |*tv, *dst, *ctx_dst| {
            const tid = try a.dupe(u8, std.mem.sliceTo(tv.id.?, 0));
            errdefer a.free(tid);
            const ctx_copy: []u8 = if (tv.default_normalizer_context_len != 0)
                try a.dupe(u8, tv.default_normalizer_context_ptr.?[0..tv.default_normalizer_context_len])
            else
                &.{};
            errdefer if (ctx_copy.len != 0) a.free(ctx_copy);
            const inst = try TokenizerInstance.create(a, library, tv);

            const norm_opt: ?analysis.Normalizer = if (tv.normalize != null)
                .{ .context = ctx_copy, .bound_handle = inst, .bound_run = cNormalizeBridge }
            else if (tv.identity_normalizer != 0)
                .{ .context = ctx_copy, .run = identityNormalize }
            else
                null;

            ctx_dst.* = ctx_copy;
            dst.* = .{
                .spec = .{ .id = tid, .version = tv.version },
                .factory = .{ .ctx = inst, .createFn = CTokenStream.create },
                .retainFn = TokenizerInstance.retain,
                .releaseFn = TokenizerInstance.release,
                .normalizer = norm_opt,
            };
            built += 1;
        }

        return .{
            .allocator = a,
            .plugin_name = owned_name,
            .library = library,
            .providers = provs,
            .owned_contexts = ctxs,
        };
    }

    pub fn deinit(self: *LoadedTokenizerPlugin) void {
        for (self.providers, self.owned_contexts) |p, ctx_buf| {
            p.releaseFn(p.factory.ctx);
            self.allocator.free(p.spec.id);
            if (ctx_buf.len != 0) self.allocator.free(ctx_buf);
        }
        self.allocator.free(self.providers);
        self.allocator.free(self.owned_contexts);
        self.allocator.free(self.plugin_name);
        self.library.release();
        self.* = undefined;
    }
};

/// Operator-configured bundle merging programmatic `analysis.Provider` entries with
/// dynamically loaded C ABI tokenizer plugins.
pub const TokenizerPluginSet = struct {
    allocator: A,
    plugins: std.ArrayList(LoadedTokenizerPlugin) = .empty,
    providers: std.ArrayList(analysis.Provider) = .empty,

    pub fn load(a: A, base: []const analysis.Provider, plugin_paths: []const []const u8) !TokenizerPluginSet {
        var self = TokenizerPluginSet{ .allocator = a };
        errdefer self.deinit();

        try self.providers.appendSlice(a, base);
        for (plugin_paths) |ppath| {
            {
                var plug = try LoadedTokenizerPlugin.load(a, ppath);
                errdefer plug.deinit();
                // Reject duplicate provider IDs across plugins and base providers upfront.
                for (plug.providers) |cand| {
                    for (self.providers.items) |existing| {
                        if (std.mem.eql(u8, existing.spec.id, cand.spec.id)) return error.DuplicateAnalyzerProvider;
                    }
                }
                try self.plugins.append(a, plug);
            }
            const stored = &self.plugins.items[self.plugins.items.len - 1];
            try self.providers.appendSlice(a, stored.providers);
        }
        return self;
    }

    pub fn slice(self: *const TokenizerPluginSet) []const analysis.Provider {
        return self.providers.items;
    }

    pub fn deinit(self: *TokenizerPluginSet) void {
        self.providers.deinit(self.allocator);
        for (self.plugins.items) |*p| p.deinit();
        self.plugins.deinit(self.allocator);
        self.* = undefined;
    }
};

const EmittedToken = struct {
    text: []const u8,
    increment: u32,
    position_length: u32,
    start: u32,
    end: u32,
    exact: bool,
};

const TokenSinkBridge = struct {
    arena: A,
    input_len: usize,
    tokens: std.ArrayList(EmittedToken) = .empty,
    max_bytes: usize = 0,
    total_bytes: usize = 0,
    pos_acc: u32 = 0,
    ending: analysis.EndState,
    last_err: ?analysis.AnalysisError = null,

    fn emit(
        ctx: ?*anyopaque,
        text_ptr: ?[*]const u8,
        text_len: usize,
        increment: u32,
        position_length: u32,
        start: u32,
        end_off: u32,
        exact_byte_offsets: u8,
    ) callconv(.c) i32 {
        const raw_ctx = ctx orelse return @intFromEnum(Status.invalid_input);
        const self: *TokenSinkBridge = @ptrCast(@alignCast(raw_ctx));
        if (self.last_err != null) return @intFromEnum(Status.failed);

        if (self.tokens.items.len >= max_tokens_per_doc) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.too_many_positions);
        }
        if (text_len > max_token_bytes or text_len > max_total_token_bytes - self.total_bytes) {
            self.last_err = error.NormalizationTooLarge;
            return @intFromEnum(Status.too_large);
        }
        if (text_len != 0 and text_ptr == null) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_input);
        }
        if ((self.tokens.items.len == 0 and increment == 0) or position_length == 0 or start > end_off or end_off > self.input_len) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_input);
        }
        const next_pos = std.math.add(u32, self.pos_acc, increment) catch {
            self.last_err = error.TooManyPositions;
            return @intFromEnum(Status.too_many_positions);
        };
        if (next_pos == 0) {
            self.last_err = error.TooManyPositions;
            return @intFromEnum(Status.too_many_positions);
        }
        _ = std.math.add(u32, next_pos - 1, position_length) catch {
            self.last_err = error.TooManyPositions;
            return @intFromEnum(Status.too_many_positions);
        };
        const raw_text: []const u8 = if (text_len != 0) text_ptr.?[0..text_len] else &.{};
        if (!std.unicode.utf8ValidateSlice(raw_text)) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_utf8);
        }
        const duped = self.arena.dupe(u8, raw_text) catch {
            self.last_err = error.OutOfMemory;
            return @intFromEnum(Status.oom);
        };
        self.tokens.append(self.arena, .{
            .text = duped,
            .increment = increment,
            .position_length = position_length,
            .start = start,
            .end = end_off,
            .exact = exact_byte_offsets != 0,
        }) catch {
            self.last_err = error.OutOfMemory;
            return @intFromEnum(Status.oom);
        };
        self.pos_acc = next_pos;
        self.total_bytes += duped.len;
        self.max_bytes = @max(self.max_bytes, duped.len);
        return @intFromEnum(Status.ok);
    }

    fn setEnd(ctx: ?*anyopaque, final_offset: u32, end_increment: u32) callconv(.c) i32 {
        const raw_ctx = ctx orelse return @intFromEnum(Status.invalid_input);
        const self: *TokenSinkBridge = @ptrCast(@alignCast(raw_ctx));
        if (self.last_err != null) return @intFromEnum(Status.failed);
        if (final_offset > self.input_len) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_input);
        }
        self.ending = .{ .offset = final_offset, .increment = end_increment };
        return @intFromEnum(Status.ok);
    }
};

const CTokenStream = struct {
    tokens: []const EmittedToken,
    ending: analysis.EndState,
    cursor: usize = 0,

    fn create(ctx: ?*anyopaque, arena: A, input: []const u8, _: ?analysis.TokenStream) analysis.AnalysisError!analysis.TokenStream {
        const inst: *const TokenizerInstance = @ptrCast(@alignCast(ctx orelse return error.ExternalAnalyzerFailure));
        const tok_fn = inst.vtable.tokenize orelse return error.ExternalAnalyzerFailure;
        if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;
        if (input.len > std.math.maxInt(u32)) return error.NormalizationTooLarge;

        var bridge = TokenSinkBridge{
            .arena = arena,
            .input_len = input.len,
            .max_bytes = 0,
            .ending = .{ .offset = @intCast(input.len), .increment = 0 },
        };
        const c_sink = CTokenSinkV1{
            .ctx = &bridge,
            .emit = TokenSinkBridge.emit,
            .set_end = TokenSinkBridge.setEnd,
        };
        const rc = tok_fn(
            inst.instance,
            if (input.len != 0) input.ptr else null,
            input.len,
            &c_sink,
        );
        if (bridge.last_err) |err| return err;
        if (rc != @intFromEnum(Status.ok)) return mapStatus(rc);
        _ = std.math.add(u32, bridge.pos_acc, bridge.ending.increment) catch return error.TooManyPositions;

        const self = try arena.create(CTokenStream);
        self.* = .{
            .tokens = bridge.tokens.items,
            .ending = bridge.ending,
        };
        return .{
            .ctx = self,
            .nextFn = next,
            .endFn = end,
            .final_offset = @intCast(input.len),
            .max_token_bytes = bridge.max_bytes,
        };
    }

    fn next(ctx: *anyopaque, stream: *analysis.TokenStream) bool {
        const self: *CTokenStream = @ptrCast(@alignCast(ctx));
        if (self.cursor == self.tokens.len) return false;
        const item = self.tokens[self.cursor];
        self.cursor += 1;
        stream.token = .{
            .text = item.text,
            .increment = item.increment,
            .position_length = item.position_length,
            .start = item.start,
            .end = item.end,
            .exact_byte_offsets = item.exact,
        };
        return true;
    }

    fn end(ctx: *anyopaque) analysis.StreamEndError!analysis.EndState {
        const self: *const CTokenStream = @ptrCast(@alignCast(ctx));
        return self.ending;
    }
};

const NormalizeSinkBridge = struct {
    allocator: A,
    output: ?[]u8 = null,
    last_err: ?analysis.AnalysisError = null,

    fn setOutput(ctx: ?*anyopaque, out_ptr: ?[*]const u8, out_len: usize) callconv(.c) i32 {
        const raw_ctx = ctx orelse return @intFromEnum(Status.invalid_input);
        const self: *NormalizeSinkBridge = @ptrCast(@alignCast(raw_ctx));
        if (self.last_err != null) return @intFromEnum(Status.failed);
        if (out_len > max_token_bytes) {
            self.last_err = error.NormalizationTooLarge;
            return @intFromEnum(Status.too_large);
        }
        if (out_len != 0 and out_ptr == null) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_input);
        }
        const bytes: []const u8 = if (out_len != 0) out_ptr.?[0..out_len] else &.{};
        if (!std.unicode.utf8ValidateSlice(bytes)) {
            self.last_err = error.ExternalAnalyzerFailure;
            return @intFromEnum(Status.invalid_utf8);
        }
        const copy = self.allocator.dupe(u8, bytes) catch {
            self.last_err = error.OutOfMemory;
            return @intFromEnum(Status.oom);
        };
        if (self.output) |prev| self.allocator.free(prev);
        self.output = copy;
        return @intFromEnum(Status.ok);
    }
};

fn cNormalizeBridge(handle: ?*anyopaque, context: []const u8, a: A, input: []const u8) analysis.AnalysisError![]u8 {
    const inst: *const TokenizerInstance = @ptrCast(@alignCast(handle orelse return error.ExternalAnalyzerFailure));
    const norm_fn = inst.vtable.normalize orelse return error.ExternalAnalyzerFailure;
    if (!std.unicode.utf8ValidateSlice(input)) return error.InvalidUtf8;

    var bridge = NormalizeSinkBridge{ .allocator = a };
    errdefer if (bridge.output) |buf| a.free(buf);
    const c_sink = CNormalizeSinkV1{
        .ctx = &bridge,
        .set_output = NormalizeSinkBridge.setOutput,
    };
    const rc = norm_fn(
        inst.instance,
        if (context.len != 0) context.ptr else null,
        context.len,
        if (input.len != 0) input.ptr else null,
        input.len,
        &c_sink,
    );
    if (bridge.last_err) |err| return err;
    if (rc != @intFromEnum(Status.ok)) return mapStatus(rc);
    return bridge.output orelse error.ExternalAnalyzerFailure;
}

fn identityNormalize(_: []const u8, a: A, input: []const u8) analysis.AnalysisError![]u8 {
    return a.dupe(u8, input);
}

fn mapStatus(rc: i32) analysis.AnalysisError {
    return switch (rc) {
        @intFromEnum(Status.oom) => error.OutOfMemory,
        @intFromEnum(Status.too_many_positions) => error.TooManyPositions,
        @intFromEnum(Status.invalid_utf8) => error.InvalidUtf8,
        @intFromEnum(Status.too_large) => error.NormalizationTooLarge,
        else => error.ExternalAnalyzerFailure,
    };
}
