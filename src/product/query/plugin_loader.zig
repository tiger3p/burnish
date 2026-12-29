//! Trusted native C ABI dynamic plugin loader (`.so` / `.dylib`) isolated strictly
//! inside the Product layer (`AGENTS.md §1`: `src/core/` stays 100% pure Zig, 0 C deps).
//!
//! Loads operator-configured shared libraries conforming to `include/burnish_plugin.h`
//! (`BURNISH_PLUGIN_ABI_VERSION == 1`), validates ABI version, struct sizes, UTF-8 names,
//! uniqueness, and lifecycle hooks, and bridges both `similarity.Entry` and
//! `model_registry.Entry` with atomic refcounting so `dlclose` (`std.DynLib.close`)
//! NEVER executes while any registry or active query retains a handle.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const core_sim = @import("wimble_kernel").query.score.similarity;
const core_gbdt = @import("wimble_kernel").query.ranking.gbdt;
const execution = @import("wimble_kernel").runtime.execution;
const raw_model = @import("../../protocol/search/model.zig");
const logical = @import("../../protocol/search/query.zig");
const similarity_mod = @import("similarity.zig");
const model_registry = @import("model_registry.zig");
const providers_mod = @import("providers.zig");
const gbdt_provider = @import("gbdt_provider.zig");

pub const abi_version: u32 = 1;
pub const max_entries_per_plugin: u32 = 256;
pub const max_plugin_name_len: usize = 1024;
pub const max_default_context_len: usize = 1024 * 1024;

pub const Status = enum(i32) {
    ok = 0,
    failed = 1,
    invalid_input = 2,
    oom = 3,
    cancelled = 4,
    complexity = 5,
    invalid_explanation = 6,
};

pub const CBytesV1 = extern struct {
    ptr: ?[*]const u8,
    len: usize,
};

pub const CSimilarityTermV1 = extern struct {
    text_ptr: ?[*]const u8,
    text_len: usize,
    doc_freq: u64,
    total_term_freq: u64,
    has_total_term_freq: u8,
    has_field: u8,
    field: u16,
    _reserved: [4]u8 = .{ 0, 0, 0, 0 },
};

pub const CSimilarityInputsV1 = extern struct {
    struct_size: u32,
    kind: u8,
    has_sum_doc_freq: u8,
    field: u16,
    documents: u64,
    max_doc: u64,
    sum_doc_freq: u64,
    total_tokens: u64,
    terms: ?[*]const CSimilarityTermV1,
    term_count: usize,
    physical_terms: ?[*]const CSimilarityTermV1,
    physical_term_count: usize,
    idf: f32,
    average_length: f32,
    frequency: f32,
    length: u32,
};

pub const CExplainSinkV1 = extern struct {
    ctx: ?*anyopaque,
    add_factor: *const fn (?*anyopaque, f32, ?[*]const u8, usize) callconv(.c) i32,
};

pub const CSimilarityV1 = extern struct {
    struct_size: u32,
    requires_ttf: u8,
    requires_collection_stats: u8,
    _reserved: [2]u8,
    name: ?[*:0]const u8,
    version: u64,
    create_instance: ?*const fn () callconv(.c) ?*anyopaque,
    destroy_instance: ?*const fn (?*anyopaque) callconv(.c) void,
    score: ?*const fn (?*anyopaque, ?[*]const u8, usize, *const CSimilarityInputsV1) callconv(.c) f32,
    explain: ?*const fn (?*anyopaque, ?[*]const u8, usize, *const CSimilarityInputsV1, *const CExplainSinkV1) callconv(.c) i32,
};

pub const ValueKind = enum(u8) {
    null_val = 0,
    u64_val = 1,
    i64_val = 2,
    f64_val = 3,
    bool_val = 4,
    bytes = 5,
    text_array = 6,
    dense_vector = 7,
    sparse_vector = 8,
    multi_dense_vector = 9,
};

pub const CModelValueV1 = extern struct {
    kind: u8 = 0,
    bool_val: u8 = 0,
    _reserved: [2]u8 = .{ 0, 0 },
    rows: u32 = 0,
    u64_val: u64 = 0,
    i64_val: i64 = 0,
    f64_val: f64 = 0.0,
    bytes_ptr: ?[*]const u8 = null,
    bytes_len: usize = 0,
    texts: ?[*]const CBytesV1 = null,
    text_count: usize = 0,
    floats: ?[*]const f32 = null,
    float_count: usize = 0,
    sparse_indices: ?[*]const u32 = null,
    sparse_count: usize = 0,
};

pub const CModelRowV1 = extern struct {
    kind_ptr: ?[*]const u8,
    kind_len: usize,
    key_ptr: ?[*]const u8,
    key_len: usize,
    base_score: f32,
    score: f32,
    values: ?[*]const CModelValueV1,
    value_count: usize,
};

pub const CModelControlV1 = extern struct {
    ctx: ?*anyopaque,
    charge: *const fn (?*anyopaque, usize) callconv(.c) i32,
};

pub const CModelV1 = extern struct {
    struct_size: u32,
    _reserved: u32,
    name: ?[*:0]const u8,
    version: u64,
    default_context_ptr: ?[*]const u8,
    default_context_len: usize,
    create_instance: ?*const fn () callconv(.c) ?*anyopaque,
    destroy_instance: ?*const fn (?*anyopaque) callconv(.c) void,
    score: ?*const fn (
        ?*anyopaque,
        ?[*]const u8,
        usize,
        ?[*]const u8,
        usize,
        ?[*]const CModelRowV1,
        usize,
        ?[*]f32,
        *const CModelControlV1,
    ) callconv(.c) i32,
};

pub const CPluginDescriptorV1 = extern struct {
    abi_version: u32,
    struct_size: u32,
    plugin_name: ?[*:0]const u8,
    similarity_count: u32,
    model_count: u32,
    similarities: ?[*]const CSimilarityV1,
    models: ?[*]const CModelV1,
};

const DescribeFn = *const fn () callconv(.c) ?*const CPluginDescriptorV1;
const dynlib_plugin = @import("../dynlib_plugin.zig");
const LibraryHandle = dynlib_plugin.LibraryHandle;
const SimInstance = dynlib_plugin.Instance(CSimilarityV1);
const ModelInstance = dynlib_plugin.Instance(CModelV1);

pub const ValidatedDescriptor = struct {
    plugin_name: []const u8,
    similarities: []const CSimilarityV1,
    models: []const CModelV1,
};

/// Validate ABI v1 descriptor header, reserved zero bytes, lifecycle hook pairing,
/// UTF-8 names, and uniqueness before allocating any plugin instances.
pub fn validateDescriptor(desc: *const CPluginDescriptorV1) !ValidatedDescriptor {
    if (desc.abi_version != abi_version or desc.struct_size != @sizeOf(CPluginDescriptorV1)) {
        return error.IncompatiblePluginAbi;
    }
    const pname = try dynlib_plugin.validateIdentifier(desc.plugin_name, max_plugin_name_len);
    if (desc.similarity_count > max_entries_per_plugin or desc.model_count > max_entries_per_plugin) {
        return error.InvalidPluginDescriptor;
    }
    if (desc.similarity_count != 0 and desc.similarities == null) return error.InvalidPluginDescriptor;
    if (desc.model_count != 0 and desc.models == null) return error.InvalidPluginDescriptor;

    const sim_slice: []const CSimilarityV1 = if (desc.similarity_count != 0)
        desc.similarities.?[0..desc.similarity_count]
    else
        &.{};
    const mod_slice: []const CModelV1 = if (desc.model_count != 0)
        desc.models.?[0..desc.model_count]
    else
        &.{};

    for (sim_slice, 0..) |*sv, i| {
        if (sv.struct_size != @sizeOf(CSimilarityV1)) return error.IncompatiblePluginAbi;
        if (sv._reserved[0] != 0 or sv._reserved[1] != 0) return error.IncompatiblePluginAbi;
        if (sv.requires_ttf > 1 or sv.requires_collection_stats > 1) return error.InvalidPluginDescriptor;
        if ((sv.create_instance == null) != (sv.destroy_instance == null)) return error.InvalidPluginDescriptor;
        if (sv.score == null) return error.InvalidPluginDescriptor;
        const sname = std.mem.sliceTo(sv.name orelse return error.InvalidPluginDescriptor, 0);
        try (logical.Similarity{ .provider = .{ .name = sname, .version = sv.version } }).validate();
        for (sim_slice[0..i]) |prev| {
            const prev_name = std.mem.sliceTo(prev.name.?, 0);
            if (prev.version == sv.version and std.mem.eql(u8, prev_name, sname)) return error.DuplicateSimilarity;
        }
    }
    for (mod_slice, 0..) |*mv, i| {
        if (mv.struct_size != @sizeOf(CModelV1)) return error.IncompatiblePluginAbi;
        if (mv._reserved != 0) return error.IncompatiblePluginAbi;
        if ((mv.create_instance == null) != (mv.destroy_instance == null)) return error.InvalidPluginDescriptor;
        if (mv.score == null) return error.InvalidPluginDescriptor;
        if (mv.default_context_len > max_default_context_len) return error.InvalidPluginDescriptor;
        if (mv.default_context_len != 0 and mv.default_context_ptr == null) return error.InvalidPluginDescriptor;
        const mname = std.mem.sliceTo(mv.name orelse return error.InvalidPluginDescriptor, 0);
        if (mname.len == 0 or mname.len > max_plugin_name_len or !std.unicode.utf8ValidateSlice(mname)) {
            return error.InvalidPluginDescriptor;
        }
        for (mod_slice[0..i]) |prev| {
            const prev_name = std.mem.sliceTo(prev.name.?, 0);
            if (prev.version == mv.version and std.mem.eql(u8, prev_name, mname)) return error.DuplicateModel;
        }
    }
    return .{
        .plugin_name = pname,
        .similarities = sim_slice,
        .models = mod_slice,
    };
}

/// One loaded dynamic plugin exposing validated `similarity.Entry` and `model_registry.Entry` views.
/// Registries retain per-entry instances via `retain`/`release`, so the shared library
/// stays mapped until both this `LoadedPlugin` and all downstream registries release it.
pub const LoadedPlugin = struct {
    allocator: A,
    plugin_name: []const u8,
    library: *LibraryHandle,
    similarities: []similarity_mod.Entry,
    models: []model_registry.Entry,
    default_contexts: [][]u8,

    pub fn load(a: A, path: []const u8) !LoadedPlugin {
        if (path.len == 0) return error.InvalidPluginPath;
        var raw_lib = std.DynLib.open(path) catch return error.PluginOpenFailed;
        var lib_owned = true;
        errdefer if (lib_owned) raw_lib.close();

        const describe = raw_lib.lookup(DescribeFn, "burnish_plugin_describe_v1") orelse return error.MissingPluginSymbol;
        const desc = describe() orelse return error.InvalidPluginDescriptor;

        const validated = try validateDescriptor(desc);
        const pname = validated.plugin_name;
        const sim_slice = validated.similarities;
        const mod_slice = validated.models;

        const library = try LibraryHandle.create(a, raw_lib);
        lib_owned = false;
        errdefer library.release();

        const owned_plugin_name = try a.dupe(u8, pname);
        errdefer a.free(owned_plugin_name);

        const sim_entries = try a.alloc(similarity_mod.Entry, sim_slice.len);
        var sims_built: usize = 0;
        errdefer {
            for (sim_entries[0..sims_built]) |se| {
                if (se.release) |rel| rel(se.handle);
                a.free(se.name);
            }
            a.free(sim_entries);
        }
        for (sim_slice, sim_entries) |*sv, *dst| {
            const sname = try a.dupe(u8, std.mem.sliceTo(sv.name.?, 0));
            errdefer a.free(sname);
            const inst = try SimInstance.create(a, library, sv);
            dst.* = .{
                .name = sname,
                .version = sv.version,
                .requires_ttf = sv.requires_ttf != 0,
                .requires_collection_stats = sv.requires_collection_stats != 0,
                .handle = inst,
                .retain = SimInstance.retain,
                .release = SimInstance.release,
                .score = cSimScoreBridge,
                .explain = if (sv.explain != null) cSimExplainBridge else null,
            };
            sims_built += 1;
        }

        const mod_entries = try a.alloc(model_registry.Entry, mod_slice.len);
        errdefer a.free(mod_entries);
        const def_ctxs = try a.alloc([]u8, mod_slice.len);
        errdefer a.free(def_ctxs);
        var mods_built: usize = 0;
        errdefer {
            for (mod_entries[0..mods_built], def_ctxs[0..mods_built]) |me, ctx_buf| {
                me.release(me.handle);
                a.free(me.name);
                if (ctx_buf.len != 0) a.free(ctx_buf);
            }
        }
        for (mod_slice, mod_entries, def_ctxs) |*mv, *dst, *ctx_dst| {
            const mname = try a.dupe(u8, std.mem.sliceTo(mv.name.?, 0));
            errdefer a.free(mname);
            const ctx_copy: []u8 = if (mv.default_context_len != 0)
                try a.dupe(u8, mv.default_context_ptr.?[0..mv.default_context_len])
            else
                &.{};
            errdefer if (ctx_copy.len != 0) a.free(ctx_copy);
            const inst = try ModelInstance.create(a, library, mv);
            ctx_dst.* = ctx_copy;
            dst.* = .{
                .name = mname,
                .version = mv.version,
                .context = ctx_copy,
                .handle = inst,
                .retain = ModelInstance.retain,
                .release = ModelInstance.release,
                .score = cModelScoreBridge,
            };
            mods_built += 1;
        }

        return .{
            .allocator = a,
            .plugin_name = owned_plugin_name,
            .library = library,
            .similarities = sim_entries,
            .models = mod_entries,
            .default_contexts = def_ctxs,
        };
    }

    pub fn deinit(self: *LoadedPlugin) void {
        for (self.similarities) |se| {
            if (se.release) |rel| rel(se.handle);
            self.allocator.free(se.name);
        }
        self.allocator.free(self.similarities);
        for (self.models, self.default_contexts) |me, ctx_buf| {
            me.release(me.handle);
            self.allocator.free(me.name);
            if (ctx_buf.len != 0) self.allocator.free(ctx_buf);
        }
        self.allocator.free(self.models);
        self.allocator.free(self.default_contexts);
        self.allocator.free(self.plugin_name);
        self.library.release();
        self.* = undefined;
    }
};

pub const GbdtSpec = struct {
    name: []const u8,
    version: u64 = 1,
    path: []const u8,
    prepend_scores: []const u8 = "none",
    /// Optional explicit output objective override ("raw", "regression", "rank", "binary_sigmoid").
    objective: ?[]const u8 = null,
    /// Optional feature name mapping for XGBoost `dump_model` JSON files with named splits.
    feature_names: []const []const u8 = &.{},
};

/// Operator-configured bundle combining dynamic C ABI plugins, declarative pure-Zig
/// GBDT models, and caller-supplied programmatic `providers.Bindings`.
pub const ProviderBundle = struct {
    allocator: A,
    plugins: std.ArrayList(LoadedPlugin) = .empty,
    gbdts: std.ArrayList(*gbdt_provider.Binding) = .empty,
    similarities: std.ArrayList(similarity_mod.Entry) = .empty,
    models: std.ArrayList(model_registry.Entry) = .empty,

    pub fn load(
        a: A,
        io: std.Io,
        base: providers_mod.Bindings,
        plugin_paths: []const []const u8,
        gbdt_specs: []const GbdtSpec,
    ) !ProviderBundle {
        var self = ProviderBundle{ .allocator = a };
        errdefer self.deinit();

        try self.similarities.appendSlice(a, base.similarities);
        try self.models.appendSlice(a, base.models);

        for (plugin_paths) |ppath| {
            {
                var plug = try LoadedPlugin.load(a, ppath);
                errdefer plug.deinit();
                try self.plugins.append(a, plug);
            }
            const stored = &self.plugins.items[self.plugins.items.len - 1];
            try self.similarities.appendSlice(a, stored.similarities);
            try self.models.appendSlice(a, stored.models);
        }

        for (gbdt_specs) |gs| {
            const prefix = try gbdt_provider.ScorePrefix.parse(gs.prepend_scores);
            const obj_override: ?core_gbdt.Objective = if (gs.objective) |o| try core_gbdt.Objective.parse(o) else null;
            {
                const binding = try gbdt_provider.Binding.loadFromFile(a, io, gs.name, gs.version, gs.path, .{
                    .load = .{
                        .objective_override = obj_override,
                        .feature_names = gs.feature_names,
                    },
                    .score_prefix = prefix,
                });
                errdefer binding.release();
                try self.gbdts.append(a, binding);
            }
            const stored = self.gbdts.items[self.gbdts.items.len - 1];
            try self.models.append(a, stored.entry());
        }

        return self;
    }

    pub fn bindings(self: *const ProviderBundle) providers_mod.Bindings {
        return .{
            .similarities = self.similarities.items,
            .models = self.models.items,
        };
    }

    pub fn deinit(self: *ProviderBundle) void {
        self.similarities.deinit(self.allocator);
        self.models.deinit(self.allocator);
        for (self.gbdts.items) |g| g.release();
        self.gbdts.deinit(self.allocator);
        for (self.plugins.items) |*p| p.deinit();
        self.plugins.deinit(self.allocator);
        self.* = undefined;
    }
};

const stack_term_cap: usize = 64;

fn fillCTerms(dst: []CSimilarityTermV1, src: []const core_sim.Term) void {
    for (src, dst) |t, *out| {
        out.* = .{
            .text_ptr = if (t.text.len != 0) t.text.ptr else null,
            .text_len = t.text.len,
            .doc_freq = t.doc_freq,
            .total_term_freq = t.total_term_freq orelse 0,
            .has_total_term_freq = @intFromBool(t.total_term_freq != null),
            .has_field = @intFromBool(t.field != null),
            .field = t.field orelse 0,
        };
    }
}

fn cSimScoreBridge(context: []const u8, inputs: core_sim.Inputs) f32 {
    const inst: *const SimInstance = @ptrCast(@alignCast(inputs.handle orelse return std.math.nan(f32)));
    const score_fn = inst.vtable.score orelse return std.math.nan(f32);

    // Use a guaranteed thread-safe allocator for the rare `> 64` term fallback so
    // concurrent query worker threads never race on the plugin-load allocator.
    const fallback_alloc: A = if (builtin.link_libc) std.heap.c_allocator else std.heap.smp_allocator;
    var stack_terms: [stack_term_cap]CSimilarityTermV1 = undefined;
    var stack_phys: [stack_term_cap]CSimilarityTermV1 = undefined;
    var heap_terms: ?[]CSimilarityTermV1 = null;
    defer if (heap_terms) |sl| fallback_alloc.free(sl);
    var heap_phys: ?[]CSimilarityTermV1 = null;
    defer if (heap_phys) |sl| fallback_alloc.free(sl);

    const c_terms: []CSimilarityTermV1 = if (inputs.terms.len <= stack_term_cap)
        stack_terms[0..inputs.terms.len]
    else blk: {
        const sl = fallback_alloc.alloc(CSimilarityTermV1, inputs.terms.len) catch return std.math.nan(f32);
        heap_terms = sl;
        break :blk sl;
    };
    fillCTerms(c_terms, inputs.terms);

    const c_phys: []CSimilarityTermV1 = if (inputs.physical_terms.len <= stack_term_cap)
        stack_phys[0..inputs.physical_terms.len]
    else blk: {
        const sl = fallback_alloc.alloc(CSimilarityTermV1, inputs.physical_terms.len) catch return std.math.nan(f32);
        heap_phys = sl;
        break :blk sl;
    };
    fillCTerms(c_phys, inputs.physical_terms);

    const c_in = CSimilarityInputsV1{
        .struct_size = @sizeOf(CSimilarityInputsV1),
        .kind = switch (inputs.kind) {
            .term => 0,
            .phrase => 1,
            .span => 2,
        },
        .has_sum_doc_freq = @intFromBool(inputs.sum_doc_freq != null),
        .field = inputs.field,
        .documents = inputs.documents,
        .max_doc = inputs.max_doc,
        .sum_doc_freq = inputs.sum_doc_freq orelse 0,
        .total_tokens = inputs.total_tokens,
        .terms = if (c_terms.len != 0) c_terms.ptr else null,
        .term_count = c_terms.len,
        .physical_terms = if (c_phys.len != 0) c_phys.ptr else null,
        .physical_term_count = c_phys.len,
        .idf = inputs.idf,
        .average_length = inputs.average_length,
        .frequency = inputs.frequency,
        .length = inputs.length,
    };
    return score_fn(
        inst.instance,
        if (context.len != 0) context.ptr else null,
        context.len,
        &c_in,
    );
}

const ExplainBridge = struct {
    sink: *core_sim.ExplanationSink,
    last_err: ?anyerror = null,

    fn addFactor(ctx: ?*anyopaque, value: f32, label_ptr: ?[*]const u8, label_len: usize) callconv(.c) i32 {
        const raw_ctx = ctx orelse return @intFromEnum(Status.invalid_input);
        const self: *ExplainBridge = @ptrCast(@alignCast(raw_ctx));
        if (self.last_err != null) return @intFromEnum(Status.failed);
        if (label_len != 0 and label_ptr == null) {
            self.last_err = error.InvalidExplanation;
            return @intFromEnum(Status.invalid_explanation);
        }
        const label: []const u8 = if (label_len != 0) label_ptr.?[0..label_len] else &.{};
        self.sink.factor(value, label) catch |err| {
            self.last_err = err;
            return switch (err) {
                error.QueryTooComplex => @intFromEnum(Status.complexity),
                error.OutOfMemory => @intFromEnum(Status.oom),
                error.InvalidExplanation => @intFromEnum(Status.invalid_explanation),
            };
        };
        return @intFromEnum(Status.ok);
    }
};

fn cSimExplainBridge(context: []const u8, inputs: core_sim.Inputs, sink: *core_sim.ExplanationSink) anyerror!void {
    const inst: *const SimInstance = @ptrCast(@alignCast(inputs.handle orelse return error.ProviderFailure));
    const explain_fn = inst.vtable.explain orelse return;

    // Allocate overflow term slices from the budgeted query-scoped explanation allocator.
    const explain_alloc = sink.list_allocator orelse sink.context.allocator;
    var stack_terms: [stack_term_cap]CSimilarityTermV1 = undefined;
    var stack_phys: [stack_term_cap]CSimilarityTermV1 = undefined;
    var heap_terms: ?[]CSimilarityTermV1 = null;
    defer if (heap_terms) |sl| explain_alloc.free(sl);
    var heap_phys: ?[]CSimilarityTermV1 = null;
    defer if (heap_phys) |sl| explain_alloc.free(sl);

    const c_terms: []CSimilarityTermV1 = if (inputs.terms.len <= stack_term_cap)
        stack_terms[0..inputs.terms.len]
    else blk: {
        const sl = try explain_alloc.alloc(CSimilarityTermV1, inputs.terms.len);
        heap_terms = sl;
        break :blk sl;
    };
    fillCTerms(c_terms, inputs.terms);

    const c_phys: []CSimilarityTermV1 = if (inputs.physical_terms.len <= stack_term_cap)
        stack_phys[0..inputs.physical_terms.len]
    else blk: {
        const sl = try explain_alloc.alloc(CSimilarityTermV1, inputs.physical_terms.len);
        heap_phys = sl;
        break :blk sl;
    };
    fillCTerms(c_phys, inputs.physical_terms);

    const c_in = CSimilarityInputsV1{
        .struct_size = @sizeOf(CSimilarityInputsV1),
        .kind = switch (inputs.kind) {
            .term => 0,
            .phrase => 1,
            .span => 2,
        },
        .has_sum_doc_freq = @intFromBool(inputs.sum_doc_freq != null),
        .field = inputs.field,
        .documents = inputs.documents,
        .max_doc = inputs.max_doc,
        .sum_doc_freq = inputs.sum_doc_freq orelse 0,
        .total_tokens = inputs.total_tokens,
        .terms = if (c_terms.len != 0) c_terms.ptr else null,
        .term_count = c_terms.len,
        .physical_terms = if (c_phys.len != 0) c_phys.ptr else null,
        .physical_term_count = c_phys.len,
        .idf = inputs.idf,
        .average_length = inputs.average_length,
        .frequency = inputs.frequency,
        .length = inputs.length,
    };

    var bridge = ExplainBridge{ .sink = sink };
    const c_sink = CExplainSinkV1{
        .ctx = &bridge,
        .add_factor = ExplainBridge.addFactor,
    };
    const rc = explain_fn(
        inst.instance,
        if (context.len != 0) context.ptr else null,
        context.len,
        &c_in,
        &c_sink,
    );
    if (bridge.last_err) |err| return err;
    if (rc != @intFromEnum(Status.ok)) return mapPluginStatus(rc);
}

const ControlBridge = struct {
    scope: ?*execution.Scope,
    /// Atomic error latch (0 = none, 1 = SearchCancelled, 2 = QueryTooComplex)
    /// so plugins using internal worker pools can safely call `control->charge`.
    last_err: std.atomic.Value(u8) = .init(0),

    fn charge(ctx: ?*anyopaque, units: usize) callconv(.c) i32 {
        const raw_ctx = ctx orelse return @intFromEnum(Status.invalid_input);
        const self: *ControlBridge = @ptrCast(@alignCast(raw_ctx));
        const existing = self.last_err.load(.acquire);
        if (existing == 1) return @intFromEnum(Status.cancelled);
        if (existing == 2) return @intFromEnum(Status.complexity);
        execution.chargeScope(self.scope, @max(units, 1)) catch |err| {
            const code: u8 = switch (err) {
                error.SearchCancelled => 1,
                error.QueryTooComplex => 2,
            };
            _ = self.last_err.cmpxchgStrong(0, code, .acq_rel, .acquire);
            return switch (err) {
                error.SearchCancelled => @intFromEnum(Status.cancelled),
                error.QueryTooComplex => @intFromEnum(Status.complexity),
            };
        };
        return @intFromEnum(Status.ok);
    }

    fn recordedError(self: *const ControlBridge) ?execution.Error {
        return switch (self.last_err.load(.acquire)) {
            1 => error.SearchCancelled,
            2 => error.QueryTooComplex,
            else => null,
        };
    }
};

fn cModelScoreBridge(
    ptr: ?*anyopaque,
    reg_ctx: []const u8,
    stage_ctx: []const u8,
    rows: []const model_registry.Row,
    out_scores: []f32,
    control: model_registry.Control,
) anyerror!void {
    const inst: *const ModelInstance = @ptrCast(@alignCast(ptr.?));
    const score_fn = inst.vtable.score orelse return error.ProviderFailure;
    if (rows.len != out_scores.len) return error.InvalidModelOutput;

    try control.check();
    const scratch = control.allocator;
    const c_rows = try scratch.alloc(CModelRowV1, rows.len);

    for (rows, c_rows) |row, *dst| {
        try control.check();
        const c_vals = try scratch.alloc(CModelValueV1, row.values.len);
        for (row.values, c_vals) |val, *vdst| {
            vdst.* = try convertModelValue(scratch, val);
        }
        dst.* = .{
            .kind_ptr = if (row.kind.len != 0) row.kind.ptr else null,
            .kind_len = row.kind.len,
            .key_ptr = if (row.key.len != 0) row.key.ptr else null,
            .key_len = row.key.len,
            .base_score = row.base_score,
            .score = row.score,
            .values = if (c_vals.len != 0) c_vals.ptr else null,
            .value_count = c_vals.len,
        };
    }

    // Pre-fill outputs with NaN so unwritten slots fail closed even for direct callers.
    @memset(out_scores, std.math.nan(f32));

    // Promote and capture the active execution scope so internal plugin worker threads
    // charge atomically against the exact same query work budget and cancellation flag.
    var bridge = ControlBridge{ .scope = execution.current() };
    const c_ctrl = CModelControlV1{
        .ctx = &bridge,
        .charge = ControlBridge.charge,
    };
    const rc = score_fn(
        inst.instance,
        if (reg_ctx.len != 0) reg_ctx.ptr else null,
        reg_ctx.len,
        if (stage_ctx.len != 0) stage_ctx.ptr else null,
        stage_ctx.len,
        if (c_rows.len != 0) c_rows.ptr else null,
        c_rows.len,
        if (out_scores.len != 0) out_scores.ptr else null,
        &c_ctrl,
    );
    if (bridge.recordedError()) |err| return err;
    if (rc != @intFromEnum(Status.ok)) return mapPluginStatus(rc);
    for (out_scores) |s| {
        if (!std.math.isFinite(s)) return error.InvalidScore;
    }
}

fn convertModelValue(scratch: A, val: raw_model.Value) !CModelValueV1 {
    return switch (val) {
        .scalar => |opt| if (opt) |sc| switch (sc) {
            .unsigned => |u| .{ .kind = @intFromEnum(ValueKind.u64_val), .u64_val = u, .f64_val = @floatFromInt(u) },
            .signed => |s| .{
                .kind = @intFromEnum(ValueKind.i64_val),
                .i64_val = std.math.lossyCast(i64, s),
                .f64_val = @floatFromInt(s),
            },
            .real => |r| .{ .kind = @intFromEnum(ValueKind.f64_val), .f64_val = @floatCast(r) },
            .boolean => |b| .{ .kind = @intFromEnum(ValueKind.bool_val), .bool_val = @intFromBool(b), .f64_val = if (b) 1.0 else 0.0 },
            .bytes => |bs| .{
                .kind = @intFromEnum(ValueKind.bytes),
                .bytes_ptr = if (bs.len != 0) bs.ptr else null,
                .bytes_len = bs.len,
            },
        } else .{ .kind = @intFromEnum(ValueKind.null_val) },
        .text => |txts| blk: {
            const c_txts = try scratch.alloc(CBytesV1, txts.len);
            for (txts, c_txts) |t, *dst| {
                dst.* = .{ .ptr = if (t.len != 0) t.ptr else null, .len = t.len };
            }
            break :blk .{
                .kind = @intFromEnum(ValueKind.text_array),
                .texts = if (c_txts.len != 0) c_txts.ptr else null,
                .text_count = c_txts.len,
            };
        },
        .vector => |opt| if (opt) |vec| switch (vec) {
            .dense => |d| .{
                .kind = @intFromEnum(ValueKind.dense_vector),
                .floats = if (d.len != 0) d.ptr else null,
                .float_count = d.len,
            },
            .sparse => |sp| .{
                .kind = @intFromEnum(ValueKind.sparse_vector),
                .sparse_indices = if (sp.indices.len != 0) sp.indices.ptr else null,
                .floats = if (sp.values.len != 0) sp.values.ptr else null,
                .sparse_count = sp.indices.len,
                .float_count = sp.values.len,
            },
            .multi_dense => |md| .{
                .kind = @intFromEnum(ValueKind.multi_dense_vector),
                .rows = md.rows,
                .floats = if (md.values.len != 0) md.values.ptr else null,
                .float_count = md.values.len,
            },
        } else .{ .kind = @intFromEnum(ValueKind.null_val) },
    };
}

fn mapPluginStatus(rc: i32) anyerror {
    return switch (rc) {
        @intFromEnum(Status.cancelled) => error.SearchCancelled,
        @intFromEnum(Status.complexity) => error.QueryTooComplex,
        @intFromEnum(Status.oom) => error.OutOfMemory,
        @intFromEnum(Status.invalid_input) => error.InvalidInput,
        @intFromEnum(Status.invalid_explanation) => error.InvalidExplanation,
        else => error.ProviderFailure,
    };
}

test "ZS-373 validateDescriptor enforces ABI v1 reserved zeros and lifecycle hook pairing" {
    const dummyCtor = struct {
        fn f() callconv(.c) ?*anyopaque {
            return null;
        }
    }.f;
    const dummyDtor = struct {
        fn f(_: ?*anyopaque) callconv(.c) void {}
    }.f;
    const dummySimScore = struct {
        fn f(_: ?*anyopaque, _: ?[*]const u8, _: usize, _: *const CSimilarityInputsV1) callconv(.c) f32 {
            return 1.0;
        }
    }.f;
    const dummyModScore = struct {
        fn f(_: ?*anyopaque, _: ?[*]const u8, _: usize, _: ?[*]const u8, _: usize, _: ?[*]const CModelRowV1, _: usize, _: ?[*]f32, _: *const CModelControlV1) callconv(.c) i32 {
            return 0;
        }
    }.f;

    var sim = CSimilarityV1{
        .struct_size = @sizeOf(CSimilarityV1),
        .requires_ttf = 0,
        .requires_collection_stats = 0,
        ._reserved = .{ 0, 0 },
        .name = "sim_ok",
        .version = 1,
        .create_instance = null,
        .destroy_instance = null,
        .score = dummySimScore,
        .explain = null,
    };
    var mod = CModelV1{
        .struct_size = @sizeOf(CModelV1),
        ._reserved = 0,
        .name = "mod_ok",
        .version = 1,
        .default_context_ptr = null,
        .default_context_len = 0,
        .create_instance = null,
        .destroy_instance = null,
        .score = dummyModScore,
    };
    const desc = CPluginDescriptorV1{
        .abi_version = abi_version,
        .struct_size = @sizeOf(CPluginDescriptorV1),
        .plugin_name = "test_plug",
        .similarity_count = 1,
        .model_count = 1,
        .similarities = @ptrCast(&sim),
        .models = @ptrCast(&mod),
    };
    _ = try validateDescriptor(&desc);

    // Non-zero reserved bytes must fail closed with IncompatiblePluginAbi.
    sim._reserved = .{ 1, 0 };
    try std.testing.expectError(error.IncompatiblePluginAbi, validateDescriptor(&desc));
    sim._reserved = .{ 0, 0 };
    mod._reserved = 1;
    try std.testing.expectError(error.IncompatiblePluginAbi, validateDescriptor(&desc));
    mod._reserved = 0;

    // Unpaired create_instance / destroy_instance must fail closed with InvalidPluginDescriptor.
    sim.create_instance = dummyCtor;
    try std.testing.expectError(error.InvalidPluginDescriptor, validateDescriptor(&desc));
    sim.create_instance = null;
    sim.destroy_instance = dummyDtor;
    try std.testing.expectError(error.InvalidPluginDescriptor, validateDescriptor(&desc));
    sim.destroy_instance = null;

    mod.create_instance = dummyCtor;
    try std.testing.expectError(error.InvalidPluginDescriptor, validateDescriptor(&desc));
    mod.create_instance = null;
    mod.destroy_instance = dummyDtor;
    try std.testing.expectError(error.InvalidPluginDescriptor, validateDescriptor(&desc));
    mod.create_instance = dummyCtor;
    _ = try validateDescriptor(&desc);
}
