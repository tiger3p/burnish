//! Burnish / Wimble External Tokenizer Plugin (C ABI v1) backed by `tiger3p/bmo-ko`.
//!
//! Strictly lives outside `src/core/` (loaded dynamically by Burnish's product-layer
//! `tokenizer_plugins` loader in `src/product/analysis/tokenizer_plugin.zig`).
//!
//! Exposed tokenizer IDs (all sharing a single immutable `bmo.Analyzer` + lock-free workspace pool):
//! - `bmo-ko`            (v1): Search default — `mixed` decompound, no typo rewrite, stops particles/endings/punctuation
//! - `bmo-ko-colloquial` (v1): Search + colloquial/basic typo recovery (`BMO_TYPO_PRESET_COLLOQUIAL`)
//! - `bmo-ko-full`       (v1): Search + full typo/colloquial/lengthening recovery (`BMO_TYPO_PRESET_FULL`)
//! - `bmo-ko-raw`        (v1): Raw morphemes (`decompound = none`, no POS stop filtering) for `/v1/analyze` inspection
//!
//! Optional runtime environment variables:
//! - `BMO_KO_USER_DICT`: path to a UTF-8 TSV user dictionary loaded once at plugin initialization.
const std = @import("std");
const bmo = @import("bmo");

pub const WIMBLE_TOKENIZER_PLUGIN_ABI_VERSION: u32 = 1;

pub const WIMBLE_TOK_OK: i32 = 0;
pub const WIMBLE_TOK_ERR_FAILED: i32 = 1;
pub const WIMBLE_TOK_ERR_INVALID_INPUT: i32 = 2;
pub const WIMBLE_TOK_ERR_OOM: i32 = 3;
pub const WIMBLE_TOK_ERR_TOO_MANY_POSITIONS: i32 = 4;
pub const WIMBLE_TOK_ERR_INVALID_UTF8: i32 = 5;
pub const WIMBLE_TOK_ERR_TOO_LARGE: i32 = 6;

const max_chunk_codepoints: usize = 256;
const min_preferred_break_codepoints: usize = 64;
const max_pooled_workspaces: usize = 32;
const max_user_dict_bytes: usize = 4 * 1024 * 1024;

pub const CTokenSinkV1 = extern struct {
    ctx: ?*anyopaque,
    emit: ?*const fn (
        ctx: ?*anyopaque,
        text_ptr: ?[*]const u8,
        text_len: usize,
        increment: u32,
        position_length: u32,
        start: u32,
        end: u32,
        exact_byte_offsets: u8,
    ) callconv(.c) i32,
    set_end: ?*const fn (
        ctx: ?*anyopaque,
        final_offset: u32,
        end_increment: u32,
    ) callconv(.c) i32,
};

pub const CNormalizeSinkV1 = extern struct {
    ctx: ?*anyopaque,
    set_output: ?*const fn (
        ctx: ?*anyopaque,
        out_ptr: ?[*]const u8,
        out_len: usize,
    ) callconv(.c) i32,
};

pub const CTokenizerV1 = extern struct {
    struct_size: u32,
    version: u32,
    identity_normalizer: u8,
    _reserved: [7]u8 = .{ 0, 0, 0, 0, 0, 0, 0 },
    id: ?[*:0]const u8,
    default_normalizer_context_ptr: ?[*]const u8 = null,
    default_normalizer_context_len: usize = 0,
    create_instance: ?*const fn () callconv(.c) ?*anyopaque,
    destroy_instance: ?*const fn (?*anyopaque) callconv(.c) void,
    tokenize: ?*const fn (?*anyopaque, ?[*]const u8, usize, *const CTokenSinkV1) callconv(.c) i32,
    normalize: ?*const fn (?*anyopaque, ?[*]const u8, usize, ?[*]const u8, usize, *const CNormalizeSinkV1) callconv(.c) i32 = null,
};

pub const CTokenizerPluginDescriptorV1 = extern struct {
    abi_version: u32,
    struct_size: u32,
    plugin_name: ?[*:0]const u8,
    tokenizer_count: u32,
    _reserved: u32 = 0,
    tokenizers: ?[*]const CTokenizerV1,
};

const Preset = struct {
    decompound: bmo.DecompoundMode,
    typo_mode: u8,
    filter_stop_pos: bool,
};

const preset_search = Preset{
    .decompound = .mixed,
    .typo_mode = bmo.TypoFlag.none,
    .filter_stop_pos = true,
};
const preset_colloquial = Preset{
    .decompound = .mixed,
    .typo_mode = bmo.TypoFlag.preset_colloquial,
    .filter_stop_pos = true,
};
const preset_full = Preset{
    .decompound = .mixed,
    .typo_mode = bmo.TypoFlag.preset_full,
    .filter_stop_pos = true,
};
const preset_raw = Preset{
    .decompound = .none,
    .typo_mode = bmo.TypoFlag.none,
    .filter_stop_pos = false,
};

const WorkspaceSlot = struct {
    busy: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    ws: ?bmo.Workspace = null,
};

const SharedEngine = struct {
    base_analyzer: bmo.Analyzer,
    user_dict: ?bmo.UserDict = null,
    active_analyzer: bmo.Analyzer,
    has_derived_analyzer: bool = false,
    slots: [max_pooled_workspaces]WorkspaceSlot = undefined,

    fn init() !*SharedEngine {
        const eng = try std.heap.c_allocator.create(SharedEngine);
        errdefer std.heap.c_allocator.destroy(eng);

        var base = try bmo.openBundled();
        errdefer base.deinit();

        var ud: ?bmo.UserDict = null;
        errdefer if (ud) |*d| d.deinit();

        var active = base;
        var has_derived = false;

        if (std.c.getenv("BMO_KO_USER_DICT")) |raw_path| {
            const path = std.mem.sliceTo(raw_path, 0);
            if (path.len != 0) {
                if (readFileCAlloc(path, max_user_dict_bytes)) |tsv| {
                    defer std.heap.c_allocator.free(tsv);
                    var loaded_ud = try bmo.UserDict.initFromTsv(tsv);
                    errdefer loaded_ud.deinit();
                    active = try base.withUserDict(&loaded_ud);
                    ud = loaded_ud;
                    has_derived = true;
                } else |_| {}
            }
        }

        eng.* = .{
            .base_analyzer = base,
            .user_dict = ud,
            .active_analyzer = active,
            .has_derived_analyzer = has_derived,
            .slots = undefined,
        };
        for (&eng.slots) |*slot| slot.* = .{};
        return eng;
    }

    fn deinit(self: *SharedEngine) void {
        for (&self.slots) |*slot| {
            if (slot.ws) |*ws| {
                ws.deinit();
                slot.ws = null;
            }
        }
        if (self.has_derived_analyzer) {
            self.active_analyzer.deinit();
        }
        if (self.user_dict) |*ud| {
            ud.deinit();
        }
        self.base_analyzer.deinit();
        std.heap.c_allocator.destroy(self);
    }

    const WorkspaceLease = struct {
        engine: *SharedEngine,
        slot_idx: ?usize,
        ephemeral: ?bmo.Workspace = null,

        fn ptr(self: *WorkspaceLease) *bmo.Workspace {
            if (self.slot_idx) |idx| {
                return &self.engine.slots[idx].ws.?;
            }
            return &self.ephemeral.?;
        }

        fn release(self: *WorkspaceLease) void {
            if (self.slot_idx) |idx| {
                self.engine.slots[idx].busy.store(false, .release);
            } else if (self.ephemeral) |*ws| {
                ws.deinit();
                self.ephemeral = null;
            }
        }
    };

    fn acquireWorkspace(self: *SharedEngine) bmo.Error!WorkspaceLease {
        for (&self.slots, 0..) |*slot, idx| {
            if (slot.busy.cmpxchgWeak(false, true, .acquire, .monotonic) == null) {
                if (slot.ws == null) {
                    slot.ws = bmo.Workspace.init() catch |err| {
                        slot.busy.store(false, .release);
                        return err;
                    };
                }
                return .{ .engine = self, .slot_idx = idx };
            }
        }
        return .{
            .engine = self,
            .slot_idx = null,
            .ephemeral = try bmo.Workspace.init(),
        };
    }
};

fn readFileCAlloc(path: [:0]const u8, limit: usize) ![]u8 {
    const f = std.c.fopen(path.ptr, "rb") orelse return error.OpenFailed;
    defer _ = std.c.fclose(f);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(std.heap.c_allocator);
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = std.c.fread(&buf, 1, buf.len, f);
        if (n == 0) break;
        if (out.items.len + n > limit) return error.FileTooBig;
        try out.appendSlice(std.heap.c_allocator, buf[0..n]);
    }
    return out.toOwnedSlice(std.heap.c_allocator);
}

var g_engine_lock: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
var g_engine: ?*SharedEngine = null;
var g_engine_refs: usize = 0;

fn lockEngine() void {
    while (g_engine_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
}

fn unlockEngine() void {
    g_engine_lock.store(false, .release);
}

fn acquireSharedEngine() ?*SharedEngine {
    lockEngine();
    defer unlockEngine();
    if (g_engine) |eng| {
        g_engine_refs += 1;
        return eng;
    }
    const eng = SharedEngine.init() catch return null;
    g_engine = eng;
    g_engine_refs = 1;
    return eng;
}

fn releaseSharedEngine() void {
    lockEngine();
    var to_free: ?*SharedEngine = null;
    if (g_engine_refs > 0) {
        g_engine_refs -= 1;
        if (g_engine_refs == 0) {
            to_free = g_engine;
            g_engine = null;
        }
    }
    unlockEngine();
    if (to_free) |eng| eng.deinit();
}

const Instance = struct {
    engine: *SharedEngine,
    preset: Preset,
};

fn createInstanceWithPreset(preset: Preset) ?*anyopaque {
    const eng = acquireSharedEngine() orelse return null;
    const inst = std.heap.c_allocator.create(Instance) catch {
        releaseSharedEngine();
        return null;
    };
    inst.* = .{ .engine = eng, .preset = preset };
    return inst;
}

fn createSearch() callconv(.c) ?*anyopaque {
    return createInstanceWithPreset(preset_search);
}

fn createColloquial() callconv(.c) ?*anyopaque {
    return createInstanceWithPreset(preset_colloquial);
}

fn createFull() callconv(.c) ?*anyopaque {
    return createInstanceWithPreset(preset_full);
}

fn createRaw() callconv(.c) ?*anyopaque {
    return createInstanceWithPreset(preset_raw);
}

fn destroyInstance(ptr: ?*anyopaque) callconv(.c) void {
    const raw = ptr orelse return;
    const inst: *Instance = @ptrCast(@alignCast(raw));
    std.heap.c_allocator.destroy(inst);
    releaseSharedEngine();
}

/// Korean search stop POS tags (Sejong tagset):
/// - Particles (`조사`): JKS, JKC, JKG, JKO, JKB, JKV, JKQ, JX, JC
/// - Endings (`어미`): EP, EF, EC, ETN, ETM
/// - Punctuation/Symbols (`기호`): SF, SE, SSO, SSC, SC, SY, SP
/// Preserves SL (foreign words), SH (Hanja), SN (numbers), nouns, verbs, adjectives, adverbs, roots.
fn isKoreanSearchStopPos(pos: []const u8) bool {
    if (pos.len < 2) return false;
    return switch (pos[0]) {
        'J' => std.mem.eql(u8, pos, "JKS") or
            std.mem.eql(u8, pos, "JKC") or
            std.mem.eql(u8, pos, "JKG") or
            std.mem.eql(u8, pos, "JKO") or
            std.mem.eql(u8, pos, "JKB") or
            std.mem.eql(u8, pos, "JKV") or
            std.mem.eql(u8, pos, "JKQ") or
            std.mem.eql(u8, pos, "JX") or
            std.mem.eql(u8, pos, "JC"),
        'E' => std.mem.eql(u8, pos, "EP") or
            std.mem.eql(u8, pos, "EF") or
            std.mem.eql(u8, pos, "EC") or
            std.mem.eql(u8, pos, "ETN") or
            std.mem.eql(u8, pos, "ETM"),
        'S' => std.mem.eql(u8, pos, "SF") or
            std.mem.eql(u8, pos, "SE") or
            std.mem.eql(u8, pos, "SSO") or
            std.mem.eql(u8, pos, "SSC") or
            std.mem.eql(u8, pos, "SC") or
            std.mem.eql(u8, pos, "SY") or
            std.mem.eql(u8, pos, "SP"),
        else => false,
    };
}

/// Finds a safe UTF-8 chunk boundary within `max_chunk_codepoints` codepoints,
/// preferring newline -> sentence punctuation -> whitespace -> codepoint boundary.
fn nextChunkEnd(input: []const u8, start: usize) usize {
    var i: usize = start;
    var cp_count: usize = 0;
    var last_nl: ?usize = null;
    var last_punct: ?usize = null;
    var last_ws: ?usize = null;

    while (i < input.len and cp_count < max_chunk_codepoints) {
        const b0 = input[i];
        const seq_len: usize = std.unicode.utf8ByteSequenceLength(b0) catch 1;
        const next_i = @min(i + seq_len, input.len);
        cp_count += 1;

        if (cp_count >= min_preferred_break_codepoints) {
            if (b0 == '\n') {
                last_nl = next_i;
            } else if (b0 == '.' or b0 == '!' or b0 == '?') {
                last_punct = next_i;
            } else if (b0 == ' ' or b0 == '\t' or b0 == '\r') {
                last_ws = next_i;
            }
        }
        i = next_i;
    }

    if (i >= input.len) return input.len;
    if (last_nl) |p| return p;
    if (last_punct) |p| return p;
    if (last_ws) |p| return p;
    return i;
}

fn tokenizeImpl(
    raw_instance: ?*anyopaque,
    input_ptr: ?[*]const u8,
    input_len: usize,
    sink: *const CTokenSinkV1,
) callconv(.c) i32 {
    const inst_ptr = raw_instance orelse return WIMBLE_TOK_ERR_FAILED;
    const emit_fn = sink.emit orelse return WIMBLE_TOK_ERR_FAILED;
    const set_end_fn = sink.set_end orelse return WIMBLE_TOK_ERR_FAILED;
    if (input_len > std.math.maxInt(u32)) return WIMBLE_TOK_ERR_TOO_LARGE;

    const input: []const u8 = if (input_len == 0)
        ""
    else if (input_ptr) |p|
        p[0..input_len]
    else
        return WIMBLE_TOK_ERR_INVALID_INPUT;

    if (!std.unicode.utf8ValidateSlice(input)) return WIMBLE_TOK_ERR_INVALID_UTF8;
    if (input.len == 0) {
        return set_end_fn(sink.ctx, 0, 0);
    }

    const inst: *const Instance = @ptrCast(@alignCast(inst_ptr));
    var lease = inst.engine.acquireWorkspace() catch |err| return mapBmoErr(err);
    defer lease.release();

    var opt = bmo.defaultOptions();
    opt.decompound_mode = @intFromEnum(inst.preset.decompound);
    opt.typo_mode = inst.preset.typo_mode;

    var chunk_start: usize = 0;
    var emitted_any = false;
    var pending_gap: u32 = 0;

    while (chunk_start < input.len) {
        const chunk_end = nextChunkEnd(input, chunk_start);
        const chunk = input[chunk_start..chunk_end];
        const tokens = inst.engine.active_analyzer.analyzeWithOptions(lease.ptr(), chunk, opt) catch |err| {
            return mapBmoErr(err);
        };

        for (tokens) |tok| {
            const form = tok.form();
            const tok_inc: u32 = tok.position_increment;
            if (form.len == 0 or (inst.preset.filter_stop_pos and isKoreanSearchStopPos(tok.posName()))) {
                pending_gap +|= tok_inc;
                continue;
            }

            var inc: u32 = tok_inc +| pending_gap;
            if (!emitted_any and inc == 0) inc = 1;
            pending_gap = 0;
            emitted_any = true;

            const pos_len: u32 = @max(@as(u32, 1), @as(u32, tok.position_length));
            const abs_start_u64: u64 = @as(u64, chunk_start) + @as(u64, tok.byte_start);
            const abs_end_u64: u64 = @as(u64, chunk_start) + @as(u64, tok.byte_end);
            const start_off: u32 = @intCast(@min(abs_start_u64, input.len));
            const end_off: u32 = @intCast(@max(@as(u64, start_off), @min(abs_end_u64, input.len)));
            const exact: u8 = if (tok.hasExactOffset() and std.mem.eql(u8, form, input[start_off..end_off])) 1 else 0;

            const rc = emit_fn(
                sink.ctx,
                form.ptr,
                form.len,
                inc,
                pos_len,
                start_off,
                end_off,
                exact,
            );
            if (rc != WIMBLE_TOK_OK) return rc;
        }

        chunk_start = chunk_end;
    }

    return set_end_fn(sink.ctx, @intCast(input.len), pending_gap);
}

fn mapBmoErr(err: bmo.Error) i32 {
    return switch (err) {
        error.OutOfMemory => WIMBLE_TOK_ERR_OOM,
        error.InputTooLarge => WIMBLE_TOK_ERR_TOO_LARGE,
        error.InvalidArg => WIMBLE_TOK_ERR_INVALID_INPUT,
        else => WIMBLE_TOK_ERR_FAILED,
    };
}

const k_tokenizers = [_]CTokenizerV1{
    .{
        .struct_size = @sizeOf(CTokenizerV1),
        .version = 1,
        .identity_normalizer = 1,
        .id = "bmo-ko",
        .create_instance = createSearch,
        .destroy_instance = destroyInstance,
        .tokenize = tokenizeImpl,
    },
    .{
        .struct_size = @sizeOf(CTokenizerV1),
        .version = 1,
        .identity_normalizer = 1,
        .id = "bmo-ko-colloquial",
        .create_instance = createColloquial,
        .destroy_instance = destroyInstance,
        .tokenize = tokenizeImpl,
    },
    .{
        .struct_size = @sizeOf(CTokenizerV1),
        .version = 1,
        .identity_normalizer = 1,
        .id = "bmo-ko-full",
        .create_instance = createFull,
        .destroy_instance = destroyInstance,
        .tokenize = tokenizeImpl,
    },
    .{
        .struct_size = @sizeOf(CTokenizerV1),
        .version = 1,
        .identity_normalizer = 1,
        .id = "bmo-ko-raw",
        .create_instance = createRaw,
        .destroy_instance = destroyInstance,
        .tokenize = tokenizeImpl,
    },
};

const k_descriptor = CTokenizerPluginDescriptorV1{
    .abi_version = WIMBLE_TOKENIZER_PLUGIN_ABI_VERSION,
    .struct_size = @sizeOf(CTokenizerPluginDescriptorV1),
    .plugin_name = "burnish-bmo-ko",
    .tokenizer_count = k_tokenizers.len,
    .tokenizers = &k_tokenizers,
};

export fn wimble_tokenizer_plugin_describe_v1() callconv(.c) *const CTokenizerPluginDescriptorV1 {
    return &k_descriptor;
}

// ---------- Unit Tests ----------

const TestTok = struct {
    text: []u8,
    inc: u32,
    pos_len: u32,
    start: u32,
    end: u32,
    exact: bool,
};

const TestCollector = struct {
    a: std.mem.Allocator,
    items: std.ArrayList(TestTok) = .empty,
    final_offset: u32 = 0,
    end_inc: u32 = 0,

    fn deinit(self: *TestCollector) void {
        for (self.items.items) |it| self.a.free(it.text);
        self.items.deinit(self.a);
    }

    fn emit(
        ctx: ?*anyopaque,
        text_ptr: ?[*]const u8,
        text_len: usize,
        inc: u32,
        pos_len: u32,
        start: u32,
        end_off: u32,
        exact: u8,
    ) callconv(.c) i32 {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        const copy = self.a.dupe(u8, text_ptr.?[0..text_len]) catch return WIMBLE_TOK_ERR_OOM;
        self.items.append(self.a, .{
            .text = copy,
            .inc = inc,
            .pos_len = pos_len,
            .start = start,
            .end = end_off,
            .exact = exact != 0,
        }) catch {
            self.a.free(copy);
            return WIMBLE_TOK_ERR_OOM;
        };
        return WIMBLE_TOK_OK;
    }

    fn setEnd(ctx: ?*anyopaque, final_offset: u32, end_inc: u32) callconv(.c) i32 {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        self.final_offset = final_offset;
        self.end_inc = end_inc;
        return WIMBLE_TOK_OK;
    }

    fn sink(self: *TestCollector) CTokenSinkV1 {
        return .{ .ctx = self, .emit = emit, .set_end = setEnd };
    }
};

test "descriptor, search POS filtering, colloquial recovery, and long-text chunking" {
    const desc = wimble_tokenizer_plugin_describe_v1();
    try std.testing.expectEqual(@as(u32, 1), desc.abi_version);
    try std.testing.expectEqual(@as(u32, 4), desc.tokenizer_count);

    const search_inst = createSearch() orelse return error.InitFailed;
    defer destroyInstance(search_inst);
    const col_inst = createColloquial() orelse return error.InitFailed;
    defer destroyInstance(col_inst);
    const raw_inst = createRaw() orelse return error.InitFailed;
    defer destroyInstance(raw_inst);

    const a = std.testing.allocator;

    // 1. Search preset filters particles/endings/punctuation and preserves valid offsets & increments.
    {
        var col = TestCollector{ .a = a };
        defer col.deinit();
        const s = col.sink();
        const text = "하늘을 나는 새가 보인다.";
        try std.testing.expectEqual(WIMBLE_TOK_OK, tokenizeImpl(search_inst, text.ptr, text.len, &s));
        try std.testing.expect(col.items.items.len >= 3);
        try std.testing.expect(col.items.items[0].inc >= 1);
        for (col.items.items) |it| {
            try std.testing.expect(it.pos_len >= 1);
            try std.testing.expect(it.start <= it.end and it.end <= text.len);
            if (it.exact) try std.testing.expectEqualStrings(it.text, text[it.start..it.end]);
            // Particles/punctuation must be dropped.
            try std.testing.expect(!std.mem.eql(u8, it.text, "을"));
            try std.testing.expect(!std.mem.eql(u8, it.text, "가"));
            try std.testing.expect(!std.mem.eql(u8, it.text, "."));
        }
        try std.testing.expectEqual(@as(u32, @intCast(text.len)), col.final_offset);
    }

    // 2. Colloquial preset restores spoken forms cleanly without invalid offsets.
    {
        var col = TestCollector{ .a = a };
        defer col.deinit();
        const s = col.sink();
        const text = "국가기관껀줄 알았어";
        try std.testing.expectEqual(WIMBLE_TOK_OK, tokenizeImpl(col_inst, text.ptr, text.len, &s));
        try std.testing.expect(col.items.items.len >= 3);
        try std.testing.expect(col.items.items[0].inc >= 1);
        for (col.items.items) |it| {
            try std.testing.expect(it.start <= it.end and it.end <= text.len);
            if (it.exact) try std.testing.expectEqualStrings(it.text, text[it.start..it.end]);
        }
    }

    // 3. Long text (>600 codepoints) chunks cleanly across multiple bmo_analyze passes.
    {
        var big: std.ArrayList(u8) = .empty;
        defer big.deinit(a);
        for (0..30) |_| {
            try big.appendSlice(a, "분산 검색 엔진은 형태소 분석과 복합명사 분해를 정확히 처리해야 합니다.\n");
        }
        var col = TestCollector{ .a = a };
        defer col.deinit();
        const s = col.sink();
        try std.testing.expectEqual(WIMBLE_TOK_OK, tokenizeImpl(search_inst, big.items.ptr, big.items.len, &s));
        try std.testing.expect(col.items.items.len >= 90);
        try std.testing.expectEqual(@as(u32, @intCast(big.items.len)), col.final_offset);
        for (col.items.items) |it| {
            try std.testing.expect(it.start <= it.end and it.end <= big.items.len);
        }
    }

    // 4. Raw preset keeps particles/endings for /v1/analyze inspection.
    {
        var col = TestCollector{ .a = a };
        defer col.deinit();
        const s = col.sink();
        const text = "하늘을 나는 새";
        try std.testing.expectEqual(WIMBLE_TOK_OK, tokenizeImpl(raw_inst, text.ptr, text.len, &s));
        var saw_particle = false;
        for (col.items.items) |it| {
            if (std.mem.eql(u8, it.text, "을")) saw_particle = true;
        }
        try std.testing.expect(saw_particle);
    }
}
