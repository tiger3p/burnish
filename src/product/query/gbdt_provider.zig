//! Product-layer `model_registry.Entry` adapter for the built-in pure-Zig GBDT reranker.
//!
//! Wraps `core/query/ranking/gbdt.Model` into a coordinator-owned, thread-safe,
//! atomic-refcounted `model_registry.Entry` with zero per-row heap allocation
//! and cooperative `ModelControl` work/cancellation budget enforcement.
const std = @import("std");
const A = std.mem.Allocator;
const gbdt = @import("wimble_kernel").query.ranking.gbdt;
const model_registry = @import("model_registry.zig");
const raw_model = @import("../../protocol/search/model.zig");

/// Maximum declarative GBDT JSON model file size (64 MiB).
pub const max_model_file_bytes: usize = 64 * 1024 * 1024;

/// Optional leading virtual score features prepended before `stage.features`.
pub const ScorePrefix = enum {
    /// Feature `i` maps directly to `row.values[i]`.
    none,
    /// Feature `0` is `row.base_score`, feature `i + 1` is `row.values[i]`.
    base_score,
    /// Feature `0` is `row.base_score`, feature `1` is `row.score`, feature `i + 2` is `row.values[i]`.
    base_and_prev,

    pub fn parse(raw: []const u8) !ScorePrefix {
        if (std.mem.eql(u8, raw, "none")) return .none;
        if (std.mem.eql(u8, raw, "base_score")) return .base_score;
        if (std.mem.eql(u8, raw, "base_and_prev")) return .base_and_prev;
        return error.InvalidGbdtConfig;
    }
};

pub const Options = struct {
    load: gbdt.LoadOptions = .{},
    score_prefix: ScorePrefix = .none,
};

pub const Binding = struct {
    allocator: A,
    refs: std.atomic.Value(usize),
    name: []const u8,
    version: u64,
    model: *gbdt.Model,
    score_prefix: ScorePrefix,

    pub fn loadFromJson(
        a: A,
        name: []const u8,
        version: u64,
        json_bytes: []const u8,
        opts: Options,
    ) !*Binding {
        if (name.len == 0 or !std.unicode.utf8ValidateSlice(name)) return error.InvalidQueryPlan;
        const model = try gbdt.Model.parseJson(a, json_bytes, opts.load);
        errdefer model.release();
        const self = try a.create(Binding);
        errdefer a.destroy(self);
        const owned_name = try a.dupe(u8, name);
        errdefer a.free(owned_name);
        self.* = .{
            .allocator = a,
            .refs = .init(1),
            .name = owned_name,
            .version = version,
            .model = model,
            .score_prefix = opts.score_prefix,
        };
        return self;
    }

    pub fn loadFromFile(
        a: A,
        io: std.Io,
        name: []const u8,
        version: u64,
        path: []const u8,
        opts: Options,
    ) !*Binding {
        if (path.len == 0) return error.InvalidGbdtConfig;
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);
        const len = std.math.cast(usize, try file.length(io)) orelse return error.GbdtModelTooLarge;
        if (len == 0) return error.InvalidGbdtModel;
        if (len > max_model_file_bytes) return error.GbdtModelTooLarge;
        const bytes = try a.alloc(u8, len);
        defer a.free(bytes);
        if (try file.readPositionalAll(io, bytes, 0) != len or try file.length(io) != len) {
            return error.InvalidGbdtModel;
        }
        return loadFromJson(a, name, version, bytes, opts);
    }

    pub fn retain(self: *Binding) void {
        const prev = self.refs.fetchAdd(1, .monotonic);
        std.debug.assert(prev > 0);
    }

    pub fn release(self: *Binding) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            self.model.release();
            a.free(self.name);
            a.destroy(self);
        }
    }

    pub fn entry(self: *Binding) model_registry.Entry {
        return .{
            .name = self.name,
            .version = self.version,
            .handle = self,
            .retain = opaqueRetain,
            .release = opaqueRelease,
            .score = scoreCallback,
        };
    }

    fn opaqueRetain(ptr: ?*anyopaque) void {
        const self: *Binding = @ptrCast(@alignCast(ptr.?));
        self.retain();
    }

    fn opaqueRelease(ptr: ?*anyopaque) void {
        const self: *Binding = @ptrCast(@alignCast(ptr.?));
        self.release();
    }

    fn scoreCallback(
        ptr: ?*anyopaque,
        _: []const u8,
        _: []const u8,
        rows: []const model_registry.Row,
        out: []f32,
        control: model_registry.Control,
    ) anyerror!void {
        const self: *const Binding = @ptrCast(@alignCast(ptr.?));
        if (rows.len != out.len) return error.InvalidModelOutput;

        const RowCtx = struct {
            row: model_registry.Row,
            prefix: ScorePrefix,

            fn get(ctx: @This(), idx: u32) ?f64 {
                const val_idx: usize = switch (ctx.prefix) {
                    .none => idx,
                    .base_score => if (idx == 0) return @floatCast(ctx.row.base_score) else idx - 1,
                    .base_and_prev => switch (idx) {
                        0 => return @floatCast(ctx.row.base_score),
                        1 => return @floatCast(ctx.row.score),
                        else => idx - 2,
                    },
                };
                if (val_idx >= ctx.row.values.len) return null;
                return extractNumeric(ctx.row.values[val_idx]);
            }
        };

        for (rows, out) |row, *dst| {
            try control.check();
            dst.* = try self.model.predictControlled(
                RowCtx{ .row = row, .prefix = self.score_prefix },
                RowCtx.get,
                control,
            );
        }
    }
};

fn extractNumeric(val: raw_model.Value) ?f64 {
    return switch (val) {
        .scalar => |opt| if (opt) |sc| switch (sc) {
            .unsigned => |u| @floatFromInt(u),
            .signed => |s| @floatFromInt(s),
            .real => |r| @floatCast(r),
            .boolean => |b| if (b) 1.0 else 0.0,
            .bytes => null,
        } else null,
        .text, .vector => null,
    };
}
