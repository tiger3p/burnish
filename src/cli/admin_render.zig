//! Output Renderers, Exit-Code Classifiers & Schema Apply Spec Compiler for `burnish admin` (`ZS-320`).
const std = @import("std");
const A = std.mem.Allocator;
const Io = std.Io;
const sdk = @import("../client.zig");
const wire = sdk.protocol;
const envs = @import("../runtime/environment.zig");
const model = @import("wimble_kernel").model.schema;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
const source_schema = @import("../product/source/schema.zig");
const schema_def = @import("../product/cluster/schema_def.zig");

const encodeHexBuf = sdk.json_fmt.encodeHexBuf;

fn decodeHexAlloc(a: A, text: []const u8) ![]u8 {
    if (text.len == 0) return error.InvalidHex;
    return sdk.json_fmt.decodeHexAlloc(a, text);
}

pub const ExitCode = struct {
    pub const ok: u8 = 0;
    pub const runtime_err: u8 = 1;
    pub const usage: u8 = 2;
    pub const auth_denied: u8 = 3;
    pub const timeout: u8 = 4;
    pub const rejected: u8 = 5;
};


const SchemaSideSpec = struct {
    fields: []const model.FieldDef,
    analyzers: []const model.AnalyzerDefinition = &.{},
    references: []const source_schema.Reference = &.{},
    default_ttl_ms: u64 = 0,
};

const SchemaApplySpec = struct {
    kind: ?[]const u8 = null,
    old: ?SchemaSideSpec = null,
    next: ?SchemaSideSpec = null,
    rules: ?schema_def.JsonRulesSpec = null,
    definition_hex: ?[]const u8 = null,
};


pub fn reportCliError(
    out: *Io.Writer,
    err_out: *Io.Writer,
    json_mode: bool,
    code: u8,
    category: []const u8,
    detail: []const u8,
) !void {
    try err_out.print("admin error ({s}, exit={d}): {s}\n", .{ category, code, detail });
    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = false,
            .exit_code = code,
            .@"error" = category,
            .detail = detail,
        }, .{}, out);
        try out.writeByte('\n');
    }
}

pub fn classifyError(err: anyerror) struct { code: u8, tag: []const u8 } {
    return switch (err) {
        error.Usage,
        error.InvalidArguments,
        error.UnknownFlag,
        error.ConfirmationRequired,
        error.InvalidHex,
        error.InvalidNodeList,
        error.DuplicateNode,
        error.InvalidEndpoint,
        error.InvalidSchemaSpec,
        error.InvalidSchemaDefinition,
        error.NonCanonicalSchemaDefinition,
        error.InvalidSchemaTransform,
        error.InvalidLayoutSpec,
        error.InvalidLayoutRequest,
        error.InvalidOwnerRequest,
        error.InvalidMembershipRequest,
        error.InvalidSchemaRequest,
        error.InvalidIngestInput,
        error.InvalidBackupRequest,
        error.InvalidRestoreRequest,
        error.InvalidByQuerySpec,
        error.InvalidByQueryRequest,
        error.InvalidLifecycleRequest,
        error.InvalidDsl,
        error.DslTooDeep,
        error.InvalidQueryPlan,
        error.InvalidRelationPlan,
        error.InvalidValuePlan,
        error.InvalidRepoPath,
        error.InvalidClientPlan,
        error.InvalidSessionPlan,
        error.InvalidCallLimits,
        error.InvalidTlsLimits,
        error.InvalidTlsEndpoint,
        error.WrongDomain,
        error.SyntaxError,
        error.UnexpectedToken,
        error.UnknownField,
        error.DuplicateField,
        error.MissingField,
        => .{ .code = ExitCode.usage, .tag = "invalid_usage" },

        error.Unauthorized,
        error.Forbidden,
        error.NotAuthenticated,
        error.PrincipalChanged,
        => .{ .code = ExitCode.auth_denied, .tag = "auth_denied" },

        error.DeadlineExceeded,
        error.AuthenticationDeadlineExceeded,
        error.TlsHandshakeTimeout,
        error.DrainDeadlineExceeded,
        error.ObservationTimedOut,
        error.ConnectionTimedOut,
        error.Timeout,
        => .{ .code = ExitCode.timeout, .tag = "timeout" },

        error.OutcomeUnknown => .{ .code = ExitCode.rejected, .tag = "outcome_unknown" },

        else => .{ .code = ExitCode.runtime_err, .tag = "runtime_error" },
    };
}

pub const WireFailure = sdk.result_json.FailureValue;

pub fn classifyWireFailure(fail: WireFailure) struct { code: u8, tag: []const u8 } {
    return switch (fail.code) {
        .unauthorized, .forbidden => .{ .code = ExitCode.auth_denied, .tag = @tagName(fail.code) },
        .deadline_exceeded => .{ .code = ExitCode.timeout, .tag = "deadline_exceeded" },
        .invalid_input, .wrong_domain, .identity_conflict, .condition_failed => .{ .code = ExitCode.rejected, .tag = @tagName(fail.code) },
        else => .{ .code = if (fail.outcome_unknown) ExitCode.rejected else ExitCode.runtime_err, .tag = @tagName(fail.code) },
    };
}

pub fn reportWireFailure(fail: WireFailure, json_mode: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    const cl = classifyWireFailure(fail);
    try reportCliError(out, err_out, json_mode, cl.code, cl.tag, fail.detail orelse @tagName(fail.code));
    return cl.code;
}

pub const AdminTaskKind = enum {
    schema,
    layout,
    membership,
    owner,
    backup,
    restore,
    by_query,
};


pub fn isTaskTerminal(comptime kind: AdminTaskKind, val: anytype) bool {
    return switch (kind) {
        .schema => isSchemaPhaseTerminal(val.phase),
        .layout => isLayoutPhaseTerminal(val.phase),
        .membership => val.completed != 0,
        .owner => val.phase != .preparing,
        .backup, .restore, .by_query => val.isTerminal(),
    };
}

pub fn renderTaskValue(comptime kind: AdminTaskKind, val: anytype, json_mode: bool, is_cancel: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    return switch (kind) {
        .schema => renderSchemaStruct(val, json_mode, is_cancel, out, err_out),
        .layout => renderLayoutStruct(val, json_mode, is_cancel, out, err_out),
        .membership => renderMembershipStruct(val, json_mode, out, err_out),
        .owner => renderOwnerStruct(val, json_mode, out, err_out),
        .backup => renderBackupStruct(val, json_mode, out, err_out),
        .restore => renderRestoreStruct(val, json_mode, out, err_out),
        .by_query => renderByQueryStruct(val, json_mode, is_cancel, out, err_out),
    };
}


pub const CompiledSchemaBundle = struct {
    bytes: []u8,
    has_drops: bool,

    pub fn deinit(self: CompiledSchemaBundle, a: A) void {
        a.free(self.bytes);
    }
};

pub fn compileSchemaApplySpec(a: A, io: Io, raw_json: []const u8, providers: []const Provider) !CompiledSchemaBundle {
    return compileSchemaApplySpecInner(a, io, raw_json, providers) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidHex => error.InvalidHex,
        error.InvalidSchemaSpec => error.InvalidSchemaSpec,
        else => error.InvalidSchemaSpec,
    };
}

fn compileSchemaApplySpecInner(a: A, io: Io, raw_json: []const u8, providers: []const Provider) !CompiledSchemaBundle {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const parsed = std.json.parseFromSlice(SchemaApplySpec, aa, raw_json, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .parse_numbers = false,
        .allocate = .alloc_always,
    }) catch return error.InvalidSchemaSpec;
    const spec = parsed.value;

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    if (spec.definition_hex) |dhex| {
        if (spec.kind != null or spec.old != null or spec.next != null or spec.rules != null) {
            return error.InvalidSchemaSpec;
        }
        const decoded_bytes = decodeHexAlloc(a, dhex) catch return error.InvalidHex;
        errdefer a.free(decoded_bytes);
        var def = try schema_def.Definition.decode(env, decoded_bytes, providers);
        defer def.deinit();
        const has_drops = def.rules.drop_fields.len != 0 or def.rules.drop_relations.len != 0;
        return .{ .bytes = decoded_bytes, .has_drops = has_drops };
    }

    const kind = spec.kind orelse return error.InvalidSchemaSpec;
    const old_side = spec.old orelse return error.InvalidSchemaSpec;
    const next_side = spec.next orelse return error.InvalidSchemaSpec;
    if (kind.len == 0) return error.InvalidSchemaSpec;

    var old_m = model.Schema.init(a);
    defer old_m.deinit();
    for (providers) |p| try old_m.registerProvider(p);
    for (old_side.analyzers) |an| try old_m.registerAnalyzer(an);
    for (old_side.fields) |fd| _ = try old_m.addField(fd);

    var next_m = model.Schema.init(a);
    defer next_m.deinit();
    for (providers) |p| try next_m.registerProvider(p);
    for (next_side.analyzers) |an| try next_m.registerAnalyzer(an);
    for (next_side.fields) |fd| _ = try next_m.addField(fd);

    const old_s = try source_schema.Schema.createWithOptions(env, kind, &old_m, old_side.references, .{ .default_ttl_ms = old_side.default_ttl_ms });
    defer old_s.release();
    const next_s = try source_schema.Schema.createWithOptions(env, kind, &next_m, next_side.references, .{ .default_ttl_ms = next_side.default_ttl_ms });
    defer next_s.release();

    const rules = schema_def.compileJsonRules(aa, old_s, next_s, spec.rules) catch |err| switch (err) {
        error.InvalidSchemaTransform => return error.InvalidSchemaSpec,
        else => return err,
    };

    var def = try schema_def.Definition.create(a, old_s, next_s, rules);
    defer def.deinit();

    return .{
        .bytes = try a.dupe(u8, def.bytes),
        .has_drops = rules.drop_fields.len != 0 or rules.drop_relations.len != 0,
    };
}


pub fn isSchemaPhaseTerminal(phase: wire.schema.Phase) bool {
    return phase == .aborted or phase == .activated or phase == .checkpointed;
}

pub fn renderSchemaStruct(sr: wire.schema.Result, json_mode: bool, is_cancel: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &sr.id);
    const terminal = isSchemaPhaseTerminal(sr.phase);

    const ok = if (is_cancel)
        (sr.decision == .accepted or sr.decision == .retired)
    else
        (sr.decision == .accepted and sr.phase != .aborted);

    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(sr.decision),
            .epoch = sr.epoch,
            .phase = @tagName(sr.phase),
            .terminal = terminal,
            .cut = sr.cut,
            .closed = sr.closed,
            .activated = sr.activated,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "schema task={s} epoch={d} decision={s} phase={s} terminal={s} cut_idx={d}\n",
            .{ &id_hex, sr.epoch, @tagName(sr.decision), @tagName(sr.phase), if (terminal) "true" else "false", sr.cut.index },
        );
    }
    if (!ok) {
        try err_out.print("schema operation rejected: decision={s} phase={s}\n", .{ @tagName(sr.decision), @tagName(sr.phase) });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn isLayoutPhaseTerminal(phase: wire.layout.Phase) bool {
    return phase == .completed or phase == .cancelled;
}

pub fn renderLayoutStruct(lr: wire.layout.Result, json_mode: bool, is_cancel: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &lr.id);
    const terminal = isLayoutPhaseTerminal(lr.phase);

    const ok = if (is_cancel)
        (lr.decision == .accepted or lr.decision == .retired)
    else
        (lr.decision == .accepted and lr.phase != .cancelled);

    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(lr.decision),
            .phase = @tagName(lr.phase),
            .terminal = terminal,
            .started = lr.started,
            .activated = lr.activated,
            .completed = lr.completed,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "layout task={s} decision={s} phase={s} terminal={s} started={d} activated={d} completed={d}\n",
            .{ &id_hex, @tagName(lr.decision), @tagName(lr.phase), if (terminal) "true" else "false", lr.started, lr.activated, lr.completed },
        );
    }
    if (!ok) {
        try err_out.print("layout operation rejected: decision={s} phase={s}\n", .{ @tagName(lr.decision), @tagName(lr.phase) });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn renderMembershipStruct(mr: wire.membership.Result, json_mode: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &mr.id);
    const ok = (mr.decision == .accepted);

    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(mr.decision),
            .terminal = mr.completed != 0,
            .started = mr.started,
            .completed = mr.completed,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "membership task={s} decision={s} terminal={s} started={d} completed={d}\n",
            .{ &id_hex, @tagName(mr.decision), if (mr.completed != 0) "true" else "false", mr.started, mr.completed },
        );
    }
    if (!ok) {
        try err_out.print("membership operation rejected: decision={s}\n", .{@tagName(mr.decision)});
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn renderOwnerStruct(ores: wire.owner.Result, json_mode: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &ores.id);
    const terminal = (ores.phase != .preparing);
    const ok = (ores.decision == .accepted and (!terminal or ores.phase == .completed));

    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(ores.decision),
            .phase = @tagName(ores.phase),
            .owner = ores.owner,
            .terminal = terminal,
            .started = ores.started,
            .completed = ores.completed,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "owner task={s} decision={s} phase={s} owner={d} terminal={s} started={d} completed={d}\n",
            .{ &id_hex, @tagName(ores.decision), @tagName(ores.phase), ores.owner, if (terminal) "true" else "false", ores.started, ores.completed },
        );
    }
    if (!ok) {
        try err_out.print("owner transfer rejected: decision={s} phase={s}\n", .{ @tagName(ores.decision), @tagName(ores.phase) });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn renderIngestResultValue(res: *sdk.Result, json_mode: bool, is_cancel: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    return switch (res.value()) {
        .failure => |fail| reportWireFailure(fail, json_mode, out, err_out),
        .ingest => |prog| blk: {
            var id_hex: [32]u8 = undefined;
            var chain_hex: [64]u8 = undefined;
            _ = encodeHexBuf(&id_hex, &prog.handle.id);
            _ = encodeHexBuf(&chain_hex, &prog.chain);

            const ok = if (is_cancel)
                (prog.decision == .accepted or prog.phase == .cancelled)
            else
                (prog.decision == .accepted and prog.phase != .failed and prog.phase != .cancelled);

            if (json_mode) {
                try std.json.Stringify.value(.{
                    .ok = ok,
                    .id = &id_hex,
                    .epoch = prog.handle.epoch,
                    .decision = @tagName(prog.decision),
                    .phase = @tagName(prog.phase),
                    .failure = if (prog.failure == .none) null else @tagName(prog.failure),
                    .pages = prog.pages,
                    .received = prog.received,
                    .terminal = prog.terminal,
                    .succeeded = prog.succeeded,
                    .chain = &chain_hex,
                    .complete = prog.complete(),
                }, .{}, out);
                try out.writeByte('\n');
            } else {
                try out.print(
                    "ingest id={s} epoch={d} decision={s} phase={s} pages={d} received={d} terminal={d} succeeded={d}\n",
                    .{ &id_hex, prog.handle.epoch, @tagName(prog.decision), @tagName(prog.phase), prog.pages, prog.received, prog.terminal, prog.succeeded },
                );
            }
            if (!ok) {
                try err_out.print("ingest operation rejected: decision={s} phase={s}\n", .{ @tagName(prog.decision), @tagName(prog.phase) });
                break :blk ExitCode.rejected;
            }
            break :blk ExitCode.ok;
        },
        else => error.UnexpectedResult,
    };
}


pub fn renderBackupStruct(bres: wire.backup.BackupResult, json_mode: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &bres.id);
    const terminal = bres.isTerminal();
    const ok = (bres.decision == .accepted and (!terminal or bres.phase == .completed));
    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(bres.decision),
            .phase = @tagName(bres.phase),
            .terminal = terminal,
            .backup_ts = bres.backup_ts,
            .shards = bres.shards,
            .total_blobs = bres.total_blobs,
            .new_blobs = bres.new_blobs,
            .reused_blobs = bres.reused_blobs,
            .total_bytes = bres.total_bytes,
            .new_bytes = bres.new_bytes,
            .started = bres.started,
            .completed = bres.completed,
            .message = bres.message,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "backup id={s} decision={s} phase={s} terminal={s} backup_ts={d} shards={d} blobs={d} (new={d} reused={d}) bytes={d} (new={d})\n",
            .{
                &id_hex,
                @tagName(bres.decision),
                @tagName(bres.phase),
                if (terminal) "true" else "false",
                bres.backup_ts,
                bres.shards,
                bres.total_blobs,
                bres.new_blobs,
                bres.reused_blobs,
                bres.total_bytes,
                bres.new_bytes,
            },
        );
    }
    if (!ok) {
        try err_out.print("backup rejected/failed: decision={s} phase={s} msg={s}\n", .{ @tagName(bres.decision), @tagName(bres.phase), bres.message });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn renderRestoreStruct(rres: wire.backup.RestoreResult, json_mode: bool, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var id_hex: [32]u8 = undefined;
    var bid_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &rres.id);
    _ = encodeHexBuf(&bid_hex, &rres.backup_id);
    const terminal = rres.isTerminal();
    const ok = (rres.decision == .accepted and (!terminal or rres.phase == .completed));
    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .decision = @tagName(rres.decision),
            .phase = @tagName(rres.phase),
            .terminal = terminal,
            .backup_id = &bid_hex,
            .backup_ts = rres.backup_ts,
            .restored_shards = rres.restored_shards,
            .restored_entities = rres.restored_entities,
            .started = rres.started,
            .completed = rres.completed,
            .message = rres.message,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "restore id={s} decision={s} phase={s} terminal={s} backup_id={s} backup_ts={d} shards={d} entities={d}\n",
            .{
                &id_hex,
                @tagName(rres.decision),
                @tagName(rres.phase),
                if (terminal) "true" else "false",
                &bid_hex,
                rres.backup_ts,
                rres.restored_shards,
                rres.restored_entities,
            },
        );
    }
    if (!ok) {
        try err_out.print("restore rejected/failed: decision={s} phase={s} msg={s}\n", .{ @tagName(rres.decision), @tagName(rres.phase), rres.message });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


pub fn renderByQueryStruct(
    bq: wire.lifecycle.ByQueryResult,
    json_mode: bool,
    is_cancel: bool,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    var id_hex: [32]u8 = undefined;
    _ = encodeHexBuf(&id_hex, &bq.id);
    const terminal = bq.isTerminal();
    const ok = if (is_cancel)
        (bq.decision == .accepted and (bq.cancel_requested or bq.phase == .cancelled or bq.phase == .completed))
    else
        (bq.decision == .accepted and (!terminal or bq.phase == .completed));

    if (json_mode) {
        try std.json.Stringify.value(.{
            .ok = ok,
            .id = &id_hex,
            .op = @tagName(bq.op),
            .decision = @tagName(bq.decision),
            .phase = @tagName(bq.phase),
            .conflicts_policy = @tagName(bq.conflicts_policy),
            .cancel_requested = bq.cancel_requested,
            .terminal = terminal,
            .snapshot_hlc = bq.snapshot_hlc,
            .version_sequence = if (bq.version) |v| v.sequence else @as(?u64, null),
            .matched = bq.matched,
            .succeeded = bq.succeeded,
            .version_conflicts = bq.version_conflicts,
            .batches = bq.batches,
            .started = bq.started,
            .completed = bq.completed,
            .message = bq.message,
        }, .{}, out);
        try out.writeByte('\n');
    } else {
        try out.print(
            "by_query id={s} op={s} decision={s} phase={s} matched={d} succeeded={d} conflicts={d} batches={d} terminal={s}\n",
            .{
                &id_hex,
                @tagName(bq.op),
                @tagName(bq.decision),
                @tagName(bq.phase),
                bq.matched,
                bq.succeeded,
                bq.version_conflicts,
                bq.batches,
                if (terminal) "true" else "false",
            },
        );
    }
    if (!ok) {
        try err_out.print("by_query rejected/failed: decision={s} phase={s} msg={s}\n", .{ @tagName(bq.decision), @tagName(bq.phase), bq.message });
        return ExitCode.rejected;
    }
    return ExitCode.ok;
}


test "GA-CLI-1 compileSchemaApplySpec auto-sorts rules, preserves 64-bit u64/binary/json defaults, and validates partial drop_fields" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const spec_json =
        \\{
        \\  "kind": "article",
        \\  "old": {
        \\    "fields": [
        \\      {"name": "title", "type": "text", "indexed": true, "stored": true},
        \\      {"name": "legacy_note", "type": "string", "indexed": true, "stored": true}
        \\    ]
        \\  },
        \\  "next": {
        \\    "fields": [
        \\      {"name": "views", "type": "u64", "indexed": true, "stored": true, "fast": true},
        \\      {"name": "category", "type": "string", "indexed": true, "stored": true, "fast": true},
        \\      {"name": "payload", "type": "binary", "indexed": false, "stored": true},
        \\      {"name": "meta", "type": "json", "indexed": false, "stored": true},
        \\      {"name": "title", "type": "text", "indexed": true, "stored": true}
        \\    ]
        \\  },
        \\  "rules": {
        \\    "fields": [
        \\      {"target": "views", "source": null, "missing": {"value": [18446744073709551615]}},
        \\      {"target": "payload", "source": null, "missing": {"value": ["AQID"]}},
        \\      {"target": "meta", "source": null, "missing": {"value": [{"tag": "raw-json-str"}]}},
        \\      {"target": "title", "source": "title", "missing": "absent"},
        \\      {"target": "category", "source": null, "missing": {"value": ["general"]}}
        \\    ],
        \\    "drop_fields": ["legacy_note"]
        \\  }
        \\}
    ;

    const compiled = try compileSchemaApplySpec(a, io, spec_json, &.{});
    defer compiled.deinit(a);
    try std.testing.expect(compiled.has_drops);

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    var decoded = try schema_def.Definition.decode(env, compiled.bytes, &.{});
    defer decoded.deinit();
    try std.testing.expectEqualStrings("article", decoded.next.kind);
    try std.testing.expectEqual(@as(usize, 5), decoded.rules.fields.len);
    try std.testing.expectEqualStrings("category", decoded.rules.fields[0].target);
    try std.testing.expectEqualStrings("meta", decoded.rules.fields[1].target);
    try std.testing.expectEqualStrings("{\"tag\":\"raw-json-str\"}", decoded.rules.fields[1].missing.value[0]);
    try std.testing.expectEqualStrings("payload", decoded.rules.fields[2].target);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, decoded.rules.fields[2].missing.value[0]);
    try std.testing.expectEqualStrings("title", decoded.rules.fields[3].target);
    try std.testing.expectEqualStrings("views", decoded.rules.fields[4].target);
    try std.testing.expectEqualStrings("18446744073709551615", decoded.rules.fields[4].missing.value[0]);

    // Partial `rules` with explicit `drop_fields` and omitted `fields` must validate `drop_fields`!
    const bad_partial =
        \\{
        \\  "kind": "article",
        \\  "old": {"fields": [{"name": "title", "type": "text", "indexed": true, "stored": true}]},
        \\  "next": {"fields": [{"name": "title", "type": "text", "indexed": true, "stored": true}]},
        \\  "rules": {"drop_fields": ["typo_field"]}
        \\}
    ;
    try std.testing.expectError(error.InvalidSchemaSpec, compileSchemaApplySpec(a, io, bad_partial, &.{}));
    try std.testing.expectError(error.InvalidHex, compileSchemaApplySpec(a, io, "{\"definition_hex\":\"\"}", &.{}));
}
