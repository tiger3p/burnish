//! Non-Blocking Structured JSONL Operational & Slow-Request Logger (`ZS-296` `[GA-OBS-1]`).
//!
//! Concurrency, Security & Cost Invariants (`AGENTS.md §3, §5`):
//! - Zero blocking disk I/O on `raftLoop`, `reactor`, `state_exec`, `cpu_exec`, or
//!   `work_exec.progress`: callers serialize onto a stack `[4096]u8` buffer via
//!   `std.json.Stringify` and memcpy into a fixed `256 KiB` circular MPSC ring under
//!   a pure leaf mutex (`< 200 ns`). A dedicated background writer thread drains
//!   `\n`-aligned `<= 32 KiB` chunks to `0o600` (`O_APPEND | O_CLOEXEC`) disk files.
//! - Zero `std.log` fallback inside `writeChunk` (prevents recursive logging loops).
//!   When `obs_log_path` is `null` and slow-log thresholds are `0`, `shouldRecord*`
//!   short-circuits via a single relaxed atomic load (`0` formatting cost on hot path!).
//! - Two-phase `lockReopen` -> `prepareReopenLocked` -> `commitReopenLocked` integrates
//!   into `ClusterNode.reloadSecurity` (`SIGHUP` + `POST /admin/reload`) so `logrotate`
//!   reopens descriptors atomically without dropping pre-rotation lines.
//! - Configurable `redact_sensitive` (default `true`): replaces all query term/phrase/
//!   expansion literals, vector payloads, and entity keys/document bodies with
//!   `"[REDACTED]"`, while NEVER accepting or logging credentials/tokens in any mode.
const std = @import("std");
const wire = @import("../../protocol/client/root.zig");
const obs_ctx = @import("../../runtime/observation/context.zig");
const sink_mod = @import("../../runtime/observation/async_jsonl_sink.zig");

const max_record_bytes: usize = 4096;

pub const Level = enum {
    info,
    warn,
    err,
};

pub const EventKind = enum {
    node_started,
    node_draining,
    leader_handoff,
    shard_fenced,
    fenced_recovered,
    security_reloaded,
    backup_completed,
    backup_failed,
    restore_completed,
    restore_failed,
    slow_query,
    slow_write,
};

pub const Policy = struct {
    slow_query_ms: u64 = 0,
    slow_write_ms: u64 = 0,
    /// Optional microsecond-granularity overrides (takes precedence over `*_ms` when non-zero).
    slow_query_us: u64 = 0,
    slow_write_us: u64 = 0,
    redact_sensitive: bool = true,
};

pub const Counters = struct {
    total_records: u64,
    slow_queries_total: u64,
    slow_writes_total: u64,
    dropped_records: u64,
    write_errors: u64,
};

pub const Record = struct {
    level: Level = .info,
    event: EventKind,
    shard_id: ?u64 = null,
    method: ?[]const u8 = null,
    principal: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    duration_ns: ?u64 = null,
    hits: ?u64 = null,
    items: ?u64 = null,
    outcome: ?[]const u8 = null,
    observation: ?obs_ctx.Context = null,
    redacted: ?bool = null,
    summary: ?[]const u8 = null,
};

const WireRecord = struct {
    ts_ms: i64,
    ts_ns: i96,
    level: []const u8,
    event: []const u8,
    node_id: u64,
    shard_id: ?u64 = null,
    method: ?[]const u8 = null,
    principal: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    duration_ms: ?f64 = null,
    duration_us: ?u64 = null,
    hits: ?u64 = null,
    items: ?u64 = null,
    outcome: ?[]const u8 = null,
    trace_id: ?[]const u8 = null,
    span_id: ?[]const u8 = null,
    traceparent: ?[]const u8 = null,
    request_correlation: ?[]const u8 = null,
    redacted: ?bool = null,
    summary: ?[]const u8 = null,
};

pub const PreparedReopen = sink_mod.PreparedFile;

const Inner = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    node_id: u64,
    sink: sink_mod.AsyncJsonlSink,

    slow_query_ns: std.atomic.Value(u64) = .init(0),
    slow_write_ns: std.atomic.Value(u64) = .init(0),
    redact_sensitive: std.atomic.Value(bool) = .init(true),
    force_redact: std.atomic.Value(bool) = .init(false),

    total_records: std.atomic.Value(u64) = .init(0),
    slow_queries_total: std.atomic.Value(u64) = .init(0),
    slow_writes_total: std.atomic.Value(u64) = .init(0),
};

fn thresholdToNsSaturating(ms: u64, us: u64) u64 {
    if (us != 0) {
        return std.math.mul(u64, us, std.time.ns_per_us) catch std.math.maxInt(u64);
    }
    return std.math.mul(u64, ms, std.time.ns_per_ms) catch std.math.maxInt(u64);
}

pub const ObsLog = struct {
    inner: *Inner,

    pub fn init(a: std.mem.Allocator, io: std.Io, node_id: u64, file_path: ?[]const u8, policy: Policy) !ObsLog {
        var sink = sink_mod.AsyncJsonlSink.initWithRecent(a, io, file_path, .stderr, sink_mod.default_recent_capacity) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidObsLogPath,
            error.LogOpenFailed => error.ObsLogOpenFailed,
            else => err,
        };
        errdefer sink.deinit();

        const inner = try a.create(Inner);
        inner.* = .{
            .allocator = a,
            .io = io,
            .node_id = node_id,
            .sink = sink,
            .slow_query_ns = .init(thresholdToNsSaturating(policy.slow_query_ms, policy.slow_query_us)),
            .slow_write_ns = .init(thresholdToNsSaturating(policy.slow_write_ms, policy.slow_write_us)),
            .redact_sensitive = .init(policy.redact_sensitive),
        };
        return .{ .inner = inner };
    }

    pub fn deinit(self: *ObsLog) void {
        const inner = self.inner;
        inner.sink.deinit();
        const a = inner.allocator;
        a.destroy(inner);
        self.* = undefined;
    }

    pub fn flush(self: *ObsLog) void {
        self.inner.sink.flush();
    }

    pub fn isWriterRunning(self: *const ObsLog) bool {
        return self.inner.sink.isWriterRunning();
    }

    /// Forces sensitive literal/key redaction unconditionally (enabled when
    /// storage at-rest encryption is active so unencrypted log sinks never leak
    /// plaintext query literals or entity keys).
    pub fn setForceRedaction(self: *ObsLog, force: bool) void {
        self.inner.force_redact.store(force, .release);
        if (force) self.inner.redact_sensitive.store(true, .release);
    }

    pub fn updatePolicy(self: *ObsLog, policy: Policy) void {
        const inner = self.inner;
        inner.slow_query_ns.store(thresholdToNsSaturating(policy.slow_query_ms, policy.slow_query_us), .release);
        inner.slow_write_ns.store(thresholdToNsSaturating(policy.slow_write_ms, policy.slow_write_us), .release);
        const eff_redact = policy.redact_sensitive or inner.force_redact.load(.acquire);
        inner.redact_sensitive.store(eff_redact, .release);
    }

    pub inline fn slowQueryThresholdNs(self: *const ObsLog) u64 {
        return self.inner.slow_query_ns.load(.acquire);
    }

    pub inline fn slowWriteThresholdNs(self: *const ObsLog) u64 {
        return self.inner.slow_write_ns.load(.acquire);
    }

    pub inline fn redactSensitive(self: *const ObsLog) bool {
        return self.inner.redact_sensitive.load(.acquire) or self.inner.force_redact.load(.acquire);
    }

    pub inline fn hasDedicatedSink(self: *const ObsLog) bool {
        return self.inner.sink.hasFileSink();
    }

    pub inline fn shouldLogSlowQuery(self: *const ObsLog, elapsed_ns: u64) bool {
        const thr = self.slowQueryThresholdNs();
        return thr != 0 and elapsed_ns >= thr;
    }

    pub inline fn shouldLogSlowWrite(self: *const ObsLog, elapsed_ns: u64) bool {
        const thr = self.slowWriteThresholdNs();
        return thr != 0 and elapsed_ns >= thr;
    }

    pub fn lockReopen(self: *ObsLog) void {
        self.inner.sink.lockReopen();
    }

    pub fn unlockReopen(self: *ObsLog) void {
        self.inner.sink.unlockReopen();
    }

    pub fn prepareReopenLocked(self: *ObsLog, file_path: ?[]const u8) !PreparedReopen {
        return self.inner.sink.prepareReopenLocked(file_path) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidObsLogPath,
            error.LogOpenFailed => error.ObsLogOpenFailed,
            else => err,
        };
    }

    pub fn commitReopenLocked(self: *ObsLog, prepared: *PreparedReopen) void {
        self.inner.sink.commitReopenLocked(prepared);
    }

    pub fn reopen(self: *ObsLog, file_path: ?[]const u8) !void {
        self.lockReopen();
        defer self.unlockReopen();
        var prepared = try self.prepareReopenLocked(file_path);
        errdefer prepared.discard();
        self.commitReopenLocked(&prepared);
    }

    /// Copy up to `max_lines` most recent `slow_query` / `slow_write` JSON records (newest-first).
    pub fn copyRecentSlowRecords(self: *const ObsLog, a: std.mem.Allocator, max_lines: usize) ![][]u8 {
        return self.inner.sink.copyRecentLines(a, max_lines);
    }

    pub fn counters(self: *const ObsLog) Counters {
        const inner = self.inner;
        const st = inner.sink.stats();
        return .{
            .total_records = inner.total_records.load(.acquire),
            .slow_queries_total = inner.slow_queries_total.load(.acquire),
            .slow_writes_total = inner.slow_writes_total.load(.acquire),
            .dropped_records = st.dropped_records,
            .write_errors = st.write_errors,
        };
    }

    /// Emit a structured cluster lifecycle record (only written when a dedicated
    /// `obs_log_path` file is configured so default unit-test `stderr` stays quiet).
    pub fn recordLifecycle(self: *ObsLog, rec: Record) void {
        if (!self.hasDedicatedSink()) return;
        self.recordAlways(rec);
    }

    /// Emit an explicit record (slow query / slow write / explicit event) to `obs_log_path`
    /// or `STDERR_FILENO` when `obs_log_path` is unset.
    pub fn recordAlways(self: *ObsLog, rec: Record) void {
        const inner = self.inner;
        const now_ns = std.Io.Clock.real.now(inner.io).nanoseconds;
        const ts_ms: i64 = @intCast(@divTrunc(now_ns, std.time.ns_per_ms));

        var tid_buf: [32]u8 = undefined;
        var sid_buf: [16]u8 = undefined;
        var tp_buf: [55]u8 = undefined;
        var corr_buf: [32]u8 = undefined;
        var method_fb: [64]u8 = undefined;
        var princ_fb: [64]u8 = undefined;
        var kind_fb: [64]u8 = undefined;
        var out_fb: [64]u8 = undefined;
        var sum_fb: [64]u8 = undefined;

        const has_tid = if (rec.observation) |ob| !obs_ctx.isAllZero(&ob.trace_id) else false;
        const has_sid = if (rec.observation) |ob| ob.span_id != 0 else false;
        const has_tp = has_tid and has_sid;
        const wire_rec = WireRecord{
            .ts_ms = ts_ms,
            .ts_ns = now_ns,
            .level = @tagName(rec.level),
            .event = @tagName(rec.event),
            .node_id = inner.node_id,
            .shard_id = rec.shard_id,
            .method = sanitizeWireString(rec.method, &method_fb, 64),
            .principal = sanitizeWireString(rec.principal, &princ_fb, 128),
            .kind = sanitizeWireString(rec.kind, &kind_fb, 128),
            .duration_ms = if (rec.duration_ns) |dns| @as(f64, @floatFromInt(dns)) / 1_000_000.0 else null,
            .duration_us = if (rec.duration_ns) |dns| dns / std.time.ns_per_us else null,
            .hits = rec.hits,
            .items = rec.items,
            .outcome = sanitizeWireString(rec.outcome, &out_fb, 64),
            .trace_id = if (has_tid) rec.observation.?.traceIdHex(&tid_buf) else null,
            .span_id = if (has_sid) rec.observation.?.spanIdHex(&sid_buf) else null,
            .traceparent = if (has_tp) rec.observation.?.formatTraceParent(&tp_buf) else null,
            .request_correlation = if (rec.observation) |ob| ob.correlationHex(&corr_buf) else null,
            .redacted = rec.redacted,
            .summary = sanitizeWireString(rec.summary, &sum_fb, 768),
        };

        var line_buf: [max_record_bytes]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&line_buf);
        std.json.Stringify.value(wire_rec, .{ .emit_null_optional_fields = false }, &bw) catch {
            inner.sink.noteDroppedRecord();
            return;
        };
        bw.writeByte('\n') catch {
            inner.sink.noteDroppedRecord();
            return;
        };
        const retain_slow = rec.event == .slow_query or rec.event == .slow_write;
        if (inner.sink.enqueueLineEx(bw.buffered(), retain_slow)) {
            _ = inner.total_records.fetchAdd(1, .monotonic);
            switch (rec.event) {
                .slow_query => _ = inner.slow_queries_total.fetchAdd(1, .monotonic),
                .slow_write => _ = inner.slow_writes_total.fetchAdd(1, .monotonic),
                else => {},
            }
        }
    }
};

/// Slices `raw` to at most `max_bytes` strictly on a valid UTF-8 codepoint boundary.
fn utf8BoundedPrefix(raw: []const u8, max_bytes: usize) []const u8 {
    var cap = @min(raw.len, max_bytes);
    if (cap < raw.len) {
        while (cap > 0 and (raw[cap] & 0xC0) == 0x80) cap -= 1;
    }
    while (cap > 0 and !std.unicode.utf8ValidateSlice(raw[0..cap])) {
        cap -= 1;
    }
    return raw[0..cap];
}

fn sanitizeWireString(raw_opt: ?[]const u8, fallback_buf: *[64]u8, max_bytes: usize) ?[]const u8 {
    const raw = raw_opt orelse return null;
    if (!std.unicode.utf8ValidateSlice(raw)) {
        return std.fmt.bufPrint(fallback_buf, "[binary:{d}B]", .{raw.len}) catch "[binary]";
    }
    return utf8BoundedPrefix(raw, max_bytes);
}

/// Fixed-capacity UTF-8 log summary writer that intentionally truncates on buffer
/// full (no heap allocation, no fallible error path for diagnostic summaries).
const SummaryWriter = struct {
    inner: std.Io.Writer,

    fn init(buf: []u8) SummaryWriter {
        return .{ .inner = .fixed(buf) };
    }

    fn writeAll(self: *SummaryWriter, bytes: []const u8) void {
        self.inner.writeAll(bytes) catch |err| switch (err) {
            error.WriteFailed => {},
        };
    }

    fn writeByte(self: *SummaryWriter, byte: u8) void {
        self.inner.writeByte(byte) catch |err| switch (err) {
            error.WriteFailed => {},
        };
    }

    fn print(self: *SummaryWriter, comptime fmt: []const u8, args: anytype) void {
        self.inner.print(fmt, args) catch |err| switch (err) {
            error.WriteFailed => {},
        };
    }

    fn buffered(self: *const SummaryWriter) []const u8 {
        return self.inner.buffered();
    }
};

fn writeSafeToken(w: *SummaryWriter, raw: []const u8, max_bytes: usize) void {
    if (!std.unicode.utf8ValidateSlice(raw)) {
        w.print("[binary:{d}B]", .{raw.len});
        return;
    }
    const head = utf8BoundedPrefix(raw, max_bytes);
    w.writeAll(head);
    if (head.len < raw.len) w.writeAll("...");
}

fn appendTruncatedLiteral(w: *SummaryWriter, text: []const u8, redact: bool) void {
    if (redact) {
        w.writeAll("[REDACTED]");
        return;
    }
    writeSafeToken(w, text, 48);
}

/// Non-recursive, zero-heap-allocation query summarizer with sensitive literal redaction
/// and strict UTF-8 codepoint-boundary truncation.
pub fn summarizeSearchQuery(buf: *[640]u8, req: wire.types.Search, redact: bool) []const u8 {
    var w = SummaryWriter.init(buf);
    w.print("mode={s} limit={d}", .{ @tagName(req.mode), req.limit });
    if (req.kinds) |ks| {
        w.writeAll(" kinds=[");
        for (ks, 0..) |k, i| {
            if (i != 0) w.writeByte(',');
            if (i >= 4) {
                w.writeAll("...");
                break;
            }
            writeSafeToken(&w, k, 48);
        }
        w.writeByte(']');
    }
    w.writeAll(" query=");
    switch (req.query) {
        .match_all => w.writeAll("match_all"),
        .term => |t| {
            w.writeAll("term(");
            writeSafeToken(&w, t.field, 48);
            w.writeByte(':');
            appendTruncatedLiteral(&w, t.value, redact);
            w.writeByte(')');
        },
        .plan => |p| {
            w.print("plan(nodes={d},ops=[", .{p.nodes.len});
            const cap = @min(p.nodes.len, 6);
            for (p.nodes[0..cap], 0..) |node, idx| {
                if (idx != 0) w.writeByte(',');
                switch (node) {
                    .match_all => w.writeAll("match_all"),
                    .match_none => w.writeAll("match_none"),
                    .term => |t| {
                        w.writeAll("term(");
                        writeSafeToken(&w, t.field, 48);
                        w.writeByte(':');
                        appendTruncatedLiteral(&w, t.value, redact);
                        w.writeByte(')');
                    },
                    .phrase => |ph| {
                        w.writeAll("phrase(");
                        writeSafeToken(&w, ph.field, 48);
                        w.print(",terms={d},val=", .{ph.terms.len});
                        if (redact or ph.terms.len == 0) {
                            w.writeAll("[REDACTED]");
                        } else {
                            appendTruncatedLiteral(&w, ph.terms[0], false);
                        }
                        w.writeByte(')');
                    },
                    .expansion => |ex| {
                        w.writeAll("expansion(");
                        writeSafeToken(&w, ex.field, 48);
                        w.writeByte(':');
                        appendTruncatedLiteral(&w, ex.text, redact);
                        w.writeByte(')');
                    },
                    .exists => |fname| {
                        w.writeAll("exists(");
                        writeSafeToken(&w, fname, 48);
                        w.writeByte(')');
                    },
                    .boolean => |b| w.print("bool(m={d},s={d},mn={d})", .{ b.must.len, b.should.len, b.must_not.len }),
                    .numeric_range => |nr| {
                        w.writeAll("num_range(");
                        writeSafeToken(&w, nr.field, 48);
                        w.print(":{s})", .{if (redact) "[REDACTED]" else "bounded"});
                    },
                    .ip_range => |ir| {
                        w.writeAll("ip_range(");
                        writeSafeToken(&w, ir.field, 48);
                        w.print(":{s})", .{if (redact) "[REDACTED]" else "bounded"});
                    },
                    else => w.print("{s}", .{@tagName(node)}),
                }
            }
            if (p.nodes.len > cap) w.writeAll(",...");
            w.writeAll("])");
        },
    }
    if (req.vector) |vec| {
        w.writeAll(" vector(field=");
        writeSafeToken(&w, vec.field, 48);
        w.writeAll(",payload=[REDACTED])");
    }
    if (req.window) |win| {
        w.print(" window(branches={d},rerank={d})", .{ win.branches.len, win.rerank.len });
    }
    if (!req.relations.empty()) {
        w.print(" relations(stages={d},slots={d})", .{ req.relations.stages.len, req.relations.slots.len });
    }
    if (req.analytics.aggregates.len != 0 or req.analytics.collapse != null) {
        w.print(" analytics(aggs={d},collapse={s})", .{ req.analytics.aggregates.len, if (req.analytics.collapse != null) "true" else "false" });
    }
    return utf8BoundedPrefix(w.buffered(), buf.len);
}

pub fn summarizeMutation(buf: *[256]u8, op: wire.types.Operation, kind: []const u8, key: []const u8, body_bytes: usize, redact: bool) []const u8 {
    var w = SummaryWriter.init(buf);
    w.print("op={s} kind=", .{@tagName(op)});
    writeSafeToken(&w, kind, 48);
    w.writeAll(" key=");
    appendTruncatedLiteral(&w, key, redact);
    w.print(" input_bytes={d}", .{body_bytes});
    return utf8BoundedPrefix(w.buffered(), buf.len);
}

pub fn summarizeGetEntity(buf: *[256]u8, kind: []const u8, key: []const u8, input_bytes: usize, redact: bool) []const u8 {
    var w = SummaryWriter.init(buf);
    w.writeAll("op=get_entity kind=");
    writeSafeToken(&w, kind, 48);
    w.writeAll(" key=");
    appendTruncatedLiteral(&w, key, redact);
    w.print(" input_bytes={d}", .{input_bytes});
    return utf8BoundedPrefix(w.buffered(), buf.len);
}

test "GA-OBS-1 ObsLog writes non-blocking JSONL with traceparent, masks sensitive query literals, and rotates via reopen" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const log1 = try std.fmt.allocPrint(a, "{s}/obs-1.jsonl", .{dir_path});
    defer a.free(log1);
    const log2 = try std.fmt.allocPrint(a, "{s}/obs-2.jsonl", .{dir_path});
    defer a.free(log2);

    var olog = try ObsLog.init(a, io, 7, log1, .{
        .slow_query_ms = 1,
        .slow_write_ms = 1,
        .redact_sensitive = true,
    });
    defer olog.deinit();

    const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const seed: [32]u8 = @splat(0x11);
    const ctx = obs_ctx.Context.fromHttpHeaders(tp, "req-secret-check", seed, 1);

    const sreq = wire.types.Search{
        .kinds = &.{"article"},
        .query = .{ .term = .{ .field = "ssn", .value = "123-45-6789-sensitive" } },
        .limit = 10,
    };
    var sum_buf: [640]u8 = undefined;
    const masked_summary = summarizeSearchQuery(&sum_buf, sreq, olog.redactSensitive());
    try std.testing.expect(std.mem.indexOf(u8, masked_summary, "123-45-6789") == null);
    try std.testing.expect(std.mem.indexOf(u8, masked_summary, "[REDACTED]") != null);

    olog.recordAlways(.{
        .level = .warn,
        .event = .slow_query,
        .method = "search",
        .principal = "ops-reader",
        .kind = "article",
        .duration_ns = 5 * std.time.ns_per_ms,
        .hits = 3,
        .outcome = "ok",
        .observation = ctx,
        .redacted = true,
        .summary = masked_summary,
    });
    olog.flush();

    try olog.reopen(log2);
    olog.recordLifecycle(.{
        .level = .info,
        .event = .security_reloaded,
        .outcome = "ok",
    });
    olog.flush();

    const f1 = try tmp.dir.openFile(io, "obs-1.jsonl", .{});
    defer f1.close(io);
    var b1: [4096]u8 = undefined;
    const n1 = try f1.readPositionalAll(io, &b1, 0);
    const txt1 = b1[0..n1];
    try std.testing.expect(std.mem.indexOf(u8, txt1, "\"event\":\"slow_query\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, txt1, tp) != null);
    try std.testing.expect(std.mem.indexOf(u8, txt1, "123-45-6789") == null);

    const f2 = try tmp.dir.openFile(io, "obs-2.jsonl", .{});
    defer f2.close(io);
    var b2: [4096]u8 = undefined;
    const n2 = try f2.readPositionalAll(io, &b2, 0);
    try std.testing.expect(std.mem.indexOf(u8, b2[0..n2], "\"event\":\"security_reloaded\"") != null);
}

test "GA-OBS-1 ObsLog preserves UTF-8 codepoint boundaries on multi-byte truncation, sanitizes binary wire tokens, and omits partial traceparent" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const log_path = try std.fmt.allocPrint(a, "{s}/obs-utf8.jsonl", .{dir_path});
    defer a.free(log_path);

    var olog = try ObsLog.init(a, io, 9, log_path, .{
        .slow_query_ms = 1,
        .slow_write_ms = 1,
        .redact_sensitive = false,
    });
    defer olog.deinit();

    // 1. Multi-byte UTF-8 Hangul + Emoji literal > 48 bytes (`redact = false`) must slice cleanly on a codepoint boundary.
    const hangul_emoji = "한국어분산검색관측성테스트🔥🚀한국어분산검색관측성테스트끝";
    try std.testing.expect(hangul_emoji.len > 48);
    var mut_buf: [256]u8 = undefined;
    const mut_sum = summarizeMutation(&mut_buf, .put, "\xff\xfe\x80", hangul_emoji, 128, false);
    try std.testing.expect(std.unicode.utf8ValidateSlice(mut_sum));
    try std.testing.expect(std.mem.indexOf(u8, mut_sum, "[binary:3B]") != null);

    // 2. Plan query overflowing `*[640]u8` mid-codepoint must remain 100% valid UTF-8.
    const Node = std.meta.Elem(@FieldType(wire.types.QueryPlan, "nodes"));
    var nodes: [16]Node = undefined;
    for (&nodes) |*nd| {
        nd.* = .{ .term = .{ .field = "필드이름한글테스트", .value = hangul_emoji } };
    }
    const big_sreq = wire.types.Search{
        .kinds = &.{"문서종류한글"},
        .query = .{ .plan = .{ .nodes = &nodes, .root = 0 } },
        .limit = 25,
    };
    var q_buf: [640]u8 = undefined;
    const q_sum = summarizeSearchQuery(&q_buf, big_sreq, false);
    try std.testing.expect(q_sum.len <= 640 and q_sum.len > 500);
    try std.testing.expect(std.unicode.utf8ValidateSlice(q_sum));

    // 3. Partial `ObservationContext` (`trace_id != 0`, `span_id == 0`) must omit `traceparent`,
    //    and non-UTF-8 wire `kind` must serialize as JSON `.string` (`[binary:3B]`), never `[255,254,128]`.
    const partial_ctx = obs_ctx.Context{
        .trace_id = @splat(0xab),
        .origin_boot = @splat(0x11),
        .span_id = 0,
    };

    olog.recordAlways(.{
        .level = .warn,
        .event = .slow_write,
        .method = "mutate",
        .principal = "ops-utf8",
        .kind = "\xff\xfe\x80",
        .duration_ns = 3 * std.time.ns_per_ms,
        .outcome = "rejected",
        .observation = partial_ctx,
        .redacted = false,
        .summary = mut_sum,
    });
    olog.recordAlways(.{
        .level = .warn,
        .event = .slow_query,
        .method = "search",
        .principal = "ops-utf8",
        .kind = "문서종류한글",
        .duration_ns = 4 * std.time.ns_per_ms,
        .hits = 1,
        .outcome = "ok",
        .redacted = false,
        .summary = q_sum,
    });
    olog.flush();

    const f = try tmp.dir.openFile(io, "obs-utf8.jsonl", .{});
    defer f.close(io);
    const flen = std.math.cast(usize, try f.length(io)).?;
    const raw = try a.alloc(u8, flen);
    defer a.free(raw);
    _ = try f.readPositionalAll(io, raw, 0);

    var line_count: usize = 0;
    var lit = std.mem.splitScalar(u8, std.mem.trimEnd(u8, raw, "\n"), '\n');
    while (lit.next()) |line| {
        line_count += 1;
        var pj = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer pj.deinit();
        const obj = pj.value.object;
        try std.testing.expect(obj.get("summary").? == .string);
        try std.testing.expect(obj.get("kind").? == .string);
        if (line_count == 1) {
            try std.testing.expectEqualStrings("[binary:3B]", obj.get("kind").?.string);
            try std.testing.expect(obj.get("traceparent") == null);
            try std.testing.expect(obj.get("span_id") == null);
            try std.testing.expect(obj.get("trace_id") != null);
            try std.testing.expect(obj.get("request_correlation") != null);
        }
    }
    try std.testing.expectEqual(@as(usize, 2), line_count);
}
