//! Non-Blocking Structured JSONL Security Audit Log (`ZS-289`, `ZS-302`).
//!
//! Records authentication failures, revoked-token disconnects, RBAC denials,
//! control-plane management RPCs, and live TLS/credential reload events as
//! strictly JSON-escaped single-line records.
//!
//! Concurrency & Security Invariants (`AGENTS.md §5`):
//! - Never accepts or serializes raw bearer tokens, credentials, or secrets.
//! - Every string field is serialized via `std.json.Stringify` so untrusted
//!   inputs (e.g. kind names or error details) cannot forge newlines or fields.
//! - `record()` formats into a stack buffer and copies into a fixed `256 KiB`
//!   in-memory ring buffer under a pure leaf mutex (`< 200 ns`, zero syscalls
//!   on `reactor` or `state_exec`); a dedicated background writer thread drains
//!   batches to disk (`0o600`, `O_APPEND | O_CLOEXEC`).
//! - Ring saturation increments `dropped_records` explicitly (never blocks
//!   `reactor` / `state_exec`, never drops silently).
//! - `reopen()` atomically opens and `fchmod(0o600)`s the new file BEFORE
//!   swapping/closing the live descriptor so `SIGHUP` + `logrotate` rotates
//!   zero-downtime and preserves the active descriptor on open failure.
const std = @import("std");
const sink_mod = @import("../../runtime/observation/async_jsonl_sink.zig");

const drain_chunk_bytes = sink_mod.drain_chunk_bytes;

pub const EventKind = enum {
    auth_failed,
    token_revoked,
    access_denied,
    admin_rpc,
    security_reload,
};

pub const Outcome = enum {
    ok,
    denied,
    failed,
};

pub const Record = struct {
    event: EventKind,
    outcome: Outcome,
    principal: ?[]const u8 = null,
    method: ?[]const u8 = null,
    action: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    trigger: ?[]const u8 = null,
    detail: ?[]const u8 = null,
    credential_generation: ?u64 = null,
    reloaded_credentials: ?bool = null,
    reloaded_ingress_tls: ?bool = null,
    reloaded_peer_tls: ?bool = null,
};

const WireRecord = struct {
    ts_ns: i96,
    node_id: u64,
    event: []const u8,
    outcome: []const u8,
    principal: ?[]const u8 = null,
    method: ?[]const u8 = null,
    action: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    trigger: ?[]const u8 = null,
    detail: ?[]const u8 = null,
    credential_generation: ?u64 = null,
    reloaded_credentials: ?bool = null,
    reloaded_ingress_tls: ?bool = null,
    reloaded_peer_tls: ?bool = null,
};

pub const Counters = struct {
    total_events: u64,
    auth_failures: u64,
    token_revocations: u64,
    access_denials: u64,
    admin_ops: u64,
    reloads: u64,
    write_errors: u64,
    dropped_records: u64,
};

pub const PreparedReopen = sink_mod.PreparedFile;

const Inner = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    node_id: u64,
    sink: sink_mod.AsyncJsonlSink,

    total_events: std.atomic.Value(u64) = .init(0),
    auth_failures: std.atomic.Value(u64) = .init(0),
    token_revocations: std.atomic.Value(u64) = .init(0),
    access_denials: std.atomic.Value(u64) = .init(0),
    admin_ops: std.atomic.Value(u64) = .init(0),
    reloads: std.atomic.Value(u64) = .init(0),
};

pub const AuditLog = struct {
    /// Heap-stable state backed by shared lazy `AsyncJsonlSink`.
    inner: *Inner,

    pub fn init(a: std.mem.Allocator, io: std.Io, node_id: u64, file_path: ?[]const u8) !AuditLog {
        var sink = sink_mod.AsyncJsonlSink.initWithRecent(a, io, file_path, .std_log_audit, sink_mod.default_recent_capacity) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidAuditLogPath,
            error.LogOpenFailed => error.AuditLogOpenFailed,
            else => err,
        };
        errdefer sink.deinit();

        const inner = try a.create(Inner);
        inner.* = .{
            .allocator = a,
            .io = io,
            .node_id = node_id,
            .sink = sink,
        };
        return .{ .inner = inner };
    }

    /// Wait until all records enqueued up to this call have been written out.
    pub fn flush(self: *AuditLog) void {
        self.inner.sink.flush();
    }

    pub fn isWriterRunning(self: *const AuditLog) bool {
        return self.inner.sink.isWriterRunning();
    }

    pub fn lockReopen(self: *AuditLog) void {
        self.inner.sink.lockReopen();
    }

    pub fn unlockReopen(self: *AuditLog) void {
        self.inner.sink.unlockReopen();
    }

    /// Phase 1 of prepare-then-commit reload: opens and `0o600`s `file_path` without
    /// mutating the live audit descriptor. Caller MUST hold `reopen_lock`.
    pub fn prepareReopenLocked(self: *AuditLog, file_path: ?[]const u8) !PreparedReopen {
        return self.inner.sink.prepareReopenLocked(file_path) catch |err| return switch (err) {
            error.InvalidLogPath => error.InvalidAuditLogPath,
            error.LogOpenFailed => error.AuditLogOpenFailed,
            else => err,
        };
    }

    /// Phase 2 of prepare-then-commit reload: flushes pending pre-rotation records to
    /// the old descriptor, atomically swaps in `prepared.fd`, and closes `old_fd`.
    /// Caller MUST hold `reopen_lock`.
    pub fn commitReopenLocked(self: *AuditLog, prepared: *PreparedReopen) void {
        self.inner.sink.commitReopenLocked(prepared);
    }

    /// Atomically reopen the audit log file on `SIGHUP` / `logrotate`.
    pub fn reopen(self: *AuditLog, file_path: ?[]const u8) !void {
        self.lockReopen();
        defer self.unlockReopen();
        var prepared = try self.prepareReopenLocked(file_path);
        errdefer prepared.discard();
        self.commitReopenLocked(&prepared);
    }

    pub fn deinit(self: *AuditLog) void {
        const inner = self.inner;
        inner.sink.deinit();
        const a = inner.allocator;
        a.destroy(inner);
        self.* = undefined;
    }

    /// Copy up to `max_lines` most recent audit JSON records (newest-first, `\n` stripped).
    pub fn copyRecentRecords(self: *const AuditLog, a: std.mem.Allocator, max_lines: usize) ![][]u8 {
        return self.inner.sink.copyRecentLines(a, max_lines);
    }

    pub fn counters(self: *const AuditLog) Counters {
        const inner = self.inner;
        const st = inner.sink.stats();
        return .{
            .total_events = inner.total_events.load(.acquire),
            .auth_failures = inner.auth_failures.load(.acquire),
            .token_revocations = inner.token_revocations.load(.acquire),
            .access_denials = inner.access_denials.load(.acquire),
            .admin_ops = inner.admin_ops.load(.acquire),
            .reloads = inner.reloads.load(.acquire),
            .write_errors = st.write_errors,
            .dropped_records = st.dropped_records,
        };
    }

    pub fn record(self: *AuditLog, rec: Record) void {
        const inner = self.inner;
        _ = inner.total_events.fetchAdd(1, .monotonic);
        switch (rec.event) {
            .auth_failed => _ = inner.auth_failures.fetchAdd(1, .monotonic),
            .token_revoked => _ = inner.token_revocations.fetchAdd(1, .monotonic),
            .access_denied => _ = inner.access_denials.fetchAdd(1, .monotonic),
            .admin_rpc => _ = inner.admin_ops.fetchAdd(1, .monotonic),
            .security_reload => _ = inner.reloads.fetchAdd(1, .monotonic),
        }

        const ts_ns = std.Io.Clock.real.now(inner.io).nanoseconds;
        const wire = WireRecord{
            .ts_ns = ts_ns,
            .node_id = inner.node_id,
            .event = @tagName(rec.event),
            .outcome = @tagName(rec.outcome),
            .principal = rec.principal,
            .method = rec.method,
            .action = rec.action,
            .kind = rec.kind,
            .trigger = rec.trigger,
            .detail = rec.detail,
            .credential_generation = rec.credential_generation,
            .reloaded_credentials = rec.reloaded_credentials,
            .reloaded_ingress_tls = rec.reloaded_ingress_tls,
            .reloaded_peer_tls = rec.reloaded_peer_tls,
        };

        // Fast zero-heap path for normal records (`<= 2048` bytes).
        var stack_buf: [2048]u8 = undefined;
        var fixed = std.Io.Writer.fixed(&stack_buf);
        if (std.json.Stringify.value(wire, .{ .emit_null_optional_fields = false }, &fixed)) |_| {
            if (fixed.writeByte('\n')) |_| {
                _ = inner.sink.enqueueLine(fixed.buffered());
                return;
            } else |_| {}
        } else |_| {}

        // Heap fallback only for unusually long diagnostic/detail strings.
        var out: std.Io.Writer.Allocating = .init(inner.allocator);
        defer out.deinit();
        std.json.Stringify.value(wire, .{ .emit_null_optional_fields = false }, &out.writer) catch {
            inner.sink.noteWriteError();
            return;
        };
        out.writer.writeByte('\n') catch {
            inner.sink.noteWriteError();
            return;
        };
        _ = inner.sink.enqueueLine(out.written());
    }
};

test "AuditLog writes escaped JSONL non-blockingly, rotates cleanly on reopen(), and accounts ring overflow" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/audit.jsonl", .{dir_path});
    defer a.free(audit_path);

    var log = try AuditLog.init(a, io, 42, audit_path);
    defer log.deinit();

    log.record(.{
        .event = .auth_failed,
        .outcome = .denied,
        .detail = "unauthorized",
    });
    log.record(.{
        .event = .access_denied,
        .outcome = .denied,
        .principal = "reader-\"evil\"\nforged",
        .method = "mutate",
        .action = "write",
        .kind = "article",
        .detail = "forbidden",
    });
    log.record(.{
        .event = .security_reload,
        .outcome = .ok,
        .trigger = "sighup",
        .credential_generation = 2,
        .reloaded_credentials = true,
        .reloaded_ingress_tls = true,
        .reloaded_peer_tls = false,
    });
    log.flush();

    const c = log.counters();
    try std.testing.expectEqual(@as(u64, 3), c.total_events);
    try std.testing.expectEqual(@as(u64, 1), c.auth_failures);
    try std.testing.expectEqual(@as(u64, 1), c.access_denials);
    try std.testing.expectEqual(@as(u64, 1), c.reloads);
    try std.testing.expectEqual(@as(u64, 0), c.write_errors);
    try std.testing.expectEqual(@as(u64, 0), c.dropped_records);

    // Verify 0o600 file permissions and strict 3-line JSONL framing (no forged newline!).
    {
        const f = try tmp.dir.openFile(io, "audit.jsonl", .{});
        defer f.close(io);
        const stat = try f.stat(io);
        try std.testing.expectEqual(@as(u32, 0o600), stat.permissions.toMode() & 0o777);

        const len = std.math.cast(usize, try f.length(io)).?;
        const raw = try a.alloc(u8, len);
        defer a.free(raw);
        _ = try f.readPositionalAll(io, raw, 0);

        var line_count: usize = 0;
        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, raw, "\n"), '\n');
        while (it.next()) |line| {
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(i64, 42), parsed.value.object.get("node_id").?.integer);
            line_count += 1;
        }
        try std.testing.expectEqual(@as(usize, 3), line_count);
    }

    // Simulate `logrotate`: rename `audit.jsonl` -> `audit.jsonl.1`, call `reopen(audit_path)`,
    // verify failed reopen preserves active descriptor, and valid reopen creates fresh `0o600` file!
    try tmp.dir.rename("audit.jsonl", tmp.dir, "audit.jsonl.1", io);
    const bad_path = try std.fmt.allocPrint(a, "{s}/nonexistent-dir/audit.jsonl", .{dir_path});
    defer a.free(bad_path);
    try std.testing.expectError(error.AuditLogOpenFailed, log.reopen(bad_path));
    try std.testing.expectEqual(@as(u64, 1), log.counters().write_errors);

    // Failed reopen preserved the old fd (`audit.jsonl.1`), then valid reopen switches to new `audit.jsonl`!
    try log.reopen(audit_path);
    log.record(.{ .event = .admin_rpc, .outcome = .ok, .method = "post_rotate" });
    log.flush();

    {
        const f_new = try tmp.dir.openFile(io, "audit.jsonl", .{});
        defer f_new.close(io);
        const st_new = try f_new.stat(io);
        try std.testing.expectEqual(@as(u32, 0o600), st_new.permissions.toMode() & 0o777);
        const nlen = std.math.cast(usize, try f_new.length(io)).?;
        const nraw = try a.alloc(u8, nlen);
        defer a.free(nraw);
        _ = try f_new.readPositionalAll(io, nraw, 0);
        try std.testing.expect(std.mem.indexOf(u8, nraw, "\"method\":\"post_rotate\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, nraw, "\"detail\":\"unauthorized\"") == null);
    }

    // Verify oversize (> drain_chunk_bytes) or unterminated buffers increment `dropped_records` without blocking.
    const oversize = try a.alloc(u8, drain_chunk_bytes + 2);
    defer a.free(oversize);
    @memset(oversize, 'x');
    oversize[oversize.len - 1] = '\n';
    _ = log.inner.sink.enqueueLine(oversize);
    try std.testing.expectEqual(@as(u64, 1), log.counters().dropped_records);
}

test "AuditLog multi-chunk (>32 KiB) bursts preserve strict JSONL line boundaries across reopen() and log_fallback" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. `log_fallback` mode (`file_path = null`): 0 writer threads until first record, then handles >45 KiB burst.
    {
        var fallback_log = try AuditLog.init(a, io, 7, null);
        defer fallback_log.deinit();
        try std.testing.expect(!fallback_log.isWriterRunning());
        for (0..320) |i| {
            var detail_buf: [128]u8 = undefined;
            const detail = try std.fmt.bufPrint(&detail_buf, "burst-fallback-{d:0>6}-padding-0123456789abcdef0123456789abcdef", .{i});
            fallback_log.record(.{
                .event = .auth_failed,
                .outcome = .denied,
                .principal = "burst-client",
                .detail = detail,
            });
        }
        try std.testing.expect(fallback_log.isWriterRunning());
        fallback_log.flush();
        const fc = fallback_log.counters();
        try std.testing.expectEqual(@as(u64, 320), fc.total_events);
        try std.testing.expectEqual(@as(u64, 0), fc.dropped_records);
        try std.testing.expectEqual(@as(u64, 0), fc.write_errors);
    }

    // 2. File mode with >45 KiB burst + live `logrotate` `reopen()` mid-stream:
    //    every emitted line in both `audit.jsonl.1` and `audit.jsonl` MUST parse as strict JSON!
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/audit.jsonl", .{dir_path});
    defer a.free(audit_path);

    var log = try AuditLog.init(a, io, 99, audit_path);
    defer log.deinit();

    // Hold `io_lock` briefly while enqueuing >45 KiB (`> drain_chunk_bytes = 32 KiB`) so
    // `writerLoop` is guaranteed to slice across multiple 32 KiB chunks!
    log.inner.sink.lockIo();
    for (0..320) |i| {
        var detail_buf: [128]u8 = undefined;
        const detail = try std.fmt.bufPrint(&detail_buf, "pre-rotate-{d:0>6}-0123456789abcdef0123456789abcdef0123456789abcdef", .{i});
        log.record(.{
            .event = .access_denied,
            .outcome = .denied,
            .principal = "tenant-alpha",
            .method = "search",
            .detail = detail,
        });
    }
    log.inner.sink.unlockIo();

    try tmp.dir.rename("audit.jsonl", tmp.dir, "audit.jsonl.1", io);
    try log.reopen(audit_path);

    for (0..220) |i| {
        var detail_buf: [128]u8 = undefined;
        const detail = try std.fmt.bufPrint(&detail_buf, "post-rotate-{d:0>6}-0123456789abcdef0123456789abcdef0123456789abcdef", .{i});
        log.record(.{
            .event = .admin_rpc,
            .outcome = .ok,
            .principal = "ops-admin",
            .method = "cluster_status",
            .detail = detail,
        });
    }
    log.flush();
    try std.testing.expectEqual(@as(u64, 0), log.counters().dropped_records);
    try std.testing.expectEqual(@as(u64, 0), log.counters().write_errors);

    var total_valid_lines: usize = 0;
    for ([_][]const u8{ "audit.jsonl.1", "audit.jsonl" }) |fname| {
        const f = try tmp.dir.openFile(io, fname, .{});
        defer f.close(io);
        const len = std.math.cast(usize, try f.length(io)).?;
        try std.testing.expect(len > 0);
        const raw = try a.alloc(u8, len);
        defer a.free(raw);
        _ = try f.readPositionalAll(io, raw, 0);
        try std.testing.expectEqual(@as(u8, '\n'), raw[raw.len - 1]);

        var it = std.mem.splitScalar(u8, raw[0 .. raw.len - 1], '\n');
        while (it.next()) |line| {
            var parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(i64, 99), parsed.value.object.get("node_id").?.integer);
            total_valid_lines += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 540), total_valid_lines);
}
