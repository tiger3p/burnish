//! One post-load authority lookup per ambiguous mutation. The original API
//! outcome is immutable; reconciliation has its own result/version fields.
const std = @import("std");
const sdk = @import("burnish_client");
const source = @import("source.zig");
const exchange = @import("exchange.zig");
pub fn run(load: anytype) !void {
    var needed: usize = 0;
    for (load.samples[0..load.used]) |sample| if (sample.outcome_unknown and (sample.kind == .seed or sample.kind == .scenario)) {
        needed += 1;
    };
    if (needed == 0) return;
    const paths = [_]?[]const u8{ load.config.seed_input, load.config.load_input };
    for (paths, 0..) |path, index| if (path) |input| {
        if (index == 0 and load.config.seed_mode == .set) continue;
        var targets = std.AutoHashMap(usize, usize).init(load.allocator);
        defer targets.deinit();
        var last: usize = 0;
        for (load.samples[0..load.used], 0..) |sample, i| if (sample.outcome_unknown and (if (index == 0) sample.kind == .seed else sample.kind == .scenario)) {
            try targets.put(sample.ordinal, i);
            last = @max(last, sample.ordinal);
        };
        if (targets.count() == 0) continue;
        var reader = try source.Source.open(load.allocator, load.io, input, load.config.input_bytes);
        defer reader.close(load.io);
        for (0..last + 1) |ordinal| {
            const target = targets.get(ordinal);
            var record = reader.next() catch |err| {
                if (err == error.WorkloadInputEnded) break;
                return err;
            };
            defer record.deinit();
            if (target) |i| {
                if (record.value.mutation == null) continue;
                const original = try source.prepare(load.client, record.value, load.config.input_bytes);
                defer original.release();
                var request: ?*sdk.Request = try sdk.Request.lookup(load.client.environment(), original, load.config.input_bytes);
                defer if (request) |r| r.release();
                const sample = &load.samples[i];
                defer sample.resolved_ns = std.Io.Clock.awake.now(load.io).nanoseconds - load.origin;
                const result = exchange.call(load.io, load.client, &request, load.config.response_bytes, load.config.deadline_ns) catch |err| {
                    sample.resolution = .failed;
                    sample.resolution_failure = @errorName(err);
                    continue;
                };
                defer result.release();
                switch (result.value()) {
                    .lookup => |lookup| switch (lookup) {
                        .unresolved => sample.resolution = .unresolved,
                        .terminal => |terminal| switch (terminal) {
                            .applied => |applied| {
                                sample.resolution = .applied;
                                sample.resolved_version = applied.version.sequence;
                            },
                            .rejected => sample.resolution = .rejected,
                        },
                    },
                    .failure => |failure| {
                        sample.resolution = .failed;
                        sample.resolution_failure = @tagName(failure.code);
                    },
                    else => {
                        sample.resolution = .failed;
                        sample.resolution_failure = "UnexpectedLookupResult";
                    },
                }
            }
        }
    };
}
