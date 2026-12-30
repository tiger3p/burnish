//! Client acceptance has no search Core or product owner dependency.
test {
    _ = @import("sdk/client_test.zig");
    _ = @import("sdk/session_test.zig");
    _ = @import("protocol/client/root.zig");
    _ = @import("net/tls.zig");
    _ = @import("net/cert_gen.zig");
    _ = @import("net/channel_test.zig");
    _ = @import("sdk/request_test.zig");
    _ = @import("sdk/builder_test.zig");
    _ = @import("sdk/dsl.zig");
    _ = @import("sdk/json_fmt.zig");
    _ = @import("sdk/result_json.zig");
    _ = @import("sdk/result_test.zig");
    _ = @import("runtime/budget.zig");
    _ = @import("runtime/executor.zig");
    _ = @import("runtime/heap_tune.zig");
    _ = @import("runtime/observation/histogram.zig");
    _ = @import("runtime/observation/context.zig");
    _ = @import("runtime/observation/async_jsonl_sink.zig");
}
