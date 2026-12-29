const std = @import("std");
const e = @import("../../runtime/executor.zig");
test "runtime stalled IO does not occupy state lane" {
    const io = std.testing.io;
    const Context = struct {
        io: std.Io,
        started: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        state_done: std.Io.Event = .unset,
        result: std.atomic.Value(u64) = .init(0),
        fn blocked(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.started.set(self.io);
            self.release.waitUncancelable(self.io);
            self.result.store(17, .release);
        }
        fn state(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.state_done.set(self.io);
        }
    };
    var context = Context{ .io = io };
    const Environment = @import("../../runtime/environment.zig").Environment;
    const environment = try Environment.create(std.testing.allocator, io, null);
    defer environment.destroy() catch @panic("live environment lease");
    const state_plan = e.Plan{ .lane = .state, .workers = 1, .data_nodes = 1, .progress_nodes = 1 };
    const io_plan = e.Plan{ .lane = .journal_io, .workers = 1, .data_nodes = 1, .progress_nodes = 1 };
    const state = try e.Executor.create(environment, state_plan, try state_plan.stackBytes());
    defer state.destroy();
    const files = try e.Executor.create(environment, io_plan, try io_plan.stackBytes());
    defer files.destroy();
    var blocked = e.Node{ .context = &context, .run = Context.blocked };
    var block_handle: ?*e.Node = &blocked;
    try files.submit(&block_handle, .data);
    context.started.waitUncancelable(io);
    defer context.release.set(io);
    var message = e.Node{ .context = &context, .run = Context.state };
    var message_handle: ?*e.Node = &message;
    try state.submit(&message_handle, .progress);
    context.state_done.waitUncancelable(io);
    context.release.set(io);
    files.drain();
    state.drain();
    try std.testing.expectEqual(@as(u64, 17), context.result.load(.acquire));
    state.close();
    message_handle = &message;
    try std.testing.expectError(error.ExecutorClosed, state.submit(&message_handle, .data));
    try std.testing.expect(message_handle.? == &message);
}
test "runtime environment closes intake but survives borrowed worker and result lifetimes" {
    const env = @import("../../runtime/environment.zig");
    const Counter = struct {
        cleaned: bool = false,
        fn cleanup(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.cleaned = true;
        }
    };
    var counter = Counter{};
    const environment = try env.Environment.create(std.testing.allocator, std.testing.io, .{ .context = &counter, .run = Counter.cleanup });
    var worker: ?env.Lease = try environment.retain();
    var result: ?env.Lease = try worker.?.retain();
    environment.close();
    try std.testing.expectError(error.EnvironmentClosing, environment.retain());
    try std.testing.expectError(error.EnvironmentInUse, environment.destroy());
    env.Lease.release(&worker);
    try std.testing.expect(!counter.cleaned);
    const bytes = try result.?.allocator().dupe(u8, "owned result still has an allocator");
    result.?.allocator().free(bytes);
    env.Lease.release(&result);
    try environment.destroy();
    try std.testing.expect(counter.cleaned);
}

test "runtime reserved completion remains available behind a saturated data queue" {
    const Environment = @import("../../runtime/environment.zig").Environment;
    const io = std.testing.io;
    const environment = try Environment.create(std.testing.allocator, io, null);
    defer environment.destroy() catch unreachable;
    const plan = e.Plan{ .lane = .state, .workers = 1, .data_nodes = 1, .progress_nodes = 1 };
    const executor = try e.Executor.create(environment, plan, try plan.stackBytes());
    defer executor.destroy();
    const Context = struct {
        started: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        order: [2]u8 = undefined,
        count: usize = 0,
        fn blocked(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.started.set(std.testing.io);
            self.release.waitUncancelable(std.testing.io);
        }
        fn data(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.order[self.count] = 2;
            self.count += 1;
        }
        fn completed(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.order[self.count] = 1;
            self.count += 1;
        }
    };
    var context = Context{};
    var credit = e.Credit{};
    try executor.reserve(&credit, .progress);
    defer credit.release();
    var blocker = e.Node{ .context = &context, .run = Context.blocked };
    var blocker_handle: ?*e.Node = &blocker;
    try executor.submit(&blocker_handle, .data);
    context.started.waitUncancelable(io);
    defer context.release.set(io);
    var data = e.Node{ .context = &context, .run = Context.data };
    var data_handle: ?*e.Node = &data;
    try executor.submit(&data_handle, .data);
    var completed = e.Node{ .context = &context, .run = Context.completed };
    var completion_handle: ?*e.Node = &completed;
    try executor.submitReserved(&credit, &completion_handle);
    try std.testing.expect(completion_handle == null);
    var extra = e.Node{ .context = &context, .run = Context.data };
    var extra_handle: ?*e.Node = &extra;
    try std.testing.expectError(error.QueueCreditExceeded, executor.submit(&extra_handle, .progress));
    context.release.set(io);
    executor.drain();
    try std.testing.expectEqualSlices(u8, &.{ 1, 2 }, &context.order);
}

test "runtime image retirement leaves short completion progress independent" {
    const Environment = @import("../../runtime/environment.zig").Environment;
    const io = std.testing.io;
    const Context = struct {
        io: std.Io,
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        completed: std.Io.Event = .unset,
        fn image(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.entered.set(self.io);
            self.release.waitUncancelable(self.io);
        }
        fn completion(pointer: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(pointer));
            self.completed.set(self.io);
        }
    };
    const environment = try Environment.create(std.testing.allocator, io, null);
    defer environment.destroy() catch unreachable;
    const image_plan = e.Plan{ .lane = .reclaim, .workers = 1, .data_nodes = 1, .progress_nodes = 0 };
    const completion_plan = e.Plan{ .lane = .reclaim, .workers = 1, .data_nodes = 0, .progress_nodes = 1 };
    const images = try e.Executor.create(environment, image_plan, try image_plan.stackBytes());
    defer images.destroy();
    const completions = try e.Executor.create(environment, completion_plan, try completion_plan.stackBytes());
    defer completions.destroy();
    var image_credit: e.Credit = .{};
    try images.reserve(&image_credit, .data);
    defer image_credit.release();
    var completion_credit: e.Credit = .{};
    try completions.reserve(&completion_credit, .progress);
    defer completion_credit.release();
    var context = Context{ .io = io };
    var image = e.Node{ .context = &context, .run = Context.image };
    var image_handle: ?*e.Node = &image;
    try images.submitReserved(&image_credit, &image_handle);
    context.entered.waitUncancelable(io);
    defer context.release.set(io);
    var completion = e.Node{ .context = &context, .run = Context.completion };
    var completion_handle: ?*e.Node = &completion;
    try completions.submitReserved(&completion_credit, &completion_handle);
    context.completed.waitUncancelable(io);
    completions.drain();
    context.release.set(io);
    images.drain();
    try std.testing.expect(image_handle == null and completion_handle == null);
}
