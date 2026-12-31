// ©AngelaMos | 2026
// rx.zig
//
// The receiving side of a raw scan
//
// run() shows every frame to the classifier and passes each address and port on
// once. Receiver supplies frames while probes are being sent and for the wait window
// after the last one. Then it reads only what is already in the buffer: a machine
// that was too busy still gets it, and a busy network cannot keep the scan alive.
//
// Key exports:
//   run - the loop, for any source of frames, classifier and sink
//   Receiver, QueueSink - read a packet socket, and hand results to the main thread
//
// Connects to:
//   scancmd.zig - runs the loop next to the sending side
//   rawsock.zig - Socket, and tally() for the frames that still wait
//   classify.zig, dedup.zig - what an answer means, and whether it is new

const std = @import("std");
const classify = @import("classify");
const dedup = @import("dedup");
const cookie = @import("cookie");
const rawsock = @import("rawsock");

pub const Result = classify.Result;
pub const State = classify.State;
pub const TcpClassifier = classify.TcpClassifier;
pub const TcpClassifier6 = classify.TcpClassifier6;
pub const UdpClassifier = classify.UdpClassifier;

const RECV_BUF_LEN: usize = 2048;
const PORT_BITS: u6 = 16;
const NS_PER_MS: u64 = 1_000_000;
const NS_PER_SEC: u64 = 1_000_000_000;

pub fn resultKey(r: Result) u64 {
    return switch (r.addr) {
        .v4 => |ip| (@as(u64, ip) << PORT_BITS) | r.port,
        .v6 => |b| blk: {
            var h = std.hash.Wyhash.init(r.port);
            h.update(&b);
            const k = h.final();
            break :blk if (k == std.math.maxInt(u64)) k -% 1 else k;
        },
    };
}

pub fn run(source: anytype, clf: anytype, dd: *dedup.Dedup, sink: anytype) void {
    var buf: [RECV_BUF_LEN]u8 = undefined;
    while (source.recv(&buf)) |n| {
        if (clf.match(buf[0..n])) |r| {
            if (dd.insert(resultKey(r))) sink.emit(r);
        }
    }
}

pub const QueueSink = struct {
    queue: *std.Io.Queue(Result),
    io: std.Io,

    pub fn emit(self: *QueueSink, r: Result) void {
        self.queue.putOne(self.io, r) catch {};
    }
};

const linux = std.os.linux;

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;

const POLL_TICK_MS: i32 = 100;

pub const RecvPlan = union(enum) { stop, poll: i32 };

pub fn planDrain(
    now_ns: u64,
    tx_done: bool,
    drain_anchor_ns: *?u64,
    drain_window_ns: u64,
    tick_ms: i32,
) RecvPlan {
    if (!tx_done) return .{ .poll = tick_ms };
    if (drain_anchor_ns.* == null) drain_anchor_ns.* = now_ns;
    const deadline = drain_anchor_ns.*.? + drain_window_ns;
    if (now_ns >= deadline) return .stop;
    const remaining_ms: u64 = (deadline - now_ns) / NS_PER_MS;
    const cap: u64 = @intCast(tick_ms);
    const chosen: u64 = @min(remaining_ms + 1, cap);
    return .{ .poll = @intCast(chosen) };
}

pub const Receiver = struct {
    socket: rawsock.Socket,
    tx_done: *const std.atomic.Value(bool),
    stopped: *const std.atomic.Value(bool),
    drain_window_ns: u64,
    drain_anchor_ns: ?u64 = null,
    left: ?rawsock.Tally = null,

    fn monoNow() u64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * NS_PER_SEC + @as(u64, @intCast(ts.nsec));
    }

    pub fn recv(self: *Receiver, buf: []u8) ?usize {
        while (!self.stopped.load(.monotonic)) {
            const done = self.tx_done.load(.acquire);
            switch (planDrain(monoNow(), done, &self.drain_anchor_ns, self.drain_window_ns, POLL_TICK_MS)) {
                .poll => |timeout_ms| if (self.socket.recv(buf, timeout_ms)) |n| return n,
                .stop => return self.recvQueued(buf),
            }
        }
        return null;
    }

    fn recvQueued(self: *Receiver, buf: []u8) ?usize {
        if (self.left == null) self.left = self.socket.tally();
        if (self.left.?.unread == 0) return null;
        self.left.?.unread -= 1;
        return self.socket.recv(buf, 0);
    }
};

const test_key = [16]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

const our_ip: u32 = 0x0a000001;
const our_port: u16 = 40000;
const target_ip: u32 = 0x08080808;

fn buildReply(buf: *[54]u8, sport: u16, ack: u32, flags: u8) void {
    @memset(buf, 0);
    std.mem.writeInt(u16, buf[12..14], 0x0800, .big);
    buf[14] = 0x45;
    buf[14 + 9] = 6;
    std.mem.writeInt(u32, buf[14 + 12 ..][0..4], target_ip, .big);
    std.mem.writeInt(u32, buf[14 + 16 ..][0..4], our_ip, .big);
    std.mem.writeInt(u16, buf[34..36], sport, .big);
    std.mem.writeInt(u16, buf[36..38], our_port, .big);
    std.mem.writeInt(u32, buf[42..46], ack, .big);
    buf[47] = flags;
}

const FakeSource = struct {
    frames: []const []const u8,
    idx: usize = 0,
    fn recv(self: *FakeSource, buf: []u8) ?usize {
        if (self.idx >= self.frames.len) return null;
        const f = self.frames[self.idx];
        self.idx += 1;
        @memcpy(buf[0..f.len], f);
        return f.len;
    }
};

const CollectSink = struct {
    list: *std.ArrayList(Result),
    allocator: std.mem.Allocator,
    fn emit(self: *CollectSink, r: Result) void {
        self.list.append(self.allocator, r) catch {};
    }
};

test "engine classifies, dedups, and emits each found host once" {
    const ck = cookie.Cookie.init(test_key);
    const seq80 = ck.seq(target_ip, 80, our_ip, our_port);
    const seq81 = ck.seq(target_ip, 81, our_ip, our_port);

    var open_a: [54]u8 = undefined;
    var open_b: [54]u8 = undefined;
    var closed_c: [54]u8 = undefined;
    buildReply(&open_a, 80, seq80 +% 1, 0x12);
    buildReply(&open_b, 80, seq80 +% 1, 0x12);
    buildReply(&closed_c, 81, seq81 +% 1, 0x14);
    const frames = [_][]const u8{ &open_a, &open_b, &closed_c };

    var dd = try dedup.Dedup.init(std.testing.allocator, 16);
    defer dd.deinit();
    var list: std.ArrayList(Result) = .empty;
    defer list.deinit(std.testing.allocator);

    var src = FakeSource{ .frames = &frames };
    var sink = CollectSink{ .list = &list, .allocator = std.testing.allocator };
    run(&src, classify.TcpClassifier{ .ck = ck }, &dd, &sink);

    try std.testing.expectEqual(@as(usize, 2), list.items.len);
    try std.testing.expectEqual(State.open, list.items[0].state);
    try std.testing.expectEqual(@as(u16, 80), list.items[0].port);
    try std.testing.expectEqual(State.closed, list.items[1].state);
    try std.testing.expectEqual(@as(u16, 81), list.items[1].port);
}

fn drainConsumer(io: std.Io, queue: *std.Io.Queue(Result), out: *std.ArrayList(Result), allocator: std.mem.Allocator) void {
    while (true) {
        const r = queue.getOne(io) catch break;
        out.append(allocator, r) catch {};
    }
}

test "Io.Queue hands the deduped set from a producer to a consumer fiber" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const ck = cookie.Cookie.init(test_key);
    const seq80 = ck.seq(target_ip, 80, our_ip, our_port);
    const seq81 = ck.seq(target_ip, 81, our_ip, our_port);

    var open_a: [54]u8 = undefined;
    var open_b: [54]u8 = undefined;
    var closed_c: [54]u8 = undefined;
    buildReply(&open_a, 80, seq80 +% 1, 0x12);
    buildReply(&open_b, 80, seq80 +% 1, 0x12);
    buildReply(&closed_c, 81, seq81 +% 1, 0x14);
    const frames = [_][]const u8{ &open_a, &open_b, &closed_c };

    var dd = try dedup.Dedup.init(std.testing.allocator, 16);
    defer dd.deinit();
    var out: std.ArrayList(Result) = .empty;
    defer out.deinit(std.testing.allocator);

    var qbuf: [8]Result = undefined;
    var queue = std.Io.Queue(Result).init(&qbuf);

    var consumer = io.async(drainConsumer, .{ io, &queue, &out, std.testing.allocator });

    var src = FakeSource{ .frames = &frames };
    var sink = QueueSink{ .queue = &queue, .io = io };
    run(&src, classify.TcpClassifier{ .ck = ck }, &dd, &sink);
    queue.close(io);
    consumer.await(io);

    try std.testing.expectEqual(@as(usize, 2), out.items.len);
}

const ms: u64 = 1_000_000;

test "planDrain keeps polling for as long as TX is still in flight" {
    var anchor: ?u64 = null;
    const p = planDrain(100_000_000 * ms, false, &anchor, 2_000 * ms, POLL_TICK_MS);
    switch (p) {
        .poll => |t| try std.testing.expectEqual(POLL_TICK_MS, t),
        .stop => return error.ShouldNotStopDuringTx,
    }
    try std.testing.expect(anchor == null);
}

test "planDrain anchors the drain window at TX completion, not socket-open" {
    var anchor: ?u64 = null;
    const now: u64 = 30_000 * ms;
    const p = planDrain(now, true, &anchor, 2_000 * ms, POLL_TICK_MS);
    try std.testing.expectEqual(@as(?u64, now), anchor);
    switch (p) {
        .poll => |t| try std.testing.expect(t >= 1 and t <= POLL_TICK_MS),
        .stop => return error.ShouldStillDrain,
    }
}

test "planDrain stops once the post-TX drain window elapses" {
    var anchor: ?u64 = 30_000 * ms;
    const p = planDrain(32_001 * ms, true, &anchor, 2_000 * ms, POLL_TICK_MS);
    try std.testing.expect(std.meta.activeTag(p) == .stop);
}
