// ©AngelaMos | 2026
// tx.zig
//
// The sending side of a raw scan
//
// run() stamps a frame for each target and hands it to the sink, at the pace of the
// token bucket or, with jitter, at random intervals. Then it waits until the sink is
// empty, so that the number it returns only counts frames that have left. It gives
// up once no frame has moved for stall_ns. max_targets counts targets, not frames,
// because each decoy is a frame of its own.
//
// Connects to:
//   scancmd.zig, txcmd.zig - call run(), a scan in a task of its own
//   packet_io.zig - Backend, the sink that both of them use
//   targets.zig, template.zig - next() gives a target, stampVariant() its frame
//   ratelimit.zig - grants the frames, and draws the gaps for jitter

const std = @import("std");
const targets = @import("targets");
const template = @import("template");
const ratelimit = @import("ratelimit");
const cookie = @import("cookie");
const packet = @import("packet");

pub const default_stall_ns: u64 = 5 * std.time.ns_per_s;
const drain_poll_ns: u64 = 100 * std.time.ns_per_us;

fn submitFrame(sink: anytype, frame: []const u8) bool {
    if (!sink.submit(frame)) {
        @branchHint(.unlikely);
        sink.kick();
        return sink.submit(frame);
    }
    return true;
}

const Stall = struct {
    limit_ns: u64,
    since_ns: ?u64 = null,

    fn moved(self: *Stall) void {
        self.since_ns = null;
    }

    fn expired(self: *Stall, now_ns: u64) bool {
        const since_ns = self.since_ns orelse now_ns;
        self.since_ns = since_ns;
        return now_ns - since_ns >= self.limit_ns;
    }
};

pub fn run(
    engine: anytype,
    tmpl: anytype,
    bucket: *ratelimit.TokenBucket,
    sink: anytype,
    clock: anytype,
    max_targets: u64,
    stall_ns: u64,
) u64 {
    var stall = Stall{ .limit_ns = stall_ns };
    const queued = if (bucket.jitter == null)
        queuePaced(engine, tmpl, bucket, sink, clock, max_targets, &stall)
    else
        queueJittered(engine, tmpl, bucket, sink, clock, max_targets, &stall);
    const never_left = drain(sink, clock, &stall);
    return queued -| never_left -| sink.lost();
}

fn queuePaced(
    engine: anytype,
    tmpl: anytype,
    bucket: *ratelimit.TokenBucket,
    sink: anytype,
    clock: anytype,
    max_targets: u64,
    stall: *Stall,
) u64 {
    bucket.prime(clock.now());
    var queued: u64 = 0;
    var probes: u64 = 0;
    var cursor: usize = 0;
    var frame: [@TypeOf(tmpl.*).max_frame_len]u8 = undefined;
    const vc = tmpl.variantCount();

    var pending = engine.next();
    while (pending != null and probes < max_targets) {
        const now_ns = clock.now();
        const granted = bucket.takeBatch(now_ns, (max_targets - probes) *| vc);
        if (granted == 0) {
            clock.sleepNs(bucket.step_ns);
            continue;
        }
        var used: u64 = 0;
        while (used < granted and probes < max_targets) {
            const t = pending orelse break;
            const len = tmpl.stampVariant(&frame, t.ip, t.port, cursor);
            if (!submitFrame(sink, frame[0..len])) break;
            used += 1;
            cursor += 1;
            if (cursor == vc) {
                cursor = 0;
                probes += 1;
                pending = engine.next();
            }
        }
        queued += used;
        if (used < granted) bucket.refund(granted - used);
        sink.kick();
        if (used > 0) {
            stall.moved();
        } else {
            if (stall.expired(now_ns)) break;
            clock.sleepNs(bucket.step_ns);
        }
    }
    return queued;
}

fn queueJittered(
    engine: anytype,
    tmpl: anytype,
    bucket: *ratelimit.TokenBucket,
    sink: anytype,
    clock: anytype,
    max_targets: u64,
    stall: *Stall,
) u64 {
    var queued: u64 = 0;
    var probes: u64 = 0;
    var cursor: usize = 0;
    var frame: [@TypeOf(tmpl.*).max_frame_len]u8 = undefined;
    const vc = tmpl.variantCount();

    var due_ns = clock.now();
    var pending = engine.next();
    while (pending != null and probes < max_targets) {
        const t = pending.?;
        const len = tmpl.stampVariant(&frame, t.ip, t.port, cursor);
        if (!submitFrame(sink, frame[0..len])) {
            if (stall.expired(clock.now())) break;
            clock.sleepNs(bucket.step_ns);
            continue;
        }
        stall.moved();
        queued += 1;
        cursor += 1;
        sink.kick();
        if (cursor < vc) continue;
        cursor = 0;
        probes += 1;
        pending = engine.next();
        if (pending == null) break;
        const now_ns = clock.now();
        due_ns = @max(due_ns +| bucket.jitter.?.nextGapNs() *| vc, now_ns -| bucket.cap_ns);
        if (due_ns > now_ns) clock.sleepNs(due_ns - now_ns);
    }
    return queued;
}

fn drain(sink: anytype, clock: anytype, stall: *Stall) u64 {
    var left: u64 = sink.pending();
    while (left > 0) {
        sink.kick();
        const still: u64 = sink.pending();
        if (still < left) {
            stall.moved();
        } else {
            if (stall.expired(clock.now())) break;
            clock.sleepNs(drain_poll_ns);
        }
        left = still;
    }
    return left;
}

const FakeClock = struct {
    t: u64 = 0,
    fn now(self: *FakeClock) u64 {
        self.t += 1_000_000_000;
        return self.t;
    }
    fn sleepNs(self: *FakeClock, ns: u64) void {
        self.t += ns;
    }
};

fn FrameSink(comptime frame_len: usize) type {
    return struct {
        const Self = @This();

        allocator: std.mem.Allocator,
        frames: std.ArrayList([frame_len]u8) = .empty,
        cap: usize = std.math.maxInt(usize),
        held: usize = 0,
        kicks: usize = 0,

        fn submit(self: *Self, frame: []const u8) bool {
            if (self.held == self.cap) return false;
            self.frames.append(self.allocator, frame[0..frame_len].*) catch return false;
            self.held += 1;
            return true;
        }
        fn kick(self: *Self) void {
            self.held = 0;
            self.kicks += 1;
        }
        fn pending(self: *const Self) u64 {
            return self.held;
        }
        fn lost(_: *const Self) u64 {
            return 0;
        }
    };
}

const FakeSink = FrameSink(54);

const Device = struct {
    ring: u64 = 8192,
    per_kick: u64 = 8192,
    idle_kicks: u64 = 0,
    takes: u64 = std.math.maxInt(u64),
    drops: u64 = 0,
    kicks: u64 = 0,
    refused: u64 = 0,
    queued: u64 = 0,
    left: u64 = 0,

    fn submit(self: *Device, _: []const u8) bool {
        if (self.queued == self.ring) {
            self.refused += 1;
            return false;
        }
        self.queued += 1;
        return true;
    }
    fn kick(self: *Device) void {
        self.kicks += 1;
        if (self.kicks % (self.idle_kicks + 1) != 0) return;
        const taken = @min(self.queued, self.per_kick, self.takes - self.left);
        self.queued -= taken;
        self.left += taken;
    }
    fn pending(self: *const Device) u64 {
        return self.queued;
    }
    fn lost(self: *const Device) u64 {
        return self.drops;
    }
};

test "the TX engine drives the M2 bijection through stamp + ratelimit + submit" {
    const test_key = [16]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    };
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.8.0/30")};
    const ports = [_]u16{ 80, 443 };
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &ports, 0xDEADBEEF);
    defer eng.deinit();

    const tmpl = template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
    });
    var tb = ratelimit.TokenBucket.init(1000, 64);
    var clock = FakeClock{};
    var sink = FakeSink{ .allocator = std.testing.allocator };
    defer sink.frames.deinit(std.testing.allocator);

    const sent = run(&eng, &tmpl, &tb, &sink, &clock, 1_000_000, std.math.maxInt(u64));
    try std.testing.expectEqual(@as(u64, 8), sent);
    try std.testing.expectEqual(@as(usize, 8), sink.frames.items.len);
    try std.testing.expect(sink.kicks >= 1);

    var seen = std.AutoHashMap(u64, void).init(std.testing.allocator);
    defer seen.deinit();
    for (sink.frames.items) |*f| {
        try std.testing.expectEqual(@as(u16, 0), packet.checksum(f[14..34]));
        const ip = std.mem.readInt(u32, f[30..34], .big);
        const port = std.mem.readInt(u16, f[36..38], .big);
        try std.testing.expect(!targets.isReserved(ip));
        const key = (@as(u64, ip) << 16) | port;
        try std.testing.expect(!seen.contains(key));
        try seen.put(key, {});
    }
    try std.testing.expectEqual(@as(usize, 8), seen.count());
}

test "max_targets caps the send count below the target total" {
    const test_key: [16]u8 = @splat(0);
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.8.0/28")};
    const ports = [_]u16{ 80, 443, 22 };
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &ports, 0x1234);
    defer eng.deinit();

    const tmpl = template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
    });
    var tb = ratelimit.TokenBucket.init(1000, 64);
    var clock = FakeClock{};
    var sink = FakeSink{ .allocator = std.testing.allocator };
    defer sink.frames.deinit(std.testing.allocator);

    const sent = run(&eng, &tmpl, &tb, &sink, &clock, 5, std.math.maxInt(u64));
    try std.testing.expectEqual(@as(u64, 5), sent);
    try std.testing.expectEqual(@as(usize, 5), sink.frames.items.len);
}

fn countTemplate(decoys: []const u32) template.SynTemplate {
    return template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(@splat(0)),
        .decoys = decoys,
    });
}

fn runInto(device: *Device, clock: *SlowClock, jittered: bool) !struct { sent: u64, total: u64 } {
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.0.0/20")};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &.{80}, 11);
    defer eng.deinit();
    const tmpl = countTemplate(&.{});
    var tb = ratelimit.TokenBucket.init(1000, 1000);
    if (jittered) tb = tb.withJitter(0xC0FFEE);
    const sent = run(&eng, &tmpl, &tb, device, clock, eng.total, std.time.ns_per_s);
    return .{ .sent = sent, .total = eng.total };
}

test "a scan that keeps moving is never cut short, however long it takes" {
    for ([_]bool{ false, true }) |jittered| {
        var clock = SlowClock{};
        var device = Device{ .ring = 64, .idle_kicks = 99 };
        const ran = try runInto(&device, &clock, jittered);
        try std.testing.expectEqual(ran.total, ran.sent);
        try std.testing.expect(device.refused > ran.total / device.ring);
        try std.testing.expect(clock.t > 3 * std.time.ns_per_s);
    }
}

test "frames still queued after the last target are waited for" {
    for ([_]bool{ false, true }) |jittered| {
        var clock = SlowClock{};
        var device = Device{ .per_kick = 1, .idle_kicks = 7, .ring = 4096 };
        const ran = try runInto(&device, &clock, jittered);
        try std.testing.expectEqual(ran.total, ran.sent);
        try std.testing.expectEqual(ran.total, device.left);
        try std.testing.expect(clock.t > 6 * std.time.ns_per_s);
    }
}

test "a device that stops taking frames ends the run, and only what left is counted" {
    for ([_]bool{ false, true }) |jittered| {
        for ([_]u64{ 0, 100, 4090 }) |takes| {
            var clock = SlowClock{};
            var device = Device{ .takes = takes, .ring = 64 };
            const ran = try runInto(&device, &clock, jittered);
            try std.testing.expectEqual(takes, ran.sent);
            try std.testing.expect(clock.t > std.time.ns_per_s);
        }
    }
}

test "frames the device threw away are not counted as sent" {
    var clock = SlowClock{};
    var device = Device{ .drops = 7 };
    const ran = try runInto(&device, &clock, false);
    try std.testing.expectEqual(ran.total - 7, ran.sent);
}

test "decoys emit the real probe plus every spoofed source for each target" {
    const test_key: [16]u8 = @splat(0);
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.8.0/30")};
    const ports = [_]u16{80};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &ports, 9);
    defer eng.deinit();
    const total = eng.total;

    const decoys = [_]u32{ 0x01010101, 0x02020202 };
    const tmpl = template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
        .decoys = &decoys,
    });
    var tb = ratelimit.TokenBucket.init(1000, 1000);
    var clock = FakeClock{};
    var sink = FakeSink{ .allocator = std.testing.allocator };
    defer sink.frames.deinit(std.testing.allocator);

    const sent = run(&eng, &tmpl, &tb, &sink, &clock, total, std.math.maxInt(u64));
    try std.testing.expectEqual(total * 3, sent);
    try std.testing.expectEqual(@as(usize, @intCast(total * 3)), sink.frames.items.len);

    var real_count: usize = 0;
    for (sink.frames.items) |*f| {
        if (std.mem.readInt(u32, f[26..30], .big) == 0x0a000001) real_count += 1;
    }
    try std.testing.expectEqual(@as(usize, @intCast(total)), real_count);
}

const SleepClock = struct {
    t: u64 = 0,
    sleeps: u64 = 0,
    fn now(self: *SleepClock) u64 {
        return self.t;
    }
    fn sleepNs(self: *SleepClock, ns: u64) void {
        self.t += ns;
        self.sleeps += 1;
    }
};

test "jittered pacing covers every target and sleeps one random gap between two probes" {
    const seed: u64 = 0xC0FFEE;
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.8.0/27")};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &.{80}, 4);
    defer eng.deinit();
    const total = eng.total;

    const tmpl = countTemplate(&.{});
    var tb = ratelimit.TokenBucket.init(1000, 1000).withJitter(seed);
    var gaps = ratelimit.Jitter.init(seed, tb.step_ns);
    var expected_ns: u64 = 0;
    for (1..total) |_| expected_ns += gaps.nextGapNs();

    var clock = SleepClock{};
    var device = Device{};
    const sent = run(&eng, &tmpl, &tb, &device, &clock, total, std.math.maxInt(u64));
    try std.testing.expectEqual(total, sent);
    try std.testing.expectEqual(total - 1, clock.sleeps);
    try std.testing.expectEqual(expected_ns, clock.t);
}

const SlowClock = struct {
    t: u64 = 0,
    fn now(self: *SlowClock) u64 {
        self.t += 1_000;
        return self.t;
    }
    fn sleepNs(self: *SlowClock, ns: u64) void {
        self.t += ns;
    }
};

const OversleepingClock = struct {
    const overshoot_ns: u64 = 60_000;
    t: u64 = 0,
    fn now(self: *OversleepingClock) u64 {
        self.t += 1_000;
        return self.t;
    }
    fn sleepNs(self: *OversleepingClock, ns: u64) void {
        self.t += ns + overshoot_ns;
    }
};

test "jitter keeps the average rate on a clock that oversleeps" {
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.0.0/18")};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &.{80}, 11);
    defer eng.deinit();
    const rate: u64 = 100_000;
    const tmpl = countTemplate(&.{});
    var tb = ratelimit.TokenBucket.init(rate, rate).withJitter(0xC0FFEE);
    var clock = OversleepingClock{};
    var device = Device{};
    const sent = run(&eng, &tmpl, &tb, &device, &clock, eng.total, std.math.maxInt(u64));
    const pps = sent * std.time.ns_per_s / clock.t;
    try std.testing.expect(pps > rate * 9 / 10 and pps < rate * 11 / 10);
}

test "decoy scans keep making progress past the initial token burst (no livelock)" {
    const test_key: [16]u8 = @splat(0);
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.0.0/20")};
    const ports = [_]u16{80};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &ports, 11);
    defer eng.deinit();
    const total = eng.total;

    const decoys = [_]u32{ 0x01010101, 0x02020202 };
    const tmpl = template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
        .decoys = &decoys,
    });
    var tb = ratelimit.TokenBucket.init(1000, 1000);
    var clock = SlowClock{};
    var device = Device{};

    const sent = run(&eng, &tmpl, &tb, &device, &clock, total, 6_000_000_000);
    try std.testing.expectEqual(device.left, sent);
    try std.testing.expectEqual(total * 3, sent);
}

test "the IPv6 TX engine drives Engine6 through stamp6 with self-verifying checksums and a bijection" {
    const test_key: [16]u8 = @splat(0);
    const cidr = try targets.parseCidr6("2001:470:1:2::/122");
    const ports = [_]u16{ 80, 443 };
    var eng = try targets.Engine6.init(std.testing.allocator, cidr, &ports, 0xBEEF, targets.default_max_hosts6);
    defer eng.deinit();
    const total = eng.total;

    const src_ip = try @import("netutil").parseIpv6("2001:470:1:2::1");
    const tmpl = template.SynTemplate6.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = src_ip,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
    });
    var tb = ratelimit.TokenBucket.init(1000, 1000);
    var clock = FakeClock{};
    var sink = FrameSink(74){ .allocator = std.testing.allocator };
    defer sink.frames.deinit(std.testing.allocator);

    const sent = run(&eng, &tmpl, &tb, &sink, &clock, total, std.math.maxInt(u64));
    try std.testing.expectEqual(total, sent);
    try std.testing.expectEqual(@as(usize, @intCast(total)), sink.frames.items.len);

    var seen = std.AutoHashMap([18]u8, void).init(std.testing.allocator);
    defer seen.deinit();
    for (sink.frames.items) |*f| {
        try std.testing.expectEqual(@as(u16, 0x86dd), std.mem.readInt(u16, f[12..14], .big));
        var dst: [16]u8 = undefined;
        @memcpy(&dst, f[38..54]);
        try std.testing.expect(!targets.isReserved6(dst));
        try std.testing.expectEqual(@as(u16, 0), packet.tcpChecksum6(src_ip, dst, f[54..74]));
        var key: [18]u8 = undefined;
        @memcpy(key[0..16], &dst);
        @memcpy(key[16..18], f[56..58]);
        try std.testing.expect(!seen.contains(key));
        try seen.put(key, {});
    }
    try std.testing.expectEqual(@as(usize, @intCast(total)), seen.count());
}

test "decoy groups resume across backpressure without re-sending the real probe" {
    const test_key: [16]u8 = @splat(0);
    const cidrs = [_]targets.Range{try targets.parseCidr("8.8.8.0/29")};
    const ports = [_]u16{80};
    var eng = try targets.Engine.init(std.testing.allocator, &cidrs, &ports, 13);
    defer eng.deinit();
    const total = eng.total;

    const decoys = [_]u32{ 0x01010101, 0x02020202 };
    const tmpl = template.SynTemplate.init(.{
        .src_mac = @splat(0),
        .dst_mac = @splat(0),
        .src_ip = 0x0a000001,
        .src_port = 40000,
        .cookie = cookie.Cookie.init(test_key),
        .decoys = &decoys,
    });
    var tb = ratelimit.TokenBucket.init(1000, 1000);
    var clock = FakeClock{};
    var sink = FakeSink{ .allocator = std.testing.allocator, .cap = 2 };
    defer sink.frames.deinit(std.testing.allocator);

    const sent = run(&eng, &tmpl, &tb, &sink, &clock, total, std.math.maxInt(u64));
    try std.testing.expectEqual(total * 3, sent);
    try std.testing.expectEqual(@as(usize, @intCast(total * 3)), sink.frames.items.len);

    var real: usize = 0;
    for (sink.frames.items) |*f| {
        if (std.mem.readInt(u32, f[26..30], .big) == 0x0a000001) real += 1;
    }
    try std.testing.expectEqual(@as(usize, @intCast(total)), real);
}
