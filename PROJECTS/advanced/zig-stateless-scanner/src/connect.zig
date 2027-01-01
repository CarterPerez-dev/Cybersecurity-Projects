// ©AngelaMos | 2026
// connect.zig
//
// TCP scan with ordinary connections, which needs no privileges
//
// Each worker connects to one target at a time, at the rate of a token bucket they
// share. A refusal means closed, and no answer in time means filtered. Any other
// error that connect() returns at once comes from this machine, such as a missing
// route. Then no SYN was sent, and the target counts as not probed. If descriptors
// or memory run out, connectProbe() keeps trying for twice the timeout. The help text
// in cli.zig repeats both defaults and max_concurrency, and no test compares them.
//
// Key exports:
//   run, Params - the whole scan, and what the command line says about it
//
// Connects to:
//   scancmd.zig - calls run() for --connect, or when raw frames cannot be sent
//   targets.zig, ratelimit.zig - which target is next, and when
//   output.zig - results, dashboard and summary

const std = @import("std");
const linux = std.os.linux;
const mem = std.mem;
const net = std.Io.net;
const classify = @import("classify");
const options = @import("options");
const packet = @import("packet");
const targets = @import("targets");
const ratelimit = @import("ratelimit");
const route = @import("route");
const output = @import("output");

pub const State = classify.State;

pub const default_concurrency: usize = 128;
pub const default_timeout_ms: u64 = 3000;
pub const min_concurrency: usize = 1;
pub const max_concurrency: usize = 1024;

const NS_PER_MS: u64 = 1_000_000;
const NS_PER_SEC: u64 = 1_000_000_000;
const spare_descriptors: u64 = 32;
const starved_patience: u64 = 2;
const starved_retry_ns: u64 = 5 * NS_PER_MS;
const render_tick_interactive_ns: u64 = 125 * NS_PER_MS;
const render_tick_plain_ns: u64 = 1000 * NS_PER_MS;
const flush_tick_ns: u64 = 40 * NS_PER_MS;

fn monoNow() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * NS_PER_SEC + @as(u64, @intCast(ts.nsec));
}

fn sleepNs(ns: u64) void {
    const ts = linux.timespec{ .sec = @intCast(ns / NS_PER_SEC), .nsec = @intCast(ns % NS_PER_SEC) };
    _ = linux.nanosleep(&ts, null);
}

pub const Target = struct {
    addr: packet.Addr,
    port: u16,
};

pub const Source = union(enum) {
    v4: *targets.Engine,
    v6: *targets.Engine6,

    fn next(self: Source) ?Target {
        switch (self) {
            .v4 => |eng| {
                const t = eng.next() orelse return null;
                return .{ .addr = .{ .v4 = t.ip }, .port = t.port };
            },
            .v6 => |eng| {
                const t = eng.next() orelse return null;
                return .{ .addr = .{ .v6 = t.ip }, .port = t.port };
            },
        }
    }
};

const Probe = union(enum) {
    state: State,
    broadcast,
    starved: linux.E,
    unsent: linux.E,
};

fn localFailure(e: linux.E) Probe {
    return switch (e) {
        .MFILE, .NFILE, .NOBUFS, .NOMEM, .AGAIN => .{ .starved = e },
        else => .{ .unsent = e },
    };
}

fn explain(e: linux.E) []const u8 {
    return switch (e) {
        .NETUNREACH, .HOSTUNREACH, .INVAL => "this machine has no route to it",
        .ADDRNOTAVAIL => "this machine has no free address or port to connect from",
        .AFNOSUPPORT => "this machine does not support its address family",
        .ACCES, .PERM => "a rule on this machine forbids it",
        .MFILE, .NFILE => "there was no file descriptor left; lower --concurrency",
        .NOBUFS, .NOMEM => "there was no memory left for a socket; lower --concurrency",
        else => "the connection failed on this machine",
    };
}

fn classifySoError(so_err: u32) State {
    return switch (so_err) {
        0 => .open,
        @backingInt(linux.E.CONNREFUSED) => .closed,
        @backingInt(linux.E.HOSTUNREACH),
        @backingInt(linux.E.NETUNREACH),
        @backingInt(linux.E.TIMEDOUT),
        @backingInt(linux.E.ACCES),
        @backingInt(linux.E.PERM),
        @backingInt(linux.E.CONNRESET),
        => .filtered,
        else => .filtered,
    };
}

fn connectOnce(addr: packet.Addr, port: u16, timeout_ns: u64) Probe {
    const domain: u32 = switch (addr) {
        .v4 => linux.AF.INET,
        .v6 => linux.AF.INET6,
    };
    const rc_sock = linux.socket(domain, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc_sock) != .SUCCESS) return localFailure(linux.errno(rc_sock));
    const fd: i32 = @intCast(rc_sock);
    defer _ = linux.close(fd);

    var v4sa: linux.sockaddr.in = undefined;
    var v6sa: linux.sockaddr.in6 = undefined;
    const sa_ptr: *const anyopaque = switch (addr) {
        .v4 => |ip| blk: {
            v4sa = .{ .port = mem.nativeToBig(u16, port), .addr = mem.nativeToBig(u32, ip) };
            break :blk @ptrCast(&v4sa);
        },
        .v6 => |b| blk: {
            v6sa = .{ .port = mem.nativeToBig(u16, port), .flowinfo = 0, .addr = b, .scope_id = 0 };
            break :blk @ptrCast(&v6sa);
        },
    };
    const sa_len: linux.socklen_t = switch (addr) {
        .v4 => @sizeOf(linux.sockaddr.in),
        .v6 => @sizeOf(linux.sockaddr.in6),
    };

    switch (linux.errno(linux.connect(fd, sa_ptr, sa_len))) {
        .SUCCESS, .ISCONN => return .{ .state = .open },
        .INPROGRESS, .INTR => {},
        .CONNREFUSED => return .{ .state = .closed },
        else => |e| return localFailure(e),
    }

    const timeout_ms: i32 = @intCast(@min(timeout_ns / NS_PER_MS, @as(u64, std.math.maxInt(i32))));
    var pfd = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
    while (true) {
        const pr = linux.poll(&pfd, 1, timeout_ms);
        switch (linux.errno(pr)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |e| return localFailure(e),
        }
        if (pr == 0) return .{ .state = .filtered };
        break;
    }

    var so_err: u32 = 0;
    var so_len: linux.socklen_t = @sizeOf(u32);
    const rc_err = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&so_err), &so_len);
    if (linux.errno(rc_err) != .SUCCESS) return localFailure(linux.errno(rc_err));
    return .{ .state = classifySoError(so_err) };
}

fn connectProbe(addr: packet.Addr, port: u16, timeout_ns: u64) Probe {
    const give_up_ns = monoNow() +| timeout_ns *| starved_patience;
    while (true) {
        const probe = connectOnce(addr, port, timeout_ns);
        switch (probe) {
            .starved => if (monoNow() >= give_up_ns) return probe,
            .unsent => |e| return if (e == .NETUNREACH and isBroadcast(addr)) .broadcast else probe,
            else => return probe,
        }
        sleepNs(starved_retry_ns);
    }
}

fn isBroadcast(addr: packet.Addr) bool {
    const found = route.lookup(addr, null) catch return false;
    return found.broadcast;
}

fn workersFor(wanted: usize) usize {
    const workers = std.math.clamp(wanted, min_concurrency, max_concurrency);
    std.process.raiseFileDescriptorLimit();
    var limit: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.NOFILE, &limit)) != .SUCCESS) return workers;
    return @intCast(std.math.clamp(limit.cur -| spare_descriptors, min_concurrency, workers));
}

const Dispenser = struct {
    mutex: std.Io.Mutex = .init,
    source: Source,
    bucket: ratelimit.TokenBucket,
    remaining: u64,
    exhausted: bool = false,

    fn next(self: *Dispenser, io: std.Io) ?Target {
        while (true) {
            self.mutex.lockUncancelable(io);
            if (self.exhausted or self.remaining == 0) {
                self.mutex.unlock(io);
                return null;
            }
            const granted = self.bucket.takeBatch(monoNow(), 1);
            if (granted == 0) {
                const wait = self.bucket.step_ns;
                self.mutex.unlock(io);
                std.Io.sleep(io, .{ .nanoseconds = @intCast(wait) }, .awake) catch {};
                continue;
            }
            const t = self.source.next() orelse {
                self.exhausted = true;
                self.mutex.unlock(io);
                return null;
            };
            self.remaining -= 1;
            self.mutex.unlock(io);
            return t;
        }
    }

    fn stop(self: *Dispenser, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.exhausted = true;
    }
};

const Collected = struct {
    mutex: std.Io.Mutex = .init,
    results: output.Results,
    broadcasts: u64 = 0,
    unprobed: u64 = 0,
    obstacle: linux.E = .SUCCESS,

    fn push(self: *Collected, io: std.Io, t: Target, probe: Probe) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        switch (probe) {
            .state => |state| {
                _ = self.results.stats.sent.v.fetchAdd(1, .monotonic);
                self.results.add(.{ .addr = t.addr, .port = t.port, .state = state });
            },
            .broadcast => self.broadcasts += 1,
            .starved, .unsent => |e| {
                if (self.unprobed == 0) self.obstacle = e;
                self.unprobed += 1;
            },
        }
    }

    fn flush(self: *Collected, io: std.Io) error{NotRecorded}!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.results.flush();
        if (self.results.failure != null) return error.NotRecorded;
    }
};

fn worker(
    io: std.Io,
    disp: *Dispenser,
    timeout_ns: u64,
    collected: *Collected,
    remaining: *std.atomic.Value(usize),
) void {
    while (disp.next(io)) |t| collected.push(io, t, connectProbe(t.addr, t.port, timeout_ns));
    _ = remaining.fetchSub(1, .release);
}

pub const Params = struct {
    source: Source,
    count: u64,
    rate: u64,
    concurrency: usize,
    timeout_ns: u64,
    out_level: output.ColorLevel,
    err_level: output.ColorLevel,
    interactive: bool,
    json: bool,
    target_text: []const u8,
};

pub fn run(gpa: std.mem.Allocator, p: Params) !u8 {
    const concurrency = workersFor(p.concurrency);

    var threaded = std.Io.Threaded.init(gpa, .{
        .async_limit = .limited(concurrency + 1),
        .concurrent_limit = .limited(concurrency + 1),
    });
    defer threaded.deinit();
    const io = threaded.io();

    var obuf: [4096]u8 = undefined;
    var ow = std.Io.File.stdout().writerStreaming(io, &obuf);
    const out = &ow.interface;
    var ebuf: [4096]u8 = undefined;
    var ew = std.Io.File.stderr().writerStreaming(io, &ebuf);
    const derr = &ew.interface;

    var bucket = ratelimit.TokenBucket.init(p.rate, p.rate);
    bucket.prime(monoNow());

    var disp = Dispenser{ .source = p.source, .bucket = bucket, .remaining = p.count };
    var stats: output.Stats = .{};
    var collected = Collected{ .results = .{ .gpa = gpa, .stats = &stats, .proto = "tcp", .json = if (p.json) out else null } };
    defer collected.results.deinit();
    var remaining = std.atomic.Value(usize).init(concurrency);

    try derr.print("zingela  connect scan  target {s}  rate {d} pps  concurrency {d}  timeout {d}ms\n", .{
        p.target_text, p.rate, concurrency, p.timeout_ns / NS_PER_MS,
    });
    if (concurrency < @min(p.concurrency, max_concurrency))
        try derr.print("  note: the open file limit (ulimit -n) leaves room for {d} worker(s), not {d}\n", .{ concurrency, p.concurrency });
    try derr.flush();

    const t0 = monoNow();

    var group: std.Io.Group = .init;
    defer group.cancel(io);
    var spawned: usize = 0;
    while (spawned < concurrency) : (spawned += 1) {
        group.async(io, worker, .{ io, &disp, p.timeout_ns, &collected, &remaining });
    }

    var dash = output.Dashboard.init(p.err_level, p.interactive, p.count);
    const render_interval_ns: u64 = if (p.interactive) render_tick_interactive_ns else render_tick_plain_ns;
    var last_render: u64 = 0;

    while (remaining.load(.acquire) > 0) {
        collected.flush(io) catch disp.stop(io);
        const now = monoNow();
        if (last_render == 0 or now -| last_render >= render_interval_ns) {
            dash.render(derr, &stats, now -| t0) catch {};
            last_render = now;
        }
        std.Io.sleep(io, .{ .nanoseconds = @intCast(flush_tick_ns) }, .awake) catch {};
    }

    group.await(io) catch {};
    dash.render(derr, &stats, monoNow() -| t0) catch {};
    collected.results.flush();
    collected.results.note(collected.results.print(out, p.out_level));

    const elapsed_s = @as(f64, @floatFromInt(monoNow() - t0)) / @as(f64, @floatFromInt(NS_PER_SEC));
    try derr.writeByte('\n');
    try output.renderSummary(derr, p.err_level, "CONNECT", null, elapsed_s, &stats);
    if (collected.broadcasts > 0)
        try derr.print("  note: left out {d} target(s) at a broadcast address, which no single host answers\n", .{collected.broadcasts});
    if (collected.results.failure) |e| return options.stop(derr, options.exit_failed, output.cannot_record, .{output.cause(e, &ow)});
    if (collected.unprobed > 0) return options.stop(
        derr,
        options.exit_failed,
        "  scan incomplete: {d} of {d} targets were not probed, the first one because {s} ({t})",
        .{ collected.unprobed, p.count, explain(collected.obstacle), collected.obstacle },
    );
    try derr.flush();
    return if (collected.broadcasts == p.count) options.exit_failed else 0;
}

// ---- tests ----

test "classifySoError maps SO_ERROR values to scan states" {
    try std.testing.expectEqual(State.open, classifySoError(0));
    try std.testing.expectEqual(State.closed, classifySoError(@backingInt(linux.E.CONNREFUSED)));
    try std.testing.expectEqual(State.filtered, classifySoError(@backingInt(linux.E.HOSTUNREACH)));
    try std.testing.expectEqual(State.filtered, classifySoError(@backingInt(linux.E.TIMEDOUT)));
    try std.testing.expectEqual(State.filtered, classifySoError(9999));
}

const loopback = packet.Addr{ .v4 = 0x7f000001 };

fn setDescriptorLimit(soft: u64) !linux.rlimit {
    var saved: linux.rlimit = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &saved)));
    const limit = linux.rlimit{ .cur = soft, .max = saved.max };
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &limit)));
    return saved;
}

fn restoreLater(saved: linux.rlimit) void {
    sleepNs(200 * NS_PER_MS);
    _ = linux.setrlimit(.NOFILE, &saved);
}

test "a probe without a descriptor waits for one before it gives up, and never guesses a state" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var live = bindFreeLoopback(io, 39_611) orelse return error.SkipZigTest;
    defer live.server.deinit(io);

    const saved = try setDescriptorLimit(0);
    defer _ = linux.setrlimit(.NOFILE, &saved);
    try std.testing.expectEqual(Probe{ .starved = .MFILE }, connectProbe(loopback, live.port, 20 * NS_PER_MS));

    const restorer = try std.Thread.spawn(.{}, restoreLater, .{saved});
    defer restorer.join();
    try std.testing.expectEqual(Probe{ .state = .open }, connectProbe(loopback, live.port, 10 * NS_PER_SEC));
}

test "a target this machine cannot send to has no state" {
    const multicast = packet.Addr{ .v4 = 0xe0000001 };
    const loopback_broadcast = packet.Addr{ .v4 = 0x7fffffff };
    try std.testing.expectEqual(Probe{ .unsent = .NETUNREACH }, connectProbe(multicast, 80, NS_PER_SEC));
    try std.testing.expectEqual(Probe.broadcast, connectProbe(loopback_broadcast, 80, NS_PER_SEC));
}

test "Collected counts what was not probed apart from the results and keeps the first reason" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var stats: output.Stats = .{};
    var collected = Collected{ .results = .{ .gpa = std.testing.allocator, .stats = &stats, .proto = "tcp", .json = null } };
    defer collected.results.deinit();
    const target = Target{ .addr = loopback, .port = 80 };
    for ([_]Probe{ .{ .state = .open }, .{ .unsent = .NETUNREACH }, .broadcast, .{ .starved = .MFILE } }) |probe| {
        collected.push(io, target, probe);
    }
    try std.testing.expectEqual(@as(usize, 1), collected.results.kept.items.len);
    try std.testing.expectEqual(@as(u64, 1), stats.sent.v.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), collected.broadcasts);
    try std.testing.expectEqual(@as(u64, 2), collected.unprobed);
    try std.testing.expectEqual(linux.E.NETUNREACH, collected.obstacle);
}

test "workersFor never asks for more workers than the limit allows" {
    try std.testing.expectEqual(min_concurrency, workersFor(0));
    try std.testing.expect(workersFor(max_concurrency + 1) <= max_concurrency);
}

const FoundListener = struct { server: net.Server, port: u16 };

fn bindFreeLoopback(io: std.Io, start: u16) ?FoundListener {
    var port: u16 = start;
    while (port < start +% 200) : (port += 1) {
        var la: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(port) };
        if (net.IpAddress.listen(&la, io, .{ .reuse_address = true })) |s| {
            return .{ .server = s, .port = port };
        } else |_| {}
    }
    return null;
}

test "connectProbe classifies a live loopback listener as open and a released port as closed" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const live = bindFreeLoopback(io, 39_211) orelse return error.SkipZigTest;
    var live_server = live.server;
    defer live_server.deinit(io);

    var dead = bindFreeLoopback(io, live.port + 1) orelse return error.SkipZigTest;
    const dead_port = dead.port;
    dead.server.deinit(io);

    try std.testing.expectEqual(Probe{ .state = .open }, connectProbe(loopback, live.port, 2 * NS_PER_SEC));
    try std.testing.expectEqual(Probe{ .state = .closed }, connectProbe(loopback, dead_port, 2 * NS_PER_SEC));
}

test "Dispenser stops at the count cap and hands out distinct targets under the token bucket" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const cidr = try targets.parseCidr("8.8.8.0/28");
    const ports = [_]u16{ 80, 443 };
    var eng = try targets.Engine.init(std.testing.allocator, &.{cidr}, &ports, 0xABCDEF);
    defer eng.deinit();

    var bucket = ratelimit.TokenBucket.init(1_000_000, 1_000_000);
    bucket.prime(monoNow());
    var disp = Dispenser{ .source = .{ .v4 = &eng }, .bucket = bucket, .remaining = 5 };

    var seen = std.AutoHashMap(u64, void).init(std.testing.allocator);
    defer seen.deinit();
    var n: usize = 0;
    while (disp.next(io)) |t| {
        const key = (@as(u64, t.addr.v4) << 16) | t.port;
        try std.testing.expect(!seen.contains(key));
        try seen.put(key, {});
        n += 1;
    }
    try std.testing.expectEqual(@as(usize, 5), n);
}
