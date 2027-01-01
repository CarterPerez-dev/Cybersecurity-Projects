// ©AngelaMos | 2026
// scancmd.zig
//
// The scan command, from the arguments to the exit status
//
// run() checks the options and sets up the targets. Scan.start() finds the next hop
// and builds the SYN, UDP or IPv6 probe. Without CAP_NET_RAW, an Ethernet link or a
// next hop that answers, --backend auto falls back to connect.zig, but only if all
// given options work there too. Scan.sweep() sends, receives and grabs banners in
// tasks of their own, while the main thread writes results and draws the dashboard.
// The help text in cli.zig repeats the option defaults, and no test compares them.
//
// Connects to:
//   main.zig - calls run()
//   options.zig, stealth.zig - check the command line
//   nexthop.zig, packet_io.zig - find the way out and open it
//   tx.zig, rx.zig, service.zig - what the tasks do
//   nftables.zig - keeps the kernel from resetting the banner connections

const std = @import("std");
const targets = @import("targets");
const template = @import("template");
const udp = @import("udp");
const ratelimit = @import("ratelimit");
const packet_io = @import("packet_io");
const cookie = @import("cookie");
const tx = @import("tx");
const rx = @import("rx");
const dedup = @import("dedup");
const netutil = @import("netutil");
const nexthop = @import("nexthop");
const nftables = @import("nftables");
const options = @import("options");
const output = @import("output");
const rawsock = @import("rawsock");
const stealth = @import("stealth");
const service = @import("service");
const connect = @import("connect");

const stop = options.stop;

const default_rate: u64 = 10_000;
const default_src_port: u16 = 40_000;
const default_udp_src_span: u16 = 8_192;
const default_wait_ms: i32 = 2_000;
const ns_per_ms: u64 = 1_000_000;
const ns_per_sec: u64 = 1_000_000_000;
const default_tcp_ports = [_]u16{80};
const default_udp_ports = [_]u16{ 53, 123, 161 };
const dedup_capacity: usize = 1024;
const queue_capacity: usize = 2048;
const drain_batch: usize = 256;
const finding_queue_capacity: usize = 256;
const finding_drain_batch: usize = 64;
const idle_tick_ns: u64 = 1 * ns_per_ms;
const render_tick_interactive_ns: u64 = 125 * ns_per_ms;
const render_tick_plain_ns: u64 = 1_000 * ns_per_ms;
const min_dashboard_cols: u16 = 64;

const concurrency_hint = "scan: this system cannot launch concurrent TX/RX (needs >= 2 worker threads).";

const TxSink = struct {
    backend: *packet_io.Backend,
    sent: *output.Counter,

    pub fn submit(self: *TxSink, frame: []const u8) bool {
        if (self.backend.submit(frame)) {
            _ = self.sent.fetchAdd(1, .monotonic);
            return true;
        }
        return false;
    }

    pub fn kick(self: *TxSink) void {
        self.backend.kick();
    }

    pub fn pending(self: *const TxSink) u64 {
        return self.backend.pending();
    }

    pub fn lost(self: *const TxSink) u64 {
        return self.backend.lost();
    }
};

const FindingSink = struct {
    queue: *std.Io.Queue(service.Finding),
    io: std.Io,

    fn emitImpl(ctx: *anyopaque, f: service.Finding) void {
        const self: *FindingSink = @ptrCast(@alignCast(ctx));
        self.queue.putOne(self.io, f) catch {};
    }

    const vtable = service.Sink.Vtable{ .emit = emitImpl };

    pub fn sink(self: *FindingSink) service.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

fn UntilStopped(comptime Engine: type) type {
    return struct {
        engine: *Engine,
        stopped: *const std.atomic.Value(bool),

        pub fn next(self: *@This()) @TypeOf(Engine.next(undefined)) {
            return if (self.stopped.load(.monotonic)) null else self.engine.next();
        }
    };
}

fn TxWorker(comptime Engine: type, comptime Template: type) type {
    return struct {
        fn run(
            engine: *Engine,
            tmpl: *const Template,
            bucket: *ratelimit.TokenBucket,
            sink: *TxSink,
            max_targets: u64,
            stopped: *const std.atomic.Value(bool),
            tx_done: *std.atomic.Value(bool),
        ) void {
            var clock = netutil.RealClock{};
            var supply = UntilStopped(Engine){ .engine = engine, .stopped = stopped };
            const sent = tx.run(&supply, tmpl, bucket, sink, &clock, max_targets, tx.default_stall_ns);
            sink.sent.store(sent, .monotonic);
            tx_done.store(true, .release);
        }
    };
}

fn RxWorker(comptime Classifier: type) type {
    return struct {
        fn run(receiver: *rx.Receiver, clf: Classifier, dd: *dedup.Dedup, sink: *rx.QueueSink, rx_done: *std.atomic.Value(bool)) void {
            rx.run(receiver, clf, dd, sink);
            rx_done.store(true, .release);
        }
    };
}

fn svcWorker(
    engine: *service.Engine,
    socket: *rawsock.Socket,
    sink: service.Sink,
    drain_window_ns: u64,
    stopped: *const std.atomic.Value(bool),
    tx_done: *const std.atomic.Value(bool),
    svc_done: *std.atomic.Value(bool),
) void {
    var clock = netutil.RealClock{};
    service.run(engine, socket, service.rawSender(socket), sink, &clock, tx_done, stopped, drain_window_ns);
    svc_done.store(true, .release);
}

fn serviceRow(f: *const service.Finding) output.ServiceRow {
    return .{
        .ip = f.ip,
        .port = f.port,
        .service = f.info.service,
        .info = f.info.infoSlice(),
        .tls = f.info.tls,
    };
}

fn drainFindings(
    io: std.Io,
    queue: *std.Io.Queue(service.Finding),
    buf: []service.Finding,
    dd: *dedup.Dedup,
    findings: *std.ArrayList(service.Finding),
    results: *output.Results,
) usize {
    var moved: usize = 0;
    while (true) {
        const n = queue.get(io, buf, 0) catch return moved;
        moved += n;
        for (buf[0..n]) |*f| {
            if (!dd.insert(service.connKey(f.ip, f.port)) or results.failure != null) continue;
            results.note(if (results.json) |out| output.emitServiceJson(out, serviceRow(f)) else findings.append(results.gpa, f.*));
        }
        if (n < buf.len) return moved;
    }
}

fn findingLess(_: void, a: service.Finding, b: service.Finding) bool {
    if (a.ip != b.ip) return a.ip < b.ip;
    return a.port < b.port;
}

fn drainQueue(io: std.Io, queue: *std.Io.Queue(rx.Result), buf: []rx.Result, results: *output.Results) usize {
    var moved: usize = 0;
    while (true) {
        const n = queue.get(io, buf, 0) catch return moved;
        moved += n;
        for (buf[0..n]) |r| results.add(r);
        if (n < buf.len) return moved;
    }
}

fn terminalCols(fd: i32) ?u16 {
    var ws: std.posix.winsize = undefined;
    const rc = std.os.linux.ioctl(fd, std.os.linux.T.IOCGWINSZ, @intFromPtr(&ws));
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    if (ws.col == 0) return null;
    return ws.col;
}

const Scan = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    args: []const []const u8,
    out: *std.Io.File.Writer,
    derr: *std.Io.Writer,
    out_level: output.ColorLevel,
    err_level: output.ColorLevel,
    interactive: bool,
    target: []const u8,
    backend: ?packet_io.Choice,
    is_udp: bool,
    json: bool,
    banners: bool,
    evasion: stealth.Config,
    rate: u64,
    src_port: u16,
    ports: []const u16,
    seed: u64,
    count: ?u64,

    fn start(self: *const Scan, engine: anytype) !u8 {
        const v6 = @TypeOf(engine) == *targets.Engine6;
        if (engine.total == 0) return stop(self.derr, options.exit_failed, "scan: " ++ targets.nothing_to_scan, .{self.target});
        try options.warnIfFast(self.rate, self.derr);
        const choice = self.backend orelse return self.runConnect(engine);

        var search = nexthop.Search{ .first = engine.first(), .hosts = engine.hosts, .pins = try .fromArgs(self.args) };
        const path = search.run() catch |e| {
            try self.derr.writeAll("scan: ");
            try search.explain(e, self.derr);
            const raw_cannot_work = e == error.NeedCapNetRaw or e == error.NoNeighbor or e == error.NotEthernet;
            if (choice != .auto or !raw_cannot_work) {
                try self.derr.flush();
                return options.exit_failed;
            }
            if (options.unsuitable(self.args, if (v6) .connect6 else .connect4)) |option|
                return stop(self.derr, options.exit_failed, "  not falling back to connect(), which cannot honor {s}", .{option.name});
            try self.derr.writeAll("  falling back to an unprivileged connect scan (--connect selects it directly)\n");
            try self.derr.flush();
            return self.runConnect(engine);
        };

        const ck = try cookie.Cookie.random(self.io);
        if (v6) {
            const tmpl = template.SynTemplate6.init(.{
                .src_mac = path.link.mac,
                .dst_mac = path.hop_mac,
                .src_ip = path.src.v6,
                .src_port = self.src_port,
                .cookie = ck,
            });
            return self.sweep(engine, &tmpl, rx.TcpClassifier6{ .ck = ck }, &path, choice, null);
        }
        if (self.is_udp) {
            const span: u16 = @intCast(@min(@as(u32, default_udp_src_span), 65536 - @as(u32, self.src_port)));
            const tmpl = udp.UdpTemplate.init(.{
                .src_mac = path.link.mac,
                .dst_mac = path.hop_mac,
                .src_ip = path.src.v4,
                .src_port_base = self.src_port,
                .src_port_span = span,
                .cookie = ck,
            });
            return self.sweep(engine, &tmpl, rx.UdpClassifier{ .ck = ck, .base = self.src_port, .span = span }, &path, choice, null);
        }

        const evasion = self.evasion;
        const rot_span: u16 = if (evasion.rotate) @intCast(@min(@as(u32, evasion.rotate_span), 65536 - @as(u32, self.src_port))) else 0;
        const tmpl = template.SynTemplate.init(.{
            .src_mac = path.link.mac,
            .dst_mac = path.hop_mac,
            .src_ip = path.src.v4,
            .src_port = self.src_port,
            .cookie = ck,
            .profile = evasion.profile,
            .scan = evasion.scan,
            .rotate = evasion.rotate,
            .rotate_base = self.src_port,
            .rotate_span = rot_span,
            .decoys = evasion.decoys,
        });
        const guard = if (evasion.suppress_rst or self.banners) try self.suppressResets(path.src.v4, rot_span) else null;
        defer if (guard) |g| g.remove();
        const banner_config: ?service.Config = if (self.banners) .{
            .cookie = ck,
            .our_ip = path.src.v4,
            .src_mac = path.link.mac,
            .gw_mac = path.hop_mac,
            .ttl = evasion.profile.ttl(),
        } else null;
        return self.sweep(engine, &tmpl, rx.TcpClassifier{ .ck = ck, .scan = evasion.scan }, &path, choice, banner_config);
    }

    fn suppressResets(self: *const Scan, src_ip: u32, rot_span: u16) !?nftables.RstGuard {
        const last_port = if (self.evasion.rotate) self.src_port +| (rot_span -| 1) else self.src_port;
        const guard = nftables.RstGuard.install(src_ip, self.src_port, last_port) catch |e| {
            try self.derr.print("  note: RST-suppression unavailable, {s}", .{nftables.explain(e)});
            if (self.banners) try self.derr.writeAll("; banner grabs may be unreliable (the kernel RSTs the SYN-ACK)");
            try self.derr.writeByte('\n');
            return null;
        };
        try self.derr.writeAll("  RST-suppression active (the kernel removes the rule when zingela ends)\n");
        return guard;
    }

    fn countOf(self: *const Scan, total: u64) u64 {
        return @min(self.count orelse total, total);
    }

    fn runConnect(self: *const Scan, engine: anytype) !u8 {
        const concurrency = if (netutil.getFlag(self.args, "--concurrency")) |c| try std.fmt.parseInt(usize, c, 10) else connect.default_concurrency;
        const timeout_ms = if (netutil.getFlag(self.args, "--connect-timeout")) |t| try std.fmt.parseInt(u64, t, 10) else connect.default_timeout_ms;
        return connect.run(self.gpa, .{
            .source = if (@TypeOf(engine) == *targets.Engine6) .{ .v6 = engine } else .{ .v4 = engine },
            .count = self.countOf(engine.total),
            .rate = self.rate,
            .concurrency = concurrency,
            .timeout_ns = timeout_ms *| ns_per_ms,
            .out_level = self.out_level,
            .err_level = self.err_level,
            .interactive = self.interactive,
            .json = self.json,
            .target_text = self.target,
        });
    }

    fn printServices(self: *const Scan, findings: []service.Finding) !void {
        if (findings.len == 0) return;
        std.mem.sort(service.Finding, findings, {}, findingLess);
        const rows = try self.arena.alloc(output.ServiceRow, findings.len);
        for (rows, findings) |*row, *f| row.* = serviceRow(f);
        const out = &self.out.interface;
        try out.writeByte('\n');
        try output.renderServices(out, self.out_level, rows);
        try out.flush();
    }

    fn sweep(
        self: *const Scan,
        engine: anytype,
        tmpl: anytype,
        clf: anytype,
        path: *const nexthop.Path,
        choice: packet_io.Choice,
        banner_config: ?service.Config,
    ) !u8 {
        const io = self.io;
        const derr = self.derr;
        const ifname = path.link.name();
        const evasion = self.evasion;
        const probe_label = if (self.is_udp) "UDP" else evasion.scan.label();
        const count = self.countOf(engine.total);
        const frames_per_probe: u64 = tmpl.variantCount();
        const expected = count *| frames_per_probe;

        var bucket = ratelimit.TokenBucket.init(self.rate, self.rate);
        if (evasion.jitter) bucket = bucket.withJitter(self.seed);

        var backend = packet_io.select(self.gpa, ifname, choice, .{}, .{}, derr) catch |e|
            return stop(derr, options.exit_failed, "scan: cannot send on {s}: {f}", .{ ifname, packet_io.Reason{ .err = e } });
        defer backend.close();
        try derr.print("  using {s}\n", .{packet_io.kindLabel(backend.kind())});

        if (evasion.profile != .none or evasion.scan != .syn or evasion.jitter or evasion.rotate or evasion.decoys.len > 0) {
            try derr.print("  stealth: template={s} scan={s} jitter={s} rotate={s} decoys={d}\n", .{
                @tagName(evasion.profile),
                @tagName(evasion.scan),
                if (evasion.jitter) "on" else "off",
                if (evasion.rotate) "on" else "off",
                evasion.decoys.len,
            });
        }

        var stopped = std.atomic.Value(bool).init(false);
        var tx_done = std.atomic.Value(bool).init(false);
        var rx_done = std.atomic.Value(bool).init(false);

        const wait_ms = if (netutil.getFlag(self.args, "--wait")) |w| try std.fmt.parseInt(i32, w, 10) else default_wait_ms;
        const drain_window_ns: u64 = @as(u64, @intCast(@max(wait_ms, 0))) * ns_per_ms;

        var svc_socket: ?rawsock.Socket = null;
        defer if (svc_socket) |s| s.close();
        var svc_engine: ?*service.Engine = null;
        if (banner_config) |config| {
            if (rawsock.Socket.open(ifname, rx.ETH_P_IP)) |s| {
                svc_socket = s;
                const svc_eng = try self.arena.create(service.Engine);
                svc_eng.* = service.Engine.init(config);
                svc_engine = svc_eng;
            } else |e| {
                try derr.print("  note: banner engine socket unavailable ({s}); continuing port-scan only\n", .{@errorName(e)});
            }
        }

        var fqbuf: [finding_queue_capacity]service.Finding = undefined;
        var finding_queue = std.Io.Queue(service.Finding).init(&fqbuf);
        var finding_sink = FindingSink{ .queue = &finding_queue, .io = io };
        var svc_done = std.atomic.Value(bool).init(true);
        var findings: std.ArrayList(service.Finding) = .empty;
        defer findings.deinit(self.gpa);
        var fdedup = try dedup.Dedup.init(self.gpa, dedup_capacity);
        defer fdedup.deinit();

        const ethertype = if (@TypeOf(engine) == *targets.Engine6) rx.ETH_P_IPV6 else rx.ETH_P_IP;
        var receiver = rx.Receiver{
            .socket = try rawsock.Socket.open(ifname, ethertype),
            .tx_done = &tx_done,
            .stopped = &stopped,
            .drain_window_ns = drain_window_ns,
        };
        defer receiver.socket.close();

        var dd = try dedup.Dedup.init(self.gpa, dedup_capacity);
        defer dd.deinit();

        var qbuf: [queue_capacity]rx.Result = undefined;
        var queue = std.Io.Queue(rx.Result).init(&qbuf);

        var stats: output.Stats = .{};
        var results = output.Results{
            .gpa = self.gpa,
            .stats = &stats,
            .proto = if (self.is_udp) "udp" else "tcp",
            .json = if (self.json) &self.out.interface else null,
        };
        defer results.deinit();

        try derr.print("zingela  {s} scan  target {s}  iface {s}  rate {d} pps  ports {d}\n", .{ probe_label, self.target, ifname, self.rate, self.ports.len });
        try derr.flush();

        var clock = netutil.RealClock{};
        const t0 = clock.now();

        var tx_sink = TxSink{ .backend = &backend, .sent = &stats.sent.v };
        var rx_sink = rx.QueueSink{ .queue = &queue, .io = io };

        const sendAll = TxWorker(@TypeOf(engine.*), @TypeOf(tmpl.*)).run;
        const receiveAll = RxWorker(@TypeOf(clf)).run;
        var tx_fut = io.concurrent(sendAll, .{ engine, tmpl, &bucket, &tx_sink, count, &stopped, &tx_done }) catch
            return stop(derr, options.exit_failed, concurrency_hint, .{});
        var rx_fut = io.concurrent(receiveAll, .{ &receiver, clf, &dd, &rx_sink, &rx_done }) catch {
            stopped.store(true, .monotonic);
            tx_fut.await(io);
            return stop(derr, options.exit_failed, concurrency_hint, .{});
        };

        var svc_fut: ?std.Io.Future(void) = null;
        if (svc_engine) |svc_eng| {
            svc_done.store(false, .release);
            if (io.concurrent(svcWorker, .{ svc_eng, &svc_socket.?, finding_sink.sink(), drain_window_ns, &stopped, &tx_done, &svc_done })) |f| {
                svc_fut = f;
            } else |_| {
                svc_done.store(true, .release);
                svc_engine = null;
                try derr.writeAll("  note: banner engine could not launch a worker thread; continuing port-scan only\n");
            }
        }

        var dash = output.Dashboard.init(self.err_level, self.interactive, expected);
        dash.banners_mode = svc_engine != null;
        const render_interval_ns: u64 = if (self.interactive) render_tick_interactive_ns else render_tick_plain_ns;
        var drain_buf: [drain_batch]rx.Result = undefined;
        var finding_buf: [finding_drain_batch]service.Finding = undefined;
        var last_render: u64 = 0;

        while (!(tx_done.load(.acquire) and rx_done.load(.acquire) and svc_done.load(.acquire))) {
            var moved = drainQueue(io, &queue, &drain_buf, &results);
            if (svc_engine) |svc_eng| {
                moved += drainFindings(io, &finding_queue, &finding_buf, &fdedup, &findings, &results);
                stats.banners.v.store(svc_eng.banners.load(.monotonic), .monotonic);
            }
            results.flush();
            if (results.failure != null) stopped.store(true, .monotonic);
            const now = clock.now();
            if (last_render == 0 or now -| last_render >= render_interval_ns) {
                dash.render(derr, &stats, now -| t0) catch {};
                last_render = now;
            }
            if (moved == 0) clock.sleepNs(idle_tick_ns);
        }

        tx_fut.await(io);
        rx_fut.await(io);
        if (svc_fut) |*f| f.await(io);
        queue.close(io);
        _ = drainQueue(io, &queue, &drain_buf, &results);
        if (svc_engine) |svc_eng| {
            finding_queue.close(io);
            _ = drainFindings(io, &finding_queue, &finding_buf, &fdedup, &findings, &results);
            stats.banners.v.store(svc_eng.banners.load(.monotonic), .monotonic);
        }
        results.flush();

        dash.render(derr, &stats, clock.now() -| t0) catch {};

        results.note(results.print(&self.out.interface, self.out_level));
        results.note(self.printServices(findings.items));

        const sent = stats.sent.v.load(.monotonic);
        const found = stats.found.v.load(.monotonic);
        if (!self.json and found == 0) {
            try derr.writeAll("  no open, closed, or filtered responses observed\n");
            if (sent > 0) try derr.writeAll("  (if a cloud/VM hypervisor is filtering raw sends upstream, retry with --connect)\n");
        }

        const elapsed_s = @as(f64, @floatFromInt(clock.now() - t0)) / @as(f64, @floatFromInt(ns_per_sec));
        try derr.writeByte('\n');
        try output.renderSummary(derr, self.err_level, probe_label, ifname, elapsed_s, &stats);
        if (results.failure) |e| return stop(derr, options.exit_failed, output.cannot_record, .{output.cause(e, self.out)});
        const silent = sent / frames_per_probe -| found;
        const silence = if (self.is_udp or !evasion.scan.openPortsAnswer()) "open|filtered" else "filtered";
        if (silent > 0) try output.renderUnanswered(derr, self.err_level, silence, silent);

        if (svc_engine) |svc_eng| {
            const drops = svc_eng.drops.load(.monotonic);
            if (drops > 0) try derr.print("  note: {d} banner connection(s) dropped under backpressure (conn-table full at {d})\n", .{ drops, service.default_capacity });
        }
        const left = receiver.left orelse rawsock.Tally{};
        const dropped = left.dropped + if (svc_socket) |s| s.tally().dropped else 0;
        if (dropped > 0) try derr.print("  warning: the kernel dropped {d} received frames that came in faster than they were read; answers may be missing, lower --rate\n", .{dropped});
        if (sent < expected) return stop(derr, options.exit_failed, "  scan incomplete: {d} of {d} frames never left {s} because {s}", .{
            expected - sent, expected, ifname, backend.whyIncomplete(),
        });
        try derr.flush();
        return 0;
    }
};

pub fn run(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, args: []const []const u8, env: *std.process.Environ.Map) !u8 {
    var obuf: [4096]u8 = undefined;
    var ow = std.Io.File.stdout().writerStreaming(io, &obuf);

    var ebuf: [4096]u8 = undefined;
    var ew = std.Io.File.stderr().writerStreaming(io, &ebuf);
    const derr = &ew.interface;

    const target_arg = netutil.getFlag(args, "--target");
    const v6 = if (target_arg) |text| std.mem.indexOfScalar(u8, text, ':') != null else false;
    const is_udp = netutil.hasFlag(args, "--udp");
    const banners = netutil.hasFlag(args, "--banners");
    const backend_arg = netutil.getFlag(args, "--backend") orelse "auto";
    const connect_flag = netutil.hasFlag(args, "--connect");
    const wants_connect = connect_flag or std.mem.eql(u8, backend_arg, "connect");

    const mode: options.Mode = if (wants_connect)
        (if (v6) .connect6 else .connect4)
    else if (v6) .tcp6 else if (is_udp) .udp4 else .tcp4;
    if (options.check(args, mode)) |problem| return stop(derr, options.exit_usage, "scan: {f}; see zingela --help", .{problem});
    const target = target_arg orelse
        return stop(derr, options.exit_usage, "scan: --target <address>/<prefix length> is required", .{});

    const backend: ?packet_io.Choice = if (std.mem.eql(u8, backend_arg, "connect")) null else packet_io.parseChoice(backend_arg) orelse
        return stop(derr, options.exit_usage, "scan: --backend must be one of auto, xdp, afpacket, connect", .{});
    if (connect_flag and backend != null and backend != .auto)
        return stop(derr, options.exit_usage, "scan: --connect and --backend {s} contradict each other", .{backend_arg});

    var evasion = stealth.parse(arena, io, args) catch |e| {
        if (e == error.OutOfMemory) return e;
        return stop(derr, options.exit_usage, "scan: {s}", .{stealth.explain(e)});
    };
    defer evasion.deinit(arena);
    if (banners and evasion.scan != .syn)
        return stop(derr, options.exit_usage, "scan: --banners needs the full handshake that only --scan-type syn starts", .{});

    const ports = if (netutil.getFlag(args, "--ports")) |p|
        try netutil.parsePorts(arena, p)
    else if (is_udp)
        try arena.dupe(u16, &default_udp_ports)
    else
        try arena.dupe(u16, &default_tcp_ports);

    var seed: u64 = undefined;
    if (netutil.getFlag(args, "--seed")) |s| {
        seed = try std.fmt.parseInt(u64, s, 10);
    } else {
        var seed_bytes: [8]u8 = undefined;
        try io.randomSecure(&seed_bytes);
        seed = std.mem.readInt(u64, &seed_bytes, .little);
    }

    const color = output.parseColorChoice(netutil.getFlag(args, "--color"));
    const stderr_tty = std.Io.File.stderr().isTty(io) catch false;
    const wide_enough = if (terminalCols(2)) |c| c >= min_dashboard_cols else true;

    const scan = Scan{
        .io = io,
        .gpa = gpa,
        .arena = arena,
        .args = args,
        .out = &ow,
        .derr = derr,
        .out_level = output.envLevel(io, std.Io.File.stdout(), env, color),
        .err_level = output.envLevel(io, std.Io.File.stderr(), env, color),
        .interactive = stderr_tty and wide_enough,
        .target = target,
        .backend = if (wants_connect) null else backend,
        .is_udp = is_udp,
        .json = netutil.hasFlag(args, "--json"),
        .banners = banners,
        .evasion = evasion,
        .rate = if (netutil.getFlag(args, "--rate")) |r| try std.fmt.parseInt(u64, r, 10) else default_rate,
        .src_port = if (netutil.getFlag(args, "--src-port")) |p| try std.fmt.parseInt(u16, p, 10) else default_src_port,
        .ports = ports,
        .seed = seed,
        .count = if (netutil.getFlag(args, "--count")) |c| try std.fmt.parseInt(u64, c, 10) else null,
    };

    if (v6) {
        const max_hosts = if (netutil.getFlag(args, "--max-hosts")) |m| try std.fmt.parseInt(u64, m, 10) else targets.default_max_hosts6;
        const too_large = "scan: IPv6 prefix '{s}' is too large to enumerate (over --max-hosts {d}); narrow the prefix or raise --max-hosts";
        const cidr = targets.parseCidr6(target) catch |e| {
            if (e == error.PrefixTooLarge) return stop(derr, options.exit_usage, too_large, .{ target, max_hosts });
            return stop(derr, options.exit_usage, "scan: '{s}' is not an IPv6 CIDR range; write <address>/<prefix length>, /128 for one host", .{target});
        };
        var eng = targets.Engine6.init(arena, cidr, ports, seed, max_hosts) catch |e| {
            if (e == error.PrefixTooLarge) return stop(derr, options.exit_usage, too_large, .{ target, max_hosts });
            return e;
        };
        defer eng.deinit();
        return scan.start(&eng);
    }

    const cidr = targets.parseCidr(target) catch
        return stop(derr, options.exit_usage, "scan: '{s}' is not an IPv4 CIDR range; write <address>/<prefix length>, /32 for one host", .{target});
    var eng = try targets.Engine.init(arena, &.{cidr}, ports, seed);
    defer eng.deinit();
    return scan.start(&eng);
}

test "drainQueue hands over every waiting result and says how many there were" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var qbuf: [queue_capacity]rx.Result = undefined;
    var queue = std.Io.Queue(rx.Result).init(&qbuf);
    const waiting: usize = 2 * drain_batch + 1;
    for (0..waiting) |port| try queue.putOne(io, rx.Result.v4(0x08080808, @intCast(port), .closed));

    var buf: [drain_batch]rx.Result = undefined;
    var stats: output.Stats = .{};
    var results = output.Results{ .gpa = std.testing.allocator, .stats = &stats, .proto = "tcp", .json = null };
    defer results.deinit();
    for ([_]usize{ waiting, 0 }) |moved| {
        try std.testing.expectEqual(moved, drainQueue(io, &queue, &buf, &results));
    }
    try std.testing.expectEqual(waiting, results.kept.items.len);
}
