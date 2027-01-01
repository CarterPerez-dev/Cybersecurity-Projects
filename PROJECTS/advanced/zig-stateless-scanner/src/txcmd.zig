// ©AngelaMos | 2026
// txcmd.zig
//
// The tx command, which sends probes and does not listen for answers
//
// run() checks the options, finds the next hop, builds the TCP probe and sends it to
// every IPv4 target of a range, or to --count of them. If some of the frames never
// left, it says why and returns exit status 1. The defaults for rate, ports and
// source port are written a second time in the help text in cli.zig, and no test
// compares them.
//
// Connects to:
//   main.zig - calls run()
//   options.zig, stealth.zig - check the command line
//   nexthop.zig, packet_io.zig - find the way out and open it
//   template.zig, tx.zig - build the probe and send it
//   nftables.zig - RstGuard, for --suppress-rst

const std = @import("std");
const targets = @import("targets");
const template = @import("template");
const ratelimit = @import("ratelimit");
const packet_io = @import("packet_io");
const cookie = @import("cookie");
const tx = @import("tx");
const netutil = @import("netutil");
const nexthop = @import("nexthop");
const nftables = @import("nftables");
const options = @import("options");
const stealth = @import("stealth");

const getFlag = netutil.getFlag;
const parsePorts = netutil.parsePorts;
const RealClock = netutil.RealClock;
const stop = options.stop;

const default_rate: u64 = 10_000;
const default_src_port: u16 = 40_000;
const default_ports = [_]u16{80};

pub fn run(io: std.Io, allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    var obuf: [512]u8 = undefined;
    var ow = std.Io.File.stdout().writerStreaming(io, &obuf);
    const out = &ow.interface;

    var ebuf: [512]u8 = undefined;
    var ew = std.Io.File.stderr().writerStreaming(io, &ebuf);
    const derr = &ew.interface;

    if (options.check(args, .tx)) |problem| return stop(derr, options.exit_usage, "tx: {f}; see zingela --help", .{problem});
    const target_text = getFlag(args, "--target") orelse
        return stop(derr, options.exit_usage, "tx: --target <address>/<prefix length> is required", .{});
    const cidr = targets.parseCidr(target_text) catch
        return stop(derr, options.exit_usage, "tx: '{s}' is not an IPv4 CIDR range; write <address>/<prefix length>, /32 for one host", .{target_text});
    const backend_choice = packet_io.parseChoice(getFlag(args, "--backend")) orelse
        return stop(derr, options.exit_usage, "tx: --backend must be one of auto, xdp, afpacket", .{});
    var scfg = stealth.parse(allocator, io, args) catch |e| {
        if (e == error.OutOfMemory) return e;
        return stop(derr, options.exit_usage, "tx: {s}", .{stealth.explain(e)});
    };
    defer scfg.deinit(allocator);

    const rate = if (getFlag(args, "--rate")) |r| try std.fmt.parseInt(u64, r, 10) else default_rate;
    const src_port = if (getFlag(args, "--src-port")) |p| try std.fmt.parseInt(u16, p, 10) else default_src_port;
    const ports = if (getFlag(args, "--ports")) |p| try parsePorts(allocator, p) else try allocator.dupe(u16, &default_ports);

    var seed: u64 = undefined;
    if (getFlag(args, "--seed")) |s| {
        seed = try std.fmt.parseInt(u64, s, 10);
    } else {
        var seed_bytes: [8]u8 = undefined;
        try io.randomSecure(&seed_bytes);
        seed = std.mem.readInt(u64, &seed_bytes, .little);
    }

    var eng = try targets.Engine.init(allocator, &.{cidr}, ports, seed);
    defer eng.deinit();
    if (eng.total == 0) return stop(derr, options.exit_failed, "tx: " ++ targets.nothing_to_scan, .{target_text});
    try options.warnIfFast(rate, derr);
    const count = if (getFlag(args, "--count")) |c| try std.fmt.parseInt(u64, c, 10) else eng.total;

    var search = nexthop.Search{ .first = eng.first(), .hosts = eng.hosts, .pins = try .fromArgs(args) };
    const path = search.run() catch |e| {
        try derr.writeAll("tx: ");
        try search.explain(e, derr);
        try derr.flush();
        return options.exit_failed;
    };

    const ck = try cookie.Cookie.random(io);
    const rot_span: u16 = if (scfg.rotate) @intCast(@min(@as(u32, scfg.rotate_span), 65536 - @as(u32, src_port))) else 0;
    const tmpl = template.SynTemplate.init(.{
        .src_mac = path.link.mac,
        .dst_mac = path.hop_mac,
        .src_ip = path.src.v4,
        .src_port = src_port,
        .cookie = ck,
        .profile = scfg.profile,
        .scan = scfg.scan,
        .rotate = scfg.rotate,
        .rotate_base = src_port,
        .rotate_span = rot_span,
        .decoys = scfg.decoys,
    });
    var bucket = ratelimit.TokenBucket.init(rate, rate);
    if (scfg.jitter) bucket = bucket.withJitter(seed);

    const ifname = path.link.name();
    var backend = packet_io.select(allocator, ifname, backend_choice, .{}, .{}, out) catch |e| {
        try out.flush();
        return stop(derr, options.exit_failed, "tx: cannot send on {s}: {f}", .{ ifname, packet_io.Reason{ .err = e } });
    };
    defer backend.close();
    try out.print("tx: using {s}\n", .{packet_io.kindLabel(backend.kind())});

    if (scfg.profile != .none or scfg.scan != .syn or scfg.jitter or scfg.rotate or scfg.decoys.len > 0) {
        try out.print("tx: stealth template={s} scan={s} jitter={s} rotate={s} decoys={d}\n", .{
            @tagName(scfg.profile),
            @tagName(scfg.scan),
            if (scfg.jitter) "on" else "off",
            if (scfg.rotate) "on" else "off",
            scfg.decoys.len,
        });
    }

    var guard: ?nftables.RstGuard = null;
    if (scfg.suppress_rst) {
        const last_port = if (scfg.rotate) src_port +| (rot_span -| 1) else src_port;
        guard = nftables.RstGuard.install(path.src.v4, src_port, last_port) catch |e| blk: {
            try out.print("tx: RST-suppression unavailable, {s}; continuing without it\n", .{nftables.explain(e)});
            break :blk null;
        };
    }
    defer if (guard) |g| g.remove();

    var clock = RealClock{};
    const t0 = clock.now();
    const sent = tx.run(&eng, &tmpl, &bucket, &backend, &clock, count, tx.default_stall_ns);
    const elapsed_ns = clock.now() - t0;

    const elapsed_s = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;
    const pps = if (elapsed_s > 0) @as(f64, @floatFromInt(sent)) / elapsed_s else 0;
    try out.print("tx: sent {d} {s} frames on {s} in {d:.3}s ({d:.0} pps)\n", .{ sent, scfg.scan.label(), ifname, elapsed_s, pps });
    try out.flush();

    const expected = @min(count, eng.total) *| tmpl.variantCount();
    if (sent < expected) return stop(derr, options.exit_failed, "tx: incomplete: {d} of {d} frames never left {s} because {s}", .{
        expected - sent, expected, ifname, backend.whyIncomplete(),
    });
    return 0;
}
