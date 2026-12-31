// ©AngelaMos | 2026
// smoke.zig
//
// The smoke command, which shows whether this machine can send a raw frame
//
// run() puts one SYN together by hand and sends it through a plain packet socket,
// without the ring that a scan uses. The SYN goes from 127.0.0.1 to port 80 of
// 127.0.0.1, whatever interface is named. Nobody waits for an answer, so OK only
// means that the kernel has taken the frame. The help text in cli.zig repeats the
// default interface, and no test compares the two.
//
// Connects to:
//   main.zig - calls run()
//   netutil.zig - linkNamed() checks the interface
//   packet.zig - the headers and their checksums
//   rawsock.zig - need_cap_hint, if the capability is missing

const std = @import("std");
const linux = std.os.linux;
const netutil = @import("netutil");
const options = @import("options");
const packet = @import("packet");
const rawsock = @import("rawsock");

const stop = options.stop;

const default_iface = "lo";

fn build_syn(dst_port: u16) [54]u8 {
    var frame: [54]u8 = undefined;

    const eth = packet.EthHdr{
        .dst = @splat(0),
        .src = @splat(0),
        .ethertype = std.mem.nativeToBig(u16, 0x0800),
    };
    @memcpy(frame[0..14], std.mem.asBytes(&eth));

    var ip = packet.Ipv4Hdr{
        .version_ihl = 0x45,
        .tos = 0,
        .total_len = std.mem.nativeToBig(u16, 40),
        .id = 0,
        .flags_frag = std.mem.nativeToBig(u16, 0x4000),
        .ttl = 64,
        .protocol = 6,
        .checksum = 0,
        .src = std.mem.nativeToBig(u32, 0x7f000001),
        .dst = std.mem.nativeToBig(u32, 0x7f000001),
    };
    ip.checksum = std.mem.nativeToBig(u16, packet.checksum(std.mem.asBytes(&ip)));
    @memcpy(frame[14..34], std.mem.asBytes(&ip));

    var tcp = packet.TcpHdr{
        .src_port = std.mem.nativeToBig(u16, 54321),
        .dst_port = std.mem.nativeToBig(u16, dst_port),
        .seq = std.mem.nativeToBig(u32, 0xdead_beef),
        .ack = 0,
        .data_off_ns = 0x50,
        .flags = 0x02,
        .window = std.mem.nativeToBig(u16, 1024),
        .checksum = 0,
        .urgent = 0,
    };

    tcp.checksum = std.mem.nativeToBig(u16, packet.tcpChecksum(ip.src, ip.dst, std.mem.asBytes(&tcp)));
    @memcpy(frame[34..54], std.mem.asBytes(&tcp));

    return frame;
}

pub fn run(io: std.Io, args: []const []const u8) !u8 {
    var obuf: [256]u8 = undefined;
    var ow = std.Io.File.stdout().writerStreaming(io, &obuf);
    const out = &ow.interface;

    var ebuf: [256]u8 = undefined;
    var ew = std.Io.File.stderr().writerStreaming(io, &ebuf);
    const derr = &ew.interface;

    if (args.len > 1) return stop(derr, options.exit_usage, "smoke: only one interface can be named; see zingela --help", .{});
    const ifname = if (args.len == 1) args[0] else default_iface;
    const link = netutil.linkNamed(ifname) catch |e|
        return stop(derr, options.exit_failed, "smoke: {f}", .{netutil.LinkProblem{ .ifname = ifname, .err = e }});

    const rc_sock = linux.socket(
        linux.AF.PACKET,
        linux.SOCK.RAW,
        std.mem.nativeToBig(u16, @as(u16, linux.ETH.P.IP)),
    );
    switch (linux.errno(rc_sock)) {
        .SUCCESS => {},
        .PERM, .ACCES => return stop(derr, options.exit_failed, "smoke: {f}", .{rawsock.need_cap_hint}),
        else => |e| return stop(derr, options.exit_failed, "smoke: socket() failed: {t}", .{e}),
    }
    const fd: i32 = @intCast(rc_sock);
    defer _ = linux.close(fd);

    var sll = std.mem.zeroes(linux.sockaddr.ll);
    sll.family = linux.AF.PACKET;
    sll.protocol = std.mem.nativeToBig(u16, @as(u16, linux.ETH.P.IP));
    sll.ifindex = link.index;
    if (linux.errno(linux.bind(fd, @ptrCast(&sll), @sizeOf(linux.sockaddr.ll))) != .SUCCESS)
        return stop(derr, options.exit_failed, "smoke: bind() failed on {s}", .{ifname});

    const frame = build_syn(80);
    const rc_send = linux.sendto(fd, &frame, frame.len, 0, @ptrCast(&sll), @sizeOf(linux.sockaddr.ll));
    if (linux.errno(rc_send) != .SUCCESS)
        return stop(derr, options.exit_failed, "smoke: sendto() failed on {s}", .{ifname});

    try out.print("smoke: OK. Sent {d} bytes (one SYN -> 127.0.0.1:80) on {s} via AF_PACKET.\n", .{ rc_send, ifname });
    try out.flush();
    return 0;
}

test "built SYN frame is 54 bytes and IP checksum self-verifies" {
    const frame = build_syn(80);
    try std.testing.expectEqual(@as(usize, 54), frame.len);
    try std.testing.expectEqual(@as(u16, 0), packet.checksum(frame[14..34]));
}
