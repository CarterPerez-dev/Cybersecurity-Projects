// ©AngelaMos | 2026
// route.zig
//
// Asks the kernel how it would route a packet to an address
//
// lookup() sends RTM_GETROUTE over netlink, so the answer is the one that an
// ordinary connection would get, policy routing included. A Route names the
// interface, the gateway and the source address, and says whether the address
// belongs to this machine or is a broadcast address.
//
// Key exports:
//   lookup - the Route to an address, through a given interface if one is named
//
// Connects to:
//   nexthop.zig - looks up the target and then its next hop
//   stealth.zig - takes a source address that is not local for a forged one
//   connect.zig - leaves broadcast addresses out
//   netlink.zig - writes the request and reads the reply

const std = @import("std");
const linux = std.os.linux;
const packet = @import("packet");
const netlink = @import("netlink");

const Addr = packet.Addr;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
const RTA_VIA: u16 = 18;
const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
const via_family_len: usize = 2;

const RouteMsg = extern struct {
    family: u8 = 0,
    dst_len: u8 = 0,
    src_len: u8 = 0,
    tos: u8 = 0,
    table: u8 = 0,
    protocol: u8 = 0,
    scope: u8 = 0,
    kind: u8 = 0,
    flags: u32 = 0,
};

pub const Error = error{ NoRoute, RouteLookupFailed };

pub const Route = struct {
    ifindex: i32 = 0,
    gateway: ?Addr = null,
    src: ?Addr = null,
    local: bool = false,
    broadcast: bool = false,
};

pub fn lookup(dst: Addr, via_ifindex: ?i32) Error!Route {
    const sock = netlink.Socket.open(linux.NETLINK.ROUTE) catch return error.RouteLookupFailed;
    defer sock.close();

    var addr_buf: [16]u8 = undefined;
    const addr = dst.toBytes(&addr_buf);
    var request = netlink.Request{};
    request.begin(.RTM_GETROUTE, 0, std.mem.asBytes(&RouteMsg{
        .family = if (dst == .v4) linux.AF.INET else linux.AF.INET6,
        .dst_len = @intCast(addr.len * 8),
    }));
    request.attr(RTA_DST, addr);
    if (via_ifindex) |index| request.attr(RTA_OIF, std.mem.asBytes(&index));

    sock.send(&request) catch return error.RouteLookupFailed;
    var buf: [4096]u8 = undefined;
    return parse(sock.receive(&buf) catch return error.RouteLookupFailed);
}

fn parse(reply: netlink.Message) Error!Route {
    if (reply.kind != .RTM_NEWROUTE or reply.body.len < @sizeOf(RouteMsg)) return error.NoRoute;
    const header = std.mem.bytesToValue(RouteMsg, reply.body[0..@sizeOf(RouteMsg)]);
    var route = Route{ .local = header.kind == RTN_LOCAL, .broadcast = header.kind == RTN_BROADCAST };
    var attributes = netlink.Attributes{ .rest = reply.body[@sizeOf(RouteMsg)..] };
    while (attributes.next()) |attribute| switch (attribute.kind) {
        RTA_OIF => if (attribute.value.len == 4) {
            route.ifindex = std.mem.readInt(i32, attribute.value[0..4], .native);
        },
        RTA_GATEWAY => route.gateway = Addr.fromBytes(attribute.value),
        RTA_VIA => if (attribute.value.len > via_family_len) {
            route.gateway = Addr.fromBytes(attribute.value[via_family_len..]);
        },
        RTA_PREFSRC => route.src = Addr.fromBytes(attribute.value),
        else => {},
    };
    return if (route.ifindex > 0) route else error.NoRoute;
}

const test_gateway = Addr{ .v4 = 0x090909fe };
const test_src = Addr{ .v4 = 0x09090901 };

fn testReply(request: *netlink.Request, header: RouteMsg) void {
    var buf: [16]u8 = undefined;
    const ifindex: i32 = 3;
    request.begin(.RTM_NEWROUTE, 0, std.mem.asBytes(&header));
    request.attr(RTA_OIF, std.mem.asBytes(&ifindex));
    request.attr(RTA_PREFSRC, test_src.toBytes(&buf));
}

test "a reply through a gateway names the interface, the gateway and the source" {
    var request = netlink.Request{};
    var buf: [16]u8 = undefined;
    testReply(&request, .{ .kind = 1 });
    request.attr(RTA_GATEWAY, test_gateway.toBytes(&buf));
    const route = try parse(netlink.parse(request.bytes()).?);
    try std.testing.expectEqual(@as(i32, 3), route.ifindex);
    try std.testing.expect(route.gateway.?.eql(test_gateway));
    try std.testing.expect(route.src.?.eql(test_src));
    try std.testing.expect(!route.local);
}

test "an IPv4 route may go through an IPv6 gateway" {
    var request = netlink.Request{};
    const gateway: [16]u8 = [_]u8{ 0xfe, 0x80 } ++ @as([13]u8, @splat(0)) ++ [_]u8{1};
    testReply(&request, .{ .kind = 1 });
    request.attr(RTA_VIA, &(std.mem.toBytes(@as(u16, linux.AF.INET6)) ++ gateway));
    const route = try parse(netlink.parse(request.bytes()).?);
    try std.testing.expect(route.gateway.?.eql(.{ .v6 = gateway }));
}

test "a route to this machine is local and a refusal is no route" {
    var local = netlink.Request{};
    testReply(&local, .{ .kind = RTN_LOCAL });
    try std.testing.expect((try parse(netlink.parse(local.bytes()).?)).local);

    const unreachable_code: i32 = -@as(i32, @backingInt(linux.E.NETUNREACH));
    var refused = netlink.Request{};
    refused.begin(.ERROR, 0, std.mem.asBytes(&unreachable_code));
    try std.testing.expectError(error.NoRoute, parse(netlink.parse(refused.bytes()).?));
}

test "the kernel routes a loopback address to this machine" {
    const route = try lookup(.{ .v4 = 0x7f000001 }, null);
    try std.testing.expect(route.local and !route.broadcast);
    try std.testing.expect(route.src.?.eql(.{ .v4 = 0x7f000001 }));
}

test "the kernel knows a broadcast address from an address of this machine" {
    const route = try lookup(.{ .v4 = 0x7fffffff }, null);
    try std.testing.expect(route.broadcast and !route.local);
}
