// ©AngelaMos | 2026
// arp.zig
//
// Finds the MAC address of an IPv4 host on the local link
//
// resolve() broadcasts an ARP request and waits for the reply of the address it
// asked for. A raw frame has to name the MAC address of its next hop. The reply
// also shows that frames get out of this machine, since it can only come from the
// other end of the link.
//
// Connects to:
//   nexthop.zig - calls resolve() for an IPv4 next hop
//   rawsock.zig - Socket.ask() sends the request and waits for the reply
//   packet.zig - EthHdr and ArpHdr

const std = @import("std");
const packet = @import("packet");
const rawsock = @import("rawsock");

const ethertype_arp: u16 = 0x0806;
const ethertype_ipv4: u16 = 0x0800;
const hardware_ethernet: u16 = 1;
const op_request: u16 = 1;
const op_reply: u16 = 2;
const broadcast: [6]u8 = @splat(0xff);

const eth_len: usize = 14;
const frame_len: usize = eth_len + @sizeOf(packet.ArpHdr);

pub const ResolveError = rawsock.OpenError || error{NoNeighbor};

fn buildRequest(our_mac: [6]u8, our_ip: u32, target: u32) [frame_len]u8 {
    const eth = packet.EthHdr{
        .dst = broadcast,
        .src = our_mac,
        .ethertype = std.mem.nativeToBig(u16, ethertype_arp),
    };
    const arp = packet.ArpHdr{
        .hardware_type = std.mem.nativeToBig(u16, hardware_ethernet),
        .protocol_type = std.mem.nativeToBig(u16, ethertype_ipv4),
        .hardware_len = 6,
        .protocol_len = 4,
        .operation = std.mem.nativeToBig(u16, op_request),
        .sender_mac = our_mac,
        .sender_ip = std.mem.toBytes(std.mem.nativeToBig(u32, our_ip)),
        .target_mac = @splat(0),
        .target_ip = std.mem.toBytes(std.mem.nativeToBig(u32, target)),
    };
    return std.mem.toBytes(eth) ++ std.mem.toBytes(arp);
}

const Answer = struct {
    target: u32,

    pub fn match(self: Answer, frame: []const u8) ?[6]u8 {
        if (frame.len < frame_len) return null;
        const eth = std.mem.bytesToValue(packet.EthHdr, frame[0..eth_len]);
        const arp = std.mem.bytesToValue(packet.ArpHdr, frame[eth_len..frame_len]);
        if (std.mem.bigToNative(u16, eth.ethertype) != ethertype_arp) return null;
        if (std.mem.bigToNative(u16, arp.operation) != op_reply) return null;
        if (std.mem.readInt(u32, &arp.sender_ip, .big) != self.target) return null;
        return arp.sender_mac;
    }
};

pub fn resolve(ifname: []const u8, our_ip: u32, our_mac: [6]u8, target: u32) ResolveError![6]u8 {
    var sock = try rawsock.Socket.open(ifname, ethertype_arp);
    defer sock.close();
    const request = buildRequest(our_mac, our_ip, target);
    return sock.ask(&request, Answer{ .target = target }) orelse error.NoNeighbor;
}

const test_mac = [6]u8{ 0x02, 0, 0, 0, 0, 0x01 };
const test_peer = [6]u8{ 0x02, 0, 0, 0, 0, 0x09 };
const test_ip: u32 = 0x09090901;
const test_gateway: u32 = 0x090909fe;

test "buildRequest broadcasts a who-has with our addresses at the wire offsets" {
    const frame = buildRequest(test_mac, test_ip, test_gateway);
    try std.testing.expectEqual(@as(usize, 42), frame.len);
    try std.testing.expectEqualSlices(u8, &broadcast, frame[0..6]);
    try std.testing.expectEqualSlices(u8, &test_mac, frame[6..12]);
    try std.testing.expectEqualSlices(u8, &.{ 0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1 }, frame[12..22]);
    try std.testing.expectEqualSlices(u8, &test_mac, frame[22..28]);
    try std.testing.expectEqual(test_ip, std.mem.readInt(u32, frame[28..32], .big));
    try std.testing.expectEqual(test_gateway, std.mem.readInt(u32, frame[38..42], .big));
}

test "only a reply from the address that was asked for is an answer" {
    var frame = buildRequest(test_peer, test_gateway, test_ip);
    const answer = Answer{ .target = test_gateway };
    try std.testing.expect(answer.match(&frame) == null);

    std.mem.writeInt(u16, frame[20..22], op_reply, .big);
    try std.testing.expectEqual(test_peer, answer.match(&frame).?);
    try std.testing.expect((Answer{ .target = test_ip }).match(&frame) == null);
    try std.testing.expect(answer.match(frame[0 .. frame_len - 1]) == null);
}
