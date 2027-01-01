// ©AngelaMos | 2026
// ndp.zig
//
// Finds the MAC address of an IPv6 host on the local link
//
// Does for IPv6 what arp.zig does for IPv4. resolve() sends a neighbor solicitation
// to the multicast group of the target and takes the MAC address from the Ethernet
// header of the advertisement that comes back. An advertisement with a hop limit
// below 255 is ignored, because it may have come through a router.
//
// Key exports:
//   resolve - the MAC address, or NoNeighbor if nobody answers
//   buildSolicit, matchNa - the question and the answer, without a socket
//
// Connects to:
//   nexthop.zig - calls resolve() for an IPv6 next hop
//   rawsock.zig - Socket.ask() sends the solicitation and waits for the answer
//   packet.zig - the headers and pseudoChecksum6()

const std = @import("std");
const packet = @import("packet");
const rawsock = @import("rawsock");

const ethertype_ipv6: u16 = 0x86dd;
const ip6_version_tc_flow: u32 = 0x60000000;
const ip6_next_icmpv6: u8 = 58;
const ndp_hop_limit: u8 = 255;

const icmp6_ns: u8 = 135;
const icmp6_na: u8 = 136;
const opt_src_lladdr: u8 = 1;

const eth_len: usize = 14;
const ip6_len: usize = 40;
const ns_len: usize = 24;
const opt_len: usize = 8;
pub const solicit_frame_len: usize = eth_len + ip6_len + ns_len + opt_len;

const icmp6_off: usize = eth_len + ip6_len;
const na_target_off: usize = icmp6_off + 8;

fn solicitedNodeMulticast(target: [16]u8) [16]u8 {
    return [16]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, target[13], target[14], target[15] };
}

fn multicastMac(target: [16]u8) [6]u8 {
    return [6]u8{ 0x33, 0x33, 0xff, target[13], target[14], target[15] };
}

pub fn buildSolicit(our_ip6: [16]u8, our_mac: [6]u8, target: [16]u8) [solicit_frame_len]u8 {
    var frame: [solicit_frame_len]u8 = @splat(0);
    const mcast = solicitedNodeMulticast(target);

    const eth = packet.EthHdr{
        .dst = multicastMac(target),
        .src = our_mac,
        .ethertype = std.mem.nativeToBig(u16, ethertype_ipv6),
    };
    @memcpy(frame[0..eth_len], std.mem.asBytes(&eth));

    const ip6 = packet.Ipv6Hdr{
        .version_tc_flow = std.mem.nativeToBig(u32, ip6_version_tc_flow),
        .payload_len = std.mem.nativeToBig(u16, ns_len + opt_len),
        .next_header = ip6_next_icmpv6,
        .hop_limit = ndp_hop_limit,
        .src = our_ip6,
        .dst = mcast,
    };
    @memcpy(frame[eth_len .. eth_len + ip6_len], std.mem.asBytes(&ip6));

    frame[icmp6_off] = icmp6_ns;
    frame[icmp6_off + 1] = 0;
    @memcpy(frame[icmp6_off + 8 .. icmp6_off + 24], &target);
    frame[icmp6_off + 24] = opt_src_lladdr;
    frame[icmp6_off + 25] = 1;
    @memcpy(frame[icmp6_off + 26 .. icmp6_off + 32], &our_mac);

    const ck = packet.pseudoChecksum6(our_ip6, mcast, ip6_next_icmpv6, frame[icmp6_off..]);
    std.mem.writeInt(u16, frame[icmp6_off + 2 ..][0..2], ck, .big);
    return frame;
}

pub fn matchNa(frame: []const u8, target: [16]u8) ?[6]u8 {
    if (frame.len < eth_len + ip6_len + 24) return null;
    if (std.mem.readInt(u16, frame[12..14], .big) != ethertype_ipv6) return null;
    if (frame[eth_len + 6] != ip6_next_icmpv6) return null;
    if (frame[eth_len + 7] != ndp_hop_limit) return null;
    if (frame[icmp6_off] != icmp6_na) return null;
    if (frame[icmp6_off + 1] != 0) return null;
    if (target[0] == 0xff) return null;
    if (!std.mem.eql(u8, frame[na_target_off .. na_target_off + 16], &target)) return null;
    return frame[6..12].*;
}

pub const ResolveError = rawsock.OpenError || error{NoNeighbor};

const Answer = struct {
    target: [16]u8,

    pub fn match(self: Answer, frame: []const u8) ?[6]u8 {
        return matchNa(frame, self.target);
    }
};

pub fn resolve(ifname: []const u8, our_ip6: [16]u8, our_mac: [6]u8, target: [16]u8) ResolveError![6]u8 {
    var sock = try rawsock.Socket.open(ifname, ethertype_ipv6);
    defer sock.close();
    const solicit = buildSolicit(our_ip6, our_mac, target);
    return sock.ask(&solicit, Answer{ .target = target }) orelse error.NoNeighbor;
}

// ---- tests ----

const k_our_ip6 = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 };
const k_our_mac = [6]u8{ 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
const k_target = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33 };

test "solicited-node multicast + MAC derive from the target's low 24 bits" {
    try std.testing.expectEqual([16]u8{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0x11, 0x22, 0x33 }, solicitedNodeMulticast(k_target));
    try std.testing.expectEqual([6]u8{ 0x33, 0x33, 0xff, 0x11, 0x22, 0x33 }, multicastMac(k_target));
}

test "buildSolicit produces a hop-limit-255 NS with a self-verifying ICMPv6 checksum" {
    const f = buildSolicit(k_our_ip6, k_our_mac, k_target);
    try std.testing.expectEqual(@as(usize, 86), f.len);
    try std.testing.expectEqual(@as(u16, ethertype_ipv6), std.mem.readInt(u16, f[12..14], .big));
    try std.testing.expectEqualSlices(u8, &multicastMac(k_target), f[0..6]);
    try std.testing.expectEqual(ndp_hop_limit, f[eth_len + 7]);
    try std.testing.expectEqual(icmp6_ns, f[icmp6_off]);
    try std.testing.expectEqualSlices(u8, &k_target, f[icmp6_off + 8 .. icmp6_off + 24]);
    try std.testing.expectEqualSlices(u8, &k_our_mac, f[icmp6_off + 26 .. icmp6_off + 32]);
    const mcast = solicitedNodeMulticast(k_target);
    try std.testing.expectEqual(@as(u16, 0), packet.pseudoChecksum6(k_our_ip6, mcast, ip6_next_icmpv6, f[icmp6_off..]));
}

test "matchNa returns the neighbor MAC for a matching advertisement and rejects mismatches" {
    const neighbor_mac = [6]u8{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    var na: [78]u8 = @splat(0);
    @memcpy(na[6..12], &neighbor_mac);
    std.mem.writeInt(u16, na[12..14], ethertype_ipv6, .big);
    na[eth_len + 6] = ip6_next_icmpv6;
    na[eth_len + 7] = ndp_hop_limit;
    na[icmp6_off] = icmp6_na;
    @memcpy(na[na_target_off .. na_target_off + 16], &k_target);
    try std.testing.expectEqual(neighbor_mac, matchNa(&na, k_target).?);

    var low_hop = na;
    low_hop[eth_len + 7] = 64;
    try std.testing.expect(matchNa(&low_hop, k_target) == null);

    var wrong = k_target;
    wrong[15] = 0x99;
    try std.testing.expect(matchNa(&na, wrong) == null);

    na[icmp6_off] = icmp6_ns;
    try std.testing.expect(matchNa(&na, k_target) == null);
}
