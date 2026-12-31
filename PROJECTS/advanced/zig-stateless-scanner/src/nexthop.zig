// ©AngelaMos | 2026
// nexthop.zig
//
// Finds the way out: interface, source address and MAC address of the next hop
//
// A raw frame has to carry what the kernel decides for an ordinary connection.
// Search.run() asks the kernel for the route to the first address of the scan, and
// the next hop for its MAC address. Every frame goes to that one MAC address, so a
// range on the local link is refused, where each host has its own. Values from the
// command line (Pins) take the place of those that would be looked up.
//
// Key exports:
//   Search - run() returns a Path, explain() says in a sentence why there is none
//
// Connects to:
//   scancmd.zig, txcmd.zig - run a Search before the first probe
//   route.zig, arp.zig, ndp.zig - the route, and the MAC address of the next hop
//   netutil.zig - checks the interface and parses the values

const std = @import("std");
const linux = std.os.linux;
const packet = @import("packet");
const netutil = @import("netutil");
const output = @import("output");
const rawsock = @import("rawsock");
const route = @import("route");
const arp = @import("arp");
const ndp = @import("ndp");

const Addr = packet.Addr;

pub const Error = netutil.LinkError || route.Error || arp.ResolveError || error{
    LocalTarget,
    NoGateway,
    NoSourceAddress,
};

pub const Pins = struct {
    iface: ?[]const u8 = null,
    src: ?Addr = null,
    hop: ?Addr = null,
    hop_mac: ?[6]u8 = null,

    pub fn fromArgs(args: []const []const u8) !Pins {
        var pins = Pins{ .iface = netutil.getFlag(args, "--iface") };
        if (netutil.getFlag(args, "--src-ip")) |text| pins.src = .{ .v4 = try netutil.parseIpv4(text) };
        if (netutil.getFlag(args, "--src-ip6")) |text| pins.src = .{ .v6 = try netutil.parseIpv6(text) };
        if (netutil.getFlag(args, "--gw-ip6")) |text| pins.hop = .{ .v6 = try netutil.parseIpv6(text) };
        if (netutil.getFlag(args, "--gw-mac")) |text| pins.hop_mac = try netutil.parseMac(text);
        return pins;
    }
};

pub const Path = struct {
    link: netutil.Link,
    src: Addr,
    hop_mac: [6]u8,
};

pub const Search = struct {
    first: Addr,
    hosts: u64,
    pins: Pins,
    ifname_buf: [linux.IFNAMESIZE]u8 = undefined,
    ifname: []const u8 = "",
    hop: ?Addr = null,

    pub fn run(self: *Search) Error!Path {
        const pinned: ?netutil.Link = if (self.pins.iface) |name| try self.open(name) else null;
        const hop_is_pinned = self.pins.hop_mac != null or self.pins.hop != null;
        const route_is_optional = if (pinned) |link| link.loopback or hop_is_pinned else false;
        const found: route.Route = route.lookup(self.first, if (pinned) |link| link.index else null) catch |e|
            if (route_is_optional) .{} else return e;
        if (found.local and !route_is_optional) return error.LocalTarget;

        const link = pinned orelse try self.open(try netutil.ifaceName(found.ifindex, &self.ifname_buf));
        const src = self.pins.src orelse found.src orelse try self.ownAddress();
        const hop_mac = self.pins.hop_mac orelse
            if (link.loopback) link.mac else try self.neighbor(link, self.pins.hop orelse found.gateway);
        return .{ .link = link, .src = src, .hop_mac = hop_mac };
    }

    fn open(self: *Search, ifname: []const u8) Error!netutil.Link {
        self.ifname = ifname;
        return netutil.linkNamed(ifname);
    }

    fn ownAddress(self: *const Search) Error!Addr {
        return switch (self.first) {
            .v4 => .{ .v4 = netutil.resolveSrcIp(self.ifname) catch return error.NoSourceAddress },
            .v6 => .{ .v6 = netutil.resolveSrcIp6(self.ifname) catch return error.NoSourceAddress },
        };
    }

    fn neighbor(self: *Search, link: netutil.Link, gateway: ?Addr) Error![6]u8 {
        const hop = gateway orelse if (self.hosts == 1) self.first else return error.NoGateway;
        self.hop = hop;
        const near = try route.lookup(hop, link.index);
        const asker = near.src orelse self.pins.src orelse return error.NoSourceAddress;
        if (std.meta.activeTag(asker) != std.meta.activeTag(hop)) return error.NoSourceAddress;
        return switch (hop) {
            .v4 => |ip| arp.resolve(link.name(), asker.v4, link.mac, ip),
            .v6 => |ip| ndp.resolve(link.name(), asker.v6, link.mac, ip),
        };
    }

    pub fn explain(self: *const Search, reason: Error, out: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (reason) {
            error.NoSuchInterface, error.InterfaceDown, error.NotEthernet => |e| try out.print("{f}", .{
                netutil.LinkProblem{ .ifname = self.ifname, .err = e },
            }),
            error.NoRoute => {
                try out.writeAll("this machine has no route to ");
                try output.writeAddr(out, self.first);
            },
            error.RouteLookupFailed => {
                try out.writeAll("the kernel did not answer a route lookup for ");
                try output.writeAddr(out, self.first);
            },
            error.LocalTarget => {
                try output.writeAddr(out, self.first);
                try out.writeAll(" is an address of this machine, which raw frames cannot reach; use zingela scan --connect");
            },
            error.NoGateway => try out.print(
                "the kernel knows no gateway to this range on {s}. Every host would need its own MAC address, and a raw scan\n" ++
                    "  can only use one; use zingela scan --connect, or give --gw-mac the MAC of a router that forwards to the range",
                .{self.ifname},
            ),
            error.NoSourceAddress => try out.print("{s} has no address to send from; pass --src-ip or --src-ip6", .{self.ifname}),
            error.NoNeighbor => {
                const hop = self.hop orelse self.first;
                try output.writeAddr(out, hop);
                try out.print(" does not answer {s} on {s}, so raw frames would go nowhere", .{
                    if (hop == .v4) "ARP" else "neighbor discovery", self.ifname,
                });
            },
            error.NeedCapNetRaw => try out.print("{f}", .{rawsock.need_cap_hint}),
            error.SocketFailed, error.IfIndexFailed, error.BindFailed => |e| try out.print("cannot open a packet socket on {s} ({t})", .{ self.ifname, e }),
        }
        try out.writeByte('\n');
    }
};

const test_target = Addr{ .v4 = 0x0b010108 };

test "a pinned loopback interface needs neither a route nor a neighbor" {
    var search = Search{ .first = test_target, .hosts = 256, .pins = .{ .iface = "lo" } };
    const path = try search.run();
    try std.testing.expectEqualStrings("lo", path.link.name());
    try std.testing.expectEqual(@as([6]u8, @splat(0)), path.hop_mac);
}

test "an address of this machine is refused before anything is sent" {
    var search = Search{ .first = .{ .v4 = 0x7f000001 }, .hosts = 1, .pins = .{} };
    try std.testing.expectError(error.LocalTarget, search.run());
}

test "pinned values win over what the kernel would choose" {
    const pins = Pins{ .iface = "lo", .src = .{ .v4 = 0x09090909 }, .hop_mac = .{ 2, 0, 0, 0, 0, 7 } };
    var search = Search{ .first = test_target, .hosts = 1, .pins = pins };
    const path = try search.run();
    try std.testing.expect(path.src.eql(pins.src.?));
    try std.testing.expectEqual(pins.hop_mac.?, path.hop_mac);
}

test "every reason to stop names what the user can act on" {
    var search = Search{ .first = test_target, .hosts = 1, .pins = .{ .iface = "zingela-none" } };
    const missing = if (search.run()) |_| return error.FoundIt else |e| e;
    search.hop = .{ .v4 = 0x090909fe };
    inline for (.{
        .{ missing, "no interface named zingela-none" },
        .{ error.InterfaceDown, "zingela-none is down" },
        .{ error.NotEthernet, "not Ethernet" },
        .{ error.NoRoute, "no route to 11.1.1.8" },
        .{ error.LocalTarget, "11.1.1.8 is an address of this machine" },
        .{ error.NoGateway, "no gateway to this range on zingela-none" },
        .{ error.NoNeighbor, "9.9.9.254 does not answer ARP on zingela-none" },
        .{ error.NeedCapNetRaw, "CAP_NET_RAW" },
    }) |case| {
        var buf: [512]u8 = undefined;
        var out = std.Io.Writer.fixed(&buf);
        try search.explain(case[0], &out);
        try std.testing.expect(std.mem.indexOf(u8, out.buffered(), case[1]) != null);
    }
}
