// ©AngelaMos | 2026
// netutil.zig
//
// Command line values, network interfaces and the clock
//
// Helpers that many other files use. getFlag() takes --name value and --name=value
// alike. linkNamed() accepts an interface only if it is up and is Ethernet or
// loopback, because a raw frame starts with an Ethernet header.
//
// Key exports:
//   getFlag, hasFlag - find an option among the arguments
//   parseIpv4, parseIpv6, parseMac, parsePorts - turn text into values
//   linkNamed, Link, LinkProblem - an interface, or why it cannot be used
//   RealClock - monotonic time and sleep
//
// Connects to:
//   options.zig - checks values with the parse functions
//   nexthop.zig - interface and source address of a scan

const std = @import("std");
const linux = std.os.linux;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;

pub fn getFlag(args: []const []const u8, name: []const u8) ?[]const u8 {
    for (args, 1..) |arg, next| {
        if (!std.mem.startsWith(u8, arg, name)) continue;
        if (arg.len > name.len) {
            if (arg[name.len] == '=') return arg[name.len + 1 ..];
            continue;
        }
        if (next == args.len or std.mem.startsWith(u8, args[next], "--")) return null;
        return args[next];
    }
    return null;
}

pub fn hasFlag(args: []const []const u8, name: []const u8) bool {
    for (args) |a| {
        if (std.mem.eql(u8, a, name)) return true;
    }
    return false;
}

pub fn parseIpv4(text: []const u8) !u32 {
    var addr: u32 = 0;
    var octets: usize = 0;
    var it = std.mem.splitScalar(u8, text, '.');
    while (it.next()) |part| {
        if (octets == 4) return error.InvalidIpv4;
        const octet = std.fmt.parseInt(u8, part, 10) catch return error.InvalidIpv4;
        addr = (addr << 8) | octet;
        octets += 1;
    }
    if (octets != 4) return error.InvalidIpv4;
    return addr;
}

fn parseV6Groups(text: []const u8, out: *[8]u16) !usize {
    if (text.len == 0) return 0;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, ':');
    while (it.next()) |part| {
        if (n >= 8) return error.InvalidIpv6;
        if (part.len == 0 or part.len > 4) return error.InvalidIpv6;
        for (part) |c| if (!std.ascii.isHex(c)) return error.InvalidIpv6;
        out[n] = std.fmt.parseInt(u16, part, 16) catch return error.InvalidIpv6;
        n += 1;
    }
    return n;
}

pub fn parseIpv6(text: []const u8) ![16]u8 {
    if (text.len == 0 or text.len > 45) return error.InvalidIpv6;
    var out: [16]u8 = @splat(0);

    if (std.mem.indexOf(u8, text, "::")) |pos| {
        if (std.mem.indexOf(u8, text[pos + 2 ..], "::") != null) return error.InvalidIpv6;
        var left: [8]u16 = undefined;
        var right: [8]u16 = undefined;
        const ln = try parseV6Groups(text[0..pos], &left);
        const rn = try parseV6Groups(text[pos + 2 ..], &right);
        if (ln + rn > 7) return error.InvalidIpv6;
        for (0..ln) |i| std.mem.writeInt(u16, out[i * 2 ..][0..2], left[i], .big);
        for (0..rn) |i| std.mem.writeInt(u16, out[(8 - rn + i) * 2 ..][0..2], right[i], .big);
        return out;
    }

    var groups: [8]u16 = undefined;
    const n = try parseV6Groups(text, &groups);
    if (n != 8) return error.InvalidIpv6;
    for (0..8) |i| std.mem.writeInt(u16, out[i * 2 ..][0..2], groups[i], .big);
    return out;
}

pub fn parseMac(text: []const u8) ![6]u8 {
    var mac: [6]u8 = undefined;
    var octets: usize = 0;
    var it = std.mem.splitScalar(u8, text, ':');
    while (it.next()) |part| {
        if (octets == 6) return error.InvalidMac;
        mac[octets] = std.fmt.parseInt(u8, part, 16) catch return error.InvalidMac;
        octets += 1;
    }
    if (octets != 6) return error.InvalidMac;
    return mac;
}

pub fn parsePorts(allocator: std.mem.Allocator, text: []const u8) ![]u16 {
    var list: std.ArrayList(u16) = .empty;
    errdefer list.deinit(allocator);
    var listed = std.StaticBitSet(std.math.maxInt(u16) + 1).empty;
    var it = std.mem.splitScalar(u8, text, ',');
    while (it.next()) |part| {
        if (part.len == 0) continue;
        const port = std.fmt.parseInt(u16, part, 10) catch return error.InvalidPort;
        if (listed.isSet(port)) continue;
        listed.set(port);
        try list.append(allocator, port);
    }
    if (list.items.len == 0) return error.InvalidPort;
    return list.toOwnedSlice(allocator);
}

pub const LinkError = error{ NoSuchInterface, InterfaceDown, NotEthernet };

pub const LinkProblem = struct {
    ifname: []const u8,
    err: LinkError,

    pub fn format(self: LinkProblem, out: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.err) {
            error.NoSuchInterface => try out.print("there is no interface named {s}", .{self.ifname}),
            error.InterfaceDown => try out.print("the interface {s} is down", .{self.ifname}),
            error.NotEthernet => try out.print("{s} is not Ethernet, so raw frames cannot go through it; a connect scan (--connect) can", .{self.ifname}),
        }
    }
};

pub const Link = struct {
    name_buf: [linux.IFNAMESIZE]u8,
    index: i32,
    mac: [6]u8,
    loopback: bool,

    pub fn name(self: *const Link) []const u8 {
        return std.mem.sliceTo(&self.name_buf, 0);
    }
};

fn ifaceRequest(ifname: []const u8) LinkError!linux.ifreq {
    var ifr = std.mem.zeroes(linux.ifreq);
    if (ifname.len >= ifr.ifrn.name.len) return error.NoSuchInterface;
    @memcpy(ifr.ifrn.name[0..ifname.len], ifname);
    return ifr;
}

fn ifaceQuery(ifr: *linux.ifreq, request: u32) LinkError!void {
    const rc_sock = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc_sock) != .SUCCESS) return error.NoSuchInterface;
    const fd: i32 = @intCast(rc_sock);
    defer _ = linux.close(fd);
    if (linux.errno(linux.ioctl(fd, request, @intFromPtr(ifr))) != .SUCCESS) return error.NoSuchInterface;
}

pub fn ifaceIndex(ifname: []const u8) LinkError!i32 {
    var ifr = try ifaceRequest(ifname);
    try ifaceQuery(&ifr, linux.SIOCGIFINDEX);
    return ifr.ifru.ivalue;
}

pub fn linkNamed(ifname: []const u8) LinkError!Link {
    const index = try ifaceIndex(ifname);
    var ifr = try ifaceRequest(ifname);
    try ifaceQuery(&ifr, linux.SIOCGIFFLAGS);
    if (!ifr.ifru.flags.UP or !ifr.ifru.flags.RUNNING) return error.InterfaceDown;
    try ifaceQuery(&ifr, linux.SIOCGIFHWADDR);
    const hardware = ifr.ifru.hwaddr;
    if (hardware.family != ARPHRD_ETHER and hardware.family != ARPHRD_LOOPBACK) return error.NotEthernet;
    return .{
        .name_buf = ifr.ifrn.name,
        .index = index,
        .mac = hardware.data[0..6].*,
        .loopback = hardware.family == ARPHRD_LOOPBACK,
    };
}

pub fn ifaceName(index: i32, buf: *[linux.IFNAMESIZE]u8) LinkError![]const u8 {
    var ifr = std.mem.zeroes(linux.ifreq);
    ifr.ifru.ivalue = index;
    try ifaceQuery(&ifr, linux.SIOCGIFNAME);
    buf.* = ifr.ifrn.name;
    return std.mem.sliceTo(buf, 0);
}

pub fn resolveSrcIp(ifname: []const u8) LinkError!u32 {
    var ifr = try ifaceRequest(ifname);
    try ifaceQuery(&ifr, linux.SIOCGIFADDR);
    return std.mem.readInt(u32, ifr.ifru.addr.data[2..6], .big);
}

fn parseIfInet6(contents: []const u8, ifname: []const u8) ?[16]u8 {
    var fallback: ?[16]u8 = null;
    var lines = std.mem.splitScalar(u8, contents, '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const addr_hex = it.next() orelse continue;
        _ = it.next() orelse continue;
        _ = it.next() orelse continue;
        const scope = it.next() orelse continue;
        _ = it.next() orelse continue;
        const dev = it.next() orelse continue;
        if (!std.mem.eql(u8, dev, ifname)) continue;
        if (addr_hex.len != 32) continue;
        var addr: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&addr, addr_hex) catch continue;
        if (std.mem.eql(u8, scope, "00")) return addr;
        if (fallback == null) fallback = addr;
    }
    return fallback;
}

pub fn resolveSrcIp6(ifname: []const u8) ![16]u8 {
    const rc = linux.openat(linux.AT.FDCWD, "/proc/net/if_inet6", .{}, 0);
    if (linux.errno(rc) != .SUCCESS) return error.NoV6Address;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    var buf: [16384]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n_rc = linux.read(fd, buf[total..].ptr, buf.len - total);
        switch (linux.errno(n_rc)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.NoV6Address,
        }
        const n: usize = @intCast(n_rc);
        if (n == 0) break;
        total += n;
    }
    return parseIfInet6(buf[0..total], ifname) orelse error.NoV6Address;
}

pub const RealClock = struct {
    pub fn now(_: *RealClock) u64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }
    pub fn sleepNs(_: *RealClock, ns: u64) void {
        const ts = linux.timespec{
            .sec = @intCast(ns / 1_000_000_000),
            .nsec = @intCast(ns % 1_000_000_000),
        };
        _ = linux.nanosleep(&ts, null);
    }
};

test "parseIpv4 round-trips dotted quads" {
    try std.testing.expectEqual(@as(u32, 0x7f000001), try parseIpv4("127.0.0.1"));
    try std.testing.expectEqual(@as(u32, 0x08080808), try parseIpv4("8.8.8.8"));
    try std.testing.expectError(error.InvalidIpv4, parseIpv4("1.2.3"));
    try std.testing.expectError(error.InvalidIpv4, parseIpv4("256.0.0.1"));
}

test "parseIpv6 handles compression, full form, and edge positions" {
    try std.testing.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, try parseIpv6("::1"));
    try std.testing.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, try parseIpv6("::"));
    try std.testing.expectEqual([16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, try parseIpv6("fe80::"));
    const a = [16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectEqual(a, try parseIpv6("2001:db8::1"));
    try std.testing.expectEqual(a, try parseIpv6("2001:db8:0:0:0:0:0:1"));
    try std.testing.expectEqual(a, try parseIpv6("2001:0db8:0000:0000:0000:0000:0000:0001"));
    try std.testing.expectEqual([16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, try parseIpv6("2001:db8:1::1"));
    try std.testing.expectEqual([16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xc0, 0xa8, 0, 1 }, try parseIpv6("::ffff:c0a8:1"));
}

test "parseIpv6 rejects malformed literals" {
    try std.testing.expectError(error.InvalidIpv6, parseIpv6(""));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("1:2:3"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6(":1"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("1::2::3"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("gggg::"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("1:2:3:4:5:6:7:8:9"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("12345::"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("2001:+db8::1"));
    try std.testing.expectError(error.InvalidIpv6, parseIpv6("2001:d_b8::1"));
}

test "parseIfInet6 prefers a global-scope address and falls back to link-local" {
    const contents =
        "fe80000000000000e81e99fffeae865d 1b245 40 20 80 veth0\n" ++
        "20010db8000000000000000000000001 1b245 40 00 80 veth0\n" ++
        "00000000000000000000000000000001 00001 80 10 80 lo\n";
    const g = parseIfInet6(contents, "veth0").?;
    try std.testing.expectEqual([16]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, g);

    const only_ll = "fe80000000000000e81e99fffeae865d 1b245 40 20 80 eth9\n";
    const ll = parseIfInet6(only_ll, "eth9").?;
    try std.testing.expectEqual(@as(u8, 0xfe), ll[0]);
    try std.testing.expectEqual(@as(u8, 0x80), ll[1]);

    try std.testing.expect(parseIfInet6(contents, "eth0") == null);
}

test "parseMac parses colon-separated hex" {
    try std.testing.expectEqual([6]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }, try parseMac("aa:bb:cc:dd:ee:ff"));
    try std.testing.expectEqual(@as([6]u8, @splat(0)), try parseMac("00:00:00:00:00:00"));
    try std.testing.expectError(error.InvalidMac, parseMac("aa:bb:cc"));
}

test "parsePorts parses a comma list and rejects empty" {
    const ports = try parsePorts(std.testing.allocator, "80,443,22");
    defer std.testing.allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &.{ 80, 443, 22 }, ports);
    try std.testing.expectError(error.InvalidPort, parsePorts(std.testing.allocator, ""));
}

test "parsePorts keeps the first of several equal ports" {
    const ports = try parsePorts(std.testing.allocator, "65535,0,80,65535,80,22,0");
    defer std.testing.allocator.free(ports);
    try std.testing.expectEqualSlices(u16, &.{ 65535, 0, 80, 22 }, ports);
}

test "getFlag finds values and tolerates missing" {
    const args = [_][]const u8{ "tx", "--iface", "eth0", "--rate", "5000" };
    try std.testing.expectEqualStrings("eth0", getFlag(&args, "--iface").?);
    try std.testing.expectEqualStrings("5000", getFlag(&args, "--rate").?);
    try std.testing.expect(getFlag(&args, "--target") == null);
}

test "getFlag reads a value after an equals sign" {
    const args = [_][]const u8{ "tx", "--rate=100", "--iface=", "--ports=80,443" };
    try std.testing.expectEqualStrings("100", getFlag(&args, "--rate").?);
    try std.testing.expectEqualStrings("80,443", getFlag(&args, "--ports").?);
    try std.testing.expectEqualStrings("", getFlag(&args, "--iface").?);
    try std.testing.expect(getFlag(&args, "--rat") == null);
}

test "getFlag never takes the next option as a value" {
    const args = [_][]const u8{ "scan", "--target", "--ports", "80", "--iface" };
    try std.testing.expect(getFlag(&args, "--target") == null);
    try std.testing.expect(getFlag(&args, "--iface") == null);
    try std.testing.expectEqualStrings("80", getFlag(&args, "--ports").?);
}

test "linkNamed describes the loopback interface and rejects names that do not exist" {
    const lo = try linkNamed("lo");
    var buf: [linux.IFNAMESIZE]u8 = undefined;
    try std.testing.expectEqualStrings("lo", lo.name());
    try std.testing.expectEqualStrings("lo", try ifaceName(lo.index, &buf));
    try std.testing.expect(lo.loopback);
    try std.testing.expectError(error.NoSuchInterface, linkNamed("zingela-none"));
    try std.testing.expectError(error.NoSuchInterface, linkNamed("a-name-longer-than-the-kernel-allows"));
}

test "hasFlag detects a valueless boolean flag in any position" {
    const args = [_][]const u8{ "scan", "--target", "10.0.0.0/24", "--json" };
    try std.testing.expect(hasFlag(&args, "--json"));
    try std.testing.expect(hasFlag(&args, "scan"));
    try std.testing.expect(!hasFlag(&args, "--nope"));
}
