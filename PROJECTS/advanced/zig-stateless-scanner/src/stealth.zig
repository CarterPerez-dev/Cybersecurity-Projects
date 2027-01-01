// ©AngelaMos | 2026
// stealth.zig
//
// The evasion options, which are refused without --authorized-scan
//
// parse() reads OS template, scan type, jitter, source port rotation, decoys and RST
// suppression into a Config. Without --authorized-scan it refuses them, and also a
// source address that the kernel does not route to this machine. The message about
// the options goes on to say which techniques zingela leaves out, and why.
//
// Key exports:
//   parse, Config - the options of a scan, checked
//   explain - the message for each error of parse()
//
// Connects to:
//   scancmd.zig, txcmd.zig - call parse() before anything is sent
//   route.zig - lookup() tells whether an address belongs to this machine
//   targets.zig - isReserved(), so that random decoys are public addresses

const std = @import("std");
const packet = @import("packet");
const netutil = @import("netutil");
const route = @import("route");
const targets = @import("targets");

pub const default_rotate_span: u16 = 8192;
pub const max_decoys: usize = 16;
pub const random_ip_attempts: usize = 64;

const routable_fallback_ip: u32 = 0x01010101;

pub const ParseError = error{
    AuthorizationRequired,
    ForgedSource,
    BadOsTemplate,
    BadScanType,
    BadJitterMode,
    BadDecoySpec,
    TooManyDecoys,
    OutOfMemory,
};

const authorized_use =
    "\nUse that ONLY on systems you own or are contractually authorized to test. Unauthorized\n" ++
    "scanning is a crime under the CFAA and equivalent statutes worldwide.";

const authorization_notice =
    "stealth and evasion options need --authorized-scan." ++ authorized_use ++ "\n\n" ++ omitted_help;

const forged_source_notice =
    "the source is not an address of this machine, and forging it needs --authorized-scan." ++ authorized_use;

pub fn explain(e: ParseError) []const u8 {
    return switch (e) {
        error.AuthorizationRequired => authorization_notice,
        error.ForgedSource => forged_source_notice,
        error.BadOsTemplate => "--os-template must be none, masscan, linux, windows, or macos",
        error.BadScanType => "--scan-type must be syn, fin, null, xmas, maimon, ack, or window",
        error.BadJitterMode => "--jitter must be poisson or none",
        error.BadDecoySpec => "--decoys must be comma-separated IPv4 addresses and/or RND:N",
        error.TooManyDecoys => std.fmt.comptimePrint("at most {d} decoys allowed", .{max_decoys}),
        error.OutOfMemory => "out of memory",
    };
}

pub const Config = struct {
    authorized: bool = false,
    profile: packet.OsProfile = .none,
    scan: packet.ScanType = .syn,
    jitter: bool = false,
    rotate: bool = false,
    rotate_span: u16 = default_rotate_span,
    suppress_rst: bool = false,
    decoys: []const u32 = &.{},

    pub fn deinit(self: *Config, allocator: std.mem.Allocator) void {
        if (self.decoys.len > 0) allocator.free(self.decoys);
        self.decoys = &.{};
    }
};

pub fn parse(allocator: std.mem.Allocator, io: std.Io, args: []const []const u8) ParseError!Config {
    const os_flag = netutil.getFlag(args, "--os-template");
    const scan_flag = netutil.getFlag(args, "--scan-type");
    const jitter_flag = netutil.getFlag(args, "--jitter");
    const rotate_flag = netutil.hasFlag(args, "--source-port-rotation");
    const decoy_flag = netutil.getFlag(args, "--decoys");
    const suppress_flag = netutil.hasFlag(args, "--suppress-rst");

    const requested = os_flag != null or scan_flag != null or jitter_flag != null or
        rotate_flag or decoy_flag != null or suppress_flag;
    const authorized = netutil.hasFlag(args, "--authorized-scan");
    if (requested and !authorized) return error.AuthorizationRequired;
    if (!authorized and forgesSource(args)) return error.ForgedSource;

    var cfg = Config{ .authorized = authorized, .rotate = rotate_flag, .suppress_rst = suppress_flag };
    errdefer cfg.deinit(allocator);

    if (os_flag) |t| cfg.profile = packet.OsProfile.parse(t) orelse return error.BadOsTemplate;
    if (scan_flag) |t| cfg.scan = packet.ScanType.parse(t) orelse return error.BadScanType;
    if (jitter_flag) |t| {
        if (std.mem.eql(u8, t, "poisson")) {
            cfg.jitter = true;
        } else if (std.mem.eql(u8, t, "none")) {
            cfg.jitter = false;
        } else return error.BadJitterMode;
    }
    if (decoy_flag) |spec| cfg.decoys = try parseDecoys(allocator, io, spec);

    return cfg;
}

fn forgesSource(args: []const []const u8) bool {
    const source: packet.Addr = if (netutil.getFlag(args, "--src-ip")) |text|
        .{ .v4 = netutil.parseIpv4(text) catch return true }
    else if (netutil.getFlag(args, "--src-ip6")) |text|
        .{ .v6 = netutil.parseIpv6(text) catch return true }
    else
        return false;
    if (source.isUnspecified()) return true;
    const found = route.lookup(source, null) catch return true;
    return !found.local;
}

fn parseDecoys(allocator: std.mem.Allocator, io: std.Io, spec: []const u8) ParseError![]const u32 {
    var list: std.ArrayList(u32) = .empty;
    errdefer list.deinit(allocator);

    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |tok| {
        if (tok.len == 0) continue;
        if (list.items.len >= max_decoys) return error.TooManyDecoys;
        if (std.mem.startsWith(u8, tok, "RND:")) {
            const n = std.fmt.parseInt(usize, tok[4..], 10) catch return error.BadDecoySpec;
            var made: usize = 0;
            while (made < n) : (made += 1) {
                if (list.items.len >= max_decoys) return error.TooManyDecoys;
                try list.append(allocator, randomNonBogon(io));
            }
        } else {
            const ip = netutil.parseIpv4(tok) catch return error.BadDecoySpec;
            try list.append(allocator, ip);
        }
    }
    if (list.items.len == 0) return error.BadDecoySpec;
    return list.toOwnedSlice(allocator);
}

fn randomNonBogon(io: std.Io) u32 {
    var attempts: usize = 0;
    while (attempts < random_ip_attempts) : (attempts += 1) {
        var b: [4]u8 = undefined;
        io.randomSecure(&b) catch continue;
        const ip = std.mem.readInt(u32, &b, .big);
        if (!targets.isReserved(ip)) return ip;
    }
    return routable_fallback_ip;
}

const omitted_help =
    \\  deliberately omitted (obsolete in 2026; rationale + citations)
    \\    idle/zombie scan      modern OSes randomize IP-ID; the side channel is dead
    \\    fragmentation         Snort 3.x and Suricata fully reassemble before matching
    \\    TTL manipulation      inline IPS normalize TTL; FortiGuard ships a signature
    \\    MAC / source routing  L2-only or RFC 5095-deprecated; never crosses a hop
    \\    bad-checksum probe    a firewall-reveal recon trick, not evasion
;

const test_key = [16]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(std.testing.allocator, .{});
}

test "no stealth flags yields the inert default config" {
    var threaded = testIo();
    defer threaded.deinit();
    const args = [_][]const u8{ "scan", "--target", "10.0.0.0/24" };
    var cfg = try parse(std.testing.allocator, threaded.io(), &args);
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expect(!cfg.authorized);
    try std.testing.expectEqual(packet.OsProfile.none, cfg.profile);
    try std.testing.expectEqual(packet.ScanType.syn, cfg.scan);
    try std.testing.expect(!cfg.jitter and !cfg.rotate and !cfg.suppress_rst);
}

test "any stealth flag without --authorized-scan is refused" {
    var threaded = testIo();
    defer threaded.deinit();
    inline for (.{
        &[_][]const u8{ "scan", "--os-template", "linux" },
        &[_][]const u8{ "scan", "--scan-type", "fin" },
        &[_][]const u8{ "scan", "--jitter", "poisson" },
        &[_][]const u8{ "scan", "--source-port-rotation" },
        &[_][]const u8{ "scan", "--decoys", "8.8.8.8" },
        &[_][]const u8{ "scan", "--suppress-rst" },
    }) |args| {
        try std.testing.expectError(error.AuthorizationRequired, parse(std.testing.allocator, threaded.io(), args));
    }
}

test "a source address of another machine needs --authorized-scan, one of our own does not" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    for ([_][]const u8{ "--src-ip=198.51.100.7", "--src-ip=0.0.0.0", "--src-ip6=2001:db8::7", "--src-ip6=::" }) |forged| {
        try std.testing.expectError(error.ForgedSource, parse(std.testing.allocator, io, &.{forged}));
        const cfg = try parse(std.testing.allocator, io, &.{ forged, "--authorized-scan" });
        try std.testing.expect(cfg.authorized);
    }
    const own = try parse(std.testing.allocator, io, &.{"--src-ip=127.0.0.1"});
    try std.testing.expect(!own.authorized);
}

test "authorized stealth parses every knob" {
    var threaded = testIo();
    defer threaded.deinit();
    const args = [_][]const u8{
        "scan",                   "--authorized-scan", "--os-template", "windows",
        "--scan-type",            "ack",               "--jitter",      "poisson",
        "--source-port-rotation", "--suppress-rst",
    };
    var cfg = try parse(std.testing.allocator, threaded.io(), &args);
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expect(cfg.authorized);
    try std.testing.expectEqual(packet.OsProfile.windows, cfg.profile);
    try std.testing.expectEqual(packet.ScanType.ack, cfg.scan);
    try std.testing.expect(cfg.jitter and cfg.rotate and cfg.suppress_rst);
}

test "bad stealth values are rejected with distinct errors" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    try std.testing.expectError(error.BadOsTemplate, parse(std.testing.allocator, io, &[_][]const u8{ "scan", "--authorized-scan", "--os-template", "plan9" }));
    try std.testing.expectError(error.BadScanType, parse(std.testing.allocator, io, &[_][]const u8{ "scan", "--authorized-scan", "--scan-type", "banana" }));
    try std.testing.expectError(error.BadJitterMode, parse(std.testing.allocator, io, &[_][]const u8{ "scan", "--authorized-scan", "--jitter", "chaos" }));
    try std.testing.expectError(error.BadDecoySpec, parse(std.testing.allocator, io, &[_][]const u8{ "scan", "--authorized-scan", "--decoys", "999.1.1.1" }));
}

test "explicit decoys parse to their addresses" {
    var threaded = testIo();
    defer threaded.deinit();
    const args = [_][]const u8{ "scan", "--authorized-scan", "--decoys", "8.8.8.8,1.1.1.1" };
    var cfg = try parse(std.testing.allocator, threaded.io(), &args);
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u32, &.{ 0x08080808, 0x01010101 }, cfg.decoys);
}

test "RND decoys are public addresses and bounded" {
    var threaded = testIo();
    defer threaded.deinit();
    const args = [_][]const u8{ "scan", "--authorized-scan", "--decoys", "RND:8" };
    var cfg = try parse(std.testing.allocator, threaded.io(), &args);
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 8), cfg.decoys.len);
    for (cfg.decoys) |ip| try std.testing.expect(!targets.isReserved(ip));

    try std.testing.expectError(error.TooManyDecoys, parse(std.testing.allocator, threaded.io(), &[_][]const u8{ "scan", "--authorized-scan", "--decoys", "RND:99" }));
}
