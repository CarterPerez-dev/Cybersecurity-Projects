// ©AngelaMos | 2026
// options.zig
//
// The table of command line options, and the check of the arguments against it
//
// An option has a name, a kind of value and the modes that honor it. check() refuses
// whatever does not fit, because a scan that skipped a misspelled --rate would run at
// the default rate, however slow it was meant to be. A new option needs an entry in
// the table and a line in the help text in cli.zig.
//
// Key exports:
//   check, Problem - what is wrong with the arguments, or null
//   unsuitable - also decides whether a raw scan may fall back to connect()
//   stop, exit_failed, exit_usage - end a command with a message and a status
//
// Connects to:
//   scancmd.zig, txcmd.zig - call check() before anything is sent
//   netutil.zig - finds options and parses their values

const std = @import("std");
const netutil = @import("netutil");

pub const exit_failed: u8 = 1;
pub const exit_usage: u8 = 2;
const careful_rate: u64 = 1_000_000;

pub const Mode = enum {
    tx,
    tcp4,
    udp4,
    tcp6,
    connect4,
    connect6,

    fn describe(self: Mode) []const u8 {
        return switch (self) {
            .tx => "the tx command",
            .tcp4 => "a raw TCP scan",
            .udp4 => "a UDP scan",
            .tcp6 => "a raw IPv6 scan",
            .connect4 => "a connect scan",
            .connect6 => "an IPv6 connect scan",
        };
    }
};

const Value = enum {
    none,
    text,
    number,
    positive,
    millis,
    port,
    ports,
    ipv4,
    ipv6,
    mac,
    color,

    fn accepts(self: Value, text: []const u8) bool {
        return switch (self) {
            .none => false,
            .text => text.len > 0,
            .number => isInt(u64, text),
            .positive => (std.fmt.parseInt(u64, text, 10) catch 0) > 0,
            .millis => isInt(u31, text),
            .port => isInt(u16, text),
            .ports => isPortList(text),
            .ipv4 => if (netutil.parseIpv4(text)) |_| true else |_| false,
            .ipv6 => if (netutil.parseIpv6(text)) |_| true else |_| false,
            .mac => if (netutil.parseMac(text)) |_| true else |_| false,
            .color => std.meta.stringToEnum(enum { auto, always, never }, text) != null,
        };
    }

    fn expected(self: Value) []const u8 {
        return switch (self) {
            .none => "nothing",
            .text => "a value",
            .number => "a whole number",
            .positive => "a whole number above 0",
            .millis => "a number of milliseconds",
            .port => "a port from 0 to 65535",
            .ports => "ports separated by commas",
            .ipv4 => "an IPv4 address",
            .ipv6 => "an IPv6 address",
            .mac => "a MAC address like aa:bb:cc:dd:ee:ff",
            .color => "auto, always or never",
        };
    }
};

fn isInt(comptime T: type, text: []const u8) bool {
    return if (std.fmt.parseInt(T, text, 10)) |_| true else |_| false;
}

fn isPortList(text: []const u8) bool {
    var ports = std.mem.tokenizeScalar(u8, text, ',');
    if (ports.peek() == null) return false;
    while (ports.next()) |port| if (!isInt(u16, port)) return false;
    return true;
}

const Modes = std.EnumSet(Mode);
const every_mode = Modes.full;
const every_scan = every_mode.differenceWith(.initOne(.tx));
const connect_scans = Modes.initMany(&.{ .connect4, .connect6 });
const raw_modes = every_mode.differenceWith(connect_scans);
const raw4_modes = raw_modes.differenceWith(.initOne(.tcp6));
const syn4_modes = raw4_modes.differenceWith(.initOne(.udp4));

pub const Option = struct {
    name: []const u8,
    value: Value,
    modes: Modes,
};

const table = [_]Option{
    .{ .name = "--target", .value = .text, .modes = every_mode },
    .{ .name = "--ports", .value = .ports, .modes = every_mode },
    .{ .name = "--rate", .value = .positive, .modes = every_mode },
    .{ .name = "--count", .value = .positive, .modes = every_mode },
    .{ .name = "--seed", .value = .number, .modes = every_mode },
    .{ .name = "--backend", .value = .text, .modes = every_mode },
    .{ .name = "--authorized-scan", .value = .none, .modes = every_mode },
    .{ .name = "--json", .value = .none, .modes = every_scan },
    .{ .name = "--color", .value = .color, .modes = every_scan },
    .{ .name = "--iface", .value = .text, .modes = raw_modes },
    .{ .name = "--gw-mac", .value = .mac, .modes = raw_modes },
    .{ .name = "--src-port", .value = .port, .modes = raw_modes },
    .{ .name = "--wait", .value = .millis, .modes = raw_modes.differenceWith(.initOne(.tx)) },
    .{ .name = "--src-ip", .value = .ipv4, .modes = raw4_modes },
    .{ .name = "--jitter", .value = .text, .modes = raw4_modes },
    .{ .name = "--src-ip6", .value = .ipv6, .modes = .initOne(.tcp6) },
    .{ .name = "--gw-ip6", .value = .ipv6, .modes = .initOne(.tcp6) },
    .{ .name = "--max-hosts", .value = .positive, .modes = .initMany(&.{ .tcp6, .connect6 }) },
    .{ .name = "--udp", .value = .none, .modes = .initOne(.udp4) },
    .{ .name = "--banners", .value = .none, .modes = .initOne(.tcp4) },
    .{ .name = "--os-template", .value = .text, .modes = syn4_modes },
    .{ .name = "--scan-type", .value = .text, .modes = syn4_modes },
    .{ .name = "--source-port-rotation", .value = .none, .modes = syn4_modes },
    .{ .name = "--decoys", .value = .text, .modes = syn4_modes },
    .{ .name = "--suppress-rst", .value = .none, .modes = syn4_modes },
    .{ .name = "--connect", .value = .none, .modes = connect_scans },
    .{ .name = "--concurrency", .value = .positive, .modes = connect_scans },
    .{ .name = "--connect-timeout", .value = .positive, .modes = connect_scans },
};

pub const Problem = union(enum) {
    unknown: []const u8,
    repeated: *const Option,
    incomplete: *const Option,
    surplus: *const Option,
    invalid: struct { option: *const Option, text: []const u8 },
    unsuitable: struct { option: *const Option, mode: Mode },

    pub fn format(self: Problem, out: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .unknown => |arg| try out.print("unknown option '{s}'", .{arg}),
            .repeated => |option| try out.print("{s} is given twice", .{option.name}),
            .incomplete => |option| try out.print("{s} needs {s}", .{ option.name, option.value.expected() }),
            .surplus => |option| try out.print("{s} takes no value", .{option.name}),
            .invalid => |bad| try out.print("{s} must be {s}, not '{s}'", .{ bad.option.name, bad.option.value.expected(), bad.text }),
            .unsuitable => |bad| try out.print("{s} does not apply to {s}", .{ bad.option.name, bad.mode.describe() }),
        }
    }
};

pub fn check(args: []const []const u8, mode: Mode) ?Problem {
    var given = std.StaticBitSet(table.len).empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const equals = if (std.mem.startsWith(u8, arg, "--")) std.mem.indexOfScalar(u8, arg, '=') else null;
        const entry = find(arg[0 .. equals orelse arg.len]) orelse return .{ .unknown = arg };
        const option = &table[entry];
        if (given.isSet(entry)) return .{ .repeated = option };
        given.set(entry);
        if (option.value == .none) {
            if (equals != null) return .{ .surplus = option };
            continue;
        }
        const text = if (equals) |at| arg[at + 1 ..] else blk: {
            i += 1;
            if (i == args.len or std.mem.startsWith(u8, args[i], "--")) return .{ .incomplete = option };
            break :blk args[i];
        };
        if (!option.value.accepts(text)) return .{ .invalid = .{ .option = option, .text = text } };
    }
    const option = unsuitable(args, mode) orelse return null;
    return .{ .unsuitable = .{ .option = option, .mode = mode } };
}

pub fn unsuitable(args: []const []const u8, mode: Mode) ?*const Option {
    for (&table) |*option| {
        const given = netutil.hasFlag(args, option.name) or netutil.getFlag(args, option.name) != null;
        if (given and !option.modes.contains(mode)) return option;
    }
    return null;
}

pub fn stop(out: *std.Io.Writer, exit_code: u8, comptime reason: []const u8, args: anytype) std.Io.Writer.Error!u8 {
    try out.print(reason ++ "\n", args);
    try out.flush();
    return exit_code;
}

pub fn warnIfFast(rate: u64, out: *std.Io.Writer) std.Io.Writer.Error!void {
    if (rate <= careful_rate) return;
    try out.print(
        "warning: --rate {d} is more than a million packets per second. That can take down links,\n" ++
            "  routers and firewalls between you and the target, your own included\n",
        .{rate},
    );
    try out.flush();
}

pub fn wantsHelp(args: []const []const u8) bool {
    return netutil.hasFlag(args, "--help") or netutil.hasFlag(args, "-h");
}

fn find(name: []const u8) ?usize {
    for (&table, 0..) |*option, entry| {
        if (std.mem.eql(u8, option.name, name)) return entry;
    }
    return null;
}

fn expectProblem(comptime tag: std.meta.Tag(Problem), mention: []const u8, mode: Mode, args: []const []const u8) !void {
    const problem = check(args, mode) orelse return error.Accepted;
    try std.testing.expectEqual(tag, std.meta.activeTag(problem));
    var buf: [256]u8 = undefined;
    const said = try std.fmt.bufPrint(&buf, "{f}", .{problem});
    try std.testing.expect(std.mem.indexOf(u8, said, mention) != null);
}

test "options are accepted in both spellings and in any order" {
    const args = [_][]const u8{ "--rate=100", "--json", "--target", "9.9.9.0/24", "--ports=80,443", "--color", "never" };
    try std.testing.expect(check(&args, .tcp4) == null);
    try std.testing.expect(check(&.{}, .tcp4) == null);
}

test "a token that is not an option is refused" {
    for ([_][]const u8{ "--jsn", "-p", "9.9.9.0/24", "--rates=5", "" }) |arg| {
        try expectProblem(.unknown, arg, .tcp4, &.{ "--target", "9.9.9.0/24", arg });
    }
}

test "a value is required, checked, and refused where none belongs" {
    try expectProblem(.incomplete, "--target needs a value", .tcp4, &.{ "--target", "--ports", "80" });
    try expectProblem(.incomplete, "--rate needs a whole number", .tcp4, &.{"--rate"});
    try expectProblem(.surplus, "--json takes no value", .tcp4, &.{"--json=yes"});
    inline for (.{
        .{ "--rate", "0" },         .{ "--rate", "fast" },  .{ "--count", "-1" },
        .{ "--ports", "80,http" },  .{ "--ports", "," },    .{ "--ports", "65536" },
        .{ "--src-port", "70000" }, .{ "--wait", "soon" },  .{ "--gw-mac", "02:00" },
        .{ "--src-ip", "9.9.9" },   .{ "--color", "pink" }, .{ "--iface", "" },
    }) |case| {
        const spelled = [_][]const u8{case[0] ++ "=" ++ case[1]};
        try expectProblem(.invalid, "'" ++ case[1] ++ "'", .tcp4, &spelled);
    }
    try expectProblem(.invalid, "--gw-ip6 must be an IPv6 address", .tcp6, &.{ "--gw-ip6", "9.9.9.9" });
}

test "an option may be given once, whatever its spelling" {
    try expectProblem(.repeated, "--rate is given twice", .tcp4, &.{ "--rate", "100", "--json", "--rate=5000" });
    try expectProblem(.repeated, "--json", .tcp4, &.{ "--json", "--json" });
}

test "an option the mode cannot honor is refused by name" {
    try expectProblem(.unsuitable, "--decoys does not apply to a connect scan", .connect4, &.{ "--decoys", "RND:4" });
    try expectProblem(.unsuitable, "--udp does not apply to a raw IPv6 scan", .tcp6, &.{"--udp"});
    try expectProblem(.unsuitable, "--banners does not apply to a UDP scan", .udp4, &.{"--banners"});
    try expectProblem(.unsuitable, "--json does not apply to the tx command", .tx, &.{"--json"});
    try expectProblem(.unsuitable, "--concurrency", .tcp4, &.{ "--concurrency", "64" });
}

test "only options that need raw frames stand between a scan and the connect engine" {
    const plain = [_][]const u8{ "--target", "9.9.9.0/24", "--ports", "80", "--rate", "100", "--json", "--backend", "auto" };
    try std.testing.expect(unsuitable(&plain, .connect4) == null);
    for ([_][]const u8{ "--iface=eth0", "--src-ip=9.9.9.9", "--udp", "--banners", "--scan-type=fin", "--suppress-rst" }) |arg| {
        const option = unsuitable(&.{arg}, .connect4) orelse return error.Accepted;
        try std.testing.expect(std.mem.startsWith(u8, arg, option.name));
    }
}

test "only a rate above one million packets per second draws a warning" {
    for ([_]struct { u64, bool }{ .{ 10_000, false }, .{ 1_000_000, false }, .{ 1_000_001, true } }) |case| {
        var buf: [256]u8 = undefined;
        var out = std.Io.Writer.fixed(&buf);
        try warnIfFast(case[0], &out);
        try std.testing.expectEqual(case[1], std.mem.indexOf(u8, out.buffered(), "warning: --rate 1000001 ") != null);
        try std.testing.expectEqual(case[1], out.buffered().len > 0);
    }
}

test "help is recognized wherever it stands" {
    try std.testing.expect(wantsHelp(&.{ "--target", "9.9.9.0/24", "-h" }));
    try std.testing.expect(wantsHelp(&.{"--help"}));
    try std.testing.expect(!wantsHelp(&.{"--json"}));
}
