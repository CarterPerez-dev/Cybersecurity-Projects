// ©AngelaMos | 2026
// cli.zig
//
// Help, version and banner of zingela
//
// The help text is written by hand and repeats the defaults, most of them from
// scancmd.zig, txcmd.zig, smoke.zig, connect.zig and targets.zig. No test compares
// them, so one that changes there has to change here. A new option also needs an entry
// in the table in options.zig. The text ends with the setcap command for this binary.
//
// Key exports:
//   printHelp, printVersion - write to stdout
//   refuseCommand - names an unknown command on stderr and returns exit status 2
//
// Connects to:
//   main.zig - calls all three
//   output.zig - gives the banner its colors
//   rawsock.zig - need_cap_hint, the setcap command

const std = @import("std");
const builtin = @import("builtin");
const build_config = @import("build_config");
const options = @import("options");
const output = @import("output");
const rawsock = @import("rawsock");

const banner_art =
    \\  ____  _                 _
    \\ |_  /(_) _ _   __ _  ___| | __ _
    \\  / / | || ' \ / _` |/ -_) |/ _` |
    \\ /___||_||_||_|\__, |\___|_|\__,_|
    \\               |___/
;

pub fn printBanner(io: std.Io, env: *std.process.Environ.Map) !void {
    var buf: [1024]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &buf);
    const out = &fw.interface;
    const level = output.envLevel(io, std.Io.File.stdout(), env, .auto);
    try output.bannerWordmark(out, level, banner_art);
    try out.print("  zingela {s}  stateless mass scanner (Zig {s})\n\n", .{ build_config.version, builtin.zig_version_string });
    try out.flush();
}

pub fn printVersion(io: std.Io) !void {
    var buf: [64]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &buf);
    const out = &fw.interface;
    try out.print("zingela {s}\n", .{build_config.version});
    try out.flush();
}

pub fn refuseCommand(io: std.Io, cmd: []const u8) !u8 {
    var buf: [256]u8 = undefined;
    var fw = std.Io.File.stderr().writerStreaming(io, &buf);
    const out = &fw.interface;
    try out.print("zingela: unknown command '{s}'; see zingela --help\n", .{cmd});
    try out.flush();
    return options.exit_usage;
}

pub fn printHelp(io: std.Io, env: *std.process.Environ.Map) !void {
    try printBanner(io, env);
    var buf: [512]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &buf);
    const out = &fw.interface;
    try out.writeAll(
        \\usage: zingela <command> [options]
        \\
        \\commands:
        \\  smoke [ifname]   send one hand-built SYN via AF_PACKET (default ifname: lo)
        \\  tx [options]     PACKET_TX_RING SYN blast over a target range (privileged)
        \\  scan [options]   SYN scan: transmit + classify replies open/closed/filtered (privileged)
        \\  --version, -V    print version
        \\  --help, -h       print this help
        \\
        \\tx / scan options (--name value or --name=value):
        \\  --target <cidr>  target range, required: <address>/<prefix length>, /32 for one host
        \\  --ports <list>   comma-separated dst ports (default 80; --udp: 53,123,161)
        \\  --rate <pps>     token-bucket rate, packets per second (default 10000)
        \\  --count <n>      stop after n targets (default: every target once)
        \\  --iface <name>   egress interface (default: the one the route to the target uses)
        \\  --src-ip <addr>  source IPv4 (default: the one the route to the target uses);
        \\                   one that this machine does not own needs --authorized-scan
        \\  --src-port <n>   source port; UDP uses it as the cookie-range base (default 40000)
        \\  --gw-mac <mac>   next-hop MAC aa:bb:cc:dd:ee:ff (default: ask the next hop with ARP)
        \\  --seed <n>       permutation seed (default: per-scan CSPRNG)
        \\  --backend <b>    TX path: auto | xdp | afpacket | connect (default auto;
        \\                   xdp needs a -Dxdp build; connect = unprivileged TCP connect scan)
        \\
        \\scan-only options:
        \\  --udp            UDP scan: per-protocol payloads, ICMP type3/code3 = closed,
        \\                   silent ports reported honestly as open|filtered
        \\  --banners        SYN-scan only: phase-2 service/banner grab on open ports
        \\                   (ClientHello on TLS ports, HTTP GET on web ports and on ports that
        \\                   stay silent, nothing on printer ports 9100 to 9107, TLS detected
        \\                   not decrypted, no JA4);
        \\                   auto-installs a scoped RST-drop so the grab survives the kernel
        \\  --wait <ms>      receive drain window after transmit (default 2000)
        \\  --json           emit NDJSON results to stdout (visuals go to stderr)
        \\  --color <when>   auto | always | never (default auto)
        \\
        \\connect-scan options (--backend connect / --connect; no CAP_NET_RAW needed):
        \\  --connect              TCP connect() scan via the OS stack (open/closed/filtered)
        \\  --concurrency <n>      concurrent connect workers (default 128, at most 1024)
        \\  --connect-timeout <ms> per-connect timeout, filtered on no reply (default 3000)
        \\  With --backend auto a scan falls back to connect() when raw frames cannot be sent,
        \\  but only if every option it was given also applies to a connect scan.
        \\
        \\IPv6 scan (a --target with ':' is IPv6; raw stateless SYN, or add --connect):
        \\  --target <cidr6>       bounded IPv6 prefix, /128 for one host (::/0 is refused)
        \\  --src-ip6 <addr>       source IPv6 (default: the one the route to the target uses);
        \\                         one that this machine does not own needs --authorized-scan
        \\  --gw-ip6 <addr>        next hop to ask with NDP (default: from the route to the target)
        \\  --gw-mac <mac>         skip NDP and stamp this next-hop MAC directly
        \\  --max-hosts <n>        host-address cap per IPv6 prefix (default 1048576)
        \\
        \\stealth / evasion (tx + scan; every flag requires --authorized-scan):
        \\  --authorized-scan          confirm you are authorized to scan the target
        \\  --os-template <os>         SYN fingerprint none|masscan|linux|windows|macos
        \\  --scan-type <t>            syn|fin|null|xmas|maimon|ack|window (default syn)
        \\  --jitter <mode>            poisson | none: exponential inter-packet timing
        \\  --source-port-rotation     vary the source port per probe (cookie still matches)
        \\  --decoys <list>            spoofed decoys ip1,ip2,RND:N (real probe always sent)
        \\  --suppress-rst             drop our own kernel RSTs on the scan port range
        \\                             (nf_tables, Linux 5.12 or newer)
        \\  (idle-scan, fragmentation, TTL, and MAC/source-route spoofing are deliberately
        \\   omitted as obsolete in 2026; use one of these flags without --authorized-scan
        \\   to read the rationale)
        \\
        \\exit status: 0 the scan ran to the end, 1 it did not run, is incomplete or could not
        \\write its results, 2 the command line is wrong
        \\
        \\authorized use only. responsible default rate
        \\
    );
    try out.print("{f}\n", .{rawsock.need_cap_hint});
    try out.flush();
}

test "version string is non-empty" {
    try std.testing.expect(build_config.version.len > 0);
}
