// ©AngelaMos | 2026
// packet_io.zig
//
// Opens a way to send raw frames and hides which one it is
//
// select() tries AF_XDP first if the build has it and then AF_PACKET, unless
// --backend names one. A driver that accepts an AF_XDP socket but does not send
// gets a second try in copy mode. The test for that needs the loopback interface to
// be down at first, because then it behaves like such a driver, and brings it up
// when the note about copy mode is written. With an interface that is up from the
// start, the test would pass even without the second try.
//
// Key exports:
//   select - opens a Backend for an interface
//   Backend - submit(), kick(), pending(), lost() and close(), whatever is behind it
//   Choice, Kind, Reason - what was asked for, what was opened, and why it failed
//
// Connects to:
//   afpacket.zig, afxdp.zig - the two backends
//   scancmd.zig, txcmd.zig - call select() and pass the backend to tx.zig

const std = @import("std");
const build_config = @import("build_config");
const afpacket = @import("afpacket");
const afxdp = @import("afxdp");
const rawsock = @import("rawsock");
const linux = std.os.linux;

pub const Kind = enum { afpacket, afxdp_copy, afxdp_zerocopy };
pub const Choice = enum { auto, xdp, afpacket };

pub const Backend = union(enum) {
    afpacket: afpacket.Backend,
    afxdp: afxdp.Backend,

    pub fn submit(self: *Backend, frame: []const u8) bool {
        return switch (self.*) {
            inline else => |*b| b.submit(frame),
        };
    }

    pub fn kick(self: *Backend) void {
        switch (self.*) {
            inline else => |*b| b.kick(),
        }
    }

    pub fn pending(self: *const Backend) u64 {
        return switch (self.*) {
            inline else => |*b| b.pending(),
        };
    }

    pub fn lost(self: *const Backend) u64 {
        return switch (self.*) {
            inline else => |*b| b.lost(),
        };
    }

    pub fn whyIncomplete(self: *const Backend) []const u8 {
        const down = switch (self.*) {
            inline else => |*b| b.link_down,
        };
        if (down) return "the interface went down";
        return if (self.lost() > 0) "the device could not keep up; lower --rate" else "the device stopped taking frames";
    }

    pub fn close(self: *Backend) void {
        switch (self.*) {
            inline else => |*b| b.close(),
        }
    }

    pub fn kind(self: *const Backend) Kind {
        return switch (self.*) {
            .afpacket => .afpacket,
            .afxdp => |*b| if (b.zerocopy) .afxdp_zerocopy else .afxdp_copy,
        };
    }
};

pub const SelectError = error{XdpNotCompiledIn} || afxdp.OpenError || afpacket.OpenError;

pub const Reason = struct {
    err: SelectError,

    pub fn format(self: Reason, out: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self.err) {
            error.NeedCapNetRaw => try out.print("{f}", .{rawsock.need_cap_hint}),
            error.XdpNotCompiledIn => try out.writeAll("--backend xdp needs a build with -Dxdp"),
            error.UmemRegFailed => try out.writeAll("the locked memory limit (ulimit -l) has no room for the AF_XDP frames"),
            error.WakeupFailed => try out.writeAll("the driver does not send in AF_XDP mode"),
            else => |e| try out.print("{t}", .{e}),
        }
    }
};

pub fn parseChoice(text: ?[]const u8) ?Choice {
    const t = text orelse return .auto;
    if (std.mem.eql(u8, t, "auto")) return .auto;
    if (std.mem.eql(u8, t, "xdp")) return .xdp;
    if (std.mem.eql(u8, t, "afpacket")) return .afpacket;
    return null;
}

pub fn kindLabel(k: Kind) []const u8 {
    return switch (k) {
        .afpacket => "AF_PACKET (PACKET_TX_RING)",
        .afxdp_copy => "AF_XDP (copy / XDP_SKB mode)",
        .afxdp_zerocopy => "AF_XDP (zero-copy)",
    };
}

fn note(diag: ?*std.Io.Writer, comptime fmt: []const u8, args: anytype) void {
    if (diag) |w| {
        w.print("  backend: " ++ fmt ++ "\n", args) catch {};
    }
}

pub fn select(
    allocator: std.mem.Allocator,
    ifname: []const u8,
    choice: Choice,
    xdp_cfg: afxdp.Config,
    afp_cfg: afpacket.RingConfig,
    diag: ?*std.Io.Writer,
) SelectError!Backend {
    if (choice == .xdp and !build_config.xdp) return error.XdpNotCompiledIn;

    const want_xdp = build_config.xdp and choice != .afpacket;
    if (want_xdp) {
        if (openXdp(allocator, ifname, xdp_cfg, diag)) |b| {
            return .{ .afxdp = b };
        } else |err| {
            if (choice == .xdp) return err;
            note(diag, "AF_XDP unavailable, {f}; using AF_PACKET", .{Reason{ .err = err }});
        }
    }
    return .{ .afpacket = try afpacket.Backend.open(ifname, afp_cfg) };
}

fn openXdp(
    allocator: std.mem.Allocator,
    ifname: []const u8,
    cfg: afxdp.Config,
    diag: ?*std.Io.Writer,
) afxdp.OpenError!afxdp.Backend {
    return afxdp.Backend.open(allocator, ifname, .fastest, cfg) catch |err| {
        if (err != error.WakeupFailed) return err;
        note(diag, "the driver does not send in AF_XDP zero-copy mode; using copy mode", .{});
        return afxdp.Backend.open(allocator, ifname, .copy, cfg);
    };
}

test "parseChoice maps flag text, defaults to auto, and rejects unknown values" {
    try std.testing.expectEqual(Choice.auto, parseChoice(null).?);
    try std.testing.expectEqual(Choice.auto, parseChoice("auto").?);
    try std.testing.expectEqual(Choice.xdp, parseChoice("xdp").?);
    try std.testing.expectEqual(Choice.afpacket, parseChoice("afpacket").?);
    try std.testing.expect(parseChoice("nonsense") == null);
}

test "forcing --backend xdp without a -Dxdp build is rejected up front" {
    if (!build_config.xdp) {
        const r = select(std.testing.allocator, "lo", .xdp, .{}, .{}, null);
        try std.testing.expectError(error.XdpNotCompiledIn, r);
    }
}

const no_namespace: i32 = 2;

fn bringLoopbackUp(_: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    var request = std.mem.zeroes(linux.ifreq);
    request.ifrn.name[0..2].* = "lo".*;
    request.ifru.flags.UP = true;
    const fd: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM, 0));
    defer _ = linux.close(fd);
    if (linux.errno(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&request))) != .SUCCESS) return error.WriteFailed;
    return std.Io.Writer.countSplat(data, splat);
}

fn openInNewNamespace() !void {
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) != .SUCCESS) return error.NeedCapNetRaw;
    var diag = std.Io.Writer{ .vtable = &.{ .drain = bringLoopbackUp }, .buffer = &.{} };
    var backend = try openXdp(std.testing.allocator, "lo", .{}, &diag);
    defer backend.close();
    backend.kick();
    try std.testing.expect(!backend.link_down);
}

test "a driver that takes the socket but refuses to send is tried again in copy mode" {
    const child = linux.fork();
    if (child == 0) {
        openInNewNamespace() catch |e| {
            if (e == error.NeedCapNetRaw) linux.exit_group(no_namespace);
            std.debug.print("{t}\n", .{e});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = undefined;
    try std.testing.expectEqual(child, linux.waitpid(@intCast(child), &status, 0));
    if (linux.W.EXITSTATUS(@bitCast(status)) == no_namespace) return error.SkipZigTest;
    try std.testing.expectEqual(0, status);
}

test "kindLabel covers every backend kind" {
    try std.testing.expect(kindLabel(.afpacket).len > 0);
    try std.testing.expect(kindLabel(.afxdp_copy).len > 0);
    try std.testing.expect(kindLabel(.afxdp_zerocopy).len > 0);
}
