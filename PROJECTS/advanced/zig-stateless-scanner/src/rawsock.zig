// ©AngelaMos | 2026
// rawsock.zig
//
// The packet socket that receives frames, and sends single ones
//
// A Socket receives one ethertype on one interface. It is created with protocol 0
// and gets the real one in bind(), because a socket that has one earlier collects
// the frames of all interfaces until then. The default buffer is full after about a
// millisecond of answers at 200,000 packets per second, so it asks for 16 MiB. Call
// tally() once per socket: reading the counters of the kernel sets them to zero.
//
// Key exports:
//   Socket - send(), recv() and tally(); ask() sends a question up to three times
//   Tally - frames that still wait in the buffer, and frames that had no room
//   need_cap_hint - the setcap command for the running binary
//
// Connects to:
//   rx.zig, service.zig - receive the answers of a scan
//   arp.zig, ndp.zig - ask() for a MAC address
//   cli.zig, nexthop.zig, packet_io.zig, smoke.zig - print need_cap_hint

const std = @import("std");
const netutil = @import("netutil");
const linux = std.os.linux;

const recv_buf_len: usize = 2048;
const recv_backlog_bytes: u32 = 16 << 20;
const ask_attempts: usize = 3;
const ask_wait_ns: u64 = 500 * std.time.ns_per_ms;

pub const need_cap_hint = CapHint{};

const CapHint = struct {
    pub fn format(_: CapHint, out: *std.Io.Writer) std.Io.Writer.Error!void {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const len = linux.readlink("/proc/self/exe", &buf, buf.len);
        const program = if (linux.errno(len) == .SUCCESS) buf[0..len] else "zingela";
        try out.print(
            "raw frames need CAP_NET_RAW and CAP_NET_ADMIN. Grant them once, then run without sudo:\n" ++
                "  sudo setcap cap_net_raw,cap_net_admin=eip \"{s}\"",
            .{program},
        );
    }
};

pub const OpenError = error{
    NeedCapNetRaw,
    SocketFailed,
    IfIndexFailed,
    BindFailed,
};

const PacketStats = extern struct { packets: u32, drops: u32 };

pub const Tally = struct { unread: u64 = 0, dropped: u64 = 0 };

pub const Socket = struct {
    fd: i32,
    sll: linux.sockaddr.ll,
    received: u64 = 0,

    pub fn open(ifname: []const u8, ethertype: u16) OpenError!Socket {
        const rc_sock = linux.socket(linux.AF.PACKET, linux.SOCK.RAW | linux.SOCK.CLOEXEC, 0);
        switch (linux.errno(rc_sock)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.NeedCapNetRaw,
            else => return error.SocketFailed,
        }
        const fd: i32 = @intCast(rc_sock);
        errdefer _ = linux.close(fd);

        var ignore_outgoing: u32 = 1;
        _ = linux.setsockopt(fd, linux.SOL.PACKET, linux.PACKET.IGNORE_OUTGOING, std.mem.asBytes(&ignore_outgoing), @sizeOf(u32));

        var backlog: u32 = recv_backlog_bytes;
        if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUFFORCE, std.mem.asBytes(&backlog), @sizeOf(u32))) != .SUCCESS)
            _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&backlog), @sizeOf(u32));

        var sll = std.mem.zeroes(linux.sockaddr.ll);
        sll.family = linux.AF.PACKET;
        sll.protocol = std.mem.nativeToBig(u16, ethertype);
        sll.ifindex = netutil.ifaceIndex(ifname) catch return error.IfIndexFailed;
        if (linux.errno(linux.bind(fd, @ptrCast(&sll), @sizeOf(linux.sockaddr.ll))) != .SUCCESS)
            return error.BindFailed;

        return .{ .fd = fd, .sll = sll };
    }

    pub fn send(self: *const Socket, frame: []const u8) void {
        _ = linux.sendto(self.fd, frame.ptr, frame.len, 0, @ptrCast(&self.sll), @sizeOf(linux.sockaddr.ll));
    }

    pub fn recv(self: *Socket, buf: []u8, timeout_ms: i32) ?usize {
        var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const ready = linux.poll(&pfd, 1, timeout_ms);
        if (linux.errno(ready) != .SUCCESS or ready == 0) return null;
        const rc = linux.recvfrom(self.fd, buf.ptr, buf.len, 0, null, null);
        if (linux.errno(rc) != .SUCCESS) return null;
        self.received += 1;
        return rc;
    }

    pub fn ask(self: *Socket, question: []const u8, answer: anytype) ?[6]u8 {
        var clock = netutil.RealClock{};
        var buf: [recv_buf_len]u8 = undefined;
        for (0..ask_attempts) |_| {
            self.send(question);
            const deadline = clock.now() + ask_wait_ns;
            while (true) {
                const left_ms = (deadline -| clock.now()) / std.time.ns_per_ms;
                if (left_ms == 0) break;
                const n = self.recv(&buf, @intCast(left_ms)) orelse continue;
                if (answer.match(buf[0..n])) |mac| return mac;
            }
        }
        return null;
    }

    pub fn tally(self: *const Socket) Tally {
        var stats = std.mem.zeroes(PacketStats);
        var len: linux.socklen_t = @sizeOf(PacketStats);
        const rc = linux.getsockopt(self.fd, linux.SOL.PACKET, linux.PACKET.STATISTICS, std.mem.asBytes(&stats), &len);
        if (linux.errno(rc) != .SUCCESS) return .{};
        const queued: u64 = stats.packets -% stats.drops;
        return .{ .unread = queued -| self.received, .dropped = stats.drops };
    }

    pub fn close(self: *const Socket) void {
        _ = linux.close(self.fd);
    }
};
