// ©AngelaMos | 2026
// netlink.zig
//
// Builds and reads netlink messages
//
// Netlink is how a program asks the kernel for a route or hands it a packet filter
// rule. Request collects messages in a fixed buffer of 1024 bytes and fills in
// their lengths and padding. One request can hold several messages, which an
// nf_tables batch needs. Socket sends it and waits up to two seconds for an answer.
//
// Key exports:
//   Request - begin() a message, then attr(), with open() and close() for nesting
//   Socket - send() and receive()
//   Message, Attributes - an answer; an acknowledgement has the errorCode() SUCCESS
//
// Connects to:
//   route.zig - asks for a route
//   nftables.zig - installs its rule with one batch

const std = @import("std");
const linux = std.os.linux;

const alignment: usize = 4;
const nested_flag: u16 = 1 << 15;
const request_capacity: usize = 1024;
const reply_timeout_ms: i32 = 2000;

const AttrHdr = extern struct { len: u16, kind: u16 };

fn padded(len: usize) usize {
    return std.mem.alignForward(usize, len, alignment);
}

pub const Request = struct {
    buf: [request_capacity]u8 = @splat(0),
    len: usize = 0,
    message_at: usize = 0,
    messages: u32 = 0,

    pub fn begin(self: *Request, kind: linux.NetlinkMessageType, flags: u16, body: []const u8) void {
        self.message_at = self.len;
        self.messages += 1;
        self.append(std.mem.asBytes(&linux.nlmsghdr{
            .len = 0,
            .type = kind,
            .flags = linux.NLM_F_REQUEST | flags,
            .seq = self.messages,
            .pid = 0,
        }));
        self.append(body);
    }

    pub fn attr(self: *Request, kind: u16, value: []const u8) void {
        self.append(std.mem.asBytes(&AttrHdr{ .len = @intCast(@sizeOf(AttrHdr) + value.len), .kind = kind }));
        self.append(value);
    }

    pub fn open(self: *Request, kind: u16) usize {
        const at = self.len;
        self.attr(kind | nested_flag, "");
        return at;
    }

    pub fn close(self: *Request, at: usize) void {
        std.mem.writeInt(u16, self.buf[at..][0..2], @intCast(self.len - at), .native);
    }

    pub fn bytes(self: *const Request) []const u8 {
        return self.buf[0..self.len];
    }

    fn append(self: *Request, part: []const u8) void {
        @memcpy(self.buf[self.len..][0..part.len], part);
        self.len += padded(part.len);
        std.mem.writeInt(u32, self.buf[self.message_at..][0..4], @intCast(self.len - self.message_at), .native);
    }
};

pub const Message = struct {
    kind: linux.NetlinkMessageType,
    body: []const u8,

    pub fn errorCode(self: Message) ?linux.E {
        if (self.kind != .ERROR or self.body.len < 4) return null;
        const negated = std.mem.readInt(i32, self.body[0..4], .native);
        return @fromBackingInt(std.math.cast(u16, -%negated) orelse return null);
    }
};

pub fn parse(datagram: []const u8) ?Message {
    const header_len = @sizeOf(linux.nlmsghdr);
    if (datagram.len < header_len) return null;
    const header = std.mem.bytesToValue(linux.nlmsghdr, datagram[0..header_len]);
    if (header.len < header_len or header.len > datagram.len) return null;
    return .{ .kind = header.type, .body = datagram[header_len..header.len] };
}

pub const Attribute = struct { kind: u16, value: []const u8 };

pub const Attributes = struct {
    rest: []const u8,

    pub fn next(self: *Attributes) ?Attribute {
        if (self.rest.len < @sizeOf(AttrHdr)) return null;
        const header = std.mem.bytesToValue(AttrHdr, self.rest[0..@sizeOf(AttrHdr)]);
        if (header.len < @sizeOf(AttrHdr) or header.len > self.rest.len) return null;
        defer self.rest = self.rest[@min(padded(header.len), self.rest.len)..];
        return .{ .kind = header.kind, .value = self.rest[@sizeOf(AttrHdr)..header.len] };
    }
};

pub const Socket = struct {
    fd: i32,

    pub fn open(protocol: u32) error{NetlinkFailed}!Socket {
        const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, protocol);
        if (linux.errno(rc) != .SUCCESS) return error.NetlinkFailed;
        return .{ .fd = @intCast(rc) };
    }

    pub fn send(self: Socket, request: *const Request) error{NetlinkFailed}!void {
        const data = request.bytes();
        const rc = linux.sendto(self.fd, data.ptr, data.len, 0, null, 0);
        if (linux.errno(rc) != .SUCCESS) return error.NetlinkFailed;
    }

    pub fn receive(self: Socket, buf: []u8) error{NetlinkFailed}!Message {
        var pfd = [_]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&pfd, 1, reply_timeout_ms) != 1) return error.NetlinkFailed;
        const n = linux.recvfrom(self.fd, buf.ptr, buf.len, 0, null, null);
        if (linux.errno(n) != .SUCCESS) return error.NetlinkFailed;
        return parse(buf[0..n]) orelse error.NetlinkFailed;
    }

    pub fn close(self: Socket) void {
        _ = linux.close(self.fd);
    }
};

test "a request carries its own length and pads every attribute to four bytes" {
    var request = Request{};
    request.begin(.RTM_GETROUTE, 0, "body");
    request.attr(1, "abcde");
    const message = parse(request.bytes()).?;
    try std.testing.expectEqual(@as(usize, 16 + 4 + 12), request.len);
    try std.testing.expectEqual(linux.NetlinkMessageType.RTM_GETROUTE, message.kind);

    var attributes = Attributes{ .rest = message.body[4..] };
    const first = attributes.next().?;
    try std.testing.expectEqual(@as(u16, 1), first.kind);
    try std.testing.expectEqualStrings("abcde", first.value);
    try std.testing.expect(attributes.next() == null);
}

test "a nested attribute spans what was written inside it" {
    var request = Request{};
    request.begin(.RTM_GETROUTE, 0, "");
    const outer = request.open(7);
    request.attr(1, "ab");
    request.attr(2, "cd");
    request.close(outer);

    var attributes = Attributes{ .rest = parse(request.bytes()).?.body };
    const nested = attributes.next().?;
    try std.testing.expectEqual(7 | nested_flag, nested.kind);
    var inner = Attributes{ .rest = nested.value };
    try std.testing.expectEqualStrings("ab", inner.next().?.value);
    try std.testing.expectEqualStrings("cd", inner.next().?.value);
    try std.testing.expect(inner.next() == null);
}

test "errorCode reads the kernel's verdict and nothing else" {
    for ([_]struct { linux.NetlinkMessageType, i32, ?linux.E }{
        .{ .ERROR, 0, .SUCCESS },
        .{ .ERROR, -@as(i32, @backingInt(linux.E.PERM)), .PERM },
        .{ .ERROR, 1, null },
        .{ .ERROR, std.math.minInt(i32), null },
        .{ .DONE, 0, null },
    }) |case| {
        var reply = Request{};
        reply.begin(case[0], 0, std.mem.asBytes(&case[1]));
        try std.testing.expectEqual(case[2], parse(reply.bytes()).?.errorCode());
    }
}

test "parse and Attributes stop at lengths that do not fit" {
    try std.testing.expect(parse("short") == null);
    var request = Request{};
    request.begin(.RTM_GETROUTE, 0, "body");
    try std.testing.expect(parse(request.bytes()[0 .. request.len - 1]) == null);

    var overlong = Attributes{ .rest = &[_]u8{ 0xff, 0x00, 0x01, 0x00, 0x00 } };
    try std.testing.expect(overlong.next() == null);
    var zero = Attributes{ .rest = &[_]u8{ 0, 0, 0, 0 } };
    try std.testing.expect(zero.next() == null);
}
