// ©AngelaMos | 2026
// service.zig
//
// The banner phase: completes the handshake on open ports and names the service
//
// The kernel knows nothing of these connections, so every segment is built by hand,
// and a rule of nftables.zig has to keep the kernel from resetting them. The ACK
// takes the payload for the port along, and the first data that comes back names the
// service. A RST ends the connection then, or after four seconds without data. If the
// service closes first without sending any, its FIN gets no answer: the engine only
// forgets the connection, and the target keeps it half closed. A port that was sent no
// payload gets an HTTP request after two silent seconds, unless a printer may listen
// there. While 8192 connections are open, new ones are dropped.
//
// Key exports:
//   run, Engine - the loop, and the connections that are open
//   Config, Finding - what a scan passes in, and what was found on a port
//
// Connects to:
//   scancmd.zig - runs it in a task of its own for --banners
//   probe.zig - gives the payload for a port and names the answer
//   segment.zig, cookie.zig, rawsock.zig - build, check and carry the segments

const std = @import("std");
const packet = @import("packet");
const cookie = @import("cookie");
const segment = @import("segment");
const probe = @import("probe");
const rawsock = @import("rawsock");

pub const default_capacity: u16 = 8192;
const default_banner_wait_ns: u64 = 4 * std.time.ns_per_s;

comptime {
    std.debug.assert(probe.http_get.len <= segment.max_payload);
    std.debug.assert(probe.tls_client_hello.len <= segment.max_payload);
}

const ETH_HDR_LEN: usize = 14;
const ETH_OFF_TYPE: usize = 12;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IP_MIN_IHL: usize = 20;
const IP_IHL_MASK: u8 = 0x0f;
const IP_OFF_TOTAL_LEN: usize = 2;
const IP_OFF_PROTO: usize = 9;
const IP_OFF_SRC: usize = 12;
const IP_OFF_DST: usize = 16;
const IPPROTO_TCP: u8 = 6;

const TCP_OFF_SPORT: usize = 0;
const TCP_OFF_DPORT: usize = 2;
const TCP_OFF_SEQ: usize = 4;
const TCP_OFF_ACK: usize = 8;
const TCP_OFF_DATAOFF: usize = 12;
const TCP_OFF_FLAGS: usize = 13;
const TCP_MIN_LEN: usize = 20;

fn ihlBytes(first_byte: u8) usize {
    return @as(usize, first_byte & IP_IHL_MASK) * 4;
}

pub const View = struct {
    ip_src: u32,
    ip_dst: u32,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: []const u8,
};

pub fn parse(frame: []const u8) ?View {
    if (frame.len < ETH_HDR_LEN + IP_MIN_IHL) return null;
    if (std.mem.readInt(u16, frame[ETH_OFF_TYPE..][0..2], .big) != ETHERTYPE_IPV4) return null;

    const ip = ETH_HDR_LEN;
    const ihl = ihlBytes(frame[ip]);
    if (ihl < IP_MIN_IHL or frame.len < ip + ihl) return null;
    if (frame[ip + IP_OFF_PROTO] != IPPROTO_TCP) return null;

    const total_len = std.mem.readInt(u16, frame[ip + IP_OFF_TOTAL_LEN ..][0..2], .big);
    const ip_src = std.mem.readInt(u32, frame[ip + IP_OFF_SRC ..][0..4], .big);
    const ip_dst = std.mem.readInt(u32, frame[ip + IP_OFF_DST ..][0..4], .big);

    const tcp = ip + ihl;
    if (frame.len < tcp + TCP_MIN_LEN) return null;
    const data_off = ihlBytes(frame[tcp + TCP_OFF_DATAOFF] >> 4);
    if (data_off < TCP_MIN_LEN) return null;

    const payload_start = tcp + data_off;
    const ip_end = @min(ip + @as(usize, total_len), frame.len);
    const payload: []const u8 = if (payload_start < ip_end and payload_start <= frame.len)
        frame[payload_start..@min(ip_end, frame.len)]
    else
        &.{};

    return .{
        .ip_src = ip_src,
        .ip_dst = ip_dst,
        .sport = std.mem.readInt(u16, frame[tcp + TCP_OFF_SPORT ..][0..2], .big),
        .dport = std.mem.readInt(u16, frame[tcp + TCP_OFF_DPORT ..][0..2], .big),
        .seq = std.mem.readInt(u32, frame[tcp + TCP_OFF_SEQ ..][0..4], .big),
        .ack = std.mem.readInt(u32, frame[tcp + TCP_OFF_ACK ..][0..4], .big),
        .flags = frame[tcp + TCP_OFF_FLAGS],
        .payload = payload,
    };
}

pub fn connKey(ip: u32, port: u16) u64 {
    return (@as(u64, ip) << 16) | port;
}

fn keyIp(key: u64) u32 {
    return @intCast(key >> 16);
}

fn keyPort(key: u64) u16 {
    return @truncate(key);
}

const nil: u16 = 0xffff;

pub fn ConnTable(comptime cap: u16) type {
    std.debug.assert(cap < nil);
    return struct {
        const Self = @This();

        pub const Node = struct {
            key: u64 = 0,
            our_port: u16 = 0,
            sent_len: u16 = 0,
            server_isn: u32 = 0,
            deadline: u64 = 0,
            next: u16 = nil,
        };

        buckets: [cap]u16 = @splat(nil),
        pool: [cap]Node = @splat(.{}),
        free_head: u16,
        count: u16 = 0,
        seed: u64 = 0,

        pub fn init(seed: u64) Self {
            var self = Self{ .free_head = 0, .seed = seed };
            var i: u16 = 0;
            while (i < cap) : (i += 1) {
                self.pool[i].next = if (i + 1 < cap) i + 1 else nil;
            }
            return self;
        }

        fn bucketOf(self: *const Self, key: u64) usize {
            const mixed = (key ^ self.seed ^ (key >> 17)) *% 0x9e3779b97f4a7c15;
            return @intCast((mixed >> 40) % cap);
        }

        pub fn get(self: *Self, key: u64) ?*Node {
            var idx = self.buckets[self.bucketOf(key)];
            while (idx != nil) : (idx = self.pool[idx].next) {
                if (self.pool[idx].key == key) return &self.pool[idx];
            }
            return null;
        }

        pub fn insert(self: *Self, key: u64, our_port: u16, server_isn: u32, deadline: u64) bool {
            if (self.get(key)) |node| {
                node.our_port = our_port;
                node.server_isn = server_isn;
                node.deadline = deadline;
                return true;
            }
            if (self.free_head == nil) return false;
            const idx = self.free_head;
            self.free_head = self.pool[idx].next;
            const b = self.bucketOf(key);
            self.pool[idx] = .{ .key = key, .our_port = our_port, .server_isn = server_isn, .deadline = deadline, .next = self.buckets[b] };
            self.buckets[b] = idx;
            self.count += 1;
            return true;
        }

        pub fn remove(self: *Self, key: u64) bool {
            const b = self.bucketOf(key);
            var idx = self.buckets[b];
            var prev: u16 = nil;
            while (idx != nil) {
                if (self.pool[idx].key == key) {
                    if (prev == nil) self.buckets[b] = self.pool[idx].next else self.pool[prev].next = self.pool[idx].next;
                    self.pool[idx].next = self.free_head;
                    self.free_head = idx;
                    self.count -= 1;
                    return true;
                }
                prev = idx;
                idx = self.pool[idx].next;
            }
            return false;
        }

        pub fn retain(self: *Self, ctx: anytype) void {
            var b: usize = 0;
            while (b < cap) : (b += 1) {
                var idx = self.buckets[b];
                var prev: u16 = nil;
                while (idx != nil) {
                    const nx = self.pool[idx].next;
                    if (ctx.keep(&self.pool[idx])) {
                        prev = idx;
                    } else {
                        if (prev == nil) self.buckets[b] = nx else self.pool[prev].next = nx;
                        self.pool[idx].next = self.free_head;
                        self.free_head = idx;
                        self.count -= 1;
                    }
                    idx = nx;
                }
            }
        }
    };
}

pub const Finding = struct {
    ip: u32,
    port: u16,
    info: probe.ServiceInfo,
};

pub const Sender = struct {
    ctx: *anyopaque,
    vtable: *const Vtable,

    pub const Vtable = struct {
        send: *const fn (*anyopaque, []const u8) void,
    };

    pub fn send(self: Sender, frame: []const u8) void {
        self.vtable.send(self.ctx, frame);
    }
};

pub const Sink = struct {
    ctx: *anyopaque,
    vtable: *const Vtable,

    pub const Vtable = struct {
        emit: *const fn (*anyopaque, Finding) void,
    };

    pub fn emit(self: Sink, f: Finding) void {
        self.vtable.emit(self.ctx, f);
    }
};

pub const Config = struct {
    cookie: cookie.Cookie,
    our_ip: u32,
    src_mac: [6]u8,
    gw_mac: [6]u8,
    ttl: u8,
    banner_wait_ns: u64 = default_banner_wait_ns,
};

const F_FIN: u8 = packet.TcpFlag.fin;
const F_SYN: u8 = packet.TcpFlag.syn;
const F_RST: u8 = packet.TcpFlag.rst;
const F_PSH: u8 = packet.TcpFlag.psh;
const F_ACK: u8 = packet.TcpFlag.ack;

pub const Engine = struct {
    const Table = ConnTable(default_capacity);

    cfg: Config,
    table: Table,
    accepting: bool = true,
    banners: std.atomic.Value(u64) = .{ .raw = 0 },
    probed: std.atomic.Value(u64) = .{ .raw = 0 },
    drops: std.atomic.Value(u64) = .{ .raw = 0 },

    pub fn init(cfg: Config) Engine {
        const seed = cfg.cookie.generate(0, 0, 0, 0);
        return .{ .cfg = cfg, .table = Table.init(seed) };
    }

    fn sendSegment(self: *Engine, sender: Sender, dst_ip: u32, dst_port: u16, src_port: u16, seq: u32, ack: u32, flags: u8, payload: []const u8) void {
        var buf: [segment.max_len]u8 = undefined;
        const n = segment.build(&buf, .{
            .src_mac = self.cfg.src_mac,
            .dst_mac = self.cfg.gw_mac,
            .src_ip = self.cfg.our_ip,
            .dst_ip = dst_ip,
            .src_port = src_port,
            .dst_port = dst_port,
            .seq = seq,
            .ack = ack,
            .flags = flags,
            .ttl = self.cfg.ttl,
            .payload = payload,
        });
        sender.send(buf[0..n]);
    }

    fn onSynAck(self: *Engine, v: View, key: u64, now_ns: u64, sender: Sender) void {
        const our_port = v.dport;
        const c = self.cfg.cookie.seq(v.ip_src, v.sport, self.cfg.our_ip, our_port);
        if (v.ack != c +% 1) return;

        const payload = probe.probeFor(v.sport);
        if (self.table.get(key) == null) {
            if (!self.accepting) return;
            if (!self.table.insert(key, our_port, v.seq, now_ns +% self.cfg.banner_wait_ns)) {
                _ = self.drops.fetchAdd(1, .monotonic);
                return;
            }
            self.table.get(key).?.sent_len = @intCast(payload.len);
            _ = self.probed.fetchAdd(1, .monotonic);
        }

        const flags: u8 = if (payload.len > 0) F_PSH | F_ACK else F_ACK;
        self.sendSegment(sender, v.ip_src, v.sport, our_port, c +% 1, v.seq +% 1, flags, payload);
    }

    fn onData(self: *Engine, v: View, key: u64, sender: Sender, sink: Sink) void {
        const node = self.table.get(key) orelse return;
        if (v.dport != node.our_port) return;
        if (v.seq != node.server_isn +% 1) return;
        const our_port = node.our_port;

        var si: probe.ServiceInfo = .{};
        probe.classify(v.payload, &si);
        sink.emit(.{ .ip = v.ip_src, .port = v.sport, .info = si });
        _ = self.banners.fetchAdd(1, .monotonic);

        const c = self.cfg.cookie.seq(v.ip_src, v.sport, self.cfg.our_ip, our_port);
        const our_seq = c +% 1 +% node.sent_len;
        const their_next = v.seq +% @as(u32, @intCast(v.payload.len));
        self.sendSegment(sender, v.ip_src, v.sport, our_port, our_seq, their_next, F_RST | F_ACK, "");
        _ = self.table.remove(key);
    }

    pub fn onFrame(self: *Engine, frame: []const u8, now_ns: u64, sender: Sender, sink: Sink) void {
        const v = parse(frame) orelse return;
        if (v.ip_dst != self.cfg.our_ip) return;
        const key = connKey(v.ip_src, v.sport);

        const syn = (v.flags & F_SYN) != 0;
        const ack = (v.flags & F_ACK) != 0;
        const rst = (v.flags & F_RST) != 0;
        const fin = (v.flags & F_FIN) != 0;

        if (syn and ack and !rst) {
            self.onSynAck(v, key, now_ns, sender);
        } else if (ack and !syn and !rst and v.payload.len > 0) {
            self.onData(v, key, sender, sink);
        } else if (rst or fin) {
            _ = self.table.remove(key);
        }
    }

    const Sweep = struct {
        engine: *Engine,
        sender: Sender,
        now_ns: u64,

        fn keep(self: *const Sweep, node: *Table.Node) bool {
            const cfg = &self.engine.cfg;
            const ip = keyIp(node.key);
            const port = keyPort(node.key);
            const next_seq = cfg.cookie.seq(ip, port, cfg.our_ip, node.our_port) +% 1 +% node.sent_len;
            if (node.deadline <= self.now_ns) {
                self.engine.sendSegment(self.sender, ip, port, node.our_port, next_seq, 0, F_RST, "");
                return false;
            }
            const follow_up = probe.followUpFor(port);
            if (follow_up.len > 0 and node.sent_len == 0 and node.deadline <= self.now_ns + cfg.banner_wait_ns / 2) {
                self.engine.sendSegment(self.sender, ip, port, node.our_port, next_seq, node.server_isn +% 1, F_PSH | F_ACK, follow_up);
                node.sent_len = @intCast(follow_up.len);
            }
            return true;
        }
    };

    pub fn sweep(self: *Engine, now_ns: u64, sender: Sender) void {
        self.table.retain(&Sweep{ .engine = self, .sender = sender, .now_ns = now_ns });
    }

    pub fn flushAll(self: *Engine, sender: Sender) void {
        self.sweep(std.math.maxInt(u64), sender);
    }

    pub fn inFlight(self: *const Engine) u16 {
        return self.table.count;
    }
};

const POLL_TICK_MS: i32 = 100;

fn sendRaw(ctx: *anyopaque, frame: []const u8) void {
    const socket: *rawsock.Socket = @ptrCast(@alignCast(ctx));
    socket.send(frame);
}

const raw_vtable = Sender.Vtable{ .send = sendRaw };

pub fn rawSender(socket: *rawsock.Socket) Sender {
    return .{ .ctx = socket, .vtable = &raw_vtable };
}

const RECV_BUF_LEN: usize = 2048;

pub fn run(
    engine: *Engine,
    source: anytype,
    sender: Sender,
    sink: Sink,
    clock: anytype,
    tx_done: *const std.atomic.Value(bool),
    stopped: *const std.atomic.Value(bool),
    drain_window_ns: u64,
) void {
    var buf: [RECV_BUF_LEN]u8 = undefined;
    var drain_anchor: ?u64 = null;
    var last_sweep: u64 = clock.now();
    const sweep_interval_ns: u64 = 50 * std.time.ns_per_ms;

    while (!stopped.load(.monotonic)) {
        if (tx_done.load(.acquire)) {
            const now = clock.now();
            if (drain_anchor == null) drain_anchor = now;
            engine.accepting = now < drain_anchor.? + drain_window_ns;
            if (!engine.accepting and engine.inFlight() == 0) break;
        }

        if (source.recv(&buf, POLL_TICK_MS)) |n| engine.onFrame(buf[0..n], clock.now(), sender, sink);
        const sweep_now = clock.now();
        if (sweep_now -| last_sweep >= sweep_interval_ns) {
            engine.sweep(sweep_now, sender);
            last_sweep = sweep_now;
        }
    }

    engine.flushAll(sender);
}

// ---- tests ----

const test_key = [16]u8{
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
};

const our_ip: u32 = 0x0a000001;
const our_mac = [6]u8{ 0x02, 0, 0, 0, 0, 0x01 };
const gw_mac = [6]u8{ 0x02, 0, 0, 0, 0, 0x02 };
const server_ip: u32 = 0xac200002;

const test_ttl: u8 = 128;

fn testCfg() Config {
    return .{ .cookie = cookie.Cookie.init(test_key), .our_ip = our_ip, .src_mac = our_mac, .gw_mac = gw_mac, .ttl = test_ttl };
}

const FakeSender = struct {
    frames: std.ArrayList([]u8),
    allocator: std.mem.Allocator,

    fn init(allocator: std.mem.Allocator) FakeSender {
        return .{ .frames = .empty, .allocator = allocator };
    }

    fn deinit(self: *FakeSender) void {
        for (self.frames.items) |f| self.allocator.free(f);
        self.frames.deinit(self.allocator);
    }

    fn sendImpl(ctx: *anyopaque, frame: []const u8) void {
        const self: *FakeSender = @ptrCast(@alignCast(ctx));
        const copy = self.allocator.dupe(u8, frame) catch return;
        self.frames.append(self.allocator, copy) catch {};
    }

    const vtable = Sender.Vtable{ .send = sendImpl };

    fn sender(self: *FakeSender) Sender {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

const FakeSink = struct {
    findings: std.ArrayList(Finding),
    allocator: std.mem.Allocator,

    fn init(allocator: std.mem.Allocator) FakeSink {
        return .{ .findings = .empty, .allocator = allocator };
    }

    fn deinit(self: *FakeSink) void {
        self.findings.deinit(self.allocator);
    }

    fn emitImpl(ctx: *anyopaque, f: Finding) void {
        const self: *FakeSink = @ptrCast(@alignCast(ctx));
        self.findings.append(self.allocator, f) catch {};
    }

    const vtable = Sink.Vtable{ .emit = emitImpl };

    fn sink(self: *FakeSink) Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

fn frameFrom(ip: u32, buf: *[segment.max_len]u8, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: []const u8) []const u8 {
    const n = segment.build(buf, .{
        .src_mac = gw_mac,
        .dst_mac = our_mac,
        .src_ip = ip,
        .dst_ip = our_ip,
        .src_port = sport,
        .dst_port = dport,
        .seq = seq,
        .ack = ack,
        .flags = flags,
        .payload = payload,
    });
    return buf[0..n];
}

fn buildServerFrame(buf: *[segment.max_len]u8, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: []const u8) []const u8 {
    return frameFrom(server_ip, buf, sport, dport, seq, ack, flags, payload);
}

test "ConnTable inserts, finds, removes, and reports full" {
    var t = ConnTable(4).init(0);
    try std.testing.expect(t.insert(connKey(1, 10), 40000, 0x1000, 100));
    try std.testing.expect(t.insert(connKey(2, 20), 40001, 0x2000, 200));
    try std.testing.expect(t.insert(connKey(3, 30), 40002, 0x3000, 300));
    try std.testing.expect(t.insert(connKey(4, 40), 40003, 0x4000, 400));
    try std.testing.expect(!t.insert(connKey(5, 50), 40004, 0x5000, 500));

    try std.testing.expect(t.get(connKey(2, 20)) != null);
    try std.testing.expectEqual(@as(u16, 40001), t.get(connKey(2, 20)).?.our_port);
    try std.testing.expect(t.remove(connKey(2, 20)));
    try std.testing.expect(t.get(connKey(2, 20)) == null);
    try std.testing.expect(t.insert(connKey(5, 50), 40004, 0x5000, 500));
    try std.testing.expectEqual(@as(u16, 4), t.count);
}

const After = struct {
    now: u64,
    fn keep(self: *const After, node: *ConnTable(8).Node) bool {
        return node.deadline > self.now;
    }
};

test "ConnTable retain removes only the entries it is told to drop" {
    var t = ConnTable(8).init(0);
    _ = t.insert(connKey(1, 10), 40000, 0x1000, 100);
    _ = t.insert(connKey(2, 20), 40001, 0x2000, 500);
    _ = t.insert(connKey(3, 30), 40002, 0x3000, 100);
    t.retain(&After{ .now = 300 });
    try std.testing.expectEqual(@as(u16, 1), t.count);
    try std.testing.expect(t.get(connKey(2, 20)) != null);
    try std.testing.expect(t.get(connKey(1, 10)) == null);
}

test "a valid SYN-ACK completes the handshake with an ACK and tracks the connection" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const ck = cookie.Cookie.init(test_key);
    const c = ck.seq(server_ip, 22, our_ip, 40000);

    var buf: [segment.max_len]u8 = undefined;
    const synack = buildServerFrame(&buf, 22, 40000, 0xCAFE0000, c +% 1, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());

    try std.testing.expectEqual(@as(usize, 1), fs.frames.items.len);
    const ackv = parse(fs.frames.items[0]).?;
    try std.testing.expectEqual(@as(u32, c +% 1), ackv.seq);
    try std.testing.expectEqual(@as(u32, 0xCAFE0000 +% 1), ackv.ack);
    try std.testing.expect((ackv.flags & F_ACK) != 0 and (ackv.flags & F_SYN) == 0);
    try std.testing.expectEqual(@as(u16, 1), eng.inFlight());
    try std.testing.expectEqual(@as(u64, 1), eng.probed.load(.monotonic));
}

test "a SYN-ACK with a forged ack is rejected and never tracked" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    var buf: [segment.max_len]u8 = undefined;
    const synack = buildServerFrame(&buf, 22, 40000, 0xCAFE0000, 0xDEADBEEF, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());

    try std.testing.expectEqual(@as(usize, 0), fs.frames.items.len);
    try std.testing.expectEqual(@as(u16, 0), eng.inFlight());
}

test "a data segment on a tracked connection yields a finding and a closing RST" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const ck = cookie.Cookie.init(test_key);
    const c = ck.seq(server_ip, 22, our_ip, 40000);

    var b1: [segment.max_len]u8 = undefined;
    const synack = buildServerFrame(&b1, 22, 40000, 0xCAFE0000, c +% 1, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());

    var b2: [segment.max_len]u8 = undefined;
    const banner = "SSH-2.0-OpenSSH_9.6p1\r\n";
    const data = buildServerFrame(&b2, 22, 40000, 0xCAFE0001, c +% 1, F_PSH | F_ACK, banner);
    eng.onFrame(data, 1100, fs.sender(), fk.sink());

    try std.testing.expectEqual(@as(usize, 1), fk.findings.items.len);
    const f = fk.findings.items[0];
    try std.testing.expectEqual(server_ip, f.ip);
    try std.testing.expectEqual(@as(u16, 22), f.port);
    try std.testing.expectEqualStrings("ssh", f.info.service);
    try std.testing.expectEqualStrings("OpenSSH_9.6p1", f.info.infoSlice());

    try std.testing.expectEqual(@as(usize, 2), fs.frames.items.len);
    const rstv = parse(fs.frames.items[1]).?;
    try std.testing.expect((rstv.flags & F_RST) != 0);
    try std.testing.expectEqual(@as(u16, 0), eng.inFlight());
    try std.testing.expectEqual(@as(u64, 1), eng.banners.load(.monotonic));
}

test "a data segment with a forged sequence number is rejected (anti-injection)" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const ck = cookie.Cookie.init(test_key);
    const c = ck.seq(server_ip, 22, our_ip, 40000);

    var b1: [segment.max_len]u8 = undefined;
    const synack = buildServerFrame(&b1, 22, 40000, 0xCAFE0000, c +% 1, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());

    var b2: [segment.max_len]u8 = undefined;
    const forged = buildServerFrame(&b2, 22, 40000, 0xDEADBEEF, c +% 1, F_PSH | F_ACK, "SSH-2.0-EVIL_INJECTED\r\n");
    eng.onFrame(forged, 1100, fs.sender(), fk.sink());

    try std.testing.expectEqual(@as(usize, 0), fk.findings.items.len);
    try std.testing.expectEqual(@as(u16, 1), eng.inFlight());

    var b3: [segment.max_len]u8 = undefined;
    const genuine = buildServerFrame(&b3, 22, 40000, 0xCAFE0001, c +% 1, F_PSH | F_ACK, "SSH-2.0-RealBanner\r\n");
    eng.onFrame(genuine, 1200, fs.sender(), fk.sink());
    try std.testing.expectEqual(@as(usize, 1), fk.findings.items.len);
    try std.testing.expectEqualStrings("ssh", fk.findings.items[0].info.service);
    try std.testing.expectEqualStrings("RealBanner", fk.findings.items[0].info.infoSlice());
}

test "a data segment for an untracked connection is ignored" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    var buf: [segment.max_len]u8 = undefined;
    const data = buildServerFrame(&buf, 22, 40000, 0xCAFE0001, 0x1234, F_PSH | F_ACK, "hello");
    eng.onFrame(data, 1100, fs.sender(), fk.sink());

    try std.testing.expectEqual(@as(usize, 0), fk.findings.items.len);
    try std.testing.expectEqual(@as(usize, 0), fs.frames.items.len);
}

test "an HTTP port sends a GET probe on the completing ACK" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const ck = cookie.Cookie.init(test_key);
    const c = ck.seq(server_ip, 80, our_ip, 40000);

    var buf: [segment.max_len]u8 = undefined;
    const synack = buildServerFrame(&buf, 80, 40000, 0x1000, c +% 1, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());

    const ackv = parse(fs.frames.items[0]).?;
    try std.testing.expect((ackv.flags & F_PSH) != 0);
    try std.testing.expect(std.mem.indexOf(u8, ackv.payload, "GET /") != null);
}

test "a port that stays silent is asked for a web page before its connection expires" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const c = cookie.Cookie.init(test_key).seq(server_ip, 9090, our_ip, 40000);
    var buf: [segment.max_len]u8 = undefined;
    eng.onFrame(buildServerFrame(&buf, 9090, 40000, 0x1000, c +% 1, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());

    eng.sweep(default_banner_wait_ns / 2 - 1, fs.sender());
    try std.testing.expectEqual(@as(usize, 1), fs.frames.items.len);
    eng.sweep(default_banner_wait_ns / 2, fs.sender());
    eng.sweep(default_banner_wait_ns / 2 + 1, fs.sender());
    try std.testing.expectEqual(@as(usize, 2), fs.frames.items.len);
    const get = parse(fs.frames.items[1]).?;
    try std.testing.expectEqualStrings(probe.http_get, get.payload);
    try std.testing.expectEqual(c +% 1, get.seq);
    try std.testing.expectEqual(@as(u32, 0x1001), get.ack);

    eng.onFrame(buildServerFrame(&buf, 9090, 40000, 0x1001, c +% 1, F_PSH | F_ACK, "HTTP/1.0 200 OK\r\n"), default_banner_wait_ns - 1, fs.sender(), fk.sink());
    try std.testing.expectEqualStrings("http", fk.findings.items[0].info.service);
    const rst = parse(fs.frames.items[2]).?;
    try std.testing.expect((rst.flags & F_RST) != 0);
    try std.testing.expectEqual(c +% 1 +% @as(u32, probe.http_get.len), rst.seq);
}

test "a port where a printer may listen is sent no data" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const c = cookie.Cookie.init(test_key).seq(server_ip, 9100, our_ip, 40000);
    var buf: [segment.max_len]u8 = undefined;
    eng.onFrame(buildServerFrame(&buf, 9100, 40000, 0x1000, c +% 1, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());
    eng.sweep(default_banner_wait_ns / 2, fs.sender());
    eng.sweep(default_banner_wait_ns, fs.sender());

    try std.testing.expectEqual(@as(usize, 2), fs.frames.items.len);
    for (fs.frames.items, [_]u8{ F_ACK, F_RST }) |frame, flags| {
        const sent = parse(frame).?;
        try std.testing.expectEqual(flags, sent.flags);
        try std.testing.expectEqualStrings("", sent.payload);
    }
}

test "every segment of the banner phase carries the configured TTL" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    var buf: [segment.max_len]u8 = undefined;
    for ([_]u16{ 22, 9090 }) |port| {
        const c = cookie.Cookie.init(test_key).seq(server_ip, port, our_ip, 40000);
        eng.onFrame(buildServerFrame(&buf, port, 40000, 0x1000, c +% 1, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());
    }
    const c = cookie.Cookie.init(test_key).seq(server_ip, 22, our_ip, 40000);
    eng.onFrame(buildServerFrame(&buf, 22, 40000, 0x1001, c +% 1, F_PSH | F_ACK, "SSH-2.0-x\r\n"), 1, fs.sender(), fk.sink());
    eng.sweep(default_banner_wait_ns / 2, fs.sender());
    eng.flushAll(fs.sender());

    try std.testing.expectEqual(@as(usize, 5), fs.frames.items.len);
    for (fs.frames.items) |frame| try std.testing.expectEqual(test_ttl, frame[ETH_HDR_LEN + 8]);
}

test "a port that was sent a probe is not asked twice" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    const c = cookie.Cookie.init(test_key).seq(server_ip, 443, our_ip, 40000);
    var buf: [segment.max_len]u8 = undefined;
    eng.onFrame(buildServerFrame(&buf, 443, 40000, 0x1000, c +% 1, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());
    try std.testing.expect(probe.isTls(parse(fs.frames.items[0]).?.payload));
    eng.sweep(default_banner_wait_ns / 2, fs.sender());
    try std.testing.expectEqual(@as(usize, 1), fs.frames.items.len);
}

test "the handshake completes when the cookie is 0xFFFFFFFF" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    const ip: u32 = 0x0882cee2;
    try std.testing.expectEqual(@as(u32, 0xFFFFFFFF), cookie.Cookie.init(test_key).seq(ip, 8, our_ip, 40000));
    var eng = Engine.init(testCfg());
    var buf: [segment.max_len]u8 = undefined;
    eng.onFrame(frameFrom(ip, &buf, 8, 40000, 0xFFFFFFFF, 0, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());
    eng.onFrame(frameFrom(ip, &buf, 8, 40000, 0, 0, F_PSH | F_ACK, "SSH-2.0-x\r\n"), 1, fs.sender(), fk.sink());
    try std.testing.expectEqual(@as(usize, 1), fk.findings.items.len);
    const ack = parse(fs.frames.items[0]).?;
    try std.testing.expectEqual(@as(u32, 0), ack.seq);
    try std.testing.expectEqual(@as(u32, 0), ack.ack);
}

test "connections beyond the table's capacity are dropped and counted" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    const ck = cookie.Cookie.init(test_key);
    var eng = Engine.init(testCfg());
    var buf: [segment.max_len]u8 = undefined;
    for (0..@as(usize, default_capacity) + 3) |i| {
        const ip = server_ip + @as(u32, @intCast(i));
        const ack = ck.seq(ip, 22, our_ip, 40000) +% 1;
        eng.onFrame(frameFrom(ip, &buf, 22, 40000, 0x1000, ack, F_SYN | F_ACK, ""), 0, fs.sender(), fk.sink());
    }
    try std.testing.expectEqual(default_capacity, eng.inFlight());
    try std.testing.expectEqual(@as(u64, 3), eng.drops.load(.monotonic));
    try std.testing.expectEqual(@as(usize, default_capacity), fs.frames.items.len);
}

test "an expired connection is swept with a RST" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();

    var eng = Engine.init(testCfg());
    const ck = cookie.Cookie.init(test_key);
    const c = ck.seq(server_ip, 22, our_ip, 40000);
    var buf: [segment.max_len]u8 = undefined;
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();
    const synack = buildServerFrame(&buf, 22, 40000, 0xCAFE0000, c +% 1, F_SYN | F_ACK, "");
    eng.onFrame(synack, 1000, fs.sender(), fk.sink());
    try std.testing.expectEqual(@as(u16, 1), eng.inFlight());

    eng.sweep(1000 + default_banner_wait_ns + 1, fs.sender());
    try std.testing.expectEqual(@as(u16, 0), eng.inFlight());
    const rstv = parse(fs.frames.items[fs.frames.items.len - 1]).?;
    try std.testing.expect((rstv.flags & F_RST) != 0);
}

const Tarpit = struct {
    const first_port: u16 = 80;
    const answers_from = [_]u64{ 0, 1300 * std.time.ns_per_ms, 2600 * std.time.ns_per_ms };
    const repeat_ns: u64 = std.time.ns_per_s;
    const patience_ns: u64 = std.time.ns_per_min;

    now_ns: u64 = 0,
    due_ns: [answers_from.len]u64 = answers_from,
    stopped: std.atomic.Value(bool) = .init(false),

    fn now(self: *const Tarpit) u64 {
        return self.now_ns;
    }

    fn recv(self: *Tarpit, buf: []u8, timeout_ms: i32) ?usize {
        if (self.now_ns > patience_ns) self.stopped.store(true, .monotonic);
        const next = std.mem.indexOfMin(u64, &self.due_ns);
        const timeout_ns = self.now_ns + @as(u64, @intCast(timeout_ms)) * std.time.ns_per_ms;
        self.now_ns = @min(timeout_ns, @max(self.now_ns, self.due_ns[next]));
        if (self.due_ns[next] > self.now_ns) return null;
        self.due_ns[next] += repeat_ns;
        const port = first_port + @as(u16, @intCast(next));
        const ack = cookie.Cookie.init(test_key).seq(server_ip, port, our_ip, 40000) +% 1;
        return buildServerFrame(buf[0..segment.max_len], port, 40000, 0x1000, ack, F_SYN | F_ACK, "").len;
    }
};

test "a target that repeats its SYN-ACK forever does not keep the banner phase running" {
    var fs = FakeSender.init(std.testing.allocator);
    defer fs.deinit();
    var fk = FakeSink.init(std.testing.allocator);
    defer fk.deinit();

    var eng = Engine.init(testCfg());
    var pit = Tarpit{};
    const tx_done = std.atomic.Value(bool).init(true);
    run(&eng, &pit, fs.sender(), fk.sink(), &pit, &tx_done, &pit.stopped, 2 * std.time.ns_per_s);

    const last_deadline = Tarpit.answers_from[1] + default_banner_wait_ns;
    try std.testing.expectEqual(@as(u64, 2), eng.probed.load(.monotonic));
    try std.testing.expect(pit.now_ns >= last_deadline);
    try std.testing.expect(pit.now_ns < last_deadline + std.time.ns_per_s);
}

test "parse strips ethernet padding using the IP total-length field" {
    var frame: [64]u8 = @splat(0);
    std.mem.writeInt(u16, frame[ETH_OFF_TYPE..][0..2], ETHERTYPE_IPV4, .big);
    frame[ETH_HDR_LEN] = 0x45;
    const total_len: u16 = 20 + 20 + 3;
    std.mem.writeInt(u16, frame[ETH_HDR_LEN + IP_OFF_TOTAL_LEN ..][0..2], total_len, .big);
    frame[ETH_HDR_LEN + IP_OFF_PROTO] = IPPROTO_TCP;
    std.mem.writeInt(u32, frame[ETH_HDR_LEN + IP_OFF_SRC ..][0..4], server_ip, .big);
    std.mem.writeInt(u32, frame[ETH_HDR_LEN + IP_OFF_DST ..][0..4], our_ip, .big);
    const tcp = ETH_HDR_LEN + IP_MIN_IHL;
    frame[tcp + TCP_OFF_DATAOFF] = 0x50;
    frame[tcp + TCP_MIN_LEN] = 'a';
    frame[tcp + TCP_MIN_LEN + 1] = 'b';
    frame[tcp + TCP_MIN_LEN + 2] = 'c';

    const v = parse(&frame).?;
    try std.testing.expectEqualStrings("abc", v.payload);
}
