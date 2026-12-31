// ©AngelaMos | 2026
// nftables.zig
//
// Packet filter rule that stops the kernel from resetting our connections
//
// The kernel knows nothing of a connection that raw frames open, so it answers the
// SYN-ACK with a RST. RstGuard drops the resets that leave from the IPv4 address and
// the ports of a scan. Its table belongs to the netlink socket, so the rule is gone
// when the process ends, even after a SIGKILL. This takes Linux 5.12 or newer and
// CAP_NET_ADMIN. An nft program called from here would need that capability too.
//
// Key exports:
//   RstGuard - install() and remove()
//   explain - why the rule could not be installed
//
// Connects to:
//   scancmd.zig, txcmd.zig - install it for --suppress-rst, a scan also for --banners
//   netlink.zig - Request for the batch, Socket as the owner of the table

const std = @import("std");
const linux = std.os.linux;
const netlink = @import("netlink");

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

const NFT_TABLE_F_OWNER: u32 = 2;
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NFT_META_L4PROTO: u32 = 16;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_LTE: u32 = 3;
const NFT_CMP_GTE: u32 = 5;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_IP_PRI_FILTER: u32 = 0;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

const ip_off_src: u32 = 12;
const tcp_off_src_port: u32 = 0;
const tcp_off_flags: u32 = 13;
const ip_proto_tcp: u8 = 6;
const tcp_flag_rst: u8 = 0x04;

const chain_name = "output";
const acknowledged_messages: usize = 3;

const GenMsg = extern struct { family: u8, version: u8 = 0, resource: u16 = 0 };

pub const Error = error{ NeedCapNetAdmin, Unsupported, NetlinkFailed, RuleRejected };

pub fn explain(e: Error) []const u8 {
    return switch (e) {
        error.NeedCapNetAdmin => "it needs CAP_NET_ADMIN",
        error.Unsupported => "it needs nf_tables and Linux 5.12 or newer",
        error.NetlinkFailed => "the kernel's packet filter did not answer",
        error.RuleRejected => "the kernel's packet filter refused the rule",
    };
}

const Batch = struct {
    request: netlink.Request = .{},

    fn begin(self: *Batch, message: u16, flags: u16) void {
        const header = GenMsg{ .family = linux.AF.INET };
        const kind: linux.NetlinkMessageType = @fromBackingInt(NFNL_SUBSYS_NFTABLES << 8 | message);
        self.request.begin(kind, linux.NLM_F_CREATE | linux.NLM_F_ACK | flags, std.mem.asBytes(&header));
    }

    fn fence(self: *Batch, message: u16) void {
        const header = GenMsg{ .family = 0, .resource = std.mem.nativeToBig(u16, NFNL_SUBSYS_NFTABLES) };
        self.request.begin(@fromBackingInt(message), 0, std.mem.asBytes(&header));
    }

    fn text(self: *Batch, kind: u16, value: [:0]const u8) void {
        self.request.attr(kind, value[0 .. value.len + 1]);
    }

    fn number(self: *Batch, kind: u16, value: u32) void {
        self.request.attr(kind, &std.mem.toBytes(std.mem.nativeToBig(u32, value)));
    }

    fn data(self: *Batch, kind: u16, value: []const u8) void {
        const at = self.request.open(kind);
        self.request.attr(NFTA_DATA_VALUE, value);
        self.request.close(at);
    }

    const Expression = struct { element: usize, body: usize };

    fn open(self: *Batch, name: [:0]const u8) Expression {
        const element = self.request.open(NFTA_LIST_ELEM);
        self.text(NFTA_EXPR_NAME, name);
        return .{ .element = element, .body = self.request.open(NFTA_EXPR_DATA) };
    }

    fn close(self: *Batch, expression: Expression) void {
        self.request.close(expression.body);
        self.request.close(expression.element);
    }

    fn loadProtocol(self: *Batch) void {
        const meta = self.open("meta");
        self.number(NFTA_META_DREG, NFT_REG_1);
        self.number(NFTA_META_KEY, NFT_META_L4PROTO);
        self.close(meta);
    }

    fn load(self: *Batch, base: u32, offset: u32, len: u32) void {
        const payload = self.open("payload");
        self.number(NFTA_PAYLOAD_DREG, NFT_REG_1);
        self.number(NFTA_PAYLOAD_BASE, base);
        self.number(NFTA_PAYLOAD_OFFSET, offset);
        self.number(NFTA_PAYLOAD_LEN, len);
        self.close(payload);
    }

    fn mask(self: *Batch, bits: u8) void {
        const bitwise = self.open("bitwise");
        self.number(NFTA_BITWISE_SREG, NFT_REG_1);
        self.number(NFTA_BITWISE_DREG, NFT_REG_1);
        self.number(NFTA_BITWISE_LEN, 1);
        self.data(NFTA_BITWISE_MASK, &.{bits});
        self.data(NFTA_BITWISE_XOR, &.{0});
        self.close(bitwise);
    }

    fn compare(self: *Batch, op: u32, value: []const u8) void {
        const cmp = self.open("cmp");
        self.number(NFTA_CMP_SREG, NFT_REG_1);
        self.number(NFTA_CMP_OP, op);
        self.data(NFTA_CMP_DATA, value);
        self.close(cmp);
    }

    fn drop(self: *Batch) void {
        const immediate = self.open("immediate");
        self.number(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        const value = self.request.open(NFTA_IMMEDIATE_DATA);
        const verdict = self.request.open(NFTA_DATA_VERDICT);
        self.number(NFTA_VERDICT_CODE, NF_DROP);
        self.request.close(verdict);
        self.request.close(value);
        self.close(immediate);
    }
};

fn dropResets(table: [:0]const u8, src_ip: u32, first_port: u16, last_port: u16) Batch {
    var batch = Batch{};
    batch.fence(NFNL_MSG_BATCH_BEGIN);

    batch.begin(NFT_MSG_NEWTABLE, 0);
    batch.text(NFTA_TABLE_NAME, table);
    batch.number(NFTA_TABLE_FLAGS, NFT_TABLE_F_OWNER);

    batch.begin(NFT_MSG_NEWCHAIN, 0);
    batch.text(NFTA_CHAIN_TABLE, table);
    batch.text(NFTA_CHAIN_NAME, chain_name);
    const hook = batch.request.open(NFTA_CHAIN_HOOK);
    batch.number(NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_OUT);
    batch.number(NFTA_HOOK_PRIORITY, NF_IP_PRI_FILTER);
    batch.request.close(hook);
    batch.number(NFTA_CHAIN_POLICY, NF_ACCEPT);
    batch.text(NFTA_CHAIN_TYPE, "filter");

    batch.begin(NFT_MSG_NEWRULE, linux.NLM_F_APPEND);
    batch.text(NFTA_RULE_TABLE, table);
    batch.text(NFTA_RULE_CHAIN, chain_name);
    const rule = batch.request.open(NFTA_RULE_EXPRESSIONS);
    batch.loadProtocol();
    batch.compare(NFT_CMP_EQ, &.{ip_proto_tcp});
    batch.load(NFT_PAYLOAD_NETWORK_HEADER, ip_off_src, 4);
    batch.compare(NFT_CMP_EQ, &std.mem.toBytes(std.mem.nativeToBig(u32, src_ip)));
    batch.load(NFT_PAYLOAD_TRANSPORT_HEADER, tcp_off_src_port, 2);
    batch.compare(NFT_CMP_GTE, &std.mem.toBytes(std.mem.nativeToBig(u16, first_port)));
    batch.compare(NFT_CMP_LTE, &std.mem.toBytes(std.mem.nativeToBig(u16, last_port)));
    batch.load(NFT_PAYLOAD_TRANSPORT_HEADER, tcp_off_flags, 1);
    batch.mask(tcp_flag_rst);
    batch.compare(NFT_CMP_EQ, &.{tcp_flag_rst});
    batch.drop();
    batch.request.close(rule);

    batch.fence(NFNL_MSG_BATCH_END);
    return batch;
}

pub const RstGuard = struct {
    owner: netlink.Socket,

    pub fn install(src_ip: u32, first_port: u16, last_port: u16) Error!RstGuard {
        const owner = try netlink.Socket.open(linux.NETLINK.NETFILTER);
        errdefer owner.close();

        var name_buf: [32]u8 = undefined;
        const table = std.fmt.bufPrintSentinel(&name_buf, "zingela-{d}", .{linux.getpid()}, 0) catch unreachable;
        const batch = dropResets(table, src_ip, first_port, last_port);
        try owner.send(&batch.request);

        var reply: [4096]u8 = undefined;
        for (0..acknowledged_messages) |_| {
            const verdict = (try owner.receive(&reply)).errorCode() orelse return error.RuleRejected;
            switch (verdict) {
                .SUCCESS => {},
                .PERM, .ACCES => return error.NeedCapNetAdmin,
                .OPNOTSUPP, .INVAL => return error.Unsupported,
                else => return error.RuleRejected,
            }
        }
        return .{ .owner = owner };
    }

    pub fn remove(self: RstGuard) void {
        self.owner.close();
    }
};

test "the batch holds one table, one chain and one rule between its fences" {
    const batch = dropResets("zingela-4194304", 0xffffffff, 40000, 48191);
    const expected = [_]u16{
        NFNL_MSG_BATCH_BEGIN,
        NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWTABLE,
        NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWCHAIN,
        NFNL_SUBSYS_NFTABLES << 8 | NFT_MSG_NEWRULE,
        NFNL_MSG_BATCH_END,
    };
    var rest = batch.request.bytes();
    for (expected) |kind| {
        const message = netlink.parse(rest) orelse return error.Malformed;
        try std.testing.expectEqual(kind, @backingInt(message.kind));
        rest = rest[@sizeOf(linux.nlmsghdr) + message.body.len ..];
    }
    try std.testing.expectEqual(@as(usize, 0), rest.len);
}
