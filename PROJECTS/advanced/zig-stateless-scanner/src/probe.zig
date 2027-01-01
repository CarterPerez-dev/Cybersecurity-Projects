// ©AngelaMos | 2026
// probe.zig
//
// What the banner phase sends to a port, and what the answer says about the service
//
// probeFor() gives an HTTP request for web ports, a ClientHello for TLS ports and
// nothing for the rest, because services such as SSH speak first. followUpFor() is
// for a port that stays silent: an HTTP request, except on 9100 to 9107, where a
// network printer would print it. classify() names the service by its first bytes,
// and turns what a stranger wrote into printable ASCII before anybody sees it.
//
// Key exports:
//   probeFor, followUpFor - the payload for a port
//   classify, ServiceInfo - the service, its version text, and whether it is TLS
//
// Connects to:
//   service.zig - asks what to send, and has each answer named
//   regex.zig - finds the version in a banner

const std = @import("std");
const regex = @import("regex");

pub const max_info: usize = 96;
pub const max_banner: usize = 512;

pub const http_get = "GET / HTTP/1.0\r\n\r\n";

const tls_handshake_record: u8 = 0x16;
const tls_alert_record: u8 = 0x15;
const tls_type_client_hello: u8 = 1;
const tls_1_0 = [_]u8{ 0x03, 0x01 };
const tls_1_2 = [_]u8{ 0x03, 0x03 };
const tls_hello_random = "zingela-tls-detect-probe-0000000";
const tls_no_compression = [_]u8{0x00};
const tls_ext_supported_groups = [_]u8{ 0x00, 0x0a };
const tls_ext_point_formats = [_]u8{ 0x00, 0x0b };
const tls_ext_signature_algorithms = [_]u8{ 0x00, 0x0d };
const tls_point_uncompressed = [_]u8{0x00};

const tls_cipher_suites = [_]u8{
    0xc0, 0x2f, 0xc0, 0x2b, 0xc0, 0x30, 0xc0, 0x2c,
    0xcc, 0xa8, 0xcc, 0xa9, 0x00, 0x9c, 0x00, 0x2f,
};

const tls_groups = [_]u8{ 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18 };

const tls_signature_algorithms = [_]u8{
    0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x08, 0x05, 0x08, 0x06, 0x02, 0x01,
};

fn sized(comptime Len: type, comptime body: []const u8) []const u8 {
    var len: [@divExact(@bitSizeOf(Len), 8)]u8 = undefined;
    std.mem.writeInt(Len, &len, body.len, .big);
    const prefix = len;
    return &prefix ++ body;
}

pub const tls_client_hello: []const u8 = blk: {
    const extensions =
        tls_ext_supported_groups ++ sized(u16, sized(u16, &tls_groups)) ++
        tls_ext_point_formats ++ sized(u16, sized(u8, &tls_point_uncompressed)) ++
        tls_ext_signature_algorithms ++ sized(u16, sized(u16, &tls_signature_algorithms));
    const hello =
        tls_1_2 ++ tls_hello_random ++ sized(u8, "") ++
        sized(u16, &tls_cipher_suites) ++ sized(u8, &tls_no_compression) ++ sized(u16, extensions);
    const handshake = [_]u8{tls_type_client_hello} ++ sized(u24, hello);
    break :blk [_]u8{tls_handshake_record} ++ tls_1_0 ++ sized(u16, handshake);
};

const http_ports = [_]u16{ 80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000 };
const tls_ports = [_]u16{
    443, 465,  563,  636,  853,  989,  990,  992,  993,  994,
    995, 2376, 4443, 5061, 5671, 6443, 8443, 8883, 9443, 10443,
};
const printer_ports = [_]u16{ 9100, 9101, 9102, 9103, 9104, 9105, 9106, 9107 };

pub fn probeFor(port: u16) []const u8 {
    if (std.mem.indexOfScalar(u16, &http_ports, port) != null) return http_get;
    if (std.mem.indexOfScalar(u16, &tls_ports, port) != null) return tls_client_hello;
    return "";
}

pub fn followUpFor(port: u16) []const u8 {
    if (std.mem.indexOfScalar(u16, &printer_ports, port) != null) return "";
    return http_get;
}

pub const ServiceInfo = struct {
    service: []const u8 = "unknown",
    info: [max_info]u8 = @splat(0),
    info_len: usize = 0,
    tls: bool = false,

    pub fn infoSlice(self: *const ServiceInfo) []const u8 {
        return self.info[0..self.info_len];
    }
};

const CompiledRule = struct {
    prefix: []const u8,
    service: []const u8,
    re: ?regex.Regex,
};

fn rule(comptime prefix: []const u8, comptime service: []const u8, comptime pattern: []const u8, comptime flags: regex.Regex.Flags) CompiledRule {
    return .{
        .prefix = prefix,
        .service = service,
        .re = if (pattern.len == 0) null else (regex.Regex.compile(pattern, flags) catch @compileError("probe: bad pattern " ++ pattern)),
    };
}

const rules = blk: {
    @setEvalBranchQuota(400_000);
    break :blk [_]CompiledRule{
        rule("SSH-", "ssh", "^SSH-[\\d.]+-([^\\r\\n]+)", .{}),
        rule("HTTP/", "http", "[Ss]erver:[ \\t]*([^\\r\\n]+)", .{}),
        rule("+OK", "pop3", "^\\+OK ([^\\r\\n]+)", .{}),
        rule("* OK", "imap", "^\\* OK ([^\\r\\n]+)", .{}),
        rule("RFB ", "vnc", "^RFB (\\d+\\.\\d+)", .{}),
        rule("\xff", "telnet", "", .{}),
    };
};

fn startsWith(bytes: []const u8, prefix: []const u8) bool {
    return bytes.len >= prefix.len and std.mem.eql(u8, bytes[0..prefix.len], prefix);
}

pub fn isTls(bytes: []const u8) bool {
    if (bytes.len < 3) return false;
    const content = bytes[0];
    return (content == tls_handshake_record or content == tls_alert_record) and bytes[1] == 0x03 and bytes[2] <= 0x04;
}

fn sanitizeInto(out: *ServiceInfo, src: []const u8) void {
    var n: usize = 0;
    for (src) |c| {
        if (n >= max_info) break;
        out.info[n] = if (c >= 0x20 and c < 0x7f) c else '.';
        n += 1;
    }
    out.info_len = n;
}

fn firstLine(bytes: []const u8) []const u8 {
    const cut = std.mem.indexOfAny(u8, bytes, "\r\n") orelse bytes.len;
    return bytes[0..cut];
}

fn extractInfo(out: *ServiceInfo, re: *const regex.Regex, bytes: []const u8) void {
    var caps: regex.Captures = .{};
    if (re.search(bytes, &caps) != null) {
        if (caps.group(bytes, 1)) |g| sanitizeInto(out, g);
    }
}

fn resolve220(bytes: []const u8) []const u8 {
    if (std.mem.indexOf(u8, bytes, "SMTP") != null or std.mem.indexOf(u8, bytes, "ESMTP") != null) return "smtp";
    if (std.mem.indexOf(u8, bytes, "FTP") != null) return "ftp";
    return "ftp";
}

pub fn classify(bytes: []const u8, out: *ServiceInfo) void {
    out.* = .{};
    if (bytes.len == 0) return;

    if (isTls(bytes)) {
        out.service = "ssl/tls";
        out.tls = true;
        return;
    }

    if (startsWith(bytes, "220-") or startsWith(bytes, "220 ")) {
        out.service = resolve220(bytes);
        sanitizeInto(out, firstLine(bytes));
        return;
    }

    for (rules) |r| {
        if (!startsWith(bytes, r.prefix)) continue;
        out.service = r.service;
        if (r.re) |*re| extractInfo(out, re, bytes) else sanitizeInto(out, firstLine(bytes));
        return;
    }

    out.service = "unknown";
    sanitizeInto(out, firstLine(bytes));
}

// ---- tests ----

test "probeFor sends a GET on web ports, a ClientHello on TLS ports and nothing elsewhere" {
    try std.testing.expectEqualStrings(http_get, probeFor(80));
    try std.testing.expectEqualStrings(http_get, probeFor(8080));
    try std.testing.expectEqualStrings(tls_client_hello, probeFor(443));
    try std.testing.expectEqualStrings(tls_client_hello, probeFor(993));
    try std.testing.expectEqualStrings("", probeFor(22));
}

test "a port that stays silent gets a GET, unless a printer may be listening" {
    for ([_]u16{ 22, 9099, 9108 }) |port| try std.testing.expectEqualStrings(http_get, followUpFor(port));
    for (9100..9108) |port| {
        try std.testing.expectEqualStrings("", probeFor(@intCast(port)));
        try std.testing.expectEqualStrings("", followUpFor(@intCast(port)));
    }
}

test "the ClientHello is one TLS record whose nested lengths add up" {
    try std.testing.expect(isTls(tls_client_hello));
    try std.testing.expectEqual(tls_client_hello.len - 5, std.mem.readInt(u16, tls_client_hello[3..5], .big));
    try std.testing.expectEqual(tls_client_hello.len - 9, std.mem.readInt(u24, tls_client_hello[6..9], .big));
    const session_id_at = 11 + 32;
    const suites_at = session_id_at + 1 + tls_client_hello[session_id_at];
    const compression_at = suites_at + 2 + std.mem.readInt(u16, tls_client_hello[suites_at..][0..2], .big);
    const extensions_at = compression_at + 1 + tls_client_hello[compression_at];
    const extensions_len = std.mem.readInt(u16, tls_client_hello[extensions_at..][0..2], .big);
    try std.testing.expectEqual(tls_client_hello.len, extensions_at + 2 + extensions_len);
}

test "SSH banner classifies as ssh and extracts the software string" {
    var si: ServiceInfo = .{};
    classify("SSH-2.0-OpenSSH_9.6p1 Debian-3\r\n", &si);
    try std.testing.expectEqualStrings("ssh", si.service);
    try std.testing.expectEqualStrings("OpenSSH_9.6p1 Debian-3", si.infoSlice());
    try std.testing.expect(!si.tls);
}

test "HTTP response classifies as http and pulls the Server header" {
    var si: ServiceInfo = .{};
    classify("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 5\r\n\r\nhello", &si);
    try std.testing.expectEqualStrings("http", si.service);
    try std.testing.expectEqualStrings("nginx/1.24.0", si.infoSlice());
}

test "SMTP and FTP both greet with 220 but disambiguate by content" {
    var si: ServiceInfo = .{};
    classify("220 mail.example.com ESMTP Postfix\r\n", &si);
    try std.testing.expectEqualStrings("smtp", si.service);
    classify("220 ProFTPD Server ready\r\n", &si);
    try std.testing.expectEqualStrings("ftp", si.service);
}

test "POP3 and IMAP greetings classify by their prefixes" {
    var si: ServiceInfo = .{};
    classify("+OK Dovecot ready.\r\n", &si);
    try std.testing.expectEqualStrings("pop3", si.service);
    try std.testing.expectEqualStrings("Dovecot ready.", si.infoSlice());
    classify("* OK [CAPABILITY IMAP4rev1] Dovecot ready\r\n", &si);
    try std.testing.expectEqualStrings("imap", si.service);
}

test "a TLS record is detected without decrypting it" {
    var si: ServiceInfo = .{};
    classify(&[_]u8{ 0x16, 0x03, 0x03, 0x00, 0x50, 0x02 }, &si);
    try std.testing.expectEqualStrings("ssl/tls", si.service);
    try std.testing.expect(si.tls);
}

test "an unrecognized banner is reported as unknown with its first line" {
    var si: ServiceInfo = .{};
    classify("GARBAGE PROTOCOL v3\r\nsecond line\r\n", &si);
    try std.testing.expectEqualStrings("unknown", si.service);
    try std.testing.expectEqualStrings("GARBAGE PROTOCOL v3", si.infoSlice());
}

test "a hostile banner cannot inject terminal escapes into the info field" {
    var si: ServiceInfo = .{};
    classify("SSH-2.0-\x1b[31mEVIL\x1b[0m\x07\r\n", &si);
    try std.testing.expectEqualStrings("ssh", si.service);
    try std.testing.expect(std.mem.indexOfScalar(u8, si.infoSlice(), 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, si.infoSlice(), 0x07) == null);
    try std.testing.expectEqualStrings(".[31mEVIL.[0m.", si.infoSlice());
}

test "the info field is length-capped even for a very long banner" {
    var si: ServiceInfo = .{};
    var big: [400]u8 = undefined;
    @memcpy(big[0..4], "+OK ");
    @memset(big[4..], 'A');
    classify(&big, &si);
    try std.testing.expectEqualStrings("pop3", si.service);
    try std.testing.expect(si.info_len <= max_info);
}

test "empty input yields the inert default" {
    var si: ServiceInfo = .{};
    classify("", &si);
    try std.testing.expectEqualStrings("unknown", si.service);
    try std.testing.expectEqual(@as(usize, 0), si.info_len);
}
