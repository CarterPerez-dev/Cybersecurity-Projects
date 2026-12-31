// ©AngelaMos | 2026
// dedup.zig
//
// The set of answers seen so far, so that each port is reported once
//
// An open port sends its SYN-ACK several times if nobody acknowledges or resets it.
// Every answer is one 64-bit key in an open-addressed table, which needs no locks
// because a single thread owns it. At 80 percent it doubles: it extends its memory
// and moves the keys inside it, so that no second table is needed. If it cannot
// grow, it fills up, and an answer it has no room for counts as new every time. A
// key with all bits set marks an empty slot, so no caller may insert one.
//
// Connects to:
//   rx.zig - makes the key of an answer and inserts it
//   scancmd.zig - creates one table for ports and one for banners
//   bench.zig - times insert()

const std = @import("std");

const EMPTY: u64 = std.math.maxInt(u64);
const LOAD_NUM: usize = 8;
const LOAD_DEN: usize = 10;
const FMIX64_MUL: u64 = 0xff51afd7ed558ccd;
const FMIX64_SHIFT: u6 = 33;

pub const Dedup = struct {
    allocator: std.mem.Allocator,
    slots: []u64,
    mask: usize,
    len: usize,

    pub fn init(allocator: std.mem.Allocator, capacity_pow2: usize) !Dedup {
        std.debug.assert(capacity_pow2 >= 2 and std.math.isPowerOfTwo(capacity_pow2));
        const slots = try allocator.alloc(u64, capacity_pow2);
        @memset(slots, EMPTY);
        return .{ .allocator = allocator, .slots = slots, .mask = capacity_pow2 - 1, .len = 0 };
    }

    pub fn deinit(self: *Dedup) void {
        self.allocator.free(self.slots);
        self.* = undefined;
    }

    fn mix(k: u64) u64 {
        var x = k;
        x ^= x >> FMIX64_SHIFT;
        x *%= FMIX64_MUL;
        x ^= x >> FMIX64_SHIFT;
        return x;
    }

    fn find(self: *const Dedup, k: u64) usize {
        var i: usize = @intCast(mix(k) & self.mask);
        while (self.slots[i] != EMPTY and self.slots[i] != k) i = (i + 1) & self.mask;
        return i;
    }

    fn grow(self: *Dedup) !void {
        const old_len = self.slots.len;
        self.slots = try self.allocator.realloc(self.slots, old_len * 2);
        self.mask = self.slots.len - 1;
        @memset(self.slots[old_len..], EMPTY);

        const gap = std.mem.indexOfScalar(u64, self.slots, EMPTY).?;
        for (1..old_len) |step| {
            const at = (gap + step) & (old_len - 1);
            const k = self.slots[at];
            self.slots[at] = EMPTY;
            if (k != EMPTY) self.slots[self.find(k)] = k;
        }
    }

    pub fn insert(self: *Dedup, k: u64) bool {
        if ((self.len + 1) * LOAD_DEN > self.slots.len * LOAD_NUM) {
            self.grow() catch {};
        }
        const slot = self.find(k);
        if (self.slots[slot] == k) return false;
        if (self.len < self.mask) {
            self.slots[slot] = k;
            self.len += 1;
        }
        return true;
    }
};

fn key(ip: u32, port: u16) u64 {
    return (@as(u64, ip) << 16) | port;
}

test "first insert is new, second of same key is duplicate" {
    var d = try Dedup.init(std.testing.allocator, 16);
    defer d.deinit();
    try std.testing.expect(d.insert(key(0x08080808, 80)));
    try std.testing.expect(!d.insert(key(0x08080808, 80)));
    try std.testing.expectEqual(@as(usize, 1), d.len);
}

test "same ip different ports are distinct" {
    var d = try Dedup.init(std.testing.allocator, 16);
    defer d.deinit();
    try std.testing.expect(d.insert(key(0x08080808, 80)));
    try std.testing.expect(d.insert(key(0x08080808, 443)));
    try std.testing.expect(!d.insert(key(0x08080808, 80)));
    try std.testing.expectEqual(@as(usize, 2), d.len);
}

test "distinct keys are all retained across growth" {
    var d = try Dedup.init(std.testing.allocator, 4);
    defer d.deinit();
    var i: u32 = 0;
    while (i < 1000) : (i += 1) {
        try std.testing.expect(d.insert(key(0x08080000 + i, 80)));
    }
    try std.testing.expectEqual(@as(usize, 1000), d.len);
    i = 0;
    while (i < 1000) : (i += 1) {
        try std.testing.expect(!d.insert(key(0x08080000 + i, 80)));
    }
    try std.testing.expectEqual(@as(usize, 1000), d.len);
}

test "the table grows in place, without room for a second copy" {
    var room: [1024]u64 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(std.mem.asBytes(&room));
    var d = try Dedup.init(fixed.allocator(), 2);
    for ([_]bool{ true, false }) |is_new| {
        for (0..800) |port| try std.testing.expectEqual(is_new, d.insert(key(0x08080808, @intCast(port))));
    }
    try std.testing.expectEqual(@as(usize, 1024), d.slots.len);
}

test "insert agrees with a hash map on which keys are new, through every growth" {
    var prng = std.Random.DefaultPrng.init(0xDED0);
    const rand = prng.random();
    for (0..200) |_| {
        var d = try Dedup.init(std.testing.allocator, 2);
        defer d.deinit();
        var known = std.AutoHashMap(u64, void).init(std.testing.allocator);
        defer known.deinit();
        for (0..600) |_| {
            const k = rand.uintLessThan(u64, 900);
            const is_new = !(try known.getOrPut(k)).found_existing;
            try std.testing.expectEqual(is_new, d.insert(k));
        }
        try std.testing.expectEqual(@as(usize, known.count()), d.len);
    }
}

test "a table that cannot grow keeps what it knows and lets every other key through" {
    var room: [8]u64 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(std.mem.asBytes(&room));
    var d = try Dedup.init(fixed.allocator(), 8);
    for (0..7) |port| try std.testing.expect(d.insert(key(0x08080808, @intCast(port))));
    for (0..7) |port| try std.testing.expect(!d.insert(key(0x08080808, @intCast(port))));
    for (7..20) |port| try std.testing.expect(d.insert(key(0x08080808, @intCast(port))));
}

test "the all-ones sentinel cannot collide with a real key" {
    const max_key = key(0xffffffff, 0xffff);
    try std.testing.expect(max_key != EMPTY);
    try std.testing.expectEqual(@as(u64, 0x0000ffffffffffff), max_key);
}
