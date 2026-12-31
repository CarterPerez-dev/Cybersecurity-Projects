// ©AngelaMos | 2026
// afxdp.zig
//
// Sends raw frames through an AF_XDP socket, with system calls only
//
// The first choice of a build with -Dxdp. open() shares a pool of frames with the
// kernel, and two rings hand them over and give them back. The pool locks 4 MiB. A
// user may usually lock 8 MiB in all, so two scans fit at the same time. The kernel
// needs a moment to release the memory and the queue of a closed socket, which is
// why open() keeps trying for up to a second. Some drivers accept a zero-copy
// socket without an XDP program and then refuse every send. zingela attaches no
// program, so open() sends one empty wakeup to find that out.
//
// Key exports:
//   Backend - the same methods as in afpacket.zig
//   Mode - fastest, which is zero-copy if the driver can do it, or copy
//
// Connects to:
//   packet_io.zig - opens it, and once more in copy mode if the wakeup fails
//   xdp.zig - the rings and the constants of the kernel interface

const std = @import("std");
const netutil = @import("netutil");
const xdp = @import("xdp");
const linux = std.os.linux;

const page = std.heap.page_size_min;
const release_ns: u64 = 1 * std.time.ns_per_s;
const release_poll_ns: u64 = 10 * std.time.ns_per_ms;

pub const Mode = enum { fastest, copy };

pub const OpenError = error{
    NeedCapNetRaw,
    SocketFailed,
    IfIndexFailed,
    UmemAllocFailed,
    UmemRegFailed,
    RingSetupFailed,
    MmapOffsetsFailed,
    RingMmapFailed,
    BindFailed,
    WakeupFailed,
    BadConfig,
    OutOfMemory,
};

pub const Config = struct {
    frame_size: u32 = 2048,
    num_frames: u32 = 2048,
    tx_size: u32 = 2048,
    comp_size: u32 = 2048,
    fill_size: u32 = 2048,
    queue_id: u32 = 0,
};

fn setU32(fd: i32, name: u32, val: u32) OpenError!void {
    var v = val;
    if (linux.errno(linux.setsockopt(fd, xdp.SOL_XDP, name, std.mem.asBytes(&v), @sizeOf(u32))) != .SUCCESS)
        return error.RingSetupFailed;
}

fn mapRing(fd: i32, len: usize, pg: u64) OpenError![]align(page) u8 {
    const rc = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .POPULATE = true }, fd, @intCast(pg));
    if (linux.errno(rc) != .SUCCESS) return error.RingMmapFailed;
    const ptr: [*]align(page) u8 = @ptrFromInt(rc);
    return ptr[0..len];
}

fn ringPtr(comptime T: type, map: []align(page) u8, offset: u64) T {
    return @ptrCast(@alignCast(map.ptr + @as(usize, @intCast(offset))));
}

fn wake(fd: i32) linux.E {
    var dummy: u8 = 0;
    return linux.errno(linux.sendto(fd, @ptrCast(&dummy), 0, linux.MSG.DONTWAIT, null, 0));
}

pub const Backend = struct {
    allocator: std.mem.Allocator,
    fd: i32,
    zerocopy: bool,
    link_down: bool = false,
    refused: u64 = 0,
    frame_size: u32,
    umem: []align(page) u8,
    tx_map: []align(page) u8,
    comp_map: []align(page) u8,
    tx: xdp.Prod,
    comp: xdp.Comp,
    frames: xdp.FrameStack,
    frame_backing: []u64,

    pub fn open(allocator: std.mem.Allocator, ifname: []const u8, mode: Mode, cfg: Config) OpenError!Backend {
        if (!std.math.isPowerOfTwo(cfg.tx_size) or !std.math.isPowerOfTwo(cfg.comp_size) or !std.math.isPowerOfTwo(cfg.fill_size))
            return error.BadConfig;
        if (cfg.frame_size != 2048 and cfg.frame_size != 4096) return error.BadConfig;
        if (cfg.num_frames < cfg.tx_size or cfg.num_frames < cfg.comp_size) return error.BadConfig;

        const rc_sock = linux.socket(xdp.AF_XDP, linux.SOCK.RAW, 0);
        switch (linux.errno(rc_sock)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.NeedCapNetRaw,
            else => return error.SocketFailed,
        }
        const fd: i32 = @intCast(rc_sock);
        errdefer _ = linux.close(fd);
        const ifindex: u32 = @intCast(netutil.ifaceIndex(ifname) catch return error.IfIndexFailed);

        const umem_len: usize = @as(usize, cfg.num_frames) * cfg.frame_size;
        const rc_umem = linux.mmap(null, umem_len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.errno(rc_umem) != .SUCCESS) return error.UmemAllocFailed;
        const umem_ptr: [*]align(page) u8 = @ptrFromInt(rc_umem);
        const umem = umem_ptr[0..umem_len];
        errdefer _ = linux.munmap(umem.ptr, umem.len);

        var reg = xdp.UmemReg{
            .addr = @intFromPtr(umem.ptr),
            .len = umem_len,
            .chunk_size = cfg.frame_size,
            .headroom = 0,
            .flags = 0,
            .tx_metadata_len = 0,
        };
        var clock = netutil.RealClock{};
        const give_up_ns = clock.now() + release_ns;
        while (true) switch (linux.errno(linux.setsockopt(fd, xdp.SOL_XDP, xdp.sockopt.UMEM_REG, std.mem.asBytes(&reg), @sizeOf(xdp.UmemReg)))) {
            .SUCCESS => break,
            .NOBUFS => if (clock.now() < give_up_ns) clock.sleepNs(release_poll_ns) else return error.UmemRegFailed,
            else => return error.UmemRegFailed,
        };

        try setU32(fd, xdp.sockopt.UMEM_FILL_RING, cfg.fill_size);
        try setU32(fd, xdp.sockopt.UMEM_COMPLETION_RING, cfg.comp_size);
        try setU32(fd, xdp.sockopt.TX_RING, cfg.tx_size);

        var off = std.mem.zeroes(xdp.MmapOffsets);
        var off_len: linux.socklen_t = @sizeOf(xdp.MmapOffsets);
        if (linux.errno(linux.getsockopt(fd, xdp.SOL_XDP, xdp.sockopt.MMAP_OFFSETS, std.mem.asBytes(&off), &off_len)) != .SUCCESS)
            return error.MmapOffsetsFailed;

        const comp_len: usize = @as(usize, @intCast(off.cr.desc)) + @as(usize, cfg.comp_size) * @sizeOf(u64);
        const comp_map = try mapRing(fd, comp_len, xdp.pgoff.COMPLETION_RING);
        errdefer _ = linux.munmap(comp_map.ptr, comp_map.len);

        const tx_len: usize = @as(usize, @intCast(off.tx.desc)) + @as(usize, cfg.tx_size) * @sizeOf(xdp.Desc);
        const tx_map = try mapRing(fd, tx_len, xdp.pgoff.TX_RING);
        errdefer _ = linux.munmap(tx_map.ptr, tx_map.len);

        const frame_backing = try allocator.alloc(u64, cfg.num_frames);
        errdefer allocator.free(frame_backing);

        const tx = xdp.Prod{
            .producer = ringPtr(*u32, tx_map, off.tx.producer),
            .consumer = ringPtr(*u32, tx_map, off.tx.consumer),
            .ring = ringPtr([*]xdp.Desc, tx_map, off.tx.desc),
            .mask = cfg.tx_size - 1,
            .size = cfg.tx_size,
        };
        const comp = xdp.Comp{
            .producer = ringPtr(*u32, comp_map, off.cr.producer),
            .consumer = ringPtr(*u32, comp_map, off.cr.consumer),
            .ring = ringPtr([*]u64, comp_map, off.cr.desc),
            .mask = cfg.comp_size - 1,
            .size = cfg.comp_size,
        };

        var sxdp = linux.sockaddr.xdp{
            .flags = xdp.bind_flags.USE_NEED_WAKEUP | @as(u16, if (mode == .copy) xdp.bind_flags.COPY else 0),
            .ifindex = ifindex,
            .queue_id = cfg.queue_id,
            .shared_umem_fd = 0,
        };
        while (true) switch (linux.errno(linux.bind(fd, @ptrCast(&sxdp), @sizeOf(linux.sockaddr.xdp)))) {
            .SUCCESS => break,
            .BUSY => if (clock.now() < give_up_ns) clock.sleepNs(release_poll_ns) else return error.BindFailed,
            .PERM, .ACCES => return error.NeedCapNetRaw,
            else => return error.BindFailed,
        };

        switch (wake(fd)) {
            .SUCCESS, .AGAIN, .BUSY => {},
            else => return error.WakeupFailed,
        }

        var xopt = xdp.Options{ .flags = 0 };
        var xopt_len: linux.socklen_t = @sizeOf(xdp.Options);
        _ = linux.getsockopt(fd, xdp.SOL_XDP, xdp.sockopt.OPTIONS, std.mem.asBytes(&xopt), &xopt_len);

        return .{
            .allocator = allocator,
            .fd = fd,
            .zerocopy = (xopt.flags & xdp.OPTIONS_ZEROCOPY) != 0,
            .frame_size = cfg.frame_size,
            .umem = umem,
            .tx_map = tx_map,
            .comp_map = comp_map,
            .tx = tx,
            .comp = comp,
            .frames = xdp.FrameStack.init(frame_backing, cfg.num_frames, cfg.frame_size),
            .frame_backing = frame_backing,
        };
    }

    pub fn submit(self: *Backend, frame: []const u8) bool {
        if (self.link_down or frame.len > self.frame_size) return false;
        const off = self.frames.pop() orelse return false;
        const slot = self.tx.reserve() orelse {
            self.frames.push(off);
            return false;
        };
        const o: usize = @intCast(off);
        @memcpy(self.umem[o..][0..frame.len], frame);
        self.tx.write(slot, .{ .addr = off, .len = @intCast(frame.len), .options = 0 });
        return true;
    }

    pub fn kick(self: *Backend) void {
        self.tx.publish();
        const outcome = wake(self.fd);
        self.link_down = outcome == .NETDOWN or outcome == .NXIO;
        if (outcome == .BUSY and !self.zerocopy) self.refused += 1;
        const n = self.comp.peek();
        var i: u32 = 0;
        while (i < n) : (i += 1) {
            self.frames.push(self.comp.addrAt(i));
        }
        if (n > 0) self.comp.release(n);
    }

    pub fn pending(self: *const Backend) u64 {
        return self.frame_backing.len - self.frames.available();
    }

    pub fn lost(self: *const Backend) u64 {
        return self.refused;
    }

    pub fn close(self: *Backend) void {
        _ = linux.munmap(self.tx_map.ptr, self.tx_map.len);
        _ = linux.munmap(self.comp_map.ptr, self.comp_map.len);
        _ = linux.munmap(self.umem.ptr, self.umem.len);
        self.allocator.free(self.frame_backing);
        _ = linux.close(self.fd);
    }
};

test "Config rejects non-power-of-two rings and illegal chunk sizes" {
    const bad_ring = Backend.open(std.testing.allocator, "lo", .copy, .{ .tx_size = 1000 });
    try std.testing.expectError(error.BadConfig, bad_ring);
    const bad_chunk = Backend.open(std.testing.allocator, "lo", .copy, .{ .frame_size = 1024 });
    try std.testing.expectError(error.BadConfig, bad_chunk);
    const too_few = Backend.open(std.testing.allocator, "lo", .copy, .{ .num_frames = 512, .tx_size = 2048 });
    try std.testing.expectError(error.BadConfig, too_few);
}
