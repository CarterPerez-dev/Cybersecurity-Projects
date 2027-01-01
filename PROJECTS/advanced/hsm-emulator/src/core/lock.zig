// ©AngelaMos | 2026
// lock.zig
//
// The lock of the module, which works without an std.Io
//
// std.Io.Mutex needs an Io to lock, and C_Initialize takes this lock before there is
// one. std.atomic.Mutex can only try, so lock() keeps trying, and after 64 times it
// lets other threads run before it goes on.
//
// Connects to:
//   state.zig - has the one Lock around the whole module

const std = @import("std");

const spin_limit: usize = 64;

pub const Lock = struct {
    state: std.atomic.Mutex = .unlocked,

    pub fn lock(self: *Lock) void {
        var spins: usize = 0;
        while (!self.state.tryLock()) {
            if (spins < spin_limit) {
                spins += 1;
                std.atomic.spinLoopHint();
            } else {
                spins = 0;
                std.Thread.yield() catch std.atomic.spinLoopHint();
            }
        }
    }

    pub fn tryLock(self: *Lock) bool {
        return self.state.tryLock();
    }

    pub fn unlock(self: *Lock) void {
        self.state.unlock();
    }
};
