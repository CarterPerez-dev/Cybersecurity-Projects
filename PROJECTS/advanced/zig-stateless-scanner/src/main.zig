// ©AngelaMos | 2026
// main.zig

const std = @import("std");
const cli = @import("cli");
const smoke = @import("smoke");
const txcmd = @import("txcmd");
const scancmd = @import("scancmd");
const options = @import("options");

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len < 2 or options.wantsHelp(args[1..])) {
        try cli.printHelp(io, init.environ_map);
        return 0;
    }
    const cmd = args[1];

    if (std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "-V")) {
        try cli.printVersion(io);
        return 0;
    }
    if (std.mem.eql(u8, cmd, "smoke")) {
        return smoke.run(io, args[2..]);
    }
    if (std.mem.eql(u8, cmd, "tx")) {
        return txcmd.run(io, arena, args[2..]);
    }
    if (std.mem.eql(u8, cmd, "scan")) {
        return scancmd.run(io, init.gpa, arena, args[2..], init.environ_map);
    }
    return cli.refuseCommand(io, cmd);
}
