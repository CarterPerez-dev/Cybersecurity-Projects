// ©AngelaMos | 2026
// main.zig
//
// Entry point of zingela
//
// Hands the arguments to the command that comes first: smoke, tx or scan. Without
// arguments, or with --help anywhere among them, it prints the help instead. What
// the command returns is the exit status: 0 for a run that got to its end, 1 for
// one that failed or is incomplete, 2 for a mistake on the command line.
//
// Connects to:
//   scancmd.zig, txcmd.zig, smoke.zig - run() of each command
//   cli.zig - help, version, and the reply to an unknown command
//   options.zig - wantsHelp()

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
