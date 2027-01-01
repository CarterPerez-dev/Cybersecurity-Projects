// ©AngelaMos | 2026
// util.zig
//
// Pads a text with spaces to the fixed length of a Cryptoki field

pub fn padded(comptime n: usize, comptime s: []const u8) [n]u8 {
    if (s.len > n) @compileError("padded: source string longer than field width");
    var out: [n]u8 = undefined;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        out[i] = if (i < s.len) s[i] else ' ';
    }
    return out;
}
