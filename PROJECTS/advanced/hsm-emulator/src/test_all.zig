// ©AngelaMos | 2026
// test_all.zig
//
// Collects the unit tests of src/core and src/crypto
//
// The tests of a file run if it is imported here. An import in one of these files only
// counts if a test uses it. No test uses env.zig, for example, so a test in there would
// not run. The files in src/api have no unit tests.
//
// Connects to:
//   build.zig - runs this in the test step

test {
    _ = @import("crypto/pin.zig");
    _ = @import("core/token.zig");
    _ = @import("core/session.zig");
    _ = @import("core/object_store.zig");
    _ = @import("crypto/digest.zig");
    _ = @import("crypto/mac.zig");
    _ = @import("crypto/cipher.zig");
    _ = @import("crypto/ecdsa.zig");
    _ = @import("crypto/rsa.zig");
    _ = @import("crypto/keystore.zig");
}
