// ©AngelaMos | 2026
// general.zig
//
// Start, end and description of the library, and three calls with nothing to do
//
// C_Initialize reads the token file and the object file. C_Finalize overwrites the
// sessions, the objects and the master key that state.zig keeps, but not everything:
// the hashes of both PINs and the wrapped master key stay in memory, and copies of keys
// can be left on the stack. The token never leaves its slot, so C_WaitForSlotEvent has
// no event to report and refuses to wait for one. C_GetFunctionStatus and
// C_CancelFunction come from a time when calls could run in parallel. Both answer
// CKR_FUNCTION_NOT_PARALLEL.
//
// Connects to:
//   main.zig - puts the six calls into the function list
//   state.zig - does the work of C_Initialize and C_Finalize
//   config.zig, util.zig - the texts of C_GetInfo, padded to their length

const ck = @import("../ck.zig");
const config = @import("../config.zig");
const util = @import("../util.zig");
const state = @import("../core/state.zig");

pub fn C_Initialize(pInitArgs: ?*anyopaque) callconv(.c) ck.CK_RV {
    state.mutex.lock();
    defer state.mutex.unlock();
    if (state.isInitialized()) return ck.CKR_CRYPTOKI_ALREADY_INITIALIZED;
    switch (state.parseInitArgs(pInitArgs)) {
        .err => |rv| return rv,
        .ok => |locking| state.initialize(locking),
    }
    return ck.CKR_OK;
}

pub fn C_Finalize(pReserved: ?*anyopaque) callconv(.c) ck.CK_RV {
    if (pReserved != null) return ck.CKR_ARGUMENTS_BAD;
    return state.finalize();
}

pub fn C_GetInfo(pInfo: *ck.CK_INFO) callconv(.c) ck.CK_RV {
    state.mutex.lock();
    defer state.mutex.unlock();
    if (!state.isInitialized()) return ck.CKR_CRYPTOKI_NOT_INITIALIZED;
    pInfo.* = .{
        .cryptokiVersion = config.cryptoki_version,
        .manufacturerID = util.padded(32, config.manufacturer_id),
        .flags = 0,
        .libraryDescription = util.padded(32, config.library_description),
        .libraryVersion = config.library_version,
    };
    return ck.CKR_OK;
}

pub fn C_GetFunctionStatus(_: ck.CK_SESSION_HANDLE) callconv(.c) ck.CK_RV {
    return ck.CKR_FUNCTION_NOT_PARALLEL;
}

pub fn C_CancelFunction(_: ck.CK_SESSION_HANDLE) callconv(.c) ck.CK_RV {
    return ck.CKR_FUNCTION_NOT_PARALLEL;
}

pub fn C_WaitForSlotEvent(flags: ck.CK_FLAGS, pSlot: *ck.CK_SLOT_ID, pReserved: ?*anyopaque) callconv(.c) ck.CK_RV {
    _ = pSlot;
    if (!state.isInitialized()) return ck.CKR_CRYPTOKI_NOT_INITIALIZED;
    if (pReserved != null) return ck.CKR_ARGUMENTS_BAD;
    if ((flags & ck.CKF_DONT_BLOCK) != 0) return ck.CKR_NO_EVENT;
    return ck.CKR_FUNCTION_NOT_SUPPORTED;
}
