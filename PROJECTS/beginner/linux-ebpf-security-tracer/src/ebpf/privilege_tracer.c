// ©AngelaMos | 2026
// privilege_tracer.c
//
// Probes for the calls that set user and group IDs
//
// setuid, setreuid and setresuid are reported as one event type, and the three
// calls for groups as another. The event has the ID that the process asks for,
// and where a call takes several, the real one. A call that leaves the real ID
// alone (-1) is skipped, because programs like sudo switch only the effective
// ID many times per run.
//
// Connects to:
//   common.c - start_event()
//   loader.py - adds it to the program for -t privilege and -t all

#define EVENT_SETUID 10
#define EVENT_SETGID 11
#define UNCHANGED_ID ((u32)-1)

static __always_inline int record_setuid(u32 uid) {
    if (uid == UNCHANGED_ID)
        return 0;

    struct event *e = start_event(EVENT_SETUID);
    if (!e)
        return 0;

    e->target_uid = uid;

    events.ringbuf_submit(e, 0);
    return 0;
}

static __always_inline int record_setgid(u32 gid) {
    if (gid == UNCHANGED_ID)
        return 0;

    struct event *e = start_event(EVENT_SETGID);
    if (!e)
        return 0;

    e->target_gid = gid;

    events.ringbuf_submit(e, 0);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    return record_setuid(args->uid);
}

TRACEPOINT_PROBE(syscalls, sys_enter_setreuid) {
    return record_setuid(args->ruid);
}

TRACEPOINT_PROBE(syscalls, sys_enter_setresuid) {
    return record_setuid(args->ruid);
}

TRACEPOINT_PROBE(syscalls, sys_enter_setgid) {
    return record_setgid(args->gid);
}

TRACEPOINT_PROBE(syscalls, sys_enter_setregid) {
    return record_setgid(args->rgid);
}

TRACEPOINT_PROBE(syscalls, sys_enter_setresgid) {
    return record_setgid(args->rgid);
}
