// ©AngelaMos | 2026
// privilege_tracer.c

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
