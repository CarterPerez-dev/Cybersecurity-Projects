// ©AngelaMos | 2026
// system_tracer.c

#define EVENT_PTRACE      12
#define EVENT_MOUNT       13
#define EVENT_INIT_MODULE 14

static __always_inline int record_mount(const char *name) {
    struct event *e = start_event(EVENT_MOUNT);
    if (!e)
        return 0;

    bpf_probe_read_user_str(e->filename, sizeof(e->filename), name);

    events.ringbuf_submit(e, 0);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
    struct event *e = start_event(EVENT_PTRACE);
    if (!e)
        return 0;

    e->ptrace_request = args->request;
    e->target_pid = args->pid;

    events.ringbuf_submit(e, 0);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_mount) {
    return record_mount(args->dev_name);
}

TRACEPOINT_PROBE(syscalls, sys_enter_fsopen) {
    return record_mount(args->_fs_name);
}

TRACEPOINT_PROBE(syscalls, sys_enter_move_mount) {
    return record_mount(args->to_pathname);
}

TRACEPOINT_PROBE(syscalls, sys_enter_init_module) {
    return record_call(EVENT_INIT_MODULE);
}

TRACEPOINT_PROBE(syscalls, sys_enter_finit_module) {
    return record_call(EVENT_INIT_MODULE);
}
