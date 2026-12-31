// ©AngelaMos | 2026
// system_tracer.c
//
// Probes for ptrace, mounts and kernel modules
//
// A ptrace event has the request and the process it is aimed at. mount, fsopen
// and move_mount are reported as one event type. Its filename is the source for
// mount, the filesystem type for fsopen and the target for move_mount.
// init_module and finit_module are another, which has only the common fields
// and so does not name the module.
//
// Connects to:
//   common.c - start_event() and record_call()
//   loader.py - adds it to the program for -t system and -t all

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
