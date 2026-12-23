// ©AngelaMos | 2026
// process_tracer.c

#define EVENT_EXECVE 1
#define EVENT_CLONE  2

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    return record_path(EVENT_EXECVE, AT_FDCWD, args->filename, 0);
}

TRACEPOINT_PROBE(syscalls, sys_enter_execveat) {
    return record_path(EVENT_EXECVE, args->fd, args->filename, 0);
}

TRACEPOINT_PROBE(syscalls, sys_enter_clone) {
    return record_call(EVENT_CLONE);
}

TRACEPOINT_PROBE(syscalls, sys_enter_clone3) {
    return record_call(EVENT_CLONE);
}

#ifdef __NR_fork
TRACEPOINT_PROBE(syscalls, sys_enter_fork) {
    return record_call(EVENT_CLONE);
}
#endif

#ifdef __NR_vfork
TRACEPOINT_PROBE(syscalls, sys_enter_vfork) {
    return record_call(EVENT_CLONE);
}
#endif
