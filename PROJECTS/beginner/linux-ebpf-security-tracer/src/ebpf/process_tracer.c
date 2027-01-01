// ©AngelaMos | 2026
// process_tracer.c
//
// Probes for starting programs and for new processes and threads
//
// execve and execveat are reported as one event type, with the path of the
// program. clone, clone3, fork and vfork are another, which has only the common
// fields. A probe runs when the call is entered, so an exec that fails is
// reported as well, and the process still has the name of the calling program.
// fork and vfork are inside #ifdef, because arm64 does not have them.
//
// Connects to:
//   common.c - record_path() and record_call()
//   loader.py - adds it to the program for -t process and -t all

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
