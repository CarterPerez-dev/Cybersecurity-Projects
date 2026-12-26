// ©AngelaMos | 2026
// file_tracer.c

#include <uapi/linux/openat2.h>

#define EVENT_OPENAT    3
#define EVENT_UNLINKAT  4
#define EVENT_RENAMEAT2 5
#define EVENT_TRUNCATE  15

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    return record_path(EVENT_OPENAT, args->dfd, args->filename, args->flags);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat2) {
    u64 flags = 0;

    bpf_probe_read_user(&flags, sizeof(flags), &args->how->flags);
    return record_path(EVENT_OPENAT, args->dfd, args->filename, flags);
}

TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    return record_path(EVENT_UNLINKAT, args->dfd, args->pathname, 0);
}

// volatile keeps the new name out of the registers while the old one is
// recorded. Without it the compiler may move the ring buffer pointer to the
// stack, where the verifier loses track of it before Linux 5.11.
TRACEPOINT_PROBE(syscalls, sys_enter_renameat2) {
    volatile int newdfd = args->newdfd;
    const char *volatile newname = args->newname;

    if (args->flags & RENAME_EXCHANGE)
        record_path(EVENT_RENAMEAT2, args->olddfd, args->oldname, 0);
    return record_path(EVENT_RENAMEAT2, newdfd, newname, 0);
}

TRACEPOINT_PROBE(syscalls, sys_enter_truncate) {
    if (args->length)
        return 0;
    return record_path(EVENT_TRUNCATE, AT_FDCWD, args->path, 0);
}

TRACEPOINT_PROBE(syscalls, sys_enter_ftruncate) {
    if (args->length)
        return 0;

    struct event *e = start_event(EVENT_TRUNCATE);
    if (!e)
        return 0;

    fill_dir(e, args->fd);

    events.ringbuf_submit(e, 0);
    return 0;
}

#ifdef __NR_open
TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    return record_path(EVENT_OPENAT, AT_FDCWD, args->filename, args->flags);
}
#endif

#ifdef __NR_creat
TRACEPOINT_PROBE(syscalls, sys_enter_creat) {
    return record_path(EVENT_OPENAT, AT_FDCWD, args->pathname,
                       O_CREAT | O_WRONLY | O_TRUNC);
}
#endif

#ifdef __NR_unlink
TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
    return record_path(EVENT_UNLINKAT, AT_FDCWD, args->pathname, 0);
}
#endif

#ifdef __NR_rename
TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
    return record_path(EVENT_RENAMEAT2, AT_FDCWD, args->newname, 0);
}
#endif

#ifdef __NR_renameat
TRACEPOINT_PROBE(syscalls, sys_enter_renameat) {
    return record_path(EVENT_RENAMEAT2, args->newdfd, args->newname, 0);
}
#endif
