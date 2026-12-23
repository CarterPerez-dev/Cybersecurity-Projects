// ©AngelaMos | 2026
// network_tracer.c

#include <linux/in.h>
#include <linux/net.h>
#include <linux/socket.h>

#define EVENT_CONNECT 6
#define EVENT_ACCEPT4 7
#define EVENT_BIND    8
#define EVENT_LISTEN  9

static __always_inline void parse_sockaddr(
    struct event *e, const void *uaddr
) {
    struct sockaddr_in sa = {};
    bpf_probe_read_user(&sa, sizeof(sa), uaddr);

    e->protocol = sa.sin_family;
    if (sa.sin_family == AF_INET) {
        e->addr_v4 = sa.sin_addr.s_addr;
        e->port = __builtin_bswap16(sa.sin_port);
    }
}

static __always_inline u32 socket_type(int fd) {
    struct file *file = file_of(fd);
    struct socket *sock;
    short type;

    READ_KERNEL(sock, &file->private_data);
    READ_KERNEL(type, &sock->type);
    return type;
}

static __always_inline int record_address(
    u32 etype, int fd, const void *uaddr
) {
    struct event *e = start_event(etype);
    if (!e)
        return 0;

    e->socket_type = socket_type(fd);
    parse_sockaddr(e, uaddr);

    events.ringbuf_submit(e, 0);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    return record_address(EVENT_CONNECT, args->fd, args->uservaddr);
}

TRACEPOINT_PROBE(syscalls, sys_enter_bind) {
    return record_address(EVENT_BIND, args->fd, args->umyaddr);
}

TRACEPOINT_PROBE(syscalls, sys_enter_listen) {
    return record_call(EVENT_LISTEN);
}

TRACEPOINT_PROBE(syscalls, sys_enter_accept4) {
    return record_call(EVENT_ACCEPT4);
}

TRACEPOINT_PROBE(syscalls, sys_enter_accept) {
    return record_call(EVENT_ACCEPT4);
}
