// ©AngelaMos | 2026
// kernel_stub.h
//
// Small fake kernel with which a normal C compiler can build the probes
//
// It replaces the helpers, macros and structs that the probes get from BCC and
// the kernel. stub_context says what the helpers answer. A reserved record is
// full of garbage, because a real ring buffer hands out used memory, and a read
// from the first page fails like a null pointer. SYSCALL declares the arguments
// of a tracepoint, each 8 bytes wide, because the tests pass 64-bit words.
//
// Key exports:
//   stub_context - Process, clocks and directories that a probe sees
//   stub_records, stub_submitted - Records that the probes have submitted
//
// Connects to:
//   native_probes.py - includes it above the probes and sets stub_context

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>

typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;

#define TASK_COMM_LEN  16
#define STUB_RECORDS   4
#define STUB_RECORD    4096
#define STUB_GARBAGE   0xAA
#define STUB_NULL_PAGE 4096
#define STUB_OPEN_FD   3
#define STUB_FDS       16

struct hlist_node { void *next, *pprev; };
struct qstr { const char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; };
struct vfsmount { struct dentry *mnt_root; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { struct path f_path; void *private_data; };
struct socket { int state; short type; };
struct fdtable { struct file **fd; };
struct files_struct { struct fdtable *fdt; };
struct fs_struct { struct path pwd; };
struct task_struct {
    struct task_struct *real_parent;
    u32 tgid;
    struct fs_struct *fs;
    struct files_struct *files;
};
struct stub_open_how { u64 flags, mode, resolve; };
struct bpf_pidns_info { u32 pid, tgid; };

struct stub_context {
    u64 ktime_ns;
    u64 boot_ns;
    u64 pidns_dev;
    u64 pidns_ino;
    u32 tgid;
    u32 ppid;
    u32 uid;
    u32 gid;
    char comm[TASK_COMM_LEN];
    struct path cwd;
    struct path open_fd;
    u32 socket_type;
} stub_context;

char stub_records[STUB_RECORDS][STUB_RECORD] __attribute__((aligned(8)));
u64 stub_record_bytes;
u32 stub_submitted;

static void *stub_reserve(u64 size) {
    stub_record_bytes = size;
    return memset(stub_records[stub_submitted], STUB_GARBAGE, size);
}

static void stub_submit(void *record, u64 flags) {
    stub_submitted++;
}

#define BPF_RINGBUF_OUTPUT(name, pages)            \
    const u64 stub_ring_pages = pages;             \
    static const struct {                          \
        void *(*ringbuf_reserve)(u64 size);        \
        void (*ringbuf_submit)(void *record, u64); \
    } name = {stub_reserve, stub_submit}

#define TRACEPOINT_PROBE(category, event)  \
    int tracepoint__##category##__##event( \
        struct tracepoint__##category##__##event *args)

static u64 bpf_ktime_get_ns(void) {
    return stub_context.ktime_ns;
}

static u64 bpf_ktime_get_boot_ns(void) {
    return stub_context.boot_ns;
}

static u64 bpf_get_current_pid_tgid(void) {
    return (u64)stub_context.tgid << 32 | stub_context.tgid;
}

static u64 bpf_get_current_uid_gid(void) {
    return (u64)stub_context.gid << 32 | stub_context.uid;
}

static long bpf_get_current_comm(void *dst, u32 size) {
    memcpy(dst, stub_context.comm, size);
    return 0;
}

static long bpf_get_ns_current_pid_tgid(
    u64 dev, u64 ino, struct bpf_pidns_info *ns, u32 size
) {
    memset(ns, 0, size);
    if (dev != stub_context.pidns_dev || ino != stub_context.pidns_ino)
        return -EINVAL;
    ns->pid = ns->tgid = stub_context.tgid;
    return 0;
}

static u64 bpf_get_current_task(void) {
    static struct task_struct task, parent;
    static struct fs_struct fs;
    static struct file open_file, *fds[STUB_FDS];
    static struct fdtable table = {fds};
    static struct files_struct files = {&table};
    static struct socket sock;

    parent.tgid = stub_context.ppid;
    fs.pwd = stub_context.cwd;
    sock.type = stub_context.socket_type;
    open_file.f_path = stub_context.open_fd;
    open_file.private_data = &sock;
    fds[STUB_OPEN_FD] = &open_file;
    task = (struct task_struct){&parent, stub_context.tgid, &fs, &files};
    return (u64)&task;
}

static bool stub_faults(const void *src) {
    return (intptr_t)src < STUB_NULL_PAGE;
}

static long stub_read(void *dst, u32 size, const void *src) {
    if (stub_faults(src)) {
        memset(dst, 0, size);
        return -EFAULT;
    }
    memcpy(dst, src, size);
    return 0;
}

static long stub_read_str(char *dst, u32 size, const char *src) {
    if (stub_faults(src)) {
        memset(dst, 0, size);
        return -EFAULT;
    }
    u32 length = strnlen(src, size - 1);
    memcpy(dst, src, length);
    dst[length] = 0;
    return length + 1;
}

#define bpf_probe_read_kernel     stub_read
#define bpf_probe_read_user       stub_read
#define bpf_probe_read_kernel_str stub_read_str
#define bpf_probe_read_user_str   stub_read_str

#define SYSCALL(name, ...) \
    struct tracepoint__syscalls__sys_enter_##name { __VA_ARGS__ }

SYSCALL(accept, s64 fd; void *upeer_sockaddr; int *upeer_addrlen;);
SYSCALL(accept4, s64 fd; void *upeer_sockaddr; int *upeer_addrlen; s64 flags;);
SYSCALL(bind, s64 fd; void *umyaddr; s64 addrlen;);
SYSCALL(clone, u64 clone_flags, newsp;);
SYSCALL(clone3, void *uargs; u64 size;);
SYSCALL(connect, s64 fd; void *uservaddr; s64 addrlen;);
SYSCALL(creat, const char *pathname; u64 mode;);
SYSCALL(execve, const char *filename; void *argv, *envp;);
SYSCALL(execveat, s64 fd; const char *filename; void *argv, *envp; s64 flags;);
SYSCALL(finit_module, s64 fd; const char *uargs; s64 flags;);
SYSCALL(fork, );
SYSCALL(fsopen, const char *_fs_name; u64 flags;);
SYSCALL(ftruncate, u64 fd; u64 length;);
SYSCALL(init_module, void *umod; u64 len; const char *uargs;);
SYSCALL(listen, s64 fd, backlog;);
SYSCALL(mount, char *dev_name, *dir_name, *type; u64 flags; void *data;);
SYSCALL(move_mount, s64 from_dfd; const char *from_pathname;
        s64 to_dfd; const char *to_pathname; u64 flags;);
SYSCALL(open, const char *filename; s64 flags; u64 mode;);
SYSCALL(openat, s64 dfd; const char *filename; s64 flags; u64 mode;);
SYSCALL(openat2, s64 dfd; const char *filename; struct stub_open_how *how; u64 usize;);
SYSCALL(ptrace, s64 request, pid; u64 addr, data;);
SYSCALL(rename, const char *oldname, *newname;);
SYSCALL(renameat, s64 olddfd; const char *oldname; s64 newdfd; const char *newname;);
SYSCALL(renameat2, s64 olddfd; const char *oldname;
        s64 newdfd; const char *newname; u64 flags;);
SYSCALL(setgid, u64 gid;);
SYSCALL(setregid, u64 rgid, egid;);
SYSCALL(setresgid, u64 rgid, egid, sgid;);
SYSCALL(setresuid, u64 ruid, euid, suid;);
SYSCALL(setreuid, u64 ruid, euid;);
SYSCALL(setuid, u64 uid;);
SYSCALL(truncate, const char *path; s64 length;);
SYSCALL(unlink, const char *pathname;);
SYSCALL(unlinkat, s64 dfd; const char *pathname; s64 flag;);
SYSCALL(vfork, );
