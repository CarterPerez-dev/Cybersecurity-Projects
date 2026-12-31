// ©AngelaMos | 2026
// common.c
//
// Event record, ring buffer and helpers that all five tracers use
//
// loader.py puts this text in front of the tracers, because BCC rewrites only
// the text it is given and leaves included files alone. start_event() skips the
// tracer's own calls and fills in the common fields. For a relative name,
// fill_dir() stores up to DIR_DEPTH directory names on the way to the root.
// struct mount repeats the start of the kernel's own, which is private to
// fs/mount.h, so its members have to stay in this order. fill_dir() gets to it
// with offsetof(), because BCC cannot compile container_of() before Linux 5.16.
//
// Key exports:
//   struct event - One record, laid out like RawEvent in processor.py
//   start_event(), fill_dir(), file_of() - For probes with fields of their own
//   record_call(), record_path() - Whole probes for calls that need no more
//
// Connects to:
//   loader.py - joins the files and sets RING_PAGES and the TRACER_ values
//   *_tracer.c - call the helpers

#include <uapi/linux/ptrace.h>
#include <asm/unistd.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/mount.h>
#include <linux/sched.h>

#define FILENAME_LEN 256
#define DIR_DEPTH    12
#define DIR_NAME_LEN 40

#define READ_KERNEL(dst, src) bpf_probe_read_kernel(&(dst), sizeof(dst), src)

struct event {
    u64 timestamp_ns;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 gid;
    u32 event_type;
    u32 flags;
    char comm[TASK_COMM_LEN];
    char filename[FILENAME_LEN];
    u32 addr_v4;
    u16 port;
    u16 protocol;
    u32 target_uid;
    u32 target_gid;
    u32 ptrace_request;
    u32 target_pid;
    u32 socket_type;
    char dir[DIR_DEPTH][DIR_NAME_LEN];
};

struct mount {
    struct hlist_node mnt_hash;
    struct mount *mnt_parent;
    struct dentry *mnt_mountpoint;
    struct vfsmount mnt;
};

BPF_RINGBUF_OUTPUT(events, RING_PAGES);

static __always_inline bool is_tracer(void) {
    struct bpf_pidns_info ns = {};

    bpf_get_ns_current_pid_tgid(TRACER_PIDNS_DEV, TRACER_PIDNS_INO,
                                &ns, sizeof(ns));
    return ns.tgid == TRACER_TGID;
}

static __always_inline void fill_base(struct event *e, u32 etype) {
    u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    __builtin_memset(e, 0, sizeof(*e));

    e->timestamp_ns = bpf_ktime_get_boot_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = uid_gid & 0xFFFFFFFF;
    e->gid = uid_gid >> 32;
    e->event_type = etype;

    bpf_probe_read_kernel(&e->ppid, sizeof(e->ppid),
                          &task->real_parent->tgid);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline struct event *start_event(u32 etype) {
    if (is_tracer())
        return NULL;

    struct event *e = events.ringbuf_reserve(sizeof(*e));
    if (e)
        fill_base(e, etype);
    return e;
}

static __always_inline struct file *file_of(int fd) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct files_struct *files;
    struct fdtable *fdt;
    struct file **fds, *file;

    READ_KERNEL(files, &task->files);
    READ_KERNEL(fdt, &files->fdt);
    READ_KERNEL(fds, &fdt->fd);
    READ_KERNEL(file, &fds[fd]);
    return file;
}

static __always_inline void fill_dir(struct event *e, int dfd) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct fs_struct *fs;
    struct path at;

    if (dfd == AT_FDCWD) {
        READ_KERNEL(fs, &task->fs);
        READ_KERNEL(at, &fs->pwd);
    } else {
        struct file *file = file_of(dfd);
        READ_KERNEL(at, &file->f_path);
    }

    struct mount *mnt = (void *)at.mnt - offsetof(struct mount, mnt);
    struct mount *mnt_parent;
    struct dentry *dentry = at.dentry, *mnt_root, *parent;
    const unsigned char *name;

    for (int i = 0; i < DIR_DEPTH; i++) {
        READ_KERNEL(mnt_root, &mnt->mnt.mnt_root);
        READ_KERNEL(mnt_parent, &mnt->mnt_parent);
        if (dentry == mnt_root && mnt != mnt_parent) {
            READ_KERNEL(dentry, &mnt->mnt_mountpoint);
            mnt = mnt_parent;
            continue;
        }

        READ_KERNEL(name, &dentry->d_name.name);
        bpf_probe_read_kernel_str(e->dir[i], DIR_NAME_LEN, name);

        READ_KERNEL(parent, &dentry->d_parent);
        if (dentry == parent)
            break;
        dentry = parent;
    }
}

static __always_inline void fill_path(
    struct event *e, int dfd, const char *name
) {
    if (bpf_probe_read_user_str(e->filename, sizeof(e->filename), name) < 0)
        return;
    if (e->filename[0] != '/')
        fill_dir(e, dfd);
}

static __always_inline int record_call(u32 etype) {
    struct event *e = start_event(etype);
    if (!e)
        return 0;

    events.ringbuf_submit(e, 0);
    return 0;
}

static __always_inline int record_path(
    u32 etype, int dfd, const char *name, u32 flags
) {
    struct event *e = start_event(etype);
    if (!e)
        return 0;

    e->flags = flags;
    fill_path(e, dfd, name);

    events.ringbuf_submit(e, 0);
    return 0;
}
