# Implementation - Code Walkthrough

## File Structure

```
src/
├── __init__.py
├── main.py          # CLI orchestration
├── config.py        # Constants and rule definitions
├── loader.py        # BCC loading and ring buffer setup
├── processor.py     # Event parsing and enrichment
├── detector.py      # Detection engine
├── renderer.py      # Output formatting
└── ebpf/
    ├── __init__.py
    ├── common.c           # event struct, ring buffer, shared helpers
    ├── process_tracer.c   # starting programs and processes
    ├── file_tracer.c      # opening, deleting, renaming, emptying files
    ├── network_tracer.c   # connect, bind, listen, accept
    ├── privilege_tracer.c # changing user and group IDs
    └── system_tracer.c    # ptrace, mounts, kernel modules
```

## Building the eBPF Programs

### The Event Struct

Every probe fills the same struct. Here's the definition from `common.c`:

```c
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
```

The Python side mirrors this with a `ctypes.Structure` in `processor.py`.

Key sizing decisions:
- `comm` is `TASK_COMM_LEN` (16 bytes): up to 15 bytes of the process name and a terminating zero. `systemd-journald` arrives as `systemd-journal`, so `should_include()` shortens the `-c` filter the same way before it compares
- `filename` is 256 bytes, enough for most paths
- `dir` holds 12 directory names of up to 39 bytes. That fits machine IDs (32 characters) and UUIDs (36 characters), which are common directory names. Longer names, such as container IDs (64 characters), are cut
- Network fields use `u32` for IPv4 and `u16` for port, matching `sockaddr_in` layout

### Tracepoint Attachment

The `TRACEPOINT_PROBE` macro is BCC syntactic sugar. When you write:

```c
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    // args->filename gives you the first argument
}
```

BCC generates the attachment code. The `args` struct is auto-generated from the tracepoint format file at `/sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format`. You can inspect it as root:

```bash
sudo cat /sys/kernel/debug/tracing/events/syscalls/sys_enter_execve/format
```

If a syscall does not exist on an architecture, neither does this file, and BCC fails to compile a probe for it. Old syscalls like `open` and `unlink` are missing on arm64, so their probes are inside `#ifdef __NR_open` and so on.

### Ring Buffer Usage

The reserve/submit pattern avoids unnecessary memory copies. The probe gets a pointer into the ring buffer, fills the struct in place, and submits it:

```c
BPF_RINGBUF_OUTPUT(events, RING_PAGES);

static __always_inline struct event *start_event(u32 etype) {
    if (is_tracer())
        return NULL;

    struct event *e = events.ringbuf_reserve(sizeof(*e));
    if (e)
        fill_base(e, etype);
    return e;
}

static __always_inline int record_call(u32 etype) {
    struct event *e = start_event(etype);
    if (!e)
        return 0;

    events.ringbuf_submit(e, 0);
    return 0;
}
```

A probe that has nothing to add beyond the common fields is then one line:

```c
TRACEPOINT_PROBE(syscalls, sys_enter_clone) {
    return record_call(EVENT_CLONE);
}
```

If `ringbuf_reserve` returns NULL, the buffer is full. The program returns 0 and the event is silently dropped. This is a deliberate design choice: dropping events is better than blocking the syscall or crashing.

Two details are easy to get wrong:

- The second argument of `BPF_RINGBUF_OUTPUT` is a number of **pages**. `loader.py` passes `RING_PAGES` as a compiler flag, computed from `RING_BUFFER_BYTES`.
- The memory you get still contains an old event. `fill_base()` clears the whole struct first, so a field a probe does not set is zero and not a leftover.

### Reading Process Context

Getting the current process's parent PID requires reading from `task_struct`:

```c
struct task_struct *task =
    (struct task_struct *)bpf_get_current_task();
bpf_probe_read_kernel(
    &e->ppid, sizeof(e->ppid),
    &task->real_parent->tgid
);
```

`bpf_get_current_task()` returns the current `task_struct` pointer. The verifier rejects a program that dereferences it directly, so we use `bpf_probe_read_kernel()` to safely copy the parent's tgid. The `task->real_parent` inside the argument is a dereference too. BCC notices it and rewrites it into another safe read before compiling.

### Skipping the Tracer's Own Syscalls

`start_event()` asks `is_tracer()` before it reserves anything:

```c
static __always_inline bool is_tracer(void) {
    struct bpf_pidns_info ns = {};

    bpf_get_ns_current_pid_tgid(TRACER_PIDNS_DEV, TRACER_PIDNS_INO,
                                &ns, sizeof(ns));
    return ns.tgid == TRACER_TGID;
}
```

The helper returns the PID the calling process has inside the given PID namespace. If the process lives in another namespace, `ns` stays zero, which is never a valid PID. The three `TRACER_` values are compiler flags that `loader.py` fills in from `os.getpid()` and `/proc/self/ns/pid`.

### Resolving Relative Paths

For `openat(3, "backdoor", ...)` the probe has to find the directory behind descriptor 3. The kernel keeps a directory as a `dentry`, which has a name and a pointer to its parent. `fill_dir()` finds the starting point and then climbs:

```c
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
```

`READ_KERNEL(dst, src)` is a short form of `bpf_probe_read_kernel()`. The first `if` handles mounted filesystems. If `/var` is its own partition, the climb from `/var/log` ends at the top of that partition, whose name is just `/`. The path continues at the directory the partition is mounted on. At the very top there is no other mount to continue in, and the `dentry` is its own parent.

The verifier must be able to prove that the loop ends, so it has a fixed limit of `DIR_DEPTH` steps. For `/etc/cron.d` on a typical system the slots contain `cron.d`, `etc`, an empty one for the step from the root filesystem to its mount point, and `/`. If the last name is not `/`, the walk was too short, and Python leaves the path relative instead of guessing.

### Network Address Parsing

The network tracer needs to extract IP and port from `sockaddr_in`:

```c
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
```

The family is stored for every socket, because the reverse shell rule has to tell an internet connection from one to a local service. The address is in network byte order (big-endian), so we use `__builtin_bswap16` to convert the port to host byte order. The IPv4 address stays in network order and gets converted to dotted notation in Python.

The address doesn't say whether the socket is TCP or UDP, and the arguments of `connect()` don't either. That is a property of the socket, which the process created earlier. So the probe goes from the descriptor to the kernel's own object, with the same `file_of()` that `fill_dir()` uses:

```c
static __always_inline u32 socket_type(int fd) {
    struct file *file = file_of(fd);
    struct socket *sock;
    short type;

    READ_KERNEL(sock, &file->private_data);
    READ_KERNEL(type, &sock->type);
    return type;
}
```

Every open file has a `private_data` pointer for whoever implements it. For a socket, it leads to the `struct socket`, and its type is the second argument the program gave to `socket()`: `SOCK_STREAM` for TCP, `SOCK_DGRAM` for UDP.

## Building the Python Loader

### BCC Compilation

`loader.py` joins `common.c` and the selected tracers into one text and passes it to BCC:

```python
from bcc import BPF

self._bpf = BPF(
    text=build_program(self._tracer_type),
    cflags=compiler_flags(),
)
self._bpf["events"].open_ring_buffer(self._deliver)
```

One text means one BPF object with one ring buffer, so events from all tracers arrive in the order they happened. `compiler_flags()` passes the values the C code cannot know: the ring size in pages and the identity of the tracer.

BCC compiles the C code using Clang/LLVM at runtime. If there's a syntax error in the C code, it fails here with a compilation error. The compiled eBPF bytecode is automatically loaded into the kernel and attached to the tracepoints declared via `TRACEPOINT_PROBE`.

### Stopping

The signal handlers only clear a flag. The polling loop ends when it sees that:

```python
def _handle_stop(signum, frame):
    self._running = False

signal.signal(signal.SIGINT, _handle_stop)
signal.signal(signal.SIGTERM, _handle_stop)

try:
    while self._running:
        self._bpf.ring_buffer_poll(timeout=POLL_TIMEOUT_MS)
finally:
    self.cleanup()
```

The 100ms poll timeout means that on a quiet system the tool checks for shutdown every 100ms. On a busy one, `ring_buffer_poll()` may not return at all, because libbpf keeps going until the buffer is empty. The callback has to end it:

```python
def _deliver(self, ctx, data, size):
    try:
        self._callback(ctx, data, size)
    except (OSError, SystemExit) as failure:
        self._output_failure = failure
        self._running = False
    return RING_CONTINUE if self._running else RING_STOP
```

`RING_STOP` is -1. libbpf leaves the buffer when a callback returns a negative number.

The `except` handles an event that cannot be written, because the program behind the pipe has exited, as in `ebpf-tracer -f json | head -5`, or because the disk is full. libbpf calls `_deliver()` from C, and an exception cannot travel through C code. Python would print it and carry on, once per event. So the method remembers the exception, stops, and `poll()` raises it again after the cleanup. `main.py` prints it as a single line, unless it is a closed pipe, which is a normal way to end.

## Building the Event Processor

### ctypes Struct Mapping

The `RawEvent` struct mirrors the C layout exactly:

```python
class RawEvent(ctypes.Structure):
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("event_type", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("comm", ctypes.c_char * TASK_COMM_LEN),
        ("filename", ctypes.c_char * MAX_FILENAME_LEN),
        ("addr_v4", ctypes.c_uint32),
        ("port", ctypes.c_uint16),
        ("protocol", ctypes.c_uint16),
        ("target_uid", ctypes.c_uint32),
        ("target_gid", ctypes.c_uint32),
        ("ptrace_request", ctypes.c_uint32),
        ("target_pid", ctypes.c_uint32),
        ("socket_type", ctypes.c_uint32),
        ("dir", ctypes.c_char * DIR_NAME_LEN * DIR_DEPTH),
    ]
```

ctypes writes a two-dimensional array the other way round: C's `dir[DIR_DEPTH][DIR_NAME_LEN]` is `c_char * DIR_NAME_LEN * DIR_DEPTH`.

Field order and types must match exactly. A mismatch means the Python side reads garbage. The ring buffer callback casts the raw pointer:

```python
raw = ctypes.cast(
    data, ctypes.POINTER(RawEvent)
).contents
```

### Timestamp Conversion

Kernel timestamps from `bpf_ktime_get_boot_ns()` are nanoseconds since boot, not wall clock time. To convert:

```python
_BOOT_NS = time.time_ns() - time.clock_gettime_ns(time.CLOCK_BOOTTIME)

def _ktime_to_datetime(ktime_ns):
    epoch_ns = _BOOT_NS + ktime_ns
    return datetime.fromtimestamp(
        epoch_ns / 1_000_000_000, tz=timezone.utc
    )
```

`CLOCK_BOOTTIME` is the same clock read from user space. The current time minus the time since boot is the moment of booting. Add the kernel nanoseconds to get the wall clock time.

The kernel also has `bpf_ktime_get_ns()`, which stops while the machine is suspended. With that clock, every event on a laptop that has slept for eight hours since boot would be stamped eight hours too early.

### IPv4 Conversion

The kernel stores IPv4 addresses in network byte order (big endian). Converting to dotted notation:

```python
def _ipv4_to_str(addr):
    return ".".join(
        str((addr >> (i * 8)) & 0xFF)
        for i in range(4)
    )
```

For example, `0x0100007F` becomes `127.0.0.1` (byte 0 = 127, byte 1 = 0, byte 2 = 0, byte 3 = 1).

`parse_raw_event()` calls it only when the socket family is `AF_INET`. The address alone cannot tell you whether there is one: 0 is `0.0.0.0`, which is what a server or a bind shell uses to listen on every interface.

### Path Conversion

`_resolve_path()` turns the name a process passed into the path the rules can compare. A relative name is joined to the directories the probe collected, which come innermost first:

```
filename  "backdoor"
dir       "cron.d", "etc", "", "/"
result    "/etc/cron.d/backdoor"
```

Then `os.path.normpath()` removes extra slashes, `.` and `..`, so `//etc/shadow` and `/etc/./shadow` both become `/etc/shadow`. Without that step, adding a single slash would get past every path rule.

A directory name that fills its slot may have been longer. `_decode_directory()` adds `...` to it, so nobody takes the result for a real path. The rest of the path stays as it is, and the rules still match: deleting a file below `/var/log/` is suspicious whatever the directory in between is called.

## Building the Detection Engine

### Stateless Rules

Each stateless rule checks a single event against a pattern. The implementation is a series of conditional checks in `_check_stateless()`:

```python
if event.event_type == "setuid":
    if event.target_uid == 0 and event.uid != 0:
        return DETECTION_RULES["D001"]
```

The rules are data-driven. `DETECTION_RULES` in `config.py` holds the metadata (ID, name, severity, MITRE mapping). The detection engine only contains the matching logic. When a rule matches, `_apply_detection()` copies its metadata onto the event.

### File Path Matching

File-based detections use prefix matching against curated path lists:

```python
SENSITIVE_READ_PATHS = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/master.passwd",
)

def _path_matches(filepath, patterns):
    for pattern in patterns:
        if filepath.startswith(pattern):
            return True
    return False
```

Using `startswith` rather than exact match catches paths like `/etc/shadow-` (backup) and `/etc/sudoers.d/custom`.

### Write Detection via Flags

The `openat` syscall's `flags` argument tells us if the file is opened for reading or writing. The probe copies it into the event:

```python
O_WRONLY = 1
O_RDWR = 2
O_TRUNC = 512

def _is_write_flags(flags):
    return bool(flags & (O_WRONLY | O_RDWR))
```

This distinguishes reading a cron file (normal) from writing to one (persistence attempt).

### Stateful Correlation

The reverse shell detection maintains a deque per PID:

```python
def _check_stateful(self, event):
    if event.event_type == "execve" and _is_shell(event.filename):
        for pid in (event.pid, event.ppid):
            if any(_is_tcp_connect(e) for e in self._history.get(pid, ())):
                return DETECTION_RULES["D006"]

    if _is_tcp_connect(event) and self._has_shell(event):
        return DETECTION_RULES["D006"]

    return None
```

The first half is "connect, then start a shell". The parent PID check handles the case where a process does `connect()` then `fork()` + `execve()`. The shell runs as a child process, so the connect event is in the parent's history.

`_is_shell()` looks at `event.filename`, the program being started. `event.comm` would be wrong here, because at the start of `execve` it still names the program that is about to be replaced: `python3` when a Python script starts `/bin/sh`, and `bash` when you type `ls`.

The second half is "a connection by a process that has a shell":

```python
def _has_shell(self, event):
    if event.comm in SHELL_BINARIES:
        return True

    for past in reversed(self._history.get(event.pid, ())):
        if past.event_type == "execve":
            return _is_shell(past.filename)
    return False
```

This time `event.comm` is the right place to look first. The program is already running, so the name is its own. The history alone could mislead, because the last `execve` may have failed. When bash runs a script without a `#!` line, that `execve` names the script, but the process is still bash.

The history covers two shells that `event.comm` cannot show:

- **A shell that has renamed itself.** The name is `worker`, but the last `execve` was `/bin/bash`.
- **A shell in a child process.** `_remember()` stores the `execve` of a shell for its parent too. A Node.js payload that starts `/bin/sh` and then connects is found this way.

The last program matters, not any earlier one. In `sh -c 'exec curl ...'` the process was a shell a moment ago, but by the time it connects it is curl.

## Building the Output Renderer

### Live Mode with Rich

```python
class LiveRenderer:
    def render(self, event):
        ts = event.timestamp.strftime("%H:%M:%S")
        color = SEVERITY_COLORS.get(
            event.severity, "white"
        )
        sev = Text(f"{event.severity:8s}", style=color)
        # ... build line with Rich Text objects
        self._console.print(line, soft_wrap=True)
```

Rich's `Text` class supports per-segment styling. CRITICAL events render in bold red, MEDIUM in yellow, LOW in cyan. Detection names appear in bold magenta.

By default, Rich breaks a long line into several, even when the output goes to a pipe. `soft_wrap=True` keeps every event on one line. Without it, `ebpf-tracer --detections | grep 'Sensitive File Read'` misses the alerts that were broken in the middle of the name.

### Names Are Not Safe to Print

Process and file names are chosen by the processes being watched, so they can contain almost any byte. `_printable()` makes them harmless:

```python
def _printable(text):
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )
```

Take a file name that contains the terminal codes `\x1b[1A` and `\x1b[2K`. Printed as it is, it moves the cursor up one line and erases that line, together with the alert it holds. `str.isprintable()` is also false for line breaks, which could forge a whole line, and for the invisible characters that reverse the direction of text.

The function belongs in the renderers, not in `_decode_filename()`. The detection rules have to compare the real name, and `json.dumps()` does its own escaping.

One case is left: a printable character that the terminal's encoding does not have. `main.py` therefore sets the error handler of stdout to `backslashreplace`. Otherwise a terminal without UTF-8 would raise a `UnicodeEncodeError` at the first such name. Rich keeps text that it could not write and tries it again with the next line, so that line would fail as well, and so would every line after it.

### Table Mode

```python
events, self._buffer = self._buffer, []

table = Table(
    title="eBPF Security Events",
    box=SIMPLE_HEAD,
    padding=0,
)
for name in ("Time", "Severity", "Type", "PID", "Comm", "Detail", "Detection"):
    table.add_column(name, overflow="fold")
```

Seven columns rarely fit into 80 characters. Rich then takes the missing space from the widest columns, and `overflow="fold"` continues a long path on the next line instead of cutting it off. Do not give the other columns a fixed `width`. Rich shrinks such a column only when nothing else is left, so the path would be the first thing to disappear.

Each name goes into its cell as `Text(_printable(ev.comm))`. The `Text` is as important as the escaping, because Rich parses plain strings in a table as markup. `/srv/[slug]/page.tsx` would be shown as `/srv//page.tsx`, and `/tmp/[/x]` would raise a `MarkupError`.

### JSON Mode

```python
class JsonRenderer:
    def render(self, event):
        d = _event_to_dict(event)
        self._stream.write(json.dumps(d) + "\n")
        self._stream.flush()
```

One JSON object per line (JSONL format). `flush()` after each event ensures real-time output when piping to other tools.

`FileRenderer` writes the same lines to the file given with `-o`. It opens the file in its constructor, so a wrong path is an error message at the start instead of a lost event later. `main.py` creates it only after the check for root. Otherwise a first attempt without sudo would leave a file behind. If that is in `/tmp`, the kernel by default refuses to open it for root later, because it belongs to another user (`fs.protected_regular`).

## Testing Strategy

### Unit Tests (no root required)

Tests use a `make_event` fixture that creates `TracerEvent` instances without eBPF:

```python
@pytest.fixture()
def make_event():
    def _make(event_type="execve", pid=1000, ...):
        return TracerEvent(
            timestamp=datetime.now(tz=timezone.utc),
            event_type=event_type,
            pid=pid,
            ...
        )
    return _make
```

This lets us test detection rules, filtering, and rendering purely in Python:

```python
def test_setuid_zero_by_nonroot(self, make_event):
    engine = DetectionEngine()
    event = make_event(
        event_type="setuid", uid=1000, target_uid=0,
    )
    result = engine.evaluate(event)
    assert result.detection == "Privilege Escalation"
    assert result.severity == "CRITICAL"
```

Make test events as real as possible. An `execve` event with `comm="curl"` and `filename="/usr/bin/curl"` looks fine but never happens when you type `curl`: the caller is still bash. A rule tested only with such events can pass every test and fail on every real system.

### Testing the Probes (no root required)

The C code is ordinary C apart from the kernel functions it calls. `tests/kernel_stub.h` provides simple replacements for them, and `tests/native_probes.py` compiles the probes with the normal C compiler into a shared library. A test can then fire a probe like a function:

```python
def test_name_is_joined_to_an_open_directory(self, probes, syscall):
    probes.context.open_fd = probes.directory("/etc/cron.d")

    event = _fire(probes, syscall, *CALLS_BY_DESCRIPTOR[syscall](b"job"))

    assert event.filename == "/etc/cron.d/job"
```

These tests are skipped if there is no `cc` on the `PATH`. They check what the probes do, not whether the kernel verifier accepts them.

### Testing the Loader and the Command Line (no root required)

`tests/fake_bcc.py` replaces the `bcc` module. It hands records to the tracer the way libbpf does, including the rule that a negative return value ends the run. `tests/test_install.py` runs the real `install.sh` with stand-ins for `sudo`, `uv`, `uname` and the system files it reads. `tests/test_justfile.py` runs the `test-all` recipe the same way.

### Testing on the Running Kernel (root required)

`tests/test_integration.py` starts the installed `ebpf-tracer`, runs `cat` on a file, and checks four things: the `execve` and the `openat` are reported, the relative name was completed to a full path, the tracer does not report itself, and Ctrl+C stops it. This is the only test that shows whether the kernel verifier accepts the probes.

Run it with `just test-all`, which asks for sudo, after every change to the C code or the loader. If the machine matters, use a virtual machine. The `@pytest.mark.integration` marker lets `just test` leave it out, and pytest skips it when you are not root. The CI of this repository only lints the project, so it runs none of these tests.

## Common Pitfalls

### Pitfall: ctypes Field Order

If the `_fields_` order in `RawEvent` doesn't match the C struct, every field after the mismatch reads wrong data. The symptom is garbage values for seemingly random fields. Always verify field order matches exactly.

### Pitfall: String Decoding

Kernel strings are null-terminated byte arrays. If you forget to split on `\x00`, you'll get trailing garbage bytes in Python:

```python
# Wrong: raw.comm.decode() might include garbage
# Right: split on null first
raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
```

### Pitfall: Network Byte Order

IPv4 addresses and ports come from the kernel in network byte order (big-endian). Ports need `__builtin_bswap16` in C or manual byte swapping in Python. IPv4 addresses can be decomposed byte-by-byte.

### Pitfall: BPF Stack Overflow

The eBPF stack is 512 bytes. `struct event` is larger than that, so it does not fit at all. The reserve/submit pattern avoids this by writing directly to ring buffer memory instead of using stack-allocated structs.

### Pitfall: Running Out of Registers

Only four eBPF registers keep their value when a program calls a helper. If the compiler needs more, it moves values to the stack. Before Linux 5.11, the verifier forgets that such a value was a pointer into the ring buffer, and it rejects the program at the next access through it.

The `renameat2` probe comes close to that limit, because it records two names when files are swapped. It declares the new name, which it records last, as `volatile`. That makes the compiler keep the name on the stack until it is needed and leaves a register for the pointer. A newer kernel loads the probe either way, so test changes to the C code on the oldest kernel you support.

### Pitfall: Kernel Macros That Call Functions

`container_of()` is the usual way in kernel code to get from a member to the struct around it, and `fill_dir()` would be the place for it. Before Linux 5.16 the macro refers to an external function, which the normal compiler removes again. BCC sees it earlier and stops with `cannot call non-static helper function`. The code uses `offsetof()` instead. If you add a kernel macro, try it on the oldest kernel you support.

## Code Organization

### Why Is common.c Not a Header?

Because BCC translates only the text it is given. `events.ringbuf_reserve()` is not a real function, and `task->real_parent` is not a safe read. BCC rewrites both before compiling, but not inside files that are pulled in with `#include`. An included `common.c` compiles without an error, and the verifier then rejects every program. So `build_program()` in `loader.py` joins the files into one text.

### Why config.py Instead of YAML/JSON?

Python constants are type-checked by mypy. They're importable. They don't need a parser. For a tool this size, a config file format adds complexity without benefit.

### Why Dataclass Instead of Pydantic?

`TracerEvent` is a simple data container created thousands of times per second. Pydantic's validation overhead isn't justified when the C struct has already fixed the type and size of every field. Standard `dataclass` is lighter and faster.

## Extending the Code

### Adding a New Syscall Tracer

To trace `mprotect` (memory protection changes, useful for detecting JIT spray attacks):

1. Add `MPROTECT = 16` to `EventType` in `config.py`
2. Add the category mapping: `EventType.MPROTECT: "system"`
3. Add a `TRACEPOINT_PROBE` to `system_tracer.c`:

```c
#define EVENT_MPROTECT 16

TRACEPOINT_PROBE(syscalls, sys_enter_mprotect) {
    struct event *e = start_event(EVENT_MPROTECT);
    if (!e)
        return 0;

    e->flags = args->prot;

    events.ringbuf_submit(e, 0);
    return 0;
}
```

4. Describe the arguments in `tests/kernel_stub.h`, so that the probe tests compile:

```c
SYSCALL(mprotect, u64 start, len, prot;);
```

5. Add `"mprotect": "mprotect"` to `EVENT_TYPES` in `tests/test_probes.py` and run `just test`.
6. Show the requested protection in the live and table output with one more case in `_format_detail()` in `renderer.py`:

```python
if event.event_type == "mprotect":
    return f"prot={event.flags}"
```

7. Add a detection rule if `prot` includes `PROT_EXEC` on a previously non-executable region.

## Dependencies

| Package | Purpose | Why This One |
|---------|---------|-------------|
| typer | CLI framework | Consistent with repo, auto-help generation |
| rich | Terminal formatting | Color output, tables, text styling |
| bcc | eBPF compilation and loading | Only mature Python eBPF framework |
| pytest | Testing | Standard Python testing framework |
| ruff | Linting | Fast, comprehensive, replaces flake8 |
| mypy | Type checking | Static analysis for Python |
| yang | Formatting | Maintained fork of Google's yapf |

BCC is a system package, not pip-installable. The distribution package (`python3-bpfcc` on Debian, `python3-bcc` on Fedora) is visible to the system Python only. `install.sh` installs it and links it into `.venv`.

## Build and Deploy

```bash
# Full setup, also after deleting .venv
./install.sh

# Development
uv sync                      # install or update Python deps
just lint                    # ruff + mypy
just format                  # yang formatting
just test                    # unit tests (no root)
just test-all                # also trace the running kernel (uses sudo)
sudo .venv/bin/ebpf-tracer   # run the tool
```

`uv sync` keeps the link to BCC. A new `.venv` does not have it, so run `./install.sh` again if you delete the environment.

The installer leaves out the development tools, such as pytest and ruff, and removes them if they are there. `uv sync` installs them, and so does every `just` recipe that needs them.

The tracer runs as root, but `.venv` belongs to you. If Python compiled the modules on the first run, those files would belong to root, and the next `uv sync` that has to replace them would fail. `pyproject.toml` therefore tells uv to compile every package it installs. `just test-all` turns off pytest's cache for a similar reason: `just test` could not update files that belong to root.

The tool runs in-place, so a change to the code takes effect the next time you start it. That is also when BCC compiles the eBPF C programs.
