# Architecture - System Design and Technical Decisions

## High Level Architecture

```
┌────────────────────────────────────────────────────────┐
│                      User Space                        │
│                                                        │
│  ┌─────────┐                                           │
│  │  main.py │ CLI entrypoint                           │
│  │  (Typer) │ parses args, wires components            │
│  └────┬─────┘                                          │
│       │                                                │
│       ▼                                                │
│  ┌──────────┐   ┌─────────────┐   ┌────────────────┐  │
│  │loader.py │──▶│processor.py │──▶│  renderer.py   │  │
│  │          │   │             │   │                │  │
│  │ Compiles │   │ Parses raw  │   │ JSON / Live /  │  │
│  │ & loads  │   │ events,     │   │ Table output   │  │
│  │ eBPF C   │   │ enriches    │   │                │  │
│  │ programs │   │ from /proc  │   └────────────────┘  │
│  │          │   │             │                        │
│  │ Sets up  │   │ Filters by  │                        │
│  │ ring buf │   │ severity,   │                        │
│  │ callback │   │ PID, comm   │   ┌────────────────┐  │
│  └──────────┘   │             │──▶│  detector.py   │  │
│                 └─────────────┘   │                │  │
│                                   │ Stateless      │  │
│                                   │ rules +        │  │
│                                   │ stateful       │  │
│                                   │ correlation    │  │
│                                   └────────────────┘  │
├────────────────────────────────────────────────────────┤
│                     Kernel Space                       │
│                                                        │
│  ┌──────────────────────────────────────────────────┐  │
│  │              Ring buffer, one for all            │  │
│  │              BPF_RINGBUF_OUTPUT, 4 MB            │  │
│  └─────────────────────────▲────────────────────────┘  │
│                            │ reserve, fill, submit     │
│  ┌─────────────────────────┴────────────────────────┐  │
│  │ common.c                                         │  │
│  │ event struct, tracer's own calls skipped,        │  │
│  │ relative paths resolved                          │  │
│  └────▲─────────▲─────────▲─────────▲─────────▲─────┘  │
│       │         │         │         │         │        │
│   process_    file_   network_  privilege_ system_     │
│   tracer.c  tracer.c  tracer.c  tracer.c   tracer.c    │
│       ▲         ▲         ▲         ▲         ▲        │
│       │         │         │         │         │        │
│          syscalls:sys_enter_* tracepoints              │
└────────────────────────────────────────────────────────┘
```

With the default `--type all`, the six C files are compiled as one program. [Traced Syscalls](#traced-syscalls) lists the tracepoints.

## Component Breakdown

### main.py - CLI and Orchestration
Parses command line arguments via Typer and wires together the loader, processor, detector, and renderer. Handles signal-based shutdown. This is the thinnest layer: it contains no business logic, just plumbing.

### loader.py - eBPF Program Lifecycle
Joins `common.c` and the selected tracers from the `ebpf/` directory into one C program, compiles it via BCC, attaches it to kernel tracepoints, and sets up ring buffer polling. It tells the C code how large the ring buffer is and which process is the tracer. Also handles stopping: on Ctrl+C, on SIGTERM, or when an event cannot be written anymore, it leaves the ring buffer, detaches the eBPF programs and frees the BPF object.

### processor.py - Event Parsing and Enrichment
Defines `RawEvent` (a ctypes Structure mirroring the C struct) and `TracerEvent` (a Python dataclass with enriched fields). Converts raw bytes from the ring buffer into structured Python objects. Enriches events with data from `/proc` (parent process name, username resolution). Implements filtering logic.

### detector.py - Detection Engine
Contains all security detection logic. Stateless rules evaluate individual events (e.g., "is this a setuid(0) by non-root?"). Stateful rules correlate events across time using a per-PID sliding window (e.g., "was there a connect before this shell execve?"). The matching `DetectionRule` gets stamped onto the event.

### renderer.py - Output Formatting
Three output modes. `LiveRenderer` uses Rich for color-coded streaming, one line per event. `JsonRenderer` writes one JSON object per line to stdout. `TableRenderer` collects events and prints a Rich table for every 20 of them, and for the rest when the tracer stops. `FileRenderer` writes JSON to a file alongside any other output mode.

### config.py - Constants and Rule Metadata
All magic numbers, file paths, detection rule definitions, severity levels, and event type mappings live here. Nothing is hardcoded elsewhere. Changing a detection rule's severity or adding a new sensitive file path only requires editing this file.

### ebpf/*.c - Kernel-Space Programs
`common.c` holds what every probe needs: the event struct, the ring buffer, and helpers that reserve an event, fill it and submit it. Five more C files, one per syscall category, define a `TRACEPOINT_PROBE` for each `syscalls:sys_enter_*` event they trace. The C code is intentionally minimal, all detection logic stays in Python.

### Traced Syscalls

Several syscalls can do the same thing. They are reported as one event type, named after one of them, so a detection rule has to handle each operation only once.

| Category | Event type | Syscalls |
|----------|------------|----------|
| process | execve | execve, execveat |
| process | clone | clone, clone3, fork\*, vfork\* |
| file | openat | openat, openat2, open\*, creat\* |
| file | unlinkat | unlinkat, unlink\* |
| file | renameat2 | renameat2, renameat, rename\* (the new name, or both names in one event each if the files are swapped) |
| file | truncate | truncate and ftruncate, when the new length is 0 |
| network | connect, bind, listen | the syscall of that name |
| network | accept4 | accept4, accept |
| privilege | setuid | setuid, setreuid, setresuid, when they set the real user ID |
| privilege | setgid | setgid, setregid, setresgid, when they set the real group ID |
| system | ptrace | ptrace |
| system | mount | mount (the source), fsopen (the filesystem type), move_mount (the target) |
| system | init_module | init_module, finit_module |

\* Only on architectures that have it. x86-64 does, arm64 does not.

`setreuid` and `setresuid` can also change only the effective user ID. Programs like `sudo` do that many times per run, so those calls are not reported. Mounting a new filesystem with a current `mount` produces two events, one for `fsopen` and one for `move_mount`. Both are traced because an exploit does not need a finished mount: the public one for CVE-2022-0185 works through `fsopen` and `fsconfig` and never calls `move_mount`.

## Data Flow

### Step by Step: From Syscall to Alert

```
1. Process calls execve("/bin/bash")
       │
2. Kernel hits tracepoint syscalls:sys_enter_execve
       │
3. eBPF program (process_tracer.c) fires:
   - Reserves space in ring buffer
   - Fills struct: pid, ppid, uid, comm, filename, timestamp
   - Submits to ring buffer
       │
4. Python callback (on_event in main.py) fires:
   - parse_raw_event() casts raw bytes to RawEvent ctypes struct
   - Converts to TracerEvent dataclass
   - Decodes comm/filename from null-terminated bytes
   - Joins a relative filename to its directory
   - Converts kernel timestamp to wall clock datetime
   - Resolves UID to username via pwd module
       │
5. detector.evaluate() checks:
   - Stateless: Is the event itself suspicious? No.
   - Stateful: Does it start a shell? Yes (/bin/bash). Did this
     process or its parent open a TCP connection in the last
     10 seconds? Check history deque.
     If yes -> DETECTION_RULES["D006"] (Reverse Shell, CRITICAL)
       │
6. should_include() applies user's filters:
   - Severity >= minimum? PID matches? Comm matches?
       │
7. enrich_event() adds parent process name from /proc
       │
8. With -o, file_renderer.render() appends the event to the file
       │
9. renderer.render() outputs:
   [14:30:01] CRITICAL execve         pid=1234 comm=python3 /bin/bash [Reverse Shell]
```

The order of the last steps matters. Enrichment comes after the filter because reading `/proc` takes several times as long as evaluating the rules, so it is done only for events that are shown. The file comes before the display, so an event is saved even if the terminal or the program behind the pipe is gone.

## Design Patterns

### Pattern: Kernel Simplicity, Userspace Complexity

The eBPF C programs do the bare minimum: read syscall arguments, fill a struct, push to ring buffer. All the interesting work (detection, correlation, enrichment, formatting) happens in Python.

Why? eBPF programs run inside the kernel with strict constraints:
- 512-byte stack limit
- No dynamic memory allocation
- No string manipulation beyond `bpf_probe_read_*`
- The verifier rejects anything complex

Moving logic to userspace also means you can change detection rules without recompiling eBPF programs, and you can unit test detection logic without root privileges.

### Pattern: Capture in the Kernel What Will Not Last

`cp backdoor /etc/cron.d/` never mentions `/etc/cron.d/backdoor`. It opens the directory and then calls `openat(3, "backdoor", ...)`. `cd /etc; cat shadow` opens just `shadow`. To match these against path rules, the tool has to find out which directory descriptor 3 or the working directory is.

Python could read that from `/proc/<pid>/fd/3` or `/proc/<pid>/cwd`, but by the time the event arrives a short-lived process like `cp` has often exited. So this is one job the kernel side does itself: for a relative name, the probe walks from the directory up to the root and stores the name of each directory on the way. Python joins and normalizes them.

### Pattern: Skip Your Own Events

The tracer makes syscalls too. Reading `/proc` for one event is an `openat`, which would be the next event, which would need the next read, and so on forever. `start_event()` in `common.c` therefore returns no event when the caller is the tracer. Every probe gets its event from this function, so none can forget the check.

The tracer is recognized by its PID namespace and PID together. The kernel sees host PIDs, but a tracer running in a container only knows its PID inside the container. Comparing the plain numbers would let its own events through and hide an unrelated host process with the same number.

### Pattern: Single Event Struct

All tracers use the same `struct event` layout from `common.c`, even though not every field is relevant to every event type. A process event doesn't need `addr_v4` and a network event doesn't need `filename`, but they share the same struct.

This seems wasteful, because most fields are zero in most events, but it has major advantages:
- One `RawEvent` ctypes definition in Python, not five
- One ring buffer callback, not five
- Simpler code, fewer bugs

The alternative (per-type structs with discriminated unions) would save memory but add complexity that isn't justified at this scale.

### Pattern: Deque-Based Correlation

The detection engine maintains a `collections.deque` per PID with a max length. Before each evaluation, events older than the correlation window are pruned for the process and its parent. This gives O(1) append and O(n) scanning where n is small (max 64 events per PID, 10-second window).

Only two kinds of events go into a deque: TCP connections over IPv4 and IPv6, and the most recent `execve`. The `execve` of a shell also goes into the deque of its parent. If the parent opens a connection afterwards, the rule can see that it has just started a shell. That is all the reverse shell rule needs. If everything were stored, a process could hide its connection behind 64 harmless file opens. It also keeps memory small, because a process that neither connects nor starts a program has no deque.

### Trade-offs

**Ring buffer vs perf buffer**: Ring buffer (used here) requires kernel 5.8+ but provides event ordering guarantees and lower overhead via the reserve/submit zero-copy API. The order holds within one ring buffer, which is why all tracers share one. Perf buffer works on older kernels (4.4+) but has per-CPU allocation waste and no ordering guarantee.

**BCC vs libbpf**: BCC requires LLVM on the host and uses ~80MB per tool. libbpf with CO-RE produces ~9MB standalone binaries. For a learning tool, BCC's Python API and iterative development experience win. For production, you'd switch to libbpf.

**Tracepoints vs kprobes**: Tracepoints are stable ABI, they won't break between kernel versions. Kprobes hook arbitrary kernel functions and can break when internal APIs change. This tool uses tracepoints exclusively.

## Data Models

### RawEvent (C struct / ctypes)

| Field | Type | Bytes | Purpose |
|-------|------|-------|---------|
| timestamp_ns | u64 | 8 | Time since boot, including time spent suspended |
| pid | u32 | 4 | Process ID |
| ppid | u32 | 4 | Parent process ID |
| uid | u32 | 4 | User ID |
| gid | u32 | 4 | Group ID |
| event_type | u32 | 4 | Enum: EXECVE=1...TRUNCATE=15 |
| flags | u32 | 4 | Open flags for openat |
| comm | char[16] | 16 | Process name (TASK_COMM_LEN) |
| filename | char[256] | 256 | File path or device name, as the process passed it |
| addr_v4 | u32 | 4 | IPv4 address (network order) |
| port | u16 | 2 | Port number (host order) |
| protocol | u16 | 2 | Address family (AF_UNIX=1, AF_INET=2, AF_INET6=10) |
| target_uid | u32 | 4 | Target UID for setuid |
| target_gid | u32 | 4 | Target GID for setgid |
| ptrace_request | u32 | 4 | ptrace operation type |
| target_pid | u32 | 4 | Target PID for ptrace |
| socket_type | u32 | 4 | Kind of socket for connect and bind (SOCK_STREAM=1 for TCP, SOCK_DGRAM=2 for UDP) |
| dir | char[12][40] | 480 | Directory names above a relative filename, innermost first, ending with `/` |
| padding | | 4 | Added by the compiler, because the size must be a multiple of 8 |
| **Total** | | **816** | |

### TracerEvent (Python dataclass)

Differs from RawEvent in:
- `timestamp` as `datetime` (converted from kernel nanoseconds)
- `filename` as a full path for process and file events, with `dir` joined in and `//`, `.` and `..` resolved
- `addr_v4` as dotted notation, empty for sockets that are not IPv4
- `username` resolved from UID
- `severity`, `detection`, `detection_id`, `mitre_id` from detection engine
- `extra` dict for enrichment data (parent_comm, etc.)

## Security Architecture

### Privilege Model
The tool requires root (CAP_SYS_ADMIN) to load eBPF programs. It checks at startup with `os.geteuid()` and exits with a clear message if not root.

### eBPF Safety
The kernel verifier ensures eBPF programs cannot:
- Access memory outside their stack or BPF maps
- Execute unbounded loops
- Call arbitrary kernel functions
- Crash the kernel

### Cleanup
Signal handlers (SIGINT, SIGTERM) trigger clean shutdown by clearing a flag. That alone is not enough on a busy machine: libbpf returns from the ring buffer only when it is empty, and new events may arrive as fast as old ones are read. So the callback also returns a negative number once the flag is cleared, which makes libbpf stop at once.

The tracer stops the same way when it cannot write an event, because the program reading the output has exited, as in `ebpf-tracer -f json | head -5`, or because the disk is full. It then exits with a status other than 0.

The `TracerLoader.cleanup()` method calls `bpf.cleanup()`, which detaches tracepoints and frees kernel resources. A `try/finally` block in `TracerLoader.poll()` ensures cleanup runs even on exceptions.

### Input Validation
Typer validates the CLI arguments via type annotations. A file for `-o` that cannot be opened is rejected before anything is loaded.

The events need more care. Their numbers come from the kernel, but the names in them are chosen by the processes being watched. Any local user can create a file called `/tmp/[/x]`, put terminal codes into a file name, or rename a process to a byte that is not valid UTF-8. If such a name could break or rewrite the output, it would be a way to hide from the tracer. Four rules prevent that:

- **Decoding cannot fail.** Bytes that are not valid UTF-8 are replaced by U+FFFD.
- **A terminal receives only printable characters.** The live and table renderers show any other character as an escape such as `\x1b` or `\n`. Characters that the terminal's encoding does not have are escaped too.
- **Names are not markup.** Rich reads `[bold]` in a plain string as a style. Names are passed as `Text` objects, which it shows as they are.
- **JSON escapes control characters itself.** `-f json` and `-o` therefore contain each name as the detection rules saw it.

## Configuration

All configuration lives in `config.py` as module-level constants:

| Setting | Value | Purpose |
|---------|-------|---------|
| RING_BUFFER_BYTES | 4 MB | Size of shared ring buffer, must be a power of two |
| DIR_DEPTH, DIR_NAME_LEN | 12, 40 | Directory names kept per event and their size, must match `common.c` |
| CORRELATION_WINDOW_SEC | 10 | Sliding window for stateful detection |
| MAX_EVENTS_PER_PID | 64 | Max events in correlation deque |
| MIN_KERNEL_MAJOR/MINOR | 5.8 | Minimum kernel version |
| SENSITIVE_READ_PATHS | /etc/shadow, etc. | Files that trigger D002 |
| SHELL_BINARIES | sh, bash, etc. | Binaries that count as "shells" |

## Performance Considerations

**Ring buffer sizing**: 4 MB holds about 5,000 events. The buffer only bridges bursts. If events arrive faster than Python handles them for longer than that, `ringbuf_reserve` returns NULL and events are dropped. The kernel allocates the whole buffer when the tracer starts and does not swap it out, so a larger `RING_BUFFER_BYTES` costs that much memory for as long as the tracer runs.

BCC's `BPF_RINGBUF_OUTPUT` takes the size in pages, not bytes. The loader divides `RING_BUFFER_BYTES` by the page size, because the same number read as pages would be 4096 times as much memory.

**Output**: What happens to an event decides how many the tracer can handle. Measured on one machine, without the kernel side:

| Mode | Events per second |
|------|-------------------|
| Not shown because of a filter, such as `-s MEDIUM` or `--detections` | 118,000 |
| `-f json --no-enrich` | 89,000 |
| `-f json` | 44,000 |
| live | 11,000 |
| `-f table` | 4,000 |

**Event enrichment**: Reading `/proc/<ppid>/comm` for every shown event adds latency. The `--no-enrich` flag disables this for high-volume scenarios.

**Username caching**: UID-to-username resolution uses a dict cache to avoid repeated `pwd.getpwuid()` calls.

**Detection engine**: Stateless rules are O(1) per event. Stateful rules scan the deque, which is bounded at 64 entries, so worst case is O(64) comparisons.

## Design Decisions

### Why Python, not Go or Rust?

BCC has mature, well-documented Python bindings. Go bindings exist (via cilium/ebpf) but use libbpf, not BCC. Rust has libbpf-rs. For a beginner project focused on teaching eBPF concepts, Python lets readers focus on the eBPF and security concepts rather than language complexity.

### Why one ring buffer, not per-tracer?

Because correlation depends on order. The kernel puts events into a ring buffer in the order they are reserved. With one buffer per tracer, Python would read one after the other, for example all process events and then all network events. A reverse shell connects and starts its shell within milliseconds, so the shell's `execve` would often be read before the `connect` that makes it suspicious, and the rule would find nothing.

One buffer also means one struct, one callback and one parsing path.

### Why tracepoints, not raw_tracepoints?

Raw tracepoints provide a `bpf_raw_tp_args` struct with fewer abstractions. They're slightly faster but harder to work with, you need to manually cast arguments. Standard tracepoints provide `args->` access with named fields, which is much more readable for a learning project.

### Why Typer for CLI?

Consistency with other projects in the repository. Typer provides automatic help generation, type validation, and shell completion with minimal code.

## Extensibility

### Adding a New Syscall

1. Check whether it does the same as a syscall that is already traced. If so, only steps 3 and 4 are needed
2. Add the event type to `EventType` enum in `config.py` and to `EVENT_TYPE_CATEGORIES`
3. Write a `TRACEPOINT_PROBE` in the appropriate `.c` file. Get the event from `start_event()`, or use one of the `record_` helpers. If some architectures lack the syscall, put `#ifdef __NR_name` around the probe
4. Describe the syscall's arguments in `tests/kernel_stub.h` and add it to `EVENT_TYPES` in `test_probes.py`
5. If it needs a new detection rule, add to `DETECTION_RULES` and implement in `detector.py`
6. The live and table output show the file name or address of an event. If the new event has something else to show, add a case to `_format_detail()` in `renderer.py`, and to `_event_to_dict()` for JSON

### Adding a New Detection Rule

1. Add a `DetectionRule` entry to `DETECTION_RULES` in `config.py`
2. Implement the check in `_check_stateless()` or `_check_stateful()` in `detector.py`
3. Add a test in `test_detector.py`

### Adding a New Output Format

1. Create a new renderer class in `renderer.py` with a `render(event)` method
2. Add the format name to the `OutputFormat` literal type in `config.py`
3. Handle it in `create_renderer()`

## Limitations

- **IPv6**: Network tracer only parses IPv4 (`sockaddr_in`). IPv6 connections are reported and count for the reverse shell rule, but without their address and port. Full support would require handling `sockaddr_in6` and a 128-bit address field.
- **Paths are compared by name**: Opening `/etc/shadow` through a symbolic link or as `/proc/self/root/etc/shadow` is reported under that other name, so no rule matches. A path is read up to 255 characters, so one padded with `/./././` to more than that is cut off before the interesting part. A working directory more than about ten levels deep leaves the path relative.
- **Long directory names are cut**: A path that is completed from a directory holds up to 39 bytes of each directory name. A name that fills this space is shown with `...` at the end, because it may be longer. Container IDs have 64 characters, so `cat config.json` in a Docker container directory is reported as `/var/lib/docker/containers/4f1c0de54b3a4d5e8f7a6b5c4d3e2f1a0b9c8d7.../config.json`. The same file opened by its full path has its full name.
- **Some file changes are not traced**: Creating a hard or symbolic link in a cron or systemd directory, renaming a log file within its filesystem, and cutting a log to a length other than 0.
- **Entry only**: Probes run when a syscall starts, so calls that fail are reported as well. If the memory that holds a path has not been loaded yet, the probe cannot read it and the event has no filename.
- **io_uring**: A program can open files by submitting requests to an io_uring instead of making the syscall for each. Those opens are not seen.
- **Reverse shells the rule misses**: Only the process and its direct parent are checked. In `cat pipe | sh | nc host port > pipe`, the shell and the connection belong to siblings. A shell that is a grandchild of the connected process, like the one `socat` starts for a `system:` address, is missed too. So is one that talks over UDP. A script that starts with `#!/bin/bash` and opens `/dev/tcp` itself is not recognized as a shell, because the kernel reports the name of the script and not `bash`.
- **Reverse shells the rule invents**: Any program that opens a TCP connection and starts a shell within ten seconds fits the pattern as well. Package managers do that when they run install scripts, `ssh` when its configuration contains `Match exec`, and `sshd` when a new session uses a forwarded port.
- **Container awareness**: No container ID or namespace detection. Adding this would require reading `/proc/<pid>/cgroup` or using BPF helpers for namespace IDs.
- **Argument capture**: Only the first argument (filename) is captured for execve. Full argv capture requires reading the pointer array, which is complex in eBPF due to verifier constraints.
- **File descriptor tracking**: The tool doesn't track fd-to-file mappings, so it can't correlate a `connect()` fd with a subsequent `dup2()` call.
- **No persistence**: Events are not stored unless you pass `-o`. For historical analysis, send that file or the JSON output to a log aggregation system.

## Comparison with Production Tools

| Feature | This Tool | Falco | Tetragon | Tracee |
|---------|-----------|-------|----------|--------|
| eBPF backend | BCC (Python) | libs (C) | cilium/ebpf (Go) | libbpf (Go) |
| Syscall coverage | 34 | 400+ | Any kernel function, set by policy | 400+ |
| Detection rules | 10 | 25 by default, 96 in total | Policy-based | About 30 |
| Enforcement | Detect only | Detect only | Detect + block | Detect only |
| Container awareness | No | Yes | Yes | Yes |
| Memory usage | ~80MB | ~50MB | ~30MB | ~60MB |
| Production ready | No (learning) | Yes | Yes | Yes |

This tool is a learning resource. It teaches the same fundamentals that power Falco and Tetragon, but at a scale where every line of code is readable and understandable.
