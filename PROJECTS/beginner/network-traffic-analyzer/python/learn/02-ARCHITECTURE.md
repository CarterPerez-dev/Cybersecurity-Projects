# System Architecture

This document breaks down how the system is designed and why certain architectural decisions were made.

## High Level Architecture

```
┌──────────────────────────────────────────────────────────┐
│                   CLI Interface (Typer)                  │
│                      main.py                             │
└────────────────────┬─────────────────────────────────────┘
                     │
         ┌───────────┼───────────┐
         │           │           │
         ▼           ▼           ▼
    ┌────────┐  ┌────────┐  ┌──────────┐
    │Capture │  │Analyze │  │Visualize │
    │ Engine │  │ PCAP   │  │ Charts   │
    └───┬────┘  └───┬────┘  └────┬─────┘
        │           │             │
        │     ┌─────┴──────┐      │
        │     │            │      │
        ▼     ▼            ▼      ▼
    ┌─────────────────────────────────┐
    │    Producer-Consumer Queue      │
    │                                 │
    │  ┌──────────┐   ┌─────────────┐│
    │  │ Producer │──>│    Queue    ││
    │  │ (Scapy)  │   │  (bounded)  ││
    │  └──────────┘   └──────┬──────┘│
    │                        │       │
    │                        ▼       │
    │                  ┌───────────┐ │
    │                  │ Consumer  │ │
    │                  │ (Process) │ │
    │                  └─────┬─────┘ │
    └────────────────────────┼───────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │   Statistics    │
                    │   Collector     │
                    │ (Thread-Safe)   │
                    └────────┬────────┘
                             │
         ┌───────────────────┼────────────────┐
         │                   │                │
         ▼                   ▼                ▼
    ┌────────┐         ┌─────────┐      ┌────────┐
    │Console │         │  Export │      │ Charts │
    │ Output │         │JSON/CSV │      │  PNG   │
    └────────┘         └─────────┘      └────────┘
```

### Component Breakdown

**CLI Interface (main.py)**
- Purpose: Provides user-facing commands (capture, analyze, export, chart)
- Responsibilities: Argument parsing, command routing, error display
- Interfaces: Calls CaptureEngine, analyze_pcap_file, and visualization functions

**Capture Engine (capture.py)**
- Purpose: Real-time packet capture with producer-consumer threading
- Responsibilities: Raw socket management, privilege checking, graceful shutdown, counting lost packets
- Interfaces: AsyncSniffer from Scapy, Queue for threading, StatisticsCollector for metrics

**Analyzer (analyzer.py)**
- Purpose: Protocol identification and packet field extraction
- Responsibilities: Layer dissection, protocol classification, data structure conversion
- Interfaces: Accepts Scapy Packet objects, returns PacketInfo dataclasses

**Capture File (capture_file.py)**
- Purpose: Tell a capture that was read to its end from one that breaks off
- Responsibilities: Following the lengths in front of all records while Scapy reads the file
- Interfaces: CaptureFile stands between a file or pipe and Scapy's PcapReader, is_complete() has the answer afterwards

**Statistics Collector (statistics.py)**
- Purpose: Thread-safe aggregation of packet metrics
- Responsibilities: Counter management, bandwidth sampling, endpoint tracking
- Interfaces: record_packet() called from consumer thread, get_statistics() for snapshots that no later packet changes

**Filter Builder (filters.py)**
- Purpose: Type-safe BPF filter expression construction
- Responsibilities: Input validation, expression combination, BPF syntax generation
- Interfaces: Fluent API for chaining filters, build() produces BPF string, validate_bpf_filter() compiles any BPF string for an interface

**Visualization (visualization.py)**
- Purpose: Generate charts from capture statistics
- Responsibilities: Matplotlib figure creation, chart styling, file export
- Interfaces: Accepts CaptureStatistics, produces Figure objects

**Export (export.py)**
- Purpose: Serialize capture data to disk formats, and read a JSON export back
- Responsibilities: JSON/CSV formatting, data structure conversion
- Interfaces: Takes CaptureStatistics and PacketInfo lists, writes files, load_from_json() returns the same objects

**Output (output.py)**
- Purpose: Rich console formatting for terminal display
- Responsibilities: Table generation, colored output, keeping file names and filters free from Rich's markup
- Interfaces: One console for results and one on stderr for warnings and errors, print_* functions for different data types

## Data Flow

### Live Packet Capture Flow

Step by step walkthrough of what happens during live capture:

```
1. User runs command → capture() in main.py
   Parses arguments (interface, filter options, count, timeout)
   Builds one BPF filter from --protocol, --port, --host, and --filter
   Creates CaptureConfig dataclass, which refuses a count or timeout of 0 or less

2. Config → CaptureEngine.__init__() in capture.py
   Resolves the interface, without a name the one with the default route
   Compiles the BPF filter for that interface
   Initializes Queue(maxsize=10000)
   Creates StatisticsCollector

3. CaptureEngine.start() → AsyncSniffer.start()
   Opens the capture socket, with the filter and in promiscuous mode
   Scapy starts producer thread on that socket
   Calls _enqueue_packet callback for each packet
   Producer: packet → Queue.put_nowait()

4. Consumer thread _process_packets() runs in parallel
   Loop: Queue.get() → extract_packet_info() → record_packet()
   Packet → extract_packet_info() in analyzer.py
   PacketInfo → record_packet() in statistics.py

5. Statistics update (thread-safe with lock)
   Take a bandwidth sample if the packet belongs to a later second
   Increment counters (total_packets, total_bytes)
   Update protocol_distribution dict
   Update endpoint statistics

6. The capture ends: packet count, timeout, Ctrl+C, or SIGTERM
   Ctrl+C: GracefulCapture calls request_stop(), which sets a flag
   CaptureEngine.wait() sees it and stops the sniffer → producer thread exits
   wait() asks the kernel how many packets it dropped (Linux only) and closes the socket
   wait() queues an end marker → consumer finishes the queue, then exits
   Second Ctrl+C: consumer counts the rest of the queue as dropped
   Returns final CaptureStatistics snapshot

7. Statistics → print_*() functions in output.py
   Shows capture summary panel
   Formats Rich tables for protocols, top talkers
   Adds one for the bandwidth if the capture lasted at least a second

8. GracefulCapture restores the signal handlers when the report is written
```

The same flow in code, shortened:

```python
# main.py
def capture(interface, protocol, port, host, filter_expr, count, timeout, output, verbose):
    config = CaptureConfig(
        interface = interface,
        bpf_filter = _build_filter(protocol, port, host, filter_expr),
        packet_count = count,
        timeout_seconds = timeout,
    )
    engine = CaptureEngine(config = config)
    with GracefulCapture(engine) as cap:  # start() spawns the threads
        stats = cap.wait()
        print_capture_summary(stats)

# capture.py, in the consumer thread
while (packet := self._queue.get()) is not None:
    info = extract_packet_info(packet)
    self._stats.record_packet(info)
```

### PCAP File Analysis Flow

```
1. User: netanal analyze traffic.pcap
   ↓
2. analyze() in main.py
   Calls _analyze_pcap_to_stats(), as stats, export, and chart do
   ↓
3. analyze_pcap_file() in analyzer.py
   Opens the file or pipe as a CaptureFile, and PcapReader on top of it
   extract_packet_info() → PacketInfo for each packet
   ↓
4. CaptureFile.is_complete() in capture_file.py
   Tells whether the file was read to its end, or main.py prints a warning
   ↓
5. StatisticsCollector in statistics.py
   start() with the timestamp of the first packet
   record_packet() for each packet, sorted by timestamp
   finish() with the timestamp of the last packet
   ↓
6. Returns CaptureStatistics
   ↓
7. output.py formats and displays
   Protocol table, top talkers, summary
```

The timestamps in step 5 are what makes duration and bandwidth true. A file is read in a fraction of the time it covers, so a collector that looked at the clock would report the speed of your computer and not that of the network.

Step 4 exists because a pcap file does not say how many packets it holds. When a capture is killed or a copy is interrupted, the file just stops, often inside a packet, and a reader that treats this as the normal end reports half the traffic as if it were all of it. Scapy does. It also stops without an error at a damaged block, however much follows. The packets before that point are still worth reporting, so the result is a warning on stderr and not an error.

Every record in the file starts with its own length. `CaptureFile` passes the bytes on to Scapy and follows these lengths while it does, so it always knows how many bytes the current record still needs. At the end there must be none missing and nothing left to read. It could look at the file a second time instead and compare its size, but `tcpdump -w - | netanal analyze /dev/stdin` has no second time and no size.

### Error Flow

```
capture.py, analyzer.py, filters.py, export.py, visualization.py
   Raise a subclass of NetAnalError with a message for the user
   ↓
_report_errors() in main.py, a decorator on every command that can fail
   Prints "Error: ..." to stderr and exits with code 1
```

A mistyped interface or a file that is not a capture is an everyday mistake, and a traceback is no help with it. The modules translate what Scapy, libpcap, and the operating system raise into the few exception types in `exceptions.py`, all of them subclasses of `NetAnalError`. A script that imports the package can handle every failure with one `except NetAnalError`, or tell them apart. Any other exception is a bug, in the package or in your own callback, and keeps its traceback.

A capture cannot be repeated, so whatever makes it impossible has to come up before it starts. The interface and the filter are checked when the engine is created, the output file after that, and the socket is opened by `start()` itself and not in a thread later. A typo in `-o` costs a second and not an hour of traffic.

## Design Patterns

### Producer-Consumer Pattern

**What it is:**
Separates data generation from data processing using a queue buffer. Producer threads add items to queue, consumer threads remove and process items. Decouples rate of production from rate of consumption.

**Where we use it:**
`CaptureEngine` in `capture.py` implements the full pattern. AsyncSniffer is the producer, _process_packets loop is the consumer.

**Why we chose it:**
Packets keep arriving while the previous ones are processed (protocol identification, statistics updates, optional callbacks). If the thread that receives them had to wait for a slow callback, the kernel's small buffer would be full in no time. A queue bridges such moments.

**Trade-offs:**
- Pros: Prevents packet loss when processing lags for a while, decouples concerns
- Cons: Uses memory for queue buffer, adds latency (packets delayed in queue), requires thread synchronization, does not make anything faster (see [Performance Considerations](#performance-considerations))

Example implementation:
```python
# Producer callback
def _enqueue_packet(self, packet: Packet) -> None:
    if self._is_over():
        return

    try:
        self._queue.put_nowait(packet)
    except Full:
        self._count_dropped_packet()

# Consumer loop
def _process_packets(self) -> None:
    try:
        while (packet := self._queue.get()) is not None:
            if self._backlog_skipped:
                self._count_dropped_packet()
                continue

            info = extract_packet_info(packet)
            self._stats.record_packet(info)
            if self._on_packet:
                self._on_packet(info)
    except BaseException as e:
        self._processing_error = e
        self.request_stop()
        self._discard_packets()
```

The producer never blocks on slow processing. The consumer processes at its own pace. If queue fills, packets drop with counter increment rather than crashing.

**How the consumer stops:**
The obvious way to end the consumer is a flag that it checks on every turn. That loses data: when the flag goes up, everything still in the queue has been captured but not counted. Here the end is an item in the queue itself. Once the producer has finished, `wait()` puts `None` behind the last packet and joins the thread. The consumer reaches the marker only after it has processed everything in front of it.

This only works while somebody reads the queue. If the consumer died on an error, `wait()` would block forever putting the marker into a full queue. So on an error it stores the exception, asks for a stop, and keeps emptying the queue. `wait()` then raises the stored exception in the caller's thread, where it can be handled.

There is a flag as well, but it does not end the consumer. A slow callback can need minutes for a full queue, and the user may not want to wait for that. When `_backlog_skipped` is set, the consumer still takes every packet out of the queue up to the marker, but only counts it as dropped. So the summary says how many packets are missing from it.

### Builder Pattern

**What it is:**
Constructs complex objects step by step through a fluent interface. Each method returns self, enabling method chaining. Final build() call produces the result.

**Where we use it:**
`filters.py` implements FilterBuilder for BPF expressions. `_build_filter()` in `main.py` turns `--protocol`, `--port`, and `--host` into one filter with it.

**Why we chose it:**
BPF syntax is error-prone. The builder validates every value at the step that adds it, and nobody has to concatenate strings.

**Trade-offs:**
- Pros: Type safety, input validation, readable API, prevents injection
- Cons: More code than raw strings, requires understanding the builder

Example:
```python
filter_expr = (
    FilterBuilder()
    .protocol(Protocol.TCP)
    .port(443)
    .host("192.168.1.1")
    .build()
)
# Result: "(tcp) and port 443 and host 192.168.1.1"

# Validates each input:
def _validate_port(port_number: int) -> None:
    if not PortRange.MIN <= port_number <= PortRange.MAX:
        raise ValidationError(f"Port must be 0-65535, got {port_number}")
```

### Dataclass with Slots Pattern

**What it is:**
Python dataclasses with `slots=True` reduce memory usage by storing attributes in fixed slots instead of a dict. Frozen dataclasses are immutable.

**Where we use it:**
All models in `models.py` use dataclasses with slots.

**Why we chose it:**
Packet captures generate thousands to millions of PacketInfo objects. With slots an object takes 104 bytes instead of 152, about 30% less. Immutability prevents accidental modification.

**Trade-offs:**
- Pros: Lower memory usage, immutability safety, clear schema
- Cons: Cannot add attributes dynamically, slightly slower instantiation

Example:
```python
@dataclass(frozen = True, slots = True)
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: Protocol
    size: int
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
```

With 1 million packets, slots save 48 MB compared to dict-based attributes. The values an object refers to need more than the object itself: with its address strings and numbers, a PacketInfo from a real capture takes about 640 bytes, so a million of them take about 640 MB.

### Context Manager Pattern

**What it is:**
Objects implementing `__enter__` and `__exit__` for resource setup and cleanup. Used with `with` statements to ensure cleanup even on exceptions.

**Where we use it:**
`capture.py` implements the GracefulCapture context manager.

**Why we chose it:**
Ensures graceful shutdown even if user Ctrl+C's or exceptions occur. Signal handlers restore properly and capture stops cleanly.

The handler itself does almost nothing: it sets a flag that asks the engine to stop. A handler runs at any point of the main thread, so waiting for other threads inside it can deadlock. Exiting from it would throw away the results, and would end the whole program when `capture_packets()` is called as a library function. The main thread is already inside `wait()`, which notices the request within a tenth of a second and returns the statistics as after any other capture.

**One signal can arrive twice:**
A second signal does not always mean that somebody has pressed Ctrl+C again. When the time in `timeout 60 uv run netanal capture` is up, `timeout` sends SIGTERM to its whole process group, which includes `uv` and `netanal`. `uv` then forwards the one that it received, so `netanal` gets another. If the handler were gone by then, the second signal would end the program in the middle of the report.

So the handler stays until the `with` block is left, and `main.py` prints and exports the results inside of the block. A repeated signal still has a meaning: it skips the packets that are waiting in the queue and counts them as dropped. For somebody who presses Ctrl+C again because a slow terminal has not caught up, the results follow at once. After a copy of the first signal, the summary says what is missing.

A callback that hangs cannot be ended this way, because nothing in Python can stop a thread from outside. On Linux and macOS, `Ctrl+\` sends SIGQUIT, which `netanal` does not handle. It ends the program at once and without results.

**Trade-offs:**
- Pros: Guaranteed cleanup, clean syntax, exception safe
- Cons: Additional boilerplate, understanding `__enter__/__exit__` protocol

Example, shortened to one signal:
```python
class GracefulCapture:
    def __enter__(self) -> CaptureEngine:
        # Setup: Install signal handlers
        self._interrupted = False
        self._original_sigint = signal.signal(signal.SIGINT, self._handle_signal)
        self._engine.start()
        return self._engine

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Cleanup: Stop capture, restore handlers
        try:
            if self._engine.is_running:
                self._engine.stop()
        finally:
            self._restore_handlers()

    def _handle_signal(self, _signum, _frame):
        is_repeated = self._interrupted
        self._interrupted = True
        self._engine.request_stop(skip_backlog = is_repeated)

# Usage in main.py
with GracefulCapture(engine) as cap:
    stats = cap.wait()
    print_capture_summary(stats)
```

## Layer Separation

```
┌────────────────────────────────────┐
│    CLI Layer (main.py)             │
│    - Command definitions           │
│    - Argument parsing              │
│    - User interaction              │
└────────────────────────────────────┘
           ↓ calls
┌────────────────────────────────────┐
│    Service Layer                   │
│    - capture.py: CaptureEngine     │
│    - analyzer.py: Protocol logic   │
│    - filters.py: Filter building   │
└────────────────────────────────────┘
           ↓ uses
┌────────────────────────────────────┐
│    Data Layer                      │
│    - statistics.py: Aggregation    │
│    - models.py: Data structures    │
│    - constants.py: Configuration   │
└────────────────────────────────────┘
           ↓ produces
┌────────────────────────────────────┐
│    Output Layer                    │
│    - output.py: Console display    │
│    - visualization.py: Charts      │
│    - export.py: File I/O           │
└────────────────────────────────────┘
```

### Why Layers?

Separation of concerns prevents tight coupling. CLI commands don't know about Scapy internals. CaptureEngine doesn't know about Rich formatting. Changes to visualization don't affect statistics collection.

### What Lives Where

**CLI Layer (main.py):**
- Files: main.py, __main__.py
- Imports: Can import from all layers
- Forbidden: Direct Scapy usage, Rich formatting (delegate to output.py), Matplotlib (delegate to visualization.py)

**Service Layer:**
- Files: capture.py, analyzer.py, filters.py
- Imports: Data layer only, no CLI or output dependencies
- Forbidden: print statements (return data instead), sys.exit() (raise exceptions)

**Data Layer:**
- Files: statistics.py, models.py, constants.py, exceptions.py
- Imports: Only standard library and type hints
- Forbidden: Any I/O, any third-party imports (except type checking)

**Output Layer:**
- Files: output.py, visualization.py, export.py
- Imports: Data layer for models, third-party formatting libraries
- Forbidden: Business logic, packet processing

## Data Models

### PacketInfo

```python
# models.py
@dataclass(frozen = True, slots = True)
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: Protocol
    size: int
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
```

**Fields explained:**
- `timestamp`: Unix epoch time from packet capture. Float for microsecond precision. Used for bandwidth calculations and time-series analysis.
- `src_ip/dst_ip`: String IP addresses (IPv4 or IPv6). Not validated at model level (analyzer validates). Used for endpoint tracking. Frames without an IP or ARP header, such as LLDP, get 0.0.0.0 for both. So does an ARP frame about something other than IP addresses: its sender chooses the type and length of the addresses, and Scapy returns raw bytes for whatever is neither IPv4 nor IPv6.
- `protocol`: Protocol enum (TCP, UDP, ICMP, etc). Determined by analyzer.identify_protocol(). Used for distribution statistics. ICMP covers ICMPv6 as well.
- `size`: Packet size in bytes on the wire, including all headers. A capture made with `tcpdump -s 96` holds only the first 96 bytes of each packet, but its file also states the full length, and that is what counts for bandwidth and traffic volume.
- `src_port/dst_port`: Optional because ICMP/ARP don't have ports. None means not applicable or not extracted.
- `src_mac/dst_mac`: Optional Layer 2 addresses. Useful for local network analysis, less relevant for routed traffic.

**Relationships:**
- Frozen dataclass prevents accidental modification after creation
- Created by analyzer.extract_packet_info() from Scapy Packet objects
- Consumed by statistics.StatisticsCollector.record_packet()
- Kept in a list when a pcap file is read and by `capture --output`, which writes every packet at the end. A capture without `--output` keeps only the statistics

### EndpointStats

```python
# models.py
@dataclass(slots = True)
class EndpointStats:
    ip_address: str
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0

    @property
    def total_packets(self) -> int:
        return self.packets_sent + self.packets_received

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_received
```

**Purpose:** Track bidirectional traffic for each IP address. Used for "top talkers" identification and baseline establishment.

**Relationships:**
- Mutable (not frozen) because counters increment throughout capture
- One instance per unique IP address seen
- Stored in statistics.StatisticsCollector._endpoints dict
- Properties enable sorting by total volume without storing redundant fields

## Security Architecture

### Threat Model

What we're protecting against:

1. **Privilege escalation** - Ensure packet capture only works with proper permissions. No bypassing OS security. Check capabilities explicitly before attempting capture.

2. **Filter injection** - Malicious filter strings could crash the kernel or bypass intended restrictions. Validate all user input before passing to BPF compiler.

3. **Resource exhaustion** - Unbounded queues or memory usage could DoS the monitoring system. Use bounded buffers and reasonable limits.

What we're NOT protecting against (out of scope):

- **Physical network access** - Assume attacker can plug into the network. This tool doesn't prevent that.
- **Encrypted payload inspection** - We analyze metadata and headers, not encrypted content. TLS decryption requires MITM proxies.
- **Quantum computing threats** - Future attacks on cryptographic protocols aren't addressed by packet capture tools.

### Defense Layers

```
Layer 1: Privilege Validation
    ↓ (check_capture_permissions() in capture.py)
Layer 2: Input Validation
    ↓ (FilterBuilder and validate_bpf_filter() in filters.py)
Layer 3: Resource Limits
    ↓ (CaptureEngine in capture.py, constants.py)
Layer 4: Error Handling
    ↓ (exceptions.py, _report_errors() in main.py)
```

**Why multiple layers?**

Defense in depth. If input validation has a bug, resource limits prevent DoS. If privilege check bypasses, kernel still enforces permissions. Each layer catches different attack vectors.

## Storage Strategy

### In-Memory Statistics

**What we store:**
- Aggregate counters (total packets, bytes, dropped packets)
- Per-protocol distributions
- Per-endpoint statistics
- Bandwidth samples (time-series)

**Why in-memory:**
Performance. The statistics change with every packet, and updating them in memory takes less than a microsecond. Writing them to disk each time would take much longer, and the next packets would have to wait for it.

**Memory management:**
```python
# constants.py
class CaptureDefaults:
    QUEUE_SIZE: Final[int] = 10_000
    BANDWIDTH_SAMPLE_INTERVAL_SECONDS: Final[float] = 1.0
```

The queue holds up to 10,000 packets. In there a packet is not a string of bytes but a chain of Scapy objects, which takes several times as much memory as the packet had bytes on the wire:

| Frame | One queued packet | Full queue |
|-------|-------------------|------------|
| 60 bytes | 4.4 KB | 44 MB |
| 1,514 bytes, a full Ethernet frame | 8.8 KB | 87 MB |
| 65,454 bytes, possible on loopback | 200 KB | 2 GB |

Bandwidth samples add 0.5 MB per hour, one of 136 bytes every second. Endpoint stats take about 200 bytes for each IP address seen.

### Disk Export

Optional export to JSON/CSV for persistence:
```python
# export.py
def export_to_json(
    stats: CaptureStatistics,
    filepath: Path,
    packets: list[PacketInfo] | None = None,
    options: ExportOptions | None = None,
) -> None:
```

Only happens on demand, not during capture. Separates hot path (capture) from cold path (analysis).

## Configuration

### Environment Variables

```bash
NO_COLOR=1           # Disables colored output for CI/CD environments
CI=1                 # Optimizes output for continuous integration
PYTHONUNBUFFERED=1   # Forces unbuffered stdout for real-time logs
```

### Configuration Strategy

Constants in `constants.py` provide sensible defaults. Command-line arguments override defaults. No config files to avoid complexity for a simple tool.

**Development:**
```python
# constants.py provides overridable defaults
CaptureDefaults.QUEUE_SIZE = 10_000  # Balance memory vs packet loss
```

**Production:**
Adjust queue size to the bursts you expect and the memory you have. A larger queue bridges a longer burst. It does not raise the rate that the program can sustain, because no packet gets processed any faster (see below).

## Performance Considerations

All numbers here were measured with the code of this project, Python 3.14, and Scapy 2.8 on a Core i7-14700K. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows how to repeat it on your machine.

### Bottlenecks

Where this system gets slow under load:

1. **Dissection** - Scapy creates Python objects for every layer and every field of a packet. That takes 50 to 75 microseconds per packet, five to seven times as long as everything this project does with it afterwards (about 11 microseconds, nearly all of it to extract the PacketInfo).

2. **One interpreter lock** - Producer and consumer are two threads, but Python executes only one of them at a time. Their times add up, and a second CPU core does not help.

That leaves 12,000 to 16,000 packets per second in theory. A live capture on loopback recorded between 7,000 and 9,500, because receiving packets and switching between the threads takes time as well. With full-size Ethernet frames this is about 0.1 Gbit/s. Small frames are no faster to dissect than large ones, so for the same number of bytes they are much worse. The kernel drops what arrives beyond that rate, and on Linux the report says how much it was.

The queue and the statistics lock are not on the list. Taking a lock that nobody holds costs 45 nanoseconds, and the consumer is the only thread that takes it for every packet.

### Optimizations

What we did to make it faster:

- **BPF filtering in kernel**: The kernel drops what does not match before it copies anything, so those packets cost this program nothing. At 1,000 packets per second, of which 50 matched, a capture without a filter used 23% of a CPU core and one with a filter 2%. This is the CPU time of the process over 10 seconds, minus that of a capture without traffic.

- **Bounded queue with non-blocking put**: Using `put_nowait()` with explicit dropped counter prevents producer blocking. Capture thread never waits on slow consumer.

- **Dataclass slots**: Reduces the memory of a PacketInfo object by 30%. That matters for `--output` and for pcap files, where all of them are kept. It has no effect on the queue, which holds Scapy packets.

- **Minimal string formatting**: Only format output when displaying, not during capture. `print_packet()` only called if `--verbose` flag set.

### Scalability

**Vertical scaling:**
A faster CPU core helps. More cores do not, because of the interpreter lock, and more memory only allows a longer queue.

**Horizontal scaling:**
Separate processes do run in parallel. Several captures with different filters, one per subnet for example, each get a core of their own. What is missing for that:
- Something that starts the processes and splits the traffic between them
- Adding up their statistics, for which `load_from_json()` can read the exports back

For a link with gigabits of traffic, let a program written in C do the capturing. `tcpdump -w` or `dumpcap` write a pcap file, and `netanal analyze` reads it afterwards, when there is no hurry.

## Design Decisions

### Decision 1: AsyncSniffer vs sync sniff()

**What we chose:**
AsyncSniffer with background thread

**Alternatives considered:**
- `sniff(prn=callback)` - Rejected because blocks the main thread, preventing graceful shutdown
- `sniff(timeout=1)` in loop - Rejected because introduces gaps where packets can be lost between timeout and restart

**Trade-offs:**
Gained: Responsive UI, graceful shutdown, concurrent processing
Lost: Slightly more complex threading logic, need for queue management, and a timeout of our own. `sniff()` takes one, but since Scapy 2.8 `AsyncSniffer` raises an error for it. `start()` stores the deadline and `wait()` stops the sniffer once it has passed.

### Decision 2: Thread locks vs lock-free algorithms

**What we chose:**
`threading.Lock()` for statistics protection

**Alternatives considered:**
- Lock-free atomics - Rejected because Python doesn't have true atomic operations (GIL exists but doesn't help here)
- No synchronization - Rejected because causes race conditions and data corruption

**Trade-offs:**
Gained: Correctness, simplicity, standard patterns
Lost: Next to nothing. The lock costs 45 nanoseconds per packet, and Python never reaches the rates at which threads would queue up for it

### Decision 3: Dataclasses vs named tuples

**What we chose:**
Frozen dataclasses with slots

**Alternatives considered:**
- Named tuples - Rejected because lack type checking, no default values, harder to extend
- Regular classes - Rejected because boilerplate code, no automatic `__repr__`, more memory

**Trade-offs:**
Gained: Type safety, defaults, less boilerplate, better memory usage
Lost: Requires Python 3.10+ for slots in dataclasses

## Next Steps

Now that you understand the architecture:

1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for code walkthrough showing how each component actually works
2. Try modifying queue size in constants.py and observe impact on packet loss under load
3. Trace a single packet from capture through statistics to output by adding debug prints
