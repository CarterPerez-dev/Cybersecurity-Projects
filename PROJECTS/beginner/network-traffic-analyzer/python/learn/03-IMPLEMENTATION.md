# Implementation Guide

This document walks through the actual code. We'll build key features step by step and explain the decisions along the way.

## File Structure Walkthrough

```
network-traffic-analyzer/python/
├── src/netanal/
│   ├── __init__.py          # Package exports, version info
│   ├── __main__.py          # Entry point for python -m netanal
│   ├── main.py              # Typer CLI commands (capture, analyze, export, chart)
│   ├── capture.py           # Producer-consumer packet capture engine
│   ├── analyzer.py          # Protocol dissection using Scapy layers
│   ├── capture_file.py      # Notices when the end of a capture file is missing
│   ├── filters.py           # Type-safe BPF filter builder
│   ├── statistics.py        # Thread-safe statistics aggregation
│   ├── models.py            # Data models (PacketInfo, Protocol, CaptureStatistics)
│   ├── visualization.py     # Matplotlib chart generation
│   ├── export.py            # JSON/CSV serialization
│   ├── output.py            # Rich console formatting
│   ├── constants.py         # Configuration constants
│   └── exceptions.py        # Custom exception hierarchy
├── tests/
│   ├── replay.py              # Capture socket that delivers prepared frames
│   ├── conftest.py            # Fixtures that capture from it and run commands without root
│   ├── test_capture.py        # Capture engine and signal handling tests
│   ├── test_loopback.py       # Tests on the real loopback interface, run by just test-live
│   ├── test_analyzer.py       # Protocol identification and pcap tests
│   ├── test_capture_file.py   # Tests with capture files that are cut off or damaged
│   ├── test_statistics.py     # Capture time and bandwidth sample tests
│   ├── test_cli.py            # Command output and error message tests
│   ├── test_output.py         # Tests for tables in narrow terminals, names with brackets, and units
│   ├── test_visualization.py  # Tests for the bandwidth chart and the protocol colors
│   ├── test_export.py         # Tests for reading exports back and for files that fail
│   ├── test_filters.py        # FilterBuilder and filter validation tests
│   ├── test_justfile.py       # Tests that recipes pass their arguments on, skipped without just
│   └── test_models.py         # Data model tests
└── pyproject.toml           # Dependencies and build config
```

## Building the Packet Capture Engine

### Step 1: Producer-Consumer Setup

What we're building: A capture engine that receives packets from Scapy in one thread and processes them in another, and that knows how many it has lost.

The core challenge is that packets arrive asynchronously at unpredictable rates. If processing blocks the capture thread, packets get dropped. The solution is a producer-consumer pattern with a bounded queue.

From `capture.py` (shortened, without the check for Npcap on Windows):

```python
class CaptureEngine:
    def __init__(
        self,
        config: CaptureConfig,
        on_packet: Callable[[PacketInfo], None] | None = None,
        queue_size: int = CaptureDefaults.QUEUE_SIZE,
    ) -> None:
        self._config = config
        self._interface = resolve_interface(config.interface)
        bpf_filter = config.bpf_filter
        if bpf_filter and not validate_bpf_filter(bpf_filter, self._interface):
            raise InvalidFilterError(f"Invalid BPF filter: {bpf_filter}")

        self._on_packet = on_packet
        self._queue: Queue[Packet | None] = Queue(maxsize = queue_size)
        self._stats = StatisticsCollector()
        self._socket: SuperSocket | None = None
        self._sniffer: AsyncSniffer | None = None
        self._processor_thread: threading.Thread | None = None
        self._processing_error: BaseException | None = None
        self._stop_requested = False
        self._backlog_skipped = False
        self._deadline = math.inf
        self._dropped_packets = 0
        self._kernel_counts_drops = False
        self._running = False
        self._count_lock = threading.Lock()
```

**Why this code works:**

- **resolve_interface()**: Raises a CaptureError for an interface that does not exist. Without a name it returns the interface with the default route. That is the one Scapy would open, and only that one, so the CLI can print which interface it is about to capture on.

- **validate_bpf_filter()**: Compiles the filter for this interface. A typo raises an InvalidFilterError here, before any thread or socket exists.

- **Queue[Packet | None]**: Bounded buffer between threads. `maxsize = 10000` means if queue fills, producer drops packets rather than blocking. This prevents capture thread from slowing down. `None` is the end marker that tells the consumer nothing more is coming.

- **StatisticsCollector**: Separate object handles all metrics. Keeps capture logic separate from statistics logic.

- **Two plain flags**: _stop_requested records that somebody asked the capture to end, and _backlog_skipped that nobody wants to wait for the packets still in the queue. A signal handler sets them, see step 6 for why neither is a `threading.Event`.

- **Deadline**: The moment the timeout is up, or infinity without one.

- **Lock**: _count_lock protects _dropped_packets, which more than one thread changes.

**Common mistakes here:**

```python
# Wrong: unbounded queue
self._queue = Queue()  # Can grow to gigabytes, OOM kills process

# Wrong: the stop flag ends the consumer
while not self._stop_requested:  # Loses every packet still in the queue
    packet = self._queue.get()

# Wrong: giving up on the consumer after a while
self._processor_thread.join(timeout = 2.0)  # Slow callback, incomplete results
```

### Step 2: Producer Thread Setup

Now we need to start Scapy's AsyncSniffer as the producer.

In `capture.py`:

```python
def start(self) -> None:
    if self._running:
        return

    self._socket = self._open_socket()
    self._stop_requested = False
    self._backlog_skipped = False
    self._processing_error = None
    self._running = True

    with self._count_lock:
        self._add_kernel_drops()
        self._dropped_packets = 0

    self._stats.reset()
    self._stats.start()

    self._processor_thread = threading.Thread(
        target = self._process_packets,
        daemon = True,
    )
    self._processor_thread.start()

    self._deadline = time.monotonic() + (self._config.timeout_seconds or math.inf)
    self._sniffer = AsyncSniffer(
        opened_socket = self._socket,
        prn = self._enqueue_packet,
        store = False,
        count = self._config.packet_count or 0,
    )
    self._sniffer.start()
```

**What's happening:**

1. Check _running flag to prevent double-start (would create duplicate threads)
2. Open the capture socket (step 3 below)
3. Reset counters and statistics to zero (clean slate for new capture)
4. Start consumer thread BEFORE producer (so queue has a consumer when packets arrive)
5. Hand AsyncSniffer the open socket and _enqueue_packet as callback (`prn` parameter)
6. AsyncSniffer.start() spawns producer thread internally

**Why we do it this way:**

Scapy would open the socket too, but in its own thread. An interface that is down or a missing privilege would then fail out of sight, while `start()` returns as if all was well. Opening it here means that `start()` either works or raises the reason, and that no thread is left behind if it fails.

Starting consumer before producer prevents queue overflow during initialization. If producer runs first and consumer thread hasn't started yet, queue fills immediately.

With `store = True` Scapy would keep every packet until the capture ends. Nobody needs them, because the consumer has already taken from each packet what the statistics count.

Scapy counts the packets, but the timeout is kept here. `AsyncSniffer` accepted one up to Scapy 2.7 and raises a `ValueError` for it since 2.8. `time.monotonic()` never jumps when the system clock is corrected, which makes it the right clock for a deadline.

The two flags start at False for every capture, because a signal can also arrive after the last one is over. Ctrl+C at that moment must not end the next capture of the same engine. The opposite case is Ctrl+C while the socket is being opened: resetting the flags forgets it. `GracefulCapture` remembers it and repeats the request when `start()` has returned.

Daemon threads automatically exit when main program exits. Non-daemon threads would keep program alive even after user Ctrl+C's.

**Alternative approaches:**

- **Approach A**: Use `sniff(prn=callback)` - Works but blocks main thread, can't respond to signals
- **Approach B**: Use `sniff(timeout=1)` in loop - Introduces gaps where packets can be dropped between timeout and restart

### Step 3: The Capture Socket

In `capture.py`:

```python
def _open_socket(self) -> SuperSocket:
    on_linux = platform.system() == "Linux"
    loopback = on_linux and self._interface == conf.loopback_name
    try:
        interface = resolve_iface(self._interface)
        socket_class = interface.l2socket() if loopback else interface.l2listen()
        capture_socket = socket_class(
            iface = self._interface,
            filter = self._config.bpf_filter,
            promisc = self._config.promiscuous,
        )
        if loopback:
            with contextlib.suppress(AttributeError, OSError):
                capture_socket.ins.setsockopt(
                    PacketSocket.LEVEL,
                    PacketSocket.IGNORE_OUTGOING,
                    1,
                )
        return capture_socket
    except PermissionError as e:
        raise CapturePermissionError(self._explain(e)) from e
    except (OSError, ValueError, Scapy_Exception) as e:
        raise CaptureError(self._explain(e)) from e
```

**Why loopback is special:**

A capture socket sees the packets that leave an interface and those that arrive on it. On a network card these are the two halves of a conversation. A packet on the loopback interface does both on the same machine, so Linux delivers it twice: send 10 datagrams to `127.0.0.1`, and a simple capture reports 20 packets with twice the bytes.

Scapy has two socket classes. `l2listen()` returns the one for watching, which keeps outgoing packets. `l2socket()` returns the one for sending and receiving, which skips them, because it does not want to receive what it has just sent. That is exactly what a loopback capture needs.

The socket option tells the kernel the same thing. Without it the second copies would still take up space in the kernel's buffer, and the ones that no longer fit would be counted as lost packets. Linux knows this option since version 4.20. An older kernel refuses it, and the error is suppressed because the packet count is right either way.

### Step 4: Producer Callback

The producer callback runs in Scapy's capture thread for every packet.

In `capture.py`:

```python
def _enqueue_packet(self, packet: Packet) -> None:
    if self._is_over():
        return

    try:
        self._queue.put_nowait(packet)
    except Full:
        self._count_dropped_packet()

def _count_dropped_packet(self) -> None:
    with self._count_lock:
        self._dropped_packets += 1
```

This adds packets to the queue without blocking. `put_nowait()` raises Full exception if queue is full. We catch it and increment dropped counter instead of crashing.

**Key parts explained:**

`_is_over()` is true once a stop was requested or the deadline has passed. Scapy may still deliver a few packets before its loop ends, and those no longer belong to the capture.

The reason we use `put_nowait()` instead of `put()` is performance. `put()` blocks until space available, which would slow capture to consumer's processing speed. Better to drop packets than slow capture.

The lock on _dropped_packets prevents lost increment operations. If two threads read-modify-write simultaneously without a lock, one increment gets lost.

### Step 5: Counting What Gets Lost

A packet can be lost in two places on its way through the program:

```
network → kernel buffer → Scapy's thread → queue → consumer thread
               1                             2
```

1. The kernel puts every packet that passes the filter into the buffer of the socket. If Scapy does not fetch the packets fast enough, the buffer is full and the kernel drops the next ones.
2. If the consumer falls behind, the queue is full and `_enqueue_packet()` drops the packet.

The second loss happens in our own code, where counting it is easy. The first one happens out of sight, and it is the one to expect under load: Scapy dissects each packet before it reaches the queue, and without `--verbose` that takes several times as long as everything behind the queue. A counter that only knew the queue would show a reassuring 0 while half of the traffic is missing. The kernel keeps count, though, and tells whoever asks:

```python
def _add_kernel_drops(self) -> None:
    if self._socket is None:
        return

    try:
        counters = self._socket.ins.getsockopt(
            PacketSocket.LEVEL,
            PacketSocket.STATISTICS,
            struct.calcsize(PacketSocket.STATISTICS_FORMAT),
        )
    except (AttributeError, OSError):
        self._kernel_counts_drops = False
        return
    _received, dropped = struct.unpack(PacketSocket.STATISTICS_FORMAT, counters)
    self._kernel_counts_drops = True
    self._dropped_packets += int(dropped)
```

Reading the counter sets it back to 0, so every result is added to `_dropped_packets`. The `dropped_packets` property calls the method, and so does `_close_socket()` at the end of a capture. `start()` calls it once and then sets the sum to 0. While Scapy sets up the socket, its buffer has almost no room, and what does not fit then arrived before the capture began.

The option exists on Linux only. On macOS and Windows nobody knows what the kernel has dropped, and a 0 would claim that it was nothing:

```python
@property
def dropped_packets(self) -> int | None:
    with self._count_lock:
        self._add_kernel_drops()
        if not self._kernel_counts_drops and not self._dropped_packets:
            return None
        return self._dropped_packets
```

`None` leaves the line out of the summary. If the queue was full, the number is shown on every system, because these packets are lost for certain.

### Step 6: Ending the Capture

A capture ends when the packet count is reached, the timeout is up, or somebody asks for it: Ctrl+C, SIGTERM, a call to `stop()`, or a failed callback. All of them go through `wait()` (shortened, without the checks for an engine that was never started):

```python
def wait(self) -> CaptureStatistics:
    self._wait_for_sniffer()
    ended = time.time()
    self._close_socket()

    self._queue.put(None)
    self._processor_thread.join()

    self._stats.finish(ended)
    self._running = False

    if self._processing_error is not None:
        raise self._processing_error
    if self._sniffer.exception is not None:
        error = self._sniffer.exception
        raise CaptureError(self._explain(error)) from error

    return self.statistics

def _wait_for_sniffer(self) -> None:
    while self._sniffer.thread.is_alive():
        if self._is_over():
            with contextlib.suppress(Scapy_Exception):
                self._sniffer.stop(join = False)
        self._sniffer.thread.join(CaptureDefaults.POLL_INTERVAL_SECONDS)
```

**Key parts explained:**

The order matters. The producer has to be finished before the end marker goes into the queue, otherwise packets could land behind it and never be counted. The marker makes the consumer work through everything in front of it, however slow the callback is.

The end of the capture is noted before that. A slow callback can need seconds for the packets that are still queued, and if those counted as capture time, the average bandwidth would be too low.

Asking the sniffer to stop once is not enough. Its thread takes a moment to get going, and Scapy ignores a stop that arrives before its loop runs. Asking again every tenth of a second costs nothing and cannot be lost.

Errors from both threads end up here. An exception in a thread disappears with that thread unless somebody keeps it, so the consumer stores its own and Scapy keeps the sniffer's. `wait()` raises them where the caller can catch them.

The request itself comes from another method:

```python
def request_stop(self, skip_backlog: bool = False) -> None:
    if skip_backlog:
        self._backlog_skipped = True
    self._stop_requested = True
```

`GracefulCapture` calls it in a signal handler, and that rules out the obvious tool for the job. `threading.Event` looks right, but `set()` takes a lock. Python runs a signal handler between two steps of whatever the main thread is doing, and that can be the handler of the signal before. If the first handler has the lock when the second one asks for it, the second one waits forever, and the first one never gets to release it. After that, neither Ctrl+C nor SIGTERM ends the program. Two signals within a tenth of a millisecond are enough, and `uv` forwards a SIGTERM about that fast. Assigning to an attribute takes no lock. Nobody sleeps until the flag changes, `_wait_for_sniffer()` looks at it every tenth of a second, so nothing an event could do is missing.

Python runs signal handlers in the main thread and lets no other thread install one. `capture_packets()` in a worker thread would end in a ValueError before the first packet, although a capture needs no signals to work. So `GracefulCapture` installs its handlers only if it runs in the main thread:

```python
if threading.current_thread() is threading.main_thread():
    self._original_sigint = signal.signal(signal.SIGINT, self._handle_signal)
    self._original_sigterm = signal.signal(signal.SIGTERM, self._handle_signal)
```

In any other thread, Ctrl+C remains the business of the program that started the capture.

## Building Protocol Identification

### The Problem

Scapy packets are nested layer objects. We need to identify the highest-level protocol and extract relevant fields without hardcoding every possible protocol combination.

### The Solution

Find the outermost IP header, then the header it carries, and give that the most specific name that fits: application protocol first, transport protocol otherwise.

### Implementation

In `analyzer.py`:

```python
def _find_ip_header(packet: Packet) -> Packet | None:
    return next(
        (layer for layer in packet.iterpayloads() if isinstance(layer, IP | IPv6)),
        None,
    )

def _find_transport(ip_header: Packet) -> tuple[int, Packet]:
    if isinstance(ip_header, IP):
        return ip_header.proto, ip_header.payload

    header = ip_header
    while isinstance(header.payload, IPV6_EXTENSION_HEADERS):
        header = header.payload
    return header.nh, header.payload

def identify_protocol(packet: Packet) -> Protocol:
    ip_header = _find_ip_header(packet)
    if ip_header is None:
        return Protocol.ARP if packet.haslayer(ARP) else Protocol.OTHER

    number, transport = _find_transport(ip_header)

    if isinstance(transport, TCP | UDP):
        ports = (transport.sport, transport.dport)
        if isinstance(transport.payload, DNS):
            return Protocol.DNS
        if isinstance(transport, UDP) and Ports.DNS in ports:
            return Protocol.DNS
        if isinstance(transport, TCP) and Ports.HTTP in ports:
            return Protocol.HTTP
        if isinstance(transport, TCP) and Ports.HTTPS in ports:
            return Protocol.HTTPS

    return PROTOCOLS_BY_NUMBER.get(number, Protocol.OTHER)
```

**Key parts explained:**

**One path for IPv4 and IPv6**
After `_find_transport()` the IP version no longer matters. An IPv4 header names its content directly. In IPv6 the answer can sit behind several extension headers, which the loop walks past.

**DNS detection first**
DNS can run over TCP or UDP. Check for DNS layer before checking transport protocol, otherwise DNS over TCP would be classified as just TCP.

**Port-based protocol detection**
HTTP and HTTPS are just TCP with specific ports. Check port numbers to classify further. Both source and destination ports are checked because server responses have HTTP/HTTPS as source port.

**The number decides the rest**
`PROTOCOLS_BY_NUMBER` maps the protocol number of the IP header to TCP, UDP, or ICMP. The number is there even when the header is not: only the first fragment of a large UDP packet contains the UDP header, but every fragment says that it carries UDP.

**Fallback to OTHER**
Unknown protocols don't crash the analyzer. They're classified as OTHER and counted separately in statistics. That includes frames without an IP header, so no traffic is missing from the totals.

The order matters: application layer protocols (DNS, HTTP) are identified before transport layer (TCP, UDP). This gives more specific classification.

### Testing This Feature

```python
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS
from netanal.analyzer import identify_protocol
from netanal.models import Protocol

# Test HTTP detection
http_packet = IP()/TCP(dport=80)
assert identify_protocol(http_packet) == Protocol.HTTP

# Test DNS detection
dns_packet = IP()/UDP()/DNS()
assert identify_protocol(dns_packet) == Protocol.DNS
```

Expected output: Both assertions pass, showing protocol identification works correctly.

If you see Protocol.TCP for HTTP, it means port checking failed. Verify the port is actually 80 in the packet.

## Thread-Safe Statistics Collection

### The Problem

Multiple threads update the same statistics simultaneously. Without synchronization, counters lose increments and dicts get corrupted.

### The Solution

Use a single lock to protect all shared state. Critical sections (code under lock) stay as short as possible.

### Implementation

File: `statistics.py`

```python
def record_packet(self, packet: PacketInfo) -> None:
    with self._lock:
        self._check_bandwidth_sample(packet.timestamp)

        self._total_packets += 1
        self._total_bytes += packet.size
        self._interval_packets += 1
        self._interval_bytes += packet.size

        self._protocol_counts[packet.protocol] += 1
        self._protocol_bytes[packet.protocol] += packet.size

        self._update_endpoint(packet.src_ip, sent_bytes = packet.size)
        self._update_endpoint(packet.dst_ip, received_bytes = packet.size)

        self._update_conversation(packet.src_ip, packet.dst_ip, packet.size)
```

**What this prevents:**

Lost increments. Without the lock:
```
Thread A reads total_packets = 100
Thread B reads total_packets = 100
Thread A writes 101
Thread B writes 101  # Lost an increment!
```

With lock, operations are atomic:
```
Thread A acquires lock
Thread A reads 100, writes 101
Thread A releases lock
Thread B acquires lock (waits until A finishes)
Thread B reads 101, writes 102
```

**How it works:**

1. `with self._lock:` acquires the lock, blocking if another thread holds it
2. All counter updates happen atomically
3. Helper methods (_update_endpoint, etc) run under the same lock
4. Lock automatically releases when exiting the with block (even on exception)

**What happens if you remove this:**

Run the code under high load. Counters will be lower than actual packet count because increments get lost. Protocol distribution percentages won't add to 100%. Endpoint statistics will have incorrect totals.

### Bandwidth Sampling

A session is divided into intervals of one second (configurable), and each of them becomes a sample. This runs under the same lock for consistency.

From `statistics.py`:

```python
def _check_bandwidth_sample(self, timestamp: float) -> None:
    if timestamp >= self._interval_end:
        self._close_interval()
    if timestamp >= self._interval_end:
        self._close_interval()
    if timestamp >= self._interval_end:
        silence = timestamp - self._interval_end
        self._interval_end += silence - silence % self._bandwidth_interval
        self._close_interval()

def _close_interval(self) -> None:
    self._bandwidth_samples.append(
        BandwidthSample(
            timestamp = self._interval_end,
            bytes_per_second = self._interval_bytes / self._bandwidth_interval,
            packets_per_second = self._interval_packets / self._bandwidth_interval,
        )
    )
    self._interval_bytes = 0
    self._interval_packets = 0
    self._interval_end += self._bandwidth_interval
```

`record_packet()` calls `_check_bandwidth_sample()` before it counts the packet. While packets belong to the current interval, nothing happens. The first one behind its end closes it: `_close_interval()` turns what was counted into bytes/sec and packets/sec and resets the counters.

The other two `if`s handle a pause. The second one records the first silent second, and the third one jumps to the last silent second and records that too. If the session begins with the pause, the first `if` has already recorded a silent second before them. Two or three zeros are enough for a chart to draw the line along the bottom. One sample per silent second would draw the same line, but the timestamps can come from a file, and two packets that claim to be ten years apart would then add 300 million samples.

The time comes from the packets and not from the clock. A pcap file is read much faster than it was recorded, and in a live capture the consumer can lag behind the traffic. Neither changes which second a packet belongs to.

The last interval has no packet behind it that could close it. `finish()` does that, with the time at which the capture ended:

```python
def finish(self, timestamp: float | None = None) -> None:
    with self._lock:
        self._end_time = time.time() if timestamp is None else timestamp
        self._check_bandwidth_sample(self._end_time)
        if self._interval_packets:
            self._close_interval()
```

The bytes are divided by a whole second here as well, even if the capture ended a millisecond after the interval began. Dividing by that millisecond would report a peak that is a thousand times too high.

The result can be too low instead. If steady traffic of 200 packets per second is captured for 3.3 seconds, the samples are 200, 200, 200, and 60. The last one looks like a drop, and there was none. So the table and the chart do not use the samples directly. They ask `CaptureStatistics` in `models.py`:

```python
def get_comparable_samples(self) -> list[BandwidthSample]:
    samples = self.bandwidth_samples
    peak = max((s.bytes_per_second for s in samples), default = 0.0)
    is_cut_short = bool(samples) and samples[-1].timestamp > self.end_time
    if is_cut_short and samples[-1].bytes_per_second < peak:
        return samples[:-1]
    return samples
```

A sample carries the time at which its interval ends. If that is later than the end of the capture, the sample does not cover the whole interval, and its rate only says how much traffic there was at least. That is good enough to be the peak: somebody who sees a flood and presses Ctrl+C has captured it in the last, incomplete second, and it has to be in the report. It is not good enough to be the minimum. The JSON export contains every sample, together with `end_time`, so a script can make the same distinction.

### Handing Out a Snapshot

`get_statistics()` can be called while the capture is still running, and the result has to stay what it was at that moment:

```python
def get_statistics(self) -> CaptureStatistics:
    with self._lock:
        return CaptureStatistics(
            total_packets = self._total_packets,
            protocol_distribution = dict(self._protocol_counts),
            endpoints = {
                address: replace(endpoint)
                for address, endpoint in self._endpoints.items()
            },
            # ... the other fields in the same way
        )
```

`dict()` is a copy, but only of the dictionary. For counters that is enough, because an `int` never changes. The endpoints are objects, and both dictionaries would refer to the same ones. After the next packet the old result would still have the old total, next to an endpoint that has already sent more than this total. `replace()` from `dataclasses` creates a new object with the same values.

## BPF Filter Building

### The Problem

BPF syntax is error-prone. Writing `"tcp port 80 and host 192.168.1.1"` by hand risks typos, invalid syntax, and filter injection vulnerabilities.

### The Solution

Builder pattern with type-safe methods and input validation.

### Implementation

From `filters.py`:

```python
@dataclass(slots = True)
class FilterBuilder:
    _expressions: list[str]

    def __init__(self) -> None:
        self._expressions = []

    def protocol(self, proto: Protocol) -> FilterBuilder:
        self._expressions.append(_protocol_expression(proto))
        return self

    def port(self, port_number: int) -> FilterBuilder:
        _validate_port(port_number)
        self._expressions.append(f"port {port_number}")
        return self

    def host(self, ip_address: str) -> FilterBuilder:
        _validate_ip_address(ip_address)
        self._expressions.append(f"host {ip_address}")
        return self

    def net(self, network: str) -> FilterBuilder:
        self._expressions.append(f"net {_normalize_network(network)}")
        return self

    def raw(self, expression: str) -> FilterBuilder:
        if expression.strip():
            self._expressions.append(f"({expression})")
        return self

    def build(self, operator: Literal["and", "or"] = "and") -> str | None:
        if not self._expressions:
            return None
        return f" {operator} ".join(self._expressions)
```

**Important details:**

**Returning self** (`return self` in each method)
Enables method chaining: `FilterBuilder().port(80).host("192.168.1.1").build()`

**Validation before building** (`_validate_port`, `_validate_ip_address`)
```python
def _validate_port(port_number: int) -> None:
    if not PortRange.MIN <= port_number <= PortRange.MAX:
        raise ValidationError(
            f"Port must be {PortRange.MIN}-{PortRange.MAX}, got {port_number}"
        )
```

Port must be 0-65535. IP must parse with `ipaddress.ip_address()`. Fails fast with clear errors before passing to kernel.

**What Python accepts and BPF does not**
Validation with `ipaddress` alone is not enough, because it accepts more than libpcap. People write `192.168.1.5/24` for the network their own address is in, and `10.0.0.0/255.0.0.0` is an old notation for `10.0.0.0/8`. libpcap refuses both. `_normalize_network()` turns them into `192.168.1.0/24` and `10.0.0.0/8`, which it accepts. An address like `fe80::1%eth0` raises a ValidationError. The part behind the `%` tells your own machine which interface to use, no packet contains it, and BPF cannot look for it.

**Nothing is left out silently**
`_protocol_expression()` raises a ValidationError for `Protocol.OTHER`, for which BPF has no expression. Ignoring it would be the worst answer: a builder without conditions means "no filter", so a request for the odd packets would capture everything.

**Wrapping expressions in parentheses**
```python
self._expressions.append(f"({expression})")
```

BPF gives `and` and `or` the same precedence and reads them from left to right. Say you want the web traffic of one host:

```python
FilterBuilder().host("10.0.0.53").raw("port 80 or port 443").build()
```

Without parentheses the result would be `host 10.0.0.53 and port 80 or port 443`. BPF reads that as `(host 10.0.0.53 and port 80) or port 443`, which matches the HTTPS traffic of every host on the network. So everything that can contain an operator of its own is wrapped: raw expressions, and protocols such as `udp port 53 or tcp port 53`.

**Where the values come from**
`netanal capture --protocol dns --host 192.168.1.1` is the builder behind a command line. In `main.py` (shortened):

```python
def _build_filter(
    protocol: Protocol | None,
    port: int | None,
    host: str | None,
    expression: str | None,
) -> str | None:
    if protocol is None and port is None and host is None:
        return expression

    builder = FilterBuilder().raw(expression or "")
    try:
        if protocol is not None:
            builder.protocol(protocol)
        # ... the same for port and host
    except ValidationError as e:
        raise typer.BadParameter(str(e)) from e
    return builder.build()
```

The expression comes first for the sake of `vlan`. A VLAN tag moves everything behind it by four bytes, and `vlan 5` tells BPF to look for the rest of the filter there. So `(vlan 5) and (udp port 53 or tcp port 53)` finds tagged DNS, and the other way around libpcap refuses the filter.

`typer.BadParameter` turns the message of the builder into a usage error with exit code 2, like every other option with an impossible value. `if port:` would be shorter than `if port is not None:`, and it would ignore `--port 0`. An expression without other options is returned untouched, so that an error can repeat it the way it was typed.

## Data Flow Example

Let's trace a complete request through the system.

**Scenario:** User runs `sudo .venv/bin/netanal capture -i lo -c 5 --verbose`

### Request Comes In

```python
# main.py, shortened: the real parameters also carry their option names and help texts
@app.command()
@_report_errors()
def capture(
    interface: str | None = None,
    protocol: Protocol | None = None,
    port: int | None = None,
    host: str | None = None,
    filter_expr: str | None = None,
    count: int | None = None,
    timeout: float | None = None,
    output: Path | None = None,
    verbose: bool = False,
) -> None:
```

At this point:
- Typer has parsed command line arguments
- interface = "lo", count = 5, verbose = True
- Need to build the filter, validate permissions, and create capture config

`_build_filter()` returns None here, because no option asks for a filter. The permission check comes next:
```python
can_capture, msg = check_capture_permissions()
if not can_capture:
    raise CapturePermissionError(f"Cannot capture packets: {msg}")
```

`check_capture_permissions()` in `capture.py` tests raw socket creation on Linux, /dev/bpf access on macOS, or checks for Npcap+Admin on Windows.

### Processing Layer

Config creation:
```python
config = CaptureConfig(
    interface = interface,
    bpf_filter = bpf_filter,
    packet_count = count,
    timeout_seconds = timeout,
)
```

CaptureConfig is a frozen dataclass in `models.py`. Immutable after creation, passed to CaptureEngine.

Its `__post_init__()` refuses a packet count below 1 and a timeout below 0.1 seconds with a ValidationError. Such a limit would end the capture at once or never: to Scapy, a count of 0 means "no limit". A script that calculated it by mistake should not find out from a capture that is still running the next morning. The options `--count` and `--timeout` have the same minimum, which Typer checks and shows in `--help`. The check in the dataclass is for scripts that use the package without the command line.

Capture starts:
```python
engine = CaptureEngine(
    config = config,
    on_packet = on_packet if verbose or output else None
)
if output:
    check_export_path(output)

print_status(f"Starting capture on {engine.interface}...")
console.print("[dim]Press Ctrl+C to stop[/dim]\n")

with GracefulCapture(engine) as cap:
    stats = cap.wait()
    # The report follows here, see Storage/Output below
```

Creating the engine finds a wrong interface or filter. `check_export_path()` finds an output file that cannot be written: it opens the file for appending, which leaves an earlier export as it is, and removes a file that was not there before. Both happen before the first packet, because the file is written at the very end, and by then the traffic is gone.

A named pipe is not checked. Opening one waits until somebody reads from it, and for the reader the data ends when the pipe is closed. Say `jq .statistics results` is waiting for the output of `netanal capture -i lo -c 5 -o results`, and `results` was made with `mkfifo`. After such a check `jq` would have received nothing and left, and the export would wait for a reader that never comes.

GracefulCapture context manager installs signal handlers, starts capture, waits for completion, then cleans up. If the user presses Ctrl+C, `cap.wait()` returns as it does after the last packet, and the lines below it run as usual. They belong in the block, because the signal handlers are restored at its end. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) explains where the second signal can come from that would otherwise cut the report short.

### Packet Processing Flow

For each packet captured:

1. Scapy calls `_enqueue_packet` callback
2. Packet goes into bounded queue
3. Consumer thread gets packet from queue in `_process_packets()`
4. `extract_packet_info()` parses packet
5. `record_packet()` updates statistics
6. If verbose, `on_packet()` callback displays packet with `print_packet()`

After 5 packets Scapy's own count is reached and the sniffer thread ends. `wait()` then lets the consumer finish the queue.

### Storage/Output

The result is CaptureStatistics returned from `cap.wait()`.

Display happens in `main.py`:
```python
print_capture_summary(stats)
print_protocol_table(stats)
print_top_talkers(stats)
if stats.duration_seconds >= CaptureDefaults.BANDWIDTH_SAMPLE_INTERVAL_SECONDS:
    print_bandwidth_stats(stats)
```

The bandwidth table names the busiest and the quietest second. A capture of less than a second has nothing to compare, and its average is already in the summary.

Each print function uses Rich to format tables. From `output.py`:
```python
def print_protocol_table(stats: CaptureStatistics) -> None:
    table = Table(title = "Protocol Distribution")
    table.add_column("Protocol", style = "cyan", justify = "left")
    table.add_column("Packets", style = "green", justify = "right")
    table.add_column("Bytes", style = "yellow", justify = "right")
    table.add_column("Percentage", style = "magenta", justify = "right")

    percentages = stats.get_protocol_percentages()

    for protocol in sorted(stats.protocol_distribution.keys(),
                           key = lambda p: p.value):
        count = stats.protocol_distribution[protocol]
        bytes_count = stats.protocol_bytes.get(protocol, 0)
        pct = percentages.get(protocol, 0.0)
        table.add_row(
            protocol.value,
            f"{count:,}",
            format_bytes(bytes_count),
            f"{pct:.1f}%",
        )

    console.print(table)
```

Rich has two habits that can change what you print.

**It shortens what does not fit.** A cell that is too wide ends in an ellipsis, and `192.168.10…` can be any of hundreds of hosts. The columns of `print_top_talkers()` have `overflow = "fold"`, which continues a long value on the next line. Their headers are broken into two lines, so that a whole IPv4 address fits next to the numbers in a terminal of 80 columns.

**It reads square brackets as markup.** `tcp[tcpflags] & tcp-syn != 0` is a valid filter, but Rich takes `[tcpflags]` for the name of a style and removes it. Everything that a user or a file system has named goes through `escape()` from `rich.markup` first:

```python
def print_error(message: str) -> None:
    error_console.print(f"[red]Error:[/red] {escape(message)}", soft_wrap = True)
```

`soft_wrap` stops Rich from breaking the line at the width of the terminal, so a long path stays in one piece for copying and for `grep`.

## Error Handling Patterns

### One Place for Errors

For a missing file Python raises `FileNotFoundError`, for a text file Scapy raises `Scapy_Exception`. A caller should not have to know such a list, so each module translates what the libraries below it raise:

```python
# analyzer.py
@contextmanager
def _reading(filepath: str) -> Generator[None]:
    try:
        yield
    except READ_ERRORS as e:
        raise AnalysisError(f"Cannot read {filepath}: {describe(e)}") from e

def analyze_pcap_file(filepath: str) -> tuple[list[PacketInfo], bool]:
    with _reading(filepath), Path(filepath).open("rb") as raw:
        file = CaptureFile(raw)
        reader = PcapReader(file)
        packets: list[PacketInfo] = []
        try:
            for packet in reader:
                packets.append(extract_packet_info(packet))
        except READ_ERRORS:
            return packets, False
        return packets, file.is_complete()
```

The CLI then has one thing left to do, and one place to do it. A context manager made with `@contextmanager` also works as a decorator, so every command gets it with a single line:

```python
# main.py
@contextmanager
def _report_errors() -> Generator[None]:
    try:
        yield
    except NetAnalError as e:
        print_error(str(e))
        raise typer.Exit(1) from e
```

`print_error()` writes to stderr. That matters for `netanal analyze traffic.pcap --json | jq`: if the file cannot be read, `jq` gets no input and the message still reaches the terminal.

`READ_ERRORS` in `capture_file.py` is the tuple `(OSError, EOFError, zlib.error, Scapy_Exception)`. It names the errors that a bad file causes, and nothing else. `except Exception` would be shorter, and it would report a typo in the analyzer as an unreadable file.

The same errors mean two different things. While `PcapReader` is created, they say that this is no capture. Behind the first packet they say that the rest of one is damaged. Then the packets up to there are returned, and False says that they are not all.

### Files That Break Off

Most of the time there is no exception at all, because Scapy takes a file that breaks off for a file that ends. `CaptureFile` finds out the difference. It has the `read()` that Scapy needs, and looks at everything on its way through:

```python
# capture_file.py
def _follow(self, data: bytes) -> None:
    while data:
        if self._body_left:
            step = min(self._body_left, len(data))
            self._body_left -= step
        else:
            step = self._header_size - len(self._header)
            self._header += data[: step]
            if len(self._header) == self._header_size:
                self._body_left = self._get_body_size(self._header)
                self._header = b""
        data = data[step :]
```

A capture file is a chain of headers and bodies. As long as `_body_left` is not 0, the bytes belong to a packet and are only counted. Then the next header is collected, and once it is complete, it says how long its body is. Scapy may read the file in pieces of any size, the result is the same.

`_get_body_size` changes with the format. The first header of the file shows whether it is a pcap file, in which 16 bytes come before every packet, or a pcapng file, in which every block starts with its type and its length. Both can be written by a machine with the other byte order.

```python
def is_complete(self) -> bool:
    try:
        has_more = bool(self._file.read(1))
    except READ_ERRORS:
        return False
    return not (has_more or self._header or self._body_left)
```

Half a header or a body with missing bytes means that the file was cut. If there is more to read, Scapy has given up on a block that it did not understand. A file that was cut exactly between two packets looks like a whole one to everybody, and nothing in it could tell the difference.

### Permission Errors

When user lacks packet capture permissions, we want clear actionable errors.

```python
# capture.py
def check_capture_permissions() -> tuple[bool, str]:
    system = platform.system()

    if system == "Linux":
        return _check_linux_permissions()
    elif system == "Darwin":
        return _check_macos_permissions()
    elif system == "Windows":
        return _check_windows_permissions()

    return False, f"Unknown platform: {system}"
```

**Why this specific handling:**
Returns (bool, str) tuple instead of raising exception. Caller decides whether to error or warn. Clear messages tell user exactly what's needed ("Requires root or CAP_NET_RAW capability" vs generic "Permission denied").

Platform-specific checks because requirements differ:
- Linux: CAP_NET_RAW capability or root
- macOS: root or /dev/bpf* access
- Windows: Administrator + Npcap installed

**What NOT to do:**
```python
# Bad: catching everything silently
try:
    start_capture()
except Exception:
    pass  # User gets no feedback, waste time debugging
```

This hides actual problems. Always handle specific exceptions and provide actionable feedback.

### BPF Filter Validation

`validate_bpf_filter()` in `filters.py` compiles a filter without capturing anything. [01-CONCEPTS.md](./01-CONCEPTS.md) shows the function and explains why it needs to know the interface.

Usage in `CaptureEngine.__init__()`:
```python
self._interface = resolve_interface(config.interface)
bpf_filter = config.bpf_filter
if bpf_filter and not validate_bpf_filter(bpf_filter, self._interface):
    raise InvalidFilterError(f"Invalid BPF filter: {bpf_filter}")
```

Fails fast before starting capture, and repeats the filter the way the user typed it. The check is in the engine and not in the CLI, so a script that calls `capture_packets()` gets the same exception.

## Performance Optimizations

### Optimization 1: Dataclass Slots

**Before:**
```python
@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    # ... 7 more fields
```

Each instance keeps its attributes in storage of its own that is prepared for more attributes at any time. With 1 million packets, that costs 48 MB for nothing.

**After:**
```python
@dataclass(frozen = True, slots = True)
class PacketInfo:
    timestamp: float
    src_ip: str
    # ... 7 more fields
```

**What changed:**
- Added `slots = True` to dataclass decorator
- Attributes stored in fixed slots, not dict
- Also added `frozen = True` for immutability

**Benchmarks:**
- Before: 152 bytes per object
- After: 104 bytes per object
- Improvement: about 30% less memory, not counting the values

Measured with:
```python
import tracemalloc

from netanal.models import PacketInfo, Protocol

COUNT = 100_000

tracemalloc.start()
packets = [
    PacketInfo(1.0, "10.0.0.1", "10.0.0.2", Protocol.TCP, 60) for _ in range(COUNT)
]
print(tracemalloc.get_traced_memory()[0] / COUNT)
```

This prints 112, because the list needs another 8 bytes for each object. `sys.getsizeof(packet)` looks like the easier way, and it misleads: it says 104 bytes with slots and 48 without, as if slots made things worse. Without slots the attributes are stored outside of the object, and `getsizeof()` does not count what an object only refers to. `tracemalloc` counts every byte that was allocated.

### Optimization 2: BPF Kernel Filtering

**Before:**
```python
# Capture all packets, filter in Python
for packet in capture_all():
    if packet.haslayer(TCP) and packet[TCP].dport == 80:
        process(packet)
```

This was slow because every packet is copied to userspace and dissected by Scapy before Python can check its port.

**After:**
```python
# Filter in kernel with BPF
AsyncSniffer(filter="tcp port 80", prn=process)
```

**What changed:**
BPF runs in kernel, dropping unwanted packets before userspace sees them. They cost no copy and no dissection.

**Benchmarks:**
With 1,000 packets/sec on the loopback interface, 95% of them irrelevant:
- Without a filter: 23% of a CPU core, 1,000 packets/sec dissected
- With a filter: 2% of a CPU core, 50 packets/sec dissected

This is the CPU time that a `netanal capture` of 10 seconds used, minus that of one without any traffic.

### Measuring It Yourself

The numbers in [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) come from one computer. This script measures what a packet costs on yours. Save it as `measure.py` and start it with `uv run python measure.py`:

```python
import time
import tracemalloc

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from netanal.analyzer import extract_packet_info
from netanal.statistics import StatisticsCollector

COUNT = 10_000

link = Ether(src = "02:00:00:00:00:01", dst = "02:00:00:00:00:02")
network = IP(src = "10.0.0.1", dst = "10.0.0.2")
frame = bytes(link / network / TCP(dport = 443) / (b"x" * 1460))

start = time.process_time()
queue = [Ether(frame) for _ in range(COUNT)]
dissected = time.process_time()

collector = StatisticsCollector()
collector.start()
for packet in queue:
    collector.record_packet(extract_packet_info(packet))
recorded = time.process_time()

print(f"dissect: {(dissected - start) / COUNT * 1e6:.0f} us per packet")
print(f"extract and record: {(recorded - dissected) / COUNT * 1e6:.0f} us per packet")
print(f"together: {COUNT / (recorded - start):,.0f} packets per second")

del queue
tracemalloc.start()
queue = [Ether(frame) for _ in range(COUNT)]
print(f"{COUNT:,} queued packets: {tracemalloc.get_traced_memory()[0] / 1e6:.0f} MB")
```

Output on a Core i7-14700K:

```
dissect: 54 us per packet
extract and record: 10 us per packet
together: 15,685 packets per second
10,000 queued packets: 87 MB
```

`time.process_time()` counts the CPU time of the process and not the time on the clock, so other programs disturb the result less. A live capture stays below this rate, because it also has to receive the packets.

## Common Implementation Pitfalls

### Pitfall 1: Forgetting Queue Bounds

**Symptom:**
Process memory grows to gigabytes, system freezes, OOM killer terminates process.

**Cause:**
```python
# The problematic code
self._queue = Queue()  # Unbounded!
```

Unbounded queue grows forever if producer is faster than consumer. A callback that handles 2,000 packets/sec falls behind by 3,000 when 5,000 arrive, and each of them takes about 9 KB as a Scapy object. That is 26 MB per second.

**Fix:**
```python
# Correct approach
self._queue: Queue[Packet] = Queue(maxsize = 10000)
```

Bounded queue raises Full when capacity reached. Producer drops packet with counter increment instead of consuming infinite memory.

**Why this matters:**
Production packet capture tools run for hours or days. Memory leaks crash the monitoring system, creating blind spots during incidents.

### Pitfall 2: Lock-Free "Optimization"

**Symptom:**
Packet counts don't match reality. Protocol percentages don't sum to 100%. Statistics corrupted randomly.

**Cause:**
```python
# Bad: "optimization" that removes lock
def record_packet(self, packet: PacketInfo) -> None:
    # No lock!
    self._total_packets += 1
    self._protocol_counts[packet.protocol] += 1
```

Thought process: "Locks are slow, let's skip it". But Python's `+=` is NOT atomic. It's actually three operations:
```
1. Read value
2. Add 1
3. Write result
```

Two threads can interleave, causing lost updates.

**Fix:**
```python
# Correct: use lock
def record_packet(self, packet: PacketInfo) -> None:
    with self._lock:
        self._total_packets += 1
        self._protocol_counts[packet.protocol] += 1
```

**Why this matters:**
Statistics are useless if they're incorrect. Security incidents get missed because baseline detection uses wrong numbers.

### Pitfall 3: String Concatenation for Filters

**Symptom:**
BPF syntax errors, filter injection vulnerabilities, crashes.

**Cause:**
```python
# Vulnerable code
user_ip = input("Enter IP: ")  # User enters: 1.2.3.4 or 1=1
filter_str = f"host {user_ip}"  # Results in "host 1.2.3.4 or 1=1"
```

Filter injection attack. Attacker can bypass intended restrictions or craft filters that match everything.

**Fix:**
```python
# Correct: validate first
def host(self, ip_address: str) -> FilterBuilder:
    _validate_ip_address(ip_address)  # Raises on invalid input
    self._expressions.append(f"host {ip_address}")
    return self
```

Validation with `ipaddress.ip_address()` ensures input is actually an IP, not arbitrary BPF syntax.

**Why this matters:**
If monitoring tools have filter injection vulns, attackers can blind monitoring by making filters match nothing, or overload systems by making filters match everything.

## Debugging Tips

### Issue Type 1: No Packets Captured

**Problem:** Total packets = 0 even though network is active

**How to debug:**

1. Check interface is correct: The first line of the output names it, `uv run netanal interfaces` shows the others
2. Check BPF filter isn't too restrictive: Remove filter and try again
3. Verify permissions: `uv run netanal capture` without sudo shows permission error
4. Check promiscuous mode: Some wireless adapters block it

**Common causes:**
- The traffic goes through another interface, for example `lo` for connections to your own machine
- Filter matches nothing ("tcp port 12345" on HTTP-only network)
- Wireless adapter in managed mode (needs monitor mode)
- Firewall blocking packet capture

Add debug output to see packets hitting queue:
```python
def _enqueue_packet(self, packet: Packet) -> None:
    print(f"DEBUG: Enqueued {packet.summary()}")
    self._queue.put_nowait(packet)
```

If nothing is printed, no packet reaches the engine and the cause is one of the above. An error while processing a packet does not end in a zero: it ends the capture, and `wait()` raises it.

### Issue Type 2: High Dropped Packet Count

**Problem:** `Dropped Packets` in the summary is not 0

**How to debug:**

1. Narrow the traffic down with `--filter`: the kernel sorts packets out before they take up space anywhere
2. Leave out `--verbose`: printing a packet takes far longer than counting it
3. Check your own callback: Does it write to disk or wait for something?
4. Monitor CPU usage: Is system overloaded?

**Common causes:**
- More traffic than Scapy can dissect. These packets are lost in the kernel's buffer, in front of the queue, so a larger queue does not help
- A slow callback or `--verbose`. The consumer falls behind and the queue is full

A larger queue bridges a burst, because a slow callback can catch up afterwards:
```python
engine = CaptureEngine(config = config, on_packet = slow_callback, queue_size = 50_000)
```

A profiler shows what the time is spent on. Run it on a file, because in a live capture the work happens in threads that `cProfile` does not see:
```bash
uv run python -m cProfile -s cumtime -m netanal analyze traffic.pcap
```

### Issue Type 3: Memory Growing Unbounded

**Problem:** Process memory grows continuously until OOM

**How to debug:**

1. Check for `--output`: it keeps every packet in a list until the file is written at the end, about 640 bytes each
2. Check your own callback: Does it keep what it gets?
3. Check queue is bounded: `Queue(maxsize=10000)` not `Queue()`
4. Look at `Unique Endpoints` in the summary: Is it far higher than the number of hosts you expect?

**Common causes:**
- A long capture with `--output`. Let `tcpdump` record it instead (`-w traffic.pcap -C 100` starts a new file after every 100 MB) and analyze the files one by one
- A callback that collects packets
- A scan or a flood with forged source addresses. The statistics keep about 350 bytes for each new address, so a million addresses take 350 MB
- Unbounded queue

Bandwidth samples are not the cause. They grow as well, but only by 0.5 MB per hour.

## Code Organization Principles

### Why capture.py is Structured This Way

```
capture.py:
├── CaptureEngine class        # Main producer-consumer implementation
│   ├── __init__               # Check interface and filter, setup queue and locks
│   ├── _enqueue_packet        # Producer callback (Scapy calls this)
│   ├── _process_packets       # Consumer loop (runs in thread)
│   ├── start/stop/wait        # Public lifecycle methods
│   ├── request_stop           # Ends a capture without waiting for it, safe in a signal handler
│   ├── _open_socket           # Opens the capture socket or raises the reason
│   ├── _add_kernel_drops      # Asks Linux for packets it had no room for
│   └── Properties             # interface, statistics, is_running, dropped_packets
├── GracefulCapture            # Context manager for signal handling
├── capture_packets            # One capture in a single call
└── Helper functions           # resolve_interface, check_capture_permissions, ...
```

We separate concerns:
- CaptureEngine handles threading and queue management
- GracefulCapture handles signal cleanup
- Permission checking is standalone function (reusable)

This makes testing easier. You can test permission checking without starting a capture. The capture tests need no root either: `tests/replay.py` replaces the classes that open a raw socket, and the engine and Scapy's sniffing loop run on prepared frames.

What the kernel does cannot be replayed that way: delivering loopback packets twice, and dropping packets that it has no room for. `tests/test_loopback.py` checks both with real datagrams on the loopback interface. Capturing needs root, so an ordinary `just test` skips them. `just test-live` runs them as root of a network of their own, which every user may create on most Linux systems. If yours does not allow it, as Ubuntu does not, use `sudo .venv/bin/pytest`.

### Naming Conventions

- `_private_method`: Leading underscore means internal implementation
- `public_method`: No underscore means part of public API
- `CamelCase`: Classes
- `snake_case`: Functions and variables
- `SCREAMING_SNAKE`: Constants

Following these patterns makes it easier to understand what's private vs public API just from the name.

## Extending the Code

### Adding a New Protocol

Want to detect BitTorrent traffic? Here's the process:

1. **Add to Protocol enum** in `models.py`
   ```python
   class Protocol(StrEnum):
       TCP = "TCP"
       # ... existing protocols
       BITTORRENT = "BITTORRENT"
   ```

2. **Update protocol identification** in `identify_protocol()` in `analyzer.py`
   ```python
   if isinstance(transport, TCP | UDP):
       ports = (transport.sport, transport.dport)
       # ... existing DNS, HTTP, and HTTPS checks
       if isinstance(transport, TCP) and any(6881 <= port <= 6889 for port in ports):
           return Protocol.BITTORRENT
   ```

3. **Add color mapping** in `constants.py`
   ```python
   class ProtocolColors:
       HEX: Final[dict[str, str]] = {
           # ... existing colors
           "BITTORRENT": "#ff0000",
       }
   ```
   The console and the charts share this palette. Rich shows the nearest color that the terminal has.

4. **Add BPF filter support** in `filters.py`
   ```python
   BPF_PROTOCOL_MAP: dict[Protocol, str] = {
       # ... existing protocols
       Protocol.BITTORRENT: "tcp portrange 6881-6889",
   }
   ```

5. **Add tests** in `tests/test_models.py`
   ```python
   def test_bittorrent_protocol():
       assert Protocol.BITTORRENT.value == "BITTORRENT"
   ```

Now BitTorrent appears in protocol distribution, top talkers, and charts automatically.

## Dependencies

### Why Each Dependency

- **typer (0.21.1+)**: CLI framework. Provides argument parsing, help generation, command routing. Chosen over argparse because it uses type hints for automatic validation. Chosen over click because it's newer with better defaults.

- **rich (14.3.2+)**: Terminal formatting. Provides colored tables, panels, and highlighting without manual ANSI codes.

- **scapy (2.7.0+)**: Packet manipulation. Only library with comprehensive protocol support and pcap file handling. Alternatives (dpkt, pyshark) lack protocol dissection features or require external tools.

- **matplotlib (3.10.8+)**: Visualization. Industry standard for scientific plotting. Charts generated match analyst expectations. Alternatives (plotly, bokeh) generate HTML and need a browser to export a PNG, less suitable for reports.

### Dependency Security

Check for vulnerabilities:
```bash
uv run --with pip-audit pip-audit
```

If you see vulnerability in dependencies:
1. Check if it affects how we use the library
2. Update to patched version if available
3. Consider alternative library if no patch
4. Add to known issues if must stay on vulnerable version

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas like TCP stream reassembly and anomaly detection
2. **Modify the code** - Change protocol identification in analyzer.py to detect your own protocols
3. **Profile performance** - Use cProfile to find bottlenecks in your extensions
