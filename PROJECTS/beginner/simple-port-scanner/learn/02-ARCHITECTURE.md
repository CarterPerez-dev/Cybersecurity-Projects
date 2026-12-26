# System Architecture

This document breaks down how the port scanner is designed and why asynchronous I/O with concurrent workers provides both speed and clarity.

## High Level Architecture
```
┌─────────────────────────────────────┐
│      Command Line Interface         │
│   (Boost.Program_Options Parser)    │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│        PortScanner Object           │
│   - Configuration Management        │
│   - Work Queue (ports to scan)      │
│   - Concurrency Control             │
│   - Result Output                   │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│       Boost.Asio io_context         │
│    (Event Loop / Async Runtime)     │
└──────────────┬──────────────────────┘
               │
       ┌───────┴───────┐
       ▼               ▼
┌─────────────┐  ┌─────────────┐
│   Socket    │  │    Timer    │
│   (TCP      │  │  (Timeout   │
│ Connection) │  │  Detection) │
└─────────────┘  └─────────────┘
       │               │
       └───────┬───────┘
               ▼
       ┌───────────────┐
       │    Target     │
       │  Host:Port    │
       └───────────────┘
```

### Component Breakdown

**Command Line Interface (main.cpp)**
- Purpose: Parse user input and initialize the scanner with configuration
- Responsibilities: Read arguments, set defaults, display help text and usage examples, turn any error into a message and exit status 1
- Interfaces: Creates and configures a `PortScanner` object, then calls `start()` and `run()`

**PortScanner Controller (PortScanner class)**
- Purpose: Orchestrate the scanning process and manage concurrent operations
- Responsibilities: Check the options, maintain work queue of ports to scan, limit how many connections are open at once, track statistics (open/closed/filtered counts), print the results
- Interfaces: Exposes `set_options()`, `start()`, and `run()` methods; internally uses Boost.Asio primitives

**Boost.Asio io_context**
- Purpose: Event loop that drives all async operations
- Responsibilities: Schedule async socket operations and timer callbacks, dispatch completion handlers when I/O completes
- Interfaces: Provides async_connect, async_read_some, and async_wait operations that our scanner uses

**Probe (socket and timer pair)**
- Purpose: One `Probe` object holds everything needed to scan one port: the port number, a socket, a timer, and a buffer for the banner
- Responsibilities: The socket attempts the TCP connection and reads the banner; the timer closes the socket if that takes too long
- Interfaces: Every completion handler captures a `std::shared_ptr<Probe>`, which keeps the whole probe alive until its last handler has run

## Data Flow

### Primary Scanning Flow

Step by step walkthrough of what happens when you run `./simplePortScanner -i 192.168.1.1 -p 80-443`:
```
1. main() → Parse command line arguments
   Extracts IP (192.168.1.1), port list (80-443), connection limit (default 100), timeout (default 2 sec)

2. PortScanner::set_options() → Check the options
   parse_ports() turns "80-443" into a set of 364 port numbers
   The resolver turns the domain name or IP into a tcp::endpoint

3. PortScanner::start() → Fill the queue and post the first work
   setup_queue() puts ports 80, 81, 82, ... 443 into the queue
   Posts one call to scan() per allowed connection, so 100 here

4. PortScanner::run() → Print the header, then call io.run()
   io.run() blocks until no async operation is left

5. PortScanner::scan() → Start one probe
   Opens a socket, takes a port from the queue, starts the timer and the connection attempt

   IF connection succeeds, even if the service resets it right away:
       → grab_banner() waits for the first bytes the service sends
       → finish() reports the port as OPEN

   IF connection is refused:
       → finish() reports the port as CLOSED

   IF the timer closes the socket first, or the attempt fails in any other way:
       → finish() reports the port as FILTERED

6. PortScanner::finish() → Close the socket, print the row, count it, call scan() for the next port

7. When queue is empty and every probe has finished → io.run() returns → run() prints summary
```

### Secondary DNS Resolution Flow

Before any port scanning happens, we resolve the domain name:
```
1. User provides "-i scanme.nmap.org" → stored as string
2. PortScanner::set_options() calls resolver.resolve(domainName, "", ec)
3. The operating system looks up the IPv4 and IPv6 addresses (A and AAAA records)
4. The first IPv4 address becomes the endpoint, or the first address of any kind if there is no IPv4 address
5. run() prints that address, and all subsequent connections use it
```

IPv4 comes first because of `localhost`. It often resolves to the IPv6 address `::1` before `127.0.0.1`, while many local services listen only on `127.0.0.1`. Taking the first result would report those services as closed.

This happens synchronously at startup. If DNS fails, the program reports the error and exits before any scanning begins. For IP addresses (like 192.168.1.1), resolution is trivial and just validates format.

## Design Patterns

### Async I/O with Completion Handlers

**What it is:**
Non-blocking I/O where operations return immediately and callbacks fire when complete. Instead of waiting for a socket connection (which might take seconds), we start the operation and provide a function to call when it finishes.

**Where we use it:**
Every network operation in the scanner:
- `async_connect` for TCP connections, in `scan()`
- `async_wait` for timeout detection, in `scan()`
- `async_read_some` for banner grabbing, in `grab_banner()`

**Why we chose it:**
Scanning 65,535 ports synchronously would take hours. Even at 100ms per port (a typical round trip to a distant host), that's 1.8 hours. With async I/O and 100 connections at a time, it's about a minute. The pattern also scales - changing the number of connections is one parameter.

**Trade-offs:**
- Pros: Massive concurrency with a single thread, efficient resource usage, scales to thousands of simultaneous operations
- Cons: More complex code flow (callbacks instead of linear logic), harder to debug (stack traces show async machinery), requires understanding of event loops

Example implementation, from `scan()`:
```cpp
probe->socket.async_connect(
    tcp::endpoint(endpoint.address(), probe->port),
    boost::asio::bind_executor(strand, [this, probe](const boost::system::error_code& ec) {
        if (ec == boost::asio::error::connection_refused ||
            connected_to_itself(probe->socket)) {
            finish(*probe, closed_ports);
        } else if (!ec || ec == boost::asio::error::connection_reset ||
                   ec == boost::asio::error::broken_pipe) {
            grab_banner(probe);
        } else if (ec == boost::asio::error::operation_aborted) {
            finish(*probe, filtered_ports);
        } else {
            finish(*probe, filtered_ports, ec.message());
        }
    }));
```

The lambda captures the probe and runs later when the connection attempt finishes. This non-linear flow enables concurrency.

### Work Queue with Fixed Concurrency

**What it is:**
A queue of pending work (ports to scan) with a fixed number of workers pulling from it. As each worker completes, it grabs the next item. This prevents opening 65,535 sockets at once and overwhelming the system.

A worker here is not a thread. It is a chain of handlers in which every finished probe starts the next one. The option that sets the number of workers is called `-t` or `--threads`, but it counts connections. The program itself runs on one thread.

**Where we use it:**
- Queue: `std::queue<std::uint16_t> q`, filled in `setup_queue()`
- Concurrency limit: `max_connections` (`-t`, default 100) controls how many probes run simultaneously
- Work grabbing: `scan()` pops a port from the queue, and `finish()` calls `scan()` again once that port is done

**Why we chose it:**
Simple to understand and implement. The queue naturally handles work distribution - no complex scheduling logic. When a probe finishes quickly (closed port), the worker immediately grabs another. Slow probes (open ports with banner grabs) don't block other ports.

**Trade-offs:**
- Pros: Easy to reason about, automatic load balancing, simple concurrency limit
- Cons: Not perfectly efficient (if last few ports are slow, workers sit idle), doesn't prioritize interesting ports

### Strand for Thread Safety

**What it is:**
A Boost.Asio construct that serializes handler execution. Handlers that go through the same strand never run at the same time, even when several threads run the event loop. This provides thread safety without explicit locks.

**Where we use it:**
```cpp
boost::asio::strand<boost::asio::io_context::executor_type> strand{io.get_executor()};

// Every handler goes through the strand
boost::asio::post(strand, [this]() { scan(); });
boost::asio::bind_executor(strand, [...](...) { ... });
```

**Does this program need it?**
Not yet. `run()` calls `io.run()` from a single thread, and one thread runs one handler at a time. A hundred connections are open at once, but their handlers take turns with or without a strand.

It matters as soon as several threads call `io.run()`. Two handlers could then change `cnt`, `q`, or a counter at the same moment and corrupt it. The strand is already in place for that step. The exercise at the end of this document shows the difference.

**Trade-offs:**
- Pros: Thread-safe without manual locks, no risk of deadlock, clean code without mutex management
- Cons: Slight performance cost from serialization (negligible for our workload), all handlers must be wrapped consistently

## Layer Separation

The scanner has three distinct layers:
```
┌────────────────────────────────────┐
│    Presentation Layer              │
│    - CLI parsing (main.cpp)        │
│    - Help text                     │
│    - Error messages, exit status   │
└────────────────────────────────────┘
           ↓
┌────────────────────────────────────┐
│    Business Logic Layer            │
│    - PortScanner class             │
│    - Scanning algorithm            │
│    - State management (counters)   │
│    - Result rows and summary       │
└────────────────────────────────────┘
           ↓
┌────────────────────────────────────┐
│    I/O Layer                       │
│    - Boost.Asio runtime            │
│    - Socket operations             │
│    - Timer operations              │
└────────────────────────────────────┘
```

### Why Layers?

Separation of concerns tells you where a change belongs:

- Want a GUI instead of CLI? Replacing `main.cpp` is not enough, because `PortScanner` prints every result itself. First change `finish()` and `run()` so they hand the results to their caller. Challenges 1 and 4 start in the same place.
- Want to add different scan types (UDP, SYN scan)? Each needs a new kind of probe in `PortScanner` and an option in `main.cpp` to select it.
- Want to switch from Boost.Asio to raw POSIX sockets? `scan()`, `grab_banner()`, and `finish()` use Asio objects directly and would be rewritten. `main.cpp` and the port parser would stay as they are.

### What Lives Where

**Presentation Layer (main.cpp):**
- Files: `main.cpp`
- Imports: Can import business logic (PortScanner class), uses Boost.Program_Options for CLI parsing
- Forbidden: Must not directly create sockets or timers, must not implement scanning logic

**Business Logic Layer (PortScanner class):**
- Files: `src/PortScanner.hpp`, `src/PortScanner.cpp`
- Imports: Can import I/O layer (Boost.Asio), cannot import presentation layer
- Also prints: The result rows, their colors, and the summary come from here
- Forbidden: Must not handle command line parsing

**I/O Layer (Boost.Asio):**
- Files: External library (Boost)
- Imports: Standard library, OS-level socket APIs
- Forbidden: No business logic about ports or scanning

This structure means main.cpp knows about PortScanner, PortScanner knows about Asio, but Asio doesn't know about scanning, and scanning doesn't know about CLI flags.

## Data Models

### Port Queue Entry
```cpp
std::queue<std::uint16_t> q;
```

**Fields explained:**
- Just the port number (1-65535) stored as `uint16_t` to save memory
- Queue processed FIFO - ports are started in ascending order (80, 81, 82, ...)

**Relationships:**
- `parse_ports()` converts user input like "22,80-443" into a set of port numbers, which also removes duplicates
- `setup_queue()` copies that set into the queue
- Consumed by `scan()` which pops ports one at a time

### Scanner State
```cpp
int cnt = 0;                           // Probes in flight
int max_connections = 0;               // Concurrency limit
State open_ports{"OPEN", GREEN};       // Name, color, and count
State closed_ports{"CLOSED", RED};
State filtered_ports{"FILTERED", ""};
```

**Fields explained:**
- `cnt`: How many probes are currently in flight. Each one holds an open socket.
- `max_connections`: User-configurable limit on concurrency. `main.cpp` defaults it to 100.
- `State`: The name and color of a port state, together with the number of ports found in it.

**Relationships:**
- `cnt` guards the work queue - if `cnt >= max_connections`, no more probes start even if queue has ports
- If the operating system refuses to open another socket, `scan()` lowers `max_connections` to the number of probes already in flight
- `finish()` prints the name of the state and increments its count, so the rows and the summary always agree

### Well-Known Ports Map
```cpp
const std::unordered_map<uint16_t, std::string> PortScanner::basicPorts{
    {21, "FTP"},
    {22, "SSH"},
    {80, "HTTP"},
    {443, "HTTPS"},
    ...
};
```

**Fields explained:**
- Static constant mapping from port numbers to service names
- Used for display only - doesn't affect scanning logic

**Relationships:**
- Looked up in `finish()` to show service name next to the port number, whatever the state
- Missing ports display as "---"

## Security Architecture

### Threat Model

What we're protecting against:

1. **Accidental network disruption** - Scanning too aggressively could crash target systems or network equipment. A limit on open connections keeps the load in check, and a mistyped port list is an error instead of a bigger scan than you asked for.

2. **Legal liability** - Scanning networks you don't own can end in court. In Moulton v. VC3 (2000) a US judge found that a port scan alone did not violate the CFAA, but the man who ran it had been arrested and paid six-figure legal bills. The tool includes usage warnings to educate users about legal boundaries.

3. **IDS/IPS detection** - While not stealth-focused, the scanner can be configured with fewer simultaneous connections to attract less attention.

4. **Hostile targets** - The scanned host decides what its banner says. `printable()` escapes control characters, so a banner cannot move the cursor, erase rows, or fake a result.

What we're NOT protecting against (out of scope):

- **Detection avoidance** - This is a basic scanner. Advanced IDS will catch it. Stealth techniques (SYN scans, fragmentation, decoys) are out of scope for a beginner project.
- **Target system DoS** - We limit connections but don't implement sophisticated rate limiting or backoff. A misconfigured scan could still overwhelm a weak target.

### Defense Layers

The scanner itself is a reconnaissance tool, but understanding defense-in-depth helps users protect against being scanned:
```
Layer 1: Firewall (prevents scan completion)
    ↓
Layer 2: IDS (detects scan pattern)
    ↓
Layer 3: Rate limiting (slows attacker)
```

**Why multiple layers?**

If the firewall fails (misconfigured rule), IDS alerts the security team. If IDS misses the scan (evasion technique), rate limiting prevents rapid enumeration. Each layer compensates for failures in others.

## Configuration

### Command Line Options

This scanner uses command line arguments, not environment variables:

| Option | Meaning | Default |
|--------|---------|---------|
| `-i` | IP or domain name. The `-i` may be left out. | `127.0.0.1` |
| `-p` | Ports: `80`, `1-1024`, or `22,80,8000-8100` | `1-1024` |
| `-t` | Max concurrent connections | `100` |
| `-e` | Timeout per port in seconds, from 1 to 255 | `2` |
| `-h` | Help message | |

A value outside these rules is an error. The scanner prints what is wrong, scans nothing, and exits with status 1.

### Configuration Strategy

**Development:**
Use low concurrency (`-t 10`) and small port ranges (`-p 80-100`) to test without overwhelming your network. Scan localhost to verify functionality.

**Production:**
Real scans use higher concurrency (`-t 200` or more) for speed. Adjust timeout based on network latency - local networks can use 1 second, internet scans need 3-5 seconds. Always get permission before scanning external hosts.

## Performance Considerations

### Bottlenecks

Where this system gets slow under load:

1. **Network latency dominates** - Even with high concurrency, you can't scan faster than the network round-trip time. On a 50ms latency connection, each port takes at least 50ms regardless of how many connections you use.

2. **Filtered ports cost a full timeout** - Every port that never answers holds its connection for the whole `-e` time. With the default settings, 1024 filtered ports take 22 seconds and all 65,535 take about 22 minutes.

3. **DNS resolution is synchronous** - The initial `resolver.resolve()` call blocks. For domains with slow DNS, this delays scan start. Caching resolved IPs could help repeated scans.

### Optimizations

What we did to make it faster:

- **Asynchronous I/O**: The big win. Synchronous scanning of 10,000 ports at 100ms each = 17 minutes. Async with 100 connections at a time = ~10 seconds.

- **One object per probe**: `std::make_shared<Probe>` creates the socket, the timer, and the banner buffer together. Completion handlers capture that one pointer, ensuring lifetime management without manual cleanup.

### Scalability

**Vertical scaling:**
Raise `-t`. More connections = more concurrent probes = faster completion, but with diminishing returns beyond network capacity. The ceiling is the number of files a process may open, commonly 1024 (`ulimit -n` shows yours). Each connection takes one and the scanner needs 6 more, so 1018 connections fit under that limit. If you ask for more, the scanner prints a notice and carries on with as many as it could open.

**Horizontal scaling:**
One run scans one host, so spread hosts across processes or machines. Scan 192.168.1.0/24 by starting one scanner per address. This parallelizes the bottleneck (network latency).

## Design Decisions

### Decision 1: Connect Scan vs SYN Scan

**What we chose:**
Full TCP connect scan (complete three-way handshake)

**Alternatives considered:**
- SYN scan (half-open scan): Send SYN, read SYN-ACK, send RST instead of completing handshake
- ACK scan: Send ACK packet to detect firewall rules
- UDP scan: Send UDP packets to check non-TCP services

**Why we chose connect scan:**
SYN scanning requires raw sockets, which need root privileges on Linux. This adds deployment complexity and security risk. Connect scans work as unprivileged users and integrate cleanly with Boost.Asio's high-level API.

**Trade-offs:**
- Pros: No special privileges needed, simpler code, cross-platform (works on Windows/Linux/macOS), less likely to crash buggy network stacks
- Cons: Noisier (shows up clearly in logs as completed connections), slightly slower (full handshake vs SYN only), some systems log connect attempts differently than SYNs

### Decision 2: Timer-Based Filtering vs. ICMP Analysis

**What we chose:**
Use timeout duration to infer filtered ports, and accept the kernel's word when it reports an error sooner

**Alternatives considered:**
- Listen for ICMP messages ourselves to learn which router or firewall rejected a probe
- Send multiple probe types (SYN, ACK, FIN) and correlate responses

**Why we chose timeouts:**
ICMP listening requires raw sockets (again, root privileges). Packet filters often send no ICMP at all, making it unreliable. Timeouts work everywhere and handle the common case (firewall silently drops packets) correctly.

When an ICMP error such as "host unreachable" does arrive, the kernel ends the connection attempt with that error. The scanner reports the port as filtered right away and prints the reason.

**Trade-offs:**
- Pros: Works without privileges, handles filtered ports correctly, simple to implement
- Cons: Adds latency to scans (must wait full timeout), can't distinguish "filtered by firewall" from "host is down", false positives if network is just slow, and a firewall that rejects with ICMP "port unreachable" looks like a closed port

### Decision 3: Chained scan() Calls vs. Worker Pool

**What we chose:**
Every finished probe calls `scan()` to start the next one

**Alternatives considered:**
- Pre-spawn N worker threads that loop pulling from queue
- Use a thread pool library with work stealing

**Why we chose chaining:**
Fits naturally with async completion handlers. When a probe finishes, `finish()` just calls `scan()` again. The Boost.Asio event loop handles the scheduling.

It looks like recursion, but the stack does not grow. `scan()` starts the next operations and returns, and the event loop calls their handlers later. A scan of all 65,535 ports with `-t 1`, one probe after another, runs fine on a 64 KB stack (`ulimit -s 64`).

**Trade-offs:**
- Pros: Minimal code, no manual thread management, automatic work distribution
- Cons: Less control over worker lifecycle, harder to implement advanced scheduling

## Next Steps

Now that you understand the architecture:

1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed code walkthrough showing how async operations coordinate
2. Find out when the strand matters, with the exercise below
3. Experiment with timeout values to see how network latency affects scan duration

### Exercise: When Does the Strand Matter?

Removing the strand on its own changes nothing, because a single thread runs every handler. So give it more threads first. In `PortScanner::run()`, replace `io.run();` with this and include `<thread>`:
```cpp
std::vector<std::thread> threads;
for (int i = 0; i < 4; i++) {
    threads.emplace_back([this]() { io.run(); });
}
for (std::thread& thread : threads) {
    thread.join();
}
```

Scan all ports of your own machine with `-p 1-65535 -t 1000`. The three totals still add up to 65,535, because the strand lets only one handler run at a time.

Now replace the strand in `PortScanner.hpp` with a plain executor and scan again:
```cpp
boost::asio::io_context::executor_type strand{io.get_executor()};
```

Handlers now run on four threads at once and change the queue and the counters without any protection. Expect the program to crash with a message such as `double free or corruption`, after scanning some ports twice.
