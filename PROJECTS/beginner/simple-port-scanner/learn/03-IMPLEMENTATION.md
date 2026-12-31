# Implementation Guide

This document walks through the actual code, explaining how asynchronous port scanning works under the hood and highlighting the tricky parts that make concurrent I/O work correctly.

## File Structure Walkthrough
```
simple-port-scanner/
├── src/
│   ├── PortScanner.hpp         # Class definition: member variables, async I/O primitives, method signatures
│   └── PortScanner.cpp         # Implementation: async scan logic, completion handlers, banner grabbing
├── tests/
│   └── test_port_scanner.cpp   # Tests: run the built program against sockets on the loopback interface
├── main.cpp                    # Entry point: CLI parsing, scanner initialization, blocking run() call
├── CMakeLists.txt              # Build config: C++20 standard, Boost dependency with program_options
└── Justfile                    # Shortcuts: just build, just run, just test, just clean
```

## Building the CLI Interface

### Step 1: Argument Parsing

What we're building: User-friendly command line interface with sensible defaults

Create or examine `main.cpp`:
```cpp
po::options_description desc("Allowed options");
desc.add_options()
    ("help,h", "produce help message")
    ("dname,i", po::value<std::string>()->default_value("127.0.0.1"),
     "domain name or IP address to scan (-i may be left out)")
    ("ports,p", po::value<std::string>()->default_value("1-1024"),
     "ports to scan, such as 80 or 1-1024 or 22,80,8000-8100")
    ("threads,t", po::value<int>()->default_value(100), "max concurrent connections")
    ("expiry_time,e", po::value<int>()->default_value(2)->value_name("sec"), "timeout in seconds");

po::positional_options_description target;
target.add("dname", 1);

po::variables_map vm;
po::store(po::command_line_parser(argc, argv).options(desc).positional(target).run(), vm);
po::notify(vm);
```

**Why this code works:**
- `po::value<T>()->default_value(X)`: Type-safe parameter parsing with automatic validation. If user passes "-t hello", Boost throws an exception that says what is wrong.
- Short and long option forms (`-i` and `--dname`): Standard Unix convention makes the tool feel professional.
- `positional(target)`: Lets users write `./simplePortScanner 192.168.1.1` as they would with Nmap, and makes any further stray argument an error. Without it, Boost ignores such arguments, and the scan would quietly go to the default target.

**Common mistakes here:**
```cpp
// Wrong - no defaults means required parameters
desc.add_options()
    ("dname", po::value<std::string>(), "IP address");

// User must ALWAYS provide -i, which is annoying for testing localhost

// Right - defaults make tool usable without memorizing flags
desc.add_options()
    ("dname", po::value<std::string>()->default_value("127.0.0.1"), "IP address");
```

```cpp
// Wrong - uint8_t is a character type, so "-e 5" stores the character '5', which is 53
("expiry_time,e", po::value<uint8_t>()->default_value(2), "timeout in seconds")

// Right - read a real number, then check its range
("expiry_time,e", po::value<int>()->default_value(2), "timeout in seconds")
```

### Step 2: Displaying Help

Now we need to provide useful help text with examples.

In `main()`:
```cpp
if (vm.count("help")) {
    std::cout << desc << "\n";
    std::cout << "Examples:\n"
              << "  Scan common ports on localhost:\n"
              << "    ./simplePortScanner -i 127.0.0.1 -p 1-1024\n\n"
              << "  Full TCP port scan:\n"
              << "    ./simplePortScanner -i 192.168.1.1 -p 1-65535 -t 200\n\n"
              << "  Scan with custom timeout:\n"
              << "    ./simplePortScanner -i example.com -p 80-443 -e 5\n\n"
              << "  Postscriptum:\n"
              << "  Scan only systems you own or have explicit permission to test.\n";
}
```

**What's happening:**
1. Check if user passed `-h` or `--help` flag
2. Print auto-generated option descriptions from `desc`
3. Add concrete usage examples (crucial - people learn from examples, not abstract descriptions)
4. Include legal/ethical warning (required for security tools)

**Why we do it this way:**
Boost.Program_Options generates descriptions automatically, but examples must be manual. Users copy-paste examples to learn, so we provide realistic scenarios (common ports, full scan, custom timeout).

**Alternative approaches:**
- Man page format: More formal but requires maintaining separate documentation
- Interactive prompts: Friendlier for beginners but annoying for scripters who want non-interactive tools

### Step 3: Passing Config to Scanner

Without `--help`, hand the parsed arguments to the scanner and run it:
```cpp
PortScanner scanner;
scanner.set_options(vm["dname"].as<std::string>(), vm["ports"].as<std::string>(),
                    vm["threads"].as<int>(), vm["expiry_time"].as<int>());
scanner.start();
scanner.run();
```

`set_options()` checks the values before anything is sent: at least one connection, a timeout from 1 to 255 seconds (longer than 4 minutes doesn't make sense for port scanning), and a valid port list. Then it looks up the host. It throws an exception if one of them is wrong, and until everything is right it stores nothing. Otherwise a program that catches the exception and goes on would have the new name with the old address, and the report would name a host that nobody scanned.

This pattern (default constructor + `set_options`) allows reusing a scanner object for multiple scans. Call `set_options()`, `start()`, and `run()` again for the next one. Two lines at the top of `start()` make that work:
```cpp
io.restart();
cnt = open_ports.count = closed_ports.count = filtered_ports.count = 0;
```
An io_context stays stopped once it has run out of work, so without `restart()` the second `run()` would return at once. The counters have to start from zero again as well.

### Step 4: Reporting Errors

Everything in `main()` sits inside one `try` block:
```cpp
} catch (const std::exception& e) {
    std::cerr << "simplePortScanner: " << e.what() << "\n";
    return EXIT_FAILURE;
}
```

A bad option, an invalid port list, and an unknown host name all end here. The user gets one readable line instead of a crash, and a script can tell from the exit status that the scan did not complete.

That is only true if a lost report counts as an error too. `printf` and `std::cout` do not complain when the disk is full. They collect the text in a buffer, and nobody looks at the moment when the buffer is written. So the last lines of the `try` block write what is left and ask whether anything went wrong on the way:
```cpp
const int reason = std::fflush(stdout) == 0 ? EIO : errno;
if (std::ferror(stdout) != 0) {
    throw std::system_error(reason, std::generic_category(), "cannot write the output");
}
```
Linux has a file for trying this: everything written to `/dev/full` fails as if the disk had no space left. `./simplePortScanner -p 1-3 > /dev/full; echo $?` prints 1.

## Building the Core Scanner

### The Scanning Algorithm

File: `src/PortScanner.cpp`

The heart of the scanner is the `scan()` method which implements a self-scheduling async pattern:
```cpp
void PortScanner::scan() {
    if (q.empty() || cnt >= max_connections)
        return;

    auto probe = std::make_shared<Probe>(io);
    boost::system::error_code open_error;
    probe->socket.open(endpoint.protocol(), open_error);
    if (open_error) {
        if (cnt == 0) {
            throw std::runtime_error("cannot open a socket: " + open_error.message());
        }
        max_connections = cnt;
        fprintf(stderr, "%s: concurrency reduced to %d\n", open_error.message().c_str(),
                max_connections);
        return;
    }

    probe->port = q.front();
    q.pop();
    ++cnt;

    probe->timer.expires_after(std::chrono::seconds(expiry_time));
    probe->timer.async_wait(
        boost::asio::bind_executor(strand, [probe](const boost::system::error_code& ec) {
            if (!ec) {
                boost::system::error_code ignored;
                probe->socket.close(ignored);
            }
        }));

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
}
```

**Key parts explained:**

**Guard clause:**
```cpp
if (q.empty() || cnt >= max_connections)
    return;
```
If queue is empty, we're done. If we're at the connection limit, don't start another probe even if ports remain (probes already running will call `scan()` again when they finish).

**Opening the socket before taking a port:**
Every socket needs a file descriptor, and a process may only have a limited number of them (`ulimit -n`). When none is left, `open()` fails. Because no port has been taken from the queue yet, no port gets lost: this worker simply ends, `max_connections` drops to the number of probes in flight, and those probes work through the rest of the queue. If nothing is in flight, nobody would ever scan the remaining ports, so `scan()` throws instead of pretending the scan is complete.

**Shared pointer lifetime management:**
```cpp
struct Probe {
    explicit Probe(boost::asio::io_context& io)
        : socket(io)
        , timer(io) {
    }

    std::uint16_t port = 0;
    tcp::socket socket;
    boost::asio::steady_timer timer;
    std::array<char, BANNER_SIZE> banner{};
};
```
Everything one probe needs lives in one object, and it must outlive the async operations that use it. Capturing the shared pointer in the lambda closures increments its ref count, keeping the probe alive until the last completion handler has finished. With separate pointers for the socket, the timer, and the buffer it is easy to capture only two of the three. The third is then destroyed while an operation still needs it.

**The race between timer and connection:**
The timer handler does not report anything. It only closes the socket. Closing it makes the pending connection attempt finish with `operation_aborted`, and the connect handler turns that into FILTERED. Each port is therefore reported by exactly one handler, no matter who wins the race, and cannot be counted twice.

The `if (!ec)` check is crucial. A timer that is cancelled also calls its handler, with `ec` set. Only natural expiration may close the socket.

**One probe starts the next:**
Every probe ends in `finish()`:
```cpp
void PortScanner::finish(Probe& probe, State& state, const std::string& detail) {
    boost::system::error_code ignored;
    probe.timer.cancel();
    probe.socket.close(ignored);

    const auto service = basicPorts.find(probe.port);
    print_row(std::to_string(probe.port), state,
              service == basicPorts.end() ? NO_VALUE : service->second,
              detail.empty() ? NO_VALUE : detail);
    ++state.count;
    --cnt;
    scan();
}
```
The last line is what keeps the scan going - as soon as one port finishes, that worker grabs the next port from the queue. No central dispatcher needed. The socket is closed first so that its descriptor is free again when `scan()` opens the next one. The cancelled timer still holds the probe for a moment, so waiting for the destructor would be too late.

`print_row()` gives every column a fixed width. Tabs would be shorter, but they only line up while every value is shorter than the distance between two tab stops. That is eight characters, and `FILTERED` has exactly eight, so its row would jump one column too far:
```cpp
const int padding = STATE_WIDTH - static_cast<int>(std::strlen(state.name));
printf("%-*s  %s%s%s%*s  %-*s  %s\n", PORT_WIDTH, port.c_str(), state.color, state.name,
       *state.color == '\0' ? "" : RESET, padding, "", SERVICE_WIDTH, service.c_str(),
       banner.c_str());
```
`%-*s` takes the width as an argument of its own and fills up on the right. The state is padded by hand, because `printf` would count the characters of the color codes although a terminal shows none of them. The spaces come after `RESET`. Before it, `awk '{print $3}'` would find the reset code there instead of the service.

FILTERED has no color, so it gets no `RESET` either and its row stays free of escape codes. OPEN and CLOSED are wrapped in theirs, which matters when a script compares the second column.

**A connection to yourself:**
Every connection needs a source port, and the kernel picks a free one. When you scan your own machine, it sometimes picks the very port being scanned. TCP allows a socket to connect to itself, so the connection succeeds although nothing is listening. Both ends then have the same address and port, which is easy to check:
```cpp
static bool connected_to_itself(const tcp::socket& socket) {
    boost::system::error_code ec;
    const tcp::endpoint local = socket.local_endpoint(ec);
    const tcp::endpoint remote = socket.remote_endpoint(ec);
    return !ec && local == remote;
}
```

**Why this specific implementation:**

The timer/socket race elegantly solves filtered port detection. Without the timer, we'd wait minutes for every filtered port (firewall drops packets, no response). The timer fires after `expiry_time` seconds if nothing else ended the probe.

Because `finish()` starts at most one new probe, there are never more than `max_connections` of them. `start()` posts that many calls to `scan()`, or one per port if there are fewer ports.

**Common mistakes here:**
```cpp
// Wrong - the probe is destroyed when scan() returns
Probe probe(io);
probe.timer.async_wait([&probe](...) {
    probe.socket.close();  // Undefined behavior: probe no longer exists
});

// Right - shared pointer keeps it alive
auto probe = std::make_shared<Probe>(io);
probe->timer.async_wait([probe](...) {  // Captures shared_ptr, extends lifetime
    probe->socket.close();  // Safe even though scan() has returned
});
```

## Security Implementation

### Banner Grabbing

File: `src/PortScanner.cpp`
```cpp
void PortScanner::grab_banner(const std::shared_ptr<Probe>& probe) {
    probe->socket.async_read_some(
        boost::asio::buffer(probe->banner),
        boost::asio::bind_executor(
            strand, [this, probe](const boost::system::error_code&, std::size_t size) {
                finish(*probe, open_ports, printable({probe->banner.data(), size}));
            }));
}
```

**What this prevents:**
Nothing - banner grabbing is an offensive technique, not a defense. But understanding it helps you secure your services.

**How it works:**
1. After successful connection, call `async_read_some` which returns immediately
2. When data arrives, the completion handler fires with the number of bytes in `size` (at most 128)
3. If the service stays silent, the timer from `scan()` is still running. It closes the socket, and the handler fires with `size` = 0
4. Either way the port is OPEN. The banner is printed if there is one

The handler ignores the error code on purpose. The connection was established, so the port is open whatever happens to the read.

**What happens if you remove this:**
You'd still detect open ports but wouldn't know what software is running. The banner "SSH-2.0-OpenSSH_7.4" tells you it's SSH version 7.4, which has known CVEs. Without banners, you'd have to manually connect to each open port.

### Escaping the Banner

```cpp
static std::string printable(std::string_view bytes) {
    std::string text;
    for (const char c : bytes.substr(0, bytes.find_last_not_of("\r\n") + 1)) {
        if (c >= ' ' && c <= '~') {
            text += c;
        } else {
            char escaped[sizeof("\\xff")];
            snprintf(escaped, sizeof(escaped), "\\x%02x", static_cast<unsigned char>(c));
            text += escaped;
        }
    }
    return text;
}
```

**What this prevents:**
A scanned host taking control of your terminal. Terminals obey escape sequences in whatever they print. A server could answer with `ESC [1A ESC [2K` to jump one line up and erase it, then print a fake row in its place. The same attack works against anyone who reads the saved output with `cat`.

**How it works:**
1. Drop the line ending at the end, because an SSH banner always has one and it says nothing
2. Copy printable ASCII characters
3. Write every other byte as text, for example `\x1b` for the escape character

The function works with the number of bytes received, not with a terminating zero. That matters for binary protocols. A MySQL server starts its greeting with a length field that contains zero bytes, and printing it as a C string would stop there, before the version number.

### Timeout-Based Filtering Detection

File: `src/PortScanner.cpp`, in `scan()`
```cpp
probe->timer.expires_after(std::chrono::seconds(expiry_time));
probe->timer.async_wait(
    boost::asio::bind_executor(strand, [probe](const boost::system::error_code& ec) {
        if (!ec) {
            boost::system::error_code ignored;
            probe->socket.close(ignored);
        }
    }));
```

**What this prevents:**
Long waits on filtered ports. Without our own timeout, `async_connect` waits until the kernel gives up, which takes more than two minutes on Linux.

**How it works:**
1. Set timer to expire in `expiry_time` seconds (default 2)
2. If the timer fires, close the socket
3. The pending operation ends with `operation_aborted`
4. A pending connection attempt means FILTERED. A pending banner read means OPEN without a banner

One timer covers the whole probe, so no port ever takes longer than `-e` seconds.

**What happens if you remove this:**
A filtered port would block its connection for minutes. A silent open port would be worse: nothing would end the banner read, so the scan could hang forever. Timeouts are essential for handling non-responsive targets.

## Data Flow Example

Let's trace a complete scan of port 22 (SSH) on a host where it's open.

### Request Starts
```cpp
PortScanner scanner;
scanner.set_options("192.168.1.100", "22", 100, 2);
```

At this point:
- DNS resolver translates "192.168.1.100" to IP address (trivial for IPs)
- Endpoint stored as `tcp::endpoint` with IP
- `ports` contains single entry: `22`

### Scanner Starts
```cpp
// PortScanner::start()
setup_queue();
const int workers = std::min(max_connections, static_cast<int>(q.size()));
for (int i = 0; i < workers; i++) {
    boost::asio::post(strand, [this]() { scan(); });
}
```

This code posts a single call to `scan()`, because there is only 1 port in the queue. A scan of 1024 ports would post 100 of them, one for each allowed connection. Nothing runs yet. The posted work waits until `run()` calls `io.run()`. Then:
```cpp
// PortScanner::scan()
probe->socket.open(endpoint.protocol(), open_error);
probe->port = q.front();  // 22
q.pop();                  // Queue now empty
++cnt;                    // cnt = 1
```

### Connection Attempt
```cpp
probe->timer.expires_after(std::chrono::seconds(2));
probe->timer.async_wait([...](...) { ... });  // Scheduled, not yet fired

probe->socket.async_connect(..., [...](...) { ... });  // Begins TCP handshake
```

On the wire:
1. Scanner sends SYN packet to 192.168.1.100:22
2. Target responds with SYN-ACK (SSH is listening)
3. Scanner completes handshake with ACK
4. Connection established (< 100ms typically)

### Connection Succeeds

The connect handler runs with an empty `ec`. The socket is not connected to itself, so the handler calls:
```cpp
grab_banner(probe);  // Port is open, try banner grab
```

The timer keeps running. The SSH server immediately sends its banner (protocol requirement):
```
SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7
```

### Banner Received
```cpp
[this, probe](const boost::system::error_code&, std::size_t size) {  // size = 40
    finish(*probe, open_ports, printable({probe->banner.data(), size}));
}
```

The 40 bytes are 38 characters plus the line ending, which `printable()` drops. Then `finish()` takes over:
1. Cancels the timer and closes the socket
2. Finds "SSH" for port 22 in `basicPorts` and prints the row
3. Increments `open_ports.count`, and sets `cnt` back to 0
4. Calls `scan()`, which finds the queue empty and returns

The row looks like this, with OPEN in green: `22  OPEN  SSH  SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7`

No work is left, so `io.run()` returns and `run()` prints the summary.

## Error Handling Patterns

### Connection Refused (Closed Port)

When scanning port 8080 on a system with nothing listening:
```cpp
if (ec == boost::asio::error::connection_refused ||
    connected_to_itself(probe->socket)) {
    finish(*probe, closed_ports);
}
```

**Why this specific handling:**
Connection refused means the target answered our SYN with a RST packet (port explicitly closed). This is different from timeout (filtered). We color code it red to distinguish from open ports visually.

### Connection Reset (Open Port)

When a service accepts the connection and drops it at once, for example because it already serves too many clients:
```cpp
} else if (!ec || ec == boost::asio::error::connection_reset ||
           ec == boost::asio::error::broken_pipe) {
    grab_banner(probe);
}
```

**Why this specific handling:**
A RST packet can arrive at two different moments. Before the handshake is complete, the kernel reports it as `connection_refused`. Afterwards it becomes `connection_reset`, or `broken_pipe` if the service had already ended its side of the connection. Those two errors prove that something was listening.

Whether the handler sees one of these errors is a matter of timing. If it runs before the RST arrives, `ec` is empty and the read in `grab_banner()` fails instead. During a scan of many ports, the RST often comes first. Both paths go through `grab_banner()`, so the row is the same either way. It includes anything the service said before it hung up, because Linux keeps those bytes readable after the reset.

### No Answer (Filtered Port)

When scanning port 12345 on a host behind a firewall that drops packets:
```cpp
} else if (ec == boost::asio::error::operation_aborted) {
    finish(*probe, filtered_ports);
}
```

`operation_aborted` can only come from the timer closing the socket.

### Unreachable (Filtered Port, With a Reason)

When a router or firewall rejects the packet, or your own machine has no route to the target:
```cpp
} else {
    finish(*probe, filtered_ports, ec.message());
}
```

The scanner prints the reason in the last column, for example `443  FILTERED  HTTPS  Network is unreachable`. Calling these ports closed would be wrong, because nobody refused the connection. A scan run with the network down would look like a host with every port closed.

**What NOT to do:**
```cpp
// Bad: catching and silencing errors
probe->socket.async_connect(target, [](boost::system::error_code ec) {
    // Ignore all errors - terrible idea
});
```

This hides network problems that should be reported. Always check error codes.

## Performance Optimizations

### Before: Synchronous Scanning

This naive implementation would be disastrously slow:
```cpp
// Don't actually do this
for (int port = 1; port <= 65535; port++) {
    try {
        tcp::socket s(io);
        s.connect(tcp::endpoint(address, port));  // Blocks!
        // If we get here, port is open
    } catch (...) {
        // Port closed or filtered (can't tell which)
    }
}
```

This is slow because each `connect()` blocks until the target answers or a timeout expires. With a 2-second timeout and a target that never answers:
- 65535 ports × 2 seconds = 131,070 seconds = 36 hours (!)

Even with 100ms connections:
- 65535 ports × 0.1 seconds = 6553 seconds = 1.8 hours

### After: Asynchronous Concurrent Scanning
```cpp
// start(), then run()
for (int i = 0; i < workers; i++) {
    boost::asio::post(strand, [this]() { scan(); });
}
io.run();  // Blocks until all async ops complete
```

**What changed:**
- Started 100 async operations simultaneously
- Each completes independently and starts another
- Total time = (total ports / concurrency) × avg time per port
- 65535 ports / 100 connections × 0.1 seconds = 66 seconds

**What that means for a full scan with 100 connections:**

| Target | One port at a time | 100 connections |
|--------|--------------------|-----------------|
| Drops every probe, 2-second timeout | 36 hours | 22 minutes |
| Answers after 100ms | 1.8 hours | 66 seconds |
| Answers after 10ms | 11 minutes | 7 seconds (about 9,400 ports/sec) |

The speedup is the number of connections, so 100× here, as long as the network and the target keep up.

These figures are arithmetic. You can check them yourself: 1024 filtered ports take 22 seconds with the default settings. When every answer is immediate, as on the loopback interface, a full scan of 65,535 closed ports takes less than a second.

## Configuration Management

### Port List Parsing
```cpp
std::uint16_t PortScanner::parse_port(const std::string& text) {
    std::uint16_t port = 0;
    const char* end = text.data() + text.size();
    const auto [parsed, error] = std::from_chars(text.data(), end, port);
    if (error != std::errc() || parsed != end || port == 0) {
        throw std::invalid_argument("'" + text + "' is not a port from 1 to " +
                                    std::to_string(MAX_PORT));
    }
    return port;
}

std::set<std::uint16_t> PortScanner::parse_ports(const std::string& list) {
    std::set<std::uint16_t> ports;
    std::vector<std::string> items;
    boost::split(items, list, boost::is_any_of(","));
    for (const std::string& item : items) {
        const std::size_t dash = item.find('-');
        const int first = parse_port(item.substr(0, dash));
        const int last = dash == std::string::npos ? first : parse_port(item.substr(dash + 1));
        if (first > last) {
            throw std::invalid_argument("port range '" + item + "' ends before it starts");
        }
        for (int port = first; port <= last; ++port) {
            ports.insert(static_cast<std::uint16_t>(port));
        }
    }
    return ports;
}
```

**Important details:**
- **One item at a time**: "22,80,8000-8100" is split at the commas. Each item is a single port or a range.
- **Input validation**: `std::from_chars` fails for numbers that don't fit into a `uint16_t`, so 65536 is rejected instead of wrapping around to 0. `parsed != end` rejects leftovers such as "80junk". `port == 0` rejects port 0 (invalid).
- **No fallback**: Invalid input (like "5000-100" or "80,") is an error. Guessing what the user meant could send thousands of packets to somebody else's host because of a typo.
- **`std::set`**: Keeps the ports in order and drops duplicates, so "80,80-82" scans three ports.
- **`int` in the loop**: A `uint16_t` loop counter would wrap from 65535 to 0 and never end.

We validate early because failing fast at config time is better than mysterious results later.

### DNS Resolution
```cpp
boost::system::error_code ec;
const auto results = resolver.resolve(domainName, "", ec);
if (ec) {
    throw std::runtime_error("cannot resolve '" + domainName + "': " + ec.message());
}
const auto ipv4 = std::find_if(results.begin(), results.end(), [](const auto& result) {
    return result.endpoint().address().is_v4();
});
endpoint = ipv4 == results.end() ? *results.begin() : *ipv4;
```

**How this works:**
The resolver asks the operating system for all addresses of a name. We take the first IPv4 address, or the first address of any kind if there is no IPv4 one. For "scanme.nmap.org", that is 45.33.32.156. For IP addresses like "192.168.1.1", it validates format and returns immediately.

The choice matters most for "localhost", which often resolves to the IPv6 address `::1` first. Many local services listen only on `127.0.0.1`, and a scan of `::1` would report them as closed. `run()` prints the chosen address, so you can always see what was scanned.

**Error handling:**
If resolution fails (domain doesn't exist, DNS server unreachable), we throw an exception that names the host. This is intentional - better to fail at startup than silently scan the wrong host.

## Common Implementation Pitfalls

### Pitfall 1: Several Threads Without a Strand

**Symptom:**
Random crashes, corrupted statistics, ports scanned multiple times or not at all.

**Cause:**
```cpp
// Wrong if more than one thread calls io.run() - no strand protection
probe->socket.async_connect(target, [this, probe](...) {
    ++open_ports.count;  // RACE CONDITION!
    q.pop();             // CORRUPTS QUEUE!
});
```

An io_context runs its handlers on the threads that call `io.run()`. With a single thread, as in this project, handlers never overlap and even this code is safe. With several threads, two handlers can modify shared state (`open_ports`, queue) at the same moment without synchronization. This causes data races and undefined behavior.

**Fix:**
```cpp
// Right - strand serializes handlers
probe->socket.async_connect(target, boost::asio::bind_executor(strand,
    [this, probe](...) {
        ++open_ports.count;  // Safe - only one handler runs at a time
        q.pop();             // Safe
    }));
```

**Why this matters:**
Data races are silent killers. Your program might work 99% of the time and crash unpredictably on the 1% where two handlers race. Use a strand for shared state as soon as more than one thread runs the event loop. The exercise at the end of [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) lets you watch it happen.

### Pitfall 2: Capturing Local Variables by Reference

**Symptom:**
Use-after-free crashes, garbage data in completions.

**Cause:**
```cpp
void scan() {
    uint16_t port = q.front();
    probe->socket.async_connect(target, [&port](...) {  // WRONG!
        printf("Port %d\n", port);  // 'port' is destroyed when scan() returns
    });
}
```

The lambda captures `port` by reference, but `port` is a local variable that gets destroyed when `scan()` returns. The async operation hasn't completed yet, so when the handler finally runs, it accesses freed memory.

**Fix:**
```cpp
void scan() {
    uint16_t port = q.front();
    probe->socket.async_connect(target, [port](...) {  // Copy by value
        printf("Port %d\n", port);  // Safe - port was copied into the lambda
    });
}
```

**Why this matters:**
Async programming inverts control flow. The function returns long before the handler runs. Always capture by value or use shared pointers for objects with complex lifetimes.

## Debugging Tips

### Issue: "All ports show as FILTERED"

**Problem:** Nothing shows as OPEN or CLOSED.

**How to debug:**
1. Read the last column. "Network is unreachable" means your own machine has no route to the target. "---" means that nothing came back before the timeout
2. Check firewall on scanning machine - outbound connections might be blocked
3. Verify target is reachable: `ping 192.168.1.100`
4. Test with known open port: `telnet scanme.nmap.org 80` should connect
5. Open one connection at a time and wait longer: `-t 1 -e 10` rules out rate limiting and a slow network

**Common causes:**
- Target host firewall drops all incoming connections (working as designed)
- Network firewall between you and target blocks port scanning traffic
- Target host is down or unreachable
- You're scanning from a restricted network (corporate, cloud provider) that blocks outbound scans

### Issue: "Segmentation fault in completion handler"

**Problem:** Crashes with stack trace in Boost.Asio internals.

**How to debug:**
1. Compile with debug symbols: `cmake -DCMAKE_BUILD_TYPE=Debug ..`
2. Run under valgrind: `valgrind --leak-check=full ./simplePortScanner`
3. Check for captured references: grep code for `[&` to find reference captures
4. Verify shared pointer usage: stack-allocated sockets/timers cause this

**Common causes:**
- Captured local variables by reference (Pitfall 2 above)
- Stack-allocated async objects that get destroyed while operations pending
- Double-free from manual memory management (should use shared_ptr)

## Extending the Code

### Adding UDP Scanning

Want to scan UDP ports? Here's the process:

1. **Create a UDP probe** next to `Probe` in `PortScanner.hpp`
```cpp
   struct UdpProbe {
       explicit UdpProbe(boost::asio::io_context& io)
           : socket(io)
           , timer(io) {
       }

       std::uint16_t port = 0;
       boost::asio::ip::udp::socket socket;
       boost::asio::steady_timer timer;
       std::array<char, BANNER_SIZE> reply{};
   };
```

2. **Send a payload** in a `scan_udp()` modeled on `scan()`
```cpp
   // UDP has no connection handshake. connect() sends nothing, it only sets the target.
   // Only a connected socket is told about ICMP errors.
   probe->socket.connect(target);
   // Send a payload specific to the service (DNS query for port 53)
   probe->socket.async_send(boost::asio::buffer(payload), ...);
```

3. **Interpret the result** of an `async_receive`
   - A reply arrives: the port is open
   - `connection_refused`: the target sent ICMP "port unreachable", so the port is closed
   - The timer fires: open or filtered, there is no way to tell

UDP scanning is harder because UDP doesn't have connection states. You must send protocol-specific probes and interpret responses to determine if a port is open.

## Dependencies

### Why Each Dependency

- **Boost.Asio** (tested with Boost 1.74 to 1.90): Async I/O framework that abstracts OS-specific socket APIs (epoll/kqueue/IOCP). We use it for `async_connect`, timers, and the event loop. Alternative: raw POSIX sockets, but requires implementing our own event loop.

- **Boost.Program_Options**: CLI argument parser with type safety and automatic help generation. We use it in `main.cpp` for the `-i`, `-p`, `-t`, and `-e` flags. Alternative: manual `argv` parsing, but error-prone and lots of boilerplate.

- **Boost String Algorithms**: `boost::split` cuts the port list at its commas and keeps empty items, which lets us reject a list like "80,". Alternative: a loop around `std::string::find`.

- **Boost.Test**: Runs the test suite. The tests use its header-only form, so there is no extra library to install.

### Dependency Security

Check for vulnerabilities:
```bash
# Boost has no automated CVE scanning, so check your version
dpkg -l | grep libboost  # On Debian/Ubuntu
brew info boost          # On macOS

# Visit https://www.cvedetails.com/vendor/7685/Boost.html
```

If you see a Boost CVE affecting Asio (rare), upgrade:
```bash
sudo apt update && sudo apt upgrade libboost-all-dev
```

Boost has only a handful of CVEs: in Boost.Regex, Boost.Pool, Boost.Locale, Boost.JSON, the zlib code inside Boost.Beast, and one in Boost.Serialization that its maintainers dispute. This scanner uses none of these. The one for Asio (CVE-2019-25219) concerns TLS connections, which this scanner does not open. An outside audit from 2024 covered Program_Options and String_Algo, which this project uses, but not Asio.

## Build and Deploy

### Building
```bash
mkdir build && cd build
cmake ..
make
```

This produces the `simplePortScanner` executable in the build directory. The build process:

1. CMake reads `CMakeLists.txt` and finds Boost libraries
2. Generates platform-specific Makefiles (or Ninja/Xcode projects)
3. Compiler builds for the C++20 standard (GCC and Clang get the flag `-std=gnu++20`)
4. Links against Boost.Program_Options, and against the thread library on systems that don't include it in the C library
5. On Linux, also builds the test program

### Local Development
```bash
# Rebuild after changes
cd build
make

# Run the tests (Linux)
ctest --output-on-failure

# Scan a few ports of your own machine
./simplePortScanner -i 127.0.0.1 -p 1-100

# Test specific ports
./simplePortScanner -i localhost -p 22,80,443
```

The tests start the program you just built and point it at sockets on the loopback interface: a service that sends a banner late, one that never speaks, one that sends escape sequences, one that resets the connection, and a port that drops every packet. They scan no other machine.

### Production Deployment

For real scanning work:
```bash
# Compile with optimizations
cmake -DCMAKE_BUILD_TYPE=Release ..
make

# Install to system
sudo cp simplePortScanner /usr/local/bin/
```

Key differences from the build above:
- Compiler optimizations. They only help when the CPU is the bottleneck: on the loopback interface, a full scan took 0.43 seconds instead of 0.76. Over a real network, the scanner spends its time waiting
- Smaller binary (370 KB instead of 1.2 MB with GCC 14)
- Assertions disabled (no runtime checks)

## Next Steps

You've seen how async I/O, concurrent scanning, and state detection work. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas like SYN scanning, service version detection, and output formats.

2. **Modify concurrency** - Scan with `-t 1` and observe serial scanning (slow as soon as ports are filtered). Go up to `-t 1000` and watch the open sockets with `ls /proc/$(pidof simplePortScanner)/fd | wc -l`. Find the sweet spot for your network.

3. **Compare with Nmap** - Run `nmap -sT scanme.nmap.org` (TCP connect scan, same as ours) and compare results. Nmap has decades of edge case handling we don't.
