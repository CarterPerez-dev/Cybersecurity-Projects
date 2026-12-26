# C++ Network Traffic Analyzer

## What This Is

A C++20 CLI tool that captures live network traffic or reads offline pcap files, parses raw Ethernet/IP/TCP/UDP frames manually, and renders real-time statistics in a fully interactive terminal UI. Built with libpcap for kernel-level packet capture, Boost for CLI parsing, and FTXUI for the TUI.

## Why This Matters

Network visibility is how defenders catch attackers. If you can't see what's crossing your network, you can't detect intrusions, data exfiltration, or lateral movement. Tools like Wireshark, Zeek, and Suricata all sit on the same foundation: libpcap.

**Real-world scenarios where this applies:**

- **Incident response:** During the 2013 Target breach, BlackPOS malware on the cash registers collected 40 million card numbers. Another compromised server inside the network uploaded them to servers outside, for two weeks and in plain text over FTP. Packet-level visibility shows such a transfer: a server that has no reason to upload anything opens FTP connections to a foreign host.

- **APT detection:** In 2020 the SUNBURST backdoor reached the customers of SolarWinds inside signed updates of its Orion software. It asked DNS for subdomains of `avsvmcloud.com` and then checked in with a server of the attackers over HTTP, disguised as Orion's own telemetry. A record of who normally talks to whom makes this visible: a server that never needed that domain suddenly asks for it.

- **Protocol baseline:** You cannot detect what's abnormal without first knowing what's normal. Packet analyzers establish baseline distributions — how much is DNS versus HTTPS versus SMTP — so unexpected shifts register as alerts.

## What You'll Learn

**Security concepts:**

- **Raw socket access and capabilities** — Why packet capture requires root or `CAP_NET_RAW`, what Linux capabilities are, and how BPF (Berkeley Packet Filter) lets the kernel drop packets before they ever reach userspace.

- **Protocol header parsing** — How to walk the Ethernet frame → IP header → TCP/UDP header chain manually, checking how many bytes are left before every read. This is what every IDS, DPI engine, and firewall does internally, on input that an attacker controls.

- **BPF filter expressions** — How to write and compile filters that run in the kernel (e.g., `tcp and port 443 and host 192.168.1.1`), and why it is cheaper to drop a packet there than in your own program.

**C++ patterns:**

- **Mutex-protected statistics** — Thread-safe aggregation with `std::mutex` and a lock-copy-return snapshot pattern that prevents data races without blocking the render thread.

- **Bounds-checked parsing with `std::span`** — `IPv4` and `IPv6` are constructed from a view of the captured bytes and copy each header out of it once the view is known to be long enough. Their base `IP_class` parses the transport layer for both.

- **RAII for C resources** — Wrapping a C-style `pcap_t*` handle in `std::unique_ptr<pcap_t, decltype(&pcap_close)>` so the handle is released automatically regardless of how the function exits.

- **FTXUI event loop threading** — Running packet capture in a background thread while FTXUI manages its own event loop on the main thread, coordinated with atomics and a shared render mutex.

## Prerequisites

**Required:**

- **C++20 basics** — You need to read code using structured bindings, `std::format`, ranges, `std::atomic`, and lambdas. If `auto [key, val] : map` looks unfamiliar, review modern C++ first.

- **TCP/IP networking** — Know the Ethernet → IP → TCP/UDP layer stack. Understand what IP addresses and port numbers are, what a three-way handshake does, how ICMP differs from TCP.

- **Linux command line** — You'll run commands, inspect network interfaces with `ip link`, and grant capabilities with `setcap`. Basic shell navigation assumed.

**Tools you'll need:**

- **Linux (Ubuntu/Debian/Arch/Fedora/openSUSE/Alpine)** — The capture engine uses Linux-specific headers (`netinet/tcp.h`, `netinet/ip.h`). macOS will work with minor changes; Windows will not.

- **GCC 13 and CMake 3.20 or newer** — `std::format` first appears in GCC 13. Ubuntu 24.04, Debian 13, Alpine 3.21, and current Fedora, Arch, and openSUSE Tumbleweed releases ship both. Ubuntu 22.04 and Debian 12 have a CMake that is new enough, but an older GCC. `install.sh` checks the compiler before it builds.

- **Root or CAP_NET_RAW** — Packet capture requires this. Either run with `sudo` or grant the binary the capability: `sudo setcap cap_net_raw,cap_net_admin=eip ./build/release/network-traffic-analyzer`.

- **libpcap, Boost, Ninja, CMake** — Handled by `install.sh`.

**Helpful but not required:**

- **Wireshark experience** — If you've read pcap files or written BPF display filters, you'll recognize the concepts immediately. Not necessary to build the project.

- **Systems programming background** — Understanding struct layout, byte order, and buffer overreads will help you follow `IP.cpp`. Not required but accelerates comprehension.

## Quick Start

```bash
# Clone the repo
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/beginner/network-traffic-analyzer/cpp

# Install dependencies and build (one command)
./install.sh

# List available interfaces
just interfaces

# Live capture on eth0
just capture eth0

# Only web traffic of one host
just run -i eth0 -f "tcp port 443 and host 192.168.1.10"

# Capture 100 packets and export
just run -i wlan0 -c 100 --json result.json

# Analyze a pcap file offline
just run --offline traffic.pcap

# Rebuild after changing the code
just build

# Run the tests, without root the ones that capture live are skipped
just test

# Run clang-tidy static analysis
just lint

# Auto-format all source files
just format
```

Expected output: the TUI launches full-screen, showing live-updating tables of transport protocols, application protocols, top source→destination pairs, top IPs, and the newest packets, and a bandwidth graph. On a small terminal the arrow and page keys scroll to the panels that do not fit. Press `q` or `Escape` to exit. On exit, results export to JSON/CSV if flags were passed.

## Project Structure

```
cpp/
├── main.cpp                     # Entry point — arg parsing, TUI setup, thread coordination
├── CMakeLists.txt               # Build definition
├── CMakePresets.json            # Debug/release presets with compile_commands.json export
├── Justfile                     # Dev commands (build, test, run, lint, format, clean)
├── install.sh                   # One-command setup: deps + build
├── .clang-tidy                  # Static analysis config
├── .clang-format                # Code style config
├── include/
│   ├── capture/pcapCapture.hpp  # PcapCapture — libpcap wrapper
│   ├── cli/
│   │   ├── argsParse.hpp        # argsParser — Boost.Program_options wrapper
│   │   └── filter.hpp           # filter struct + filter_type enum
│   ├── packet/
│   │   ├── packet.hpp           # Packet struct, protocol enums
│   │   └── IP.hpp               # IP_class, IPv4, IPv6 declarations
│   ├── stats/protocolStats.hpp  # Stats class, StatsSnapshot, all stat structs
│   └── TUI/view.hpp             # View — FTXUI renderer
├── src/
│   ├── capture/pcapCapture.cpp  # Capture engine implementation
│   ├── cli/
│   │   ├── argsParse.cpp        # CLI option definitions
│   │   └── filter.cpp           # BPF filter builder
│   ├── packet/
│   │   ├── packet.cpp           # Application protocol identification
│   │   └── IP.cpp               # IPv4/IPv6 parsing implementation
│   ├── stats/protocolStats.cpp  # Statistics aggregation, export
│   └── TUI/view.cpp             # TUI layout and rendering
└── tests/
    ├── test_analyzer.cpp        # Runs the finished program and checks its screen and exports
    ├── session.hpp              # Starts the program in a terminal, presses keys, reads the screen
    └── frames.hpp               # Builds frames byte by byte and writes them to pcap files
```

## Next Steps

1. **Understand the concepts** — Read [01-CONCEPTS.md](./01-CONCEPTS.md) for how libpcap, BPF, and protocol parsing work at the kernel level
2. **Study the architecture** — Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) for the threading model and component design
3. **Walk through the code** — Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for walkthroughs of every major component, function by function
4. **Extend it** — Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas on adding TCP stream reassembly, anomaly detection, and more

## Common Issues

**Permission denied:**
```
Error: Couldn't open device eth0: eth0: You don't have permission to perform this capture on that device (socket: Operation not permitted)
```
Use `just run`, which starts the program with `sudo`, or grant capabilities: `sudo setcap cap_net_raw,cap_net_admin=eip ./build/release/network-traffic-analyzer`. They belong to the file, so repeat this after every build.

**"The code uses `<format>`, which needs GCC 13 or newer":**
`install.sh` prints this and stops when the default `g++` is older. Upgrade to one of the releases above, or install a newer GCC next to it and name it: `CXX=g++-13 ./install.sh`. CMake remembers the compiler, so `just build` uses it from then on.

**No packets on wireless interface:**
Many Wi-Fi drivers don't pass all frames in managed mode. Try `lo` (loopback) first to verify the tool works, then try your wired interface.

**clang-tidy can't find compile_commands.json:**
Run `just build` first. It writes `build/release/compile_commands.json`, which `just lint` reads.
