# Network Traffic Analyzer

## What This Is

A Python-based packet capture and analysis tool that sniffs network traffic in real time, identifies protocols, tracks bandwidth usage, and generates visual reports. Built with Scapy for packet capture, Rich for terminal output, and Matplotlib for charts.

## Why This Matters

Network visibility is the foundation of security monitoring. If you can't see what's happening on your network, you can't detect intrusions, data exfiltration, or policy violations. This project teaches you how packet capture actually works at the kernel level, not just how to run Wireshark.

**Real world scenarios where this applies:**

- **Incident response:** In the 2013 Target breach, malware on the cash registers collected 40 million card numbers. A compromised server inside the network then uploaded them to servers outside, for two weeks and in plain text over FTP. Packet-level analysis shows what data is leaving your network and where it's going.

- **Performance troubleshooting:** When applications slow down, packet captures reveal if the issue is network latency, retransmissions, or application-level problems. Network teams use these tools daily to diagnose connectivity issues.

- **Security baseline:** You can't detect anomalies without knowing what normal looks like. Packet analyzers establish baseline traffic patterns, showing typical protocol distributions, bandwidth usage, and communication patterns across your network.

## What You'll Learn

This project teaches you how network packet capture works at the system level. By building it yourself, you'll understand:

**Security Concepts:**

- **Raw socket access** - Why packet capture requires root/administrator privileges, what CAP_NET_RAW does on Linux, and how BPF (Berkeley Packet Filter) enables efficient kernel-level filtering without copying every packet to userspace.

- **Protocol layer inspection** - How to dissect packets from Layer 2 (Ethernet frames with MAC addresses) through Layer 7 (HTTP requests), understanding what information exists at each layer and why attackers target specific layers.

- **Network baseline establishment** - Building statistical profiles of normal traffic to identify anomalies. You'll track protocol distributions, bandwidth patterns, and endpoint behavior that security teams use for threat detection.

**Technical Skills:**

- **Producer-consumer threading patterns** - Implementing thread-safe packet processing where one thread receives packets while another analyzes them, so that a slow analysis does not hold up the capture. You'll use Python's Queue and threading.Lock for synchronization.

- **Kernel-level packet filtering** - Writing BPF filters that run in the kernel to efficiently drop unwanted packets before they reach userspace. This is how production monitoring systems handle gigabits of traffic without overwhelming the CPU.

- **Time-series data collection** - Sampling bandwidth and packet rates at regular intervals to build graphs showing traffic patterns over time. Critical for detecting DDoS attacks or unusual data transfers.

**Tools and Techniques:**

- **Scapy packet manipulation** - Using Python's most powerful packet crafting library to capture and dissect network traffic. You'll work with Scapy's layer system to extract IP addresses, ports, protocol types, and payload data from raw packets.

- **Rich terminal output** - Printing packets line by line while a capture runs, and colored tables with the protocol distribution, top talkers, and bandwidth when it ends.

- **Matplotlib visualization** - Generating protocol distribution pie charts, bandwidth timelines, and top talker bar graphs from packet capture data. The same visualizations SOC analysts use to present network behavior.

## Prerequisites

Before starting, you should understand:

**Required knowledge:**

- **Python basics** - You need to read code using dataclasses, type hints, async/await patterns, and context managers. If `with open() as f:` or `async def function():` looks unfamiliar, review Python fundamentals first.

- **TCP/IP networking** - Know what an IP address is, understand the difference between TCP and UDP, recognize common ports (80 for HTTP, 443 for HTTPS, 53 for DNS). You should be able to explain what a three-way handshake does.

- **Command line comfort** - This is a CLI tool. You'll be running commands in a terminal, passing arguments, setting environment variables, and reading output. Basic shell navigation (cd, ls, cat) is assumed.

**Tools you'll need:**

- **Python 3.14+** - The project uses modern Python features like match statements and improved type hints. Earlier versions won't work.

- **Root/admin access** - Packet capture requires raw socket permissions. On Linux you need root or CAP_NET_RAW capability. On macOS you need root or access to /dev/bpf devices. On Windows you need Administrator privileges and Npcap installed.

- **uv** - Installs everything else. `uv sync` creates `.venv` with Scapy, which does the packet capture, Rich, which makes the terminal output pretty, and Matplotlib, which generates charts.

**Helpful but not required:**

- **Wireshark experience** - If you've used Wireshark to analyze pcap files, you'll recognize concepts like protocol hierarchies, filter expressions, and conversation tracking. But it's not necessary.

- **Systems programming** - Understanding how system calls work, what the kernel does versus userspace, and why context switches are expensive will help you appreciate the architecture choices. Not required to build the project though.

## Quick Start

Get the project running locally:

```bash
# Get the code and go to the Python version
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/beginner/network-traffic-analyzer/python

# Install the tool, its dependencies, and the test tools into .venv
uv sync

# List available network interfaces
uv run netanal interfaces

# Capture 50 packets on your loopback interface
sudo .venv/bin/netanal capture -i lo -c 50 --verbose

# Record a pcap file for the next two commands, or save one in Wireshark
sudo tcpdump -i any -c 500 -w traffic.pcap

# Analyze a pcap file
uv run netanal analyze traffic.pcap --top-talkers 20

# Generate charts from a pcap file
uv run netanal chart traffic.pcap --type all -d ./charts/
```

Only `capture` needs root. `sudo` searches its own `PATH` for commands, and `.venv/bin` is not in it, so `sudo netanal` ends in "command not found". Naming the path works. Without `-c` or `-t` a capture runs until you press Ctrl+C, and the results are printed then.

A capture watches one interface. Without `-i` that is the one with the default route, usually the one that leads to the internet, and its name is in the first line of the output. Traffic on the loopback interface or between containers goes through other interfaces and is not in the results.

Expected output: With `--verbose` you'll see every packet as it arrives, with its source and destination IPs, protocol, and size. Without it nothing follows the first two lines until the capture ends. Then you get a summary, the protocol distribution, and the top talkers by traffic volume. If the capture lasted at least a second, a table with the bandwidth of its busiest and its quietest second follows. `netanal chart` draws the bandwidth over time.

## Project Structure

```
network-traffic-analyzer/python/
├── src/netanal/
│   ├── capture.py        # Producer-consumer packet capture engine
│   ├── analyzer.py       # Protocol identification and packet parsing
│   ├── capture_file.py   # Notices when the end of a capture file is missing
│   ├── filters.py        # BPF filter builder with validation
│   ├── statistics.py     # Thread-safe stats collector
│   ├── models.py         # Data structures (PacketInfo, Protocol enum)
│   ├── visualization.py  # Matplotlib chart generation
│   ├── export.py         # JSON/CSV data export
│   ├── output.py         # Rich console formatting
│   ├── main.py           # Typer CLI command definitions
│   ├── constants.py      # Configuration values
│   └── exceptions.py     # Custom exception hierarchy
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
│   ├── test_filters.py        # BPF filter builder and validation tests
│   ├── test_justfile.py       # Tests that recipes pass their arguments on, skipped without just
│   └── test_models.py         # Data model tests
└── pyproject.toml        # Project dependencies and metadata
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn about packet capture, protocol analysis, and network monitoring fundamentals
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see the producer-consumer pattern and thread-safe design
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed code explanations
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding TCP stream reassembly or anomaly detection

## Common Issues

**Permission denied when capturing packets**
```
Error: Cannot capture packets: Requires root or CAP_NET_RAW capability
```
Solution: Packet capture requires root privileges. Run `sudo .venv/bin/netanal capture`, or on Linux give the CAP_NET_RAW capability to the Python interpreter behind `.venv`:

```bash
sudo setcap cap_net_raw+ep "$(readlink -f .venv/bin/python)"
```

`.venv/bin/python` is a symlink and `setcap` only accepts a regular file, which is why the path is resolved first. The capability belongs to the interpreter, not to this tool: every script run with that interpreter can then open raw sockets. `sudo setcap -r` with the same path takes it away again.

**Interface not found**
```
Error: Network interface not found: eth0
```
Solution: Interface names differ between machines, and many Linux distributions use names such as `enp3s0` or `wlp2s0`. `uv run netanal interfaces` lists yours.

**Npcap not installed (Windows only)**
```
Error: Cannot capture packets: Npcap is not installed (download from npcap.com)
```
Solution: Download and install Npcap from https://npcap.com. This is Windows's packet capture driver. WinPcap, its predecessor, is no longer maintained, and Scapy does not support it any more.

**No packets captured on wireless interface**
```
Total Packets: 0
```
Solution: Many wireless adapters don't support promiscuous mode, or your OS blocks it. Try capturing on the loopback interface (`lo` on Linux/Mac, `Loopback Pseudo-Interface 1` on Windows) first to verify the tool works. For wireless, you may need monitor mode which requires different tools.

## Related Projects

If you found this interesting, check out:

- **Port Scanner** - Builds on network programming by actively probing ports instead of passively monitoring. Uses raw sockets to craft custom TCP/UDP packets.

- **Intrusion Detection System** - Takes packet analysis further by matching traffic against signatures of known attacks. Teaches pattern matching and alert generation.

- **SSL/TLS Inspector** - Analyzes encrypted connections by examining certificates and handshake metadata without decrypting payload. Shows what's visible even in encrypted traffic.
