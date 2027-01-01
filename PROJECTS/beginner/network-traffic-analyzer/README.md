# Network Traffic Analyzer

Two implementations of the same network traffic analyzer — one in Python, one in C++. Both receive packets from the kernel, parse the protocol headers, and count protocols, hosts, and bandwidth. The C++ version shows the statistics live on an interactive screen, the Python version prints a report when the capture ends.

**[Screenshots & demo →](DEMO.md)**

## Implementations

| Implementation | Stack | Highlights |
|---|---|---|
| [**C++**](./cpp) | C++20 • libpcap • FTXUI | Interactive TUI, bounds-checked IPv4/IPv6 parser, mutex-protected stats engine |
| [**Python**](./python) | Python 3.14 • Scapy • Rich | Producer-consumer threading, BPF filter builder, Matplotlib chart export |

## Quick Start

**C++ — high-performance interactive TUI:**

```bash
cd cpp
./install.sh
just run -i eth0
```

When working from a capture file, choose a different file for each export. Both analyzers refuse to replace the input capture, including through a hard link or symbolic link. This also applies to Python charts.

**Python — scriptable with chart export:**

```bash
cd python
uv sync
sudo .venv/bin/netanal capture -i eth0
```

Both require root or `CAP_NET_RAW` capability for packet capture. `sudo` has its own `PATH`, which leaves out `.venv/bin`, so the Python command names the full path.
