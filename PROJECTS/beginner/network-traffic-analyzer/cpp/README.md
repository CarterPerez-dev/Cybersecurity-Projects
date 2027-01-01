```ruby
▄▄▄▄▄▄ ▄▄▄▄   ▄▄▄  ▄▄▄▄▄ ▄▄▄▄▄ ▄▄  ▄▄▄▄    ▄▄▄  ▄▄  ▄▄  ▄▄▄  ▄▄  ▄▄ ▄▄ ▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄
  ██   ██▄█▄ ██▀██ ██▄▄  ██▄▄  ██ ██▀▀▀   ██▀██ ███▄██ ██▀██ ██  ▀███▀   ▄█▀ ██▄▄  ██▄█▄
  ██   ██ ██ ██▀██ ██    ██    ██ ▀████   ██▀██ ██ ▀██ ██▀██ ██▄▄▄ █   ▄██▄▄ ██▄▄▄ ██ ██

```

>A high-performance CLI network analyzer built with libpcap for raw packet capture and FTXUI for a fully interactive terminal UI.
The application captures packets directly from a network interface, parses protocol headers manually, aggregates statistics in real time

*Developed by [@deniskhud](https://github.com/deniskhud)*

---
![Preview](example.png)

> [!IMPORTANT]
> Packet capture requires elevated privileges.

Run with:

```bash
sudo ./build/release/network-traffic-analyzer
```

Or grant capabilities. A new binary starts without them, so repeat this after every build:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./build/release/network-traffic-analyzer
```

Or you can use `just` command, which runs it with `sudo`
```
just run
 ```

Without `-i` it captures from the first interface that `just interfaces` lists.

---

# Features
1) ## Live Packet Capture
- Capture traffic from a selected network interface
- Filters by keyword (`proto:tcp`, `port:80`) or as a BPF expression (`tcp port 80`)
- IPv4 and IPv6, with or without VLAN tags
- Real-time processing using libpcap

2) ## Real-Time Statistics Engine
- Total packets & traffic volume
- Transport protocol distribution (TCP / UDP / ICMP)
- Application-level classification by the first bytes of the payload, then by the port
- Top IP addresses
- Top source > destination pairs
- Bandwidth over time, by the clock in a live capture and by the packet timestamps in a pcap file. The last second is cut short in both, so its value can be too low
- Frames that hold no readable IP packet are counted as skipped
- Packets that arrived faster than they could be read are counted as dropped

3) ## Flexible Capture Modes
- Live capture from selected network interface (-i, --interface)
- Offline analysis from .pcap file (-r, --offline), with the same filters
- Packet count limit (-c)
- Time limit for a live capture (-t), later packets are neither shown nor exported
- Interface discovery (--interfaces)

> [!TIP]
> For the complete list of CLI options, use:
> `--help`

# Technologies
- C++20+
- Boost::program_options
- libpcap
- FTXUI
- CMake

# Setup
You need Linux with GCC 13 and CMake 3.20 or newer. Ubuntu 24.04, Debian 13, Alpine 3.21, and current Fedora, Arch, and openSUSE Tumbleweed releases have both. On Ubuntu 22.04 and Debian 12 the CMake is new enough and the compiler is not. If you have installed GCC 13 next to it, for example from the `ubuntu-toolchain-r/test` PPA on Ubuntu, start the build with `CXX=g++-13 ./install.sh`.

## 1. clone the repo then
```bash
cd Cybersecurity-Projects/PROJECTS/beginner/network-traffic-analyzer/cpp
./install.sh
```
It installs the dependencies with your package manager and builds `build/release/network-traffic-analyzer`.

## 2. after changing the code
```bash
just build
just test
```
`just build` updates the binary that `just run` starts. The tests that capture live need root, so `just test` skips them. `just test-live` runs them too, as root of a network of their own, which every user may create on most Linux systems. If yours does not allow it, as Ubuntu does not, use `sudo ctest --test-dir build/debug`.

# Usage Example

### Live capture on eth0
```
just capture eth0
```
### Capture 100 packets
```
just run -i wlan0 -c 100
```
### Filter the traffic
```
just run -i eth0 -f proto:https -f dst:192.168.1.10
just run -i eth0 -f "tcp port 443 and not host 192.168.1.10"
```
`-f` takes a key with a value, or a BPF expression, and can be used several times.

| Filter | Selects |
|--------|---------|
| `proto:<name>` | `tcp`, `udp`, `icmp`, `dns`, `http`, `https`, `ssh`, `ftp`, `smtp`, or another protocol that BPF has a word for |
| `src:<ip>`, `dst:<ip>` | Packets from or to an address |
| `port:<number>` | Source or destination port |
| `ip:<version>` | `v4` or `v6` |

Filters with the same key are alternatives, and everything else has to match as well: `-f proto:dns -f proto:icmp -f src:10.0.0.5` selects the DNS and ICMP packets from 10.0.0.5. `protocol` and `dest` are accepted as longer names. An unknown key, a key without a value, and a word without an option in front of it end the program with an error.

### Analyze offline pcap file
```
just run --offline traffic.pcap
```
### Find your way around the screen
The panels are arranged to fit the width of the terminal, and what does not fit on the screen can be scrolled into view: line by line with the arrow keys, a screen at a time with Page Up and Page Down. Left and Right help if a table with IPv6 addresses is wider than the terminal. `q`, Esc, or Ctrl+C ends the program.

`--sort bytes`, `packets`, or `ip` and `--order asc` or `desc` arrange the top IP addresses. The packet list starts with the newest packet, `--limit 100` lists 100 of them instead of 43.

### Export results (json / csv)
```
just run --json result.json --csv result.csv
```
Both files hold the totals, the protocols, the traffic of every IP address, and the bandwidth of every second. The JSON file also has the communication pairs. Times are seconds since 1970, and the bandwidth is the measured one in bytes per second, while the graph on the screen is smoothed. A pcap file does not say how many packets are missing from it, so `dropped_packets` only has a value after a live capture.

A pcap file usually ends in the middle of a second. The value of that second only counts the traffic up to the last packet, so the `bandwidth` in the totals is the one of the second before.

The files are written when you leave the screen, and pressing Ctrl+C again does not interrupt that. If an export hangs, because it goes to a named pipe that nobody reads for example, `Ctrl+\` ends the program. A path that cannot be written is reported before the screen opens. If a capture breaks off, for example because the interface disappears or the pcap file is cut off, the packets up to that point are still exported and the exit code is 1.

---

## Learn More

| Doc | Contents |
|-----|----------|
| [00-OVERVIEW.md](./learn/00-OVERVIEW.md) | Quick start, prerequisites, project structure |
| [01-CONCEPTS.md](./learn/01-CONCEPTS.md) | libpcap internals, BPF filters, protocol header parsing |
| [02-ARCHITECTURE.md](./learn/02-ARCHITECTURE.md) | System design, component breakdown, data flow, threading model |
| [03-IMPLEMENTATION.md](./learn/03-IMPLEMENTATION.md) | Code walkthrough, function by function |
| [04-CHALLENGES.md](./learn/04-CHALLENGES.md) | Extension ideas and advanced topics |
