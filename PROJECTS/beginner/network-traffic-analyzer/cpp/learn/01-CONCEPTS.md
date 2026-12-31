# Concepts

## Packet Capture at the Kernel Level

When you open Wireshark and see packets, a lot has happened before the first byte reaches the screen. The OS kernel receives each frame off the network card, and normally only delivers frames addressed to your machine (or your subnet's broadcast address) to user processes. A packet sniffer needs everything — including frames addressed to other hosts.

This is promiscuous mode. When libpcap opens a device with `pcap_open_live(..., 1, ...)` (the `1` is the promiscuous flag, see `PcapCapture::start()` in `pcapCapture.cpp`), it asks the kernel to pass all frames regardless of destination MAC address. The kernel network stack sees frames before the routing layer discards irrelevant ones.

The kernel copies matching frames from kernel space to a user-space ring buffer. Your program reads from that buffer via `pcap_loop()`. The copy is the bottleneck — that's why high-performance capture tools (like those used in data centers) use kernel bypass mechanisms like DPDK or XDP to skip the copy entirely.

The ring buffer has a fixed size. When packets arrive faster than the program reads them, the kernel finds no room for the next one and drops it. It does count what it drops, and `pcap_stats()` returns that number. The header of the TUI shows it as "dropped", because the statistics of a capture that could not keep up look just as complete as any other. A pcap file has no such counter, so for a file the number is missing.

## BPF — Berkeley Packet Filter

BPF is a small virtual machine that runs inside the kernel. When you pass a filter expression like `tcp and port 443`, libpcap compiles it to BPF bytecode and installs that program in the kernel. The kernel runs the BPF program on each frame before deciding whether to copy it to userspace.

The payoff: a frame that does not match costs one run of a small program in the kernel, and that is all. A frame that matches is copied to the ring buffer, wakes up the capture thread, and is parsed and counted there. If 1% of the traffic on a busy network is of interest, a filter spares the program the other 99%.

In this project, `get_bpf_filter()` in `filter.cpp` builds BPF expression strings, and `PcapCapture::apply_filter()` in `pcapCapture.cpp` compiles and installs them via `pcap_compile()` + `pcap_setfilter()`. A pcap file has no kernel in front of it. There, libpcap itself runs the same program on every packet it reads, so a filter selects the same packets in both modes.

### Writing BPF Expressions

BPF syntax that pcap accepts:
```
tcp                        — only TCP traffic
port 443                   — source or destination port 443
host 192.168.1.1           — to or from specific IP
src host 10.0.0.1          — from specific source
dst host 10.0.0.1 and port 80  — combined with AND
tcp or udp                 — combined with OR
```

The project's filter builder maps its own key:value syntax to BPF:
- `proto:https` → `port 443`
- `ip:v4` → `ip`
- `src:192.168.1.1` → `src host 192.168.1.1`
- `tcp port 80` has no key in front, so it is taken as a BPF expression and passed on as it is

`-f` can be used several times. Filters with the same key are ORed, everything else is ANDed: `-f proto:http -f proto:https -f dst:10.0.0.1` becomes `((port 80) or (port 443)) and (dst host 10.0.0.1)`. The parentheses are necessary, because BPF evaluates `and` and `or` from left to right. Without them, `tcp and port 80 or port 8080` also matches UDP packets on port 8080.

## Ethernet Frames and Link Layer Types

Every packet on a physical network starts with a link-layer header. On Ethernet (the common case), that's a 14-byte Ethernet header: 6 bytes destination MAC, 6 bytes source MAC, 2 bytes EtherType.

But not every interface uses Ethernet headers. The Linux `any` pseudo-interface uses `DLT_LINUX_SLL` (a synthetic 16-byte header). Files written by `tcpdump -i any` since version 4.99 use `DLT_LINUX_SLL2` (20-byte header). Tunnel interfaces such as `tun0` and `wg0` use `DLT_RAW`, which has no link-layer header at all. The offset before the IP layer differs by link type.

`datalink_type()` in `pcapCapture.cpp` handles this with a switch on the link type returned by `pcap_datalink()`. It sets both the `offset` (how many bytes to skip before the IP layer) and a `get_ether_type` lambda that extracts the EtherType field from the correct position.

```
DLT_EN10MB     → offset = 14, EtherType at bytes 12-13
DLT_LINUX_SLL  → offset = 16, protocol at bytes 14-15
DLT_LINUX_SLL2 → offset = 20, protocol at bytes 0-1
DLT_RAW        → offset = 0, the first four bits of the packet are its IP version
```

The two synthetic headers differ in more than their size: SLL2 has the protocol at the front, and its last two bytes belong to the link-layer address.

EtherType `0x0800` = IPv4, `0x86DD` = IPv6. `got_packet()` reads the EtherType from the packet using `get_ether_type(packet)` and dispatches to `IPv4` or `IPv6` accordingly. Frames that carry something else, ARP for example, are counted as skipped. The header of the TUI shows that number next to the packet total, so a capture full of traffic that the program cannot read does not look like a quiet network.

### VLAN Tags

One cable between two switches can carry several separate networks, called VLANs. The switch marks which one a frame belongs to by inserting 4 bytes, a VLAN tag:

```
dst MAC │ src MAC │ 0x8100 │ VLAN 10 │ 0x0800 │ IPv4 packet
```

The EtherType `0x8100` says that the number of a VLAN follows, and behind it the EtherType of what comes next. That can be another tag: a provider that transports the VLANs of its customers puts its own in front, with `0x88A8`. Captures from such a line, or from the mirror port of a switch, are full of these frames. A parser that expects IP right after the first EtherType sees nothing it knows.

`got_packet()` steps over the tags until it finds a different EtherType. How many there are is up to the sender, so it checks before every step that the next tag was captured.

Filters need the same care. When a pcap file is read, `tcp` looks for the IP header in its usual place and does not match a tagged frame. The BPF word `vlan` matches tagged frames and moves everything after it behind the tag, so `-f vlan -f proto:tcp` finds the TCP packets in them.

## Protocol Header Parsing

The IP header follows the link-layer header and the VLAN tags, if there are any. `got_packet()` hands everything from there on to the parser as a `std::span<const uint8_t>`, a pointer that knows how many bytes were captured. Every header is copied out of that span by one function in `IP.cpp`:

```cpp
template <typename Header> std::optional<Header> read_header(std::span<const uint8_t> data) {
	if (data.size() < sizeof(Header)) {
		return std::nullopt;
	}
	Header header{};
	std::memcpy(&header, data.data(), sizeof(Header));
	return header;
}
```

The obvious shortcut is `reinterpret_cast<const ip *>(data)`. It has two problems:

- **The header may not be there.** A capture can hold less of a packet than there was on the wire, and the lengths inside a packet are whatever its sender wrote. The cast succeeds either way, and reading the fields then reads whatever lies behind the packet in memory.
- **The address may not be aligned.** An `ip` struct has to start at a multiple of 4, and the compiler may rely on that. A packet starts wherever the link-layer header ends.

The `ip` struct from `<netinet/ip.h>` maps the fields at known byte offsets — `ip_hl` at the low 4 bits of byte 0 (the IP header length in 4-byte words), `ip_src` and `ip_dst` at bytes 12–15 and 16–19.

IP header length is `ip_hl * 4`. The minimum is 20 bytes (no options), and the header is a part of the packet, so it cannot be longer than the whole packet. The `IPv4` constructor checks both together with the version:
```cpp
const auto header = read_header<ip>(data);
if (!header || header->ip_v != IPVERSION) {
	return;
}
const std::size_t header_len = static_cast<std::size_t>(header->ip_hl) * 4U;
const std::size_t total_len =
	header->ip_len == 0 ? wire_len : std::min<std::size_t>(ntohs(header->ip_len), wire_len);
if (header_len < sizeof(ip) || header_len > total_len) {
	return;
}
valid = true;
```

It does not throw an exception. The parser runs inside a callback of libpcap, which is C code that no exception may cross, and anyone on the network segment can send a malformed frame. One bad frame must not end the capture, so the object stays invalid and `PcapCapture::record()` counts the frame as skipped.

### What the Packet Says and What Was Captured

The transport header immediately follows the IP header. From here on the parser keeps two lengths apart:

```cpp
parse_transport({
	.protocol = header->ip_p,
	.later_fragment = (ntohs(header->ip_off) & IP_OFFMASK) != 0,
	.length = total_len - header_len,
	.captured = skip(limit(data, total_len), header_len),
});
```

`length` comes from the header. It says how much the packet carried on the wire and goes into the statistics. `captured` is the part of it that is in memory, and only this may be read. The two differ when a capture was made with a small snap length. The opposite happens too: Ethernet pads short frames to 60 bytes, so there can be more bytes in memory than the packet has. `limit()` cuts them off.

A length in a header is a claim. One frame of 42 bytes that claims to be 65,535 bytes long would add 64 KB to the application data, and a handful of them would push a real protocol out of first place. So `total_len` is never larger than what was on the wire. That number does not come from the sender. It was measured when the packet was captured, and libpcap stores it in front of every packet, even if the packet itself was cut.

The TCP header has its own variable length: `doff * 4` bytes (Data Offset field, minimum 20 bytes). The payload starts immediately after:
```cpp
void IP_class::set_payload(const Segment &segment, std::size_t header_len) {
	if (header_len > segment.length) {
		return;
	}
	payload_len = static_cast<uint32_t>(segment.length - header_len);
	payload = limit(skip(segment.captured, header_len), payload_len);
}
```

The comparison has to come before the subtraction. Both numbers are unsigned, so 20 bytes minus a header of 24 bytes is not -4 but 18446744073709551612, and a tiny packet would seem to carry a huge payload.

### Fragments

A packet that is too large for a link is sent in fragments. Only the first one contains the TCP or UDP header. The others start somewhere in the payload, at the position in their offset field. Reading ports from them would turn payload bytes into port numbers, so `parse_transport()` counts everything in a later fragment as payload.

## Application Protocol Identification

Application protocol detection uses two strategies, tried in order (`get_application_protocol()` in `packet.cpp`):

**Payload inspection (deep packet inspection):** Check the first bytes of the payload against known magic values:
- HTTP: first 4 bytes are `GET `, `POST`, `HEAD`, `PUT `, or `HTTP`
- TLS/HTTPS: first byte is `0x16` (TLS record type = handshake), second is `0x03` (version major)

**Port-based fallback:** When payload is absent or unrecognized, check well-known ports:
- TCP 22 → SSH, 25 → SMTP, 80 → HTTP, 443 → HTTPS
- UDP 53 → DNS, 443 → QUIC, 123 → NTP

The protocol identification happens in the `Packet` constructor in `packet.hpp`:
```cpp
application_protocol = get_application_protocol(payload);
```

`payload` is a parameter of the constructor and not a member of `Packet`. It points into libpcap's internal ring buffer, which is only valid during the `pcap_loop` callback. A `Packet` lives on in the `Stats.packets` deque, where such a pointer would dangle.

## Thread Safety and the Snapshot Pattern

Two threads access the `Stats` object concurrently: the capture thread (calls `add_packet()`, `push()`) and the UI update thread (calls all the `update_*()` methods and `get_snapshot()`).

All `Stats` methods that these threads call lock `mtx` at entry. Write operations complete under the lock. Reads via `get_snapshot()` in `protocolStats.hpp` return a copy of the snapshot struct under the same lock:

```cpp
StatsSnapshot get_snapshot() {
    std::lock_guard<std::mutex> lock(mtx);
    return snapshot;  // copy-on-exit
}
```

The FTXUI render lambda in `run()` in `main.cpp` reads from `current_render` under `render_mtx`, not from `Stats` directly. The UI update thread, `application_thread`, calls `get_snapshot()`, builds a new FTXUI element tree, stores it in `current_render` under `render_mtx`, then posts a custom event to trigger a repaint:

```cpp
ftxui::Element new_frame = View::render(stats.get_snapshot(), source, filterString, state, position);
{
	std::lock_guard<std::mutex> lock(render_mtx);
	current_render = new_frame;
}
if (ui_running) {
	screen.PostEvent(ftxui::Event::Custom);
}
```

This design means the FTXUI event loop thread never touches `Stats` directly — it only reads the pre-built `current_render` element.

`position` is the scroll position, and it goes the other way. The arrow keys arrive in the event loop thread, and that thread also draws. It is the only one that reads or changes the position, so the position needs no lock. The update thread only stores a pointer to it in the element.

## IPv6 Extension Headers

IPv6 dropped the options field from the fixed header and replaced it with extension headers — a chain of optional headers between the 40-byte base header and the transport layer. Each extension header has a `Next Header` field pointing to the next one in the chain.

The `IPv6` constructor in `IP.cpp` walks this chain. Each round moves `segment` past one extension header (Hop-by-Hop Options, Routing, Destination Options, Fragment). The first protocol that is not an extension header ends the loop and goes to `parse_transport()`, the same function that IPv4 uses:

```cpp
while (is_ipv6_extension(segment.protocol) && !segment.later_fragment) {
	const auto extension = read_header<ip6_ext>(segment.captured);
	if (!extension) {
		return;
	}
	std::size_t extension_len = (static_cast<std::size_t>(extension->ip6e_len) + 1U) * IPV6_EXTENSION_UNIT;
	// a Fragment header has a fixed size and sets later_fragment
	if (extension_len > segment.length) {
		return;
	}
	segment.protocol = extension->ip6e_nxt;
	segment.length -= extension_len;
	segment.captured = skip(segment.captured, extension_len);
}
```

The `(ip6e_len + 1) * 8` arithmetic is the standard RFC 8200 formula: the length field counts 8-byte units excluding the first 8 bytes.

That length is one byte chosen by the sender. With 255 in it, an 8-byte header claims to be 2048 bytes long, and a parser that believes it continues far outside of the packet. Here the walk ends as soon as a header claims more than the packet still has. It also cannot run forever, because every round takes away at least 8 bytes.

## Bandwidth Calculation

A live capture computes bandwidth once per second in `Stats::update_bandwidth()`:

```
delta_bytes = total_bytes_now - total_bytes_last_tick
bandwidth   = delta_bytes / elapsed_seconds  (bytes/sec)
```

For a pcap file the clock is useless: a minute of traffic is read in a fraction of a second, and the result would be the speed of the disk. `Stats::sample_arrivals()` therefore divides the file into seconds by the timestamps of its packets. The bytes that arrived in a second are its bandwidth. A pause becomes a single sample of zero, however long it was.

The timestamps in a file do not always go up. `mergecap -a` puts one capture behind the other, whichever came first, and a network card with several queues can deliver two packets in the wrong order. A program that looks for the next second while it reads would count half an hour of older packets as the traffic of a single second. So the arrivals are collected first, and sorted when the file is at its end.

The end of a file cuts its last second short, and so does the end of a live capture. The bytes in it say how much traffic there was at least, which can still be the maximum. They do not show that the traffic went down, so the current bandwidth is taken from the second before.

Raw bandwidth is noisy (bursty traffic, variable tick timing), so `Stats::record_bandwidth()` smooths it with an exponential moving average:
```cpp
const double alpha = 0.2;
auto &history = snapshot.bandwidth_history;
const double past = history.empty() ? measured.bytes_per_sec : history.back().smoothed;
measured.smoothed = alpha * measured.bytes_per_sec + (1.0 - alpha) * past;
history.push_back(measured);
```

An alpha of 0.2 gives recent samples 20% weight and the historical average 80% weight. Lower alpha = smoother but more lag. The first sample has no past, so it stands for itself. An average that starts at zero needs more than ten samples to reach 90% of a steady rate, and the graph would show a slope that was never there.

Smoothing helps the eye and hurts the data. A burst that lasts one second loses four fifths of its height, and bursts are often what somebody is looking for. That is why every `BandwidthPoint` keeps both values: the graph shows the smoothed one, and the exports contain the measured one. The two numbers above the graph are measured values as well, the one of the last whole second and the highest one, in KB/s with 1024 bytes to a KB.

The TUI graph in `View::render_bandwidth()` maps the last 50 bandwidth samples onto the graph widget's width using linear interpolation between samples — scaling each sample to a height value based on the highest of them.
