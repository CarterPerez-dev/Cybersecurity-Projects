# Implementation Walkthrough

This document walks through every major component and names the file and function that each piece comes from. Read the source alongside this.

## Entry Point — `main.cpp`

### `main()`

```cpp
int main(int argc, char **argv) {
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		report(e.what());
		return EXIT_FAILURE;
	}
}
```

`report()` prints `Error: ` and the message on stderr. A mistyped option, a missing file, or a device that cannot be opened is an everyday mistake, and the code that notices it throws an exception. An exception without a handler ends the program with a core dump, so there is one here that turns each of them into a line of text and exit code 1. The rest of this section is `run()`.

### Initialization

```cpp
const argsParser parser(argc, argv);
Stats stats;
PcapCapture capture;
```

The arguments come first, so that `--help` works on every machine, whatever libpcap finds there. `Stats` default-constructs with all maps empty and `last_tick` set to now. `PcapCapture` initializes its `handle` with `nullptr`.

### Argument Handling

```cpp
if (parser.vm.contains("help")) {
	parser.print_help();
	return EXIT_SUCCESS;
}
if (parser.vm.contains("interfaces")) {
	capture.initialize();
	capture.print_interfaces();
	return EXIT_SUCCESS;
}
```

Boost's `variables_map::contains()` checks if the flag was passed. Early-exit before any capture setup. `initialize()` calls `pcap_findalldevs()` to populate the `interfaces` linked list.

```cpp
std::vector<filter> filters;
if (parser.vm.contains("filter")) {
	const auto &f = parser.vm["filter"].as<std::vector<std::string>>();
	for (const auto &x : f) {
		filters.push_back(parse(x));
		filterString += x + " ";
	}
}
const std::string expression = get_bpf_filter(filters);
```

`--filter` is a composing option — it can appear multiple times and Boost accumulates all values into a `vector<string>`. `parse()` turns each of them into a `filter` struct, then `get_bpf_filter()` combines them into a single BPF expression.

### Offline vs Live Path

```cpp
const bool isOffline = parser.vm.contains("offline");
std::string source;
if (isOffline) {
	source = parser.vm["offline"].as<std::string>();
} else if (parser.vm.contains("interface")) {
	source = parser.vm["interface"].as<std::string>();
} else {
	capture.initialize();
	source = capture.default_interface();
}
capture.set_capabilities(source, count, expression, limit, &stats);
stats.set_ip_order(parser.vm["sort"].as<SortField>(), parser.vm["order"].as<SortOrder>());
```

There is no interface name that exists on every machine: one has `eth0`, the next one `enp3s0` or `wlan0`. Without `-i` the program takes the first one in libpcap's list, which puts interfaces that are up and connected at the front.

```cpp
if (isOffline) {
	capture.start_offline(source);
	update_tables(stats);
}
else {
	capture.start();
}
```

`set_capabilities()` stores the config inside `PcapCapture` and calls `stats->set_packets_limit(packets_limit)`. For offline mode, `start_offline()` runs synchronously and blocks until the entire file is processed — no threading. `update_tables()` then calls every `update_*()` method that builds a table, once before the TUI launches. For live mode, `start()` spawns the capture thread and returns immediately.

```cpp
for (const char *option : {"csv", "json"}) {
	if (parser.vm.contains(option)) {
		check_export_path(parser.vm[option].as<std::string>());
	}
}
```

The exports are written at the very end, but a live capture cannot be repeated, so this tries the paths out first. The function is in `protocolStats.cpp`:

```cpp
void check_export_path(const std::string &filename) {
	namespace fs = std::filesystem;
	std::error_code error;

	if (fs::is_fifo(filename, error)) {
		return;
	}
	const bool is_new = !fs::exists(filename, error);
	open_export(filename, std::ios::app).close();
	if (is_new) {
		fs::remove(fs::canonical(filename, error), error);
	}
}
```

Append mode finds out whether the file can be written without changing what is already in it. It also creates a file that does not exist yet, and an empty file looks like the result of a capture without traffic, so that one is removed again. `canonical()` follows a symbolic link to the file that was created. A named pipe is left out, because opening it waits for a reader, and closing it tells the reader that there is nothing more to come.

### FTXUI Setup

```cpp
auto screen = ftxui::ScreenInteractive::Fullscreen();

ScrollPosition position;
std::mutex render_mtx;
ftxui::Element current_render =
	isOffline
		? View::render(stats.get_snapshot(), source, filterString,
					   {.timer = std::chrono::seconds(0), .finished = true, .error = capture.get_error()}, position)
		: ftxui::text("Starting capture...");

auto component = ftxui::Renderer([&] {
	std::lock_guard<std::mutex> lock(render_mtx);
	return current_render;
});

component |= ftxui::CatchEvent([&](const ftxui::Event &e) {
	if (e == ftxui::Event::Character('q') || e == ftxui::Event::Escape) {
		ui_running = false;
		screen.Exit();
		return true;
	}
	position.move(e);
	return true;
});
```

A live capture starts with a line of text because its tables are still empty, without even a header row, and FTXUI cannot select row 0 of such a table.

`current_render` holds the last-built element. The `Renderer` lambda is called by FTXUI's event loop on every repaint — it just returns whatever's in `current_render`, protected by `render_mtx`. The `CatchEvent` lambda intercepts keyboard events. Returning `true` means "event consumed, don't propagate".

Every other event goes to `position.move()`, which changes the scroll position if it was an arrow or page key. FTXUI calls the `Renderer` lambda after each event anyway, and the element looks up the position while it is drawn. That is why scrolling works in the same way while a capture runs and after a file was read, when no thread builds new elements.

Note: `return true` for all events (not just q/Esc) is intentional — it prevents FTXUI's default behavior from processing other keys.

### UI Update Thread

```cpp
application_thread = std::thread([&] {
	while (!capture_finished && ui_running) {

		const auto now = std::chrono::steady_clock::now();
		CaptureState state;
		state.timer = std::chrono::duration_cast<std::chrono::seconds>(now - begin);

		if (now >= deadline || !capture.isRunning()) {
			capture.stop();
			state.finished = true;
			state.error = capture.get_error();
			capture_finished = true;
		}

		update_tables(stats);
		stats.update_bandwidth();
		if (capture_finished) {
			stats.finish_bandwidth();
		}

		ftxui::Element new_frame = View::render(stats.get_snapshot(), source, filterString, state, position);
		{
			std::lock_guard<std::mutex> lock(render_mtx);
			current_render = new_frame;
		}
		if (ui_running) {
			screen.PostEvent(ftxui::Event::Custom);
		}

		if (!capture_finished) {
			std::this_thread::sleep_until(std::min(now + REFRESH_INTERVAL, deadline));
		}
	}
});
```

The loop updates stats, builds a new FTXUI element tree from the snapshot, swaps it into `current_render` (under lock), and tells the FTXUI event loop to repaint. `PostEvent(Custom)` is non-blocking — it enqueues the event and returns.

`capture.stop()` comes before the last update. The screen stays open until the user presses `q`, and a capture that is still running would go on counting packets that belong neither on the screen nor in the export.

`sleep_until()` waits for the next refresh. Without it the loop would redraw as fast as it can, which keeps about two CPU cores busy on an idle network, one building frames and one writing them to the terminal. `deadline` is part of the wait so that a time limit between two refreshes is met on time.

### Ctrl+C

```cpp
std::signal(SIGINT, SIG_IGN);
std::signal(SIGTERM, SIG_IGN);
std::signal(SIGPIPE, SIG_IGN);
screen.Loop(component);
```

This does not turn Ctrl+C off. While `Loop()` runs, FTXUI has its own handlers for both signals, and they close the screen. What `SIG_IGN` changes is the time after that. FTXUI puts back what it found, and without these lines that would be the default: end the program on the spot. The update thread can still sleep for up to 200 ms then, and the exports are not written yet. A second Ctrl+C is all it would take to lose them.

`SIGPIPE` comes when an export goes into a named pipe and its reader leaves early, as `head` does. By default it ends the program without a word, and the other export with it. Ignored, it becomes an error of the write, which is reported like a full disk.

### After the Screen Closes

```cpp
capture.stop();
if (!isOffline) {
	stats.finish_bandwidth();
}

std::vector<std::string> failures;
const auto attempt = [&failures](const std::function<void()> &write) {
	try {
		write();
	} catch (const std::exception &e) {
		failures.emplace_back(e.what());
	}
};
if (parser.vm.contains("csv")) {
	attempt([&] { stats.export_csv(parser.vm["csv"].as<std::string>()); });
}
if (parser.vm.contains("json")) {
	attempt([&] { stats.export_json(parser.vm["json"].as<std::string>()); });
}
if (!capture.get_error().empty()) {
	failures.push_back(source + ": " + capture.get_error());
}

for (const std::string &failure : failures) {
	report(failure);
}
return failures.empty() ? EXIT_SUCCESS : EXIT_FAILURE;
```

A live capture cannot be repeated, so nothing that goes wrong here may cost more than it has to. A disk can fill up during a long capture. Then the CSV file fails, and the JSON file may still have a chance on another disk. If the exception left `run()` at the first failure, nobody would even try.

An error that ended the capture early is in the same list, behind the exports. A script can tell from the exit code that the numbers are incomplete.

---

## PcapCapture — `src/capture/pcapCapture.cpp`

### `start()`

```cpp
handle.reset(pcap_open_live(interface.c_str(), SNAP_LEN, 1, BUFFER_TIMEOUT_MS, errbuf));
```

- `SNAP_LEN = 1518` — maximum bytes to capture per packet (standard Ethernet MTU + headers)
- `1` — promiscuous mode on
- `BUFFER_TIMEOUT_MS = 100` — libpcap hands packets over in batches, and this is how long it waits for a batch to fill

The timeout is a compromise. A longer one means fewer wake-ups, but packets that still wait for their batch when `stop()` is called are lost, and with them the last moments of a capture with a time limit.

```cpp
if (interface == LOOPBACK) {
	const int enabled = 1;
	setsockopt(pcap_fileno(handle.get()), SOL_PACKET, PACKET_IGNORE_OUTGOING, &enabled, sizeof(enabled));
}
```

A capture sees the packets that leave an interface and those that arrive on it. A packet on the loopback interface does both, so the kernel offers it twice. libpcap throws the first copy away, and the packet count is right without any help. The count of dropped packets is not: it comes from the kernel, and there both copies count if the buffer has no room for them. With this option the kernel leaves the first copy out from the start.

```cpp
datalink_type(pcap_datalink(handle.get()));
apply_filter(mask);
update_dropped();
```

`datalink_type()` detects the link type and sets `offset` + `get_ether_type` before any packets arrive. A link type that it does not know ends the program with an error, because every offset would be wrong. `update_dropped()` stores the count of dropped packets for the first time. For a file that never happens, so the screen and the exports can tell "nothing was dropped" from "nobody knows".

```cpp
running = true;
thread = std::thread([this]() { run_loop(); });
```

### `apply_filter()`

```cpp
bpf_program program{};
if (pcap_compile(handle.get(), &program, filter_exp.c_str(), 0, netmask) == PCAP_ERROR) {
	throw std::runtime_error("Couldn't parse filter " + filter_exp + ": " + pcap_geterr(handle.get()));
}

const int result = pcap_setfilter(handle.get(), &program);
pcap_freecode(&program);
if (result == PCAP_ERROR) {
	throw std::runtime_error("Couldn't install filter " + filter_exp + ": " + pcap_geterr(handle.get()));
}
```

BPF compilation is into a `bpf_program` on the stack. `pcap_setfilter()` makes a copy of it, so the program is freed right away, before the result is looked at. After installation, the kernel runs this BPF program on every incoming frame.

`start()` and `start_offline()` both call this function. The netmask only matters for filters like `ip broadcast`. A file does not say what it was, so `start_offline()` passes `PCAP_NETMASK_UNKNOWN`.

### `run_loop()`

```cpp
void PcapCapture::run_loop() {
	if (pcap_loop(handle.get(), num_packets, &PcapCapture::callback, reinterpret_cast<u_char *>(this)) == PCAP_ERROR) {
		error = pcap_geterr(handle.get());
	}
	if (!offline) {
		update_dropped();
	}
	running = false;
}
```

`pcap_loop` blocks the thread until `num_packets` are captured (0 = unlimited), the end of the file is reached, or `pcap_breakloop()` is called. `this` is passed as the `user` pointer — the static `callback` function casts it back to `PcapCapture*` to call `got_packet()`.

`PCAP_ERROR` means that something else ended it: the interface disappeared, or the file is cut off in the middle of a packet. The text goes to `get_error()`.

`update_dropped()` asks libpcap how many packets the kernel had no room for. A pcap handle may only be used by one thread at a time, so this happens here at the end and in `got_packet()` once a second, both on the capture thread, and not in the UI thread that displays the number.

### `stop()`

```cpp
PcapCapture::~PcapCapture() { stop(); }
void PcapCapture::stop() {
	running = false;
	if (thread.joinable()) {
		pcap_breakloop(handle.get());
		thread.join();
	}
}
```

From `running = false` on, `callback()` ignores the packets it gets, including the rest of the batch that libpcap is working through. `pcap_breakloop()` ends the loop and `join()` waits until it is over. A second call finds no thread to join and does nothing, so `main.cpp` and the destructor can both call it.

### `got_packet()` and `record()`

```cpp
const std::span<const uint8_t> frame(packet, header->caplen);
if (frame.size() <= offset) {
	stats->add_skipped();
	return;
}

uint16_t ether_type = get_ether_type(packet);
std::size_t link_len = offset;
while (is_vlan_tag(ether_type) && frame.size() > link_len + VLAN_TAG_LEN) {
	ether_type = read_u16(packet + link_len + 2);
	link_len += VLAN_TAG_LEN;
}

const std::span<const uint8_t> captured = frame.subspan(link_len);
const std::size_t wire_len = std::max(header->len, header->caplen) - link_len;
if (ether_type == ETHERTYPE_IP) {
	record(IPv4(captured, wire_len), v4, header->len);
} else if (ether_type == ETHERTYPE_IPV6) {
	record(IPv6(captured, wire_len), v6, header->len);
} else {
	stats->add_skipped();
}
```

The pcap header has two lengths. `caplen` is the number of bytes that were captured, the only ones that may be read. `len` is the size of the frame on the wire, which is what the statistics count. The size check comes before `get_ether_type()` because that already reads the link-layer header.

`link_len` starts with the link-layer header (14, 16, 20, or 0 bytes depending on DLT type) and grows by 4 bytes with every VLAN tag. The loop only takes a step if at least one captured byte is left behind the tag. Without that check a frame that ends inside a tag would send the parser past its end.

The constructor gets everything behind `link_len`, together with the number of bytes that were on the wire from there on. `std::max()` is there for broken pcap files, which can claim that more was captured than there was.

```cpp
void PcapCapture::record(const IP_class &ip, IPVersion version, uint32_t total_len) {
	if (!ip.is_valid()) {
		stats->add_skipped();
		return;
	}
	const Packet packetView(version, ip.get_protocol(), ip.get_source(), ip.get_dest(), ip.get_src_port(),
							ip.get_dest_port(), total_len, ip.get_payload_len(), ip.get_payload());
	stats->add_packet(packetView);
	stats->push(packetView);
}
```

`Packet` construction calls `get_application_protocol()` with the payload. Then both `add_packet()` (updates all maps) and `push()` (pushes to the recent-packets deque) are called — both take the stats mutex internally.

---

## IP Parsing — `src/packet/IP.cpp`

`read_header<Header>()` copies a header out of a span and returns nothing if the span is too short. `limit()` keeps at most a number of bytes from the front of a span, `skip()` drops them. Both accept a number that is larger than the span. [01-CONCEPTS.md](./01-CONCEPTS.md) explains why the code does not cast pointers instead.

### IPv4 Constructor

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
src = to_text(AF_INET, header->ip_src);
dst = to_text(AF_INET, header->ip_dst);
```

`ip_hl * 4`: the Internet Header Length field is 4 bits, measured in 32-bit words. Minimum value is 5 (= 20 bytes, no options). Cast to bytes by multiplying by 4.

`ntohs()` converts from network byte order (big-endian) to host byte order. All multi-byte fields in network protocols are big-endian.

The length field holds what the sender wrote into it. `std::min()` limits it to the bytes that were on the wire, so a small packet cannot claim a large payload.

A total length of 0 can appear in captures made on the machine that sends the packet. The kernel hands one large packet to the network card and lets the card split it, and libpcap sees it before that. The length on the wire takes the place of the missing one.

A header of fewer than 20 bytes contradicts itself, and so does one that is longer than the packet it belongs to. A router has to discard such a packet ([RFC 1812, section 5.2.2](https://www.rfc-editor.org/rfc/rfc1812#section-5.2.2)). The constructor returns while `valid` is still false, and the frame is counted as skipped.

`to_text()` calls `inet_ntop()`, which turns an address into text like `192.168.1.1` or `2001:db8::1`.

```cpp
parse_transport({
	.protocol = header->ip_p,
	.later_fragment = (ntohs(header->ip_off) & IP_OFFMASK) != 0,
	.length = total_len - header_len,
	.captured = skip(limit(data, total_len), header_len),
});
```

The subtraction is safe because of the check above. Both numbers are unsigned, and a header longer than the packet would make the result enormous.

### `parse_transport()`

```cpp
void IP_class::parse_transport(const Segment &segment) {
	protocol = to_transport_protocol(segment.protocol);

	if (segment.later_fragment) {
		payload_len = static_cast<uint32_t>(segment.length);
		return;
	}

	switch (protocol) {
	case TransportProtocol::TCP:
		handle_tcp(segment);
		break;
	case TransportProtocol::UDP:
		handle_udp(segment);
		break;
	case TransportProtocol::ICMP:
		set_payload(segment, sizeof(icmphdr));
		break;
	case TransportProtocol::ICMP6:
		set_payload(segment, sizeof(icmp6_hdr));
		break;
	default:
		break;
	}
}
```

`segment.protocol` is the Protocol field (byte 9 of the IPv4 header) or the last Next Header field of IPv6. IANA assigns the numbers for both: 6 = TCP, 17 = UDP, 1 = ICMP, 58 = ICMPv6.

### TCP Handler

```cpp
void IP_class::handle_tcp(const Segment &segment) {
	const auto header = read_header<tcphdr>(segment.captured);
	if (!header) {
		return;
	}
	src_port = ntohs(header->source);
	dest_port = ntohs(header->dest);
	set_payload(segment, std::max(static_cast<std::size_t>(header->doff) * 4U, sizeof(tcphdr)));
}
```

`doff` is the TCP Data Offset: number of 32-bit words in the TCP header. `doff * 4` gives bytes. Payload starts after the TCP header, which has at least 20 bytes whatever `doff` says.

`handle_udp()` works the same way with a header of 8 bytes. UDP has a length field of its own, and the smaller of the two lengths counts:

```cpp
segment.length = std::min<std::size_t>(segment.length, ntohs(header->len));
set_payload(segment, sizeof(udphdr));
```

Neither of them is right in every case. In the first fragment of a large datagram the UDP length describes the whole datagram, so the shorter IP length is the true one. A UDP length below 8 does not even cover the UDP header, and `set_payload()` then finds no payload at all.

### IPv6 Extension Header Walking

```cpp
while (is_ipv6_extension(segment.protocol) && !segment.later_fragment) {
	const auto extension = read_header<ip6_ext>(segment.captured);
	if (!extension) {
		return;
	}
	std::size_t extension_len = (static_cast<std::size_t>(extension->ip6e_len) + 1U) * IPV6_EXTENSION_UNIT;
	if (segment.protocol == IPPROTO_FRAGMENT) {
		const auto fragment = read_header<ip6_frag>(segment.captured);
		if (!fragment) {
			return;
		}
		extension_len = sizeof(ip6_frag);
		segment.later_fragment = (fragment->ip6f_offlg & IP6F_OFF_MASK) != 0;
	}
	if (extension_len > segment.length) {
		return;
	}
	segment.protocol = extension->ip6e_nxt;
	segment.length -= extension_len;
	segment.captured = skip(segment.captured, extension_len);
}
parse_transport(segment);
```

Before the loop, `segment` holds everything behind the 40-byte fixed header. Each round takes one extension header off its front.

`(ip6e_len + 1) * 8` — RFC 8200 formula. `ip6e_len` is the length in 8-byte units not counting the first 8 bytes. So total bytes = `(len + 1) * 8`. A Fragment header has no length field. It is always 8 bytes long, and the byte at that position is reserved.

---

## Application Protocol Detection — `src/packet/packet.cpp`

### Two-Phase Identification

```cpp
ApplicationProtocol Packet::get_application_protocol(std::span<const uint8_t> payload) const {
	if (payload.size() >= 4) {
		if (transport_protocol == TransportProtocol::TCP) {
			if (memcmp(payload.data(), "GET ", 4) == 0 || memcmp(payload.data(), "POST", 4) == 0 || ...) {
				return ApplicationProtocol::HTTP;
			}
		}

		if ((src_port == 53 || dst_port == 53) && payload_len >= 12) {
			return ApplicationProtocol::DNS;
		}

		if (transport_protocol == TransportProtocol::TCP) {
			if (payload[0] == 0x16 && payload[1] == 0x03) {
				return ApplicationProtocol::HTTPS;
			}
		}
	}

	const uint16_t port = (src_port < dst_port) ? src_port : dst_port;
	// switch on port ...
}
```

Phase 1 — payload inspection. `memcmp(payload.data(), "GET ", 4)` compares the first 4 payload bytes against the literal string. HTTP/1.x requests always start with a verb. TLS records start with `0x16 0x03` (Content-Type=Handshake, Version=3.x). The condition is `payload.size()` and not `payload_len`, because it has to say how many bytes are in memory and not how many were sent.

Phase 2 — port fallback, when the payload is too short or not recognized. `port = min(src_port, dst_port)` — for client→server connections, the server port is typically the well-known one and will be numerically smaller.

---

## Statistics Engine — `src/stats/protocolStats.cpp`

### `add_packet()`

```cpp
void Stats::add_packet(const Packet &packet) {
    std::lock_guard<std::mutex> lock(mtx);

    ++snapshot.total_p;
    snapshot.total_b += packet.total_len;
    if (!arrivals.empty()) {
        arrivals.back().bytes = packet.total_len;
    }

    auto &t = transport_map[packet.transport_protocol];
    t.packets++;
    t.bytes += packet.total_len;

    auto &a = application_map[packet.application_protocol];
    a.packets++;
    a.bytes += packet.payload_len;

    ip_map[packet.src].packets_sent++;
    ip_map[packet.src].bytes_sent += packet.total_len;
    ip_map[packet.dst].packets_received++;
    ip_map[packet.dst].bytes_received += packet.total_len;

    auto key = std::make_pair(packet.src, packet.dst);
    pairs[key].packets++;
    pairs[key].bytes += packet.total_len;
}
```

`unordered_map::operator[]` default-constructs the value if the key doesn't exist. `protocolStats` has all members zero-initialized by default, so the first packet for any protocol inserts a zero-struct and then increments. Same pattern for `IPStats` and the `pairs` map.

Note: `total_p` and `total_b` are updated directly in `snapshot` (not in a separate struct) so they're immediately visible in `get_snapshot()` without an extra `update_*` call.

`arrivals` is only filled for pcap files, see `sample_arrivals()` below.

### `update_transport_stats()`

```cpp
std::vector<std::pair<TransportProtocol, protocolStats>> tps(transport_map.begin(), transport_map.end());
std::sort(tps.begin(), tps.end(), [](const auto &a, const auto &b) { return a.second.packets > b.second.packets; });
```

Can't sort `unordered_map` in place — copy to a vector first, then sort. The lambda compares by packet count descending. Each row is then formatted with `std::format("{:.2f}", ...)` for MB and percentage values. The column header is "Bytes (MB)": 600,000 bytes appear as `0.57`, which nobody could read without the unit.

`update_application_stats()` builds its table in the same way, but its column is called "Payload (MB)". An application is counted by what it sent, without the headers around it. The percentages compare that with all bytes on the wire, so they do not add up to 100.

### `update_ip_stats()`

```cpp
const auto comes_first = [this](const auto &a, const auto &b) {
	const auto &low = sort_order == SortOrder::Ascending ? a : b;
	const auto &high = sort_order == SortOrder::Ascending ? b : a;
	if (sort_field == SortField::Address) {
		return address_key(low.first) < address_key(high.first);
	}
	const bool by_packets = sort_field == SortField::Packets;
	const uint64_t low_traffic = by_packets ? low.second.packets() : low.second.bytes();
	const uint64_t high_traffic = by_packets ? high.second.packets() : high.second.bytes();
	return low_traffic == high_traffic ? address_key(a.first) < address_key(b.first) : low_traffic < high_traffic;
};
```

`--sort` and `--order` allow six combinations. Comparing `b` with `a` instead of `a` with `b` turns ascending into descending, so one comparison per field is enough. Hosts with equal traffic are ordered by address, which keeps them in their rows from one refresh to the next.

`address_key()` turns an address into its bytes. Compared as text, `10.0.0.10` would come before `10.0.0.9`.

The hosts are sorted with `std::partial_sort()`, which stops once the rows of the table are in place. The table shows ten hosts, and a capture on a busy network can know thousands.

### `update_bandwidth()`

```cpp
const auto now = steady_clock::now();
const double elapsed = duration<double>(now - last_tick).count();
if (elapsed < SAMPLE_INTERVAL) {
	return;
}
const auto new_bytes = static_cast<double>(snapshot.total_b - last_b);
last_b = snapshot.total_b;
last_tick = now;
record_bandwidth({
	.timestamp = duration<double>(system_clock::now().time_since_epoch()).count(),
	.bytes_per_sec = new_bytes / elapsed,
});
```

The UI thread calls this on every refresh, but it only samples once per second (`SAMPLE_INTERVAL`). `last_b` is the total at the last sample, so `new_bytes` is what has arrived since. Divided by elapsed seconds = bytes/sec.

Two clocks do two different jobs. `steady_clock` never jumps, so it measures how much time went by. `system_clock` knows the date, so it labels the sample in the export.

### `finish_bandwidth()`

```cpp
const auto rest = static_cast<double>(snapshot.total_b - last_b);
if (rest == 0.0) {
	return;
}
const double elapsed = duration<double>(steady_clock::now() - last_tick).count();
last_b = snapshot.total_b;
record_last_second({
	.timestamp = duration<double>(system_clock::now().time_since_epoch()).count(),
	.bytes_per_sec = rest / std::max(elapsed, SAMPLE_INTERVAL),
});
```

`update_bandwidth()` waits for a full second, and a capture almost never ends on one. Whatever came after the last sample would be in the total and nowhere in the history. A capture that `q` ends after 0.8 seconds would have no history at all.

`run()` calls this after the capture has stopped. The update thread has already done it if the time limit was reached. The second call finds that `last_b` has caught up with the total, and nothing is counted twice.

### `sample_arrivals()`

The counterpart for pcap files. `got_packet()` hands the timestamp of every frame to `add_arrival()`, and `add_packet()` fills in the bytes. `start_offline()` calls `sample_arrivals()` after the last one:

```cpp
std::vector<Arrival> sorted = std::exchange(arrivals, {});
std::ranges::sort(sorted, {}, &Arrival::time);

double interval_end = sorted.front().time + SAMPLE_INTERVAL;
double interval_bytes = 0.0;
for (const Arrival &arrival : sorted) {
	if (arrival.time >= interval_end) {
		record_bandwidth({.timestamp = interval_end, .bytes_per_sec = interval_bytes / SAMPLE_INTERVAL});
		interval_bytes = 0.0;

		const double silence = std::floor((arrival.time - interval_end) / SAMPLE_INTERVAL) * SAMPLE_INTERVAL;
		if (silence > 0.0) {
			interval_end += silence;
			record_bandwidth({.timestamp = interval_end, .bytes_per_sec = 0.0});
		}
		interval_end += SAMPLE_INTERVAL;
	}
	interval_bytes += arrival.bytes;
}
record_last_second({.timestamp = interval_end, .bytes_per_sec = interval_bytes / SAMPLE_INTERVAL});
```

As long as arrivals belong to the current second, their bytes are added up. The first one behind it closes the second and samples them. This only works in the order of time, which a file does not guarantee, and that is why nothing can be sampled before the file has been read.

If more whole seconds went by, they were silent. They become one sample and not one each, because the timestamps come from the file: two packets that claim to be ten years apart would otherwise add 300 million samples. The last second has no arrival behind it, so it is sampled after the loop.

### `record_last_second()`

```cpp
record_bandwidth(measured);

auto &history = snapshot.bandwidth_history;
if (history.size() > 1) {
	const BandwidthPoint &last_whole_second = history[history.size() - 2];
	snapshot.bandwidth = last_whole_second.bytes_per_sec;
	history.back().smoothed = std::max(history.back().smoothed, last_whole_second.smoothed);
}
```

A file ends somewhere inside its last second, and a live capture does too. The bytes are divided by a whole second all the same, because dividing by the milliseconds that it really lasted would report an absurd peak. The result can be too low, though: 10 packets per second look like 2 if the end comes after 0.2 seconds. So the number above the graph is the one of the second before, and the graph does not go down at its end. It does go up if there was more traffic than before, and the maximum counts that too.

### `record_bandwidth()`

```cpp
snapshot.bandwidth = measured.bytes_per_sec;
snapshot.max_bandwidth = std::max(snapshot.max_bandwidth, snapshot.bandwidth);

const double alpha = 0.2;
auto &history = snapshot.bandwidth_history;
const double past = history.empty() ? measured.bytes_per_sec : history.back().smoothed;
measured.smoothed = alpha * measured.bytes_per_sec + (1.0 - alpha) * past;
history.push_back(measured);
```

The current value and the maximum are measured values, so `max_bandwidth` is the actual peak. The EMA with alpha=0.2 smooths out spikes for the graph. The history keeps the measured value next to the smoothed one, and the exports write the measured one: a file is for calculating, and nobody can get the real numbers back out of an average.

---

## Filter Builder — `src/cli/filter.cpp`

### `parse()`

```cpp
filter parse(const std::string &str) {
	const auto pos = str.find(':');
	const std::string key = str.substr(0, pos);
	if (pos == std::string::npos || !is_word(key)) {
		return {.type = BPF, .val = str};
	}

	const auto *const known = look_up(KEYS, key);
	if (known == KEYS.end()) {
		throw std::invalid_argument("Unknown filter key '" + key + "' in '" + str +
									"', use proto, port, ip, src, dst, or a BPF expression");
	}
	const std::string value = str.substr(pos + 1);
	if (value.find_first_not_of(' ') == std::string::npos) {
		throw std::invalid_argument("Nothing follows the colon in filter '" + str + "'");
	}
	return {.type = known->second, .val = value};
}
```

The first question is whether the text is a key with a value or a BPF expression. The colon alone does not answer it, because BPF has colons too: `host 2001:db8::1` or `ether host 02:00:00:00:00:01`. What stands in front of the first colon does. A key is a single word of lowercase letters, and `host 2001` is not. Without a colon, `find()` returns `string::npos` and there is no key at all.

`KEYS` is a table of names and types. `proto` and `protocol` are two rows with the same type, and a new key is one more row.

An unknown key is an error, and so is a key without a value. Neither `-f prot:tcp` nor `-f proto:` may start a capture of everything, with a filter in the header that has no effect. The second one happens in scripts, when the variable in `-f "proto:$NAME"` is empty.

### `get_bpf_filter()`

```cpp
std::map<filter_type, std::vector<std::string>> alternatives;
std::vector<std::string> conditions;
for (const filter &x : f) {
	if (x.type == BPF) {
		conditions.push_back(x.val);
	} else {
		alternatives[x.type].push_back(to_bpf(x));
	}
}
for (const auto &[_, parts] : alternatives) {
	conditions.push_back(join(parts, "or"));
}
return join(conditions, "and");
```

`to_bpf()` translates a single filter, `proto:dns` to `port 53` and `src:10.0.0.1` to `src host 10.0.0.1`. The combination follows standard network filter semantics: several values for the same key mean "match any of these" (OR), and everything else has to match at the same time (AND).

`join()` puts each part in parentheses, because BPF evaluates `and` and `or` from left to right. The BPF expressions come first. `vlan` makes the rest of the filter look behind the VLAN tag, so it has to stand in front of the rest.

Example: `-f proto:http -f proto:https -f dst:10.0.0.1` → `((port 80) or (port 443)) and (dst host 10.0.0.1)`

`-f proto:http -f port:8080` becomes `(port 80) and (port 8080)` and matches next to nothing, because these are two different keys. `-f port:80 -f port:8080` selects both ports.

---

## TUI Rendering — `src/TUI/view.cpp`

### Layout Composition in `render()`

```cpp
const Elements panels{
	render_table("Transport protocols", data.transport_rows),
	render_table("Application protocols", data.app_rows),
	render_table("Top communication pairs", data.pairs_rows),
	render_table("Top IP addresses", data.rows),
	render_bandwidth(data),
	render_table("Packets", data.packets_rows),
};

int widest_panel = 0;
for (const Element &panel : panels) {
	panel->ComputeRequirement();
	widest_panel = std::max(widest_panel, panel->requirement().min_x);
}
const Element body =
	std::make_shared<Viewport>(hflow(panels) | vscroll_indicator, widest_panel + SCROLL_INDICATOR_WIDTH, &position);

return vbox({
	render_header(data, source, filter),
	separator(),
	body | flex,
	separator(),
	render_footer(state),
});
```

FTXUI uses a declarative layout model. `vbox` places elements below each other, and `hflow` next to each other until the row is full, then in the next one. `| flex` makes an element expand to fill available space, so the body gets everything that header and footer leave. `separator()` draws a line between elements.

An element says how much space it needs, and FTXUI gives it a box. If the box is smaller than that, the end is cut off, and in a table of numbers that is worse than a gap: `100.00` turns into `10`. So the panels always get as much width as the widest one needs, even if the terminal has less. The rest is reached by scrolling.

### Scrolling in `Viewport`

```cpp
void SetBox(Box box) override {
	Node::SetBox(box);
	const int width = box.x_max - box.x_min + 1;
	const int height = box.y_max - box.y_min + 1;
	const int content_height = children_[0]->requirement().min_y;

	visible.line = std::clamp(position->line, 0, std::max(0, content_height - height));
	visible.column = std::clamp(position->column, 0, std::max(0, content_width - width));
	visible.page_height = height;

	box.x_min -= visible.column;
	box.x_max = box.x_min + std::max(width, content_width) - 1;
	box.y_min -= visible.line;
	box.y_max = box.y_min + std::max(height, content_height) - 1;
	children_[0]->SetBox(box);
}

void Render(Screen &screen) override {
	*position = visible;
	const AutoReset<Box> stencil(&screen.stencil, Box::Intersection(box_, screen.stencil));
	Node::Render(screen);
}
```

Every FTXUI element is a `Node` that goes through three steps: it says how much space it needs, it receives its box, and it draws itself. Scrolling is a change to the second step. The panels receive a box that is as large as they need, moved up and to the left by the scroll position. When they draw themselves, the stencil leaves out everything outside of the real box.

`ScrollPosition::move()` only adds and subtracts, and it can end up before the first or behind the last line. `std::clamp()` brings the position back whenever the element is drawn. That covers a key at the end of the content as well as new data and a terminal that was resized.

The corrected position is stored in `Render()` and not in `SetBox()`, because `hflow` needs several rounds to find its layout. In the first one it assumes that all panels fit into a single row, and the content seems much shorter than it is. Storing the position at that moment would send the user back to the top with every refresh.

### Bandwidth Graph in `render_bandwidth()`

```cpp
GraphFunction fn = [data](int width, int height) {
    std::vector<int> output(width, 0);
    if (data.bandwidth_history.size() < 2) return output;
    size_t n = data.bandwidth_history.size();
    size_t start = n > 50 ? n - 50 : 0;  // last 50 samples

    double max_bw = 1.0;
    for (size_t i = start; i < n; ++i)
        max_bw = std::max(max_bw, data.bandwidth_history[i].smoothed);

    for (int x = 0; x < width; ++x) {
        double t = (double)x / (width - 1);
        double idx_f = start + t * (n - start - 1);
        size_t i0 = (size_t)idx_f;
        size_t i1 = std::min(i0 + 1, n - 1);
        double frac = idx_f - i0;
        double bw = data.bandwidth_history[i0].smoothed * (1.0 - frac)
                  + data.bandwidth_history[i1].smoothed * frac;
        output[x] = static_cast<int>(bw / max_bw * (height - 1));
    }
    return output;
};
```

The `GraphFunction` maps `width` screen columns to `height`-bounded integer heights. For each pixel column `x`, it computes a fractional index into the sample array (mapping the screen width to the sample range), interpolates linearly between adjacent samples, then normalizes to the graph height. `max_bw = 1.0` as the floor prevents division by zero when no traffic has been seen yet.

### Table Rendering in `render_table()`

```cpp
Table table(rows);
table.SelectAll().Border(LIGHT);

table.SelectRow(0).Decorate(bold);
table.SelectRow(0).SeparatorVertical(LIGHT);
table.SelectRow(0).Border(DOUBLE);

return vbox({text("=== " + title + " ===") | bold, table.Render()}) | border;
```

`rows` is a `vector<vector<string>>` where row 0 is the header. `SelectAll().Border(LIGHT)` draws light borders around all cells. `SelectRow(0).Border(DOUBLE)` overrides the header row with a double border to visually distinguish it. `SelectRow(0).Decorate(bold)` makes header text bold.
