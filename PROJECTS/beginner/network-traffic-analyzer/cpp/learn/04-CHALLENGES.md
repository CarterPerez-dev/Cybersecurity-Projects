# Challenges and Extensions

These are concrete things you can build on top of the existing codebase. Each one has a clear starting point in the code and a reason why it's worth doing.

## Beginner

### 1. Add ICMP Type Breakdown

Right now ICMP packets count as a single protocol entry. ICMP carries many message types: echo request/reply (ping), port unreachable, time exceeded (traceroute hops), etc.

**What to do:** In `IP_class::parse_transport()` (`src/packet/IP.cpp`), add a case for `TransportProtocol::ICMP` that copies an `icmphdr` out of `segment.captured` with `read_header()` and keeps its `type` and `code`. Extend `ApplicationProtocol` in `packet.hpp` to include `ICMP_ECHO`, `ICMP_UNREACHABLE`, etc., or add a separate `icmp_type` field to `Packet`.

**Why it matters:** ICMP is frequently used for recon (ping sweeps) and for covert channels (ICMP tunneling tools like `icmptunnel` encode data in the payload). Being able to distinguish echo requests from unreachable messages tells you whether you're being scanned or whether routes are broken.

### 2. Color-Code Protocols in the TUI

Add color to the transport and application protocol tables — TCP in blue, UDP in green, ICMP in yellow, unknown in red.

**What to do:** In `render_table()` (`view.cpp`), look at the first cell of every row after the header and color it with `table.SelectCell(0, row).Decorate(color(Color::Blue))`. FTXUI's `Table::SelectCell()` takes the column first and then the row. All tables go through this function, and rows that do not start with a protocol name stay as they are.

**Why it matters:** Security operators scan dashboards under time pressure. Color coding lets the eye jump to anomalies (unexpected UDP traffic, unknown protocols) without reading every row.

### 3. Add a Packet Rate Counter

Display packets/sec alongside the bandwidth graph. The bandwidth graph shows bytes/sec, but packet rate is separately useful — a flood of tiny packets at low bandwidth is a different pattern than a few large transfers.

**What to do:** Add `uint64_t last_p = 0` to `Stats` (alongside `last_b`). In `update_bandwidth()` (`protocolStats.cpp`), compute the new packets per second from `snapshot.total_p - last_p` alongside the existing byte calculation. `finish_bandwidth()` needs the same for the packets after the last full second. For pcap files, count the arrivals of every second in `sample_arrivals()`. Frames that were skipped are arrivals of 0 bytes, so decide whether they count. Add the rate to `StatsSnapshot` and display it in `render_header()` or `render_stats()`.

---

## Intermediate

### 4. TCP Stream Reassembly

Right now each TCP packet is analyzed independently. Application-level protocols that span multiple packets (HTTP responses, FTP transfers) aren't reconstructed. Reassembly combines TCP segments in sequence number order into a stream.

**What to do:** Add a `StreamTable` class that maps `(src_ip, dst_ip, src_port, dst_port)` to an ordered buffer of segments (keyed by sequence number). Let `IP_class::handle_tcp()` keep the sequence number, `ntohl(header->seq)`. In `PcapCapture::record()` (`pcapCapture.cpp`), after constructing a TCP `Packet`, insert the segment into the stream table with a copy of `ip.get_payload()`, whose bytes are only valid until the function returns. When segments arrive in order, append to the stream buffer. When a gap fills, run application-layer identification on the complete buffer.

**Why it matters:** HTTP detection by verb matching (`memcmp(payload.data(), "GET ", 4)` in `get_application_protocol()`) only works if the HTTP request fits in the first packet. For large PUT/POST bodies or slow connections, the verb might be in an earlier segment that's already been processed. Reassembly is how Snort, Suricata, and commercial DPI engines handle this.

### 5. DNS Query Logging

Extract DNS query names from UDP packets on port 53 and log them with timestamps.

**What to do:** In the `Packet` constructor (`packet.hpp`), when `get_application_protocol()` returned DNS, parse the DNS question section from `payload`. DNS is binary: bytes 0–11 are the header (ID, flags, counts), bytes 12+ are the question section as a length-prefixed label sequence (e.g., `\x03www\x07example\x03com\x00`). Walk the labels to extract the FQDN, and compare every label length with the bytes that `payload` still has before you read the label. Add a `dns_query` string field to `Packet` and display it in the packets table.

**Why it matters:** DNS is the phone book attackers always use. C2 beacons check in via DNS. Data exfiltration encodes data in DNS queries (DNS tunneling). A simple query log catches malware like `dnscat2` which uses DNS TXT records for a command shell — the queries show absurdly long subdomain names.

### 6. Alert Rules Engine

Add a rule evaluation engine that fires alerts when traffic matches configurable conditions: "alert if any single IP sends > 1000 packets in 10 seconds" (port scan), "alert if DNS queries/sec > 100" (tunneling), "alert if a new IP appears that wasn't in baseline" (lateral movement).

**What to do:** Create an `AlertRule` struct with a condition function and threshold. Create an `AlertEngine` that the UI update thread calls after `update_ip_stats()`. Rules inspect the `Stats` snapshot for threshold violations. Store triggered alerts in a `deque<Alert>` and add a panel to `view.cpp` to display them.

**Why it matters:** This is the core of what a SIEM does. SIEMs (Splunk, Elastic SIEM, IBM QRadar) correlate events from multiple sources, but the underlying idea — evaluate rule conditions against observed metrics, fire alert when exceeded — is what you're building here.

---

## Advanced

### 7. Packet Payload Hex Dump

Add a detail view that shows the raw hex bytes and ASCII representation of a selected packet's payload — like Wireshark's bottom pane.

**What to do:** `Packet` does not keep the payload, because its bytes are only valid while the constructor runs (`packet.hpp`). To support hex dump, copy them into a `vector<uint8_t>` there. Add a selected-packet index next to the `ScrollPosition` in `run()`, a way to navigate it, and a `render_hex_dump()` method that formats bytes as `XX XX XX ... | .text..` rows. The arrow keys already scroll, so the `CatchEvent` lambda in `main.cpp` needs other keys for the selection, `j` and `k` for example.

FTXUI doesn't have a built-in hex dump widget. You'd build it with a series of `hbox({text(hex_col) | size(WIDTH, EQUAL, 50), text(ascii_col)})` elements.

**Why it matters:** Payload inspection is how you verify that an alert is real. "DNS traffic" is easy to detect. Knowing whether that DNS traffic contains normal queries or base64-encoded exfiltration requires looking at the bytes.

### 8. Anomaly Baseline and Deviation Detection

Record a traffic baseline over a configurable window (e.g., first 60 seconds), then flag deviations. A new protocol appearing, a normally-quiet IP becoming a top talker, or TCP traffic on a UDP-only port all warrant investigation.

**What to do:** Add a `Baseline` class that snapshots `transport_map` and `ip_map` after the baseline window. Add a `compare(current_snapshot, baseline)` function that computes Z-scores or percentage deltas for each metric. Store deviations in a `vector<Deviation>` and render them in a new TUI panel.

**Why it matters:** The 2020 SolarWinds attack persisted undetected for 9 months partly because the malicious traffic mimicked normal Orion product telemetry — it looked like expected traffic to anyone checking manually. What it could not hide is its destination, a domain that these servers had never contacted before the update, and a comparison with a baseline shows exactly that.

### 9. PCAP Export During Live Capture

Let the user write a `.pcap` file of captured traffic in real time, not just export stats at the end. This enables offline analysis in Wireshark after the fact.

**What to do:** Use `pcap_dump_open()` to create a dump file handle, and `pcap_dump()` inside `got_packet()` (`pcapCapture.cpp`) to write each raw packet with its `pcap_pkthdr`. Add a `--write` flag to `argsParser` (`argsParse.cpp`). The dump handle is another C resource that benefits from RAII wrapping.

**Why it matters:** Live capture tools in incident response always write pcap files. You want to capture first, analyze later — especially if the attack is still in progress. Tools like `tcpdump -w` and `dumpcap` do exactly this.

### 10. Protocol-Aware Port Scanning Detection

Detect SYN-only streams (where TCP connections are initiated but never completed) and flag them as potential port scans.

**What to do:** In the TCP stream table (from challenge 4), track TCP flags on each packet. A SYN-ACK that is never followed by the ACK that completes the handshake points to a half-open scan. A SYN that gets no reply at all usually hit a filtered port or an address where no host is up. Count the number of distinct destination ports from a single source IP within a time window — more than N unique ports in M seconds = probable scan. This is the algorithm `snort` and modern firewalls use. `portsentry` is simpler: by default it reacts to the first connection to a port it watches.

The Mirai botnet of 2016 found its victims with exactly such scans. Every infected device sent SYN packets to random IPv4 addresses on the Telnet ports 23 and 2323, and at its peak the botnet had 600,000 devices. Most of them scanned with an estimated 250 bytes per second or less, so an infected camera on your own network does not stand out by its traffic volume. It stands out by the number of hosts it tries to reach.
