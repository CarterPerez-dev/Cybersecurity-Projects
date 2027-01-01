# System Architecture

## High-Level Overview

```
┌─────────────────────────────────────────────────────────────┐
│                     main.cpp                                │
│  • arg parsing        • thread coordination                 │
│  • offline vs live    • CSV/JSON export on exit             │
└───────────┬─────────────────────────────┬───────────────────┘
            │                             │
     ┌──────▼──────┐             ┌────────▼────────┐
     │ PcapCapture │             │   FTXUI screen  │
     │ (libpcap)   │             │   (main thread) │
     └──────┬──────┘             └────────▲────────┘
            │ got_packet()                │ PostEvent()
            │                    ┌────────┴────────┐
     ┌──────▼──────┐             │ application_    │
     │  IPv4/IPv6  │             │ thread          │
     │  (parser)   │             │ (UI update loop)│
     └──────┬──────┘             └────────▲────────┘
            │ Packet                      │ get_snapshot()
     ┌──────▼──────────────────────────┐  │
     │           Stats                 │──┘
     │  add_packet()  push()           │
     │  transport_map  application_map │
     │  ip_map  pairs  packets deque   │
     │  bandwidth_history              │
     │  StatsSnapshot (under mutex)    │
     └─────────────────────────────────┘
```

## Threading Model

There are three concurrent execution contexts:

**Capture thread** — spawned by `PcapCapture::start()`. Runs `pcap_loop()` which calls `callback()` → `got_packet()` for each packet. Calls `Stats::add_packet()` and `Stats::push()`. Never touches the UI.

**UI update thread** (`application_thread` in `run()` in `main.cpp`) — runs a loop that:
1. Computes the elapsed time
2. Checks stop conditions (time limit, capture finished) and stops the capture if one is met
3. Calls all `Stats::update_*()` methods to rebuild snapshot tables
4. Calls `View::render(stats.get_snapshot(), ...)` to build a new FTXUI element tree
5. Stores the element in `current_render` under `render_mtx`
6. Posts a `Custom` event to the FTXUI screen to trigger a repaint
7. Sleeps until 200 ms (`REFRESH_INTERVAL`) after the start of the round, or until the time limit if that comes first

Step 2 stops the capture before step 3 reads the statistics. Otherwise packets that arrive between the time limit and the `q` key would still be counted and end up in the export.

**FTXUI event loop** — runs on the main thread via `screen.Loop(component)`. The `Renderer` lambda reads `current_render` under `render_mtx` and returns it. The `CatchEvent` lambda handles `q` and `Escape` to set `ui_running = false` and call `screen.Exit()`, and hands every other event to `ScrollPosition::move()`, which reacts to the arrow and page keys. FTXUI draws the element again after each event, so scrolling does not have to wait for the update thread.

Ctrl+C and SIGTERM close the screen as well, through signal handlers that FTXUI installs while the screen is open. After that it puts back what was there before, and `run()` still has to wait for the update thread, stop the capture, and write the exports. So `run()` tells the system to ignore both signals right before the screen opens. Without that, somebody who presses Ctrl+C twice would lose the exports.

### Synchronization Points

| Shared resource | Protector | Access pattern |
|---|---|---|
| `Stats` internal maps | `Stats::mtx` | Capture thread writes; UI thread reads via update_* methods |
| `StatsSnapshot` inside Stats | `Stats::mtx` | Both threads; snapshot is updated in place under lock |
| `current_render` | `render_mtx` | UI thread writes; FTXUI renderer reads |
| `capture_finished`, `ui_running` | `std::atomic<bool>` | Multiple threads read/write |
| `PcapCapture::running` | `std::atomic<bool>` | Capture thread clears it at the end; UI thread reads |
| `PcapCapture::error` | `stop()`, which joins the capture thread | Capture thread writes; others read after `stop()` |
| `ScrollPosition` | None, only the main thread uses it | Key events change it; drawing reads and corrects it |

## Components

### PcapCapture (`include/capture/pcapCapture.hpp`, `src/capture/pcapCapture.cpp`)

Wraps the entire libpcap lifecycle. Owns the pcap handle as a `unique_ptr<pcap_t, decltype(&pcap_close)>` so it's released on destruction regardless of how the object exits.

Key responsibilities:
- `initialize()` — discover all network interfaces via `pcap_findalldevs()`
- `default_interface()` — the first of them, used without `-i`
- `datalink_type()` — detect the link-layer header type and set the byte offset + EtherType extractor
- `apply_filter()` — compile and install the BPF filter, for a device as well as for a file
- `start()` — open device in promiscuous mode, set link type and filter, spawn capture thread
- `start_offline()` — open pcap file, set link type and filter, process synchronously (no extra thread)
- `got_packet()` — parse each raw frame: extract EtherType, step over VLAN tags, construct `IPv4` or `IPv6`, pass it to `record()`
- `record()` — build `Packet`, forward to `Stats`, or count the frame as skipped if its IP header is unreadable
- `update_dropped()` — pass on how many packets the kernel had no room for, once a second and at the end of a live capture
- `stop()` — break the pcap loop and join the thread, also called by the destructor
- `get_error()` — why the capture ended early, empty if it did not

The C-style `pcap_loop` callback requires a static function. `callback()` uses the `user` pointer (which holds `this` cast to `u_char*`) to forward to the instance method `got_packet()`.

### IP_class / IPv4 / IPv6 (`include/packet/IP.hpp`, `src/packet/IP.cpp`)

IP header parser. `IPv4` and `IPv6` read their own header and hand what follows to `IP_class`, their common base, which parses the transport layer the same way for both.

Parsing is constructor-based: `IPv4(data, wire_len)` and `IPv6(data, wire_len)` accept the captured bytes from the IP header on (already past the link-layer header) and the number of bytes that were on the wire from there on. They complete all parsing in the constructor. After construction, the object exposes only pure accessors: `is_valid()`, `get_source()`, `get_dest()`, `get_src_port()`, `get_dest_port()`, `get_protocol()`, `get_payload_len()`, `get_payload()`.

Between the two layers travels a `Segment`: the transport protocol, the length according to the headers, the captured part of it, and whether it is a later fragment. IPv4 fills it from one header. IPv6 starts with the fixed header and then moves it past every extension header.

No constructor throws, no byte is read before the span was checked to contain it, and no length counts beyond `wire_len`, whatever the headers claim. A packet that contradicts itself ends the parsing early, with the values found up to that point.

There are no virtual functions. `got_packet()` knows from the EtherType which class it needs, so nothing has to be decided at run time through a base pointer.

### Packet (`include/packet/packet.hpp`, `src/packet/packet.cpp`)

A value type holding everything extracted from a single frame:
- `ip_version` — `v4` or `v6` (enum `IPVersion`)
- `transport_protocol` — TCP/UDP/ICMP/ICMP6/IGMP/UNKNOWN (enum class `TransportProtocol`)
- `application_protocol` — HTTP/HTTPS/DNS/SSH/etc (enum class `ApplicationProtocol`)
- `src`, `dst` — IP addresses as strings
- `src_port`, `dst_port` — port numbers
- `total_len` — full frame length from pcap header
- `payload_len` — transport payload length

The constructor also takes the captured payload, uses it to compute `application_protocol` via `get_application_protocol()`, and does not store it. The bytes belong to pcap and are only valid during the callback.

`get_application_protocol()` uses payload inspection first (HTTP verbs, TLS record header bytes), then falls back to port-based identification.

### Stats (`include/stats/protocolStats.hpp`, `src/stats/protocolStats.cpp`)

Thread-safe statistics engine. Internal state:
- `transport_map` — `unordered_map<TransportProtocol, protocolStats>`
- `application_map` — `unordered_map<ApplicationProtocol, protocolStats>`
- `ip_map` — `unordered_map<string, IPStats>` (per-IP bidirectional counters)
- `pairs` — `map<pair<string,string>, protocolStats>` (per src→dst pair)
- `packets` — `deque<Packet>` (the most recent packets, newest first, at most as many as `--limit` says)
- `snapshot` — `StatsSnapshot` (packet, byte, skipped and dropped totals, bandwidth, and pre-built display rows, updated by `update_*` methods)
- `snapshot.bandwidth_history` — `vector<BandwidthPoint>` (time-series, each point with the measured and the smoothed value)

Every packet and byte counter is a `uint64_t`. A 32-bit byte counter would start over after 4 GiB, which a full 1 Gbit/s link transfers in about 35 seconds.

`add_packet()` takes a lock and updates all raw maps in a single critical section. The `update_*()` methods take the lock, sort/format the data, and rebuild the corresponding `snapshot.*_rows` vectors. `get_snapshot()` returns a copy of the snapshot under the lock.

`update_ip_stats()` sorts the hosts the way `--sort` and `--order` ask for. Hosts with equal traffic are put in the order of their addresses. The hosts come out of a hash map in no particular order, and without this rule equal ones could change places from one refresh to the next.

Bandwidth is sampled in one of two ways, never both: `update_bandwidth()` by the clock during a live capture, `sample_arrivals()` by the packet timestamps of a file. Both end in `record_bandwidth()`. When a live capture is over, `finish_bandwidth()` adds a sample for the packets that came after the last full second. For a file, `add_arrival()` keeps the time and size of every frame until the end, because the frames may have to be sorted. That takes 16 bytes per frame.

`export_csv()` and `export_json()` throw if their file cannot be written. `run()` catches that, writes the other file and reports every failure at the end. `main.cpp` calls `check_export_path()` before the screen opens, so a wrong path is reported at the start and not after an hour of capturing. It opens the file for appending, which leaves the content alone, and removes it again if it was not there before. A named pipe is not checked: its reader would take the end of the check for the end of the data. The times in both exports are seconds since 1970. Seconds on `steady_clock` count from an arbitrary moment, often the last boot, and nobody could tell later when a sample was taken.

### View (`include/TUI/view.hpp`, `src/TUI/view.cpp`)

FTXUI layout composer. `render()` builds the full terminal layout from a `StatsSnapshot`, the source and filter as text, a `CaptureState` (elapsed time, whether the capture is over, why it ended early), and a `ScrollPosition`:

```
┌───────────────────────────────────────────────────────────┐
│ title, source, filter               │ traffic summary     │  ← header
├───────────────────────────────────────────────────────────┤
│ ┌───────────┐ ┌─────────────┐ ┌──────────────────────┐    │
│ │ transport │ │ application │ │ pairs                │    │  ← hflow of six panels
│ └───────────┘ └─────────────┘ │                      │    │    inside a Viewport
│                               └──────────────────────┘    │
│ ┌─────────┐ ┌─────────────────┐ ┌────────────────────┐    │
│ │ top IPs │ │ bandwidth graph │ │ packets            │    │
├───────────────────────────────────────────────────────────┤
│ timer or error, keys                                      │  ← footer
└───────────────────────────────────────────────────────────┘
```

`hflow` places the panels like words in a text: next to each other as long as there is room, the rest in the next row. The same code puts two of them side by side on a terminal with 80 columns and five on one with 230.

`Viewport` is a small FTXUI node in `view.cpp`. It gives the panels all the room they need, shows the part that starts at the `ScrollPosition`, and keeps the position inside the panels. FTXUI's own `frame` only scrolls to an element that has the focus, and a table has none.

`render_table()` draws all five tables with `ftxui::Table` and header row styling (`DOUBLE` border on row 0, `LIGHT` on rest).

`render_bandwidth()` defines a `GraphFunction` — a lambda that receives the graph widget's pixel dimensions and returns a `vector<int>` mapping each x-pixel to a y-height. It interpolates between the last 50 smoothed bandwidth samples and scales by the highest of them.

### Filter (`include/cli/filter.hpp`, `src/cli/filter.cpp`)

Two-function module:

`parse(str)` — splits a `key:value` string at the first `:` and looks the key up in a table (`proto`, `protocol`, `port`, `src`, `dst`, `dest`, `ip`). Text without a single word in front of a `:` is a BPF expression and stays as it is. Throws `std::invalid_argument` for an unknown key and for a key without a value: a filter that is ignored would let all traffic through while the header still shows it.

`get_bpf_filter(filters)` — translates each filter to BPF (e.g., `proto:dns` → `port 53`, `ip:v4` → `ip`), combines those with the same key with `or` and everything else with `and`, and puts every part in parentheses. BPF expressions come first, because `vlan` changes what the words after it look at. Returns the resulting BPF expression string.

### argsParser (`include/cli/argsParse.hpp`, `src/cli/argsParse.cpp`)

Thin wrapper around `Boost.Program_options`. Defines all CLI options in the constructor and stores parsed results in a public `po::variables_map vm`. Options:

| Flag | Default | Description |
|------|---------|-------------|
| `-i`, `--interface` | first one that `--interfaces` lists | Network interface |
| `-c`, `--count` | `0` (unlimited) | Packet count limit |
| `-t`, `--time` | `INT_MAX` | Duration of a live capture (seconds) |
| `-r`, `--offline` | — | Read from pcap file |
| `-f`, `--filter` | — | Filters as `key:value` or BPF expressions (composing, multiple) |
| `-s`, `--sort` | `bytes` | Sort the top IP addresses by `bytes`, `packets`, or `ip` |
| `-o`, `--order` | `desc` | `asc` or `desc` |
| `-n`, `--limit` | `43` | Number of packets in the packet list |
| `--csv` / `--json` | — | Export paths |

Values that make no sense are rejected while the options are parsed. `--count`, `--time`, and `--limit` have a notifier that refuses negative numbers. `--sort` and `--order` are read directly into the enums `SortField` and `SortOrder`, so no other part of the program can meet an unknown value. `--interface` and `--time` are refused next to `--offline`, because a file has no network interface and is read to its end. Without the message, somebody who asked for five seconds of a file would take the whole file for these five seconds.

A word without an option in front of it is an error too. Boost skips it by default, and `sudo ./network-traffic-analyzer traffic.pcap` would then start a live capture instead of reading the file.

## Data Flow

### Live Capture

```
User: just run -i eth0 -f proto:tcp
  ↓
main.cpp, run()
  argsParser parser(argc, argv)      parse args
  parse() + get_bpf_filter()         "proto:tcp" → "tcp" BPF string
  capture.set_capabilities(source, count, "tcp", limit, &stats)
  capture.start()
  ↓
PcapCapture::start()
  pcap_lookupnet → pcap_open_live    promiscuous, SNAP_LEN=1518
  datalink_type()                    set offset + get_ether_type lambda
  apply_filter()                     pcap_compile + pcap_setfilter (BPF "tcp" installed in kernel)
  spawn thread → run_loop()          pcap_loop(callback)
  ↓
[Capture thread: per-packet]
PcapCapture::callback() → got_packet()
  get_ether_type(packet)             ETHERTYPE_IP or ETHERTYPE_IPV6, after any VLAN tags
  IPv4(captured, wire_len)           constructor parses headers
    IP_class::parse_transport()        choose the handler for TCP, UDP, ICMP or ICMPv6
    IP_class::handle_tcp()             ports, payload, payload_len
PcapCapture::record()
  Packet packetView(...)             constructor runs get_application_protocol(payload)
                                       memcmp payload bytes, port-based fallback
  stats->add_packet(packetView)      lock, update all maps
  stats->push(packetView)            lock, push to the front of the deque
  ↓
[UI update thread: every 200 ms]
main.cpp, application_thread
  update_tables()                    update_packets(), update_transport_stats(), ...
  stats.update_bandwidth()           takes a sample once a second
  stats.finish_bandwidth()           only after the time limit, a sample for the rest
  View::render(stats.get_snapshot(), ...) → Element
  store in current_render under render_mtx, PostEvent to FTXUI
  ↓
[FTXUI main thread: on Custom event or key]
  Renderer lambda reads current_render under render_mtx → display
  Viewport shows the part of the panels at the scroll position
  ↓
User: q
main.cpp, run()
  join application_thread, capture.stop(), stats.finish_bandwidth(), write the exports
```

### Offline Analysis

```
main.cpp, run()
  capture.start_offline(source)      runs synchronously
    pcap_open_offline → datalink_type() → apply_filter() → run_loop() (no thread)
    [same per-packet flow as above, got_packet() also calls add_arrival()]
    stats->sample_arrivals()         sort the arrivals and sample every second of the file
  update_tables()
  ↓
  View::render(stats.get_snapshot(), ...) → initial current_render
  screen.Loop()                      FTXUI displays static result (no UI update thread spawned)
```

### Errors

Everything that keeps the program from doing its job is thrown as an exception, from wherever it is found: an unknown option, a filter that does not compile, a missing file, a device that cannot be opened. `main()` catches it, prints `Error: ` with the message and returns 1.

At the end of a capture that would be too early, because the packets are worth keeping. `run()` therefore collects what goes wrong from then on: an export that cannot be written, and the reason why a capture broke off, which `run_loop()` has stored and the footer has shown. Every export gets its turn, then each error is printed in the same form, and the exit code is 1.

## Design Decisions

### Decision: Constructor-Based Parsing vs Lazy Getters

A parser could also do its work in the getters: `get_protocol()` reads the protocol, `get_src_port()` the port. Then a getter has side effects and callers have to know the order. A port asked for before the protocol is not known yet.

The `IPv4`/`IPv6` constructors parse everything at construction time. Getters return already-computed values. No ordering requirements for callers.

### Decision: StatsSnapshot as Value Type

`StatsSnapshot` holds the pre-formatted display data as `vector<vector<string>>` rows. The UI thread calls `get_snapshot()` which copies this struct out under the mutex. The FTXUI renderer then works from its own copy with no need to hold any lock.

The alternative — having the renderer lock Stats directly — would mean the render mutex and the stats mutex interact, risking deadlock or blocking the capture thread on UI work.

### Decision: RAII Handle for pcap_t

`pcap_t*` is a C resource with `pcap_close()` as its destructor. Storing it as `unique_ptr<pcap_t, decltype(&pcap_close)>` means it's released automatically when `PcapCapture` is destroyed, even if exceptions fly. The interface list is held the same way, with `pcap_freealldevs()` as the deleter.

The capture thread uses the handle, so it has to end first. The destructor body calls `stop()`, which joins the thread, and members are only destroyed after that body has run.

### Decision: Offset + Lambda for Link Types

Rather than if-chains scattered across `got_packet()`, the `datalink_type()` method sets both the `offset` integer and the `get_ether_type` function object once when the device opens. `got_packet()` stays clean: `uint16_t ether_type = get_ether_type(packet)`. VLAN tags look the same behind every link-layer header, so `got_packet()` handles them once for all types.

This makes adding a new link type a single `case` addition in `datalink_type()` rather than a change to the hot path.
