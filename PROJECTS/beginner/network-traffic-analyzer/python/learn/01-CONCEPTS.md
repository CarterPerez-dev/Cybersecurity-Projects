# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These are not just definitions. We'll dig into why they matter and how they actually work.

## Packet Capture and Raw Sockets

### What It Is

Packet capture means reading network frames directly from the network interface before the operating system processes them. Normally, your OS only shows applications the data addressed to them. Packet capture lets you see ALL traffic on the network segment, including other machines' communications.

Raw sockets provide direct access to network protocols below the transport layer. Unlike normal TCP sockets where the kernel handles connection state, raw sockets let you craft and inspect packets at the IP level or below.

### Why It Matters

In 2011, attackers broke into the certificate authority DigiNotar and issued themselves certificates for google.com and other sites. The certificates were then used to intercept the encrypted traffic of people in Iran. A browser normally accepts every certificate that a trusted authority has signed, so most victims noticed nothing. Chrome did, because the keys that Google's sites may use were built into it (certificate pinning). It refused the forged certificate, and the warning a Chrome user saw is how the attack came to light.

The same evidence was on the wire. Up to TLS 1.2 a server sends its certificate unencrypted, so a packet capture of these connections shows a certificate for google.com that is signed by the wrong authority. TLS 1.3 encrypts the certificate, which takes this view away from attackers and defenders alike.

Without packet capture capability, you're blind to:
- What protocols are actually running on your network (not just what should be running)
- Unencrypted credentials sent over HTTP or FTP
- Data exfiltration via DNS tunneling or ICMP
- Lateral movement between compromised machines

### How It Works

The operating system network stack looks like this:

```
Application Layer
      ↓
  Socket API
      ↓
Transport Layer (TCP/UDP)
      ↓
  Network Layer (IP)
      ↓
   Link Layer (Ethernet)
      ↓
Physical Network Interface
```

Normal applications interact at the Socket API level. They call `socket.connect()` and the kernel handles everything below. Packet capture operates at the Link Layer, seeing raw Ethernet frames before the kernel processes them.

On Linux, this requires the CAP_NET_RAW capability. The kernel checks this permission before allowing AF_PACKET sockets. From `_check_linux_permissions()` in `capture.py`:

```python
def _check_linux_permissions() -> tuple[bool, str]:
    if os.geteuid() == 0:
        return True, "Running as root"

    try:
        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.htons(0x0003),
        )
```

The code tries to create a raw packet socket. If it succeeds, you have CAP_NET_RAW. If you get PermissionError, you need elevated privileges.

### Common Attacks

1. **Promiscuous mode sniffing** - Attacker captures all traffic on a network segment, not just traffic addressed to them. On switched networks this requires ARP spoofing to redirect traffic. On wireless, monitor mode captures all frames. Defend with encryption (TLS/SSL) and network segmentation.

2. **Packet injection** - Attacker crafts malicious packets and injects them into the network. TCP sequence prediction attacks work this way. Metasploit's TCP/IP stack spoofing relies on raw sockets. Defend with egress filtering and connection tracking at the firewall.

3. **Protocol analysis for reconnaissance** - Attackers capture packets to map your network topology, identify services, and find vulnerable versions. Passive reconnaissance is hard to detect because it generates no traffic. Defend with encryption and monitoring for unusual packet captures (Nmap's `sniffer-detect` script finds interfaces in promiscuous mode).

### Defense Strategies

This project implements several protections:

**Privilege checking** - Before starting capture, the code validates permissions (`check_capture_permissions()` in `capture.py`). This prevents confusing error messages and clearly explains what's needed. Production tools fail fast with actionable errors.

**BPF filtering** - Instead of processing every packet in userspace, BPF filters run in the kernel and drop irrelevant traffic. `netanal capture --port 443 --host 10.0.0.5` builds its filter with the `FilterBuilder` in `filters.py`, which refuses everything that is not a port or an IP address. A value that nobody has checked can change the meaning of a filter, see mistake 2 below. `--filter` takes a whole expression as it is, and `validate_bpf_filter()` makes sure that it compiles.

**Read-only operations** - This tool captures and analyzes packets but never modifies or injects them. The principle of least privilege: capture requires elevated permissions, but we don't use those permissions for anything beyond reading.

## Berkeley Packet Filter (BPF)

### What It Is

BPF is a virtual machine inside the Linux/BSD kernel that efficiently filters packets before they reach userspace. You write filter expressions like "tcp port 80" which compile to BPF bytecode. The kernel runs this bytecode against every packet, keeping only matches.

### Why It Matters

Without BPF, every packet has to be copied to userspace before anybody can decide that it is not interesting. In this project that is expensive, because Scapy turns each packet into a set of Python objects first. With 1,000 packets per second, of which 50 are wanted, a capture without a filter needs about 23% of a CPU core and one with a filter 2%. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) says how this was measured.

BPF does more than help with monitoring. In 2014 Cloudflare described how it runs BPF programs in the Linux firewall against floods of DNS queries. They dropped 870 billion packets within a few weeks, in the kernel and before the DNS server had to look at them.

### How It Works

BPF compiles filter expressions to bytecode that runs in a register-based virtual machine. Here's what happens when you write "tcp port 443":

```
Load protocol field from IP header
Compare with TCP (protocol 6)
If not TCP, reject packet
Load destination port from TCP header
Compare with 443
If not 443, reject packet
Accept packet
```

This runs in the kernel for every packet before userspace sees it. The `FilterBuilder` in `filters.py` creates these expressions:

```python
def port(self, port_number: int) -> FilterBuilder:
    _validate_port(port_number)
    self._expressions.append(f"port {port_number}")
    return self

def build(self, operator: Literal["and", "or"] = "and") -> str | None:
    if not self._expressions:
        return None
    return f" {operator} ".join(self._expressions)
```

The expressions combine with boolean operators. "tcp and port 443 and host 192.168.1.1" becomes BPF bytecode that checks all three conditions efficiently.

### Common Pitfalls

**Mistake 1: Not validating filter syntax**
```python
# Bad - nobody has looked at the filter yet
filter_expr = user_input  # "tcp port foobar"
sniffer = AsyncSniffer(filter=filter_expr)
sniffer.start()  # Fails in another thread
```

The kernel only takes finished bytecode. libpcap compiles the expression in userspace, and that is where a typo shows up. `validate_bpf_filter()` in `filters.py` compiles the filter without capturing anything:

```python
def validate_bpf_filter(filter_str: str, interface: str | None = None) -> bool:
    linktype = None if interface else DLT_EN10MB
    try:
        compile_filter(filter_str, iface = interface, linktype = linktype)
        return True
    except Scapy_Exception:
        return False
    except ImportError as e:
        raise CaptureError("BPF filters need libpcap, which is not installed") from e
    except (OSError, ValueError) as e:
        raise CaptureError(f"Cannot check the BPF filter: {describe(e)}") from e
```

Two details decide whether the answer is right:

- **The interface.** `arp` is a valid filter for a network card and an invalid one for a VPN tunnel, because packets in a tunnel have no Ethernet header that could say "ARP". So the filter is compiled for the interface that will be captured, or for Ethernet if none is given.
- **The exception.** Only `Scapy_Exception` means that the filter is wrong. With `except Exception: return False`, a user whose system has no libpcap would be told that `tcp port 80` is invalid.

**Mistake 2: Filter injection via unsanitized input**

```python
# Bad - user can inject arbitrary filters
filter_expr = f"host {user_ip}"  # user_ip = "1.2.3.4 or (tcp port 1-65535)"
```

Validation in `filters.py` catches this (shortened):

```python
def _validate_ip_address(ip_address: str) -> None:
    try:
        ipaddress.ip_address(ip_address)
    except ValueError as e:
        raise ValidationError(f"Invalid IP address: {ip_address}") from e
```

Always validate inputs with proper type checking, not string concatenation.

## Protocol Layer Analysis

### What It Is

Network protocols stack in layers, each adding its own header with metadata. Ethernet frames contain IP packets, which contain TCP segments, which contain HTTP requests. Protocol analysis means dissecting these layers to extract information at each level.

The OSI model defines seven layers, but TCP/IP uses four practical layers:

```
Layer 4: Application  (HTTP, DNS, SSH)
Layer 3: Transport    (TCP, UDP)
Layer 2: Network      (IP)
Layer 1: Link         (Ethernet)
```

### How It Works

Each Scapy layer is a Python object with fields matching the protocol spec, and `layer.payload` is the layer inside it. `identify_protocol()` in `analyzer.py` starts at the IP header and looks at what it carries (shortened here):

```python
def identify_protocol(packet: Packet) -> Protocol:
    ip_header = _find_ip_header(packet)
    if ip_header is None:
        return Protocol.ARP if packet.haslayer(ARP) else Protocol.OTHER

    number, transport = _find_transport(ip_header)

    if isinstance(transport, TCP | UDP):
        ports = (transport.sport, transport.dport)
        if isinstance(transport.payload, DNS):
            return Protocol.DNS
        if isinstance(transport, TCP) and Ports.HTTPS in ports:
            return Protocol.HTTPS

    return PROTOCOLS_BY_NUMBER.get(number, Protocol.OTHER)
```

The extraction in `extract_packet_info()` uses the same two helpers:

```python
def extract_packet_info(packet: Packet) -> PacketInfo:
    if isinstance(packet, Ether):
        src_mac = packet.src
        dst_mac = packet.dst

    ip_header = _find_ip_header(packet)
    if ip_header is not None:
        src_ip = ip_header.src
        dst_ip = ip_header.dst
```

Each layer provides different information. Link layer gives MAC addresses, network layer gives IPs, transport layer gives ports.

### Packets Inside Packets

`packet.haslayer(DNS)` searches a packet all the way down, and that can go too far. When a DNS server is down, its host answers with an ICMP "port unreachable" message that quotes the query it could not deliver. `haslayer(DNS)` is true for that error, so it would be counted as DNS traffic at the moment DNS stops working. Tunnels have the same shape: a GRE packet from one router to another carries a complete packet between two other hosts.

`_find_ip_header()` therefore returns the outermost IP header, and `_find_transport()` only looks at the header directly behind it. The ICMP error counts as ICMP and the tunnel as OTHER, both between the hosts that really exchanged them. The MAC addresses follow the same rule: they come from the packet itself if it is an Ethernet frame, and never from a frame inside a tunnel.

### IPv6

An IPv4 header states what it carries in its protocol field. IPv6 replaced that field with "next header", which can point at an extension header first (hop-by-hop options, routing, fragment, destination options). Each of those has a next header field of its own, so the protocol is at the end of a chain:

```
IPv6 (next: 0) → Hop-by-Hop (next: 44) → Fragment (next: 17) → UDP
```

`_find_transport()` follows the chain. IPv6 also brought its own ICMP with its own number, 58 instead of 1. The analyzer counts both as `Protocol.ICMP`.

### Common Attacks

1. **Protocol tunneling** - Attackers hide malicious traffic inside legitimate protocols. DNS tunneling exfiltrates data in DNS queries. ICMP tunneling runs shells over ping packets. HTTP tunneling bypasses firewalls. Detection requires protocol analysis to spot unusual patterns.

2. **Header manipulation** - TCP flag manipulation (FIN scan, NULL scan, Xmas scan) probes ports without completing handshakes. IP fragmentation attacks overwhelm reassembly buffers. Defend by validating protocol conformance.

3. **Encrypted payload inspection** - Even encrypted traffic reveals metadata. TLS handshakes show certificate details, SNI indicates destination hostnames, packet sizes and timing reveal application behavior. Traffic analysis attacks work without decryption.

### Real World Example

The 2013 Snowden revelations showed NSA's XKEYSCORE system performing protocol analysis at scale. It stored all the traffic of a collection site for a few days and indexed it by what protocol analysis can extract: IP addresses, ports, email addresses, phone numbers, logins, and HTTP requests. You didn't need to decrypt traffic to identify users and map network relationships.

## Thread Safety and Concurrency

### What It Is

Thread-safe code can be called from multiple threads simultaneously without corrupting data. This requires synchronization primitives like locks, queues, or atomic operations. Without thread safety, concurrent access causes race conditions where the outcome depends on thread timing.

### Why It Matters

Packet capture is inherently concurrent. Packets arrive asynchronously while you're processing previous packets. Drop packets and you miss security events. Block the capture thread and you drop packets. The solution is producer-consumer threading with a queue buffer.

From `CaptureEngine` in `capture.py`:

```python
def __init__(
    self,
    config: CaptureConfig,
    on_packet: Callable[[PacketInfo], None] | None = None,
    queue_size: int = CaptureDefaults.QUEUE_SIZE,
) -> None:
    self._queue: Queue[Packet | None] = Queue(maxsize = queue_size)
    self._stats = StatisticsCollector()
    self._dropped_packets = 0
    self._count_lock = threading.Lock()
```

The Queue is thread-safe by default. The lock protects the drop counter, which more than one thread changes.

### How It Works

Producer-consumer pattern separates capture from processing:

```
Producer Thread          Consumer Thread
(Scapy AsyncSniffer)     (Processing Loop)
       ↓                        ↓
   Capture packet          Get from queue
       ↓                        ↓
   Put in queue           Analyze packet
       ↓                        ↓
   Repeat                 Update statistics
```

The queue decouples threads. Producer never blocks on slow processing. Consumer processes at its own pace. Buffer size determines memory usage versus packet loss tradeoff.

The collector in `statistics.py` uses a lock for thread safety (shortened here):

```python
def record_packet(self, packet: PacketInfo) -> None:
    with self._lock:
        self._check_bandwidth_sample(packet.timestamp)

        self._total_packets += 1
        self._total_bytes += packet.size
        self._interval_packets += 1
        self._interval_bytes += packet.size

        self._protocol_counts[packet.protocol] += 1
        self._protocol_bytes[packet.protocol] += packet.size
```

The `with self._lock:` ensures only one thread modifies statistics at a time. Without it, counter increments would race and drop counts.

### Common Pitfalls

**Mistake 1: Forgetting to protect shared state**
```python
# Bad - race condition on packet_count
def _process_packet(self, packet):
    self.packet_count += 1  # Not atomic!
```

Multiple threads read-modify-write the same variable. Thread A reads 100, Thread B reads 100, both write 101. You lost a count. Use locks or atomic operations.

**Mistake 2: Holding locks too long**
```python
# Bad - blocks all threads during slow I/O
with self._lock:
    write_to_disk(data)  # File I/O with lock held
```

Locks serialize execution. Hold them only during the critical section, never during I/O or expensive computation. In `statistics.py`, the lock protects data copying, not computation (shortened):

```python
def get_statistics(self) -> CaptureStatistics:
    with self._lock:
        return CaptureStatistics(
            start_time = self._start_time,
            total_packets = self._total_packets,
            protocol_distribution = dict(self._protocol_counts),
        )
```

The copy is made inside the lock, because the consumer thread could change the data halfway through it otherwise. Formatting and processing happen outside the lock. For the endpoints `dict()` alone is not enough, [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows why.

## Network Baseline and Anomaly Detection

### What It Is

A network baseline describes normal behavior: typical protocol ratios, bandwidth patterns, communication pairs. Anomaly detection compares current traffic against the baseline to identify deviations. Significant deviations trigger alerts for investigation.

### Why It Matters

The 2010 Stuxnet worm spread via USB drives but communicated with command and control servers over HTTP. The computers it was after, which program industrial machines, were unlikely to have internet access. Many other infected PCs did, and a baseline of their traffic could have flagged connections to two soccer-themed domains that nobody had contacted before. Anomaly detection catches threats that signature-based systems miss.

### How It Works

This project collects the data needed for baseline establishment. `CaptureStatistics` in `models.py` tracks:

```python
@dataclass(slots = True)
class CaptureStatistics:
    protocol_distribution: dict[Protocol, int] = field(default_factory = dict)
    endpoints: dict[str, EndpointStats] = field(default_factory = dict)
    conversations: dict[tuple[str, str], ConversationStats] = field(default_factory = dict)
    bandwidth_samples: list[BandwidthSample] = field(default_factory = list)
```

Protocol distribution shows normal traffic mix. If your network is usually 60% TCP, 30% UDP, 10% other, a sudden shift to 90% ICMP indicates something wrong (possibly a ping flood).

Endpoint statistics track who talks to whom. From `statistics.py` (shortened to the bytes):

```python
def _update_endpoint(
    self,
    ip_address: str,
    sent_bytes: int = 0,
    received_bytes: int = 0,
) -> None:
    if ip_address not in self._endpoints:
        self._endpoints[ip_address] = EndpointStats(
            ip_address = ip_address
        )

    endpoint = self._endpoints[ip_address]
    endpoint.bytes_sent += sent_bytes
    endpoint.bytes_received += received_bytes
```

Track per-IP bandwidth over time. A workstation suddenly transferring gigabytes is worth investigating.

### Detection Techniques

**Statistical anomaly detection:**
- Calculate mean and standard deviation for each metric
- Alert when current value exceeds mean + 3σ
- Works for bandwidth, packet rates, protocol ratios

**Behavioral analysis:**
- Track communication graphs (who talks to whom)
- Alert on new connections to unusual destinations
- Detect lateral movement in breaches

**Time series analysis:**
- Sample bandwidth every second (`_check_bandwidth_sample()` in `statistics.py`)
- Look for sudden spikes or drops
- DDoS attacks show as dramatic rate increases

## How These Concepts Relate

The concepts build on each other in layers:

```
Raw Socket Access
      ↓
 BPF Filtering (efficiency)
      ↓
Protocol Analysis (understanding)
      ↓
Thread-Safe Collection (scale)
      ↓
Baseline Establishment (detection)
```

You need raw sockets to see packets. BPF makes it efficient. Protocol analysis extracts meaning. Thread safety enables real-time processing. Baselines enable security monitoring.

## Industry Standards and Frameworks

### OWASP Top 10

This project addresses:

- **A01:2021 - Broken Access Control** - Packet capture requires explicit privilege checking. The code validates CAP_NET_RAW on Linux, Administrator on Windows, and fails clearly when permissions are insufficient (`check_capture_permissions()` in `capture.py`).

- **A04:2021 - Insecure Design** - Producer-consumer pattern with bounded queues prevents resource exhaustion. Queue size limits memory usage even under packet floods (`CaptureEngine` in `capture.py`).

### MITRE ATT&CK

Relevant techniques:

- **T1040 - Network Sniffing** - This tool implements the technique attackers use. Understanding how packet capture works helps detect when adversaries deploy sniffers. Look for promiscuous mode interfaces and unusual capture process execution.

- **T1071 - Application Layer Protocol** - Protocol identification code shows how to detect command and control traffic hiding in HTTP/HTTPS. C2 frameworks like Cobalt Strike use DNS or HTTP for covert channels.

- **T1048 - Exfiltration Over Alternative Protocol** - DNS tunneling and ICMP exfiltration show up in protocol distributions. Baseline detection flags unusual protocol usage patterns.

### CWE

Common weakness enumerations covered:

- **CWE-362 - Concurrent Execution using Shared Resource with Improper Synchronization** - The project demonstrates proper locking patterns for shared statistics. Race conditions in packet counters would cause incorrect metrics (`StatisticsCollector` in `statistics.py`).

- **CWE-400 - Uncontrolled Resource Consumption** - Bounded queue with configurable size prevents memory exhaustion during traffic spikes. Production systems need backpressure mechanisms (`_enqueue_packet()` in `capture.py`).

## Real World Examples

### Case Study 1: Anthem Health Insurance Breach (2015)

Attackers got into the health insurer's network with phishing emails to a subsidiary and stole the records of 78.8 million people between December 2014 and January 2015. It was not a monitoring system that raised the alarm. A database administrator noticed a query that ran under his account and that he had not started. The US health department later found that Anthem's procedures for reviewing the activity on its systems were insufficient.

A baseline of normal traffic gives such a review something to compare with. The questions it could have answered here:

- Does this database server usually send this much data, and at this hour?
- Has it ever talked to the host that receives the data?
- Does the volume that leaves the network fit the size of the workforce that is online?

Anthem paid $115 million to settle a class action and another $16 million to the health department.

### Case Study 2: SolarWinds Supply Chain Attack (2020)

The SUNBURST backdoor reached its victims inside signed updates of the Orion monitoring software. It asked DNS for subdomains of avsvmcloud.com, and the answers told it whether to go on and which server to contact next. Traditional defenses missed this because:

- DNS is allowed outbound on nearly every network
- The backdoor slept for up to two weeks and then left minutes to hours between its queries, so there was no spike to see
- Its HTTP traffic imitated the telemetry of Orion, the legitimate software it was hiding in

The queries were visible in every packet capture, though:

- The subdomains looked random, and part of each one was the encoded name of the victim's internal domain
- An Orion server asked for a domain that it had never needed before the update

That encoding worked in both directions. Once it was understood, stored DNS queries showed which organizations had the backdoor, without a look at a single payload.

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why does packet capture require elevated privileges, and what specific kernel capability does it need on Linux? How would you grant this capability without making a program fully root-privileged?

2. Explain how BPF filtering improves packet capture performance compared to filtering in userspace. Why is this critical for high-speed networks? What happens at 10 Gbps without BPF?

3. In the producer-consumer pattern used by this project, what would happen if the consumer thread blocks for 10 seconds? How does the Queue prevent data loss? What's the tradeoff between queue size and memory usage?

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once these fundamentals click.

## Further Reading

**Essential:**

- **"The TCP/IP Guide" by Charles Kozierok** - Comprehensive protocol reference. Read the sections on Ethernet framing, IP routing, TCP connection management, and UDP datagram handling. These are the protocols you'll dissect in packet captures.

- **"Building an IDS" (SANS Reading Room)** - Explains network monitoring architecture patterns. The producer-consumer pattern, signature matching, and statistical analysis concepts apply directly to this project.

**Deep dives:**

- **"The BSD Packet Filter: A New Architecture for User-level Packet Capture" (McCanne & Jacobson, 1993)** - Original BPF paper. Explains the virtual machine design and why kernel-level filtering is necessary. Read this when you want to understand BPF internals.

- **PCAP API documentation (tcpdump.org)** - Scapy wraps libpcap/WinPcap/Npcap. Understanding the underlying C API helps debug capture issues and explains Scapy's design decisions.

**Historical context:**

- **"A Look Back at 'Security Problems in the TCP/IP Protocol Suite'" (Bellovin, 2004)** - The author comments on his own paper from 1989. Shows that many network attacks are decades old. Protocol design flaws from 1989 still affect security today. Understanding the history prevents repeating mistakes.
