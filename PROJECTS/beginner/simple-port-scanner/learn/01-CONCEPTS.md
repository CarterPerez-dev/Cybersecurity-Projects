# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These are not just definitions but practical knowledge used daily in penetration testing and network security.

## TCP Port Scanning

### What It Is

Port scanning is the process of probing a target host to determine which TCP or UDP ports are accepting connections. Each port number (0-65535) can have a service listening on it. Scanning reveals what software is running on a system without requiring authentication.

Think of it like checking every door and window on a building to see which ones are unlocked. Ports 1-1023 are "well-known" ports assigned to standard services (HTTP on 80, SSH on 22), while higher ports can run anything.

### Why It Matters

Port scanning is **reconnaissance**, the first phase of the cyber kill chain. Every penetration test, vulnerability assessment, and many real attacks start by mapping what's accessible. In March 2017, three days after a flaw in Apache Struts became public, someone scanned Equifax for it and found the server behind the company's online dispute portal. The breach that began in May came in through the same portal. Investigators found no direct proof that the two are connected, but the scan shows how fast an exposed, unpatched service gets found.

In the 2016 Mirai botnet attack that took down Dyn DNS, the malware scanned the entire internet for IoT devices with telnet (port 23) exposed. It found hundreds of thousands of vulnerable cameras and routers because port 23 should never be open on consumer devices facing the internet.

### How It Works

TCP port scanning exploits the three-way handshake mechanism. This is a **connect scan**, the kind our scanner performs:
```
Scanner          Target
   |               |
   |----SYN------->|  (attempt connection)
   |               |
   |<--SYN-ACK-----|  (port is OPEN - service listening)
   |               |
   |----ACK------->|  (handshake complete)
   |               |
   |<---banner-----|  (only from services that speak first)
   |               |
   |----FIN------->|  (scanner closes the connection)
```

or
```
Scanner          Target
   |               |
   |----SYN------->|
   |               |
   |<---RST--------|  (port is CLOSED - no service, but host responded)
```

or
```
Scanner          Target
   |               |
   |----SYN------->|
   |               |
   |   (silence)   |  (port is FILTERED - firewall dropped packet)
```

Our scanner asks the operating system for a connection and interprets the result. The kernel sends the packets and Boost.Asio reports how the attempt ended, but understanding what happens on the wire is crucial.

A connect scan completes the handshake on every open port, so the service sees a real connection and can log it. A **SYN scan** answers the SYN-ACK with a RST instead of an ACK, so the service never sees a connection. It needs raw sockets and root privileges, and it is Challenge 6 in [04-CHALLENGES.md](./04-CHALLENGES.md).

### Common Attacks

1. **Full reconnaissance before exploitation** - Attackers scan entire networks to build target databases. The WannaCry ransomware scanned for SMB (port 445) before launching the EternalBlue exploit. Port scanning identified vulnerable machines.

2. **Service-specific attacks** - Finding MySQL on port 3306 exposed to the internet means the attacker can try credential stuffing, SQL injection, or known CVEs specific to database servers. Each open port narrows the attack surface to specific exploit categories.

3. **Firewall and IDS fingerprinting** - The difference between closed and filtered ports reveals firewall rules. If ports 1-1000 return RST (closed) but 1001-2000 timeout (filtered), you know there's selective filtering. This information helps attackers identify blind spots.

### Defense Strategies

**Minimize exposed ports:** Only open what you actually need. Default installations often enable unnecessary services. Run `netstat -tuln` on Linux or `netsh interface ipv4 show tcpconnections` on Windows to see what's listening. Every open port is potential attack surface.

**Implement proper firewall rules:** Default-deny inbound traffic, explicitly allow only required services. Our scanner can only recognize a dropped packet by waiting out the timeout, so proper firewalling makes reconnaissance slower as well as harder.

**Monitor for scanning activity:** Multiple connection attempts to sequential ports from one source IP is scanning. IDS systems like Snort have specific rules for port scan detection. A connect scan like ours shows up as a burst of refused connections, plus a short connection to every open port. A SYN scan shows up as handshakes that never complete.

**Use port knocking or single packet authorization:** For SSH or other admin services, require a secret sequence of connection attempts before the port appears open. This hides critical services from casual scans.

## Port States and Their Meaning

### What It Is

Every port on a networked system exists in one of three states from a scanner's perspective: open, closed, or filtered. These states tell fundamentally different stories about the target.

### Why It Matters

The state reveals both the service configuration and the security posture:

- **Open**: Something is listening. This is your attack surface. In January 2017, extortionists looked up MongoDB databases that answered anyone on the internet, wiped tens of thousands of them, and left ransom notes. They needed no exploit: the port was open and no password was set.

- **Closed**: The host is alive and reachable, but nothing listens on that port. Closed ports confirm the target exists and responds, helping with network mapping even when services aren't exposed.

- **Filtered**: A firewall or packet filter sits between you and the target. This tells attackers there's security infrastructure, but also might reveal configuration weaknesses if some ports are filtered and others aren't.

### How It Works

Our scanner decides the state of a port in one place, the handler that `PortScanner::scan()` passes to `async_connect`:
```cpp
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
```

**Open port detection:** `ec` is empty when the TCP handshake succeeded. Something accepted our connection, so we try to grab a banner. `connection_reset` and `broken_pipe` mean open as well. Some services accept a connection and drop it at once, for example because they are overloaded or only serve certain addresses. The kernel reports these two errors only after a completed handshake, so something was listening.

**Closed port detection:** `connection_refused` means the host answered our SYN with a RST packet. The port is closed. (`connected_to_itself` rules out a false positive that only happens on your own machine. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) explains it.)

**Filtered port detection:** There are two ways to get here:

- Nothing came back within the timeout (default 2 seconds). A timer closes the socket, which ends the attempt with `operation_aborted`. We assume a firewall dropped our packets.
- The attempt failed with any other error, such as "No route to host". A router or firewall answered with an ICMP error, or your own machine has no route to the target. Nobody accepted or refused the connection, so we can't tell whether the port is open or closed. The scanner prints the reason next to it.

### Common Pitfalls

**Mistake 1: Confusing closed with filtered**
```cpp
// Wrong - timing out doesn't mean closed
if (connection_timeout) {
    state = "CLOSED";  // No! This is FILTERED
}

// Right - closed is an active rejection
if (error_code == "connection_refused") {
    state = "CLOSED";
}
```
Closed means the host actively rejected you. Filtered means nobody accepted or rejected the connection, so a service may still be listening there. This distinction matters for understanding the network topology.

**Mistake 2: Not handling false positives**
Some firewalls make a filtered port look closed. They answer with a RST packet, or with the ICMP "port unreachable" message that `iptables -j REJECT` sends by default. The kernel reports both as "connection refused". Advanced scanning needs multiple probe techniques (SYN, ACK, FIN scans) to distinguish these edge cases. Our simple scanner takes responses at face value.

## Banner Grabbing

### What It Is

Banner grabbing means connecting to a service and reading whatever initial message it sends. Many protocols announce themselves immediately upon connection. SSH servers say "SSH-2.0-OpenSSH_8.2p1", mail servers say "220 mail.example.com ESMTP Postfix", and so on.

### Why It Matters

Service banners leak version information that attackers use for exploit selection. If your SSH banner says "OpenSSH_7.4", I can check CVE databases for known vulnerabilities in that exact version. The Exim mail server names its version in its greeting by default. CVE-2019-10149 affected Exim 4.87 through 4.91, and the NSA reported in 2020 that the Russian GRU group Sandworm had been exploiting it since at least August 2019. Banner grabbing shows which servers are in that range.

The 2021 Microsoft Exchange Server attacks (ProxyLogon) show the opposite case. Exchange 2013, 2016, and 2019 were all vulnerable, so there was little to select. The day after Microsoft released the patch, several groups were already scanning for Exchange servers and compromising them en masse. A version number saves an attacker time, but hiding it does not protect an unpatched server.

### How It Works

After successfully connecting to an open port, `PortScanner::grab_banner()` tries to read initial data:
```cpp
probe->socket.async_read_some(
    boost::asio::buffer(probe->banner),
    boost::asio::bind_executor(
        strand, [this, probe](const boost::system::error_code&, std::size_t size) {
            finish(*probe, open_ports, printable({probe->banner.data(), size}));
        }));
```

Every probe has room for 128 bytes of banner. If the service sends anything before the timeout, we capture it. If not (many services wait for client input first), the timer closes the connection and the port is reported open without a banner. This is a passive grab - we don't send protocol-specific probes.

A banner comes from a machine you don't control, so it is untrusted input. Printed as it arrived, it could contain terminal escape sequences that erase a row of the report or draw a fake one. `printable()` keeps printable ASCII characters and turns every other byte into text such as `\x1b`.

Some services require you to speak their protocol first. HTTP servers need you to send "GET / HTTP/1.1" before they respond. Our scanner just listens, which works for chatty services like SSH, SMTP, and FTP that announce themselves.

### Common Attacks

1. **Version-specific exploit targeting** - After finding MySQL on port 3306 and grabbing "5.5.62-0ubuntu0.14.04.1", attackers search Exploit-DB for MySQL 5.5.x vulnerabilities. Banner grabbing turns generic port finding into precise vulnerability mapping.

2. **Identifying outdated software** - Any server announcing a version from 2015 is probably vulnerable to multiple CVEs. Attackers prioritize these targets. The NSA tools that the Shadow Brokers leaked in 2017 did this step on their own: SMBTouch opened an SMB session, read the Windows version from the answer, and reported which of the leaked exploits would fit.

3. **Fingerprinting for lateral movement** - Inside a network, banner grabbing reveals the infrastructure. Finding "VMware ESXi 6.0" on port 443 tells an attacker this is a virtualization host worth compromising (one ESXi host controls many VMs).

### Defense Strategies

**Suppress version information in banners:** Most services let you customize what they announce. Apache has `ServerTokens Prod` and Nginx has `server_tokens off`. OpenSSH always names its version, but on Debian and Ubuntu `DebianBanner no` drops the package revision behind it. Don't advertise more than you have to.

**Use generic error messages:** Don't let your application errors leak framework versions. "Error 500" is better than "Ruby on Rails 5.2.3 - NoMethodError in UsersController#create".

**Implement banner randomization or honeypots:** Advanced setups randomize banner strings or advertise fake vulnerable versions to waste attacker time. If your SSH banner claims to be from 2012 but you're fully patched, scanners will mark you as low-hanging fruit while you detect their probes.

## How These Concepts Relate

Port scanning, state detection, and banner grabbing form a reconnaissance pipeline:
```
Port Scan
    ↓
Identifies OPEN ports
    ↓
Banner Grab
    ↓
Reveals service versions
    ↓
Vulnerability Mapping
    ↓
Exploitation
```

Each step builds on the previous. You can't grab banners without finding open ports first. You can't identify vulnerabilities without knowing versions. Understanding this chain helps both attackers (who execute it) and defenders (who must break it).

## Industry Standards and Frameworks

### OWASP Top 10

This project relates to:

- **A02:2025 – Security Misconfiguration** - Unnecessary open ports are misconfigurations. Every exposed service that doesn't need to be public increases attack surface. Port scanning identifies these mistakes.

- **A01:2025 – Broken Access Control** - Services listening on public interfaces when they should be localhost-only represent broken access control. Scanning reveals these architectural flaws.

### MITRE ATT&CK

Relevant techniques:

- **T1046 - Network Service Discovery** - Port scanning is explicitly listed as a technique for discovering services. Our tool directly implements this reconnaissance method.

- **T1595.001 - Active Scanning: Scanning IP Blocks** - Automated tools scan IP ranges to find targets. This project demonstrates how such tools work at the implementation level.

### CWE

Common weakness enumerations covered:

- **CWE-200 - Exposure of Sensitive Information to an Unauthorized Actor** - Banner grabbing exploits services that reveal version info. Fixing CWE-200 means sanitizing banners.

- **CWE-1188 - Initialization of a Resource with an Insecure Default** - Default installations often open unnecessary ports. Port scans find these unintentional exposures.

## Real World Examples

### Case Study 1: The Mirai Botnet (2016)

The Mirai IoT botnet enslaved hundreds of thousands of devices by scanning the entire internet for telnet (ports 23 and 2323) and logging in with default credentials. The attack sequence was:

1. Scan random IP addresses for open ports 23/2323 (network service discovery)
2. Try up to 10 logins, picked at random from a built-in list of 62 default credentials (admin/admin, root/root)
3. Report the address and the working login to a server
4. Let a separate loader log in, check what kind of system it is, and install the matching malware

The Dyn DNS DDoS attack that took down Twitter, Netflix, and Reddit in October 2016 came from Mirai-infected devices. This started with port scanning. The infection spread because consumer IoT devices shipped with telnet enabled and unchangeable default passwords.

**How this could have been prevented:** Manufacturers should have disabled telnet by default, required password changes on first boot, and implemented port scan detection that auto-blacklists scanners. ISPs could have filtered outbound port 23 traffic from consumer networks.

### Case Study 2: Medusa Ransomware (2021 to 2026)

Medusa rents its ransomware out to other criminals, and by April 2026 it had hit more than 500 victims in critical infrastructure sectors. The attackers usually get in with phished passwords or through unpatched servers. A joint FBI and CISA advisory describes what they do next. After gaining initial access, they:

1. Start a ready-made network scanner, such as Advanced IP Scanner or SoftPerfect Network Scanner
2. Look for file transfer and remote logins (ports 21, 22, 23, 115, and 3389)
3. Look for databases (ports 1433, 3050, and 3306)
4. Look for web servers and proxies (ports 80, 443, and 3128)

With that map they move from machine to machine, copy the data out, and encrypt it. Port scanning is their map-making tool.

**How this could have been prevented:** Network segmentation with strict firewall rules between zones, monitoring for internal port scanning (east-west traffic analysis), and deploying deception technology (fake services on honeypot ports that alert when scanned).

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. **Why does our scanner use timeouts to detect filtered ports instead of just waiting for RST packets?** (Hint: what happens to packets that hit a firewall configured with DROP instead of REJECT?)

2. **If you scan port 22 and grab the banner "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", what specific pieces of information did you learn that help an attacker?** (Think about OS, software version, and potential vulnerabilities.)

3. **Explain why closed ports still provide useful reconnaissance information even though no service is running.** (What does a RST response tell you about the target?)

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once you understand what each port state means and why banner grabbing matters for real attacks.

## Further Reading

**Essential:**

- **RFC 9293 - TCP Specification** - The current TCP standard, which replaced RFC 793 in 2022, explains the three-way handshake and RST behavior. Section 3.5 covers connection establishment. Understanding this makes port scanning theory clear.

- **Nmap Network Scanning by Gordon Lyon** - The definitive book on port scanning techniques. Chapter 5 covers TCP scanning methods including SYN, connect, and ACK scans. Available free at nmap.org/book/scan-methods.html.

**Deep dives:**

- **IANA Service Name and Transport Protocol Port Number Registry** - Official list of registered ports and their services. When our scanner shows "SSH" for port 22, this is where that mapping comes from: iana.org/assignments/service-names-port-numbers/.

- **Snort Users Manual** - The section on sfPortscan (`port_scan` in Snort 3) explains how Snort counts refused and unanswered connection attempts. Its alerts carry generator ID 122. Reading it shows what patterns trigger alerts and how to evade basic IDS: snort.org/documents.

**Historical context:**

- **Phrack Issue 51 (1997) - The Art of Port Scanning** - Fyodor's original article, which introduced Nmap and describes stealth scanning techniques. While dated, it explains the fundamental theory that modern tools still use.
