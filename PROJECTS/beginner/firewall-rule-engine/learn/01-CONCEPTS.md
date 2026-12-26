<!-- © AngelaMos | 2026 | 01-CONCEPTS.md -->

# Security Concepts

This file covers the theory behind Linux firewalling and the specific problems
that `fwrule` is built to detect. Every concept here ties back to real code in
the project or to real incidents where someone got it wrong and paid for it.

---

## Netfilter Architecture

Every Linux firewall you have heard of (iptables, nftables, firewalld, ufw) is
a frontend for the same kernel framework: **netfilter**. It sits inside the
Linux networking stack and provides five hook points where the kernel can
inspect, modify, or drop packets as they move through the system.

### Packet Flow

When a packet arrives at a Linux machine, it takes one of two paths depending
on the routing table. If the destination IP belongs to this machine, the packet
goes to INPUT. If the destination is somewhere else and IP forwarding is enabled
(`net.ipv4.ip_forward = 1`), it goes to FORWARD. A packet never hits both.

```
                           NETWORK
                              |
                              v
                     +------------------+
                     |    PREROUTING    |  raw, mangle, nat (DNAT)
                     +------------------+
                              |
                       Routing Decision
                       /            \
                      v              v
              +----------+    +-----------+
              |  INPUT   |    |  FORWARD  |
              | mangle,  |    | mangle,   |
              | filter,  |    | filter,   |
              | security,|    | security  |
              | nat      |    |           |
              +----------+    +-----------+
                   |                |
                   v                v
             Local Process    +------------------+
                   |          |   POSTROUTING    |  mangle, nat (SNAT/MASQ)
                   v          +------------------+
              +----------+           |
              |  OUTPUT  |           v
              | raw,     |       NETWORK
              | mangle,  |
              | nat,     |
              | filter,  |
              | security |
              +----------+
                   |
                   v
              +------------------+
              |   POSTROUTING    |
              +------------------+
                   |
                   v
                NETWORK
```

### The Five Hooks

| Hook | When It Fires | Typical Use |
|------|--------------|-------------|
| PREROUTING | Packet just arrived, before routing decision | DNAT (port forwarding), connection tracking entry |
| INPUT | Packet destined for this machine | Filtering inbound traffic to local services |
| FORWARD | Packet passing through (this box is a router) | Filtering between network segments |
| OUTPUT | Packet originated from a local process | Filtering outbound traffic |
| POSTROUTING | Packet about to leave, after routing decision | SNAT, masquerading for NAT gateways |

### Tables

Netfilter organizes rules into five tables, each with a specific job:

| Table | Purpose | Available Chains |
|-------|---------|-----------------|
| **filter** | Accept/drop/reject decisions | INPUT, FORWARD, OUTPUT |
| **nat** | Network Address Translation | PREROUTING, INPUT, OUTPUT, POSTROUTING |
| **mangle** | Packet header modification (TTL, TOS, marking) | All five |
| **raw** | Bypass connection tracking | PREROUTING, OUTPUT |
| **security** | SELinux/AppArmor labeling | INPUT, FORWARD, OUTPUT |

The `fwrule` tool models all five in its `Table` enum (`src/models/models.v`),
but the vast majority of real-world rulesets live in `filter`. That is where
accept/drop decisions happen, and where misconfigurations cause breaches.

The same chain name in two tables means two separate chains, each with its own
rules and its own policy. An `iptables-save` dump usually contains `:INPUT DROP`
under `*filter` and `:INPUT ACCEPT` under `*nat`, and the second says nothing
about filtering. `fwrule` writes the filter chain as `INPUT` and the other one as
`nat INPUT` so they cannot be mixed up.

The `raw` table deserves a note: rules here run before conntrack, so you can
mark high-volume traffic (like DNS on a busy resolver) with `NOTRACK` to skip
connection tracking entirely. This matters when the conntrack table fills up
on NAT gateways handling hundreds of thousands of concurrent connections. When
that happens, the kernel drops new connections and you see
`nf_conntrack: table full, dropping packet` in dmesg.

---

## iptables vs nftables

### iptables: The Legacy Tool

`iptables` has been the standard Linux firewall CLI since the 2.4 kernel (2001).
An `iptables-save` dump looks like this:

```
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -j LOG --log-prefix "DROPPED: "
-A INPUT -j DROP
COMMIT
```

The format: `*filter` declares the table, `:INPUT DROP [0:0]` sets the chain
policy and packet/byte counters, `-A INPUT` appends a rule, `-j ACCEPT` is
the jump target, `COMMIT` atomically applies the table.

Limitations worth knowing:

- Separate binaries for IPv4 (`iptables`), IPv6 (`ip6tables`), ARP
  (`arptables`), and bridge filtering (`ebtables`)
- Rules are a flat list of conditions with match extensions (`-m conntrack`,
  `-m limit`, `-m multiport`)
- Ruleset updates replace one table at a time, not the entire ruleset atomically

### nftables: The Replacement

`nftables` replaced iptables starting with Linux 3.13 (2014). Debian 10+,
RHEL 8+, Fedora 32+, and Ubuntu 20.10+ all default to it. The same ruleset
in nftables syntax:

```
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iifname "lo" accept
        ct state established,related accept
        tcp dport 22 accept
        tcp dport 80 accept
        tcp dport 443 accept
        log prefix "DROPPED: " drop
    }
}
```

### Key Differences

| Feature | iptables | nftables |
|---------|----------|----------|
| IPv4/IPv6 | Separate binaries | Unified (`inet` family) |
| Syntax | Flag-based (`-p tcp --dport 22`) | Expression-based (`tcp dport 22`) |
| Atomicity | Per-table | Entire ruleset in one transaction |
| Sets | No native support | Native sets and maps (`{ 22, 80, 443 }`) |
| Multiple actions | One target per rule | Chain multiple statements |
| Performance | Linear rule matching | Sets use hash lookups (O(1) vs O(n)) |

The set syntax is a concrete improvement. This nftables line:

```
tcp dport { 22, 80, 443 } accept
```

replaces three separate iptables rules. The kernel evaluates the set with a
hash lookup instead of walking three rules sequentially.

### Why Both Still Exist

iptables itself ships with a compatibility layer (`iptables-nft`) that translates
iptables commands into nftables rules behind the scenes. Many distributions
install this by default, so running `iptables` actually creates nftables rules
without the user knowing. This is why you can run `iptables -L` on a modern
system and see rules, then run `nft list ruleset` and see the same rules in
nftables format.

The `fwrule export` command handles conversion between formats, which is useful
during migration. It refuses a ruleset that contains a rule without an equivalent
in the other format. A rule that quietly loses one of its conditions matches more
traffic than before, and in an ACCEPT rule that is a hole in the firewall.

---

## Rule Evaluation Order

### First-Match-Wins

This is the single most important concept in firewall configuration: **the
first matching rule wins**. The kernel walks through each rule in order, top
to bottom. The moment a packet matches a rule with a terminating target
(ACCEPT, DROP, REJECT), evaluation stops. The packet never sees the remaining
rules.

Not every target is terminating. After a LOG rule, or a rule with no target at
all, the packet continues with the next rule. A jump to another chain
(`-j CHAIN`) also comes back to the next rule unless that chain reached a
decision. A goto (`-g CHAIN`) does not come back. A packet that gets to the end
of that chain without a decision skips the rest of the chain it came from, and
from a built-in chain it goes straight to the policy. With an ACCEPT policy, a
closing `-j DROP` behind the goto never sees it.

Two rulesets with identical rules in different order can have completely
different security properties:

```
Ordering A (secure):                     Ordering B (broken):
1. -s 10.0.0.5 -p tcp --dport 22 -j DROP    1. -p tcp --dport 22 -j ACCEPT
2. -p tcp --dport 22 -j ACCEPT              2. -s 10.0.0.5 -p tcp --dport 22 -j DROP
```

Ordering A blocks SSH from 10.0.0.5, then allows everyone else.
Ordering B allows SSH from everywhere including 10.0.0.5. Rule 2 is dead code.
Same rules, opposite security outcome. That is why `fwrule diff` does not call
the two equivalent. It reports `Same rules in a different order: INPUT`.

### Chain Policies

Every built-in chain has a default policy that fires when no rule matches:

```
:INPUT DROP [0:0]     <-- default deny (fail-closed)
:INPUT ACCEPT [0:0]   <-- default accept (fail-open)
```

Default deny means anything you forgot to allow is blocked. Default accept
means anything you forgot to block gets through. The `fwrule harden` command
always generates `DROP` on INPUT and FORWARD, `ACCEPT` on OUTPUT.

### The Shadowing Problem

Shadowing is rarer than plain redundancy and does more harm. When 12
administrators wrote rules for the same policy in a
[study from 2005](https://rboutaba.cs.uwaterloo.ca/Papers/Journals/2005/Ehab05.pdf),
5 to 12% of the rules in a single firewall were redundant and at most 4% were
shadowed, depending on their experience. Shadowing happens when a
broad rule early in the chain silently prevents a more specific rule later
from ever matching:

```
Rule 1: -A INPUT -p tcp --dport 80 -j ACCEPT
Rule 2: -A INPUT -s 203.0.113.0/24 -p tcp --dport 80 -j DROP
```

Rule 2 is there to block a network, and it never sees a packet, because rule 1
has already accepted all of them. The `find_shadowed_rules` function in
`src/analyzer/conflict.v` catches this by checking whether the match criteria
of rule 1 are a superset of those of rule 2 while the verdicts differ. The
finding is CRITICAL, since the firewall does the opposite of what rule 2 says.

Comparing two rules at a time also finds problems that are less serious. Walk
through these rules from `testdata/iptables_conflicts.rules`. The numbers are
positions in the list of rules, as `fwrule load` prints them, and not lines of
the file:

```
Rule 3: -A INPUT -p tcp --dport 22 -j ACCEPT
Rule 4: -A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT
Rule 5: -A INPUT -p tcp --dport 80 -j ACCEPT
Rule 6: -A INPUT -p tcp --dport 80 -j ACCEPT
Rule 7: -A INPUT -s 192.168.1.0/24 -p tcp --dport 443 -j ACCEPT
Rule 8: -A INPUT -s 192.168.0.0/16 -p tcp --dport 443 -j DROP
```

What happens:

- **Rule 4 is redundant.** Rule 3 accepts SSH from any source, so nothing is
  left for rule 4. It is covered just like a shadowed rule, but both rules say
  ACCEPT, so every packet gets the answer it should. `find_redundant_rules`
  reports it as INFO.

- **Rules 5 and 6 are duplicates.** Both accept TCP port 80 with no source
  restriction. Rule 6 is dead weight. With a rate limit on both it would not
  be: each rule has a limit of its own, and the two together let through twice
  as much.

- **Rules 7 and 8 contradict.** 192.168.1.0/24 is inside 192.168.0.0/16.
  Hosts in 192.168.1.0/24 match rule 7 (ACCEPT) first. The rest of
  192.168.0.0/16 hits rule 8 (DROP). This might be intentional, but two
  rules about the same addresses or ports with opposite actions deserve a
  review. The `find_contradictions` function flags it. The closing `-j DROP`
  of the file overlaps every ACCEPT before it as well, but that is simply how
  default deny is written, so it is not reported.

The tool performs this analysis by running pairwise comparison across every
rule in each chain. For each pair (i, j) where i < j, it calls
`match_is_superset(rules[i].criteria, rules[j].criteria)`. That function
checks IP version, protocol, source address, destination address, ports,
interfaces, conntrack states, and ICMP types. If every field of the earlier rule
encompasses the later rule, no packet is left for the later rule. It is shadowed
if its verdict differs and redundant if the verdict is the same. A rule with a
rate limit or with a condition `fwrule` does not model never encompasses another
one, because some of the packets it seems to cover pass it by.

---

## Connection Tracking (conntrack)

### Stateful vs Stateless

Without connection tracking, a firewall is stateless. It evaluates each packet
in isolation with no memory of previous packets. If you allow inbound traffic
to port 80, you also need a separate rule to allow response packets going
back out on ephemeral ports (1024-65535). That is a huge attack surface.

Connection tracking solves this. The kernel maintains a table of every active
connection, which root can read in `/proc/net/nf_conntrack`. The limit is in
`/proc/sys/net/netfilter/nf_conntrack_max`. On a machine with more than 4 GB of
memory it is 262144 entries by default, each consuming about 300-400 bytes of
kernel memory.
Each tracked flow gets classified into a state.

### The Four States

| State | Meaning | Example |
|-------|---------|---------|
| **NEW** | First packet of a connection | TCP SYN, first UDP datagram |
| **ESTABLISHED** | Part of a bidirectional flow | Anything after the SYN/SYN-ACK exchange |
| **RELATED** | New connection spawned by an existing one | FTP data channel, ICMP error responses |
| **INVALID** | Cannot be associated with any known connection | Corrupted packet, out-of-window TCP sequence |

### Why ESTABLISHED,RELATED Must Be Near the Top

Look at the standard pattern from `testdata/iptables_basic.rules`:

```
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -p tcp --dport 22 -j ACCEPT
```

On a busy server, 90%+ of packets belong to established connections. If the
conntrack rule is at position 2, those packets match immediately and skip
everything else. If you bury it at position 10, every established packet
walks past 9 rules before it matches. That is thousands of unnecessary rule
evaluations per second under load.

The `find_missing_conntrack` function in `src/analyzer/optimizer.v` detects
two problems: chains with no ESTABLISHED/RELATED rule at all (warning), and
chains where the rule exists but is positioned past the third slot (info
suggestion to move it up). It looks at the INPUT, FORWARD, and OUTPUT chains of
the filter table and at the chains they jump to. The nat table is different: its
chains only see the first packet of a connection, so an ESTABLISHED rule there
would never match.

### RELATED Connections

RELATED is less obvious than ESTABLISHED but equally important. Two scenarios:

**FTP data channels:** FTP uses port 21 for control and a separate connection
for data transfer. The kernel's `nf_conntrack_ftp` helper module watches the
control channel, sees the PORT or PASV command, and marks the resulting data
connection as RELATED. Without RELATED in your conntrack rule, FTP data
transfers break even though port 21 is open.

**ICMP errors:** When a packet is dropped somewhere in the network, the
dropping router sends back an ICMP "destination unreachable" or "time exceeded"
message. These ICMP packets are RELATED to the original connection. Without
RELATED, your machine never receives these error messages, which breaks path
MTU discovery and makes network debugging much harder.

---

## Default Deny vs Default Accept

This is the principle of least privilege applied to network traffic.

**Default deny** (the only sane production policy):
```
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
```

You build a whitelist. Every service that needs to be reachable gets an
explicit ACCEPT rule. Anything you forgot stays blocked. If someone adds a
new service to the machine without adding a firewall rule, the service is
unreachable. That is annoying, but safe. You notice and fix it.

**Default accept** (dangerous):
```
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
```

You build a blacklist. You try to block everything bad and hope you did not
forget anything. When someone installs MySQL on the box and it binds to
0.0.0.0:3306, it is immediately reachable from the entire internet because
you never added a rule to block it. You might not notice for months.

The difference between these two comes down to what happens when something
goes wrong. Default deny fails closed (the safe direction). Default accept
fails open (the dangerous direction). Services that are open to everybody are
common: according to the Unit 42 Cloud Threat Report, Volume 7 (Palo Alto
Networks, 2023), 75% of organizations have SSH exposed to the public internet
and 41% have a database such as MySQL or Redis exposed. The report adds that
exposed services are usually scanned and attacked within minutes.

### Default Deny and IPv6

An `inet` table applies its policy to IPv6 as well, and IPv6 depends on ICMP
more than IPv4 does. IPv4 finds the other machines on the local network with
ARP, which an IP firewall never sees. IPv6 does the same job with ICMPv6
messages, and those go through the INPUT chain like any other packet. If a
default-deny chain does not accept them, IPv6 stops working as soon as the
neighbor entries expire, including the ports you opened. The host needs at
least this rule:

```
icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
```

`fwrule harden -f nftables` writes it together with the ICMPv6 error messages.

The opposite mistake is just as easy to make. In an `inet` table with an ACCEPT
policy, `reject with icmp type port-unreachable` as the last rule closes IPv4
only. nft adds "if this is IPv4" to that rule by itself, so every IPv6 packet
passes it and is accepted. `reject with icmpx type port-unreachable`, or a plain
`reject`, covers both.

---

## Real-World Breaches

### Capital One (2019)

In March 2019, a former AWS employee exploited a Server-Side Request Forgery
(SSRF) vulnerability in a misconfigured WAF protecting Capital One's AWS
infrastructure. The WAF had an IAM role with excessive permissions, and the
firewall rules allowed the compromised instance to reach the EC2 metadata
service at 169.254.169.254. The attacker queried the metadata endpoint to
obtain temporary IAM credentials, used them to list the S3 buckets through
Tor, and copied the data straight from S3 through a VPN service.

No firewall on the WAF server could stop that last step. A single egress rule
would have kept the credentials out of reach:

```
-A OUTPUT -d 169.254.169.254/32 -j DROP
```

Impact: 100 million credit applications exposed, 140,000 Social Security
numbers, 80,000 bank account numbers. Capital One paid an $80 million fine
to the OCC and $190 million in settlements. (United States v. Paige A.
Thompson, Case No. CR19-159, W.D. Wash. 2019.)

### Imperva (2019)

In August 2019 Imperva disclosed that customer data of its Cloud WAF had been
stolen, in October 2018 as it later turned out. An internal compute instance on
AWS was reachable from the outside world, and it held an AWS API key. An
attacker compromised the instance, took the key, and used it to read a database
snapshot that had been made for testing. Imperva now puts new instances behind
its VPN by default.

This is the kind of hole `fwrule` flags as "overly permissive": a rule
matching source 0.0.0.0/0 on a port that should be restricted to an internal
subnet.

### NSA Guidance on IPsec VPN Gateways (U/OO/148259-20)

In July 2020 the National Security Agency published "Securing IPsec Virtual
Private Networks". VPN gateways tend to be directly accessible from the
internet, it says, and are prone to network scanning, brute force attacks, and
zero-day vulnerabilities. The first recommendation is to reduce that attack
surface with strict filter rules for ports, protocols, and addresses. The
companion guide "Configuring IPsec Virtual Private Networks" (U/OO/148260-20)
gets specific: let only UDP port 500, UDP port 4500, and ESP reach the gateway,
and where the addresses of the peers are known, accept traffic from those only.
A gateway that accepts everything on its public interface offers every service
it runs to the whole internet.

### Equifax (2017, CVE-2017-5638)

The root cause was an unpatched Apache Struts vulnerability, but the breach
was dramatically worsened by firewall and network failures. An expired SSL
certificate on a network monitoring device meant encrypted traffic inspection
stopped working for 19 months without anyone noticing. Misconfigured network
segmentation allowed the attacker to move laterally across systems for 76 days
after initial compromise, accessing 48 databases containing records of 147
million people. The combination of no patching, no monitoring, and no
segmentation turned a single web application vulnerability into one of the
largest data breaches in history. The eventual cost exceeded $1.4 billion.

### Docker/Kubernetes Default Networking

This is not a single breach but a widespread class of misconfiguration.
Docker's default bridge network inserts iptables rules directly into the
FORWARD chain and the nat table's PREROUTING chain. These rules bypass
host-level firewalls like UFW and firewalld, because Docker's rules are
evaluated before the host firewall's rules in the chain.

What this means in practice: you set up UFW on a Docker host and add rules
to block port 3306. Docker publishes a MySQL container on port 3306. UFW
reports the port as blocked. The port is actually open to the internet because
Docker's iptables rules in the FORWARD chain accept the traffic before it ever
reaches UFW's rules.

```
Packet arrives
     |
     v
PREROUTING (Docker DNAT rule matches, rewrites destination)
     |
     v
FORWARD chain
     |
     +-> Docker's ACCEPT rule fires here  <-- UFW never sees this packet
     |
     +-> UFW's rules (never reached)
```

Kubernetes has the same problem at scale. kube-proxy generates iptables or
nftables rules for every Service object. On a cluster with hundreds of
services, there can be thousands of generated rules that no human wrote or
reviewed. These rules interact with the host firewall in ways that are not
obvious from looking at either the Kubernetes configuration or the host
firewall configuration alone.

---

## Common Firewall Mistakes

These are the specific patterns `fwrule analyze` and `fwrule optimize` detect.
Each one maps to a function in `src/analyzer/conflict.v` or
`src/analyzer/optimizer.v`:

- **Shadowed rules** (`find_shadowed_rules`): A broad ACCEPT before a specific
  DENY makes the DENY unreachable. Severity: CRITICAL.

- **Missing conntrack** (`find_missing_conntrack`): No ESTABLISHED/RELATED rule
  means every packet walks the full chain. On a busy server, this is measurable
  in CPU. Severity: WARNING.

- **No rate limiting on SSH** (`find_missing_rate_limits`): Port 22 open with a
  plain ACCEPT. An attacker runs hydra with thousands of password attempts per
  minute. A limit of 3/minute with burst 5 makes brute force impractical. It
  should count each source address separately, as `fwrule harden` does it. One
  limit for everybody can be used up by a stranger, and then you are the one who
  cannot log in. A limited ACCEPT in front of a plain ACCEPT limits nothing, so
  it is reported too. So is `-p tcp -j ACCEPT`, which opens port 22 together
  with all the others. An ACCEPT in the OUTPUT chain or for the loopback
  interface lets nobody in from outside and is fine. Severity: WARNING.

- **Duplicate rules** (`find_duplicates`): Two rules with identical match
  criteria and the same action. The second one is dead weight that makes
  auditing harder. Rules that count packets, such as two equal rate limits, are
  not reported, because removing one changes what gets through. Severity:
  WARNING.

- **Contradictory rules** (`find_contradictions`): Two rules about the same
  addresses or ports overlap but have opposite actions (ACCEPT vs DROP). Might
  be intentional, but needs human review. The final default-deny rule is not
  reported against every ACCEPT in front of it. Severity: WARNING.

- **Default accept policy** (`find_default_accept`): The INPUT or FORWARD chain
  has an ACCEPT policy and does not end in a rule that drops the rest, so
  anything not explicitly blocked gets through. This is the single most common
  misconfiguration on internet-facing servers. A rule that accepts all traffic
  in one of these chains is reported as well, because it has the same effect.
  Either rule can also be in a chain that every packet is sent to by a jump
  without conditions, which is how older Red Hat firewalls were written.
  Severity: WARNING.

- **Redundant rules** (`find_redundant_rules`): A narrow rule with the same
  action as a broader rule that already covers it. Not a security risk, but
  clutter that obscures the actual policy. Severity: INFO.

- **Missing logging** (`find_missing_logging`): A chain with a DROP policy but
  no LOG rule. Dropped traffic generates no audit trail, which makes incident
  response and forensics significantly harder. Severity: INFO.
