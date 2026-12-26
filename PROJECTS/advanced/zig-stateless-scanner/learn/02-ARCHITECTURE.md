<!-- ©AngelaMos | 2026 -->
<!-- 02-ARCHITECTURE.md -->

# Architecture

zingela is two machines bolted together: a stateless line-rate transmit and receive core that owns the packet hot path, and a memory-safe control plane that parses your intent, paces the sending, and presents the results. This doc shows how they fit.

## The big picture

```
        you                       control plane                     data plane
   ------------      ------------------------------------      --------------------
   --target      ->  options.zig  ->  scancmd.zig               tx.zig  (transmit)
   --ports           check            find the way out     ->    rate-gate
   --rate            every            select backend             pull target
   --backend         option           launch engines             stamp frame
                                   |          \                   push to ring
                                   |           \                       |
                                   v            v                      v
                              output.zig     rx.zig  (receive)   packet_io.zig
                              dashboard        read frame          AF_XDP or
                              table            validate cookie     AF_PACKET or
                              NDJSON           classify            connect
                                   ^            dedup
                                   |            push the result
                                   +---------------+
```

The control plane never touches a raw socket in the hot loop. In the data plane, the transmit engine does not allocate after startup, and the receive engine only allocates to remember who has answered. That separation is what keeps the scanner both safe and fast.

## The stateless data flow

Follow one probe and its reply all the way through. This is the heart of the design.

```
  TRANSMIT                                            RECEIVE
  --------                                            -------
  targets.Engine.next()                               rawsock.Socket.recv()
     gives (ip, port)                                    reads a frame
        |                                                   |
        v                                                   v
  ratelimit token gate                                classify.classifyTcp()
        |                                                is it SYN-ACK / RST / ICMP?
        v                                                  |
  cookie.generate(ip,port,src,srcport)                     v
     = SipHash(4-tuple)                               cookie.seq() of the reply's
        |                                                own addresses and ports:
        v                                                ack == cookie + 1 ?
  template.stamp(frame, ip, port)                          |
     writes Eth+IP+TCP,                              yes --+-- no
     puts the low 32 bits of the                      |          |
     cookie in the TCP seq                            v          v
        |                                       dedup.insert   drop (stray/spoof)
        v                                          new port?
  packet_io submit + kick  ----- wire --->            |
                                                      v
                                                output.Results
```

Nothing links the left column to the right except arithmetic. The cookie written into the sequence number on transmit is the same cookie recomputed and checked on receive. There is no shared table, no correlation ID lookup, no per-probe memory. A reply that does not carry a valid cookie is discarded before it can pollute the results.

## The two engines

The transmit engine and the receive engine run as concurrent tasks launched with `io.concurrent` over Zig's `std.Io.Threaded`. This is not the old `async` keyword, which Zig removed, and it is not a future per probe. It is two long-lived workers.

The transmit engine runs hot. It asks the token bucket how many frames it may send, pulls that many targets from the address permutation, stamps each into a preallocated frame buffer, and hands it to the packet backend. After startup it does not allocate: the transmit ring is memory-mapped once, and per-packet scratch comes from a fixed buffer.

The receive engine reads frames from its own packet socket, classifies each as SYN-ACK, RST, or a relevant ICMP error, validates the cookie, deduplicates against a lockless open-addressed hash table so a port that answers twice is reported once, and pushes new results to the output side. That table is what grows during a scan, by 10 to 20 bytes per answer. Replies are sparse compared to probes, so the receive engine is far less hot than the transmit engine, which is why the backend design below can afford to be asymmetric.

Both engines account for what they lose, because a scanner that loses packets without saying so reports a wrong network. A frame counts as sent only when it has left the interface: after the last target the transmit engine keeps going until the backend has nothing queued. If the device takes no frame for five seconds, because the link went down for example, the scan ends, says how many frames never left, and exits with an error. On the other side the kernel counts every frame it had to drop because the receive buffer was full, and the scan prints that number. When the wait window closes, everything that has arrived by then is still read.

Results count as delivered only when they are written. With `--json` every result goes to standard output as it arrives and is not kept. If that fails, because the disk is full or the program at the other end of a pipe has gone, the scan stops sending, names the error and exits with status 1. A connect scan is just as strict about its targets: one that this machine could not even send to, for lack of a route or of a file descriptor, is counted as not probed instead of being listed as filtered.

## Finding the way out

An ordinary connection leaves four decisions to the kernel: which interface to use, which source address, which source MAC address, and which MAC address to send to. A raw frame has to carry the answers, so `nexthop.zig` collects them before the first probe:

```
  first address of the scan
        |
        v
  route.zig            ask the kernel for the route      interface, source address,
        |                                                gateway if there is one
        v
  netutil.zig          ask about the interface           is it up, is it Ethernet,
        |                                                what is its MAC address
        v
  arp.zig / ndp.zig    ask the next hop itself           its MAC address
```

Asking the kernel for a route gives the same answer an ordinary connection would get, policy routing included, which reading the main routing table would not. The first address speaks for the whole range, because the frame template holds a single destination MAC. A range on the local link would need a different one for every host, so a raw scan refuses it and points to `--connect`.

The answer from the next hop does a second job: it proves that frames leave this machine. Sending a frame and watching for it on a second packet socket would prove nothing, because the kernel gives packet sockets their copy of an outgoing frame before the driver sees it. An ARP reply can only come from the other end of the link. It does not prove that the network accepts raw IP frames, though. A hypervisor that answers ARP and drops everything else looks like a silent network, so a raw scan without a single answer ends with a hint to try `--connect`.

If the next hop does not answer, the interface is not Ethernet (a VPN tunnel, for example), or the capability is missing, then `--backend auto` continues with the connect scanner and says so. It does that only when every option on the command line also applies to a connect scan. A FIN scan with decoys that turned into complete TCP handshakes from your real address would be the opposite of what you asked for, so zingela stops instead.

## The backend ladder

The packet input and output path is chosen at runtime through one interface (`packet_io.zig`) with several implementations. The scanner core does not know or care which one is active.

```
  --backend auto  picks the first that works:

   1. AF_XDP zero-copy      fastest, driver-dependent          -Dxdp build
   2. AF_XDP with XDP_SKB   copy mode, works on more drivers    -Dxdp build
   3. AF_PACKET + TX_RING   universal, kernel-bypass TX ring    always built
      + QDISC_BYPASS        the v1 default, matches masscan-stock
   4. AF_PACKET sendto      plain, used by the ground-truth smoke
   5. connect scan          TCP via the OS stack, no raw needed  --connect
```

The AF_XDP path is asymmetric: it accelerates transmit and pairs with an `AF_PACKET` receive path. Replies are sparse, so this trades a few percent of theoretical receive throughput for a much simpler design with no receive-side steering or map wiring.

The first two rungs are one step. A socket that is bound without asking for a mode gets zero-copy where the driver supports it and copy mode everywhere else. There is a catch: on the Intel drivers `i40e`, `ixgbe` and `ice`, zero-copy needs an XDP program on the interface. Without one they accept a zero-copy socket and then refuse every send. zingela attaches no program, so it sends one empty wakeup right after the bind and opens the socket again in copy mode if that fails. Opening may also have to wait: the kernel needs a moment to take back the locked memory and the queue of a socket that was closed. `open` in `afxdp.zig` tries for up to a second, so a scan can follow directly on another one.

## The module map

| Module | Responsibility |
|---|---|
| `main.zig` | entry point: dispatch to a subcommand |
| `cli.zig` | help, the banner and version |
| `options.zig` | the table of options: what each one accepts and which commands honor it |
| `scancmd.zig` | the scan command: validate, find the way out, select backend, launch transmit and receive, drive output |
| `txcmd.zig` | the transmit-only blast command |
| `targets.zig` | the cyclic-group permutation engine, primitive-root finder, address and port picker, exclusion floor |
| `numtheory.zig` | modular exponentiation, primality, primitive-root testing for the permutation |
| `packet.zig` | wire-format headers, the RFC 1071 checksum (scalar and SIMD), OS-realistic SYN presets |
| `cookie.zig` | SipHash SYN-cookie generation and validation, IPv4 and IPv6 |
| `template.zig` | the SYN frame template that gets stamped per target |
| `ratelimit.zig` | the token-bucket pacer |
| `tx.zig` | the transmit engine |
| `rx.zig` | the receive engine |
| `classify.zig` | reply classification into open, closed, filtered |
| `dedup.zig` | the lockless open-addressed dedup table |
| `packet_io.zig` | the backend interface, with `afpacket.zig`, `afxdp.zig`, and `connect.zig` implementations |
| `udp.zig` | the UDP frame template, stamped per target like the SYN one |
| `payloads.zig` | the table of UDP probes that make a service answer |
| `service.zig` | the opt-in banner and service detection phase |
| `probe.zig` | what the banner phase sends to which port, and what an answer names |
| `stealth.zig` | the gated evasion features |
| `nftables.zig` | the packet filter rule that keeps the kernel from resetting our connections |
| `output.zig` | the live dashboard, results table, and NDJSON |
| `nexthop.zig` | the way out: interface, source address and next-hop MAC for a target |
| `route.zig`, `arp.zig`, `ndp.zig` | the kernel route lookup, and the IPv4 and IPv6 neighbor lookups |
| `netlink.zig` | netlink messages, which carry both the route lookup and the packet filter rule |
| `netutil.zig` | interface queries, address and port parsing, the monotonic clock |
| `rawsock.zig` | the receiving packet socket, its buffer and its drop counter |

## Why the split matters for safety

The 2003 SQL Slammer worm got in because SQL Server put the contents of a UDP packet into a buffer on the stack without checking how long they were. A scanner that parses replies by hand in C can make the same mistake. zingela builds and tests under Zig's ReleaseSafe mode first, where an out-of-bounds slice, an integer overflow, or a null dereference is a defined trap rather than silent memory corruption. The wire-format structs carry compile-time size assertions, every checksum and cookie is checked against a published test vector, and `zig build e2e` runs whole scans against real TCP/IP stacks inside a network namespace. The [implementation walkthrough](03-IMPLEMENTATION.md) shows where each of these guards lives.
