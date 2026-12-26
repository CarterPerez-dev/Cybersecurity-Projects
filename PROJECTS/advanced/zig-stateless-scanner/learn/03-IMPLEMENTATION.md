<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# Implementation Walkthrough

A guided tour of the code. It names functions and files, never line numbers, so it stays correct as the source moves. Read it with the source open beside you. For the byte-level and math-level details, follow the pointers into [MECHANICS.md](MECHANICS.md).

## Wire formats and the checksum: `packet.zig`

Everything the scanner puts on the wire starts here. The Ethernet, IPv4, TCP, UDP, and IPv6 headers are declared as `extern struct` so their field order and packing match the wire exactly, and each carries a compile-time size assertion so a mistaken field can never silently change the layout. Multi-byte fields are converted to network byte order explicitly at the point of writing, never left to chance.

The checksum lives in two functions. `checksum` is the scalar one's-complement sum from RFC 1071. `checksumSimd` is the same math over a vector accumulator for large buffers. Both are validated against the published RFC 1071 worked example. `tcpChecksum` and `tcpChecksum6` build the pseudo-header and run the sum over the TCP segment for IPv4 and IPv6. There is also `incrementalUpdate`, the RFC 1624 trick that patches a checksum when a single field changes without resumming the whole packet. The scanner itself does not call it: the headers it stamps are so short that summing them again takes a few nanoseconds.

`ScanType` and `OsProfile` encode the stealth variations. `ScanType.probeFlags` returns the TCP flag byte for a syn, fin, null, xmas, maimon, ack, or window scan. `OsProfile` describes the SYN of a real Linux, Windows, or macOS client, so that a fingerprint does not say scanner: `options` returns its TCP option bytes, `window` its window, and `ttl` its time to live, which is 128 on Windows and 64 on the others.

The `Addr` union is how one result path serves both address families: it holds either a `u32` for IPv4 or a `[16]u8` for IPv6, so the classification, output, and dedup code is written once.

## The cookie: `cookie.zig`

This is statelessness in about sixty lines. A `Cookie` is a 16-byte key, created from per-scan random entropy. `generate` packs the four-tuple into a small buffer and returns `std.hash.SipHash64(2, 4).toInt` over it, a full 64-bit hash. `seq` truncates that to the 32 bits that fit in a TCP sequence number. `validateSynAck` recomputes `seq` from the reply's addresses and ports and returns whether the acknowledgement equals `seq +% 1`, using wrapping addition because the cookie can be `0xFFFFFFFF` and a plain add would overflow-trap in a safe build. The classifier makes the same comparison itself, because the other scan types have to look at other fields.

The IPv6 variants `generate6`, `seq6`, and `validateSynAck6` do the same over 16-byte addresses. `udpSrcPort` reuses the hash to derive a per-target source port for UDP, so the reply's destination port itself carries validating information. A unit test reproduces the canonical SipHash empty-message vector, so the primitive is proven, not assumed.

## The address engine: `targets.zig` and `numtheory.zig`

`parseCidr` turns `192.0.2.0/24` into a `Range` of start and end addresses. `IpPicker.build` takes your ranges, subtracts every reserved block through `subtractReserved`, sorts what remains, and builds a cumulative-prefix index so that a flat integer can be mapped to a concrete address with a binary search in `IpPicker.at`. This is where `10.0.0.0/8` collapses to nothing: the reserved subtraction removes the whole private block.

`Engine6` works on a single range and needs no such index. Its `next` asks `isReserved6` about every address it draws. That table holds the IPv6 blocks and, written as `behind_nat64`, the IPv4 table once more: every reserved IPv4 block is also a prefix below `64:ff9b::/96`, so it only has to be translated once, at compile time.

`Engine` is the permutation. `Engine.init` computes the total size of the address-and-port space, finds the smallest prime above it with `numtheory.smallestPrimeAbove`, and picks a fresh primitive root with `numtheory.findPrimitiveRoot`. Note the difference from zmap here: zmap hardcodes a table of eleven prime and primitive-root pairs, while zingela computes the prime for the exact size of your scan at runtime, so a small scan gets a small group and wastes no iterations re-rolling out-of-range values. `Engine.next` advances the group with `numtheory.mulMod`, decodes the resulting element into an address and port through the picker, and returns one `Target`. `initShard` slices the group into contiguous arcs so several machines can share one scan by seed.

`numtheory.findPrimitiveRoot` is the interesting one. Rather than brute-force testing, it factors `prime - 1` with `distinctPrimeFactors` and, for each random candidate, checks with `isPrimitiveRoot` that no `modExp(candidate, (prime-1)/q, prime)` equals one. A candidate that passes generates the whole group. The math is in [MECHANICS.md](MECHANICS.md).

## Stamping frames: `template.zig`

`SynTemplate.init` builds a base frame once from a `Config` (source and destination MAC, source address and port, cookie, OS profile, scan type), laying down the Ethernet, IPv4, and TCP headers with everything that does not change between targets. `stamp` is the per-target hot function: it copies the base, writes the destination address and port, computes the cookie with `cookie.generate` and places its low 32 bits in the sequence field, and finishes with the IP and TCP checksums. `stampVariant` layers decoy source addresses on top for the stealth suite. `SynTemplate6` is the IPv6 counterpart.

An OS template has two more fields to fill, because zeros would give it away. In the signature database of the passive fingerprinter p0f, all three systems send an IP identification other than zero, and a TCP timestamp of zero is a quirk of its own. The identification takes 16 of the bits that the sequence number leaves over. The timestamp comes from a second keyed hash, over the two addresses only, so every port of a target sees the same value. Until March 2026 Linux did the same and added a millisecond clock on top. Newer kernels hash the ports as well. zingela leaves the clock out, so the value does not advance during a scan.

Probes that carry the ACK flag (the maimon, ack and window scans) hold the cookie twice, in the sequence field and in the acknowledgement field, because the two kinds of answer look in different places. A RST to such a probe takes its sequence number from the probe's acknowledgement field. An ICMP error quotes the start of the probe, and all a router has to quote of the TCP header is the first eight bytes: the ports and the sequence number. With the cookie in both fields, `classify.zig` can validate either answer.

## The command line: `options.zig`

`options.zig` is a table: the name of every option, the kind of value it takes, and the modes that honor it. `check` holds the arguments against that table before anything else happens and returns the first `Problem` it finds, which can be an unknown option, a repeated one, a missing or malformed value, or an option that the chosen mode would ignore. An option is either understood or refused, never skipped. A scanner that ignored `--rate=100` because it only knew `--rate 100` would run at its default of 10,000 packets per second, a hundred times faster than you asked.

The same table answers one more question. `unsuitable` tells whether a raw scan may fall back to connect(), or whether that would drop something you asked for.

## Finding the next hop: `nexthop.zig`, `route.zig`, `arp.zig`, `ndp.zig`

`Search.run` in `nexthop.zig` turns the first address of a scan into a `Path`: an interface, a source address and the MAC address of the next hop. `route.lookup` sends the kernel an `RTM_GETROUTE` request over netlink and reads the interface, the gateway and the preferred source address out of the reply. `netutil.linkNamed` checks that the interface is up and speaks Ethernet. `arp.resolve` and `ndp.resolve` build their request by hand and share `Socket.ask` in `rawsock.zig`, which sends it up to three times and waits half a second for each answer. Whatever you pin with `--iface`, `--src-ip`, `--gw-ip6` or `--gw-mac` replaces the value that was looked up. An interface pinned together with the next hop leaves nothing for the kernel to decide, so such a scan runs even if there is no route to the target. `Search.explain` puts every failure into a sentence that names the interface or address involved.

## Pacing: `ratelimit.zig`

`TokenBucket` is a nanosecond bank. `init` sets a per-token step in nanoseconds from your requested packets per second and a capacity for short bursts. `takeBatch` gets the current time, credits what has elapsed into the bank, and returns how many tokens the transmit engine may spend right now. If the answer is none, the engine sleeps for one step, which is how the sender stays at rate without busy-waiting. `refund` returns tokens when a send could not be completed, and `withJitter` adds the source of random gaps that the Poisson jitter mode uses instead of the bank. This is a genuine token bucket, distinct from masscan's proportional-feedback controller over a timestamp ring.

## The engines: `tx.zig` and `rx.zig`

`tx.zig` is the transmit loop: prime the bucket, take a batch of tokens, pull as many targets from the `Engine`, stamp them through the template, and place them in the backend's transmit ring before kicking the kernel to send. It allocates nothing after startup. In jitter mode `queueJittered` takes over from `queuePaced` and gives every probe a due time, the previous due time plus a random gap. Sleeping until a due time rather than for a gap keeps the average rate, because a sleep that runs too long shortens the next one. Both end in `drain`, which kicks the backend until nothing is queued, and a `Stall` ends any of them once no frame has moved for five seconds. That is how `run` can return the number of frames that really left.

`rx.zig` reads frames through a `rawsock.Socket` that is bound to one interface and one ethertype. `planDrain` keeps it listening while the transmit engine works and for the wait window after that. `recvQueued` then reads exactly the frames that were already waiting: a machine too busy to read them in time does not lose them, and a busy network cannot keep the scan alive.

Classification lives in `classify.zig`. `classifyTcp` inspects a received TCP segment and decides open, closed, or filtered, gated on a valid cookie so that only genuine replies count, and maps relevant ICMP errors to filtered. `classifyTcp6` does the same for IPv6, including ICMPv6 unreachables. Deduplication lives in `dedup.zig`: `Dedup.insert` mixes the key with an fmix64 finalizer and places it in an open-addressed table with linear probing. It returns whether that address and port were new, so each port is reported once.

## The backends: `packet_io.zig`, `afpacket.zig`, `afxdp.zig`, `connect.zig`

`packet_io.zig` defines the interface the transmit engine calls: `submit` queues a frame, `kick` hands the queue to the kernel, `pending` tells how many frames have not left yet, and `lost` how many the driver threw away. `afpacket.zig` implements it over an `AF_PACKET` socket with a memory-mapped `PACKET_TX_RING` and `PACKET_QDISC_BYPASS`, the universal path that needs no kernel modules. `afxdp.zig` implements the accelerated path over `AF_XDP` with its own user-memory region and rings, built only when `-Dxdp` is set. `connect.zig` is the unprivileged fallback: it makes raw non-blocking `connect` calls through `std.os.linux`, waits on them with `poll`, and reads the socket error to classify open, closed, or filtered. It has its own sized thread pool because a connect blocks a thread, so concurrency equals pool size.

This raw-socket approach is deliberate. The connect scanner drives non-blocking sockets and `poll` itself rather than going through the standard networking layer's connect-with-timeout, which `connect.zig` does not use for the scan path.

It matters when an error arrives. What the network has to say comes later, through the socket error. Apart from a refusal, an error that `connect` returns at once comes from the scanning machine, because there is no route for example, and then no SYN was ever sent. `connectOnce` therefore returns a `Probe`, which is either a state or the reason why the target was not probed, and the scan ends with the number of those and exit status 1. Only a shortage of file descriptors or socket memory can pass by itself: `workersFor` keeps the number of workers below the descriptor limit, and `connectProbe` tries again for twice the connect timeout before it gives up. The broadcast address of a local network fails in the same way as a missing route, but no single host could answer there, so those targets are only mentioned.

## UDP, service detection, stealth, and output

`payloads.zig` holds the compile-time table of UDP probes, and `udp.zig` stamps them into frames. `classifyUdp` in `classify.zig` reads the answers: an ICMP type-3 code-3 unreachable means closed, and silence is reported honestly as open-or-filtered because a UDP service may simply not answer a probe it does not recognize.

`service.zig` is the opt-in second phase. It answers a validated SYN-ACK itself and so completes the handshake without the kernel. `probeFor` in `probe.zig` decides what goes along with that ACK: an HTTP request on web ports, a TLS ClientHello on TLS ports, and nothing anywhere else, because services such as SSH and SMTP speak first. A connection that stays silent for half of its four seconds gets the HTTP request after all, which finds web servers on unusual ports. `followUpFor` leaves out ports 9100 to 9107: network printers listen there, and the request would come out on paper. TLS is recognized by the first bytes of the answer and never decrypted.

`run` in `service.zig` accepts new connections only until the wait window closes, and then ends as soon as the last open one has answered or used up its four seconds. The limit matters because a target can repeat its SYN-ACK for as long as it likes. If each repetition could open another connection, a single hostile host would keep the scan running forever.

The kernel knows nothing about these connections and would reset each one as soon as the SYN-ACK arrives. `nftables.zig` installs a rule that drops exactly those RSTs. It talks to the packet filter over netlink, with the capability zingela already holds. Running a program such as `iptables` instead would mean handing it that capability, and the caller's `PATH` would decide which program gets it. The rule lives in a table that belongs to the netlink socket, so the kernel removes it when the process ends, even when it is killed.

`stealth.zig` gathers the gated evasion features. `forgesSource` belongs to them: it looks up the route to the address given with `--src-ip`, and anything the kernel does not route to this machine needs `--authorized-scan`.

`output.zig` draws the truecolor live dashboard on standard error, and prints the results table or, with `--json`, NDJSON on standard output, so the visual and machine views never collide. `Results` takes every result. It either writes it out right away or keeps it for the table, and it remembers the first failure, which ends the scan. The `stopped` flag in `scancmd.zig` then cuts off the supply of targets and the waiting for answers.

## Where the proofs live

The unit tests sit in the same file as the code they check and run with `zig build test`. The checksum has its RFC vector, the cookie has its SipHash vector and a cookie-plus-one round trip, also for the cookie `0xFFFFFFFF` that is acknowledged by zero, the address engine has a bijection property test over a small space, and the dedup table has growth and collision tests.

`zig build e2e` runs the finished binary. `tests/netlab.py` builds a router and its targets out of network namespaces and veth pairs, and the tests scan them through the real kernel. This is where a wrong MAC address, a lost reply or a frame that never left shows up. `tests/test_install.py` and `tests/test_recipes.py` run the installer and the justfile with stand-ins for the network, the compiler and sudo. None of it needs root or touches your network. That is the repository rule: no code without proof.
