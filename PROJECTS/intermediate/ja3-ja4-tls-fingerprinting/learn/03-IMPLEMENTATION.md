<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# JA3/JA4 TLS Fingerprinting: Implementation

This document walks the code. It follows one packet from the moment it is read off disk to the moment a row lands in the `alert` table, then pulls out the three patterns that make the engine safe on a hostile network. It names files and functions, never line numbers, so it stays correct as the code moves. Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) first for the map.

## A frame's journey, end to end

Run `tlsfp pcap traffic.pcapng --detect`. Here is what happens to one frame carrying a ClientHello.

### 1. The source yields a frame

`PcapFileSource::open` (in `pipeline/source.rs`) opens the capture and `next_frame` hands back a `RawFrame`: a timestamp in nanoseconds, the link type, and a borrowed byte slice. `SourceState::stage` copies each frame out of the reader's buffer first, because the reader needs that buffer back before it can move on. The copy goes into one buffer that every frame reuses, so reading a capture does not allocate per packet. A loop in the binary (`run_pcap` in `cli.rs`) pulls the frames and hands each one to `Pipeline::feed`.

### 2. Decode strips the lower layers

`decode_frame` (in `pipeline/decode.rs`) uses `etherparse` to peel off the Ethernet and IP headers. It returns a `Decoded` value: a `DecodedSegment` for TCP (with the four-tuple, the sequence number, the flags, and the payload), a `DecodedDatagram` for UDP, or a `Skip` if the frame is not something we fingerprint. Captures taken with a snap length hold only the start of each frame, so a TCP segment whose tail is missing still yields the bytes that are there, marked `clipped`. If the segment is a bare SYN, this is also where the TCP options are walked for JA4T, because JA4T reads the SYN itself, not the stream.

### 3. The flow table reassembles the stream

The segment's four-tuple becomes a `FlowKey`, and `FlowKey::from_pair` also returns a `Direction` so the two halves of the conversation stay separate. `FlowTable::visit` (in `pipeline/table.rs`) finds the entry for that key or starts one.

A four-tuple is not a connection, though. A client that has gone through its ports uses them again, and then a new connection arrives under an old key. So `Half` (in `pipeline/conversation.rs`) holds one `Stream` per connection. `Half::announce` opens a stream when a SYN names a start it has not seen before. `Half::join` does it for a connection whose SYN is not in the capture, when a segment starts with a hello or a request and no stream has a place for it. Most segments are from the middle of something, so `opened_by` (in `pipeline/tls.rs`) asks for more than the first byte of a record or the name of a method. `Half::stream_for` then picks the stream a segment falls into. The oldest unread one comes first, which is what keeps a forged SYN from diverting the segments of a handshake in progress. An HTTP connection that stands between two requests is an exception, because it may long be over. It only comes first with a segment that begins right where it stopped. The stream then calls `push(seq, payload)` on its `StreamReassembler`.

`StreamReassembler::push` (in `pipeline/flow.rs`) turns the sequence number into a position in the stream and hands the payload to `Reassembly::add` (in `reassembly.rs`), which is the careful part. It merges the payload with the contiguous run if it fills the gap, parks it if it arrives early, and leaves out every byte of it that has arrived before. It returns a `PushOutcome` telling the caller whether new contiguous bytes became available. The contiguous bytes are reachable through `data()`. This is what makes a ClientHello split across reordered segments parse: the parser only ever sees the clean, in-order stream.

### 4. The protocol layer recognizes a handshake

With fresh contiguous bytes available, `advance` (in `pipeline/tls.rs`) inspects the head of the stream and records what it is in a `StreamProtocol`. First bytes that open nothing mean one of two things to `sniff`. If a SYN announced them, this is a protocol nobody here reads, and the stream is ignored. Without a SYN they can be the middle of anything, so the stream counts as HTTP that has lost its place, and the next request on it is still read.

If the stream is TLS, `first_record` (in `parse/record.rs`) splits off the first record once all of it is there, and `TlsFlight::read` adds its payload to the handshake message that is still incomplete, if there is one. Every message that is complete now is dispatched: a ClientHello to `parse_client_hello`, a ServerHello to `parse_server_hello`, a Certificate to the certificate reader. `advance` returns how many bytes it is done with, and `StreamReassembler::skip` lets go of them. A record is therefore never looked at twice, however many follow it.

A cleartext stream that looks like HTTP is handed to `Requests` (in `pipeline/http.rs`), a small state machine that is either at a head, in a body, or lost. `Opening::of` judges by the first line whether something is a request at all. `Requests::advance` returns how many bytes it is done with as well. Here that can be more than have arrived, so an upload of a gigabyte is passed over as one number and `StreamReassembler::skip` moves on by it. After each head, `Requests::after` decides from the headers how long the body is. If they contradict each other the walk is lost, and it finds its way back at the next segment that starts with a request. It gets lost the same way after a head it cannot read, one that makes no sense or is longer than 64 KiB, and then `http_heads_unread` counts the request it had to give up.

The segments of the other direction matter here too. Each of them says how far its sender has received everything, and `Half::confirm` compares that with what the capture holds. A missing segment that has been confirmed is not coming any more, so `Stream::pick_up` goes on behind it. The same number says where a proxy's tunnel begins. A client starts its handshake once it has the whole answer to its `CONNECT`, so `Half::listen_again` reads the other side from the byte that the first segment of the handshake asks for.

### 5. The parser reads the ClientHello without copying

`parse_client_hello` (in `parse/hello.rs`) walks the message with a `Reader` (in `parse/reader.rs`), a cursor that does bounds-checked reads over the borrowed bytes. Every field, the legacy version, the cipher suites, the extensions, is returned as a slice or a small vector that borrows the original buffer (`ClientHello<'pkt>` carries the lifetime). A length that overruns the buffer returns `Err(ParseError)`; the parser never reads past the end. Convenience accessors like `server_name`, `alpn_protocol`, and `supported_groups` decode individual extensions on demand.

### 6. The fingerprint is computed

The parsed `ClientHello` goes to `ja3` (in `ja3.rs`) and `ja4` (in `ja4.rs`). Each strips GREASE, assembles its string, and hashes it, JA3 with MD5, JA4 with truncated SHA-256. [ALGORITHMS.md](./ALGORITHMS.md) gives the exact construction. The results, plus the SNI and ALPN, become a `StreamEvent::ClientHello`, which `event.rs` wraps with the addresses and timestamp into a `FingerprintEvent`. That is the value that leaves the engine.

### 7. The store judges and detects

Back in the binary, `Checks::run` (in `checks.rs`) hands the `FingerprintEvent` to `tlsfp-intel`. `IntelStore::match_event` runs the matcher (`matcher.rs`) over every fingerprint the event carries and returns a `MatchReport` for each that hit. `IntelStore::detect` opens a transaction and calls `detect::run` (in `detect.rs`), which:

1. looks up what the feeds say about the fingerprint and counts it in `sighting`,
2. turns the event into an `Observation` (in `history.rs`), if a client caused it and a rule can use it,
3. runs the six rules against the observations of this IP and this fingerprint inside the time window,
4. adds the observation to the history and any `Alert` it raised to the `alert` table, and commits, so they land atomically.

The questions a rule asks are small methods of `Observation`. `opening_syn` finds the SYN of a request's own connection, and `counterpart` finds the handshake or the request that went to the same server. `Observation::of` decides what "the same server" means: `server_name` brings the `Host` header and the SNI into one form, without the port, the case, and a leading `www.`, since a site that is asked for `example.com` in the clear often answers with `https://www.example.com`.

Every question is answered by an index and none by reading through the history. That matters for a sensor in front of a busy gateway: with 100,000 observations of one address on record, an event costs about what it costs with a thousand. `fp_rotation` and `monoculture` do have to count, so they first ask whether this identity is new here, and then whether the alert is out already.

`already_raised` keeps every rule from repeating itself, and it looks in the `alert` table, not in `observation`. The difference matters for `known_bad` when intelligence arrives late. A host that has been seen for weeks still raises the alert on its first connection after a feed starts to list its fingerprint. That rule asks for the fingerprint the feed lists, which `listed_as` picks from the hits. The JA4H that was seen can be a new one with every request.

### 8. The writer prints

The binary serializes the event and any reports and alerts, as a readable line or as JSON, and writes it to stdout. When nobody reads that any more, as after `| head`, the first write that fails ends the run, and `main.rs` does not call it an error. An event that the store could not match or record is still printed, but `Checks` has counted it, and at the end `Checks::conclude` turns that into an error. For `--report` the event goes to the `ReportBuilder` instead, which accumulates and prints one summary at the end. The frame is done.

```
RawFrame ─decode─> DecodedSegment ─push─> contiguous bytes ─parse─> ClientHello
   │                                                                     │
   │                                                              ja3()/ja4()
   │                                                                     ▼
   └──────────────────────────────────────────────────────> FingerprintEvent
                                                                         │
                                          match_event + detect (one txn) │
                                                                         ▼
                                                       MatchReport + Alert ─> stdout
```

## Pattern one: zero-copy, bounds-checked parsing

The engine parses hostile binary input, so the parsing strategy is the security strategy. Two choices carry the weight.

**Everything borrows.** `parse_client_hello` returns a `ClientHello<'pkt>` that holds slices into the original packet buffer. No field is copied out during parsing. This keeps the hot path allocation-free (the benchmarks in `benches/fingerprint.rs` show why that matters) and means a ClientHello with a hundred extensions costs no more memory than the packet it came in.

**Every read is bounds-checked, and overruns are errors, not panics.** The `Reader` is the only thing that advances through the bytes, and each of its reads checks the remaining length first. A truncated length field, an extension that claims more bytes than the record holds, a certificate that ends mid-OID: every one returns `Err(ParseError)`. The `parse/` tests feed exactly these malformed inputs and assert errors. Because the whole crate sets `unsafe_code = "forbid"` in `Cargo.toml`, there is no escape hatch by which a parser bug could become an out-of-bounds read. This is the structural answer to the Heartbleed class of bug discussed in [01-CONCEPTS.md](./01-CONCEPTS.md): in C the bug is a memory disclosure, here it is a `Result::Err`.

## Pattern two: bounded reassembly

`Reassembly` is where an adversary's input could grow without limit, whether it comes in TCP segments or in QUIC CRYPTO frames, so every dimension is capped by `ReassemblyLimits`:

- a ceiling on **contiguous bytes** kept per direction, so a single huge stream cannot grow forever,
- a ceiling on **parked out-of-order bytes**, so an attacker who sends segment 2 but never segment 1 cannot make the reassembler hold the gap open indefinitely,
- a cap on **parked segments**, so many tiny out-of-order segments cannot blow up the bookkeeping.

When a stream hits the first ceiling it is marked `capped()` and stops accepting more, rather than growing. A handshake message does not even get that far if its header already says that it is longer. At the pipeline level, `PipelineConfig` adds the bounds that hold for all flows together:

- **A cap on the number of flows, and an idle timeout.** `FlowTable::sweep` gives up every flow that has been silent for longer than the timeout, whenever that much capture time has passed. It spares the ones that can pause (`Flow::can_pause`), which are open and hold no buffers, because those can go on after any length of silence. A table that is full anyway gives up finished flows first and then the ones silent the longest, a sixteenth of the table at once, because finding them means looking at every flow.
- **A budget for all buffers.** The per-direction ceilings multiply by the number of flows, so `max_buffered_bytes` limits the sum. After every frame, `Pipeline::keep_to_budget` compares what the buffers hold with the budget and gives up the heaviest flows if it is too much. The sum counts the memory a buffer occupies, not the bytes in it, because a flood of one-byte segments occupies about a hundred times what it carries.

The counters show when a bound was hit. `tlsfp pcap --report --json` prints all of them, among them `streams_capped`, `segments_dropped`, and `flows_evicted_pressure`. The design principle: an adversarial capture must cost a *fixed, known* amount of memory, never an unbounded one. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) frames this as the threat model; this is where it is enforced.

## Pattern three: passive QUIC decryption

`quic.rs` is the most cryptographically involved part of the engine, and the comments in it are worth reading in full. The flow:

1. **Locate the Initial.** `InitialPacket::parse` finds an Initial packet inside a UDP datagram and reads the cleartext header fields: the version, the Destination Connection ID, the token. A connection ID longer than twenty bytes marks the packet as not the version we handle, and is rejected rather than misparsed. The first byte of half of all DNS queries looks like the one of a QUIC packet, so an unknown version only counts as one if the rest of the datagram fits QUIC as well.
2. **Derive the keys.** `InitialPacket::keys(side)` calls `InitialKeys::derive(dcid, version, side)`. The derivation is straight from RFC 9001 (v1) and RFC 9369 (v2): `HKDF-Extract` the connection ID under the version's salt, `HKDF-Expand-Label` to the secret of one side, `"client in"` or `"server in"`, then expand that to the AEAD key, the IV, and the header-protection key. Each version has a salt of its own, its own labels for those three, and its own type bits for an Initial, and `QuicVersion` keeps them together. Both sides use the connection ID of the client's first packet, so `QuicFlow::read` (in `pipeline/conversation.rs`) derives both sets of keys from it and keeps them for the packets that follow.
3. **Open the packet.** `InitialPacket::open` removes header protection, then runs the AEAD open. The tag check here is load-bearing: a passive observer cannot tell a client Initial from a server one by any cleartext field, but *only a packet that was protected under these keys will verify*. `QuicConnection::read` tries the keys of the client and then those of the server, and the ones that work identify the sender. A forged packet fails the tag under all of them and is dropped, never released to the parser.
4. **Reassemble the CRYPTO frames.** `walk_crypto_frames` iterates the decrypted frames, and each side has a `CryptoAssembler` that hands them, by offset, to the same `Reassembly` TCP uses (a QUIC ClientHello can span several Initial packets). `hello()` yields the message once it is complete: a ClientHello from the client, a ServerHello from the server.
5. **Fingerprint.** The assembled message goes through the same `ja4()` or `ja4s()` as on the TCP path, with `Transport::Quic`, producing a `q`-prefixed fingerprint.

The key-derivation code is pinned to the RFC test vectors: `client_initial_keys_match_rfc9001_appendix_a1`, `client_initial_keys_match_rfc9369_appendix_a`, and `server_initial_keys_match_rfc9001_and_rfc9369` derive the keys and assert them byte-for-byte against the published Appendix A values. [CONFORMANCE.md](./CONFORMANCE.md) records the boundaries of the QUIC support.

## How to read the codebase yourself

A productive order, given the journey above:

1. `parse/reader.rs`, then `parse/hello.rs`. The `Reader` is the whole safety story in one small file; `hello.rs` is the most important parse.
2. `ja4.rs`, then `ja3.rs`. The headline fingerprint, then the legacy one it replaced. Read them side by side to see the sort.
3. `reassembly.rs`, then `pipeline/flow.rs`. How bytes are put in order, and how sequence numbers become positions. The overlaps and the bounds are the interesting parts.
4. `pipeline/conversation.rs`, then `pipeline/table.rs`. How connections that share a four-tuple are told apart, and which flows are given up when room runs out.
5. `pipeline/http.rs`. How the next request on a connection is found. `tests/requests.rs` shows what can sit in between.
6. `pipeline/mod.rs`. The loop that ties the stages together, where `PipelineConfig` sets the bounds.
7. `quic.rs`. Save it for last; it is self-contained and the comments carry it.

Then cross to `tlsfp-intel`: `matcher.rs` for scoring, `detect.rs` for the rules, `history.rs` for what they compare with. Finally `tlsfp/src/cli.rs` to see it all wired.

## Where to go next

- [ALGORITHMS.md](./ALGORITHMS.md) opens up step 6 (and the QUIC key schedule of pattern three) in byte-level detail.
- [CONFORMANCE.md](./CONFORMANCE.md) records what every stage accepts, rejects, and is pinned to.
- [04-CHALLENGES.md](./04-CHALLENGES.md) suggests changes that will force you to understand these patterns by modifying them.
