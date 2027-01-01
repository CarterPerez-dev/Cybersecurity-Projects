<!-- ©AngelaMos | 2026 -->
<!-- 02-ARCHITECTURE.md -->

# JA3/JA4 TLS Fingerprinting: Architecture

This document describes how the tool is put together: the three crates and why they are separate, the capture pipeline a frame flows through, the intelligence store that judges a fingerprint, and the threat model that shaped every bound. Read [01-CONCEPTS.md](./01-CONCEPTS.md) first; this assumes you know what the fingerprints are.

## The three-crate split

The project is one Cargo workspace with three crates in a strict dependency line. Nothing points backwards.

```
   ┌──────────────────────────────────────────────────────────┐
   │  tlsfp-core     the engine                                │
   │  parses TLS, reassembles TCP, decrypts QUIC, hashes.      │
   │  Depends on NOTHING that touches a network, a database,   │
   │  or an async runtime. Forbids `unsafe`. Fuzzable.         │
   └───────────────────────────┬──────────────────────────────┘
                               │  tlsfp-core::FingerprintEvent
   ┌───────────────────────────┴──────────────────────────────┐
   │  tlsfp-intel    the judgement                             │
   │  owns a bundled SQLite database. Matches a fingerprint    │
   │  to a verdict, runs the detection rules, records alerts.  │
   │  Synchronous on purpose. Depends only on tlsfp-core.      │
   └───────────────────────────┬──────────────────────────────┘
                               │  MatchReport + Alert
   ┌───────────────────────────┴──────────────────────────────┐
   │  tlsfp          the binary                                │
   │  the clap CLI and the axum web dashboard. Wires a packet  │
   │  source to the engine to the store to a writer.           │
   └──────────────────────────────────────────────────────────┘
```

The reason for the split is testability and blast radius. `tlsfp-core` has no I/O, so the entire fingerprinting engine runs byte-exact in unit tests against vendored captures, with no network, no clock, and no database to mock. It can be fuzzed in isolation, which matters because it parses hostile input. `tlsfp-intel` adds exactly one concern, persistence and judgement, and depends only on the engine's output type. The binary is the only crate that knows about interfaces, runtimes, and the terminal. A bug in the dashboard cannot reach the parser; a parser change cannot break the database schema.

## The capture pipeline

Inside `tlsfp-core`, a raw frame becomes a fingerprint by flowing through a fixed sequence of stages. Each stage is a separate module so it can be understood and tested alone.

```
  PacketSource          decode             flow reassembly        protocol            fingerprint
  ────────────          ──────             ───────────────        ────────            ───────────
  pcap file       ┌─> strip Ethernet  ┌─> StreamReassembler  ┌─> watch for a    ┌─> ja3()  ja4()
  pcapng file ────┤   strip IP         │   per (src,dst,      │   TLS record or  │   ja4h() ja4x()
  live (libpcap)  │   keep TCP segment │    sport,dport):     │   an HTTP head   │   ja4t()
  QUIC initial    └─> or UDP datagram  │    order, dedup,     │   in the         └─> StreamEvent
                                       │    resolve overlap,  │   contiguous          + addrs + ts
                      decode.rs        │    bound buffers     │   bytes              = FingerprintEvent
                                       │                      │
                      source.rs        └── flow.rs            └── tls.rs, http.rs   event.rs
```

**`source.rs`** abstracts where frames come from. `PcapFileSource` reads a file; the binary's `LiveSource` reads an interface. Both yield a `RawFrame` (a timestamp, a link type, and a byte slice). The engine does not know or care which it got.

**`decode.rs`** strips the link and network layers off a frame and yields either a TCP `DecodedSegment` or a UDP `DecodedDatagram`, or a `Skip` reason if the frame is not interesting. A TCP segment that the capture cut short still yields the bytes it kept, marked as clipped, so the tool can report the handshake it could not finish reading. This is also where the TCP SYN options are walked for JA4T, before reassembly, because JA4T reads the SYN itself, not the stream it opens.

**`flow.rs`** and **`reassembly.rs`** are the reassembly engine and the heart of the capture path. `flow.rs` follows one direction of one connection and turns sequence numbers, which start anywhere and wrap around, into positions in the stream. `reassembly.rs` puts the bytes at those positions in order. It maintains a contiguous byte buffer and a set of parked out-of-order parts, and when a part fills the gap before a parked run, the run is merged in. Where two parts overlap, the byte that came first stays, whether it was read already or is still parked. This is the stage that makes a ClientHello split across three reordered segments parse correctly, and it is the stage most carefully bounded against abuse (see the threat model below). QUIC uses the same `reassembly.rs`, because a CRYPTO frame says where it belongs just like a segment does.

**`conversation.rs`** and **`table.rs`** decide which connection a segment belongs to and how long it is remembered. The table is keyed by the four-tuple, but a four-tuple is not a connection: ports are reused, sometimes within seconds. Each entry therefore tells the connections on its four-tuple apart by the sequence number their SYN picked at random, or, for QUIC, by the keys that open their packets. A new connection is followed beside one whose handshake is still unread and does not replace it, so a SYN injected in the middle of a handshake does not hide it.

The SYN can also be missing. A capture filter that only keeps handshake records leaves it out, and a sensor that starts today meets connections that have been open for weeks. So a segment that begins with a hello or a request, nowhere near the sequence numbers known on its four-tuple, starts a connection as well. A connection the sensor joins in the middle is not judged by the first bytes it happens to see. It is read from its next request on, and `streams_headless` counts it.

How long a connection is silent says little. A browser keeps one open for minutes, and an upload can wait for a slow disk. So a silent minute only ends a flow that every side in the capture has closed, one that never got beyond its SYN, or one that stopped in the middle of something, because that one holds buffers. Every other flow costs an entry in the table and nothing else. It keeps that until a new flow needs the place, and it is read on where it stopped.

**`tls.rs`** watches each reassembled stream for something to fingerprint: a complete TLS handshake flight (ClientHello, ServerHello, Certificate) or a cleartext HTTP request. When it recognizes one, it parses it (`parse/`) and computes the fingerprint. TLS is read record by record, and a record is let go as soon as it was read. All that stays is the start of a handshake message that ends in a later record. A TLS connection has said everything it says in the clear once its handshake is read.

**`http.rs`** takes over when a stream turns out to be HTTP, because an HTTP connection is never done. A browser keeps its connections open, and a reverse proxy sends the requests of all its clients over a few of them. The next request begins where the body of the last one ends, so `http.rs` goes from head to head by the lengths the client declares. It never looks inside a body, which could hold something that looks like a request, and the body does not even have to be in the capture. After a `CONNECT` the stream becomes a tunnel, and what comes through it in either direction is read like a new stream, because it is usually a TLS handshake.

Web servers forgive a lot, and a client could hide from a sensor that does not. An empty line in front of a request would be enough. So `http.rs` takes what common servers take: whitespace before a request, lines that end without a CR, header lines without a colon, and methods nobody has heard of. What gives a request away is its first line, which has to end with an HTTP version. A method alone is not enough, because every line of an uploaded access log has one.

Requests can be missing from a capture that dropped packets. Waiting for them would silence a connection that lives for hours, so the engine goes on with the next request it can recognize. It knows that a missing segment will not come any more when the server has acknowledged it, or when more has piled up behind it than a gap may hold. `http_gaps` counts how often that happened. A request can also be there and still be unreadable, because its head makes no sense, is longer than 64 KiB, or never ends. It costs nothing but itself: the engine goes on with the next request in the same way, and `http_heads_unread` counts the one it gave up.

**`event.rs`** defines the output. A `StreamEvent` is the fingerprint plus its kind:

```rust
pub enum StreamEvent {
    ClientHello { ja3, ja4, sni, alpn, ... },
    ServerHello { ja3s, ja4s, ... },
    Certificate { ja4x },
    HttpRequest { ja4h, method, host, user_agent },
    TcpSyn     { ja4t },
    TcpSynAck  { ja4ts },
}
```

Wrapped with the source and destination addresses and a timestamp, it becomes a `FingerprintEvent`, the single type that crosses the boundary out of the engine. Everything downstream consumes `FingerprintEvent` and nothing else.

The QUIC path (`quic.rs`) is a parallel entry into the same fingerprint code. A UDP datagram on the QUIC path is parsed as a QUIC Initial. The first one of a client carries the Connection ID that the keys of both sides derive from. Every later packet is tried with the keys of the connections known on its four-tuple, and the one that opens it says which connection it belongs to and which side sent it. The CRYPTO frames of each side are reassembled into its hello, and that goes through the same `ja4()` or `ja4s()` as one that came over TCP, emerging with a `q` transport marker.

## The intelligence store

`tlsfp-intel` turns a `FingerprintEvent` into a judgement. It owns an embedded SQLite database, which is the right choice here: zero configuration, a single file, transactional, and able to support a dashboard reading while a sensor writes (it opens in WAL mode with a busy timeout for exactly that). The store is **synchronous**, deliberately. A lookup is one indexed query and a capture is a plain loop; wrapping that in an async runtime would add complexity and buy nothing. The async runtime lives only in the web server, where concurrent readers genuinely exist.

```
   FingerprintEvent
         │
         ▼
   ┌───────────────────────────────────────────────┐
   │  matcher.rs   exact lookup by (kind, value)    │
   │               + JA4 fuzzy match on the         │   intel_fingerprint
   │               (prefix, cipher-hash) columns    │   intel_source
   │               -> MatchReport (verdict, score)  │
   └───────────────────┬───────────────────────────┘
                       │
   ┌───────────────────┴───────────────────────────┐
   │  detect.rs    runs six rules, raising Alerts   │   alert
   │  history.rs   what the rules remember of       │   sighting
   │               earlier connections              │   observation
   │  signal.rs    the User-Agent / OS heuristics   │
   │               the mismatch rules read          │
   └────────────────────────────────────────────────┘
```

**Schema (`schema.rs`).** Versioned migrations build five tables:

- `intel_source` has one row per feed, with its license, and with a checksum if the feed is a bundled one.
- `intel_fingerprint` holds the fingerprints, with `part_a`/`part_b` columns precomputed for JA4 fuzzy matching. A feed can have one row per category for the same fingerprint, because malware often shares its TLS library with harmless programs.
- `sighting` counts how often each distinct fingerprint was seen. That is all `first_seen` and the prevalence in an alert need.
- `observation` holds what single clients showed: every SYN, every ClientHello, and every request that claims a browser or an operating system, each with the connection it came over and the server it asked for.
- `alert` holds every detection that fired.

The last three are the memory of the sensor. A client decides how much is written to them, so each one keeps its newest million rows and drops the oldest. For `observation` that is about 300 MB, and an hour of traffic with 280 observations a second. Analyzing the same capture again, or replaying it in a loop, adds no observations, because one connection at one moment is one row.

**Seeding (`seed.rs`).** Three feeds are compiled into the binary as CSV and loaded with no network call: abuse.ch SSLBL (97 malware JA3s, CC0), the Salesforce `osx-nix` JA3 list (157 benign client JA3s, BSD-3), and a small curated set (65 fingerprints). That makes 319 entries for 307 fingerprints, because twelve of them are in two feeds. The curated set covers C2 frameworks and malware, and the JA4 of today's browsers and of curl, Wget, Python, Go, and Node.js, nearly all of them computed from the handshakes in `testdata/clients`. Every row names its source in its reference, and `seeds/PROVENANCE.md` links them. Some fingerprints that reports print as those of Meterpreter or PoshC2 are what Windows 10 sends for any program that leaves TLS to it. The curated set files them under `os`, because filing them under malware would accuse every one of these programs.

A database outlives the program that filled it, and a row that has been corrected since must not go on accusing anybody there. So every bundled feed is on record with a checksum of its file. A program that opens the database and finds other bundled feeds than its own puts its own in their place. That is why `tlsfp intel seed` is needed once and not after every update. A database that was never seeded stays without the feeds. A command that only reads does not insist on the update. If it may not write to the database, or another process holds the lock for more than five seconds, it answers from the feeds and tables that are there. It warns that they are those of another version, and says why they stayed.

**Importing (`import.rs`).** FoxIO keeps a list of its own, `ja4plus-mapping.csv`. It is not bundled, because FoxIO's terms apply to it, so everybody gets it from FoxIO. The installer tries to, and this does it at any time:

```bash
curl -fsSLo ja4plus-mapping.csv https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv &&
    tlsfp intel import ja4plus-mapping.csv
```

```
imported 59 fingerprints from the 66 records of FoxIO ja4plus-mapping
  merged            3  repeat one of them
  invalid           1  do not have the shape of their kind, or stand in no column
  shared            7  belong to ordinary hosts as much as to malware
  unsupported       7  are of a kind that is not imported: ja4tscan
```

This is the list of December 2026, and it is a small one: some browsers, libraries, devices, and operating systems, and a few malware families. Afterwards `tlsfp intel stats` counts 65 entries for it. Six of the fingerprints have two, one for the malware and one for somebody harmless, and the points below say why. A record counts as malicious when it names malware. But people keep such a list by hand, for people who know how to read it. Taken literally, it accuses ordinary machines, so the importer reads it with some care:

- **A value has to have the shape of its kind.** One JA4H in the list is a character short. It could never match anything, and storing it would only look like knowledge. The same goes for a JA4 with letters where its counts belong, and for a JA4T with a window above 65535.
- **A remark is no proof.** The names of the program and the library decide about a record first, then what it says in `classification`, `tags`, or `category`. People write all kinds of things into `notes` and `comment`, so these come last, and a trojan or a botnet that is only mentioned there makes a match `suspicious` and not `malicious`. A remark takes an accusation back if it says `false positive`, or if it mentions malware and has one of the words `not`, `no`, `never`, `benign`, `clean`, or `harmless` in it. Then the match is `suspicious` as well. That is not every way to say no: `It isn't malware` changes nothing.
- **Only a plain text accuses.** A name or a classification accuses if it holds nothing but names of malware, words for malware, and a few words and marks that go with them, like `known malware stealer`, `Cobalt Strike 4.9`, or `malware: Emotet`. Any other one that mentions malware leaves a doubt about the record, whatever else it says. An exact match with such a record is `suspicious` and never `benign`, however many harmless programs have the same fingerprint, and only another record can make it `malicious`. `accusation_in` in `accusation.rs` applies this rule. The words stand above it, and the names in `MALICIOUS_PROGRAMS` in `import.rs`. The importer does not try to tell `not malware` from `malware, 45/61`. There are too many ways to say yes and no, and a wrong guess either calls a trojan harmless or accuses a harmless program. The price is a doubt about texts that are clear to any reader, such as `Emotet Epoch 5`, `Malware family:`, or `45 of 61 engines say malware`: a person has to look at them. And one such record about the fingerprint of a browser makes every browser that has it `suspicious`. An object or a list is one text too, so `{"malware": {"family": "Emotet"}}` reads `malware: family: Emotet` and accuses.
- **What counts as a mention.** Every word for malware and every name of it counts as a whole word, a name also with a version behind it, as in `Havoc0.7`. A name that ends in a digit needs a `v` or a blank in front of the version, as in `C2v4`, so `C25` is something else. One with six letters or more counts inside a longer word too, as in `TrojanDownloader`. And it counts with marks or digits between its letters, as in `Cobalt%20Strike`, if it begins where a word begins, so a `robot-network` is no botnet. `Malwarebytes` is no mention, and neither is a compound such as `anti-malware` or `non-malicious`. This has a price as well: BitRAT is in the word `bitrate`, so a harmless program with a note about one makes a match `suspicious`.
- **A column nobody knows is named.** FoxIO adds a column with every new method, and the next version of the list may call one by another name. The report then has a line `unknown` that counts what stands in such columns and says what they are called, so nobody takes half an import for a whole one. If a column occurs twice, every cell in it counts, for the verdict as well as for the label. Only if a JSON record has two fields with exactly the same name, the last one is all that a JSON parser hands on.
- **A scan is not a connection.** A JA4TScan is what FoxIO's scanner makes of a server. It sends one SYN, leaves the answer without a reply, and appends the pauses after which the server tries again. Whoever only watches sees clients that do reply, so this tool can never compute one. The part in front of the pauses is no substitute, because a server answers different clients differently. The list has two JA4TS for Cloudflare, one for clients on Windows and one for those on macOS and Unix.
- **The hosts around the malware are left out.** A malware record can also say how some server answered the malware, or what the TCP stack of the system looked like. Ordinary hosts have the same fingerprints. The JA4S listed for Sliver is the answer of nine servers in the browser session in `tls-handshake.pcapng`.
- **A JA4 belongs to a TLS library.** The list names IcedID for `t13d201100_2b729b4bf6f3_9e7b989ebec8` and Cobalt Strike for four more. All five offer the cipher suites that Microsoft documents as the defaults of Windows, two of them without the ones that use DHE, because this malware leaves TLS to Windows like most programs there. The importer files them under `os`, as the curated set does. Filed as malware, they would raise a `high` alert for every Windows machine with such a program. What gives such a hello away is the cipher list, and a JA4 has a section for that. A JA3 is one hash of everything and does not show it, so the importer takes none and counts them as `unsupported`.
- **A JA4H belongs to an HTTP library, unless it names cookies.** FoxIO lists two malware families by nothing but the headers of a request. For Darkgate it has `po10nn060000_cdb958d032b0`, a POST over HTTP/1.0 with `Host`, `Keep-Alive`, `Connection`, `User-Agent`, `Content-Type`, and `Content-Length`, in this order. That is what Synapse, a network library for Delphi and Free Pascal, writes for any program that leaves its settings alone. For the Lumma stealer it has `po11nn050000_d253db9d024b`, a POST with `Connection`, `Content-Type`, `User-Agent`, `Content-Length`, and `Host`. The list does not say whose library writes that one, but it takes no malware to use it. So each of the two gets a second row, for `any program with this HTTP library`, and a match is `suspicious`. The JA4H of IcedID has a third section, which hashes the names of the cookies. They are `__gads`, `__io`, `_ga`, `_gat`, `_gid`, and `_u`, and no library makes those up. That one stays `malicious`.
- **A JA4X belongs to the program that made the certificate.** Servers of Cobalt Strike are listed with `2166164053c1_2166164053c1_30d204a01551`. Those are written in Java, and this is the JA4X of every certificate that Java's `keytool` makes with its defaults and all six parts of a name, whatever server it is for. So `Java keytool` gets a second row here.
- **Malware and a harmless program can both be right.** The JA4 `t13d190900_9dc949149365_97f8aa674fd9` is listed for Go and for the Sliver implant, which is written in Go. They stay two rows, whichever was listed first, and a match is `suspicious` and names both. The same happens when a malware record names the library itself, or when a remark like `NOT Aegir` says who else has the fingerprint. What follows the `NOT`, in capitals or not, has to be written like a name for that. If it only could be one, as in `NOT curl` or `NOT Edge or Chrome`, nobody gets a second row, but a match is `suspicious` all the same. Only `NOT seen` and `NOT signed` name nobody, so `NOT seen since 2024` changes nothing. The curated set has a row for `keytool` and one for Synapse as well, so a lookup knows these two without the list.

A hash of a few header names keeps no secret. There are not many usual names, so somebody who tries them in every order finds the ones behind it. This prints the second section of the JA4H for Darkgate:

```bash
printf '%s' 'Host,Keep-Alive,Connection,User-Agent,Content-Type,Content-Length' | sha256sum | cut -c1-12
```

Many records list the same fingerprint. Within a category they become one row that names the programs, so a list that repeats itself still has one vote.

FoxIO publishes the whole list every time, so importing it again replaces the old copy. A list that arrived only in part would replace it as well, because its first rows look like a list. That is what the `&&` between the two commands is for: it imports nothing unless the download went through. The import also reports how many entries of the old copy the new one does not have, as `removed`. If that is most of them, the file is not the whole list. A file with nothing to import is refused, whether it is a table or JSON, and so is a table with a quote that is never closed, because the CSV reader would take the rows behind it for a part of that cell. A quote inside of a cell that is not written twice is refused as well, because a comma behind it would split the cell.

What is left is still only as good as the list. An ordinary program raises `known_bad` too if it has a fingerprint that is on record for malware as well, once per address and at `medium` severity. The alert names everybody the fingerprint may belong to, so look at the host and its User-Agent before you believe the worst of them.

**Do not depend on a feed.** The big public source of JA4 fingerprints was ja4db.com, FoxIO's database of about 100,000 records, and one address sent all of them as JSON to whoever asked. By December 2026 the site had moved behind an account that FoxIO has to approve, and that address answered with an error. A tool that had all its intelligence from there had none from one day to the next. Somebody else's feed can change its address, its format, or its terms at any time. So bundle what its license lets you bundle, treat a download as an extra that may fail, and tell the user what to do when it does.

Whoever kept a dump of the database can still import it. `intel import` recognizes the records by the names of their fields, such as `ja4_fingerprint`. A dump can be a part of the whole, so a fingerprint that it does not list stays as it is on record. What it says about the others replaces what ja4db said before, which lets a newer dump correct an older one. The price is that the parts of one dump have to be joined before the import. If one part lists a fingerprint for Firefox and the next one lists it for malware, the second import would take the row of Firefox away, and the one that is left would accuse everybody who uses Firefox. The report counts such a row as `removed`. This joins two parts:

```bash
jq -s add part1.json part2.json | tlsfp intel import -
```

Records of ja4db that a database holds already are filed by these rules as well, without the dump. A migration does that when the database is opened. It has less to go by than an import: the database does not have the TLS library of a record, nor does it say whether a label is the name of a program or of a device, and the field that made a record malware is often missing. So the migration accuses less. A hello of malware always gets a second row, for `any program with this TLS library`. A label only counts if it has a name of malware in it that no device or system has as well. A television called LG C2 is therefore not taken for a command and control server, and a harmless row called Trojan Remover stays harmless. What stands in parentheses behind a label is a system and accuses nobody. A row on record as malware stays that way only if its label is as plain as the name of a program has to be, and if the note does not take that back. Otherwise a match is `suspicious`. It is never `benign`, whatever the note says, because another field may have said more. A row on record as harmless becomes `suspicious` if its note mentions malware, as in a new import, but a User-Agent, which the database keeps in the same column, accuses nobody. No such row has a note with a word like `trojan` in it, so where that word stands, as in `Trojan-Remover/6.9`, it is a User-Agent. The same goes for a text that begins like one, with a name and a version as in `CobaltStrikeScan/1.0`. HTTP, TLS, and SSL are no such names, so `HTTP/2 beacon of CobaltStrike` is a note. The migration knows no other protocol: it takes `TCP/443 beacon of CobaltStrike` for a User-Agent, and that row stays harmless.

**Matching (`matcher.rs`).** An exact match is a single indexed lookup, and when there is one, it alone decides the verdict. A client's full JA4 is often in no feed while a close relative is, so a JA4 is also looked up by its parts:

- A stored JA4 with the same prefix and the same cipher hash most likely belongs to another version of the same program. Such a near match can make a fingerprint benign or suspicious, but never malicious.
- A stored JA4 that shares only the cipher hash says that two clients use the same TLS library, or that one copied the other's cipher list. It is shown as context and has no say in the verdict.

A JA4H is matched by its leading sections as well, because FoxIO publishes malware JA4H without the sections that depend on a user's cookies. A JA4T is found whether the feed writes a missing part as `00` or as `0`, because FoxIO's own tools do not agree on that.

The hits are scored into a `MatchReport` with a threat score and a confidence, the two numbers the rest of the tool acts on. The threat score is the share of the entries that accuse, and a doubt or a dual-use tool counts half. `from_hits` in `model.rs` sees to it that no majority hides what the others say:

- If an exact match has harmless entries as well as others, it scores between 0.25 and 0.75 and is `suspicious`, however many there are of either kind.
- A doubt never lowers the score, so an entry that accuses plainly says as much with a doubtful one beside it as without.

In a near match the entries only vote. Four harmless ones outvote one for malware there, and two outvote a doubt. Otherwise a single sample of malware that looks like Chrome would make every new version of Chrome `suspicious`.

**Detection (`detect.rs`, `history.rs`, and `signal.rs`).** Each event passes six rules and is then added to the history, all inside one transaction so the event and any alerts it raises commit together:

| Rule | Fires when | Severity |
|------|-----------|----------|
| `known_bad` | the lookup says malicious or suspicious, once per address and listed fingerprint | high for malicious, medium for suspicious |
| `ua_mismatch` | a request claims a browser, and a handshake of the same IP with the same server belongs to a known script or tool (**the headline**) | high |
| `os_mismatch` | the OS a request claims disagrees with the SYN of its own connection | medium |
| `first_seen` | this fingerprint has never been observed before | info |
| `fp_rotation` | one IP has shown more than five client identities within an hour | medium |
| `monoculture` | one JA4 that is no known browser has appeared from more than ten IPs within an hour | medium |

An alert can also hold `low` and `critical`, but no rule raises them. `high` is the severity to page somebody for.

The mismatch rules (`ua_mismatch`, `os_mismatch`) are the ones that catch evasion, and they are why the store keeps a memory: a claim and the handshake it contradicts are never the same packet. `signal.rs` holds the heuristics they read, for example that a Windows TCP stack and a Linux one differ in their SYN options, so a JA4T can be checked against a `User-Agent` that claims Windows.

What makes such a rule useful is less what it compares than what it leaves alone:

- **A pair has to belong together.** An IP is not a client. It can be a NAT gateway with a hundred machines behind it, or one machine that runs curl and a browser side by side. `os_mismatch` therefore compares a request only with the SYN that opened its own connection, found by the ports. `ua_mismatch` has to cross connections, because a cleartext request and a handshake never share one outside a proxy tunnel. It takes a handshake with the same server, which means the same name in the `Host` header and the SNI, or the same address if one of the two gave no name.
- **Time has two ends.** The rules look one hour back and one hour ahead of an event, in capture time. All captures go into one database, private addresses repeat from one network to the next, and nothing says that captures are analyzed in the order they were taken. Without the second end, a handshake from 2019 would be compared with a User-Agent from 2023.
- **A shared handshake accuses nobody.** The bundled feeds list three JA3 hashes both as malware and as Google Chrome. A client that sends one of them raises `known_bad`, at medium severity. But it does not contradict a User-Agent of Chrome, and many machines are expected to send it. So `ua_mismatch` and `monoculture` only count a handshake that no feed lists for a browser.
- **A doubt makes nobody a liar.** An entry that only leaves a doubt can be about a browser this tool does not know by name, and some of those, such as Vivaldi, send the User-Agent of Chrome to nearly every site. So `ua_mismatch` needs an entry that names a script or a library it knows, or one that is plainly malware or a tool. A doubtful one alone raises `known_bad` at medium severity, and a person looks at it.
- **Software has more than one fingerprint.** A browser changes its JA4 with the server name, the protocol, and a resumed session, and sends a different JA4H for every kind of request. Loading one small page took Chromium 141 six of them. So `fp_rotation` counts what one program keeps: the cipher list of its JA4, and the JA4T of its operating system.
- **Many machines run the same software.** Eleven servers behind the same load balancer product answer alike, and every PC with the same Windows has the same JA4T. `monoculture` looks at the JA4 of clients and at nothing else, and not at a JA4 the feeds know as a browser or an application. A scripting library does count, because its name says nothing about the program built on it. Browsers get a new version every few weeks, and no feed keeps up with that. A JA4 that no feed lists and that comes near one of a browser is therefore left alone as well.
- **Saying it once is enough.** A client that lies once lies on every connection. An alert with the same rule, IP, and fingerprint is not raised again within the hour. For `known_bad` the fingerprint is the one a feed lists, not the one that was seen, because the JA4H of the same bot changes with the value of every cookie.

Three limits follow from the design. `ua_mismatch` can only recognize what the database has a name for. A developer who opens a site in a browser and also requests it with curl looks exactly like a script that lies. And `monoculture` has nothing to say about a toolkit that copies the handshake of a browser.

**Sharing the file.** Two sensors on two interfaces, a dashboard, and a feed import can all use one database at the same time. Three settings in `IntelStore` make that work:

- Every transaction that writes begins `IMMEDIATE`, which means it asks for the write lock first and waits up to five seconds for it. A transaction that starts by reading and writes later, as detection does, would otherwise fail at once whenever another process wrote in between, and SQLite does not apply the busy timeout to that case.
- Migrations run under the same lock and read the schema version again once they hold it, so two processes that open a new file together do not both create the tables.
- Commits do not wait for the disk (`synchronous = NORMAL`). With one commit per fingerprint, waiting would limit the sensor to a few dozen fingerprints per second. The price is that a power cut can lose the last few commits. It cannot corrupt the file.

**Reading without the right to write.** The database of a sensor that runs as root belongs to root, and everybody else may only read it. SQLite makes that harder than it sounds. In WAL mode, a reader needs two files next to the database, `-wal` and `-shm`. They are there while the sensor runs and gone once it has ended, and then SQLite creates them for the reader. In a folder of root it cannot, and the reader gets an error. In a folder where others may create files it can, and that is worse: the two files belong to the reader and stay behind, the sensor cannot write to them, and it does not start any more until somebody deletes them.

`IntelReader::open` therefore looks before it reads. The two files tell `connect_to_read` (in `resting.rs`) which of three cases it has:

- **There is no `-wal`, or nothing in it and no `-shm` next to it.** Nobody has the database open, and everything is in the database itself. SQLite opens the file as `immutable`, without locks and without other files.
- **There are both.** A sensor has the database open, so the reader reads beside it, with locks like everybody else.
- **There is a `-wal` with something in it and no `-shm`.** Nobody has the database open, but its latest rows are only in the log. This is what you get if you copy `intel.db` and `intel.db-wal` of a running sensor. The `-shm` holds nothing but an index of the log, so SQLite builds that index in its own memory and reads both files without locks (`vfs=unix-none` and `locking_mode=EXCLUSIVE`).

A sensor can start or end at any moment, so the order matters:

- The last connection to a database deletes both files when it closes, but only if nobody else has a lock on the database. So a first connection takes that lock before anybody looks, and keeps it until the second one, which will answer, has read something. A sensor that ends in between leaves its files where they are.
- The first connection must not create the files itself. It has the setting `SQLITE_DBCONFIG_RESET_DATABASE`, with which SQLite takes any database for an empty one and makes no log for it. The reader of a lone `-wal` begins with the same setting, in case somebody takes the log away at that moment.
- A sensor that is just starting may have made the `-shm` and not filled it yet. With `readonly_shm` the reader does not fill it either. It gets an error and tries again a moment later.
- An empty `-wal` without a `-shm` is not opened at all. SQLite gives an empty log the permissions of the database when it opens it, so whoever reads a file with mode 444 that way would write-protect the log of the next sensor.

Reading without locks is only safe as long as nobody writes, and that is known only afterwards. So `ask` is the only method of an `IntelReader` that reads anything, and no command can get around it. Once there is an answer, it compares the database and its log with what `RestingFile` remembers of them, and looks for a `-shm` again. If somebody has written, the answer can be a mixture of old and new, or an error that calls the database damaged although it is not. Then `ask` opens the file anew and asks again. If that goes on for more than five seconds, it reports an error and never the mixture. This is also why a dashboard can start before its sensor and still shows every alert. `IntelStore`, which the owner of a database works with, has an `ask` as well. Both put one question into one transaction, so the numbers of `tlsfp intel stats` are all about the same state, even if an import ends between two of them.

Detection has to record what it sees, so `--detect` and `serve --replay` need more. `IntelStore::open` finds out whether it may write before the first packet is read, and before it runs any statement, because even that could create the two files. A command that may not write ends with an error that names the file. `--report` goes on without the rules and says in its `alerts` section that none of them ran. In the JSON, `checked` is `false` there.

## The binary: CLI and dashboard

`tlsfp` is the only crate that touches the outside world.

- **`cli.rs`** is the clap command tree: `pcap`, `live`, `serve`, and the `intel` subcommands. It owns the streaming output, the JSON serialization, and the wiring of a source to the engine to the store.
- **`checks.rs`** opens the store for every command and runs each event through it. A lookup or a detection that fails, because the disk is full or another process holds the lock for too long, does not end the run. It is logged and counted, and `pcap` and `live` end with status 1, so that nobody takes an incomplete result for a clean one. A report counts the two apart: failed lookups stand in its `intelligence` section, failed detections in its `alerts` section, and in the JSON they are `failed_lookups` and `failed_detections`. A host with no event that the rules could check is listed with `alerts not checked` and not with `0 alert(s)`.
- **`live.rs`** runs libpcap on a dedicated OS thread and bridges it to an async consumer, because libpcap's blocking read cannot be safely driven from inside the async runtime. It needs one capability, `cap_net_raw`, and leaves the granting to `setcap`. Nothing in the binary gives up privileges, so under `sudo` everything it does, from parsing packets to writing the database, is done by root.
- **`report.rs`** is the forensic `--report` builder. Instead of streaming one line per event, it accumulates an in-process picture of every endpoint, fingerprint, and miss, then prints one ranked summary, folding in intelligence and detection automatically whenever a database is present.
- **`serve.rs`** is the axum dashboard. It serves the built frontend assets, or a page that says how to build them if there are none, and streams events and alerts to the browser over Server-Sent Events. The live feed has three sources: a replayed capture file (paced, optionally looping), a live interface, or, by default, a tail of the database so a separate `tlsfp live --detect` sensor surfaces in the browser. `/api/alerts` serves the latest alerts, and `?rules=known_bad,ua_mismatch` narrows them to the named rules, which is how the anomaly panel finds a rare alert behind thousands of `first_seen` ones.
- **`shutdown.rs`** listens for the two signals that ask `live` and `serve` to end, ctrl-c and SIGTERM. A container needs the second: its first process never gets a signal it does not listen for, and Docker would kill it after ten seconds.

```
   tlsfp live --detect ──writes──> intel.db <──tails── tlsfp serve ──SSE──> browser
                                   (WAL mode lets the reader and writer share the file)
```

This is the deployment shape the WAL mode and busy timeout exist for: a headless sensor writing alerts into the database on one process, and a dashboard reading them out on another, against the same file, without either blocking the other.

## The threat model

A passive sensor processes input chosen entirely by an adversary. Anyone on the monitored network can send it any bytes. The architecture treats every input as hostile and bounds every cost.

**What the tool defends against:**

- **Malformed packets.** Every parser in the engine returns a typed error on bad input and never reads out of bounds, because the engine forbids `unsafe`. A truncated length, an extension that claims more bytes than the record holds, a certificate that ends mid-field: all are errors, not crashes. The JA4X parser walks the most hostile format (X.509 DER), so a property test feeds it thousands of damaged certificates.
- **Memory exhaustion via the flow table.** An attacker who opens millions of flows, or sends segments with a gap that never fills, would grow an unbounded reassembler without limit. The flow table has a hard cap on tracked flows, an idle timeout for every flow that is closed or stops in the middle of something, and per-direction ceilings on both contiguous and parked-out-of-order bytes. Because those ceilings multiply by the number of flows, all buffers together also share one budget of 64 MiB, and the flows that hold the most are given up first when it runs out. With both flow tables full, two connections on every flow, and all buffers full, a release build on Linux held about 270 MiB. The cost of an adversarial capture is fixed and survivable.
- **Handshakes in crumbs.** A sender can cut a handshake message into records of one byte, or announce one of 16 MiB. Each record is read once and then let go, so ten thousand of them cost ten thousand times what one costs and no more. A message that claims to be longer than a stream may hold ends the stream at once, and `streams_capped` counts it.
- **A flood of new flows.** A port scan or a SYN flood fills the table within seconds, and choosing a flow to give up means looking at all of them. The table therefore gives up a sixteenth of its flows at a time, so a new flow in a full table costs a few microseconds and not a scan of 65,536 entries. The `full_table` benchmark measures it.
- **Filling the disk.** What a client sends ends up in the database, so the tables of the history have a largest size, and a row does too: a User-Agent is cut after 512 characters, and a server name longer than DNS allows is no name.
- **A list that is no list.** The installer imports whatever answers at the address of FoxIO's list, up to 1 MiB. That is little, but a column name can take up half of it, above a quarter of a million rows in the other half, and a copy of the name for each of them would take 137 GB. So the importer reads one record at a time, works out once what it says about all of its fingerprints, and keeps no more than 200 characters of a name and 512 of a remark.
- **Text that attacks the reader.** A server name, a `Host`, a `User-Agent`, and the label of an imported feed can hold any character. Printed as they are, a line feed would forge a line of output and an escape sequence could clear the screen above it. `Printable` in `tlsfp-core` prints every character that would not show up as itself as its code, and everything the binary prints as text goes through it.
- **Injected packets that hide a handshake.** Anyone on the link can forge a SYN for a connection in progress. If the sensor took it for a new connection and started over, one packet would make it miss the handshake. It follows the newcomer beside the unread handshake instead, and further SYNs only replace each other. A forged hello gets no further than a forged SYN.
- **Bytes sent twice with different content.** Operating systems do not agree on which copy of an overlapping byte they keep, and a sender can use that to show the sensor one handshake and the server another. The sensor cannot know what the server read, but it keeps to one rule without exception: the first copy of a byte counts, over TCP and over QUIC, in the buffer and while it is parked.
- **A QUIC decryption that releases unverified plaintext.** The QUIC path verifies the AEAD tag before trusting the decrypted CRYPTO frames, so a forged Initial fails the tag and is dropped rather than feeding garbage to the parser.

**What the tool explicitly does not do:**

- **It does not decrypt application data.** It reads only what is plaintext on the wire: the handshake, the cleartext HTTP head, the QUIC Initial. It never has a private key and never sees TLS-1.3 certificates or HTTP/2 headers, which are encrypted.
- **It does not attribute.** A fingerprint identifies a toolchain, not an actor. A `known_bad` hit means "this came from a known-suspicious toolchain," not "this is attacker X." The standing reminder is the client side of Cobalt Strike: it uses the TLS socket Windows provides, so its JA3 is that of ordinary Windows software, and the bundled feed files it under `os`.
- **It does not actively probe.** It sends nothing. A target cannot detect the sensor by watching for scans, because there are none.

## Where to go next

- [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) traces one frame all the way through this architecture, from `decode.rs` to a row in the `alert` table.
- [ALGORITHMS.md](./ALGORITHMS.md) opens up the fingerprint stage: the exact byte construction of each hash and the QUIC key schedule.
- [CONFORMANCE.md](./CONFORMANCE.md) records the published vector each stage is pinned to and every deliberate boundary.
