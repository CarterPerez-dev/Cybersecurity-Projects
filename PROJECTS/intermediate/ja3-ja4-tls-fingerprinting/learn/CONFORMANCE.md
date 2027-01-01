<!-- ©AngelaMos | 2026 -->
<!-- CONFORMANCE.md -->

# JA3/JA4 TLS Fingerprinting: Conformance

A fingerprint is only useful if it agrees with everyone else's. A JA4 this tool computes must equal the JA4 FoxIO's reference implementation computes for the same handshake, or a hash on a shared feed means nothing. This document states exactly what each fingerprint conforms to, the published vector it is pinned to in the test suite, and every place the tool deliberately narrows its scope. Where it says "pinned," there is a known-answer test that fails if the output drifts.

## Reference specifications

| Fingerprint | Authority | Document |
|-------------|-----------|----------|
| JA3 / JA3S | Salesforce (2017, JA3S 2018) | [TLS Fingerprinting with JA3 and JA3S](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/) |
| JA4 / JA4S | FoxIO (2023) | [JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md), [JA4S](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4S.png) |
| JA4H | FoxIO | [JA4H](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4H.md) |
| JA4X | FoxIO | [JA4X](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4X.png) |
| JA4T / JA4TS | FoxIO | [JA4T](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4T.png) |
| GREASE handling | IETF | [RFC 8701](https://www.rfc-editor.org/rfc/rfc8701.html) |
| QUIC v1 keys | IETF | [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) Section 5.2, Appendix A |
| QUIC v2 keys | IETF | [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html) Section 3.3.1, Appendix A |

JA3 and the JA4 client fingerprint are free to use. The rest of the JA4+ suite is patent pending and licensed under the FoxIO License 1.1, which only covers non-commercial use. This code is an independent implementation under the AGPL 3.0, and that does not lift FoxIO's terms: both apply. [`NOTICE.md`](../NOTICE.md) says what that means for you.

## Per-fingerprint conformance

### JA3 / JA3S

- **Conforms to** the original Salesforce field order and the MD5 of the comma-joined decimal fields.
- **Pinned to** the examples Salesforce publishes, in `tests/ja3.rs`. Each test builds a hello and checks the string and its MD5. `end_to_end_matches_salesforce_vector_one` produces `ada70206e40642a3e4461f35503241d5`, `end_to_end_matches_salesforce_vector_two` covers empty fields, and `end_to_end_matches_the_salesforce_server_string` covers JA3S. For a real handshake, `tls_alpn_h2_has_the_ja3_and_the_ja3s_wireshark_computes` in `tests/pipeline.rs` holds the values Wireshark computes for `tls-alpn-h2.pcap`.
- **A known disagreement.** For its JA3S example `769,47,65281-0-11-35-5-16`, the Salesforce post prints the hash `4835b19f14997673071435cb321f5445`. The MD5 of that string is `836ce314215654b5b1f85f97c73e506f`, and that is what this tool computes.
- **Scope.** Computed from the ClientHello and ServerHello. GREASE is stripped per RFC 8701. JA3 is retained despite being unstable on modern browsers because the public malware feeds are expressed in it; see [01-CONCEPTS.md](./01-CONCEPTS.md).

### JA4 / JA4S

- **Conforms to** the FoxIO JA4 construction: a 10-character readable prefix, a truncated-SHA-256 of the sorted cipher list, and a truncated-SHA-256 of the sorted extension list with SNI and ALPN removed and the signature algorithms appended in original order.
- **Pinned to** the FoxIO section vectors in `ja4.rs`: the cipher section `8daaf6152771` and the extension section `e5627efa2ab1`, which together with the prefix form the canonical `t13d1516h2_8daaf6152771_e5627efa2ab1`. In `hash.rs`, which hashes the sections of every JA4 family member, an empty section is pinned to the zero hash `000000000000` (`empty_input_is_the_zero_hash`), and the truncation is asserted to be exactly 12 hex characters (`truncation_is_twelve_hex_chars`).
- **A known disagreement.** Google Chrome 154 puts a GREASE value in front of its signature algorithms when it connects over TCP. FoxIO's specification says to ignore GREASE wherever it turns up, and this tool and FoxIO's Python script do. FoxIO's Rust tool and Wireshark 4.4 leave the value in, so their JA4 of this browser has another last section on nearly every connection. `testdata/clients/browsers.pcap` holds such handshakes, and `the_bundled_feeds_name_the_clients_in_use_today` in `tests/clients.rs` of `tlsfp-intel` checks them.
- **Scope.** Both the hashed and the raw form are produced; the CLI prints the hashed form and exposes the raw form under `--json`. The version word is taken from `supported_versions`, not the frozen legacy field. JA4S hashes server extensions in wire order, not sorted.

### JA4H

- **Conforms to** the FoxIO JA4H construction, computed for every cleartext HTTP request on a connection. Bodies are passed over by the lengths the client declares (RFC 9112 Section 6.3), so nothing inside one is taken for a request. `tests/requests.rs` checks this with requests cut into random segments.
- **Pinned to** the request-line and header parse in `ja4h.rs` (`parses_request_line_and_headers`, `version_codes`), and in `tests/ja4_suite.rs` to the published example (`ja4h_reproduces_published_example`), to zeros for empty sections (`ja4h_prints_zeros_for_every_empty_section`), and to the eight values FoxIO publishes for its reference capture `http-accept-language.pcap` (`ja4h_has_the_published_languages_of_foxios_reference_capture`).
- **A known disagreement.** FoxIO's own tools do not agree on a section with nothing in it. For a request without any header that JA4H counts, or with a `Cookie` header that is empty, this tool prints `000000000000`, as FoxIO's Rust tool does. FoxIO's Python script and Wireshark plugin print `e3b0c44298fc`, the hash of an empty string. A request without a `Cookie` header gets zeros from all of them.
- **Requests that are not well formed.** Many servers answer them, so this tool reads them. It takes what RFC 9112 allows a server to take: lines that end in an LF alone, whitespace before a request, any amount of whitespace between the parts of its first line, and headers that go on in the next line. It passes over a header line without a colon and reads the ones behind it. FoxIO's tools take their input from Wireshark, and Wireshark 4.4 stops at such a line and takes a continued line that has a colon for a header of its own, so their JA4H of these requests differs. `a_flaw_in_a_head_changes_nothing_about_the_rest_of_it` in `ja4h.rs` lists what is accepted.
- **Methods beyond the common nine.** JA4H starts with two letters for the method, and FoxIO's tools do not agree on those of `PROPFIND`. This tool takes the first two letters of any method: `pr` for `PROPFIND`, `ms` for `M-SEARCH`, and `x0` for a method that is only an `X`. The Python script takes the first two characters, so `M-SEARCH` is `m-` there. The Wireshark plugin has a table, where `PROPFIND` is `pf`, `M-SEARCH` is `ms`, and a method it does not know is `00`, and the Rust tool has no JA4H for such a request.
- **Languages that are more than letters.** Node.js asks for the language `*` with every `fetch`, and a browser can ask for `es-419`. FoxIO's tools do not agree on those either. This tool does what the Wireshark plugin does: it leaves out blanks and hyphens, writes every other character that is no letter as two hex digits, and cuts the result to four characters. So `*` is `2a00`, as FoxIO publishes it, `es-419` is `es34`, and `en_US` is `en5f`. The Python, Rust, and Zeek versions take the characters as they are and print `*000` and `es41`. A client picks this header, so with raw characters it could put an underscore or a control character into a value that other tools split at underscores and print. This way the first section always has twelve letters and digits (`a_ja4h_starts_with_twelve_letters_and_digits_whatever_a_client_sends`), and `intel import` counts a value that is built otherwise as `invalid`.
- **Bytes outside ASCII.** A header value may hold any byte. This tool reads it as UTF-8 and takes every sequence that is not valid for U+FFFD, so that one stray byte does not hide the request. Wireshark 4.4 puts U+FFFD in place of every byte above 0x7f, valid or not. FoxIO's tools take their input from Wireshark, so they hash such a cookie and write such a language differently.
- **Scope.** Cleartext HTTP/1.x only. HTTPS requests are encrypted, and browsers only use HTTP/2 over TLS, so a passive observer sees neither. HTTP/2 without TLS is a limitation of the implementation: HPACK compresses the headers and does not hide them, but the tool does not decode it.

### JA4X

- **Conforms to** the FoxIO JA4X construction: three truncated-SHA-256 hashes over the issuer OIDs, the subject OIDs, and the extension OIDs, each in DER order.
- **Pinned to** two values FoxIO publishes for malware, in `tests/ja4x.rs`: `000000000000_4f24da86fad6_bf0f0589fc03` for a Sliver certificate, whose issuer name is empty (`an_empty_issuer_reproduces_the_published_sliver_value`), and `2bab15409345_af684594efb4_000000000000` for a Qakbot one, which has no extensions (`no_extensions_reproduce_the_published_qakbot_value`). The OID extraction is covered in `ja4x.rs` (`extracts_issuer_oids_in_order`, `extracts_extension_oids`), and in `tests/ja4x.rs` for random valid certificates (`a_whole_certificate_is_hashed_from_its_object_identifiers`).
- **A known disagreement.** The picture that explains JA4X in FoxIO's repository gives the Qakbot certificate the last section `e3b0c44298fc`, which is the hash of an empty string. FoxIO's list and README have zeros there, and so does this tool.
- **Scope.** Passive JA4X works on **TLS 1.2 and earlier**, where the Certificate message is in the clear; TLS 1.3 encrypts it. The DER reader (`der.rs`) is bounded: a certificate that ends mid-field returns an error or an empty section, never a panic (`certificate_ending_after_subject_is_handled_without_panic`). A certificate that crashes the sensor would blind it, which is why this path is fuzzed: `a_damaged_certificate_never_panics` changes a few bytes of valid certificates or cuts off their ends. About a third of them are still read to the end, so the names and the extensions are reached as well (`a_good_share_of_the_damaged_certificates_is_read_to_the_end`).

### JA4T / JA4TS

- **Conforms to** the FoxIO JA4T format: window size, option kinds, MSS, and window scale, joined with underscores.
- **Pinned to** the FoxIO vectors in `ja4t.rs` (`foxio_windows_default_vector` produces `64240_2-1-3-1-1-4_1460_8`; `foxio_windowed_vector`), to the JA4TS `15500_00_00_00` FoxIO publishes for a SYN-ACK without options in `CVE-2018-6794.pcap` (`a_syn_ack_without_options_reproduces_the_published_ja4ts` in `tests/pipeline.rs`), and to the decoder that walks SYN options in `pipeline/decode.rs` (`ja4t_walk_reproduces_the_windows_default_vector`, `ja4t_walk_counts_trailing_end_of_list_padding`, `ja4t_walk_survives_truncated_options`).
- **Scope.** Read from a SYN (JA4T) or SYN-ACK (JA4TS). A packet without options, without an MSS, or without a window scale has `00` in that place, and a window scale of zero is `0` (`a_missing_part_is_two_zeros_and_a_scale_of_zero_is_one`). The option walker tolerates truncated and padded option lists. FoxIO's picture shows a fifth section, "only on JA4TScan": the pauses between the answers a server repeats while [FoxIO's scanner](https://github.com/FoxIO-LLC/ja4tscan) keeps silent. That takes an active scan, so this tool never computes one, and `intel import` counts those in a list as `unsupported`.
- **A known disagreement.** FoxIO's list and its Wireshark plugin write `00` for a missing MSS or window scale, and its Rust tool writes `0`. This tool prints `00`, and a lookup finds a listed value in either spelling.

## QUIC conformance

- **Conforms to** RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) for the derivation of the Initial keys of both sides and for packet protection removal.
- **Pinned to** the RFC Appendix A key vectors in `quic.rs`: `client_initial_keys_match_rfc9001_appendix_a1`, `client_initial_keys_match_rfc9369_appendix_a`, and `server_initial_keys_match_rfc9001_and_rfc9369` derive the key, IV, and header-protection key from the appendix connection ID and assert them byte-for-byte. `opens_rfc9001_appendix_a2_client_initial`, `opens_rfc9001_appendix_a3_server_initial`, and `opens_rfc9369_appendix_a3_server_initial` open whole protected packets, the last one in version 2. The integration capture `quic-with-several-tls-frames.pcapng` yields the stable `q13d0310h3_55b375c5d22e_cd85d2d88918`, and the servers in `tls-handshake.pcapng` the published JA4S `q130200_1301_234ea6891581`.
- **Scope and a deliberate boundary.** The tool decrypts **Initial** packets only, those of the client and those of the server, with keys derived from the Destination Connection ID of the client's first packet and without any secret. If that packet is not in the capture, the rest of the connection stays sealed, and the difference between `quic_initials` and `quic_decrypted` shows it. It does not track connection migration, does not decrypt 0-RTT or Handshake packets, and does not reassemble across a connection ID change. A version field other than v1 or v2 increments `quic_version_unsupported` and is skipped rather than guessed. `quic_version_2_differs_in_more_than_its_salt` in `tests/recognition.rs` checks that a packet needs the salt, the labels, and the type bits of its version, all three.

## Parsing and robustness boundaries

The engine forbids `unsafe`, so the following are guarantees, not aspirations:

- **A malformed length is an error, never an out-of-bounds read.** Every parser reads through the bounds-checked `Reader`; a field that claims more bytes than remain returns `ParseError`. The `parse` and `reassembly` test suites feed truncated and overlapping input and assert clean errors.
- **An adversarial capture costs bounded memory.** The flow table caps the number of tracked flows, drops a silent one after a minute of capture time if it is closed, never got beyond its SYN, or stopped in the middle of something, and ceilings both contiguous and parked-out-of-order bytes per direction. Any other flow stays until its place is needed, so a connection is read on after any pause. A stream that hits its ceiling is marked `capped` and stops growing, and so is one with a handshake message that announces more than the ceiling. All reassembly buffers together, TCP and QUIC, stay within 64 MiB after every frame, and the flows that hold the most go first when that is exceeded. `tests/limits.rs` checks each of these bounds.
- **Every connection on a four-tuple counts, not only the first.** A connection that reuses the addresses and ports of an earlier one is read again, whether the earlier one ended with a FIN, with an RST, or with nothing the capture shows. At most two connections per direction are followed at a time, and the older of them is not given up for a newer one while its handshake is still unread. `tests/connections.rs` checks this for TCP and QUIC.
- **A capture without SYNs loses little.** A hello or a request that lies nowhere near the sequence numbers known on its four-tuple starts another connection. Its first segment has to show what it is, by the first seven bytes of a hello, by a common method with the space behind it, or by the whole first line of any other request. Only one that happens to start right after the last one is taken for a part of it: a hello within 32 KiB, because a server can ask for a second one, and a request within 512 KiB, because segments in between can be missing. With random sequence numbers that is one connection in 130,000 and one in 8,000. After a long upload it can be one in four, because TCP can still repeat anything from the last gigabyte. `a_reused_4_tuple_is_read_again_when_no_syn_is_in_the_capture` in `tests/connections.rs` and `a_connection_that_sent_gigabytes_does_not_hide_what_follows` in `tests/requests.rs` check the rule.
- **A connection that is older than the capture is read from its next request on.** The sensor may start in the middle of an upload, or see nothing but a keep-alive probe at first. Such a stream counts in `streams_headless`, and every request that starts a segment behind it is read. `a_connection_joined_in_the_middle_is_read_from_its_next_request_on` in `tests/requests.rs` checks this for many kinds of first bytes.
- **The first copy of a byte counts.** Where two segments or two CRYPTO frames overlap, a byte that has arrived is never replaced by a later one, whether it was read already or is parked behind a gap. Receivers differ in what they keep, so this is a rule and not a claim about what the server read. `a_byte_that_has_arrived_is_never_replaced` in `tests/reassembly.rs` checks it with random overlaps in random order.
- **What is something else is not a failed handshake.** An SSLv2 ClientHello has to name a version, and its lengths have to be ones RFC 2246 and RFC 5246 allow. A datagram of an unknown QUIC version has to be at least as long as RFC 9000 makes a client's first one. Without that, encrypted data and DNS would be counted as handshakes nobody could read. `tests/recognition.rs` checks both.
- **What could not be read is counted.** `frames_skipped`, `segments_clipped`, `segments_dropped`, `streams_capped`, `streams_headless`, `http_gaps`, `http_heads_unread`, and `unfinished_tls_streams` in the counters say how much of a capture never reached a fingerprint, and why.
- **A QUIC packet that fails its AEAD tag is dropped.** Unverified plaintext is never released to the TLS parser.

## Deliberate non-goals

These are choices, recorded so they are not mistaken for gaps:

- **No application-data decryption.** The tool reads only what is plaintext on the wire. It has no private key and never sees TLS 1.3 certificates or HTTP/2 headers.
- **No active probing.** The tool sends nothing. It cannot be detected by watching for scans.
- **No attribution.** A fingerprint identifies a toolchain, not an actor. The JA3 `51a7ad14509fd614c7bb3a50c4982b8c` is the standing example: the bundled feeds list it as the JBifrost trojan and as `java`, because one is written in the other. A `known_bad` alert means "known-suspicious toolchain," nothing more.
- **No DTLS fingerprinting yet.** The transport marker `d` exists in the JA4 code, but DTLS handshake capture is not wired into the pipeline. This is the most natural extension; see [04-CHALLENGES.md](./04-CHALLENGES.md).

## How to re-verify

```bash
cargo test --workspace        # every pinned vector above runs here
cargo test -p tlsfp-core quic  # just the QUIC tests, key schedule and packets
```

Against a second implementation, capture a handshake and compare:

```bash
tlsfp pcap capture.pcapng --json | jq '.ja4.hash, .ja4.raw'
tshark -r capture.pcapng -T fields -e tls.handshake.ja4   # Wireshark's JA4
```

If the two disagree on a real capture, that is a bug worth a report, and the raw form in the JSON is where to start reading.
