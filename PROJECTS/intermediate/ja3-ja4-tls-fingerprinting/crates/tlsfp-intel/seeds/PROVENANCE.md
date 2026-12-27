<!-- ©AngelaMos | 2026 -->
<!-- PROVENANCE.md -->

# Seed provenance

These three files are the intelligence the tool ships with. They are compiled
into the binary with `include_str!`, so a freshly built `tlsfp` can seed its
database with no network access.

FoxIO's own list,
[ja4plus-mapping.csv](https://github.com/FoxIO-LLC/ja4/blob/main/ja4plus-mapping.csv),
is not one of them. It is small, with 66 rows in December 2026. FoxIO publishes
JA4 under the BSD 3-Clause license and the other methods in it under the FoxIO
License 1.1, so everybody gets it from FoxIO and on FoxIO's terms: `install.sh`
downloads it, and `tlsfp intel import` checks every value in it.

Each row is a fingerprint plus a label. None of these files is edited after
import beyond skipping comment lines and rows whose first field is not a
fingerprint, so the sha256 below is the exact bundled content. A seeded database
keeps the first twelve characters of it. That is how a program with other files
notices, when it opens the database, that it has to replace these feeds.

## sslbl-ja3.csv

- Source: https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv
- Retrieved: 2026-06-14
- Snapshot date in the file header: 2021-08-03 (abuse.ch froze the JA3 list)
- License: CC0 1.0 (public domain dedication), so the snapshot is committable
- Records: 97 malicious JA3 hashes with a family label and first and last seen dates
- sha256: 6974182489b6e5f5f64079454b81a7219a2d82ae950f108567fa371220eb09e9

The abuse.ch SSL Blacklist carries a false positive disclaimer: a JA3 is a hash
of a TLS client library, so a benign program that links the same library lands
on the same hash. That disclaimer is the reason the matching engine scores
prevalence across sources instead of treating any single feed hit as proof.

## salesforce-osx-nix-ja3.csv

- Source: https://raw.githubusercontent.com/salesforce/ja3/master/lists/osx-nix-ja3.csv
- Retrieved: 2026-06-14
- License: BSD 3-Clause, recorded verbatim in the first record of the file
- Records: 157 benign JA3 hashes for common macOS and nix applications
- sha256: 2865b3f73a68e603dd3fa7fb56565dca70a269cda70f460ed5db03f5d724c4e1

The upstream salesforce/ja3 repository was archived on 2025-05-01. The file is
the benign half of the picture: it is what makes a collision visible. Several
hashes in this list also appear in sslbl-ja3.csv under a malware label, which
is the cleanest real demonstration that a JA3 alone cannot decide intent. The
field that names the application is quoted and can hold several comma separated
names, so the loader parses it as RFC 4180 CSV rather than splitting on commas.

## curated-c2-intel.csv

- Source: hand curated for this project from the publications listed below
- License: same as this repository
- Records: 65 rows. 22 cover C2 frameworks, malware families, dual-use tooling,
  the TLS socket of Windows, an HTTP library, and browsers, each from a
  publication its reference names. 42 name command line clients, HTTP libraries,
  and browsers, from handshakes recorded for this project, and one names keytool,
  from a certificate made for it
- sha256: 8df5efa155f2d28e34fe83e9fc2ec8e26a9cd494ea209307dcaaed17fa0868d4

This file fills the gaps the public feeds leave: server side JA3S for Cobalt
Strike, TrickBot, and Emotet, what Windows sends on behalf of other programs, and
the JA4 of browsers, which clears a genuine one and shows when another client
offers its cipher list. Where a public feed labels one of these hashes with a
different family, the divergence is written into the reference column rather than
silently reconciled.

The references name these publications:

- Salesforce, [TLS Fingerprinting with JA3 and JA3S](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/)
  and [Open Sourcing JA3](https://engineering.salesforce.com/open-sourcing-ja3-92c9e53c3c41/)
- Emerging Threats Open, [emerging-ja3.rules](https://rules.emergingthreats.net/open/suricata-7.0.3/rules/emerging-ja3.rules)
- Microsoft, [TLS Cipher Suites in Windows 10 v1803](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-cipher-suites-in-windows-10-v1803)
- Nettitude Labs, now LRQA, [Detecting PoshC2 - Indicators of Compromise](https://www.lrqa.com/en/cyber-labs/detecting-poshc2-indicators-of-compromise/)
- VirusTotal, [Unveiling Hidden Connections: JA4 Client Fingerprinting on VirusTotal](https://blog.virustotal.com/2024/10/unveiling-hidden-connections-ja4-client.html)
- FoxIO, the [ja4 repository](https://github.com/FoxIO-LLC/ja4) and the
  [ja4plus-mapping.csv](https://github.com/FoxIO-LLC/ja4/blob/main/ja4plus-mapping.csv) in it
- Ararat Synapse, [httpsend.pas](https://github.com/geby/synapse/blob/master/httpsend.pas),
  the HTTP client in the source of the library

Five rows carry the category os and stand for no program at all. They are what
Windows 10 sends for every program that leaves TLS to the operating system.
Salesforce published two of them while looking at Cobalt Strike and Metasploit,
which do that as well, and pointed out that the client side cannot tell them from
other Windows software. The other three were published as signs of Meterpreter, of
PoshC2, and of SnakeLogger or RedLine, but a handshake put together from the
cipher suites Microsoft documents as the default has the same fingerprints, which
`tests/stock_hellos.rs` checks. Filing them under malware would accuse every
other program that uses the system socket. The row that names Sliver is a tool
and not a c2 for the same reason: Go's own TLS library sends that handshake for
any program.

The rows for keytool and for Synapse each answer one in FoxIO's list. It has the
JA4X of the first for servers of Cobalt Strike. Those are written in Java, and
keytool is what Java makes certificates with, for any server.
`testdata/certificates` has the certificate. And it has the JA4H of the second for
Darkgate, although every program that posts something with this library and its
defaults sends the same. `tests/stock_hellos.rs` puts that request together. The
importer files both values as shared with harmless programs, so a match with the
list is suspicious whether or not these rows are in the database. With them, a
lookup names the harmless program even if nobody has imported the list.

The rows for curl, Wget, Python, Go, and Node.js are what the mismatch rule
needs to call a script a script. Each client has two, because a JA4 tells whether
the client asked for a server by name. They were computed from the handshakes in
`testdata/clients`, whose own notes say how those were recorded. Two things are
worth knowing about them:

- The label names the program that was recorded. Another program that uses the
  same version of the same TLS library in the same way sends the same handshake,
  the way Python's requests and curl limited to HTTP/1.1 share one of the rows.
  Chrome, Edge, Firefox, and Safari use none of these libraries, and that is all
  the rule relies on.
- A new version of a library can change its JA4, so the list ages. Importing
  FoxIO's list adds a few more for Python and Go.

The rows for Chrome, Chromium, Firefox, and Safari are what the monoculture rule
needs to leave an office alone where everybody has the same browser. A browser has
more than one JA4: resuming a session adds an extension, and QUIC has a cipher list
of its own. `testdata/clients` has the recordings here as well. These rows age
faster than the others, so the rule also takes a near match for the browser it
resembles, which is one with the same cipher list and as many extensions.
