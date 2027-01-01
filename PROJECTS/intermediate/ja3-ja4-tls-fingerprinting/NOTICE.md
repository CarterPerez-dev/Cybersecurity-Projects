# Third-party fingerprint algorithm licensing

This project implements several published TLS fingerprinting algorithms. They do
not all carry the same license, and the split matters. This notice records what
applies to what.

## Our own code

Our code is original work licensed under the AGPL 3.0 (see `LICENSE`). No source
code from any reference implementation was copied. The algorithms were
implemented from their published specifications. The AGPL covers this code. It
cannot grant rights to a method that belongs to somebody else, so the terms below
apply next to it.

## JA3 and JA3S

JA3 and JA3S were created by John Althouse, Jeff Atkinson, and Josh Atkins at
Salesforce and released under the BSD 3-Clause license at
`https://github.com/salesforce/ja3`. The algorithm is free to implement and use.
That repository was archived in May 2025 and is no longer maintained.

## JA4 (TLS client fingerprint)

JA4, the TLS client fingerprint, is licensed by FoxIO under the BSD 3-Clause
license, separately from the rest of the JA4+ suite. FoxIO has stated it holds
no patents on JA4 TLS client fingerprinting. The canonical license text is at
`https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE-JA4`. JA4 may be implemented
and used without restriction.

## JA4S, JA4H, JA4X, JA4T, JA4TS (the rest of the JA4+ suite)

The remaining JA4+ fingerprints implemented here are licensed under the FoxIO
License 1.1, and the methods are patent pending. The canonical license text is
at `https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE`.

The FoxIO License 1.1 grants the right to use, modify, and distribute these
methods for non-commercial purposes. By its definition these include personal
use, academic research and development, internal evaluation, and the use inside a
business that does not directly monetize the methods. It excludes any use for
which a fee is charged and excludes providing the methods as a hosted or managed
service to others.

This project is a free, open source, educational tool, and nobody pays for it.
Anyone who intends to monetize it, or to offer it as a hosted service, must obtain
an OEM license from FoxIO for the JA4+ methods first, although the AGPL would
allow both.

FoxIO's [licensing FAQ](https://github.com/FoxIO-LLC/ja4/blob/main/License%20FAQ.md)
adds that licenses of the GPL family do not allow a restriction like this one on
a combined work. Read both texts before you redistribute this project or build on
it. The JA4 client fingerprint, JA3, and JA3S are not affected.

## Fingerprint data

The intelligence database is filled from public sources with their own terms:

- abuse.ch SSLBL JA3 feed is released under CC0 and a snapshot may be
  redistributed. abuse.ch warns that the fingerprints have not been tested
  against benign traffic and may produce false positives.
- The salesforce/ja3 application list is licensed under BSD 3-Clause, by the
  notice at its top.
- FoxIO's list `ja4plus-mapping.csv` is not part of this repository. The installer
  downloads it from
  `https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv`, and
  so can you. FoxIO's README names no terms for this file on its own. It holds
  values of JA4, which FoxIO publishes under the BSD 3-Clause license, and of JA4S,
  JA4H, JA4X, JA4T, JA4TS, and JA4TScan, which FoxIO publishes under the FoxIO
  License 1.1. In the database the list is on record with both licenses.
- A dump of FoxIO's database ja4db can be imported if you have one. None comes with
  this project, because no terms for passing one on are known here.
