# 01-CONCEPTS.md

# DLP Concepts

## What is Data Loss Prevention?

DLP is the practice of detecting and preventing sensitive data from being stored, transmitted, or accessed in unauthorized ways. The three modes of DLP correspond to the three scan surfaces in this project:

- **Data at rest**: files on disk, records in databases, documents in cloud storage. Our file scanner and database scanner cover this surface.
- **Data in motion**: network traffic, API calls, email transmissions. Our network scanner covers this surface.
- **Data in use**: clipboard contents, screen captures, application memory. Not covered here (requires endpoint agents).

The fundamental question DLP answers: "Where is our sensitive data, and is it protected?"

## Detection Techniques

### Pattern Matching with Validation

The simplest approach: regex patterns that match structural formats like SSNs (XXX-XX-XXXX), credit card numbers (16 digits with known prefixes), and API keys (known prefix patterns like `AKIA` for AWS).

The problem with regex alone is false positive rates. The string `123-45-6789` matches an SSN pattern but appears in test data, serial numbers, and phone extensions. The string `4532015112830366` matches a Visa card pattern but could be a random 16-digit identifier.

This is why production DLP systems never rely on regex alone. They add validation layers:

**Checksum validation** eliminates structurally invalid matches. Credit card numbers use the Luhn algorithm: double every second digit from right, subtract 9 if the result exceeds 9, and verify the total is divisible by 10. A random 16-digit number has a ~10% chance of passing Luhn, which is still useful signal. IBANs use Mod-97 (ISO 7064): rearrange the country code and check digits, convert letters to numbers, and verify the result mod 97 equals 1. NHS numbers use Mod-11 with weighted digit multiplication.

**SSN area validation** checks that the first three digits are not 000, 666, or 900-999 (never assigned by the SSA). Group and serial numbers must also be non-zero. This eliminates ranges that the Social Security Administration has never used.

### Context Keyword Scoring

A 9-digit number matching SSN format near the word "social security" is more likely to be an actual SSN than the same number in a column labeled "serial_number". Context scoring scans a bidirectional window around each match for relevant keywords:

```
For SSN patterns: "ssn", "social security", "taxpayer id", "tax id"
For credit cards: "credit card", "card number", "visa", "cvv"
For API keys: "api_key", "secret", "token", "authorization"
```

Keywords found within the window (default: 10 tokens in each direction) add a boost of +0.05 to +0.35 depending on proximity. Closer keywords contribute more confidence. A token is a word, or a single field in formats that leave out the spaces, such as compact JSON and form data. Counting such a document as one long word would let a single "ssn" vouch for every number in it.

A keyword only counts as a word of its own. `employee_ssn` and `employeeSsn` contain the word "ssn". "Business" contains the letters of "sin", a keyword for Canadian social insurance numbers, but not the word.

In a table, the best context is the column heading, which can be thousands of rows away from a value. The scanner therefore puts the heading in front of every value it extracts from a CSV file, a spreadsheet, or a database, so row 5,000 reads `ssn: 456789012` just like row 1.

### Shannon Entropy

Encrypted and compressed data looks random, and so do many secrets. Shannon entropy measures the randomness of a string:

```
H = -sum(p(x) * log2(p(x))) for each unique character x
```

English text has entropy around 3.5-4.5 bits per character. Base64-encoded data is around 5.5-6.0. Hex-encoded data is around 3.5-4.0. Truly random data approaches log2(alphabet_size), which is 8.0 for bytes.

The scanner measures entropy on the raw bytes of TCP streams it does not recognize and reports anything at 7.2 or above. Encrypted and compressed data gets there. Ordinary text does not, because it uses too few different characters. Neither do bytes that were decoded to text first, because every byte that is not valid UTF-8 turns into the same replacement character.

### Confidence Scoring Pipeline

Each detection produces a confidence score between 0.0 and 1.0:

```
1. Regex match            -> base_score (0.10 to 0.95, configured per rule)
2. Checksum validation    -> +0.30 if the checksum passes
3. Context keyword search -> +0.05 to +0.35 based on keyword proximity
4. Entity co-occurrence   -> +0.15 if another PII type appears nearby
5. Final score capped at 1.0
```

A checksum is only worth +0.30 if few ordinary numbers pass it. One in ten random 10-digit numbers passes the NPI check, so a log full of timestamps contains plenty of valid NPIs. For SSNs, NHS numbers, and NPIs, step 2 therefore waits for step 3: without a keyword nearby, the checksum adds nothing. Step 4 does not replace the label either. An order number next to an email address is still an order number.

The score maps to severity:
- 0.85+ = critical
- 0.65+ = high
- 0.40+ = medium
- 0.20+ = low
- below 0.20 = discarded

Here is how SSNs come out:

| Text | Score | Severity |
|------|-------|----------|
| `SSN: 456-78-9012` | 0.45 + 0.30 (area validation acts as implicit checksum) + 0.32 (context), capped at 1.0 | critical |
| `Order 456-78-9012 shipped` | 0.45 | medium |
| `SSN: 456789012` | 0.15 + 0.30 + 0.32 = 0.77 | high |
| `Order 456789012 shipped` | 0.15 | not reported |

The dashes are evidence, so a dashed number is worth a look even without a label. Nine digits in a row are not: they could be an order number, a file size, or a user ID, and only the label makes them an SSN. Phone numbers work the same way. `(212) 555-0147` is reported on its own, `2125550147` only next to a word like "phone".

## Compliance Frameworks

Regulatory frameworks define what data types require protection and what happens when they are exposed:

**HIPAA (Health Insurance Portability and Accountability Act)**: Protects health data that can be tied to a person, called Protected Health Information (PHI). One way to take data out of its scope is to remove 18 listed identifiers, including SSNs, medical record numbers, health plan beneficiary numbers, and biometric identifiers. A covered entity that fails to protect PHI faces fines that start at $145 per violation and reach $2,190,294 per year for repeated violations of one rule ([amounts for 2026](https://www.govinfo.gov/content/pkg/FR-2026-01-28/html/2026-01688.htm)). The 2015 Anthem breach exposed 78.8 million records and resulted in a $16 million settlement with HHS.

**PCI-DSS (Payment Card Industry Data Security Standard)**: Requires protection of cardholder data: primary account numbers (PAN), cardholder names, expiration dates, and service codes. PAN must be rendered unreadable (encrypted, hashed, truncated, or tokenized). The Heartland Payment Systems breach (2008) compromised 130 million credit card numbers and cost the company [$148 million](https://www.sec.gov/Archives/edgar/data/1144354/000114435414000015/hpy1231201310k.htm) by the end of 2013, most of it for settlements.

**GDPR (General Data Protection Regulation)**: Applies to personal data of people in the EU, including names, email addresses, phone numbers, IP addresses, and location data. Fines reach 4% of annual global revenue or 20 million euros, whichever is higher. Meta was fined 1.2 billion euros in 2023 for transferring EU user data to the US without adequate safeguards.

**CCPA (California Consumer Privacy Act)**: Covers personal information of California residents. Similar categories to GDPR but with different enforcement mechanisms. Consumers can sue directly for data breaches involving unencrypted personal information ($107-$799 per consumer per incident in 2026, $114-$855 from January 2027).

## Network DLP Concepts

### DNS Exfiltration

Attackers encode stolen data in DNS queries to bypass firewalls that do not inspect DNS traffic. The data is encoded in subdomain labels:

```
bmFtZSxzc24KQW5uIExlZSw0NTYtNzgtOTAxMgo.evil.com    (base64 of a CSV file with one SSN)
```

Detection signals:
- **Subdomain entropy**: base64 and base32 text mixes letters and digits and has an entropy above 4.0 from about 30 characters on. Only the parts of a name that mix them are measured, because a long name made of words, like `the-quick-brown-fox-jumps`, uses just as many different letters. DNS allows any byte in a name, so a tunnel can also send bytes that are not text at all. Parts with such bytes are measured as well
- **Hex digits**: hex has 16 different characters, so its entropy cannot exceed 4.0. More than 32 hex digits in a name are suspicious. Up to 32 are common, because that is the length of an MD5 hash and of a UUID
- **QNAME length**: normal queries are under 50 characters. Exfiltration queries exceed 100+
- **TXT query volume**: stolen data leaves in the name of a query, and TXT records bring something back to the infected machine, such as the next command, because they hold more than an address record. A spike in TXT queries to a single domain is suspicious. A few are not, because mail servers and certificate checks use them all the time
- **Subdomain label length**: DNS labels above 50 characters are almost never legitimate

These signals point at likely cases and prove nothing. Some cloud services put a random ID of 20 or more characters into their host names, which looks exactly like encoded data. In the other direction, 11 bytes like `hello world` become 15 characters of base64, and no rule can tell those from an ordinary host name.

The OilRig APT group (attributed to Iran) used DNS tunneling extensively in campaigns against Middle Eastern governments, encoding stolen documents in subdomain queries to command-and-control infrastructure. DNSCat2 and Iodine are open-source tools that implement this technique.

### Protocol Identification

Deep Packet Inspection (DPI) identifies application protocols from payload byte prefixes without relying on port numbers:

- HTTP requests start with methods: `GET `, `POST `, `PUT `, `DELETE `
- HTTP responses start with `HTTP/`
- TLS records start with a record type from `\x14` to `\x17` (`\x16` is a handshake, `\x17` is application data), followed by the TLS version, which starts with `\x03`
- SSH connections start with `SSH-`
- SMTP starts with `220 ` (server greeting)

This matters because sensitive data in HTTP traffic (API keys in headers, SSNs in POST bodies) requires different handling than the same data in an encrypted TLS stream (where you can only flag that sensitive data was transmitted, not read the content).

### TCP Stream Reassembly

Application-layer data spans multiple TCP packets. Reassembly reconstructs the original byte stream:

1. Track flows by 5-tuple: (src_ip, dst_ip, src_port, dst_port, protocol)
2. Use bidirectional flow keys so both directions of a conversation map to the same flow
3. Keep the segments of each sender apart, because client and server start counting from their own random sequence numbers
4. Sort each side by sequence number and concatenate payloads, dropping bytes that were sent twice

Sequence numbers are 32 bits wide and wrap around to 0, so they have to be compared by distance and not by size.

Without reassembly, a credit card number split across two packets would be missed by pattern matching on individual payloads.

UDP has no sequence numbers and no stream. Every datagram is a message of its own, so UDP payloads are kept in the order they arrived.

## Redaction

DLP reports must never contain the raw sensitive data they detect. Redaction strategies:

- **Partial**: mask most of the value: `*******6789`, `************0366`, `j***@corp.org`
- **Full**: replace entirely: `[REDACTED]`
- **None**: no redaction (for debugging only, never in production reports)

Masking the detected value is only half of the job. A partial snippet also quotes the text around the value, and sensitive values come in groups: the SSN in one column has a card number in the next, and an email address in a leaked list is followed by its password. Everything in the surrounding text that could be a value is masked as well, which means every other match and every word that contains a digit or an `@` or is 16 or more characters long. A password like `letmein` looks like any other word and stays readable, so use full redaction for reports that leave the security team. It quotes nothing at all.

Encoded payloads in network traffic are not shown in part either, because the last quarter of a base64 string still decodes. They are reported as `[REDACTED]`, and a DNS tunneling query as `[REDACTED].evil.com`.

Partial redaction is preferred for triage because analysts can identify the data type and approximate value without exposing the full sensitive content. PCI-DSS allows the last 4 digits of a card number [on screens and in reports](https://www.pcisecuritystandards.org/faqs/1492/). It has no rule for SSNs. The US Department of Homeland Security counts the last 4 digits of an SSN as [sensitive when they appear with other data about the person](https://dhs.gov/sites/default/files/2024-09/17_1204_priv_handbooksafeguardingsensitivepii.pdf), so a partly redacted SSN is still confidential.
