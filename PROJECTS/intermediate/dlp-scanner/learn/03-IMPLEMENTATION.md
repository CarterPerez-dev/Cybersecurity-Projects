# 03-IMPLEMENTATION.md

# Implementation Guide

This document walks through how the code works. We cover the detection engine, file extraction, network analysis, and CLI integration, with code snippets from the actual project.

## File Structure

```
src/dlp_scanner/
├── __init__.py
├── cli.py                  # Typer entry point
├── engine.py               # Scan orchestration
├── config.py               # Pydantic config models
├── constants.py            # Thresholds, types, defaults
├── models.py               # Finding, Location, ScanResult
├── compliance.py           # Rule-to-framework mapping
├── redaction.py            # Snippet masking
├── errors.py               # Extraction errors
├── limits.py               # Expansion limit for compressed files
├── log.py                  # structlog configuration
├── scoring.py              # Shared match-to-finding conversion
├── commands/
│   ├── scan.py             # file, db, network commands
│   └── report.py           # convert, summary commands
├── detectors/
│   ├── base.py             # DetectionRule, DetectorMatch
│   ├── pattern.py          # Regex + checksum detection
│   ├── context.py          # Keyword proximity scoring
│   ├── entropy.py          # Shannon entropy detection
│   ├── registry.py         # Central detector registry
│   └── rules/
│       ├── pii.py          # SSN, email, phone, passport
│       ├── financial.py    # Credit cards, IBAN, NHS
│       ├── credentials.py  # AWS, GitHub, JWT, Stripe
│       └── health.py       # Medical records, DEA, NPI
├── extractors/
│   ├── base.py             # Extractor protocol, Source
│   ├── plaintext.py        # .txt, .log, .cfg, source code
│   ├── pdf.py              # .pdf via PyMuPDF
│   ├── office.py           # .docx, .xlsx, .xls
│   ├── structured.py       # .csv, .json, .xml, .yaml, .parquet, .avro
│   ├── tables.py           # Column headings in front of cells
│   ├── values.py           # Key paths in front of nested values
│   ├── archive.py          # .zip, .tar.gz, .tar.bz2
│   ├── email.py            # .eml, .msg
│   └── members.py          # Files inside archives and emails
├── network/
│   ├── pcap.py             # PCAP/PCAPNG packet reader
│   ├── flow_tracker.py     # TCP flow reassembly
│   ├── protocols.py        # DPI protocol identification
│   └── exfiltration.py     # DNS exfil detection
├── reporters/
│   ├── base.py             # Reporter protocol
│   ├── console.py          # Rich terminal output
│   ├── json_report.py      # Structured JSON
│   ├── sarif.py            # SARIF 2.1.0
│   └── csv_report.py       # Flat CSV
└── scanners/
    ├── base.py             # Scanner protocol
    ├── file_scanner.py     # Directory walking + extraction
    ├── db_scanner.py       # DB schema introspection
    └── network_scanner.py  # PCAP payload scanning
```

## Building the Detection Engine

### Detection Rules

Every detection rule is a data structure, not a class hierarchy. The `DetectionRule` dataclass holds the regex pattern, base confidence score, optional validator function, context keywords, and compliance framework tags:

```python
@dataclass(frozen=True, slots=True)
class DetectionRule:
    rule_id: str
    rule_name: str
    pattern: re.Pattern[str]
    base_score: float
    context_keywords: list[str] = field(default_factory=list)
    validator: Callable[[str], bool] | None = None
    boost_needs_context: bool = False
    compliance_frameworks: list[str] = field(
        default_factory=list
    )
```

Rule modules export plain lists of these structs. Here are the SSN rules from `detectors/rules/pii.py`:

```python
SSN_PATTERN = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}"
    r"([- ])"
    r"(?!00)\d{2}"
    r"\1"
    r"(?!0000)\d{4}\b"
)

SSN_UNFORMATTED_PATTERN = re.compile(
    r"\b(?!000|666|9\d{2})\d{3}(?!00)\d{2}(?!0000)\d{4}\b"
)

PII_RULES: list[DetectionRule] = [
    DetectionRule(
        rule_id="PII_SSN",
        rule_name="US Social Security Number",
        pattern=SSN_PATTERN,
        base_score=0.45,
        context_keywords=SSN_CONTEXT,
        validator=_validate_ssn,
        boost_needs_context=True,
        compliance_frameworks=SSN_FRAMEWORKS,
    ),
    DetectionRule(
        rule_id="PII_SSN",
        rule_name="US Social Security Number",
        pattern=SSN_UNFORMATTED_PATTERN,
        base_score=0.15,
        ...
    ),
    ...
]
```

The regex uses negative lookaheads (`(?!000|666|9\d{2})`) to reject SSN area numbers the Social Security Administration has never assigned. In the first pattern, the backreference `\1` asks for the same separator twice, so `456-78-9012` and `456 78 9012` match but `456-78 9012` does not. This is a first-pass structural filter. The real validation happens in `_validate_ssn`, which the `PatternDetector` calls for every regex match. The pattern for IP addresses uses a lookahead in the same way. `127.0.0.1`, `0.0.0.0`, and netmasks like `255.255.255.0` are in every other config file, but they do not lead to anyone, so they are not personal data.

**Why base_score is 0.45, not higher:** Part numbers and case numbers are sometimes grouped the same way. The string `456-78-9012` matches the SSN pattern and passes area/group/serial validation, but without context it could be one of those. A base of 0.45 keeps it in the "medium" severity tier until context boosts push it higher.

**Why there are two rules:** The dashes carry most of the evidence. Without them, the number could be an order number, a file size, or a user ID, and the validator is no help, because 89% of all 9-digit numbers pass it. The second rule therefore starts at 0.15. That is below the reporting threshold of 0.20, so a bare 9-digit number is only reported next to a keyword. Both rules have the same ID, which makes them one rule for reports and for `disable_rules`.

### Checksum Validation

The three checksum validators demonstrate different mathematical approaches to the same problem: distinguishing real identifiers from random digit sequences.

**Luhn algorithm** for credit cards (in `detectors/rules/financial.py`):

```python
def luhn_check(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False

    odd_digits = digits[-1::-2]
    even_digits = digits[-2::-2]
    total = sum(odd_digits)
    for d in even_digits:
        total += sum(divmod(d * 2, 10))
    return total % 10 == 0
```

The algorithm works right-to-left: take every other digit starting from the rightmost, sum them. For the remaining digits, double each, and if the result exceeds 9, subtract 9 (which is what `sum(divmod(d * 2, 10))` does). If the grand total is divisible by 10, the number is valid. A random 16-digit number has about a 10% chance of passing Luhn, so it reduces false positives by roughly 90%.

**Mod-97** for IBANs (ISO 7064):

```python
def iban_check(value: str) -> bool:
    cleaned = "".join(value.split()).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False

    rearranged = cleaned[4:] + cleaned[:4]
    numeric = ""
    for char in rearranged:
        if char.isalpha():
            numeric += str(ord(char) - ord("A") + 10)
        else:
            numeric += char

    return int(numeric) % 97 == 1
```

Move the country code and check digits (first 4 chars) to the end, convert letters to two-digit numbers (A=10, B=11, etc.), then check that the entire number mod 97 equals 1. The false positive rate is approximately 1 in 97.

The checksum only works if the match ends where the IBAN ends. On paper, an IBAN is written in groups of four, and a pattern that allows 15 to 34 characters with spaces would run on into the next word of the sentence. Every country has one fixed length, though. `_build_iban_pattern` builds the pattern from the table `IBAN_COUNTRIES`, so `DE89 3704 0044 0532 0130 00 AT THE BANK` matches up to the last `00`.

**Mod-11** for NHS numbers:

```python
def nhs_check(value: str) -> bool:
    digits = value.replace("-", "").replace(" ", "")
    if len(digits) != 10 or not digits.isdigit():
        return False

    weights = range(10, 1, -1)
    total = sum(
        int(d) * w
        for d, w in zip(digits[:9], weights, strict=False)
    )
    remainder = 11 - (total % 11)
    if remainder == 11:
        remainder = 0
    if remainder == 10:
        return False
    return remainder == int(digits[9])
```

Multiply the first 9 digits by descending weights (10, 9, 8, ..., 2), sum them, compute `11 - (sum mod 11)`, and compare to the check digit. If the result is 10, the number is invalid (NHS never issues these). If the result is 11, the check digit is 0.

**Luhn-80840** for NPIs (in `detectors/rules/health.py`):

```python
def _validate_npi(value: str) -> bool:
    digits = value.replace("-", "").replace(" ", "")
    if len(digits) != 10 or not digits.isdigit():
        return False

    prefixed = "80840" + digits
    total = 0
    for i, d in enumerate(reversed(prefixed)):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0
```

NPI (National Provider Identifier) validation is a Luhn variant. The trick is prepending `80840` (80 stands for health applications, 840 for the United States) before running the standard Luhn algorithm. This prefix is not part of the NPI itself, but the [NPI specification](https://www.cms.gov/Regulations-and-Guidance/Administrative-Simplification/NationalProvIdentStand/Downloads/NPIcheckdigit.pdf) always calculates the check digit as if it were there. A random 10-digit number has about a 10% chance of passing, making this check useful but not definitive. Unix timestamps have 10 digits as well, so one in ten of them is a valid NPI. The base score of 0.10 reflects that, and context keywords like "npi" or "provider number" are needed to push the score into actionable territory.

### Pattern Detection

The `PatternDetector` in `detectors/pattern.py` iterates over all active rules, runs each regex against the input text, filters through the allowlist, and applies checksum validation:

```python
class PatternDetector:
    def detect(self, text: str) -> list[DetectorMatch]:
        matches: list[DetectorMatch] = []

        for rule in self._rules:
            group = (
                VALUE_GROUP
                if VALUE_GROUP in rule.pattern.groupindex else 0
            )

            for m in rule.pattern.finditer(text):
                matched_text = m.group(group)

                if self._is_allowlisted(matched_text):
                    continue

                score = rule.base_score
                pending_boost = 0.0

                if rule.validator is not None:
                    if not rule.validator(matched_text):
                        continue
                    if rule.boost_needs_context:
                        pending_boost = CHECKSUM_BOOST
                    else:
                        score = min(1.0, score + CHECKSUM_BOOST)

                matches.append(
                    DetectorMatch(
                        rule_id=rule.rule_id,
                        start=m.start(group),
                        end=m.end(group),
                        ...
                        score=score,
                        boost_needs_context=rule.boost_needs_context,
                        pending_boost=pending_boost,
                    )
                )

        return matches
```

When a rule has a validator and the match fails validation, the match is discarded entirely (`continue`). `4532015112830367` matches the Visa pattern but fails Luhn, so it is not a credit card. When validation passes, the score gets a +0.30 boost (`CHECKSUM_BOOST`). This is aggressive because checksum-passing matches are overwhelmingly real: of random 16-digit numbers, only 1% start with a 4 and pass Luhn.

The SSN, NHS, and NPI validators are not that selective. Their rules set `boost_needs_context`, and the boost is stored in `pending_boost` instead of being added. The next step adds it if there is a keyword nearby.

Some patterns have to cover more than the value itself. A generic API key only stands out because of the `api_key = ` in front of it, but the report has to hide the key and not the label. Such a pattern puts the value in a group named `value`, and the match then consists of just that group.

The allowlist uses a frozen set lookup, defaulting to `KNOWN_TEST_VALUES` (common test card numbers, example SSNs like `123-45-6789`). This prevents DLP tools from flagging their own test data, which is a common complaint in production deployments.

The patterns accept a number in many spellings. `212-555-0147`, `(212) 555-0147`, `212.555.0147`, and `+1 212 555 0147` are all the same phone, so the allowlist has to treat them as one. `join_groups` writes both sides in one piece before they are compared:

```python
GROUP_SEPARATOR = re.compile(r"[\s().+-]")
NUMBER = re.compile(r"[A-Z0-9]+")
US_PHONE = re.compile(r"1(?P<number>[2-9]\d{2}[2-9]\d{6})")
IP_ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

def join_groups(value: str) -> str:
    value = value.strip()
    joined = GROUP_SEPARATOR.sub("", value)
    if IP_ADDRESS.fullmatch(value) or not NUMBER.fullmatch(joined):
        return value
    phone = US_PHONE.fullmatch(joined)
    return phone["number"] if phone else joined
```

Only numbers are changed. The dash in `ann-lee@corp.org` is part of the address. The dots of an IP address stay too, since `192.168.1.10` and `192.168.11.0` would otherwise become the same.

### Context Keyword Scoring

After pattern detection, `apply_context_boost` in `detectors/context.py` scans the surrounding text for keywords that indicate the matched value is actually sensitive data:

```python
def apply_context_boost(
    text: str,
    matches: list[DetectorMatch],
    window_tokens: int = DEFAULT_CONTEXT_WINDOW_TOKENS,
) -> list[DetectorMatch]:
    ...
    index = KeywordIndex(text)
    boosted: list[DetectorMatch] = []

    for match in matches:
        boost = (
            _keyword_boost(index.distance(match), window_tokens)
            if match.context_keywords else 0.0
        )
        if boost == 0:
            boosted.append(match)
            continue

        new_score = min(
            1.0, match.score + match.pending_boost + boost
        )
        ...
```

`KeywordIndex.distance` counts the tokens from a match to the nearest of its keywords, before or after it. A token ends at whitespace and at the characters `,`, `;`, `&`, `<`, and `>`. In a sentence that makes it a word. In compact JSON, form data, and XML, which have no spaces between their fields, it makes it a field. With whitespace alone, a minified API response would be a single token, and one `"ssn"` in it would be at distance 0 from every order number.

`_keyword_boost` turns the distance into a boost:

```python
def _keyword_boost(
    distance: int | None, window_tokens: int
) -> float:
    if distance is None or distance > window_tokens:
        return 0.0

    fade = distance / max(1, window_tokens)
    return CONTEXT_BOOST_MAX - (
        CONTEXT_BOOST_MAX - CONTEXT_BOOST_MIN
    ) * fade
```

| Text | Distance | Boost |
|------|----------|-------|
| `ssn=456-78-9012` | 0 | +0.35 |
| `SSN: 456-78-9012` | 1 | +0.32 |
| `SSN of the new employee: 456-78-9012` | 5 | +0.20 |
| Keyword 10 words away | 10 | +0.05 |
| Keyword 11 words away | 11 | none |

The window is bidirectional: 10 tokens in each direction from the match. The boost is distance-weighted because "SSN: 456-78-9012" is almost certainly an SSN, while "SSN" appearing 50 words away from "456-78-9012" is weaker signal. Only the nearest keyword matters, not the sum of all keywords. This prevents keyword stuffing from inflating scores. A match with a keyword in its window always scores at least 0.40 (`CONTEXT_BOOST_MIN_FLOOR`), since even a weak pattern is worth a look when it is labeled.

Keywords only match whole words. A plain substring search finds "tel" in "hotel" and "sin" in "business". `_keyword_pattern` compiles the keywords of a rule into one regex that expects a word boundary on both sides, and it knows the ways in which people write labels: `social security`, `social_security`, `socialSecurity`, and `SOCIAL-SECURITY` are the same keyword.

`KeywordIndex` also keeps the scan fast. It splits the text and searches the keywords once, and stores the positions in sorted lists. Each match then finds its nearest keyword with `bisect`. Splitting the text again for every match would look harmless in a short test, but a text that is twice as long also has twice as many matches, so it would take four times as long.

### Co-occurrence Boost

After context boosting, `_apply_cooccurrence_boost` checks whether multiple different PII types appear near each other. The matches that would be reported on their own are the witnesses, sorted by position, and a match gets the boost if one of them stands close by:

```python
def _has_witness(
    match: DetectorMatch,
    witnesses: list[DetectorMatch],
    starts: list[int],
) -> bool:
    if (
        match.boost_needs_context
        and match.score < DEFAULT_MIN_CONFIDENCE
    ):
        return False

    low = bisect_right(
        starts, match.start - COOCCURRENCE_DISTANCE_CHARS
    )
    high = bisect_left(
        starts, match.start + COOCCURRENCE_DISTANCE_CHARS
    )
    return any(
        witness.rule_id != match.rule_id
        and (
            witness.end <= match.start
            or witness.start >= match.end
        )
        for witness in witnesses[low:high]
    )
```

An SSN near a credit card number is stronger evidence than either alone. The boost is +0.15 (`COOCCURRENCE_BOOST`), and it requires different `rule_id` values (two SSNs next to each other do not trigger it). The 500-character threshold (`COOCCURRENCE_DISTANCE_CHARS`) roughly corresponds to a short paragraph or a few database columns.

Two cases do not get the boost. A witness has to match other characters, because the same nine digits fit an SSN and a UK passport number, and that is one number and not two pieces of evidence. And a number below the reporting threshold that is still waiting for its keyword stays there: an order number does not turn into an SSN because an email address stands next to it. The UK passport rule sets `boost_needs_context` for this reason alone. It has no validator, since any nine digits can be a UK passport number.

This heuristic matters in practice. What attackers want are sets of data about the same person. From Equifax, they took [names, dates of birth, addresses, and SSNs](https://www.ftc.gov/news-events/news/press-releases/2019/07/equifax-pay-575-million-part-settlement-ftc-cfpb-states-related-2017-data-breach) in 2017. A file where such values stand side by side is the one to look at first.

### Shannon Entropy Detection

The `EntropyDetector` in `detectors/entropy.py` finds encrypted and compressed data by how random its bytes are:

```python
def shannon_entropy(data: bytes) -> float:
    return _entropy(Counter(data))

def _entropy(counts: Counter[int] | Counter[str]) -> float:
    total = counts.total()
    return -sum(
        (c / total) * math.log2(c / total)
        for c in counts.values()
    )
```

Shannon entropy measures the average information content per byte. English text sits around 3.5-4.5 bits. Base64-encoded data is 5.5-6.0. Truly random bytes approach 8.0 (log2(256)). The detector uses a sliding window of 512 bytes with a 256-byte step:

```python
def detect_high_entropy_regions(
    data: bytes,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    window_size: int = WINDOW_SIZE,
    step: int = WINDOW_STEP,
) -> list[tuple[int, int, float]]:
    ...
    while i + window_size <= len(data):
        window = data[i:i + window_size]
        h = shannon_entropy(window)

        if h >= threshold:
            end = i + window_size
            while end + step <= len(data):
                next_window = data[
                    end - window_size + step:end + step
                ]
                next_h = shannon_entropy(next_window)
                if next_h < threshold:
                    break
                h = max(h, next_h)
                end += step

            regions.append((i, end, h))
            i = end
        else:
            i += step
```

When the entropy exceeds the threshold (default 7.2), the detector extends the region forward until entropy drops below the threshold. This merges adjacent high-entropy windows into a single region rather than reporting dozens of overlapping detections.

The default threshold of 7.2 and the window size belong together. A few hundred random bytes never spread evenly over all 256 values, so they measure less than 8.0. With 512 bytes it is about 7.6, and an encrypted stream clears the threshold in every window. With 256 bytes it would only be about 7.2, and two out of three windows would fall below it. Base64 stays under 6.0 and is left to `detect_base64_payload`.

The input has to be the raw bytes. Decoded to text with `errors="replace"`, every invalid byte turns into the same replacement character, and random data measures less than 5.

Only the network scanner uses this detector, and only on TCP streams it cannot identify. On a TLS or SSH connection, encryption is expected and says nothing.

## File Extraction Pipeline

### The Extractor Protocol

All extractors implement a two-method protocol:

```python
class Extractor(Protocol):
    def extract(self, source: Source) -> Iterator[TextChunk]: ...

    @property
    def supported_extensions(self) -> frozenset[str]: ...
```

A `Source` is a file that is open for reading, together with its location. Extractors read from the open file and never open a path themselves. That is what makes it possible to use them on a file that only exists inside an archive.

The `FileScanner` builds an extension-to-extractor map at initialization by iterating over all extractor instances and indexing by their supported extensions. When scanning a file, it looks up the extractor by the file's extension and scans every chunk as it arrives:

```python
def _scan_file(self, path, result):
    other_versions: list[DetectorMatch] = []

    try:
        with open_source(path) as source:
            extractor = self._find_extractor(path, source)
            for chunk in extractor.extract(source):
                if not chunk.is_other_version:
                    other_versions = []
                matches = self._registry.detect(chunk.text)
                findings = matches_to_findings(
                    matches,
                    chunk.text,
                    chunk.location,
                    self._policy,
                    other_versions,
                )
                result.findings.extend(findings)
                other_versions = other_versions + matches
    except Exception as exc:
        self._record_failure(path, exc, result)
        return

    result.targets_scanned += 1
```

Only emails have several versions of one text, which [Emails](#emails) explains. For every other chunk, `other_versions` is empty.

The scanner decides what a failure means, so an extractor has to let it know. If an extractor catches an exception and returns the text it has, the file counts as scanned and nobody learns that half of it was skipped. Raising costs nothing: `extract` is a generator, so the chunks from before the error have been scanned already. An extractor that can go on after a failure, like the ones for archives and PDFs, does so and raises at the end.

A folder scan only picks up extensions that have an extractor, but a file named on the command line can be anything, such as `dump.sql` or `id_rsa`. `_find_extractor` has an answer for every file:

```python
def _find_extractor(self, path, source):
    extractor = self._extension_map.get(_get_full_suffix(path))
    if extractor is not None:
        return extractor

    if looks_binary(read_sample(source.file)):
        raise ExtractionError("unsupported file type")
    return PlaintextExtractor()
```

Text is read as text, whatever its name is. `looks_binary` recognizes everything else by NUL bytes together with other control characters that no text contains, and the scan reports it as unsupported. NUL bytes alone prove nothing, as the next section shows. What the scan never does is count a file that it did not read.

### Plaintext Extraction

The `PlaintextExtractor` reads files in chunks to keep memory bounded:

```python
class PlaintextExtractor:
    def extract(self, source: Source) -> Iterator[TextChunk]:
        text = TextIOWrapper(
            source.file,
            encoding=detect_encoding(source.file),
            errors="replace",
        )
        first_line = 1

        for lines in batch_lines(text):
            yield TextChunk(
                text="".join(lines),
                location=replace(
                    source.location, line=first_line, column=1
                ),
            )
            first_line += len(lines)
```

`batch_lines` ends a chunk after 500 lines, or as soon as it has a million characters. Tables and nested values go through it as well. The `Location` of a `TextChunk` says where its first character is, and the line of a match is counted from there (see [Shared Scoring Module](#shared-scoring-module)). The `errors="replace"` parameter means binary-contaminated text files (common in log files with embedded binary data) will not crash the extractor.

Some Windows tools write UTF-16 by default. Read as UTF-8, such a file matches no pattern at all, because there is a zero byte between any two digits. `guess_encoding` recognizes UTF-16 and UTF-32 by the byte-order mark at the start of the file. If there is none, it tries each of them and takes the one that turns the bytes into mostly Latin characters:

```python
for encoding in UNMARKED_ENCODINGS:
    text = sample.decode(encoding, errors="replace").replace("\0", "")
    latin = text.encode("latin-1", errors="ignore")
    if len(latin) > max(1, len(text) // 2):
        return encoding

return DEFAULT_ENCODING
```

Counting the zero bytes would be simpler, but it goes wrong for ordinary logs. If `logrotate` cuts a log off while a program has it open, the program can go on writing at its old position, and everything before that becomes a hole of zero bytes. A power failure can leave one at the end of a file. That is why the NUL characters are dropped before counting, and why `read_sample` looks for the first bytes behind such a hole, however long it is.

### Tables

A column of 9-digit numbers means nothing without its heading, and the heading is only at the top. `label_rows` in `extractors/tables.py` repeats it in front of every cell:

```python
def label_rows(rows: Iterable[Sequence[str]]) -> Iterator[str]:
    headings: list[str] = []

    for number, cells in enumerate(rows):
        yield CELL_SEPARATOR.join(
            f"{heading}: {cell}" if heading else cell
            for heading, cell in zip_longest(
                headings, cells, fillvalue=""
            )
            if cell.strip()
        )
        if number < HEADING_SEARCH_ROWS:
            headings = _pick_headings(headings, cells)
```

The first row is not always the right one. People put a title above a table, and an exported report may start with its name and date. `_pick_headings` looks at the first 20 rows and takes the one with the most names:

```python
def _pick_headings(
    headings: list[str], cells: Sequence[str]
) -> list[str]:
    words = [" ".join(cell.split()) for cell in cells]
    names = [
        word if HEADING.fullmatch(word) else "" for word in words
    ]
    is_data = any(
        heading and word and not name
        for heading, word, name in zip(
            headings, words, names, strict=False
        )
    )
    if is_data or sum(map(bool, names)) <= sum(map(bool, headings)):
        return headings
    return names
```

A row with a value below one of the headings is data and never replaces them, however many names it holds.

A file without headings starts with data, and repeating an SSN from the first row on every following row would multiply one finding by thousands. `HEADING` therefore only accepts cells that read like a name: they start with a letter and hold no `@` and no digits, except for up to three at the end (`phone2`).

### Nested Values

JSON, YAML, Parquet, and Avro files hold values inside of values. `label_values` in `extractors/values.py` writes each of them as one line with the keys that lead to it, such as `employee/ssn: 456789012`:

```python
def label_values(document, name="", expansion=None):
    seen: set[int] = set()
    levels = [iter([(name, document)])]

    while levels:
        for path, value in levels[-1]:
            if isinstance(value, dict | list | tuple):
                if id(value) not in seen:
                    seen.add(id(value))
                    levels.append(_name_items(path, value))
                    break
            elif text := _to_text(value):
                if expansion is not None:
                    excess = max(0, len(path) - LABEL_NORMAL_CHARS)
                    expansion.count_streamed(len(text) + excess)
                yield f"{path}: {text}" if path else text
        else:
            levels.pop()
```

A label must not create matches of its own. In a lock file, the package `eslint@9.39.1` has a key `resolution`, and joined with a dot the two would read like an email address. A slash cannot be part of an address or a number.

Numbers are written out as well as strings, because SSNs and card numbers are often stored as numbers. `_to_text` leaves out what cannot be one: dates, booleans, and fractions like `0.4532015112830366`, whose digits can pass the checks for a card number by chance.

The set `seen` is there because of YAML. A document can give a list a name and use it again in many places:

```yaml
a: &a [x, x, x, x, x, x, x, x, x]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
```

Every line multiplies the number of values by nine, so 20 lines stand for more values than a computer can go through. In memory, `*a` is the same list each time. Reading each list once finds everything that is in the file, and takes 20 steps for 20 lines.

A single text can be repeated as well, by an alias in YAML or by a dictionary in a Parquet file, and it is written out every time. `expansion` counts that, and stops a small file that would become gigabytes of text (see [Files Inside Files](#files-inside-files)).

The database scanner uses `label_values` as well, for array columns and MongoDB documents.

### Files Inside Files

A ZIP archive with a PDF in it is two formats, and so is an email with a spreadsheet attached. The extractors for archives and emails only know how to list what is inside. Each member is a name with a function that reads its content, and `MemberExtractor` in `extractors/members.py` does the rest:

```python
def extract(self, container, members):
    unread: list[str] = []

    for name, read in members:
        if container.depth >= MAX_ARCHIVE_DEPTH:
            raise ExtractionError(
                f"nested deeper than {MAX_ARCHIVE_DEPTH} levels"
            )

        try:
            yield from self._extract_member(container, name, read())
        except Exception as exc:
            unread.append(f"{name} ({describe_failure(exc)})")

    if unread:
        listed = ", ".join(unread[:MAX_LISTED_MEMBERS])
        raise ExtractionError(
            f"{len(unread)} of its members not read: {listed}"
        )
```

`_extract_member` finds the extractor for the name of the member and gives it a new `Source`, which reads from memory. If that extractor is the one for archives, the same code runs again, one level deeper.

A compressed file can expand to a thousand times its size, and nesting multiplies that. `ExpansionLimit` in `limits.py` therefore counts everything that comes out of one file, on all levels:

```python
def check(self, size: int) -> None:
    _compare(self._used + size, self._limit)

def count_streamed(self, size: int) -> None:
    self.check(size)
    self._used += size

def count(self, size: int) -> None:
    _compare(self._loaded + size, MAX_TOTAL_BYTES)
    self.count_streamed(size)
    self._loaded += size
```

`_compare` raises an `ExtractionError` if the first number is larger. `count` is for data that is in memory as a whole, like a file from an archive, and `count_streamed` for data that is read piece by piece. `check` counts nothing. It asks if something would still fit, before a library loads it.

DOCX and XLSX files are ZIP archives too. The libraries that read them expand their parts into memory without asking, so `_count_parts` in `extractors/office.py` adds up the sizes in the directory of the archive before it opens the document. openpyxl reads a sheet row by row, but it holds a whole row at a time, and it makes up all rows that are missing between two others. `_check_row_width` and `_write_cells` stop at a sheet with more columns or rows than Excel allows.

### Emails

A mail is a tree of parts. Below `multipart/alternative`, the parts are versions of the same text, usually one in plain text and one in HTML. It is tempting to read only the plain text, but nothing makes sure that it says the same. In some mails it is only a note that the message is in HTML. `_chunk_versions` in `extractors/email.py` therefore yields all of them:

```python
lines = [f"{name}: {value}" for name, value in headers if value]
first, *others = [
    text for text in versions if text.strip()
] or [""]

text = "\n".join([*lines, first])
if text.strip():
    yield TextChunk(text=text, location=location)
for text in others:
    yield TextChunk(
        text=text, location=location, is_other_version=True
    )
```

`_read_html` makes two versions of the HTML. In the first, every tag is replaced by a space. Mail programs put so much style between two cells of a table that a label would be too far away from its value. The second still has the tags, because a link can hold a token that the text around it does not show.

A value that is in all of them would be reported three times. The scanner hands the matches of the earlier versions to `matches_to_findings`, which leaves out what was reported from them.

An Outlook file can hold a version in RTF. The markup of RTF does not change how a value is written, so it is scanned as it is.

### Extension Map Construction

The `_build_extension_map` function in `file_scanner.py` constructs the mapping from extensions to extractors:

```python
def _build_extension_map() -> dict[str, Extractor]:
    ext_map: dict[str, Extractor] = {}
    members = MemberExtractor(
        lambda name: ext_map.get(_get_full_suffix(Path(name)))
    )

    extractors: list[Extractor] = [
        PlaintextExtractor(),
        PDFExtractor(),
        DocxExtractor(),
        XlsxExtractor(),
        XlsExtractor(),
        CsvExtractor(),
        JsonExtractor(),
        XmlExtractor(),
        YamlExtractor(),
        ParquetExtractor(),
        AvroExtractor(),
        ArchiveExtractor(members),
        EmlExtractor(members),
        MsgExtractor(members),
    ]

    for extractor in extractors:
        for ext in extractor.supported_extensions:
            ext_map[ext] = extractor

    return ext_map
```

The extractors for archives and emails look up the extractor for a member in the same map. They get a function for it and not the map, because the map is not complete before they exist themselves.

Adding a new format means creating an extractor class with `extract` and `supported_extensions`, then adding it to this list and its extensions to `SCANNABLE_EXTENSIONS` in `constants.py`, the default for the files that a directory scan picks up. The scanner does not need to know anything about the format, and files of that format are read inside archives as well.

### File Scanner Walk Logic

The `FileScanner._scan_directory` method applies a chain of filters before dispatching to an extractor:

```python
def _scan_directory(self, directory, result):
    max_size_mb = self._file_config.max_file_size_mb

    for path in self._walk(directory, result):
        if _get_full_suffix(path) not in self._allowed_extensions:
            continue

        try:
            status = path.stat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            self._record_failure(path, exc, result)
            continue

        if not S_ISREG(status.st_mode) or status.st_size == 0:
            continue

        if status.st_size > max_size_mb * MB_BYTES:
            record_error(
                result, f"Skipped, over {max_size_mb} MB: {path}"
            )
            continue

        self._scan_file(path, result)
```

`_walk` wraps `Path.walk`. It drops excluded folders before entering them, so a large `node_modules` costs nothing, and it records every folder it is not allowed to list. A file that is skipped because of its extension or an exclude pattern was skipped on purpose. A file that is too large was not, so it is listed as an error.

The type of a path comes from `stat` and not from `Path.is_file`, which answers `False` for a file it may not look at since Python 3.14. A file nobody could read would then be skipped like an empty one. Only a broken link is passed over, because there is nothing behind it.

The `_get_full_suffix` function handles compound extensions like `.tar.gz` and `.tar.bz2` by checking the filename suffix before falling back to `path.suffix.lower()`. For `.env.production` the suffix would be `.production`, which says nothing, so names that start with `.env` count as `.env` files.

The exclusion check compares every pattern with the name of a file or folder and with its path below the scanned folder, and `_walk` runs it at every level. A pattern like `__pycache__` therefore matches regardless of depth, and `docs/drafts` only in one place.

## Network Analysis

### Scanner Orchestration

The `NetworkScanner` ties together the network modules into a multi-pass, protocol-aware pipeline:

```python
def _scan_pcap(self, path, result):
    tracker = FlowTracker()
    dns_detector = DnsExfilDetector(
        entropy_threshold=(
            self._net_config.dns_label_entropy_threshold
        ),
    )

    try:
        for packet in read_pcap(path, self._net_config.max_packets):
            result.targets_scanned += 1
            tracker.add_packet(packet)
            try:
                self._check_packet(packet, path, dns_detector, result)
            except Exception as exc:
                reason = describe_failure(exc)
                record_error(
                    result,
                    f"Packet {packet.number} not fully scanned ({reason})",
                )
    except Exception as exc:
        reason = describe_failure(exc)
        record_error(result, f"Not fully scanned: {path} ({reason})")

    capture = Location(source_type="network", uri=str(path))
    self._report_indicators(
        dns_detector.check_txt_volume(), capture, result
    )
    self._scan_reassembled_flows(tracker, path, result)
```

Every packet goes into the `FlowTracker` for later TCP reassembly and through `_check_packet`, which looks for signs of exfiltration in a single packet. It feeds DNS queries on port 53 to the `DnsExfilDetector`, and has `detect_base64_payload` check every payload for base64/hex-encoded data. After the loop, TXT query volume ratios are checked and TCP flows are reassembled for content scanning.

The two `try` blocks keep a problem as small as it is. Whoever can send a packet decides what is in it, and one that trips up a parser must not hide a million others. An error in a packet costs the check of that packet, and its payload is still part of the flow. If the file itself is damaged at some point, only the loop ends early, and every packet before that point is still scanned.

`_scan_reassembled_flows` hands what each side of a flow sent to `_scan_stream`:

```python
def _scan_stream(self, stream, transport, location, result):
    if transport == "udp":
        self._scan_payload(stream, location, result)
        return

    protocol = identify_protocol(stream)
    if protocol in ENCRYPTED_PROTOCOLS:
        return
    if protocol == "unknown" and not contains_tls(stream):
        self._check_entropy(stream, location, result)

    gaps: list[str] = []
    for part in split_http(stream):
        if isinstance(part, HttpMessage):
            gaps.append(part.gap)
        elif identify_protocol(part) in ENCRYPTED_PROTOCOLS:
            continue
        self._scan_payload(part, location, result)

    if reasons := ", ".join(dict.fromkeys(filter(None, gaps))):
        raise ExtractionError(reasons)
```

TLS and SSH streams are skipped entirely since the content is encrypted and cannot be scanned. Everything else goes through `split_http`, which returns the HTTP messages in a stream and the bytes around them. A stream without any HTTP comes back in one piece. `_scan_payload` decodes bytes as UTF-8 text and runs the detectors on them.

Of an HTTP message, `_extract_http_text` takes the URI, the body, and the headers that can hold credentials. `CREDENTIAL_HEADER` looks for words like `auth`, `cookie`, `key`, and `token` in the name of a header, so `X-Api-Key` and `X-Auth-Token` are covered without a list of what every vendor calls them. The name stays in front of the value, because it can be all that tells what the value is: a random string becomes an API key by the label `X-Api-Key`. A header that goes on over several lines is taken too, whatever its name is. Hardly any program still writes headers like that, so the lines can just as well be text of another kind.

### HTTP Messages

A browser sends many requests over the same connection, so a parser that reads one message per stream misses nearly everything. In theory, the next message starts where the body of the last one ends, and the headers say how long that body is. A capture breaks this in two ways. The answer to a `HEAD` request has the `Content-Length` of a body that is not sent. And if the capture missed a packet, the body is shorter than it should be. A parser that trusts the number swallows the start of the next message, and is lost from there on.

`split_http` in `network/protocols.py` searches for the next start line instead of expecting it:

```python
def split_http(stream: bytes) -> Iterator[HttpMessage | bytes]:
    position = unread = 0
    while start := HTTP_START.search(stream, position):
        message, position = _read_message(stream, start)
        if message is not None:
            if unread < start.start():
                yield stream[unread:start.start()]
            yield message
            unread = position
    if unread < len(stream):
        yield stream[unread:]
```

An answer that is directly followed by another answer has no body, whatever its headers say. For every other message, `_read_body` only believes a `Content-Length` if a message, or the end of the stream, follows the body. Otherwise the body ends where the next message starts:

```python
end = position + int(length)
is_complete = end == len(stream) or (
    end < len(stream) and HTTP_START.match(stream, end)
)
if not is_complete:
    end = min(end, _find_message(stream, position))
```

The same goes for a body whose size is not known, because the `Content-Length` is missing or not a number. Whatever does not belong to a message, such as the rest of one whose start was not captured, is returned as bytes and scanned as text. Nothing is dropped just because the parser cannot make sense of it.

Most web servers compress what they send, and a compressed SSN matches no pattern. Two headers can say so: `Content-Encoding` is about the content itself, and `Transfer-Encoding` about the way it is sent, as in `gzip, chunked`. Each can name several encodings in the order in which they were applied. `_read_body` joins the chunks, and `_decode_body` undoes the rest from the last to the first:

```python
limit = ExpansionLimit(len(body))
gap = ""
for name, encoding in _list_encodings(headers):
    if body and encoding not in ZLIB_ENCODINGS:
        return body, f"{name} of the HTTP body is not supported"
    content, damage = _inflate(body, limit)
    if content or not damage:
        body = content
    gap = gap or damage
return body, gap
```

The `ExpansionLimit` is the same as for archives. `_inflate` feeds the data to `zlib` in small steps, so it keeps what comes before a damaged place:

```python
while not decompressor.eof and (
    step := compressed.read(INFLATE_STEP_BYTES)
):
    piece = decompressor.decompress(step)
    limit.count(len(piece))
    content += piece
```

If part of a body cannot be read, because it is damaged or packed with a method like `br` that the standard library does not know, the `gap` of the message says so. `_scan_stream` scans what there is and then raises, like an extractor does, and the flow is reported as not fully scanned.

### Findings From Indicators

DNS exfiltration indicators and encoded payload detections are converted to `Finding` objects through `_indicator_to_finding`, which maps indicator types to rule IDs via the `EXFIL_RULE_MAP` lookup table. `_report_indicators` then drops the ones that `disable_rules`, `min_confidence`, or `severity_threshold` rule out. Regex-based detections from reassembled flows go through `matches_to_findings` like in the other scanners.

### PCAP Parsing

The `read_pcap` function in `network/pcap.py` reads packets using dpkt and yields `PacketInfo` structs:

```python
def read_pcap(path, max_packets=0):
    decoders = _frame_decoders()
    unsupported: set[int] = set()
    frame_count = 0
    packet_count = 0

    for frame in _read_frames(path):
        frame_count = frame.number
        decode = decoders.get(frame.link_type)
        if decode is None:
            unsupported.add(frame.link_type)
            continue

        packet = _parse_frame(frame, decode)
        if packet is not None:
            yield packet
            packet_count += 1
            if packet_count == max_packets:
                break
    ...
```

`_read_frames` handles both PCAP (libpcap) and PCAPNG (Wireshark's newer format). dpkt is used instead of Scapy because it is about ten times as fast for bulk packet parsing. Scapy constructs rich protocol objects with dissection layers; dpkt does minimal parsing and gives you raw bytes.

A frame is only bytes until you know its link type, the number in the capture file that says which header comes first:

```
Ethernet (1)         dst MAC | src MAC | 08 00 | 45 00 ...  IPv4
Linux cooked (113)   14 bytes of other fields | 08 00 | 45 00 ...
Raw IP (101)         45 00 ...
```

With the wrong decoder, the bytes at the place of the type field mean something else, and the frame looks like one without an IP packet. No error is raised, and the capture seems to be empty. `_frame_decoders` maps each supported link type to its decoder, and a link type that is not in the map becomes an error at the end of `read_pcap`. A capture without a single TCP or UDP packet becomes one as well, because then nothing was scanned.

`_parse_frame` follows the layers of a frame down to TCP or UDP and remembers the last IP header on the way, so packets inside of a GRE or IP-in-IP tunnel are found with the addresses of the hosts that talk through it. It stops at ICMP. An ICMP error quotes the packet that caused it, and that packet was sent by another host at another time.

One thing is left out. A UDP datagram that is too large for one frame is sent as several IP fragments, and only the first of them has the port numbers. The others are not put back together, so what they carry is not scanned.

### TCP Flow Reassembly

The `FlowTracker` in `network/flow_tracker.py` groups packets into flows and reassembles TCP streams:

```python
def make_flow_key(packet):
    forward = (
        packet.src_ip, packet.dst_ip,
        packet.src_port, packet.dst_port,
        packet.protocol,
    )
    reverse = (
        packet.dst_ip, packet.src_ip,
        packet.dst_port, packet.src_port,
        packet.protocol,
    )
    return min(forward, reverse)
```

The bidirectional key is the lexicographically smaller of the forward and reverse 5-tuples. This means `(A->B)` and `(B->A)` packets land in the same flow. Inside the flow, the segments are stored per sender, because each side counts its bytes from a random start of its own:

```
client   seq 895 "GET / HT"   seq 903 "TP/1.1..."
server   seq   9 "HTTP/1.1 200 OK..."

one list, sorted by sequence number:   server, client, client
the numbers of the two sides say nothing about each other
```

`reassemble_sides` therefore returns one byte stream for each sender:

```python
def reassemble_sides(flow: FlowStats) -> list[bytes]:
    join = (
        _join_segments
        if flow.protocol == "tcp" else _join_datagrams
    )
    return [join(segments) for segments in flow.segments.values()]


def _join_segments(segments: list[Segment]) -> bytes:
    first_seq = segments[0][0]
    ordered = sorted(
        (
            ((seq - first_seq + SEQ_HALF_RANGE) % SEQ_MODULUS, data)
            for seq, data in segments
        ),
        key=lambda segment: segment[0],
    )

    stream = bytearray()
    position = 0
    for offset, data in ordered:
        fresh = data[max(0, position - offset):]
        if fresh:
            stream += fresh
            position = offset + len(data)
    return bytes(stream)
```

Sequence numbers are 32 bits wide and wrap around to 0, so a later segment can have a smaller number. Measuring every number as a distance from the first one keeps the order right across the wrap. `position` is the end of what has been joined so far. A retransmitted segment starts before it, and only the bytes behind `position` are added, which also covers segments that overlap in part.

This is a simplified reassembly. If two segments carry different bytes for the same position, the ones that were joined first stay, and a packet that is missing from the capture leaves no mark.

UDP has no sequence numbers. `_join_datagrams` keeps the datagrams in the order they arrived and puts each on a line of its own, so that two messages do not run into each other.

### Protocol Identification

The `identify_protocol` function in `network/protocols.py` performs Deep Packet Inspection using byte prefix matching:

```python
def identify_protocol(payload: bytes) -> str:
    if not payload:
        return "unknown"

    if _is_http_request(payload):
        return "http"
    if payload.startswith(HTTP_RESPONSE_PREFIX):
        return "http"
    if TLS_RECORD_HEADER.match(payload):
        return "tls"
    if payload.startswith(SSH_PREFIX):
        return "ssh"
    if payload.startswith(SMTP_BANNER_PREFIX):
        return "smtp"

    return "unknown"
```

HTTP requests are identified by checking if the first word before a space is a known HTTP method (`GET`, `POST`, `PUT`, etc.). `TLS_RECORD_HEADER` matches the start of a TLS record: one byte for the record type (`\x14` to `\x17`) and two for the version (`\x03` and a minor version). A connection starts with a handshake record (`\x16`), but a capture can start in the middle of a connection, where application data (`\x17`) comes first. SSH banners start with `SSH-`. SMTP server greetings start with `220`.

Some protocols switch to TLS after a greeting in plain text (STARTTLS), so the start of the stream does not always give TLS away. `contains_tls` looks for a TLS record that is directly followed by another one anywhere in the stream. The entropy check uses it to leave those connections alone.

This matters for DLP because the same sensitive data requires different handling depending on the transport protocol. An SSN in an HTTP body can be read and flagged with high confidence. The same SSN in a TLS-encrypted stream cannot be read, but you can flag the flow as "encrypted traffic containing unknown data" and correlate with other signals.

### DNS Exfiltration Detection

The `DnsExfilDetector` in `network/exfiltration.py` analyzes DNS queries for patterns that suggest data tunneling:

```python
def _check_subdomain_entropy(self, name, src_ip, dst_ip):
    encoded = "".join(
        part for part in _split_subdomain(name)
        if ENCODED_PART.search(part) and not HEX_PART.fullmatch(part)
    )
    entropy = shannon_entropy_str(encoded)
    if entropy > self._entropy_threshold:
        return ExfilIndicator(
            indicator_type="dns_high_entropy",
            description=(
                f"High subdomain entropy ({entropy:.2f}) "
                f"suggesting DNS tunneling"
            ),
            confidence=min(
                0.95,
                0.50 + (entropy - 3.0) * 0.15,
            ),
            source_ip=src_ip,
            dest_ip=dst_ip,
            evidence=name,
            redacted_evidence=_redact_name(name),
        )
```

The name in the evidence is the stolen data in an encoded form. `_redact_name` replaces everything in front of the domain with `[REDACTED]`, and that is the version a report shows unless the redaction style is `none`.

Entropy goes up with the number of different characters, and any long text has many of them. Everything in front of the domain in `the-quick-brown-fox-jumps.over.the.lazy-dog.example.org` measures 4.56, which is more than most base64 text of 30 characters does. The detector therefore looks at the parts of a name. `_split_subdomain` takes off the last two labels (the registerable domain) and splits the rest at dots, dashes, and underscores. Words have no digits, and numbers have no letters. Encoded data mixes them, so only those parts are joined and measured:

| Name | Measured | Entropy |
|------|----------|---------|
| `www.example.com` | nothing | 0.00 |
| `internal-frontend-alb-1839274650.eu-central-1.elb.amazonaws.com` | nothing | 0.00 |
| `shop-prod.cluster-cq7x2mzkd9ab.us-east-1.rds.amazonaws.com` | `cq7x2mzkd9ab` | 3.58 |
| `bmFtZSxzc24KQ.W5uIExlZSw0NT.YtNzgtOTAxMgo.evil.com` | the first two labels | 4.47 |

The last label of the last name happens to have no digit and is taken for a word, but the other two are enough. Joining them matters, because a tunnel can cut its data into short labels, and no text of 13 characters gets above 3.7.

A tunnel does not have to encode its data, because a DNS name can hold any bytes. `ENCODED_PART` matches those as well, but first the name has to be read. dpkt decodes names as strict UTF-8 and raises an error at the first byte that is not text, which would let exactly the suspicious queries through. `parse_dns` therefore reads the questions itself:

```python
def _read_dns_name(payload: bytes, position: int) -> tuple[str, int]:
    labels: list[bytes] = []
    while length := payload[position]:
        if length > DNS_LABEL_MAX_BYTES:
            raise ValueError("not a label")
        labels.append(payload[position + 1:position + 1 + length])
        position += 1 + length
    name = b".".join(labels).decode("utf-8", errors="surrogateescape")
    return name, position + 1
```

With `surrogateescape`, each byte that is not text becomes one character of its own. With `replace`, all of them would become the same character. A label of 40 random bytes would then measure about 3.4 instead of 5.1, and stay below the threshold of 4.0.

Hex needs a check of its own. It has 16 digits, so its entropy never exceeds 4.0, however random the data is. `_check_hex_digits` counts them instead and reports names with more than 32. Hashes and UUIDs have up to 32, and cloud services use both in host names.

`check_txt_volume` compares the number of TXT queries to a domain with all queries to it. The ratio means nothing for a handful of queries: one lookup of `_acme-challenge` for a certificate would be 100%. It is only checked from 10 TXT queries on (`TXT_VOLUME_MIN_QUERIES`).

The confidence score scales linearly from 0.50 (at entropy 3.0) to 0.95 (at entropy 6.0). This captures the observation that higher entropy means more confident detection: entropy 4.1 might be a CDN hash, but entropy 5.5 is almost certainly encoded data.

### Encoded Payloads

`detect_base64_payload` looks in every packet for runs of at least 40 characters that base64 is written with: letters, digits, `+`, and `/`. Two ordinary things are written with the same characters. One is hex, which every hash is printed in. The other is the path of a URL, like `/api/v2/customers/identity/verification/status`.

A run is therefore split at its slashes. Parts that are hex numbers are never base64. They are reported as hex if they have 64 digits or more, so a SHA-256 is one finding, and a Git commit ID is none. If any other parts are left, the run is base64 unless `_is_path` says that it is a path:

```python
CHANGE_OF_KIND = re.compile(
    rb"(?<=[a-z])(?=[A-Z0-9])|(?<=[A-Z])(?=[a-z0-9])"
    rb"|(?<=[0-9])(?=[A-Za-z])"
)

def _is_path(matched: bytes, parts: list[bytes]) -> bool:
    if b"/" not in matched or REPEATED_LETTER.search(matched):
        return False
    changes = sum(len(CHANGE_OF_KIND.findall(part)) for part in parts)
    return changes <= PATH_MAX_CHANGES * sum(map(len, parts))
```

In base64, small letters, capitals, and digits take turns: in random data, more than half of all characters are of another kind than the one before. In the words of a path hardly any are, so the limit is a quarter (`PATH_MAX_CHANGES`). Entropy cannot make this distinction, because the two overlap: a long path can reach 4.7, and 40 characters of base64 can stay below 4.5.

The exception is data with many equal bytes. Zeros become `AAAA`, which does not change at all. But no word repeats a letter four times, so a run that does is never taken for a path.

## Compliance and Severity Classification

### Severity Mapping

The `score_to_severity` function in `compliance.py` maps confidence scores to severity levels using a threshold table:

```python
SEVERITY_SCORE_THRESHOLDS = [
    (0.85, "critical"),
    (0.65, "high"),
    (0.40, "medium"),
    (0.20, "low"),
]

def score_to_severity(score: float) -> Severity:
    for threshold, severity in SEVERITY_SCORE_THRESHOLDS:
        if score >= threshold:
            return severity
    return "low"
```

The thresholds are tuned so that:
- **Critical** (0.85+): checksum-validated matches with context keywords (e.g., SSN near "social security")
- **High** (0.65+): checksum-validated matches or strong context without validation
- **Medium** (0.40+): pattern matches without strong validation or context
- **Low** (0.20+): weak matches that might be false positives

### Framework Mapping

The `RULE_FRAMEWORK_MAP` in `compliance.py` is a static lookup table:

```python
RULE_FRAMEWORK_MAP = {
    "PII_SSN": ["HIPAA", "CCPA", "GLBA", "GDPR"],
    "PII_DRIVERS_LICENSE_FL": ["CCPA", "HIPAA"],
    "FIN_CREDIT_CARD_VISA": ["PCI_DSS", "GLBA"],
    "FIN_CREDIT_CARD_MC": ["PCI_DSS", "GLBA"],
    "FIN_IBAN": ["GDPR", "GLBA"],
    "HEALTH_NPI": ["HIPAA"],
    "NET_DNS_EXFIL_HIGH_ENTROPY": [],
    ...
}
```

Rule IDs match actual detection rules rather than using generic categories. Credit card rules are split by brand (`FIN_CREDIT_CARD_VISA`, `FIN_CREDIT_CARD_MC`, `FIN_CREDIT_CARD_AMEX`, `FIN_CREDIT_CARD_DISC`), each triggering PCI-DSS and GLBA. State-specific driver's license rules (`PII_DRIVERS_LICENSE_FL`, `PII_DRIVERS_LICENSE_IL`) map to CCPA and HIPAA alongside the generic CA pattern. Network exfiltration indicators (`NET_DNS_EXFIL_*`, `NET_ENCODED_*`) carry empty framework lists since DNS tunneling is a detection concern, not a regulatory data type.

SSNs trigger four frameworks because they are considered protected health information (HIPAA), personal information (CCPA), financial identifiers (GLBA), and personal data (GDPR). Every rule also has a corresponding entry in `RULE_REMEDIATION_MAP` with specific guidance text. Unknown rules fall back to a generic default.

The mapping is intentionally conservative. An email address also falls under HIPAA if a clinic or an insurer stores it for a patient, but without business context the scanner cannot determine that. The listed frameworks are the ones where the mere presence of the data type creates a compliance obligation.

## Shared Scoring Module

The `matches_to_findings` function in `scoring.py` centralizes the conversion from `DetectorMatch` to `Finding`. All three scanners import from this single location instead of duplicating the severity/compliance/redaction logic:

```python
def matches_to_findings(
    matches: Sequence[DetectorMatch],
    text: str,
    location: Location,
    policy: ReportPolicy,
    other_versions: Sequence[DetectorMatch] = (),
) -> list[Finding]:
    reported = policy.select(matches)
    if other_versions:
        known = set(map(_spell_value, policy.select(other_versions)))
        reported = [
            match for match in reported
            if _spell_value(match) not in known
        ]
    if not reported:
        return []

    redactor = Redactor(
        text,
        [(match.start, match.end) for match in matches],
        policy.redaction_style,
    )
    lines = LineIndex(text, location)
    return [
        Finding(
            rule_id=match.rule_id,
            rule_name=match.rule_name,
            severity=score_to_severity(match.score),
            confidence=match.score,
            location=lines.locate(match.start),
            redacted_snippet=redactor.snippet(
                match.start, match.end
            ),
            compliance_frameworks=_frameworks(match, policy),
            remediation=get_remediation_for_rule(match.rule_id),
        )
        for match in reported
    ]
```

The function chains the report thresholds, severity classification, compliance framework lookup, remediation guidance, and redaction in one call. `_frameworks` handles the case where a detection rule carries its own `compliance_frameworks` list: those are merged with the frameworks from the compliance module, reduced to the ones enabled in the config, and sorted for deterministic output.

It takes all matches of a text at once because of the redactor, which has to hide each of them in the snippets of the others. That includes matches that are not reported. An IP address with a score of 0.15 is below the threshold, but it is still an IP address.

`policy.select` picks the matches that are above the thresholds and not at an allowlisted domain. `other_versions` holds the matches of the same text in another form, which only [emails](#emails) have. `_spell_value` uses `join_groups` from the allowlist, so a phone number counts as the same one if the HTML has it as `tel:+12125550147` and the plain text as `(212) 555-0147`.

The location that comes with a text is the one of its first character, and a text can be 500 lines long. `LineIndex` finds the line of each match. It searches for the line breaks once, and `locate` looks up how many of them come before a position:

```python
def locate(self, position: int) -> Location:
    if self._start.line is None:
        return self._start

    passed = bisect_left(self._line_breaks, position)
    line_start = self._line_breaks[passed - 1] + 1 if passed else 0
    column = (
        None if self._start.column is None
        else position - line_start + 1
    )
    return replace(
        self._start,
        line=self._start.line + passed,
        column=column,
    )
```

Texts that have no lines in the file, like the page of a PDF, come without a line number, and their location stays as it is.

`ReportPolicy` holds the settings that decide what a report contains: the redaction style, `min_confidence`, `severity_threshold`, the compliance frameworks, and the allowlisted email domains. Each scanner builds it once:

```python
self._policy = ReportPolicy.from_config(config)
```

Adding a new compliance framework or changing severity thresholds affects all three scanners uniformly without touching scanner code.

## Redaction

The `Redactor` class in `redaction.py` writes the snippets for one text:

```python
class Redactor:
    def __init__(self, text, spans, style):
        self._text = text
        self._style = style
        self._context = (
            _mask_values(text, spans)
            if style == "partial" else text
        )

    def snippet(self, start, end):
        if self._style == "full":
            return REDACTED_LABEL

        value = self._text[start:end]
        if self._style == "partial":
            value = _partial_redact(value)
        ...
```

A snippet has two parts, and each needs its own treatment: the detected value, and the 20 characters on either side of it. The `_partial_redact` function applies format-aware masking to the value:

```python
def _partial_redact(value):
    stripped = value.replace("-", "").replace(" ", "")

    if len(stripped) >= 9 and stripped.isdigit():
        return MASK_CHAR * (len(value) - 4) + value[-4:]

    if "@" in value:
        local, domain = value.rsplit("@", maxsplit=1)
        shown = local[0] if len(local) > 1 else ""
        return f"{shown.ljust(len(local), MASK_CHAR)}@{domain}"

    if len(value) > 8:
        visible = max(4, len(value) // 4)
        return (
            MASK_CHAR * (len(value) - visible)
            + value[-visible:]
        )

    return MASK_CHAR * len(value)
```

For digit sequences (SSNs, credit cards), it preserves the last 4 digits: `*******6789`. For emails, it keeps the first character and domain: `j***@corp.org`. For other strings (API keys, tokens), it shows the last 25%. Short values of up to 8 characters are fully masked.

The context gives analysts enough surrounding text to understand what the data was near. `_mask_values` prepares it once per text, by masking every match and every word that could be a value:

```python
SENSITIVE_TOKEN = re.compile(
    rf"\S*[\d@]\S*|\S{{{OPAQUE_TOKEN_LENGTH},}}"
)
```

A word could be a value if it holds a digit or an `@`, or if it is 16 or more characters long (`OPAQUE_TOKEN_LENGTH`). The detectors do not know every kind of secret. A PIN or the password of an unknown service is not a match, but quoting it next to one would still leak it. The words that explain a finding, such as `SSN:` or `patient`, have none of these properties and stay readable.

`full` returns `[REDACTED]` without any context. What surrounds a value can identify a person even when the value itself is gone.

## CLI Integration

### Global Option Propagation

The Typer callback stores global options in Click's context dict:

```python
@app.callback()
def main(ctx: typer.Context, config: ..., verbose: ..., version: ...):
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config
    ctx.obj["verbose"] = verbose
```

Subcommands retrieve these via `ctx.ensure_object(dict)`:

```python
def _run_scan(ctx, scan_type, target, output_format, output_file):
    ...
    obj: dict[str, Any] = ctx.ensure_object(dict)
    config_option = obj.get("config_path", "")
    config_path = (
        Path(config_option) if config_option else find_config()
    )
    if config_path is not None and not config_path.exists():
        fail(f"Config file not found: {config_path}")
    ...
    config = load_config(config_path)
    ...
    if output_format:
        config.output.format = output_format
    if output_file:
        config.output.output_file = output_file
    if obj.get("verbose", False):
        config.output.verbose = True
```

This pattern lets `dlp-scan -v -c custom.yml file ./data` propagate the verbose flag and config path to the file scan command without duplicating those options on every subcommand.

The options are written into the loaded config, and the rest of the program only looks there. An option that was not given is empty and leaves the setting from the file alone. That is why `--format` defaults to an empty string and not to `console`: otherwise the default would win over `format: json` in the config file.

### Logging Strategy

The logging level adapts to the output format:

```python
@property
def log_level(self) -> LogLevel:
    if self.output.verbose:
        return "DEBUG"
    if self.logging.level is not None:
        return self.logging.level
    return "INFO" if self.output.format == "console" else "WARNING"
```

Log messages go to stderr and never mix with a report on stdout, so `dlp-scan file ./data -f json | jq` works at every level. When output is machine-readable (JSON, SARIF, CSV), the level is WARNING, so that a CI job only shows log lines when something went wrong. For console output, INFO-level logging provides progress feedback. Verbose mode enables DEBUG for troubleshooting.

With `logging.log_file` the messages are also appended to a file, and `logging.json_output` writes them as JSON lines.

### Report Conversion

The `report convert` command reads a JSON scan result and regenerates it in another format:

```python
@report_app.command("convert")
def convert(input_file, output_format="sarif", output_file=""):
    ...
    result = _load_report(input_file)
    engine = ScanEngine(ScanConfig())
    output = engine.generate_report(result, output_format)
    ...

def _load_report(input_file: str) -> ScanResult:
    from pydantic import TypeAdapter

    try:
        report = json.loads(Path(input_file).read_bytes())
        fields = {
            **report["scan_metadata"], "findings": report["findings"]
        }
        return TypeAdapter(ScanResult).validate_python(fields)
    except OSError as exc:
        fail(f"Cannot read {input_file}: {exc.strerror}")
    except (KeyError, RecursionError, TypeError, ValueError):
        fail(f"Not a dlp-scan JSON report: {input_file}")
```

The reporters expect a `ScanResult`, but `json.loads` only produces dicts, lists, and strings. `ScanResult`, `Finding`, and `Location` are plain dataclasses, and Pydantic's `TypeAdapter` can build those without any code that lists their fields. It turns timestamps back into `datetime` objects and checks every value on the way. The converted report therefore keeps the start time and the tool version of the scan, which matters if it is kept as evidence.

The check also stops `report summary` from calling a wrong file clean. A SARIF report is valid JSON too, but it has no `findings` at the top level. Treating that as an empty list would print "No findings detected" for a report full of them.

## Testing Strategy

### Property-Based Testing

The project uses Hypothesis for property-based testing. Instead of testing a few known inputs, a test states a rule that holds for all of them, and Hypothesis looks for an input that breaks it.

For validators: Hypothesis generates random numbers. Exactly one check digit makes a number pass `luhn_check`, and exactly one pair of them `iban_check`. For `nhs_check` it is at most one, because some numbers have none. Changing any single digit has to make a valid number fail.

For the context boost: Hypothesis puts a keyword at varying distances and verifies that the boost stays between `CONTEXT_BOOST_MIN` and `CONTEXT_BOOST_MAX`, and that a closer keyword never gives a lower one.

For redaction: Hypothesis puts SSNs, card numbers, email addresses, and tokens in any order, with different separators between them. No snippet may show any of them.

For TCP reassembly: Hypothesis cuts a stream into segments that overlap, repeat, arrive in any order, and may cross the point where sequence numbers wrap around. The original bytes have to come out every time.

For HTTP: Hypothesis sends any number of requests and responses over one connection, with bodies that contain start lines and chunk sizes themselves. Every body has to come out as it was sent.

For line numbers: Hypothesis generates texts, picks a position in one of their lines, and verifies that a finding there names that line and column.

### Tests That Can Fail

A scanner that finds nothing looks the same as one with nothing to find, and so does a test. `123-45-6789` is on the allowlist, so a loop over the SSN findings of a file with that number never runs, and the assertion in it holds whatever the code does. The tests use values that are reported, like `456-78-9012`, and compare the exact findings.

To see whether a test is worth something, break the code on purpose. Take the call of `_partial_redact` out of `Redactor.snippet`, or the call of `rule.validator` out of `PatternDetector.detect`, and run the tests. If all of them still passed, one would be missing.

### Running Tests

```bash
just test                             # everything
uv run pytest tests/test_network      # one part
uv run pytest --cov=src               # everything, with a coverage report
```

Most tests write a real file, capture, or SQLite database and run the real scanner on it. `conftest.py` gives every test an empty working directory and home directory, so your own `.dlp-scanner.yml` has no effect. The modules beside it build what gets scanned: `documents.py` makes office files and emails, `captures.py` makes network traffic, and `fake_servers.py` stands in for PostgreSQL, MySQL, and MongoDB, so no test needs a server.

## Dependencies

- **typer**: CLI framework with type-hint argument declaration. The `Annotated` style avoids decorators stacking up.
- **rich**: Terminal tables with colors. Used by `ConsoleReporter` for severity-colored output.
- **structlog**: Structured logging with stdlib integration. JSON or console rendering based on config.
- **pydantic**: Config validation. Catches invalid YAML values before the scan starts. Also reads saved reports back.
- **ruamel.yaml**: YAML parser that handles 1.2 spec and preserves comments.
- **dpkt**: PCAP parsing. About ten times as fast as Scapy for bulk packet iteration.
- **pymupdf**: PDF text extraction, page by page.
- **python-docx/openpyxl/xlrd**: Office format extraction.
- **defusedxml**: Safe XML parsing. It refuses the entity declarations that XML bombs and XXE attacks need.
- **pyarrow/fastavro**: Parquet and Avro files.
- **asyncpg/aiomysql/pymongo/aiosqlite**: Async database drivers.

## Next Steps

You have seen how the code works. Now:
1. Try the challenges in [04-CHALLENGES.md](./04-CHALLENGES.md) for extension ideas
2. Modify a detection rule and run the tests to see how the scoring changes
3. Scan your own files with `dlp-scan file ./your-directory` and inspect the output
