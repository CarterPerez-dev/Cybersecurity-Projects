# Implementation

## constants.py — The Foundation

Everything that other modules depend on lives here. No business logic, just definitions.

### EncodingFormat Enum

```python
class EncodingFormat(StrEnum):
    BASE64 = "base64"
    BASE64URL = "base64url"
    BASE32 = "base32"
    HEX = "hex"
    URL = "url"
```

`StrEnum` (Python 3.11+) means each member is also a string. You can compare `EncodingFormat.BASE64 == "base64"` and it's `True`. Typer uses this directly for the `--format` option: it auto-generates the choices from the enum values. No separate validation code needed.

### Character Sets

```python
BASE64_CHARSET: Final[frozenset[str]] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
```

Each encoding's valid character set is a `frozenset` for O(1) membership testing. The detector checks `all(c in BASE64_CHARSET for c in stripped)`. With a frozenset, each character lookup is a hash table check instead of a linear scan. For short strings the difference is negligible, but it's the right data structure regardless.

`Final` from `typing` tells mypy these are constants that should never be reassigned.

### Thresholds

`PEEL_MAX_DEPTH = 20` is the number of layers `peel` takes off unless you pass `--max-depth`. In practice, even heavily obfuscated malware payloads rarely exceed 5–6 layers, but the cap keeps an input built from hundreds of layers from filling your terminal.

`CONFIDENCE_THRESHOLD = 0.6` is the minimum score for a detection to be considered valid. This value was tuned to avoid false positives while catching legitimate encodings. Too low and random strings trigger false detections. Too high and short or ambiguous encodings get missed.

`PRINTABLE_RATIO_THRESHOLD = 0.8` is the share of printable characters that decoded data needs to count as readable text.

`MIN_INPUT_LENGTH = 4` rejects trivially short inputs from detection. A 3-character string could match almost any format by coincidence.

`MIN_CONVINCING_LENGTH = 7` is the number of letters and digits that a decode needs before they prove something. Fewer of them often come out by coincidence, too.

`MAX_IDENTIFIER_LENGTH = 128` is the length of a SHA-512 digest in hex. The peeler uses it to tell a value that people handle as text, such as a key or a digest, from a block of encoded data, which is usually longer.

## encoders.py — Pure Transformations

### Encode/Decode Functions

Each format has a dedicated encode and decode function. They're small, focused, and independently testable.

Notable implementation details:

**decode_base64**: Uses `validate=True` in `b64.b64decode()`. Without this flag, Python's base64 decoder silently ignores non-alphabet characters. With it, any invalid character raises `binascii.Error`. This is RFC 4648 strict compliance. The `01-CONCEPTS.md` doc explains what an attacker can do with a decoder that skips characters.

**decode_base64url**: Calls `b64.b64decode()` with `altchars=b"-_"` instead of `b64.urlsafe_b64decode()`, because the latter has no `validate` parameter. Python still accepts `+` and `/` in that mode, so the function rejects them itself.

**decode_base64 and decode_base64url**: Both call `"".join(data.split())` before decoding. This strips all whitespace (newlines, spaces, tabs). Base64 data often comes wrapped at 76 characters (MIME standard), and the decoder needs to handle that.

**decode_base64url and decode_base32**: Both accept input without padding. JWTs leave it out, and TOTP secrets are usually written without it. If there is no `=` at all, `_restore_padding()` adds as many as the last block needs (a block is 4 characters in base64url, 8 in base32). `decode_base64` does not do this, because RFC 4648 requires the padding unless another standard says otherwise.

**decode_base32**: Passes `casefold=True` to `b64.b32decode()`. Base32's alphabet is uppercase only, but users might paste lowercase. Calling `.upper()` on the text first looks like the same thing, but it isn't. Unicode has letters outside ASCII whose capital is an ASCII letter: `"\u017f".upper()` is `"S"`. The decoder would then accept a character that isn't in the alphabet. `casefold` only changes ASCII letters, and everything else stays an error.

**decode_hex**: Accepts whitespace and the common hex separators in `HEX_SEPARATORS` (space, colon, dash, dot) between the bytes. This means `AA:BB:CC`, `AA BB CC`, `AA-BB-CC`, and `AABBCC` all decode correctly. Real hex data comes in many formats: MAC addresses use colons, hex dumps use spaces, some tools use dashes. The detector works with the same constant, so it can't report a separator that the decoder doesn't know.

A separator inside a byte is an error. The `arp` command of macOS prints the MAC address `00:1b:21:0a:0b:0c` as `0:1b:21:a:b:c`. If the decoder simply removed the colons, it would read `01b21abc`, four bytes that are all wrong, and nobody would notice. A line break is different. It only means that the line was full, so wrapped hex may go on in the next line in the middle of a byte.

**encode_url / decode_url**: Support a `form` keyword-only argument. Standard URL encoding uses `%20` for spaces. Form encoding (`application/x-www-form-urlencoded`) uses `+`. The distinction matters for web security testing, so both are supported. The `*` in `def encode_url(data: bytes, *, form: bool = False)` forces `form` to be keyword-only, preventing accidental positional usage.

Both functions work on bytes, not on text. Decoding uses `unquote_to_bytes()` instead of the better known `unquote()`, and the difference matters for attack payloads. `%c0%af` is an invalid UTF-8 sequence that some servers have read as `/`, which lets `..%c0%af` slip past a filter that looks for `../`. `unquote()` returns text, so it replaces both bytes with U+FFFD, the replacement character, and the evidence is gone.

### What Counts as an Error

All five decoders follow one rule: text is an error if any part of it means nothing in the format.

| Format | Error | Not an error |
|--------|-------|--------------|
| base64 | A character outside the alphabet, missing or incomplete padding (`Zg`, `Zg=`) | Whitespace |
| base64url, base32 | A character outside the alphabet, incomplete padding (`Zg=`, `MY=`), a length that no encoder produces | Whitespace, no padding at all (`Zg`, `MY`) |
| hex | A character that is neither a digit nor a separator, half a byte (`abc`, `0:1b`) | Whitespace and separators between bytes, line breaks anywhere |
| url | Nothing | A `%` without two hex digits after it (`100%`, `%zz`) |

The last row looks like an oversight, but every character in percent-encoded text means something. If a `%` doesn't begin a sequence, it is a percent sign. The [URL Standard](https://url.spec.whatwg.org/#percent-decode) that browsers follow says the same. An analyst needs it, too. In 2001, IIS decoded file names twice (CVE-2001-0333), and attackers wrote the backslash of `..\` as `%255c`, or as `%%35c`. The first decode turns either one into `%5c`, the second into a backslash. A strict decoder would have stopped at the first `%` in `%%35c` and called the attack a typo.

### The Registry

```python
ENCODER_REGISTRY: dict[EncodingFormat, tuple[EncoderFn, DecoderFn]] = {
    EncodingFormat.BASE64: (encode_base64, decode_base64),
    ...
}
```

Functions are first-class objects in Python. This dict maps each format to its (encoder, decoder) pair. Dispatch is a dictionary lookup:

```python
def encode(data: bytes, fmt: EncodingFormat) -> str:
    encoder_fn, _ = ENCODER_REGISTRY[fmt]
    return encoder_fn(data)
```

The URL entry uses lambdas (`lambda data: encode_url(data)`) because the URL functions have an extra `form` parameter that doesn't match the `EncoderFn` / `DecoderFn` type signatures. The lambdas create wrapper functions with the default `form=False`.

### try_decode

```python
def try_decode(data: str, fmt: EncodingFormat) -> bytes | None:
    try:
        return decode(data, fmt)
    except (ValueError, binascii.Error, UnicodeDecodeError, UnicodeEncodeError):
        return None
```

The detector needs to attempt decoding without crashing if the input is invalid. `try_decode` wraps `decode` and converts exceptions to `None`. The exception tuple covers all possible decode failures across all formats. This is the "errors as values" pattern, common in functional programming.

## detector.py — Confidence Scoring

### DetectionResult

```python
@dataclass(frozen=True, slots=True)
class DetectionResult:
    format: EncodingFormat
    confidence: float
    decoded: bytes | None
```

Every detection result carries its confidence as a float from 0.0 to 1.0. This is fundamentally different from a binary "is it base64? yes/no" check. A string like `CAFE` could be hex or base64. Confidence scoring lets the system say "it's 60% likely hex, 25% likely base64" and rank accordingly.

### Scorer Walkthrough: _score_base64

This is the most nuanced scorer because base64's character set overlaps with other formats.

**Phase 1 — Quick rejection**:
- Join wrapped lines. All of them must have the same width, only the last may be shorter. Empty lines don't count
- Reject if shorter than 4 characters
- Reject if any character isn't in `BASE64_CHARSET`
- Reject if length isn't divisible by 4

These checks are cheap. If any fails, the function returns 0.0 immediately without attempting a decode. Note that lines are joined, but words aren't. `The quick brown fox` without its spaces is 16 characters of perfectly valid base64.

**Phase 2 — Decode validation**:
- Attempt actual base64 decode with `try_decode`, on the original text and not on the joined lines
- If decode fails, return 0.0 (invalid base64 structure)

The original text matters because `detect_encoding` decodes it once more for the result. If the scorer had tested something else, the tool could report a format and then fail to decode it.

**Phase 3 — Structural scoring**:
- Start at 0.4 (baseline for matching charset + length)
- +0.1 for valid padding, which the decode has just confirmed
- +0.15 for successful decode
- +0.1 if `+` or `/` present (these distinguish base64 from hex/base32)
- +0.1 if capitals and lowercase letters alternate at random (`_has_random_case()`)
- +0.05 for length >= 8
- +0.15 if decoded output is printable text
- -0.4 penalty if the case is not random and there is no padding and no readable decode

That penalty is critical. A hex string like `6332566a636d563049484268655778765957513d` contains only lowercase letters and digits. Without the penalty, it scores 0.4 + 0.1 (padding) + 0.15 (decode) + 0.05 (length) = 0.70 as base64, which is above the threshold. With the penalty: 0.30. Meanwhile the hex scorer gives it 0.80. Hex wins.

The size of the penalty isn't arbitrary either. A string without any sign of base64 can still collect every other bonus and reach 0.95. `NO_SIGNAL_PENALTY` has to push even that below the threshold of 0.6.

### The Hex vs Base64 Disambiguation Problem

This was the hardest detection challenge. Take the hex string from above. It is hex-encoded `c2VjcmV0IHBheWxvYWQ=`, which is base64-encoded `secret payload`.

Every character in that hex string (`0-9`, `a-f`) is also a valid base64 character. The string's length happens to be divisible by 4. Without careful scoring, both formats get similar confidence.

The solution uses two signals:

1. **Case check in base64 scorer**: Hex strings are typically all lowercase or all uppercase. Base64 mixes the cases at random. If that doesn't happen and nothing else points to base64, it gets the -0.4 penalty.

2. **Consistent-case bonus in hex scorer**: If all alphabetic characters are the same case, hex gets a +0.1 bonus.

These two adjustments create reliable separation. The hex string scores 0.80 for hex and 0.30 for base64. An uppercase digest works too: `D41D8CD98F00B204E9800998ECF8427E` scores 0.65 and 0.30.

Base32 and base64 can end up with equal scores, because base32's alphabet is a part of base64's. `_SCORERS` lists the formats from the smallest alphabet to the largest and sorting keeps that order for equal scores, so the tie goes to base32.

### Telling Encoded Data from Words and Numbers

Plain text fits these alphabets as well, and a detector that reports `password` as base32 isn't much use. Each scorer therefore looks for a signal that plain text lacks:

| Scorer | Signal | What it keeps out |
|--------|--------|-------------------|
| `_score_base64` | Padding, or random case | `Password`, `userName`, `/home/Alice/Docs` |
| `_score_base64url` | Random case | `my_variable_name`, `Content-Type`, `data-testId`, UUIDs |
| `_score_base32` | Padding, or a digit in a string that is neither hex nor a name in mixed case | `password`, `toBase64`, `22334455` |
| `_score_hex` | A letter from `a` to `f` | `1234567890`, `10.10.10.10` |

Random case is the tricky one. In `Password` and `/home/Alice/Docs`, no capital comes after a lowercase letter. In base64 that is rare, but in a name like `userName` it is normal. What gives base64 away is how often it happens. `_has_random_case()` splits the text into words, at every capital and at every number:

```
userName              user Name                      4 characters per word
getUserInfoX          get User Info X                3 characters per word
SGVsbG8gV29ybGQh      SG Vsb G 8 g V 29 yb G Qh      1.6 characters per word
```

Text has random case if it has at least four words (`RANDOM_CASE_MIN_WORDS`) and fewer than three characters for each of them (`NAME_WORD_LENGTH`). The whole text counts here, also a `/` or a `-` that belongs to no word. Names like `data-testId` come out a little longer that way, and more of them are kept out. Both numbers come from a measurement. Of 16,000 names in camelCase that base64 could spell, taken from the source of Go, Python, Java, the DOM, and this repository, 1 in 90 is still detected. Of random 12-byte values, 98 in 100 are. Shorter values are found less often, 77 in 100 with 6 bytes, because 8 characters aren't enough to be sure. Text of more than 128 characters is no name, so there a single capital after a lowercase letter is enough, and a file of many megabytes doesn't have to be split into words.

A row of capitals, as in `XMLHttpRequest`, is one word too, but only up to three letters. Programs are full of zero bytes, and base64 turns those into rows of `A`. `TVqQAAMAAAAEAAAA`, the first 12 bytes of most `.exe` files, would otherwise look like a few long words. Bytes with the value `0xFF` are common in programs as well. They become rows of `/`, or of `_` in base64url, and three of those in a row are also a word.

A readable decode makes up for a missing signal. `QURNSU5T` contains no lowercase letter at all, but it decodes to `ADMINS`, so it is base64. For the same reason `QURNSU4_`, which decodes to `ADMIN?`, is base64url. If the decode isn't readable either, `_score_base64url` returns 0.0 and the others apply `NO_SIGNAL_PENALTY`.

Readable means more here than in the bonus, where 80% printable characters are enough. `_score_base64` and `_score_base64url` want all of them to be printable (`_is_readable()`). They also want a letter in the encoded text, because about every tenth four-digit number decodes to something printable. The file mode `0644` becomes a Cyrillic letter and an `8`.

The shorter a decode is, the less it proves. A block of four characters in base64 holds only three bytes, and those are printable for 1 in 24 English words of that length. `file` decodes to `~)^`. So a text that is a single block has to decode to plain text, which means letters, digits, and whitespace (`_is_plain_text()`). Only 1 in 240 does.

For base32 even that isn't strict enough. It turns `password` into `x%+:#`, five printable characters by pure chance, and `instance` into `Ce04D`, which is plain text. `_is_convincing()` wants plain text of at least seven characters (`MIN_CONVINCING_LENGTH`), or else a single word that is written like one: `token`, `TOKEN`, or `Token`. Of 75,000 English words, none passes. A name in mixed case, such as `objectType`, can't pass at all, because base32 is written in one case.

Hex insists on plain text, too, and a hex string made of digits also needs at least `MIN_DIGITS_ONLY_HEX_LENGTH` of them. Anything shorter is more likely a phone number or a timestamp.

Some words and names still get through. `blog` is a block of base64 that decodes to two letters and a space. `SHA-256` has a dash, as base64url does, and decodes to `Hp>` and an Arabic sign, all of it printable. `kernel32` is detected as base32 with 60%, because it has a digit and no capitals, and so does real base32 in lowercase, such as an onion address. Any rule that removes the first loses many of the second.

Base64url doesn't always contain a `-` or a `_`. The payload of a JWT often has neither, and only its missing padding shows that it isn't base64. `_score_base64url` accepts such text only with both random case and a readable decode. One of them alone proves too little: `closed` happens to decode to `rZ,y`, and `7f3QaA` could be somebody's password. Because the decode has to be readable as well, the text needs no minimum of four words here.

The clearer the decode is, the less the case has to prove. `YWJhbmRvbg` has more than three characters per word, which isn't random. But it decodes to `abandon`, and seven letters hardly ever come out by chance. So if `_is_convincing()` accepts the decode, a single capital after a lowercase letter is enough. The names `dllName` and `endTag` have such a capital, and they decode to letters as well. But `vYMjg` and `zwSj` are too short to prove anything, and nobody writes a word like that. Of 540,000 names from public code, only 8 get past this check.

It misses something, too. Of the words in a dictionary, 1 in 25 stays undetected in this form, and 1 in 13 if it has an apostrophe in it. Longer texts give more to go on: of short JSON objects, it is 1 in 300.

Separators get a check of their own. `_join_groups()` only joins groups of equal width, with a shorter last one allowed. The MAC address `aa:bb:cc:dd:ee:ff` passes. The date `2026-12-22` doesn't.

### _score_url

The URL scorer works differently from the others. Instead of checking a character set, it uses a regex to find `%XX` patterns:

```python
_URL_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")
```

The confidence scales with the ratio of encoded characters to total length. A string that's 50% percent-encoded sequences gets a higher score than one with a single `%20`. This handles the spectrum from "mostly normal text with one encoded space" to "completely percent-encoded payload."

Attackers encode as little as they need to, so the ratio alone isn't enough. `hello%20world` gets 0.54 without the +0.15 for a readable decode and 0.69 with it. There is one exception: text with raw whitespace doesn't get that bonus. Percent-encoding would have replaced the whitespace, so the `%5d` in `Total: %5d items` is a format specifier and not an encoded `]`.

### detect_encoding

The orchestrator. Runs every scorer, filters by threshold, sorts by confidence descending. The caller gets a ranked list of all possible formats with a confidence of 0.6 or more. Callers can pass a `threshold` of their own to be stricter or more generous, but a score of 0.0 never gets through. It means that the scorer ruled the format out.

Scores are rounded to two decimals before the comparison. Otherwise a score of 0.5955 would be shown as 60% and be rejected all the same.

`detect_best` is a convenience that returns just the top result.

## peeler.py — Recursive Layer Stripping

### The Core Loop

The peel function is iterative, not recursive. Each iteration:

1. Calls `detect_best()` with the current text to find the most likely format, and stops if there is none
2. Stops if `max_depth` is reached
3. After the first layer, stops if the text could already be the answer
4. Records a `PeelLayer` with the current depth, format, confidence, and previews
5. Takes the decoded bytes as the new result and tries to interpret them as UTF-8

The UTF-8 check at the end is one natural stop condition. When you hit binary data, it won't be valid UTF-8, and the loop breaks. This also prevents the peeler from trying to "detect" encodings in binary garbage.

The order of the first two steps matters. By the time the loop checks `max_depth`, it knows whether the text is still encoded. If it is, the format that comes next is returned as `unpeeled`. If the depth were checked first, a payload with 25 layers of base64 would end in a base64 string that is presented as the final output.

### Knowing When to Stop

Step 3 keeps `peel` from destroying its own result. Say the base64 string `ZDQxZDhjZDk4ZjAwYjIwNGU5ODAwOTk4ZWNmODQyN2U=` contains the MD5 digest `d41d8cd98f00b204e9800998ecf8427e`. The digest is valid hex, so `detect_best()` reports hex. Decoding it would turn a digest that you can look up into 16 unreadable bytes. Keys and passwords have the same problem.

So once a layer is off, the loop only continues if one of these is true:

- The decode is readable text, which means there was another layer
- The text contains `%XX` sequences, which no key or digest is written with
- The text is longer than `MAX_IDENTIFIER_LENGTH`, too long for a digest and for most keys. Separators don't count, because `openssl dgst -c` prints a SHA-512 digest with 63 colons between its 128 digits

`_is_surely_encoded()` checks the last two. If none of them is true, the loop stops and returns the detection it didn't follow as `unpeeled`. The CLI prints it, so you can make the decision that the tool can't:

```
  Not peeled: hex 65%. Run peel on the output to go further
```

Padding is missing from the list on purpose. A `=` at the end is a strong sign of base64, but that isn't the question here. Most keys are 16 or 32 bytes long, and in base64 those always end in `=`. Kubernetes manifests show how this goes wrong. The `data` of a secret is written in base64, and the secret itself is often a key in base64. Decoding once gives you the key. Decoding twice gives you 32 unreadable bytes.

This has a price. 20 bytes of shellcode in hex look exactly like a SHA-1 digest in hex, so `peel` stops there as well. That is the better mistake of the two. You can still decode the text it left you, but if it had destroyed a key, you might not notice.

A key of more than 128 characters, such as an RSA key, does get decoded. The layer list still shows the beginning of its text, and a lower `--max-depth` keeps it as the result.

The first layer is exempt. If you hand a digest to `peel` yourself, it gets decoded. That is why running `peel` on the output gets you past the stop, and past `max_depth` too.

### Wrapped Text or a List

Encoded data often comes in lines, and so do lists of digests. The first is one long text that should be decoded, the second is a column of values that should be left alone. The scorers join the lines of both, so `_is_column()` has to tell them apart. It asks up to five questions:

1. Do the lines differ in length, and not only because the last one is shorter? Then it is a list if every line holds at least 16 bytes, the size of an MD5 digest (`MIN_DIGEST_SIZE`). SHA-1 and SHA-256 fingerprints in turns look that way. With shorter lines it is one text: a hex dump copied from the middle of a line, or the opcodes that `objdump -d` prints.
2. Is only the last line shorter? Then it is wrapped text. A list of SHA-256 digests with an MD5 digest at the end looks the same, so only a list with lines of equal length is safe.
3. Do tools wrap text at this width (`WRAP_WIDTHS`)? If they don't, it is a list. Spaces inside a line don't count, because some people write their keys in groups.

   | Characters | Who wraps text there |
   |------------|----------------------|
   | 60 | `xxd -p`, Ruby |
   | 64 | `openssl`, PEM files, GnuPG |
   | 70 | OpenSSH |
   | 76 | `base64`, `base32`, e-mail |
   | 72, 80 | Programmers who keep the lines of their source code short |

4. Does the last line end in `=`? Then it is wrapped text. In a list, the other values would normally end in `=` as well, and such lines can't be decoded together.
5. Do the bytes of every line look random, like those of a key? Then it is a list. If a single line doesn't, it is wrapped text.

The order matters, because the fourth question has an exception. A public key of 33 bytes and a digest of 32 bytes both have 44 characters in base64, but only the digest needs a `=`. ECDSA signatures with P-256 mostly have 70 to 72 bytes, which is always 96 characters. The only `=` of such a list can be at its end. The third question catches both, because nobody wraps text at 44 or 96 characters. Of 14,000 wrapped blocks of base64 in public source code, 6 were wider than 80. What gets through is a mixture that is as long as wrapped text, such as Ed448 keys (57 bytes) with an X448 key (56 bytes) at the end.

In hex, only 60 and 76 count (`HEX_WRAP_WIDTHS`). 64 hex digits are a SHA-256 digest, the most common kind of list there is, or a number of 32 bytes, such as an Ethereum address that is padded with zeros. That has a price. A hex dump with 32 bytes per line, or with 16 like the output of `od`, is taken for a list if its last line is full.

`_may_be_key()` answers the last question with a tool of the codebreakers. The index of coincidence is the chance that two bytes picked from a text are equal. William Friedman introduced it in 1922 to break ciphers. In random data it is 1 in 256. Programs, images, and certificates repeat themselves much more, for example in rows of zero bytes. If the index of a line is over 2% (`MAX_RANDOM_COINCIDENCE`), the line is no key. Eight zero bytes in the middle of a line of 48 are enough for that. Random keys rarely get there: 1 in 6,000 if a line holds 30 bytes, as in the output of `xxd -p`, and fewer than 1 in 90,000 in all longer lines. Each line is checked on its own, so a list may well have the same digest in it three times.

A run of equal bytes at the beginning or at the end of a line doesn't count, because the values in a list can have those, too. A register of a TPM that nobody has used is all zeros or all `0xFF`. In BLS12-381, the curve of Ethereum's validator keys, the point at infinity is written as `c0` and 47 zeros. And a value that is shorter than the others is filled up with zeros. The header of a file has its zeros in the middle, between other values.

One case can't be solved. Encrypted data looks as random as a list of keys, and so does compressed data if its header is short. The ten bytes that a gzip file begins with don't stand out in a line of 48. If every line of such a text is full and there is no `=` at the end, `peel` stops and names the format. Again, that is the better mistake.

### Why Iterative Instead of Recursive

The function uses a `while` loop instead of calling itself. In Python, recursive calls have overhead (new stack frames) and risk `RecursionError` for deep chains. An iterative approach keeps its state in plain variables, and the hard cap is a comparison of `max_depth` with the number of layers so far.

### PeelResult Design

```python
@dataclass(frozen=True, slots=True)
class PeelResult:
    layers: tuple[PeelLayer, ...]
    final_output: bytes
    success: bool
    unpeeled: DetectionResult | None = None
```

`layers` is a tuple, not a list. Since the result is frozen, the layers shouldn't be mutable either. `final_output` is `bytes` rather than `str` because the final decoded content might be binary data. `success` is `True` if at least one layer was peeled, `False` if the input didn't look encoded at all. `unpeeled` is the detection that the loop didn't follow, or `None` if nothing was left to detect.

## formatter.py — Terminal Output

### stdout for the Result, stderr for the Rest

```python
stdout = _open_console(is_stderr=False)
stderr = _open_console(is_stderr=True)
```

There is one Rich console for each stream. The result goes to stdout, and `is_piped()` decides about its form: a pipe gets the exact bytes from `write_raw()`, a terminal gets a panel or a table. When the user pipes output (`b64tool decode "..." | other_tool`), only raw data hits stdout. The layer list, scores, and errors go to stderr in both cases. `print_chain_result()` prints the steps of a chain there only if the result goes to a terminal.

`is_piped()` also catches a closed stdout (`b64tool encode Hi >&-`). Python sets `sys.stdout` to `None` then, and a result that cannot be written is an error.

`_open_console()` tells Rich how wide the terminal is. Rich can find that out by itself, but not always. If `TERM` is `dumb`, as in the shell of Emacs, it assumes 80 columns. If `COLUMNS` is set, it believes the variable, even if the window is narrower by now or the value is 0. A box that is wider than the terminal falls apart, and one with a width of 0 is empty. So the function asks the terminal of the stream itself, and `COLUMNS` can only make the output narrower than that.

Tables need one more rule. Rich makes their columns narrower until the table fits, but none gets narrower than its `min_width`. What doesn't fit after that is cut off, together with the border on the right. By default it also shortens long words with an ellipsis character, and not every terminal can show that. So the tables of this project set no `min_width`, and `overflow="fold"` in every column continues a long word on the next line.

### Showing Hostile Data

What `decode` and `peel` print was written by someone else, possibly an attacker. `escape_unsafe()` in `utils.py` makes it safe to look at:

```python
def _is_safe(char: str) -> bool:
    is_visible = char.isprintable() and char not in INVISIBLE_CHARS
    cells = MAX_CHAR_CELLS if east_asian_width(char) in EAST_ASIAN_WIDE else 1
    return is_visible and cell_len(char) >= cells and char not in UNEVEN_CHARS


def escape_unsafe(text: str, *, multiline: bool) -> str:
    kept = ""
    if multiline:
        text = text.replace("\r\n", "\n")
        kept = "\n\t"
    return "".join(c if c in kept or _is_safe(c) else ascii(c).strip("'") for c in text)
```

`str.isprintable()` is false for control characters, such as the escape byte that begins a terminal control sequence. It is also false for most characters that hide something, such as the right-to-left override in `invoice\u202efdp.exe`, a file name that is displayed as `invoiceexe.pdf`. `ascii()` returns the visible code in quotes and `strip()` removes the quotes.

The second check is about width. A terminal is a grid of cells, and Rich counts the cells of a line to know where to put the border of a panel. If the terminal needs more cells than Rich counted, the end of the line lands on the next one, outside the panel, where a payload can write whatever it wants you to believe. The two disagree more often than you would think. Rich counts 0 cells for every mark that is drawn onto the letter before it, such as the vowel signs of Hindi, and most terminals give those a cell of their own. So a character is only shown if Rich counts at least one cell for it, or two for a wide one like `世`.

That leaves 49 characters that Rich counts as one cell and that take more in some terminal, such as the letters that flags are made of. No rule describes them. They were found by measuring every printable character in ten terminals, either by drawing it and asking where the cursor is, or with the width table that the terminal itself uses. `UNEVEN_CHARS` in `constants.py` lists them, and `tests/screen.py` names the terminals.

`INVISIBLE_CHARS` lists six characters for which nothing is drawn, although Python calls them printable and Rich may reserve cells for them. Many more are invisible, but the check for width catches those as well. The most dangerous ones are variation selectors, which only decide how the character before them is drawn. There are 256, one for every value of a byte, so a row of them behind `invoice.pdf` can carry any data while the name looks normal.

All of this has a price. Text in Hindi or Thai is full of codes. An `é` that is stored as an `e` and a separate accent is shown as `e\u0301`. Many emoji are followed by a `\ufe0f`, because they use a variation selector for its real purpose. A pipe still gets the text as it is.

Not every terminal uses UTF-8. One that is set to Latin-1 has an `é`, but no `€`, and Python raises an error if you print one. A single character would then be enough to hide a whole payload. `_escape_unencodable()` in `formatter.py` replaces such characters with codes as well. It has to do that before Rich or `_fit()` counts any cells, because `\u20ac` takes six of them.

`multiline` is for panels and tables. Their borders show where the data ends, so line breaks and tabs can stay as they are. The layer list of `peel` has no borders. A payload with a line break in it could continue with `Layer 2  base64  95%` and invent a layer, so a preview in that list is a single line, with `\n` for a line break. A line that is too long would have the same effect, because the terminal continues it on the next one. `_fit()` in `formatter.py` cuts it before that can happen. It counts two cells for every character outside ASCII, so it is right even on a terminal that is set to draw letters like `é` two cells wide, as some are in East Asia. Panels and tables cannot be saved on such a terminal. Their border lines are too wide themselves.

Rich needs one more precaution. It has its own markup, like `[red]warning[/red]`, and `console.print()` looks for it in every plain string. Previews are wrapped in `Text`, which Rich prints as it is.

### Confidence Color Coding

```python
def _confidence_color(confidence: float) -> str:
    if confidence >= 0.9:
        return "green"
    if confidence >= 0.7:
        return "yellow"
    return "red"
```

Visual feedback in the peel output. Green means the tool is very confident about the detected format. Yellow means it's likely correct but there's some ambiguity. Red means the detection is marginal (just above the 0.6 threshold).

## cli.py — Wiring It Together

### Typer Application

```python
app = typer.Typer(
    name="b64tool",
    help="Multi-format encoding/decoding CLI with recursive layer detection",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
```

`no_args_is_help=True` shows the help message when the user runs `b64tool` with no subcommand. `pretty_exceptions_show_locals=False` prevents Typer from dumping local variables on crash, which could expose sensitive data being encoded/decoded.

### Annotated Type Hints (throughout)

Every CLI argument and option uses `Annotated[type, typer.Option(...)]`. This is the modern Typer pattern (replacing the older `typer.Option(default, ...)` style). The type annotation and CLI metadata stay together, and mypy validates the types correctly. Limits belong there too: `--max-depth` passes `min=PEEL_MIN_DEPTH`, so Typer rejects 0 and negative numbers before the command runs.

### Chain Step Parsing

```python
def _parse_chain_steps(raw: str) -> list[EncodingFormat]:
```

Parses `"base64,hex,url"` into `[EncodingFormat.BASE64, EncodingFormat.HEX, EncodingFormat.URL]`. Each step is stripped, lowercased, and validated against the enum. Invalid format names produce a clear error listing all valid options. An empty list has a message of its own, and it needs a check before the loop: `"".split(",")` returns `[""]`, a list with one empty name, and not an empty list. This is a private function (prefixed with `_`) because it's implementation detail of the chain command.

## utils.py — Input Resolution

### Three Input Sources

`resolve_input_bytes` takes the first of these that is there:

1. **File** (`--file` flag): Read from disk
2. **Argument**: Direct string on the command line
3. **Stdin**: Piped input (only if stdin is open and not a TTY)
4. If none: raise `typer.BadParameter`

This means these all work:
```bash
b64tool encode "Hello"
b64tool encode --file data.txt
echo "Hello" | b64tool encode
```

The distinction between bytes and text matters. Encoding operates on bytes (you can encode a binary file). Decoding operates on text (the encoded string is always ASCII-safe). This is why there are two separate functions rather than one generic one.

`resolve_input_text` is one line: it gets the bytes from `resolve_input_bytes`, decodes them as UTF-8, and strips the whitespace around them, such as the line break that `echo` adds. Reading in text mode, with `sys.stdin.read()` or `Path.read_text()`, looks simpler but changes the data. `read_text()` turns every `\r\n` into `\n`, and standard input is decoded with the encoding of the locale. A percent-encoded HTTP request would come out with the wrong line breaks, and nothing would tell you.

Arguments arrive as text even when they are not. Python decodes them for `sys.argv` and smuggles bytes that aren't valid UTF-8 through as placeholder characters. `resolve_input_bytes` reverses that with `os.fsencode()`, so `b64tool encode $'\xff\xfe'` encodes exactly those two bytes.

### is_printable_text

Used by the detector to boost confidence when decoded output looks like readable text. The default threshold is `PRINTABLE_RATIO_THRESHOLD` (0.8), which means at least 80% of characters must be printable or common whitespace (`\n`, `\r`, `\t`). This prevents binary data that happens to decode without errors from getting a "printable text" bonus.

The peeler asks the same question before it follows a second layer. `_is_readable()` in the detector passes `FULLY_PRINTABLE` (1.0) as the threshold, because there the decode has to make up for a missing signal.
