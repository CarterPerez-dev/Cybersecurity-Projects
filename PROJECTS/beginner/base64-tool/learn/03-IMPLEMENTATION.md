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

`MAX_IDENTIFIER_LENGTH = 128` is the length of a SHA-512 digest in hex. The peeler uses it to tell a value that people handle as text, such as a key or a digest, from a block of encoded data, which is usually longer.

## encoders.py — Pure Transformations

### Encode/Decode Functions

Each format has a dedicated encode and decode function. They're small, focused, and independently testable.

Notable implementation details:

**decode_base64**: Uses `validate=True` in `b64.b64decode()`. Without this flag, Python's base64 decoder silently ignores non-alphabet characters. With it, any invalid character raises `binascii.Error`. This is RFC 4648 strict compliance. The `01-CONCEPTS.md` doc explains what an attacker can do with a decoder that skips characters.

**decode_base64url**: Calls `b64.b64decode()` with `altchars=b"-_"` instead of `b64.urlsafe_b64decode()`, because the latter has no `validate` parameter. Python still accepts `+` and `/` in that mode, so the function rejects them itself.

**decode_base64 and decode_base64url**: Both call `"".join(data.split())` before decoding. This strips all whitespace (newlines, spaces, tabs). Base64 data often comes wrapped at 76 characters (MIME standard), and the decoder needs to handle that.

**decode_base64url and decode_base32**: Both accept input without padding. JWTs leave it out, and TOTP secrets are usually written without it. `_restore_padding()` adds `=` until the length is a multiple of the block size (4 for base64url, 8 for base32). `decode_base64` does not do this, because RFC 4648 requires the padding unless another standard says otherwise.

**decode_base32**: Passes `casefold=True` to `b64.b32decode()`. Base32's alphabet is uppercase only, but users might paste lowercase. Calling `.upper()` on the text first looks like the same thing, but it isn't. Unicode has letters outside ASCII whose capital is an ASCII letter: `"\u017f".upper()` is `"S"`. The decoder would then accept a character that isn't in the alphabet. `casefold` only changes ASCII letters, and everything else stays an error.

**decode_hex**: Strips whitespace and the common hex separators in `HEX_SEPARATORS` (space, colon, dash, dot). This means `AA:BB:CC`, `AA BB CC`, `AA-BB-CC`, and `AABBCC` all decode correctly. Real hex data comes in many formats: MAC addresses use colons, hex dumps use spaces, some tools use dashes. The detector works with the same constant, so it can't report a separator that the decoder doesn't know.

**encode_url / decode_url**: Support a `form` keyword-only argument. Standard URL encoding uses `%20` for spaces. Form encoding (`application/x-www-form-urlencoded`) uses `+`. The distinction matters for web security testing, so both are supported. The `*` in `def encode_url(data: bytes, *, form: bool = False)` forces `form` to be keyword-only, preventing accidental positional usage.

Both functions work on bytes, not on text. Decoding uses `unquote_to_bytes()` instead of the better known `unquote()`, and the difference matters for attack payloads. `%c0%af` is an invalid UTF-8 sequence that some servers have read as `/`, which lets `..%c0%af` slip past a filter that looks for `../`. `unquote()` returns text, so it replaces both bytes with U+FFFD, the replacement character, and the evidence is gone.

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
- Join wrapped lines. All of them must have the same width, only the last may be shorter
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
- +0.1 if a capital follows a lowercase letter somewhere, as in `bG`
- +0.05 for length >= 8
- +0.15 if decoded output is printable text
- -0.4 penalty if there is no such capital, no padding, and no readable decode

That penalty is critical. A hex string like `6332566a636d563049484268655778765957513d` contains only lowercase letters and digits. Without the penalty, it scores 0.4 + 0.1 (padding) + 0.15 (decode) + 0.05 (length) = 0.70 as base64, which is above the threshold. With the penalty: 0.30. Meanwhile the hex scorer gives it 0.80. Hex wins.

The size of the penalty isn't arbitrary either. A string without any sign of base64 can still collect every other bonus and reach 0.95. `NO_SIGNAL_PENALTY` has to push even that below the threshold of 0.6.

### The Hex vs Base64 Disambiguation Problem

This was the hardest detection challenge. Take the hex string from above. It is hex-encoded `c2VjcmV0IHBheWxvYWQ=`, which is base64-encoded `secret payload`.

Every character in that hex string (`0-9`, `a-f`) is also a valid base64 character. The string's length happens to be divisible by 4. Without careful scoring, both formats get similar confidence.

The solution uses two signals:

1. **Case check in base64 scorer**: Hex strings are typically all lowercase or all uppercase. Base64 mixes the cases at random, so a capital soon follows a lowercase letter. If that never happens and nothing else points to base64, it gets the -0.4 penalty.

2. **Consistent-case bonus in hex scorer**: If all alphabetic characters are the same case, hex gets a +0.1 bonus.

These two adjustments create reliable separation. The hex string scores 0.80 for hex and 0.30 for base64. An uppercase digest works too: `D41D8CD98F00B204E9800998ECF8427E` scores 0.65 and 0.30.

Base32 and base64 can end up with equal scores, because base32's alphabet is a part of base64's. `_SCORERS` lists the formats from the smallest alphabet to the largest and sorting keeps that order for equal scores, so the tie goes to base32.

### Telling Encoded Data from Words and Numbers

Plain text fits these alphabets as well, and a detector that reports `password` as base32 isn't much use. Each scorer therefore looks for a signal that plain text lacks:

| Scorer | Signal | What it keeps out |
|--------|--------|-------------------|
| `_score_base64` | Padding, or a capital after a lowercase letter | `Password`, `/home/Alice/Docs` |
| `_score_base64url` | A capital after a lowercase letter | `my_variable_name`, `Content-Type`, UUIDs |
| `_score_base32` | Padding, or a digit in a string that isn't hex | `password`, `22334455` |
| `_score_hex` | A letter from `a` to `f` | `1234567890`, `10.10.10.10` |

A readable decode makes up for a missing signal. `QURNSU5T` contains no lowercase letter at all, but it decodes to `ADMINS`, so it is base64. For the same reason `QURNSU4_`, which decodes to `ADMIN?`, is base64url. If the decode isn't readable either, `_score_base64url` returns 0.0 and the others apply `NO_SIGNAL_PENALTY`.

Readable means more here than in the bonus, where 80% printable characters are enough. `_score_base64` and `_score_base64url` want all of them to be printable (`_is_readable()`). They also want a letter in the encoded text, because about every tenth four-digit number decodes to something printable. The file mode `0644` becomes a Cyrillic letter and an `8`.

That still isn't strict enough for base32, which turns `password` into `x%+:#`, five printable characters by pure chance. So base32 and hex insist on letters, digits, and whitespace (`_is_plain_text()`), and a hex string made of digits also needs at least `MIN_DIGITS_ONLY_HEX_LENGTH` of them. Anything shorter is more likely a phone number or a timestamp.

Base64url doesn't always contain a `-` or a `_`. The payload of a JWT often has neither, and only its missing padding shows that it isn't base64. `_score_base64url` accepts such text only with both the capital and a readable decode. One of them alone proves too little: `closed` happens to decode to `rZ,y`, and `JavaScript` has the capital.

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
- The text is marked as encoded: it contains `%XX` sequences or ends in `=`
- The text is longer than `MAX_IDENTIFIER_LENGTH`, too long for a key or a digest

`_is_marked()` checks the last two. It counts the lines of a wrapped block as one long string, but not a column of values that all have the same length. That's what a list of digests looks like.

If none of them is true, the loop stops and returns the detection it didn't follow as `unpeeled`. The CLI prints it, so you can make the decision that the tool can't:

```
  Not peeled: hex 65%. Run peel on the output to go further
```

This has a price. 20 bytes of shellcode in hex look exactly like a SHA-1 digest in hex, so `peel` stops there as well. That is the better mistake of the two. You can still decode the text it left you, but if it had destroyed a key, you might not notice.

The rule doesn't save every key, though. Most keys are 16 or 32 bytes long. In base64 that always ends in `=`, which marks the text as encoded, so `peel` decodes such a key to its bytes. The layer list still shows the text it had, and a lower `--max-depth` keeps it as the result.

The first layer is exempt. If you hand a digest to `peel` yourself, it gets decoded. That is why running `peel` on the output gets you past the stop, and past `max_depth` too.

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

### stderr for Rich, stdout for Data

```python
console = Console(stderr=True)
```

All Rich output (panels, tables, color) goes to stderr. When the user pipes output (`b64tool decode "..." | other_tool`), only raw data hits stdout. The `is_piped()` check controls this: piped mode writes the exact bytes with `write_raw()`, terminal mode writes Rich panels.

### Showing Hostile Data

What `decode` and `peel` print was written by someone else, possibly an attacker. `escape_unprintable()` in `utils.py` makes it safe to look at:

```python
def _is_visible(char: str) -> bool:
    return char.isprintable() and char not in INVISIBLE_CHARS


def escape_unprintable(text: str, *, multiline: bool) -> str:
    kept = ""
    if multiline:
        text = text.replace("\r\n", "\n")
        kept = "\n\t"
    return "".join(
        c if _is_visible(c) or c in kept else ascii(c).strip("'") for c in text
    )
```

`str.isprintable()` is false for control characters, such as the escape byte that begins a terminal control sequence. It is also false for most characters that hide something, such as the right-to-left override in `invoice\u202efdp.exe`, a file name that is displayed as `invoiceexe.pdf`. `ascii()` returns the visible code in quotes and `strip()` removes the quotes.

Python calls some characters printable although nothing is drawn for them. `INVISIBLE_CHARS` in `constants.py` lists these. Most of them are variation selectors, which only decide how the character before them is drawn. There are 256, one for every value of a byte, so a row of them behind `invoice.pdf` can carry any data while the name looks normal. The price of showing them is a `\ufe0f` after many emoji, which use a variation selector for its real purpose.

`multiline` is for panels and tables. Their borders show where the data ends, so line breaks and tabs can stay as they are. The layer list of `peel` has no borders. A payload with a line break in it could continue with `Layer 2  base64  95%` and invent a layer, so a preview in that list is a single line, with `\n` for a line break. `print_peel_result()` also passes `no_wrap=True` to Rich, because text that is too wide for the terminal would otherwise continue on a new line and have the same effect.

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

Parses `"base64,hex,url"` into `[EncodingFormat.BASE64, EncodingFormat.HEX, EncodingFormat.URL]`. Each step is stripped, lowercased, and validated against the enum. Invalid format names produce a clear error listing all valid options. This is a private function (prefixed with `_`) because it's implementation detail of the chain command.

## utils.py — Input Resolution

### Three Input Sources

`resolve_input_bytes` takes the first of these that is there:

1. **File** (`--file` flag): Read from disk
2. **Argument**: Direct string on the command line
3. **Stdin**: Piped input (only if stdin is not a TTY)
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
