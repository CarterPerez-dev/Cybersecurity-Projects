# Architecture

## Design Philosophy

Every module in this project has one job. `encoders.py` transforms data. `detector.py` scores formats. `peeler.py` orchestrates recursive decoding. `formatter.py` renders output. `cli.py` wires user input to functions. No module reaches into another module's concern.

This isn't over-engineering for a small project. It's how you keep a small project from becoming an unmanageable one. When you need to add a new encoding format, you touch three files: `constants.py` for its name and score weights, `encoders.py` for its two functions, and `detector.py` for its scorer. The CLI, formatter, and peeler don't change.

## Module Dependency Graph

```
cli.py
├── constants.py     (EncodingFormat, ExitCode, PEEL_MAX_DEPTH, PEEL_MIN_DEPTH)
├── encoders.py      (encode, decode, encode_url, decode_url)
├── detector.py      (detect_encoding, score_all_formats)
├── peeler.py        (peel)
├── formatter.py     (print_encoded, print_decoded, print_detection, print_peel_result, print_chain_result, print_error)
└── utils.py         (resolve_input_bytes, resolve_input_text)

peeler.py
├── constants.py     (thresholds, wrap widths, EncodingFormat)
├── detector.py      (DetectionResult, detect_best, score_all_formats)
└── utils.py         (is_printable_text, nonempty_lines, safe_bytes_preview, safe_text_preview)

detector.py
├── constants.py     (charsets, block sizes, thresholds, ScoreWeight, EncodingFormat)
├── encoders.py      (try_decode)
└── utils.py         (is_printable_text, nonempty_lines)

formatter.py
├── constants.py     (thresholds, CUT_MARK, terminal and cell widths, EncodingFormat)
├── detector.py      (DetectionResult — type only)
├── peeler.py        (PeelResult — type only)
└── utils.py         (safe_bytes_preview, truncate)

encoders.py
└── constants.py     (EncodingFormat, block sizes, HEX_SEPARATORS)

utils.py
└── constants.py     (unsafe characters, cell widths, CUT_MARK, thresholds)

constants.py
└── (no internal deps)
```

The dependency arrows always point downward. `constants.py` sits at the bottom with zero internal dependencies, and `encoders.py` and `utils.py` depend only on it. `cli.py` sits at the top, importing from everything. Nothing in the middle reaches upward. This is a directed acyclic graph (DAG), and if you ever create a circular import, Python will tell you immediately.

## Data Flow

### Encode Command

```
User Input (str or file or stdin)
    │
    ▼
resolve_input_bytes()          ← utils.py
    │  Converts any input source to raw bytes
    ▼
encode(raw, fmt)               ← encoders.py
    │  Dispatches via ENCODER_REGISTRY to format-specific function
    ▼
encode_base64(data) (or other) ← encoders.py
    │  Returns encoded string
    ▼
print_encoded(result, fmt)     ← formatter.py
    │  Rich panel if terminal, raw stdout if piped
    ▼
Output
```

### Decode Command

```
User Input (str or file or stdin)
    │
    ▼
resolve_input_text()           ← utils.py
    │  Reads any input source as UTF-8 and strips whitespace around it
    ▼
decode(text, fmt)              ← encoders.py
    │  Dispatches via ENCODER_REGISTRY to format-specific function
    ▼
decode_base64(data) (or other) ← encoders.py
    │  Returns decoded bytes
    ▼
print_decoded(result)          ← formatter.py
    │  Terminal: safe preview in a panel (UTF-8 if possible, hex fallback)
    │  Pipe: the decoded bytes, unchanged
    ▼
Output
```

### Detect Command

```
User Input (str)
    │
    ▼
detect_encoding(text)          ← detector.py
    │
    ├──► _score_hex(text)
    ├──► _score_base32(text)
    ├──► _score_base64(text)
    ├──► _score_base64url(text)
    └──► _score_url(text)
    │
    │  Each scorer returns 0.0–1.0
    │  Results filtered by CONFIDENCE_THRESHOLD (0.6)
    │  Sorted by confidence descending, ties keep the order above
    ▼
print_detection(results)       ← formatter.py
    │  Terminal: Rich table with format, confidence %, decoded preview
    │  Pipe: one line per format, name and confidence separated by a tab
    ▼
Output
```

### Peel Command (the star feature)

```
User Input (str)
    │
    ▼
peel(text, max_depth=20)       ← peeler.py
    │
    ├──► LOOP:
    │    │
    │    ├── detect_best(current_text)  ← detector.py
    │    │   Returns highest-confidence detection
    │    │
    │    ├── Break if: no format reaches the threshold
    │    │
    │    ├── Break if: max_depth is reached, or, after the first layer,
    │    │   the text could already be the answer (its decode isn't
    │    │   readable, and it could be a key or a digest). The detection
    │    │   is kept as "unpeeled"
    │    │
    │    ├── Record PeelLayer (depth, format, confidence, previews)
    │    │
    │    └── decoded_bytes → current_text for next iteration
    │        (break if bytes aren't valid UTF-8)
    │
    ▼
PeelResult(layers, final_output, success, unpeeled)
    │
    ▼
print_peel_result(result)      ← formatter.py
    │  Layer-by-layer display on stderr, then on stdout:
    │  Terminal: final output panel with a safe preview
    │  Pipe: the final output, unchanged
    ▼
Output
```

### Chain Command

```
User Input (str) + --steps "base64,hex,url"
    │
    ▼
resolve_input_bytes()          ← utils.py
    │
    ▼
_parse_chain_steps("base64,hex,url")  ← cli.py
    │  Rejects an empty list
    │  Validates each format name against EncodingFormat enum
    │  Returns [BASE64, HEX, URL]
    ▼
LOOP over formats:
    │
    ├── encode(current_bytes, fmt)     ← encoders.py
    ├── Record (fmt, encoded_string)
    └── encoded_string → bytes for next iteration
    │
    ▼
print_chain_result(steps, final)       ← formatter.py
    │  Terminal: each step, then a panel with the result
    │  Pipe: the result alone
    ▼
Output
```

## Key Patterns

### Registry Pattern (encoders.py)

Instead of a chain of `if fmt == "base64": ... elif fmt == "base64url": ...`, every encoder and decoder pair is registered in a dictionary:

```
ENCODER_REGISTRY: dict[EncodingFormat, tuple[EncoderFn, DecoderFn]]
```

Adding a new format means adding one entry to the registry and writing the two functions. The dispatch functions `encode()` and `decode()` never change. This is the open-closed principle: open for extension, closed for modification.

### Frozen Dataclasses (detector.py, peeler.py)

All result types use `@dataclass(frozen=True, slots=True)`. Frozen means the fields can't be mutated after creation. Slots means no `__dict__` per instance, which uses less memory and is slightly faster. For data that flows through a pipeline and should never be changed, frozen dataclasses are the right tool.

### Pipeline-Friendly Output (formatter.py)

What a command has to say decides about the stream, and whether that stream is a terminal decides about the form. The result always goes to stdout. On a terminal it is a panel or a table. When stdout is piped or redirected, each command writes only its plain result there:

| Command | Written to stdout |
|---------|-------------------|
| `encode`, `chain` | The encoded text |
| `decode` | The decoded bytes |
| `detect` | One line per format: name, tab, confidence |
| `peel` | The final output, or the input if there was nothing to peel |

This happens via `is_piped()` checking `sys.stdout.isatty()`. The plain result goes through `write_raw()`, which writes bytes to `sys.stdout.buffer`. Printing text instead would run decoded data through the locale's encoding and corrupt anything that isn't valid text, such as an image or shellcode.

How a result came about goes to stderr: the layer list of `peel`, the scores of `--verbose`, and of course errors. It never contaminates piped data, so you can redirect the payload to a file and still read how it was wrapped:

```bash
b64tool peel 5957786c636e516f4a33687a63796370 > payload.bin
```

It works the other way around, too. `2>/dev/null` hides the layer list and leaves the result. This is a standard Unix convention that many CLI tools get wrong.

The steps of `chain` go to stderr as well, but only if the result goes to a terminal. You chose the steps yourself, so next to a pipe they would tell you nothing new, and a script that builds a thousand payloads would fill the screen with them.

One message has no fixed stream. "No encoding format detected." stands where the result would be, so a person has to see it in the same place. A script that reads the pipe has to get nothing. The message therefore goes to stdout on a terminal and to stderr next to a pipe.

### Untrusted Output (utils.py, formatter.py)

Decoded data is hostile by default, and a terminal is an interpreter. The bytes `ESC [2J` clear the screen, after which a payload can print a fake verdict of its own, and in terminals that support it `ESC ]52;c;...` writes to the clipboard. Three rules keep decoded data from passing for anything else:

- `safe_text_preview()` and `safe_bytes_preview()` replace every control or invisible character with a visible code such as `\x1b`. They do the same with characters whose width is in doubt. Rich counts U+302E, a Korean tone mark, as nothing, and terminals draw it two cells wide. A row of them would push the text after it over the border of a panel. Decoded data reaches the terminal only through these two functions. Panels and tables keep line breaks and tabs.
- The formatter wraps previews in `Text`. A plain string would be parsed as Rich markup, so a payload containing `[/b]` would raise an error and one containing `[char]` would lose it.
- In the layer list of `peel`, a preview is exactly one line. Line breaks and tabs are shown as codes too, and a preview that may not fit is cut, not wrapped. If a payload could start a new line there, it could write `Layer 2  base64  95%` on it and invent a layer. No border would give it away, so the list doesn't rely on Rich's count at all. It reserves two cells for every character outside ASCII, and no terminal uses more for a character that is still shown.

The last rule only works if the formatter knows its terminal. A character that the terminal's encoding doesn't have, such as `€` in Latin-1, would be written as a longer code, so it becomes that code before anything is measured. And the width is the real one, even where Rich would assume another.

None of this applies to piped output, where changing a single byte would be a bug.

### Scorer Architecture (detector.py)

Detection uses the same registry pattern as encoding. Each format has a scorer function with the signature `Callable[[str], float]`. The `_SCORERS` dictionary maps `EncodingFormat` to its scorer. This means adding detection for a new format requires writing one scorer function and adding one dict entry. The position of the entry matters: on equal scores, the format listed first wins.

Every scorer follows the same structure:
1. Quick rejection (charset check, length check)
2. Attempt actual decoding of the text as it was given
3. Accumulate a confidence score based on structural signals
4. Bonus if decoded output is printable text
5. Return clamped to [0.0, 1.0]

The scorers for the four alphabet-based formats also check for a signal that plain text lacks, because `password` fits the base32 alphabet as well as a real secret does. Each format has signals of its own. Padding is one in base64 and base32, but not in base64url, and hex has none. The table in [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) lists them all. A readable decode makes up for a missing signal, except in base64url without `-` or `_`, which needs both. A short decode can be readable by chance, so the shorter it is, the clearer it has to be. Text that falls short is penalized, or rejected in the case of base64url.

### Type Aliases with PEP 695 (encoders.py)

```
type EncoderFn = Callable[[bytes], str]
type DecoderFn = Callable[[str], bytes]
```

Python 3.12+ `type` statements (PEP 695) replace `TypeAlias` from `typing`. They're lazily evaluated and more readable. These aliases document the contract: encoders take bytes and return strings, decoders take strings and return bytes.

## Error Handling Strategy

Errors are handled at two levels:

**Module level**: `try_decode()` (`encoders.py`) catches encoding-specific exceptions and returns `None`. The detector uses it to try a format on text that may turn out to be something else.

**CLI level**: Each command (`cli.py`) wraps its body in a try/except. `typer.BadParameter` is re-raised (Typer formats these nicely). So is `BrokenPipeError`, which is raised when the reader of a pipe stops early, as `head` does; Typer ends the program quietly on it. All other exceptions get an `Error:` message from `print_error()` and exit code 1. This prevents stack traces from leaking to end users.

The modules in between handle almost no errors themselves. The detector catches nothing. It calls `try_decode()` and checks for `None`. The peeler catches only the error it gets when a decoded layer isn't UTF-8 text. That isn't a failure but the end of the loop, because every format the tool knows is written as text. This keeps error handling at the boundaries, not scattered through business logic.

## Why Not a Class?

None of the core modules use classes for behavior (only for data: `EncodingFormat`, `DetectionResult`, `PeelLayer`, `PeelResult`). The encoder functions are pure functions. The scorers are pure functions. The peeler is a function. There's no shared mutable state to encapsulate, so there's no reason for a class.

An `Encoder` class with `encode()` and `decode()` methods would add indirection without adding value. The registry dict achieves the same polymorphism with less ceremony. This is idiomatic Python: use classes for data, functions for behavior, unless you have state to manage.
