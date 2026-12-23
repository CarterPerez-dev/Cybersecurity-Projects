# Implementation Guide

This document walks through the actual code. We'll build key features step by step and explain the decisions along the way.

## File Structure Walkthrough
```
caesar-cipher/
├── src/caesar_cipher/
│   ├── __init__.py     # Package exports for CaesarCipher and FrequencyAnalyzer
│   ├── cipher.py       # Core encryption/decryption logic
│   ├── analyzer.py     # Chi-squared frequency analysis
│   ├── constants.py    # English letter frequencies, alphabet, key range
│   ├── main.py         # Typer CLI with 3 commands
│   └── utils.py        # Reading input and writing output
├── tests/
│   ├── test_cipher.py  # Cipher tests with edge cases
│   ├── test_analyzer.py # Frequency analysis tests
│   ├── test_cli.py     # End-to-end CLI tests
│   ├── test_justfile.py # Shell quoting in the just recipes
│   └── test_packaging.py # Version, license, and links shown on PyPI
└── pyproject.toml      # Dependencies and tool config
```

## Building the Core Cipher

### Step 1: Character Shifting

What we're building: The fundamental operation that takes one letter and shifts it by N positions.

In `CaesarCipher._shift_char()` in `cipher.py`:
```python
def _shift_char(self, char: str, shift: int) -> str:
    """
    Shift a single character by the specified amount while preserving case
    """
    if char in self.uppercase:
        idx = self.uppercase.index(char)
        return self.uppercase[(idx + shift) % ALPHABET_SIZE]
    if char in self.lowercase:
        idx = self.lowercase.index(char)
        return self.lowercase[(idx + shift) % ALPHABET_SIZE]
    return char
```

**Why this code works:**
- The first `if`: Uppercase letters shift within uppercase. 'A' + 3 = 'D'. The modulo handles wrapping ('Z' + 1 = 'A').
- The second `if`: Lowercase letters shift within lowercase independently. Preserves case.
- The last `return`: Non-letters return unchanged. Spaces, punctuation, numbers pass through.

**Common mistakes here:**
```python
# Wrong approach - converts everything to uppercase
def shift_char(char, shift):
    if char.isalpha():
        idx = ord(char.upper()) - ord('A')
        return chr((idx + shift) % 26 + ord('A'))
    return char

# Why this fails: "Hello" becomes "KHOOR" instead of "Khoor"
```

You need separate handling for upper and lower case. The code keeps two copies of the alphabet, `self.uppercase` and `self.lowercase`, to preserve case naturally. `__init__()` builds both from the 26 letters A-Z, or from the `alphabet` argument if you want the letters in a different order.

### Step 2: Full Message Encryption

Now we need to apply the shift to every character in the message.

In `CaesarCipher.encrypt()` in `cipher.py`:
```python
def encrypt(self, plaintext: str) -> str:
    """
    Encrypt plaintext using the configured shift key
    """
    return "".join(self._shift_char(char, self.key) for char in plaintext)
```

**What's happening:**
1. Generator expression iterates each character: `for char in plaintext`
2. Calls `_shift_char()` with the instance's key
3. Joins all results into a string

**Why we do it this way:**
It says what it does in one line. It does not save memory, even though generators often do: `str.join()` has to know the total length before it can build the result, so CPython collects the generator into a list first.

**Alternative approaches:**
- Loop with `result += shifted_char`: Works but creates intermediate strings (O(n²) time in the worst case)
- List comprehension then join: `"".join([...])`: Same memory and about the same speed

### Step 3: Decryption (The Inverse Operation)

In `CaesarCipher.decrypt()` in `cipher.py`:
```python
def decrypt(self, ciphertext: str) -> str:
    """
    Decrypt ciphertext using the configured shift key
    """
    return "".join(self._shift_char(char, -self.key) for char in ciphertext)
```

**Key parts explained:**

Decryption is just encryption with a negative key. If we encrypted with +3, we decrypt with -3. The `_shift_char()` method handles negative shifts automatically via modulo arithmetic:
```
'K' is position 10
Shift by -3: (10 + (-3)) % 26 = 7 % 26 = 7
Position 7 is 'H'
```

Python's modulo operator handles negatives correctly: `(-1) % 26 = 25`, which wraps 'A' back to 'Z'.

## Building the Brute Force Cracker

### The Problem

You have ciphertext but don't know the key. With only 26 possibilities, try them all.

### The Solution

Generate all 26 decryptions and let frequency analysis pick the best one.

### Implementation

In `CaesarCipher.crack()` in `cipher.py`:
```python
@staticmethod
def crack(ciphertext: str, alphabet: str | None = None) -> list[tuple[int, str]]:
    """
    Attempt all possible shifts to decrypt ciphertext without knowing the key
    """
    results = []
    for shift in range(ALPHABET_SIZE):
        cipher = CaesarCipher(key=shift, alphabet=alphabet)
        decrypted = cipher.decrypt(ciphertext)
        results.append((shift, decrypted))
    return results
```

**Why static method:**
This doesn't operate on a specific instance. It generates all possible instances. Making it static makes the intent clear: `CaesarCipher.crack(text)` is like asking "what are all Caesar decryptions of this text?"

**Optimization we didn't do:**
We could avoid creating 26 cipher objects and just call `_shift_char()` directly. But clarity beats micro-optimization here. Creating 26 objects is negligible.

## Building Frequency Analysis

### The Problem

When you crack a message, you get 26 candidates. Which one is real English?

### The Solution

Score each candidate by how closely its letter frequencies match known English frequencies. Lower chi-squared scores mean better matches.

### Implementation

In the `FrequencyAnalyzer` class in `analyzer.py`:
```python
@staticmethod
def count_letters(text: str) -> Counter[str]:
    """
    Count the letters the cipher shifts, treating both cases of a letter as one
    """
    return Counter(char.upper() for char in text if char in ALL_LETTERS)

def calculate_chi_squared(self, text: str) -> float:
    """
    Calculate chi-squared statistic comparing text to expected English frequencies
    """
    letter_counts = self.count_letters(text)

    if not letter_counts:
        return float("inf")

    total_letters = letter_counts.total()
    chi_squared = 0.0

    for letter, expected_freq in self.reference_frequencies.items():
        observed_count = letter_counts.get(letter, 0)
        expected_count = (expected_freq / 100) * total_letters

        if expected_count > 0:
            chi_squared += ((observed_count - expected_count)**2) / expected_count

    return chi_squared
```

**Breaking it down:**

**`count_letters()`:** Keep only A-Z and count both cases together. `Counter` gives us `{'H': 1, 'E': 1, 'L': 2, 'O': 1}` for "HELLO". The filter is not `isalpha()`, because that also accepts letters like `é` that the cipher never shifts. They would count towards the total without telling us anything about the key.

**`if not letter_counts`:** Text without letters has infinite badness. Can't score nothing.

**`total_letters`:** Total count needed to convert percentages to expected counts.

**The `for` loop:** For each letter A-Z, compare observed vs expected:
- Expected: If the text has 100 letters and E should be 12.7%, we expect 12.7 letters of E
- Observed: How many E's are actually there
- Chi-squared adds up squared differences normalized by expected values

Lower scores mean closer to English. Gibberish has wild frequency distributions and scores high.

### Ranking Candidates

In `FrequencyAnalyzer.rank_candidates()` in `analyzer.py`:
```python
def rank_candidates(self, candidates: list[tuple[int, str]]) -> list[tuple[int, str, float]]:
    """
    Rank decryption candidates by their English frequency score
    """
    scored = [(shift, text, self.score_text(text)) for shift, text in candidates]
    return sorted(scored, key=lambda x: x[2])
```

Takes list of `(shift, decrypted_text)` tuples, adds scores, sorts by score (ascending, so best is first).

## CLI Implementation

### Command Structure

The tool has three commands: encrypt, decrypt, crack. All use similar patterns.

**Encrypt command** (`encrypt()` in `main.py`):
```python
@app.command()
def encrypt(
    text: Annotated[str | None, typer.Argument(...)] = None,
    key: Annotated[int, typer.Option("--key", "-k", ...)] = 3,
    input_file: Annotated[Path | None, typer.Option(...)] = None,
    output_file: Annotated[Path | None, typer.Option(...)] = None,
    quiet: Annotated[bool, typer.Option(...)] = False,
) -> None:
```

**The Annotated syntax:**
Typer uses type hints to generate the CLI. `Annotated[str | None, typer.Argument(...)]` means "this is an optional string argument". The help text is in the `Argument()` call.

**The command body:**
```python
try:
    cipher = CaesarCipher(key=key)
    plaintext = read_input(text, input_file)
    encrypted = cipher.encrypt(plaintext)

    if not quiet and output_file is None:
        console.print("[green]Encrypted:[/green]", end=" ")
    write_output(encrypted, output_file, quiet)

except BrokenPipeError:
    raise
except (ValueError, OSError) as e:
    err_console.print("[red]Error:[/red]", Text(str(e)), soft_wrap=True)
    raise typer.Exit(code=1) from None
```

**Validation comes first:**
`CaesarCipher()` raises `ValueError` for a bad key. Building it before calling `read_input()` means `caesar-cipher encrypt --key 99` fails at once, even when stdin is a pipe that hasn't delivered anything yet.

**Why Rich only prints the label:**
Rich treats square brackets as markup. If the text went through `console.print()` as well, `[info] started` would lose its first word and `[/etc/passwd]` would crash with a `MarkupError`. So Rich colors the label, and `write_output()` writes the text itself.

**Error handling:**
Catch both `ValueError` (from validation) and `OSError` (from file operations). `err_console` prints the error to stderr, so it never ends up in a file or pipe that expects ciphertext. `Text(...)` stops Rich from reading brackets in a file name as markup. Then exit with code 1. The `from None` suppresses the exception chain in the output.

`BrokenPipeError` is an `OSError` too, but nothing went wrong. In `caesar-cipher encrypt -i big.txt | head -1`, `head` closes the pipe as soon as it has its line. Raising the error again passes it on to Typer, which exits with code 1 and prints nothing.

### Input Handling

Three ways to provide input: command line argument, file, or stdin.

In `read_input()` in `utils.py`:
```python
def read_input(text: str | None, input_file: Path | None) -> str:
    """
    Read input from text argument, file, or stdin
    """
    if text is not None:
        return text

    if input_file is not None:
        return input_file.read_bytes().decode("utf-8")

    if not sys.stdin.isatty():
        return sys.stdin.buffer.read().decode("utf-8", sys.stdin.errors or "strict")

    msg = "No input provided. Use TEXT argument, --input-file, or pipe to stdin"
    raise ValueError(msg)
```

**Priority order:**
1. Explicit text argument
2. Input file
3. Stdin (but only if it's piped, not interactive terminal)

**Why `is not None` and not just `if text`:**
An empty string is a real argument. `if text` would skip it and read stdin instead, so a shell loop that decrypts a file line by line would hand the rest of the file to the first blank line.

**Why bytes:**
Python's text functions rewrite line endings. `Path.read_text()` turns Windows ones (`\r\n`) into `\n`. On Windows `sys.stdin.read()` does the same, `print()` turns every `\n` into `\r\n`, and text in a pipe may not even be UTF-8. An encrypted and decrypted text would no longer match the original. Reading and writing UTF-8 bytes keeps every character. `sys.stdin.buffer` is the byte stream underneath `sys.stdin`.

**What about bytes that are not UTF-8:**
In a file they are an error. For stdin, `sys.stdin.errors` holds the rule Python picked for this platform and locale: either report them or carry them through unchanged. `"strict"` means report, and is the fallback for a stream without a rule.

**The `sys.stdin.isatty()` check:**
Returns `False` when input is piped: `echo "test" | caesar-cipher encrypt`. Returns `True` when running interactively. We only read stdin if it's piped to avoid hanging waiting for user input that won't come.

### Writing Output

In `write_output()` in `utils.py`:
```python
def write_output(content: str, output_file: Path | None, quiet: bool = False) -> None:
    """
    Write output to file or stdout
    """
    if output_file is not None:
        output_file.write_bytes(content.encode("utf-8"))
        if not quiet:
            print(f"Output written to {output_file}", flush=True)
    elif sys.stdout is not None:
        sys.stdout.flush()
        sys.stdout.buffer.write(content.encode("utf-8", sys.stdout.errors or "strict"))
        print(end="" if content.endswith("\n") else "\n", flush=True)
```

**Why flush before writing bytes:**
`print()` and Rich write to `sys.stdout`, which keeps text back for a while before it hands it down to `sys.stdout.buffer`. Without the first `flush()`, bytes written straight to the buffer could overtake a label that was printed earlier.

**The `end` argument:**
Text from a file or a pipe usually ends with a newline already. A plain `print()` would add another one on every pass, and `caesar-cipher encrypt -q | caesar-cipher decrypt -q` would return a longer text than it was given.

**Why `flush=True`:**
Without it, Python can keep the output until the program exits. A closed pipe would then only be noticed after the command has finished, too late for its `except` block, and Python would print a warning of its own.

**When there is no stdout:**
Python sets `sys.stdout` to `None` if the program starts with its output closed, as in `caesar-cipher encrypt "HELLO" >&-`. `print()` and Rich ignore that, so `write_output()` does too.

### Rich Table Output

The crack command displays results in a formatted table.

In `crack()` in `main.py`:
```python
table = Table(title="Caesar Cipher Brute Force Results")
table.add_column("Rank", style="cyan", justify="right")
table.add_column("Shift", style="magenta", justify="right")
table.add_column("Score", style="yellow", justify="right")
table.add_column("Decrypted Text", style="green")

display_count = len(ranked) if show_all else min(top, len(ranked))

for rank, (shift, text_result, score) in enumerate(ranked[:display_count], 1):
    preview = Text(text_result[:PREVIEW_LENGTH])
    table.add_row(str(rank), str(shift), f"{score:.2f}", preview)

console.print(table)
```

**Why Rich:**
Colored output makes it obvious which columns are which. The table auto-formats and aligns columns. Much nicer than printing tab-separated values.

**Truncation:**
`text_result[:PREVIEW_LENGTH]` limits displayed text to 80 characters. Otherwise really long decryptions make the table unreadable. The best match below the table is printed in full.

**Low confidence:**
The shorter the text, the more often a wrong row comes out on top. Below 50 letters (`MIN_RELIABLE_LETTERS`) the command still shows its best match, but prints a note above it. The note only suggests `--all` while the table leaves some shifts out:
```python
if letter_count < MIN_RELIABLE_LETTERS:
    tip = " Try --all." if display_count < len(ranked) else ""
    console.print(
        f"\n[yellow]Low confidence:[/yellow] under {MIN_RELIABLE_LETTERS} "
        f"letters, so the best match may be wrong.{tip}"
    )
```

## Testing Strategy

### Unit Tests for Cipher

Example test for encryption (`test_encrypt_basic()` in `test_cipher.py`):
```python
def test_encrypt_basic(self) -> None:
    cipher = CaesarCipher(key=3)
    assert cipher.encrypt("HELLO") == "KHOOR"
```

**What this tests:**
Basic shift functionality. If this fails, everything is broken.

**Edge cases tested:**
- Wraparound: `test_alphabet_wraparound_uppercase()` checks 'XYZ' → 'ABC'
- Case preservation: `test_encrypt_mixed_case()` checks "Hello World" → "Khoor Zruog"
- Non-letters: `test_encrypt_preserves_punctuation()` checks "Hello, World!" → "Khoor, Zruog!"
- Empty string: `test_empty_string()` checks "" → ""
- Custom alphabet: `test_custom_alphabet_wraps_around()` checks that the last letter shifts to the first

**Roundtrip test** (`test_encrypt_decrypt_roundtrip()` in `test_cipher.py`):
```python
def test_encrypt_decrypt_roundtrip(self) -> None:
    cipher = CaesarCipher(key=13)
    original = "The Quick Brown Fox Jumps Over The Lazy Dog!"
    encrypted = cipher.encrypt(original)
    decrypted = cipher.decrypt(encrypted)
    assert decrypted == original
```

This catches asymmetry bugs. If encrypt and decrypt aren't true inverses, this fails.

### Integration Tests for Analyzer

Testing that frequency analysis actually picks the right answer (`test_rank_candidates_with_actual_cipher()` in `test_analyzer.py`):
```python
def test_rank_candidates_with_actual_cipher(self) -> None:
    cipher = CaesarCipher(key=3)
    plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
    ciphertext = cipher.encrypt(plaintext)

    candidates = CaesarCipher.crack(ciphertext)
    analyzer = FrequencyAnalyzer()
    ranked = analyzer.rank_candidates(candidates)

    best_shift, best_text, _best_score = ranked[0]
    assert best_shift == 3
    assert best_text == plaintext
```

This is an integration test because it uses both cipher and analyzer together. It verifies the whole crack workflow works end to end.

### CLI Tests

Testing the actual commands (`test_encrypt_basic()` in `test_cli.py`):
```python
def test_encrypt_basic(self) -> None:
    result = runner.invoke(app, ["encrypt", "HELLO", "--key", "3"])
    assert result.exit_code == 0
    assert "KHOOR" in result.stdout
```

Uses Typer's test runner to simulate command line invocation. Checks exit code and output.

**Exact output** (`test_crack_basic()` in `test_cli.py`):
```python
def test_crack_basic(self) -> None:
    result = runner.invoke(app, ["crack", ENCRYPTED_MESSAGE])
    output = unstyled(result.stdout_bytes)
    assert result.exit_code == 0
    assert output.endswith(f"\nBest match (Shift 3): {MESSAGE}\n")
```

Looking for a word somewhere in the output is not enough here. The table lists several candidates, so the right plaintext can appear in it even when the best match line names the wrong one. Comparing the whole last line catches that.

**File I/O test** (`test_encrypt_from_file()` in `test_cli.py`):
```python
def test_encrypt_from_file(self, tmp_path: Path) -> None:
    input_file = tmp_path / "input.txt"
    input_file.write_text("HELLO WORLD")

    result = runner.invoke(
        app,
        ["encrypt", "--input-file", str(input_file), "--key", "3"]
    )
    assert result.exit_code == 0
    assert "KHOOR ZRUOG" in result.stdout
```

Creates a temp file, reads from it, verifies output. This tests the file handling path without leaving artifacts.

## Common Implementation Pitfalls

### Pitfall 1: Expecting `%` to Work the Same in Every Language

**Symptom:**
You port the cipher to C, Go, or JavaScript, and letters near the start of the alphabet crash or turn into garbage when you use `--key -3`.

**Cause:**
```
(0 - 3) % 26 is  23 in Python
(0 - 3) % 26 is  -3 in C, Go, and JavaScript
```

Python's result always has the sign of the divisor, so `_shift_char()` gets a valid index even for a negative shift. The other languages keep the sign of the left side, and -3 is not a valid index.

**Fix:**
```javascript
// The same expression works in C and Go
const index = (((position + shift) % 26) + 26) % 26;
```

**Why we still normalize the key:**
`self.key = key % ALPHABET_SIZE` in `CaesarCipher.__init__()` is not needed for correct output in Python. It just stores equivalent keys as the same number: key=-3 and key=23 both shift left by 3.

### Pitfall 2: Not Handling Empty Input

**Symptom:**
Text without any letters gets a chi-squared score of 0.0, the best score there is.

**Cause:**
```python
# Bad - nothing stops the loop from running on zero letters
total_letters = letter_counts.total()  # 0
chi_squared = 0.0
for letter, expected_freq in self.reference_frequencies.items():
    expected_count = (expected_freq / 100) * total_letters  # Also 0
    if expected_count > 0:  # Never true, so nothing is ever added
        ...
```

**Fix:**
```python
# Good - early return in calculate_chi_squared()
if not letter_counts:
    return float("inf")
```

Empty text has infinitely bad frequency match. Can't be English if there are no letters.

### Pitfall 3: Mixing Up Encryption and Decryption

**Symptom:**
`decrypt("KHOOR")` with key=3 gives gibberish instead of "HELLO".

**Cause:**
```python
# Wrong - decrypt shifts forward instead of backward
def decrypt(self, ciphertext):
    return self.encrypt(ciphertext)  # This is just double encryption!
```

**Fix:**
```python
# Right - decrypt shifts backward
return "".join(self._shift_char(char, -self.key) for char in ciphertext)
```

Decryption must reverse the shift. Negative key does this.

## Debugging Tips

### Issue Type 1: Frequency Analysis Gives Wrong Answer

**Problem:** The best ranked candidate isn't the correct decryption.

**How to debug:**
1. Look for a low confidence note - Short text doesn't have enough letters for reliable frequency analysis
2. Print scores for all 26 candidates with `--all` - Is the correct one close to the top?
3. Try with longer ciphertext - Does the right answer win once there are 50 letters or more?

**Common causes:**
- Text is too short (under 50 letters)
- Text isn't English (frequency analysis assumes English)
- Text has unusual word distribution (technical jargon, names)

### Issue Type 2: CLI Hangs When Running Command

**Problem:** `caesar-cipher encrypt --key 3` can hang when a script, container, or CI job runs it, although the same command returns at once in your terminal.

**How to debug:**
1. Check if you forgot to provide input text
2. Look at `read_input()` in `utils.py` - If stdin isn't a TTY, it reads until the other end closes the pipe
3. Either provide text: `caesar-cipher encrypt "HELLO" --key 3` or pipe it: `echo "HELLO" | caesar-cipher encrypt --key 3`

**Common cause:**
Stdin is an open pipe that nobody writes to, so the code waits for input that never comes. In a terminal the same command prints `No input provided` and exits with code 1.

## Code Organization Principles

### Why cipher.py is Independent
```
cipher.py
├── Only imports from constants
├── No CLI dependencies
└── No analyzer dependencies
```

We separate the cipher from its applications because:
- You can unit test encryption without mocking CLI
- The cipher could be used in a web API without changing anything
- Testing focuses on algorithm correctness, not I/O

This makes the codebase easier to reason about. If tests in `test_cipher.py` pass, the algorithm is correct regardless of how it's invoked.

### Naming Conventions

- `_shift_char` (leading underscore) = Internal helper method, not part of public API
- `UPPERCASE_LETTERS` (all caps) = Constant that shouldn't change
- `crack` (verb) = Methods are actions

Following these patterns makes it easier to distinguish between public API, internal implementation, and configuration.

## Extending the Code

### Adding a New Alphabet

Want to support numbers in encryption? Here's the process:

1. **Add a constant** in `constants.py`, and import it in `cipher.py`
```python
   DIGITS: Final[str] = string.digits
```

2. **Update `_shift_char()`** in `cipher.py`
```python
   def _shift_char(self, char: str, shift: int) -> str:
       if char in self.uppercase:
           idx = self.uppercase.index(char)
           return self.uppercase[(idx + shift) % ALPHABET_SIZE]
       if char in self.lowercase:
           idx = self.lowercase.index(char)
           return self.lowercase[(idx + shift) % ALPHABET_SIZE]
       if char in DIGITS:
           idx = DIGITS.index(char)
           return DIGITS[(idx + shift) % len(DIGITS)]
       return char
```

3. **Change the test** in `test_cipher.py` that expects digits to stay as they are
```python
   def test_encrypt_digits(self) -> None:
       cipher = CaesarCipher(key=3)
       assert cipher.encrypt("Test123") == "Whvw456"
```

The architecture makes this easy because cipher logic is isolated from everything else.

## Dependencies

### Why Each Dependency

- **typer** (0.26.0): CLI framework with automatic help and type hints. Better than argparse for modern Python. Older releases drop the help text of arguments when they run with click 8.5.
- **rich** (14.2.0): Colored terminal output and table formatting. Makes the crack command output readable.
- **pytest** (9.0.2): Test framework. Standard for Python testing.
- **mypy** (1.19.0): Static type checker. Catches type errors before runtime.
- **ruff** (0.14.8): Fast linter combining many tools. Replaces flake8 and pylint.

### Dependency Security

Check for vulnerabilities:
```bash
pip install pip-audit
pip-audit
```

If you see a vulnerability in typer or rich, check if there's a newer version that fixes it. Update the version constraints under `dependencies` in `pyproject.toml`.

## Build and Deploy

### Building
```bash
# Install in development mode
pip install -e .

# Or build a wheel
pip install build
python -m build
```

This produces a wheel in `dist/` that can be installed anywhere.

### Local Development
```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run linter
ruff check src/ tests/

# Run type checker
mypy src/
```

The `[dev]` extra includes the testing and linting tools listed under `[project.optional-dependencies]` in `pyproject.toml`.

### Production Deployment

For a CLI tool, "production" means publishing to PyPI:
```bash
# Build
python -m build

# Upload to PyPI
python -m twine upload dist/*
```

Then users install with `pip install caesar-salad-cipher` and get the `caesar-cipher` command in their PATH.

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas like Vigenère cipher
2. **Modify the code** - Change the frequency scoring to use bigrams (two-letter pairs) instead of single letters
3. **Read related projects** - Look at real-world frequency analysis tools for inspiration
