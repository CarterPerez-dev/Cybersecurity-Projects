# Implementation walkthrough

This page reads `hash_identifier.py` from top to bottom with you. Every Python feature gets explained the first time it shows up. If you're brand new to Python, read this with the source file open in another window so you can see the lines we're talking about.

> Throughout this page, we say "the source file" to mean `hash_identifier.py`. Open it now: `code hash_identifier.py`, or `nano hash_identifier.py`, or whatever editor you use.

## 1. The file header

```python
"""
©AngelaMos | 2026
hash_identifier.py

Identify what kind of hash a string is, by inspecting its shape
...
"""
```

That triple-quoted block at the very top of the file is a **module docstring**. In Python, anything inside `"""..."""` is a string literal. When the file is loaded, Python sees this string sitting at the top with no name attached to it, and treats it as documentation for the whole module. You can read it later with `help(hash_identifier)` or by hovering over the import in an IDE.

The first line, `©AngelaMos | 2026`, is the copyright marker required by every file in this repo. The second line is the filename. Then a longer human-readable explanation of what the file does. You'll see the same pattern in every file in `PROJECTS/foundations/`.

> **Why a docstring instead of a comment?** Python has both. A `# comment` is stripped before the code runs. A `"""docstring"""` is stored on the module/function/class and is available at runtime via `__doc__`. Tools like Sphinx, mkdocs, and your IDE's hover help all read docstrings, not comments. Rule of thumb: use docstrings for "what this thing is and how to use it," and use comments for "why this *specific line* exists."

## 2. Imports

```python
import argparse
import sys
from dataclasses import dataclass
from typing import Literal

from rich.console import Console
from rich.table import Table
from rich.text import Text
```

An `import` statement brings code from another file into yours. Python ships with hundreds of modules in its **standard library** (always available, no install needed) and you can install more from [PyPI](https://pypi.org/) using `uv add <package>`.

There are two `import` shapes:

- `import argparse` — imports the whole module under its own name. You then refer to things inside it as `argparse.ArgumentParser`.
- `from dataclasses import dataclass` — imports just one thing out of the module, so you can use it bare: `dataclass` instead of `dataclasses.dataclass`.

Use the second form when you only need one or two things and they have descriptive names. Use the first form when you'd otherwise pull in a bunch of names that might collide with yours.

A blank line separates standard-library imports from third-party imports. That's a [PEP 8](https://peps.python.org/pep-0008/#imports) convention. Linters will yell at you if you mix them.

Tour of what we just imported:

| Import       | What it is                                                                    | Why we need it                                            |
| ------------ | ----------------------------------------------------------------------------- | --------------------------------------------------------- |
| `argparse`   | Standard-library CLI argument parser                                          | Turns `sys.argv` into nice attributes (`args.hash`)       |
| `sys`        | Standard library, talks to the Python interpreter                             | We use `sys.exit(...)` to set the program's exit code     |
| `dataclass`  | A decorator that turns a class into a small record                            | Saves us writing `__init__` for `HashCandidate`           |
| `Literal`    | A type hint meaning "this value is one of these specific strings"             | Pins `confidence` to `"high" / "medium" / "low"`          |
| `Console`    | Third-party, from the [`rich`](https://github.com/Textualize/rich) library    | The thing that draws colored text to the terminal         |
| `Table`      | Also from `rich`                                                              | Builds the colored ASCII table we print to the user       |
| `Text`       | Also from `rich`                                                              | Shows what the user typed, square brackets and all        |

## 3. The Literal type

```python
Confidence = Literal["high", "medium", "low"]
```

This line creates a **type alias**. We give the type `Literal["high", "medium", "low"]` a friendly name, `Confidence`, and use that name everywhere else.

A `Literal` type says: "the value of this thing must be exactly one of these specific values — not just any string." With mypy (our type checker) turned on, code like this:

```python
candidate = HashCandidate(algorithm="MD5", confidence="hgih", reason=...)
                                                       ^^^^^^
                                                       typo!
```

would be flagged at edit time, before you ever run the code. Without `Literal`, the type would be `str` and `"hgih"` would slide by until a user noticed the misspelled output.

We picked `Literal` over Python's `Enum` because for small fixed sets of strings, `Literal` is lighter weight — no separate class definition, no `.value` attribute to remember. (For bigger sets or when you need behavior on the values, `Enum` is the right choice.)

## 4. The HashCandidate dataclass

```python
@dataclass(frozen=True, slots=True)
class HashCandidate:
    """One possible identification of a hash string ..."""
    algorithm: str
    confidence: Confidence
    reason: str
```

This is the data record the brain returns. Let's unpack what's happening:

- **`class HashCandidate:`** defines a new type called `HashCandidate`. A class is a blueprint for objects.
- **`algorithm: str`** declares an attribute named `algorithm` of type `str` (a string). The colon-then-type syntax is a **type annotation**. It's optional in Python but heavily used in modern code.
- **`@dataclass(...)`** is a *decorator*. A decorator is a function that wraps your class and modifies it. The `@dataclass` decorator looks at the three attributes you declared (`algorithm`, `confidence`, `reason`) and generates an `__init__` method, a `__repr__` method, and a few other dunder methods automatically. Without `@dataclass`, you'd have to write:

  ```python
  class HashCandidate:
      def __init__(self, algorithm: str, confidence: Confidence, reason: str):
          self.algorithm = algorithm
          self.confidence = confidence
          self.reason = reason
      def __repr__(self):
          return f"HashCandidate(algorithm={self.algorithm!r}, ...)"
      def __eq__(self, other):
          ...
  ```

  `@dataclass` writes all that for you.

- **`frozen=True`** makes instances immutable. After the object is built, `candidate.algorithm = "different"` raises `FrozenInstanceError`. This is what makes `HashCandidate` a **value object** — like an integer or a tuple, it doesn't change after creation.

- **`slots=True`** is a memory optimization. By default, every Python object has a `__dict__` so you can add arbitrary attributes to it on the fly. We don't want that — the three fields are all we'll ever have. `slots=True` tells Python to allocate a fixed array for the three fields, skipping the dict. Faster, smaller, and `obj.typo = "anything"` now also fails (which is good — it catches bugs).

You'll use both flags together a lot for tiny data records. Together they say "this is a record, treat it like one."

## 5. The PREFIX_RULES table

```python
PREFIX_RULES: list[tuple[str, str, str]] = [
    ("$argon2id$", "Argon2id", "modern PHC string, the current standard"),
    ("$argon2i$",  "Argon2i",  "PHC string, side-channel-resistant variant"),
    ...
]
```

This is a `list` of `tuple`s. Let's break that down.

A **list** is Python's basic ordered container. You write it with square brackets: `[1, 2, 3]`. You can add to it, remove from it, index into it (`items[0]`).

A **tuple** is like a list but immutable. You write it with parentheses: `(1, 2, 3)`. You can read from it but you can't change it after creation. Tuples are the right container when the *position* of each value has meaning — like coordinates `(x, y)`, or here, "the prefix, the algorithm name, and the note" always in that order.

So `PREFIX_RULES` is a list of 3-tuples. Each tuple says "if you see this prefix, the algorithm is this name, and here is a short note about it."

The type annotation `list[tuple[str, str, str]]` says exactly that: "a list whose elements are tuples of three strings." This is purely for the human reader and for mypy — at runtime Python doesn't enforce it.

> **Why a list and not a dict?** A dict would let us look up by prefix in O(1) time. But our prefixes are not all the same length — `$2b$` is 4 chars, `$argon2id$` is 10. There's no fast "is this string a prefix of that string for any key in my dict" operation, so we walk the list. Performance is fine because the list is short (about 30 entries) and we only do this once per program invocation.

Notice the comment groupings — `# Argon2 family`, `# bcrypt and its many variants` — these are the only kind of comment we use heavily in foundations-tier projects. They name *sections* of related data so the reader can scan.

The order of the rows does not matter, because no prefix in the table is the start of another one. `$argon2i$` and `$argon2id$` come close. Try them in a REPL:

```python
>>> "$argon2id$v=19$m=65536".startswith("$argon2i$")
False
>>> "$argon2id$v=19$m=65536".startswith("$argon2i")
True
```

The closing `$` keeps them apart. That is why it belongs in the prefix.

## 6. The HEX_LENGTH_RULES table

```python
HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

HEX_LENGTH_RULES: dict[int, list[str]] = {
    16:  ["MySQL323", "LM (half)", "Oracle 10g", "CRC-64"],
    32:  ["MD5", "NTLM", "MD4", "RIPEMD-128"],
    40:  ["SHA-1", "RIPEMD-160"],
    ...
}
```

A **set** is an unordered container of unique values. A **frozenset** is a set you can't modify after creation. We use frozenset here because:

1. We never need to add/remove characters from the hex alphabet — it's known and fixed.
2. Lookup (`c in HEX_CHARSET`) is O(1) — constant time. Faster than `c in "0123456789abcdef..."` which would scan the string character by character.
3. Marking it `frozenset` signals to the reader: "this is a fixed constant, don't try to mutate it."

A **dict** (dictionary) is a mapping from keys to values. You write it with curly braces: `{key: value, key: value}`. Lookup is O(1) on the key.

`HEX_LENGTH_RULES` maps "length-in-hex-chars" to "list of algorithm names that produce that length." So `HEX_LENGTH_RULES[32]` is `["MD5", "NTLM", "MD4", "RIPEMD-128"]` — the four algorithms that produce a 32-hex-character output.

`_HEX_UPPER_CHARSET` starts with an underscore. Convention: **leading underscore means module-private.** It's saying "this is an implementation detail, not part of the public interface." Python doesn't enforce this, but every linter does. The uppercase variant exists because MySQL5 prints its hex in uppercase only, so we use a tighter charset to avoid false positives on hand-typed inputs.

## 7. The `_is_hex` helper

```python
def _is_hex(text: str) -> bool:
    """Return True iff every character in text is a hex digit and text is non-empty"""
    return bool(text) and all(c in HEX_CHARSET for c in text)
```

A `def` statement defines a function. Reading this signature:

- `def _is_hex(text: str) -> bool:` declares a function named `_is_hex` that takes one argument `text` of type `str` and returns a `bool` (True or False).
- The leading underscore makes it module-private.

The body is one line. Let's read it right to left:

- `(c in HEX_CHARSET for c in text)` is a **generator expression**. It produces a sequence of booleans: for each character `c` in `text`, yield `True` if `c` is in our hex charset, else `False`.
- `all(...)` takes that sequence and returns `True` only if *every* yielded value is True. Equivalent to "every character of text is a hex digit."
- `bool(text)` evaluates to `False` if `text` is empty, `True` otherwise. We need this guard because `all([])` of an empty sequence returns True (mathematically reasonable, practically annoying — an empty string is not a valid hex string).
- `... and ...` short-circuits: if `bool(text)` is False, we don't bother checking `all(...)`.

The word `iff` in the docstring is shorthand for "if and only if." Math nerds and CS people use it constantly; it means a biconditional.

## 8. MySQL5 detection

```python
_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1


def _is_mysql5(text: str) -> bool:
    """Return True for MySQL5 password format: `*` then 40 UPPERCASE hex chars ..."""
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    body = text[1:]
    return all(c in _HEX_UPPER_CHARSET for c in body)
```

The two constants at the top come from one of the rules of this codebase: **no magic numbers**. Compare:

```python
if len(text) != 41 or not text.startswith("*"):
    return False
```

vs:

```python
if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
    return False
```

Both work. Only the second one tells the reader *why* 41 is the right number (it's 40 hex chars for the body plus 1 for the leading `*`).

The function does three things:

1. Check the total length is exactly 41 and the first character is `*`. If not, bail with False.
2. Slice off the leading `*` using `text[1:]`. Python slicing: `text[start:stop]` gives you the substring from index `start` (inclusive) to `stop` (exclusive). Omitting `stop` means "to the end." So `text[1:]` means "everything from index 1 onwards" — i.e. drop the first character.
3. Check that every character in the body is in our uppercase-only hex charset.

The docstring contains an important caveat: we *cannot* use `body.isupper()` to enforce uppercase, because Python's `str.isupper()` returns False for a string with no cased characters at all. So `"0123456789ABCDEF...".isupper()` would correctly return True, but an all-digit body would return False — wrongly rejecting valid input. Checking membership in `_HEX_UPPER_CHARSET` is the test that actually matches the spec.

This is the kind of subtle gotcha you only learn from being burned. Worth memorizing: **don't use `.isupper()` / `.islower()` as a "this string contains only uppercase chars" check.**

## 9. DES crypt detection

```python
_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13


def _is_descrypt(text: str) -> bool:
    """Return True for traditional 13-char DES crypt (legacy /etc/passwd) ..."""
    return (
        len(text) == _DESCRYPT_TOTAL_LENGTH
        and all(c in _DESCRYPT_CHARSET for c in text)
    )
```

DES crypt is the *classic* Unix password hash format. It arrived with Version 7 Unix in 1979. No prefix, no salt marker, just 13 characters from a specific 64-character alphabet.

The charset definition uses **string literal concatenation**: three string literals sitting next to each other are automatically joined by Python at parse time. So this:

```python
"./0123456789"
"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
"abcdefghijklmnopqrstuvwxyz"
```

is exactly the same as:

```python
"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
```

But the split form is much easier to read. This works for any sequence of adjacent string literals — useful when wrapping long strings.

`_is_descrypt` itself is two checks: right length, right alphabet. Both must be true (`and`). The whole expression is wrapped in parentheses just for visual layout — Python allows you to split expressions across lines if they're inside `()`, `[]`, or `{}`.

## 10. The `identify` function — the brain

This is the main attraction. It's about 100 lines of code, plus a lot of comments, and follows the six-step pipeline from [02-ARCHITECTURE.md](./02-ARCHITECTURE.md).

### 10a. The signature and docstring

```python
def identify(raw_input: str) -> list[HashCandidate]:
    """Return ranked candidates for what algorithm produced `raw_input` ..."""
```

Takes a string. Returns a list of `HashCandidate` objects. That's the whole contract. The function does not raise exceptions for unknown inputs — it returns an empty list instead. (Throwing exceptions for "I don't know" forces every caller to wrap the call in try/except. Returning an empty list is cleaner.)

The docstring is **Numpy-style**: it has labeled sections (`Parameters`, `Returns`) with the parameter name on its own line and the description indented underneath. Numpy style is what most scientific Python uses. The other big style is Google ("Args:" and "Returns:" with colons), and you'll see both in the wild. Either is fine; just pick one and be consistent.

### 10b. The pylint silencing comment

```python
    # pylint: disable=too-many-return-statements,too-many-branches
```

This comment turns off two specific pylint warnings *for this function only*. Pylint normally complains about functions with lots of `return` statements or lots of branches, because they're usually a sign that you should refactor.

We're keeping the warnings off because in this case the branching *is* the structure. Six numbered steps, each potentially returning a result — refactoring them into six helper functions would scatter the pipeline across the file and make it harder, not easier, to read. So we acknowledge the warnings, explain why we're keeping them off in the comment block above, and turn them off explicitly.

The indentation is important. Pylint applies the comment to the block it stands in, and here that block is the body of `identify()`. Move it out to the left margin, above the `def`, and it covers the whole rest of the file. Then nobody warns you when a function further down grows out of hand.

> **Rule of thumb on silencing linters:** never silence broadly. Always silence the *specific* warning, on the *specific* function, with a comment that explains why. If you find yourself silencing the same warning everywhere, your linter config is wrong, not your code.

### 10c. Trim and bail on empty

```python
text = raw_input.strip()

if not text:
    return []
```

`str.strip()` returns a *new* string with leading and trailing whitespace removed. (Strings are immutable in Python — every "modifying" method actually returns a new string.) We do this because hashes copy-pasted from terminals often arrive with trailing newlines or leading spaces.

We do *not* lowercase the text. Some formats (MySQL5) are case-sensitive on purpose.

The `if not text:` check catches the empty string. In Python, an empty string is **falsy** — it counts as False in a boolean context. So `not text` is True when `text` is empty. Same for empty list, empty dict, `None`, and `0`. Get used to this — it's one of Python's defining features.

### 10d. Step 1 — walk PREFIX_RULES

```python
for prefix, algorithm, note in PREFIX_RULES:
    if text.startswith(prefix):
        return [
            HashCandidate(
                algorithm=algorithm,
                confidence="high",
                reason=f"prefix `{prefix}` — {note}",
            )
        ]
```

A `for ... in ...` loop iterates over each element of a sequence. Here, each element of `PREFIX_RULES` is a 3-tuple, so we **unpack** it directly into three variables — `prefix`, `algorithm`, `note` — in one go. This is called *tuple unpacking* and it's used constantly in Python.

`text.startswith(prefix)` is a method on `str` that returns True if `text` begins with `prefix`. There's also `endswith`, by the way.

`f"..."` is an **f-string** (formatted string literal). Anything inside `{}` is evaluated and inserted into the string. So `f"prefix `{prefix}` — {note}"` produces something like `"prefix \`$2b$\` — Modular Crypt Format, 2b variant (current)"`. F-strings are the modern way to format strings in Python (3.6+); avoid the older `%` and `.format()` styles in new code.

The function returns a list containing one `HashCandidate`. We use keyword arguments (`algorithm=algorithm`) instead of positional ones so the call reads clearly even if you don't remember the parameter order.

The whole `if text.startswith(prefix):` check returns immediately on the first match. This is fine because no two prefixes in the table can match the same input (section 5 shows why).

### 10e. Step 2 — special shapes without a marker

NetNTLMv2, NetNTLMv1, MySQL5, DES crypt. Each gets its own block, and each block asks a helper.

```python
if _is_netntlmv2(text):
    return [HashCandidate(algorithm="NetNTLMv2", confidence="high", ...)]
if _is_netntlmv1(text):
    return [HashCandidate(algorithm="NetNTLMv1", confidence="high", ...)]
```

Here is the first of those helpers:

```python
def _is_netntlmv2(text: str) -> bool:
    """Return True for a `user::domain:challenge:hmac:blob` record ..."""
    fields = text.split(":")
    if len(fields) < _NETNTLM_FIELD_COUNT:
        return False
    _, second, _, challenge, hmac, blob = fields[:_NETNTLM_FIELD_COUNT]
    has_challenge = _is_hex_field(challenge, _NETNTLM_CHALLENGE_LENGTH)
    has_hmac = _is_hex_field(hmac, _NETNTLMV2_HMAC_LENGTH)
    return not second and has_challenge and has_hmac and _is_hex(blob)
```

A few Python features here:

- `text.split(":")` returns a list of substrings, splitting on `:`. So `"a:b:c".split(":")` gives `["a", "b", "c"]`.
- `fields[:6]` is a slice that keeps the first six items. hashcat adds a seventh field, the password, once it has cracked a record.
- `_, second, _, challenge, hmac, blob = ...` is the unpacking you saw in step 1, with six names for six items. `_` is an ordinary variable name that means "I have to take this value, but I won't use it." Here that is the user and the domain.
- `not second` is True when the second field is empty. Same falsy rule as in 10c.
- `_is_hex_field(text, length)` is `_is_hex` plus a length check.

A NetNTLMv2 record is `user::domain:challenge(16 hex):hmac(32 hex):blob(hex)`. A NetNTLMv1 record is `user::domain:lm(48 hex):nt(48 hex):challenge(16 hex)`. The field sizes differ, so no input can be both, and it doesn't matter which one we test first.

**Why check every field?** Because real data is messy. Look at this row from a user table: `1:admin::admin@site.com:5f4dcc3b5aa765d61d8327deb882cf99:salt123`. It has a `::` in it, and exactly 32 hex characters where the hmac would be. Check only those two things and you report NetNTLMv2 at HIGH confidence, for an MD5. The other fields give the game away: the second one is not empty, and an email address is not a challenge.

This is the messiest step in the whole function. NetNTLM records were not designed to be pretty — they evolved from Microsoft authentication protocols of the 1990s. The shape match is the best we can do without parsing the entire NTLM protocol.

```python
if _is_mysql5(text):
    return [HashCandidate(algorithm="MySQL5", confidence="high", ...)]

if _is_descrypt(text):
    return [HashCandidate(algorithm="DES crypt", confidence="medium", ...)]
```

Calls our helpers. Note that MySQL5 gets **HIGH** confidence (the `*` + 40 uppercase hex shape is essentially unique) while DES crypt gets **MEDIUM** (a 13-char `./0-9A-Za-z` string could plausibly be other things — some session IDs, some encoded values). Honesty is a feature.

### 10f. Step 3 — hex + length lookup

```python
if _is_hex(text):
    algorithms = HEX_LENGTH_RULES.get(len(text), [])
    candidates: list[HashCandidate] = []
    for index, algorithm in enumerate(algorithms):
        confidence: Confidence = "medium" if index == 0 else "low"
        label = (
            "most likely candidate at this length"
            if index == 0 else "also possible at this length"
        )
        candidates.append(
            HashCandidate(algorithm=algorithm, confidence=confidence, reason=...)
        )
    return candidates
```

Three new Python features here:

- **`dict.get(key, default)`** returns the value if the key exists, or `default` if not. So `HEX_LENGTH_RULES.get(len(text), [])` returns the list of algorithms at this length, or an empty list if no rule exists for this length. This avoids a `KeyError` exception that would happen with `HEX_LENGTH_RULES[len(text)]` on an unknown length.
- **`enumerate(iterable)`** is a built-in that wraps an iterable and yields `(index, value)` pairs. So `for index, algorithm in enumerate(algorithms)` walks the list and gives us both the position and the value. The first algorithm gets index 0, the second gets index 1, etc.
- **Ternary expression**: `value_if_true if condition else value_if_false`. So `"medium" if index == 0 else "low"` evaluates to `"medium"` for the first item and `"low"` for the rest. This is the Python equivalent of `cond ? a : b` in C/JavaScript.

The first algorithm at each length is the one that's most common in 2026 — MD5 at length 32, SHA-1 at length 40, SHA-256 at length 64. The list ordering in `HEX_LENGTH_RULES` is by descending prevalence, so "first" really does mean "most likely."

`candidates.append(item)` adds an item to the end of the list. `list[T]` is a generic type — `list[HashCandidate]` means "a list whose elements are HashCandidate objects." The empty list literal `[]` is unannotated, so we write `candidates: list[HashCandidate] = []` to tell mypy what we intend the list to hold.

### 10g. Step 4 — generic `$name$...` fallback

```python
if text.startswith("$"):
    rest = text[1:]
    if "$" in rest:
        algo_name = rest.split("$", 1)[0]
        is_plausible = algo_name.isascii() and all(
            c.isalnum() or c in "-_" for c in algo_name
        )
        if algo_name and is_plausible:
            return [HashCandidate(algorithm=f"MCF/PHC-style hash ({algo_name})", ...)]
```

If the input starts with `$` but didn't match any of our specific rules, it can still be a hash that names its algorithm, just not one we have a rule for. Both families from [01-CONCEPTS.md](./01-CONCEPTS.md), MCF and PHC, look like that. So we take the name out and report it at LOW confidence.

- `text[1:]` slices off the leading `$`.
- `"$" in rest` returns True if there is a `$` anywhere in `rest`. The `in` operator works on strings (substring check), lists (membership), dicts (key lookup), sets (membership), and any iterable.
- `rest.split("$", 1)` splits on `$` but only once — the optional second argument to `split` is the max number of splits. So `"argon2id$v=19$...".split("$", 1)` returns `["argon2id", "v=19$..."]`. Without the `1`, it would split on every `$` and we'd lose information.
- `[0]` takes the first element of the resulting list. Python counts from zero, so `[1]` would be the *second*.
- `c.isalnum()` is a `str` method returning True if `c` is a letter or digit, in any language. `"ключ".isalnum()` is True. That is why `algo_name.isascii()` is there as well: it is True only when every character is plain ASCII.

Why allow `-` and `_`? The PHC standard permits lowercase letters, digits, and `-` in a name. Real tools are looser. hashcat's own examples include `$DCC2$` and `$cram_md5$`, so we accept capitals and `_` too. Anything weirder and we bail rather than make up an algorithm name from garbage.

The whole step is gated on the algorithm name being non-empty AND every character being plausible. Better to report nothing than to guess wildly.

### 10h. Step 5 — shape hints

```python
if text.startswith("eyJ") and text.count(".") >= _JWT_MIN_DOTS:
    return [HashCandidate(algorithm="JWT (not a hash)", ...)]

if _is_base64(text):
    return [HashCandidate(algorithm="Base64 data", ...)]
```

People paste JWTs and base64 into hash identifiers all the time. Rather than returning a silent "no match," we say what the text looks like.

JWTs start with `eyJ` because the JWT header is JSON like `{"alg":"HS256","typ":"JWT"}`, and `{"` followed by a letter always becomes `eyJ` in base64. On its own that proves little, because most compact JSON objects (the ones written without spaces) begin the same way. What sets a token apart is the dots between its parts, so we count them: `text.count(".")` returns how many times `.` appears in the string. A Flask session cookie has the same look, and we can't tell the two apart without decoding them, so the reason mentions both.

The base64 check is a helper of its own:

```python
def _is_base64(text: str) -> bool:
    """Return True when the WHOLE string is base64 and looks deliberate ..."""
    text = "".join(line.strip() for line in text.splitlines())
    if len(text) < _BASE64_MIN_LENGTH or len(text) % _BASE64_GROUP_LENGTH != 0:
        return False

    body = text.rstrip("=")
    used = set(body)
    if not (used <= _BASE64_CHARSET or used <= _BASE64_URL_CHARSET):
        return False

    padding = len(text) - len(body)
    if padding > 0:
        return padding <= _BASE64_MAX_PADDING

    has_symbol = any(c in "+/" for c in body)
    has_capital = any(c.isupper() for c in body)
    has_digit = any(c.isdigit() for c in body)
    return has_symbol and has_capital and has_digit
```

The line after the docstring takes care of line breaks. On Linux, the `base64` command starts a new line after every 76 characters, and a raw SHA-512 comes out longer than that. `text.splitlines()` cuts the text at its line breaks and returns the lines as a list. We strip the spaces around each one, and `"".join(...)` glues them back together. The string in front of `.join` goes between the pieces, and here that is nothing. (`"-".join(["a", "b"])` gives you `"a-b"`.)

After that, the function asks two questions.

**Is it valid base64?** Base64 writes every 3 bytes as 4 characters, so the length is always a multiple of 4. `%` is the remainder operator, and `len(text) % 4 != 0` means "does not divide evenly by 4." If the last group comes up short, one or two `=` fill it. `text.rstrip("=")` returns the text without the `=` at its right end, and the difference in length tells us how many there were.

What's left has to use one alphabet. `set(body)` collects every character that appears, without duplicates, and `<=` between two sets means "is everything on the left also on the right?" There are two alphabets to try, because `+` and `/` have a meaning of their own inside a link, so a URL-safe version of base64 writes `-` and `_` instead.

**Is it base64 on purpose?** `/usr/bin/python3` is 16 characters long, and every one of them is in the base64 alphabet. By the rules it is valid. Nobody meant it that way. A `=` at the end settles it, and so does a `+` or `/` next to a capital letter and a digit, because encoded bytes look random and ordinary text doesn't. `any(...)` is the mirror of the `all(...)` we used in `_is_hex`: it returns True if *any* element of the sequence is True.

Notice what the label does *not* say. It says "Base64 data," not "not a hash," because we can't know that. `X03MO1qnZdYdgyfeuILPmQ==` is base64, and what's inside is a raw MD5. Decode it and you get a hash this tool can identify:

```bash
uv run python -c "import base64; print(base64.b64decode('X03MO1qnZdYdgyfeuILPmQ==').hex())"
# 5f4dcc3b5aa765d61d8327deb882cf99
```

### 10i. Step 6 — give up

```python
return []
```

Empty list. The CLI prints "No identification possible." when it sees this. Always better to admit defeat than to lie with confidence.

## 11. The CLI layer

### 11a. The argument parser

```python
def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hashid", description="...")
    parser.add_argument("hash", help="The hash string to identify ...")
    parser.add_argument("--top", "-n", type=int, default=5, help="...")
    return parser
```

`argparse.ArgumentParser` is the standard library's CLI parser. We set:

- `prog="hashid"` — the program name shown in help text.
- `description="..."` — the one-line summary at the top of `--help`.

Then we add two arguments:

- **`"hash"`** — a positional argument. The user types `hashid <hash>`. Required. After parsing, `args.hash` holds the string.
- **`"--top", "-n"`** — an optional flag with both a long form (`--top 3`) and short form (`-n 3`). `type=int` converts the string the user typed into an integer, and argparse complains if that doesn't work. It doesn't know that `--top 0` makes no sense. We check that ourselves in `main()`. `default=5` is what you get if the user doesn't pass it.

The function *returns* the parser without calling `.parse_args()`. Why? So the test file can build the parser, inspect it, run it on test input, etc., without actually executing the CLI. **Separating construction from execution is a recurring pattern for testability.** Whenever you find yourself writing `something().run()` in one line, ask whether someone needs to build that something without running it.

### 11b. The table renderer

```python
def _render_table(raw_input, candidates, console) -> None:
    typed = "".join(c if c.isprintable() else repr(c)[1:-1] for c in raw_input.strip())
    title = Text(f"Candidates for: {typed}", style="bold cyan")

    table = Table(title=title, show_lines=False)
    table.add_column("algorithm", style="bold white", no_wrap=True)
    table.add_column("confidence", no_wrap=True)
    table.add_column("reason", style="dim")

    confidence_colors: dict[Confidence, str] = {
        "high": "green",
        "medium": "yellow",
        "low": "cyan",
    }
    for candidate in candidates:
        color = confidence_colors[candidate.confidence]
        table.add_row(
            candidate.algorithm,
            f"[{color}]{candidate.confidence}[/{color}]",
            candidate.reason,
        )
    console.print(table)
```

`rich.Table` is a class from the `rich` library. You create a Table, add columns, add rows, then print it. The library handles all the box-drawing characters, color codes, terminal-width detection, and Unicode handling.

The `f"[{color}]{candidate.confidence}[/{color}]"` syntax is `rich`'s inline color markup. `[green]text[/green]` colors `text` green. We use a dict to look up the color for each confidence level — three colors, predictable, easy to change in one place if we wanted to.

**Why so careful with the title?** Because it repeats what the user typed. A hash can come out of a file that somebody else put together, and that somebody may not be friendly:

- **Square brackets.** `rich` looks for markup in every ordinary string. Hand it `$6$[salt]$...` and `[salt]` disappears from your screen. Hand it `$6$[/salt]$...` and the program crashes, because there is no tag to close. A `Text` object is shown as it is.
- **Hidden codes.** A terminal obeys certain characters instead of showing them. Most of these codes start with a character called ESC, and `ESC [2J` clears the screen. A file could use that to wipe our answer and print its own. So we go through the text one character at a time. A character you can see stays as it is, and `c.isprintable()` tells us whether it is one of those. `repr()` spells out the others: ESC turns into the four harmless characters `\x1b`.

`repr()` returns a string the way you would type it in Python, with quotes around it. The slice `[1:-1]` cuts off the first and the last character, and those are the quotes. A negative index counts from the end.

It would be shorter to call `repr()` once for the whole text, but then the title could differ from what you typed. In Python you write a backslash as `\\`, so `repr()` doubles every one it finds. Try it all for yourself:

```bash
just run -- '$6$[salt]$hash'
just run -- $'$6$\e[2Jsalt$hash'
just run -- '$6$back\slash$hash'
```

(The `$'...'` in the second line is how you type an ESC character in bash and zsh: as `\e`.)

The rows of the table don't need this. They hold our own text, plus the marker name from step 4, and that name only gets through if it is made of letters, digits, `-`, and `_`.

This idea is bigger than our little tool: **text that comes from outside your program is data, and it must never be treated as instructions.** Forget it with a database and you get SQL injection. Forget it with a web page and you get cross-site scripting. Forget it with a shell script and a line break in the hash starts a new command. The `run` recipe in the `justfile` has a comment about that one.

The `-> None` return type means the function doesn't return anything meaningful (it just has side effects: printing to the terminal). This is the right annotation for "this function does its work via side effects."

`console` is passed in as a parameter rather than created inside. Same idea as the parser: the test can pass a captured-output Console, the real CLI passes a real Console. Dependency injection at work.

### 11c. `main()` and the script guard

```python
def main() -> int:
    parser = _build_argument_parser()
    args = parser.parse_args()
    if args.top < 1:
        parser.error("argument --top/-n: must be at least 1")
    console = Console()

    candidates = identify(args.hash)

    if not candidates:
        console.print("[red]No identification possible.[/red] ...")
        return 1

    trimmed = candidates[:args.top]
    _render_table(args.hash, trimmed, console)

    best = candidates[0]
    if best.algorithm in _HASH_CRACKER_ALGORITHMS:
        console.print(f"\n[dim]Next step: if this is {best.algorithm}, ...[/dim]")
    elif best.confidence == "high":
        console.print(f"\n[dim]Next step: look for {best.algorithm} in ...[/dim]")

    return 0


if __name__ == "__main__":
    sys.exit(main())
```

`main()` is the entry point. The body reads like English:

1. Build the parser.
2. Parse `sys.argv` (`parser.parse_args()` defaults to using `sys.argv`).
3. Refuse a `--top` below 1. `parser.error()` prints the message together with a short usage line and ends the program with exit code 2. argparse handles its own complaints in exactly the same way, so to the user it all looks alike.
4. Build a Console.
5. Run the brain on the user's input.
6. If no candidates, print an error and return exit code 1.
7. Trim to the top-N results (`candidates[:args.top]` is slicing — same as before).
8. Render the table.
9. Print a hint about which cracker to try next. Our sibling project `hash-cracker` handles four fast hashes, listed in `_HASH_CRACKER_ALGORITHMS`, so the hint only points there for those. For anything else with HIGH confidence it points at hashcat and John the Ripper. A weaker guess gets no hint.
10. Return exit code 0.

Why bother with step 3? Without it, `--top 0` would show an empty table, and `--top -1` would quietly hide the last candidate, because to a slice a negative number means "count from the end." A tool that answers a nonsense question with a normal-looking result is worse than one that complains.

The function returns the exit code as an integer. Whoever called `main()` hands it to `sys.exit()`.

The final block:

```python
if __name__ == "__main__":
    sys.exit(main())
```

is the classic Python script idiom. `__name__` is a special variable Python sets automatically:

- When you run `python hash_identifier.py`, Python sets `__name__ = "__main__"`.
- When you `import hash_identifier` from somewhere else, Python sets `__name__ = "hash_identifier"`.

So `if __name__ == "__main__":` means "only do this when the file is run directly, not when it's imported." This lets the test file `import hash_identifier` and call `identify()` without accidentally firing the CLI.

You might expect `just run` to come through here. It doesn't. It uses the `hashid` command, which imports the file like the tests do and then calls `main()` itself (the next section shows how). The guard is there for people who run the file directly: `uv run python hash_identifier.py <hash>`.

`sys.exit(N)` terminates the program with exit code N. Exit code 0 conventionally means success; non-zero means failure. Shell scripts (`if uv run hashid "$x"; then ...`) read the exit code to decide what to do next.

## 12. Running through a real example

Let's trace what happens for `just run -- '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW'`.

```
1. just runs:    uv run hashid '$2b$12$EixZ...'
2. uv finds the command in .venv/bin/hashid. That is a tiny Python script. uv
   wrote it during `just setup`, because pyproject.toml has the line
       hashid = "hash_identifier:main"
   What it does boils down to two lines:
       from hash_identifier import main
       sys.exit(main())
3. Importing the file defines everything in it, but runs no CLI code:
   __name__ is "hash_identifier", so the guard at the bottom does nothing.
4. main() starts. sys.argv = [".../.venv/bin/hashid", "$2b$12$EixZ..."]
   It builds the parser and calls parser.parse_args().
5. argparse sees positional arg → args.hash = "$2b$12$EixZ..."
   args.top = 5 (default).
6. main() calls identify(args.hash).

7. identify():
   text = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
   text is non-empty.
   Step 1: walk PREFIX_RULES.
     First row $argon2id$ — does text start with "$argon2id$"?  no.
     ... a few more rows ...
     Row ("$2b$", "bcrypt", ...) — does text start with "$2b$"?  YES!
     return [HashCandidate(algorithm="bcrypt", confidence="high", reason="prefix `$2b$` — Modular Crypt Format, 2b variant (current)")]

8. Back in main(): candidates is non-empty.
9. trimmed = candidates[:5] → just the one candidate.
10. _render_table(args.hash, trimmed, console)
    Build a Table with title "Candidates for: $2b$12$EixZ...".
    Add three columns.
    Build one row: ("bcrypt", "[green]high[/green]", "prefix `$2b$` — ...").
    console.print(table) — rich draws the colored ASCII table to your terminal.
11. hash-cracker cannot do bcrypt, but the confidence is HIGH → print the
    "Next step" nudge that points at hashcat and John the Ripper.
12. return 0.
13. sys.exit(0) — clean exit.
```

Total elapsed time: about a microsecond for the brain, and less than a millisecond for `rich` to draw the table. Almost all of the tenth of a second you wait is Python starting up and importing `rich`.

## 13. The test file, in brief

Open `test_hash_identifier.py` if you haven't yet. It's structured as a few dozen small `test_*` functions. Each one:

1. Builds a known input.
2. Calls `identify(input)`, or `run_cli(input)` to go through the whole command line.
3. Asserts something about the output (`assert candidates[0].algorithm == "bcrypt"`).

A few interesting ones to read:

- **`test_every_prefix_rule_is_recognized_with_high_confidence`** — runs once per line of `REAL_SAMPLES`, a list with a real hash for every row of `PREFIX_RULES`. If you add a row and no hash, `test_every_prefix_rule_has_a_real_sample` fails and names the prefix.
- **`test_mysql5_rejects_lowercase_body`** — confirms the "don't lie with confidence" rule from the implementation.
- **`test_other_colon_separated_rows_are_not_netntlm`** — the same rule for the NetNTLM check in section 10e.
- **`test_hidden_characters_are_spelled_out`** — plays the attacker from section 11b.
- **`test_readme_demo_table_matches_the_tool`** — reads `README.md` and compares it to what the tool really says. Documentation can have tests too.
- **`test_hash_candidate_is_frozen`** — uses `pytest.raises` to confirm that mutating a frozen dataclass raises `FrozenInstanceError`.

Run them: `just test`. pytest reports well over 100 tests, because `@pytest.mark.parametrize` turns one function into several, and the whole suite finishes in a few seconds. It includes `test_scripts.py`, which covers `install.sh` and the `just run` recipe. You can ignore that file until you want to know how to test a shell script.

## 14. What to try next

You've read the file. To make the knowledge stick:

1. Try `just run -- <hash>` with weird inputs — empty string (after quoting), pure digits, super long strings, hashes with trailing whitespace, JWTs, base64.
2. Open `hash_identifier.py` and add a `print()` statement inside `identify()` to see which step matches for each input. Then remove it before committing.
3. Add a new prefix to `PREFIX_RULES`. Challenge 1.1 on the next page has five to pick from and takes you through it step by step.
4. Read **[04-CHALLENGES.md](./04-CHALLENGES.md)** for harder extension ideas.
