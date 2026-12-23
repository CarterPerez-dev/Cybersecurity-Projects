"""
©AngelaMos | 2026
hash_identifier.py

Identify what kind of hash a string is, by inspecting its shape

When someone hands you a string of gibberish like
`5f4dcc3b5aa765d61d8327deb882cf99` or `$2b$12$EixZaYVK1fsbw1ZfbX3OXe...`,
the first question is: what algorithm produced it? Cracking tools like
hashcat and John the Ripper can guess from the shape of the string, but
several algorithms share a shape, so the decision is still yours. Pick
the wrong one, and the tool works through its whole wordlist and finds
nothing

This script does the looking-at part. Given a hash string, it returns
ranked candidates with a confidence score and a short reason

────────────────────────────────────────────────────────────────────
How identification actually works
────────────────────────────────────────────────────────────────────
There is no magic here. Hash strings carry shape clues

  1. PREFIX. Most password hashes start with a marker that names the
     algorithm, like `$2b$` (bcrypt) or `$argon2id$` (Argon2id).
     When we see a known prefix we know the algorithm with HIGH
     confidence

  2. LENGTH. Raw hex output of a hash function is always the same
     length: MD5 produces 16 bytes = 32 hex chars; SHA-1 produces 20
     bytes = 40 hex chars; SHA-256 produces 32 bytes = 64 hex chars,
     and so on. Length alone narrows the field

  3. CHARSET. Different formats use different alphabets. Hex hashes
     use only 0-9 and a-f. Base64 uses 0-9, A-Z, a-z, +, /, and =.
     A string with `+` in it is not a hex hash

So our algorithm is: try prefix rules first, fall back to length +
charset rules, return the candidates ranked by confidence

────────────────────────────────────────────────────────────────────
What this script can and cannot do
────────────────────────────────────────────────────────────────────
CAN:    suggest likely algorithms for a hash you found
CANNOT: tell you the password the hash was made from
        (that is hashcat's job — see ../../beginner/hash-cracker)

────────────────────────────────────────────────────────────────────
What this file exposes
────────────────────────────────────────────────────────────────────
  HashCandidate          — one ranked guess (algorithm, confidence, reason)
  identify(text)         — return ranked candidates for a hash string
  main()                 — CLI entry point used by `hashid <hash>`
"""

# Standard library: parse command-line flags like `--top 3` into a
# nice object so we do not have to slice `sys.argv` by hand.
import argparse

# Standard library: access to interpreter internals — we use it to
# exit the process with a specific status code.
import sys

# Standard library: a decorator that turns a class into a small,
# immutable data record without writing `__init__` boilerplate.
from dataclasses import dataclass

# Standard library: a type hint that pins a value to a small fixed
# set of strings (here: "high" / "medium" / "low"). Mypy catches typos.
from typing import Literal

# Third-party (rich): the printer that actually draws the table to
# the terminal, with color and Unicode support.
from rich.console import Console

# Third-party (rich): builds the colored ASCII table we print for
# ranked hash candidates.
from rich.table import Table

# Third-party (rich): a piece of text that rich prints as it is. We use
# it to show the hash that the user typed.
from rich.text import Text

# =============================================================================
# Confidence type — only three valid values
# =============================================================================
# Literal["high", "medium", "low"] is a type hint that says "this string
# can ONLY be one of these three values." Mypy will catch typos like
# "hgih" at edit time. We chose Literal over an Enum because I
# prefer Literals for small fixed sets

Confidence = Literal["high", "medium", "low"]


# =============================================================================
# Result type — what identify() returns for each guess
# =============================================================================


@dataclass(frozen = True, slots = True)
class HashCandidate:
    """
    One possible identification of a hash string

    `frozen=True` makes the dataclass immutable — once created, its
    fields cannot change. `slots=True` makes instances lightweight in
    memory. Together these two flags create a clean "value object"

    Fields
    ------
    algorithm
        Human-readable algorithm name like "SHA-256" or "bcrypt"
    confidence
        How sure we are. "high" comes from definitive prefix matches,
        "medium" from length matches that have only one obvious
        candidate, "low" for length matches that could be many things
    reason
        Short explanation we display next to the algorithm name. Keeps
        the output debuggable — the user can see WHY each guess fired
    """
    algorithm: str
    confidence: Confidence
    reason: str


# =============================================================================
# Prefix rules — strongest signal we have
# =============================================================================
# A leading marker tells you exactly what algorithm produced the hash.
# When we see one of these prefixes we report HIGH confidence. The third
# element of each tuple is a short note we include in the reason field
#
# Some notes name the family a marker belongs to. The Modular Crypt
# Format (MCF) is the old Unix habit of putting a short id between two
# `$` signs, and what follows is up to each algorithm. A PHC string
# looks similar but follows a written standard, with every setting
# spelled out as `name=value`. bcrypt is MCF, Argon2 is PHC
#
# The order of the rows does not matter, because no prefix in this table
# is the start of another one. The closing `$` keeps them apart: a hash
# that starts with `$argon2id$` does NOT start with `$argon2i$`. Should
# you ever add two that do overlap, put the longer one first

PREFIX_RULES: list[tuple[str, str, str]] = [
    # Argon2 family — won the 2015 Password Hashing Competition
    ("$argon2id$", "Argon2id", "modern PHC string, the current standard"),
    ("$argon2i$", "Argon2i", "PHC string, side-channel-resistant variant"),
    ("$argon2d$", "Argon2d", "PHC string, GPU-resistant variant"),

    # bcrypt and its many variants — workhorse for the past 15 years
    ("$2y$", "bcrypt", "Modular Crypt Format, 2y variant (PHP)"),
    ("$2b$", "bcrypt", "Modular Crypt Format, 2b variant (current)"),
    ("$2a$", "bcrypt", "Modular Crypt Format, 2a variant (legacy)"),
    ("$2x$", "bcrypt", "Modular Crypt Format, 2x variant (legacy fix)"),

    # Unix crypt(3) family — what /etc/shadow uses on Linux. New
    # passwords get yescrypt on Debian 11+, Ubuntu 22.04+, and Fedora
    # 35+. An older account keeps its `$6$` until the password changes
    ("$y$", "yescrypt", "Unix crypt(3) using yescrypt (current Linux default)"),
    ("$7$", "scrypt", "Unix crypt(3) using scrypt"),
    ("$6$", "SHA-512 crypt", "Unix crypt(3) using SHA-512 (older Linux default)"),
    ("$5$", "SHA-256 crypt", "Unix crypt(3) using SHA-256"),
    ("$1$", "MD5 crypt", "Unix crypt(3) using MD5 (legacy, weak)"),

    # Apache htpasswd MD5 variant — same MD5 family as $1$ above but
    # with Apache's own salt-handling tweak. This is the format that
    # `htpasswd -m` emits by default, which makes it FAR more common
    # in the wild than the Unix $1$ form (every basic-auth tutorial
    # ends with one of these in a .htpasswd file)
    ("$apr1$", "Apache MD5-crypt", "Apache htpasswd MD5 variant (`htpasswd -m`)"),

    # WordPress — bcrypt since version 6.8, with a SHA-384 step in front
    ("$wp$2y$", "WordPress bcrypt", "WordPress default since 6.8"),

    # phpass — used by older WordPress, phpBB, and other PHP apps
    ("$P$", "phpass", "WordPress before 6.8 and other PHP apps"),
    ("$H$", "phpass", "phpBB-style phpass variant"),

    # Drupal 7
    ("$S$", "Drupal 7 (SHA-512)", "Drupal 7 password hash"),

    # Django — recognizable by the algorithm name in the prefix
    ("pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django default password hash"),
    ("pbkdf2_sha1$", "Django PBKDF2-SHA1", "Django legacy password hash"),
    ("bcrypt_sha256$", "Django bcrypt-SHA256", "Django bcrypt wrapper"),
    ("bcrypt$", "Django bcrypt", "Django bcrypt wrapper without the SHA-256 step"),
    ("argon2$", "Django Argon2", "Django Argon2 wrapper"),
    ("scrypt$", "Django scrypt", "Django scrypt wrapper"),

    # PostgreSQL — what a database role's password is stored as
    ("SCRAM-SHA-256$", "PostgreSQL SCRAM-SHA-256", "PostgreSQL role password"),

    # LDAP password schemes — base64 payload after the marker
    ("{SSHA512}", "LDAP SSHA512", "LDAP salted SHA-512 (base64 payload)"),
    ("{SSHA256}", "LDAP SSHA256", "LDAP salted SHA-256 (base64 payload)"),
    ("{SSHA}", "LDAP SSHA", "LDAP salted SHA-1 (base64 payload)"),
    ("{SHA}", "LDAP SHA", "LDAP SHA-1 (base64 payload)"),
    ("{SMD5}", "LDAP SMD5", "LDAP salted MD5 (base64 payload)"),
    ("{MD5}", "LDAP MD5", "LDAP MD5 (base64 payload)"),
    ("{CRYPT}", "LDAP CRYPT", "LDAP wrapping a crypt(3) hash"),
]


# =============================================================================
# Length-and-hex rules — fallback when no prefix matched
# =============================================================================
# Raw hash output is always the same length, so a string of N hex chars
# narrows down the algorithm. The list of algorithms for each length is
# sorted by REAL-WORLD prevalence. The first item gets MEDIUM confidence
# (the "most likely default"), the rest LOW (still possible)

# Hex chars are 0-9 plus a-f (or A-F if uppercase)
HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")

# Uppercase-only hex charset — some formats (MySQL5) ONLY ever emit
# uppercase hex because they print via the `%02X` C format specifier,
# so checking membership in this tighter charset lets us reject
# lowercase strings as false-positives instead of confidently saying
# "yes that is MySQL5" to an obviously hand-edited input
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

# Length-in-hex-chars → list of algorithms, ordered by commonality
HEX_LENGTH_RULES: dict[int, list[str]] = {
    # 16 hex chars = 8 bytes = 64 bits. MySQL323 is how MySQL stored
    # passwords before 4.1. Later versions kept it as OLD_PASSWORD(),
    # until MySQL removed that function in 5.7.5. MariaDB still ships
    # it, and the hashes still turn up in CTFs and old breach dumps.
    # LM is the oldest Windows hash. It is really two separate hashes
    # of this size, and crackers take the halves one at a time
    16: ["MySQL323", "LM (half)", "Oracle 10g", "CRC-64"],
    # 32 hex chars = 16 bytes = 128 bits
    32: ["MD5", "NTLM", "MD4", "RIPEMD-128"],
    # 40 hex chars = 20 bytes = 160 bits
    40: ["SHA-1", "RIPEMD-160"],
    # 48 hex chars = 24 bytes = 192 bits. Mac OS X 10.4 to 10.6 stored a
    # 4-byte salt followed by the 20 bytes of a SHA-1. Tiger really is
    # a 192-bit hash, but you will rarely meet one
    48: ["macOS 10.4-10.6 (salted SHA-1)", "Tiger-192"],
    # 56 hex chars = 28 bytes = 224 bits
    56: ["SHA-224", "SHA3-224"],
    # 64 hex chars = 32 bytes = 256 bits
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"],
    # 80 hex chars = 40 bytes = 320 bits (uncommon)
    80: ["RIPEMD-320"],
    # 96 hex chars = 48 bytes = 384 bits
    96: ["SHA-384", "SHA3-384"],
    # 128 hex chars = 64 bytes = 512 bits
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}


# =============================================================================
# Helpers
# =============================================================================


def _is_hex(text: str) -> bool:
    """
    Return True iff every character in text is a hex digit and text is non-empty

    A hash like "5f4dcc..." passes; an empty string or anything with
    a non-hex character fails. We use the HEX_CHARSET frozenset for
    membership tests because `c in frozenset` is O(1) lookup, faster
    than `c in "0123456789abcdef..."` for big inputs
    """
    return bool(text) and all(c in HEX_CHARSET for c in text)


# MySQL5 layout: `*` followed by 40 uppercase hex chars.
# Pulling both numbers out as named constants keeps the helper below
# from reading like sprinkled-in magic numbers — `_MYSQL5_TOTAL_LENGTH`
# tells the reader WHY the helper compares to 41 (40 hex chars + the
# leading `*`) instead of leaving 41 unexplained
_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1


def _is_mysql5(text: str) -> bool:
    """
    Return True for MySQL5 password format: `*` then 40 UPPERCASE hex chars

    MySQL5 stores SHA-1(SHA-1(password)) printed in uppercase hex with
    a leading `*`. Real MySQL5 output uses the `%02X` C format
    specifier, which is uppercase-only. We reject lowercase here so
    we do not return a confident HIGH-confidence "MySQL5" verdict on
    a hand-edited or mistyped string — better to fall through to
    no-match than to lie with conviction

    NOTE: we cannot just call `body.isupper()` to enforce the case.
    Python's `str.isupper` returns False when a string contains NO
    cased characters at all, which would wrongly reject a hex body
    that happens to be all digits, like "4096172835...". Checking
    membership in an uppercase-only charset is the test that actually
    matches the spec
    """
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    body = text[1 :]
    return all(c in _HEX_UPPER_CHARSET for c in body)


# Traditional DES crypt — legacy /etc/passwd hashes from pre-shadow
# Unix systems. They have no prefix at all: just 13 characters drawn
# from a specific 64-char alphabet (the same alphabet used by all
# crypt(3) variants for their base64-style output). We pull both the
# charset and the expected length out as named constants so the helper
# below reads like its meaning instead of like sprinkled magic numbers
_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13


def _is_descrypt(text: str) -> bool:
    """
    Return True for traditional 13-char DES crypt (legacy /etc/passwd)

    No prefix at all — just 13 characters drawn from `./0-9A-Za-z`.
    Old enough that you mostly see it in retro CTFs now, but real
    enough that hashcat still ships a mode (1500) for cracking it.
    We report MEDIUM (not HIGH) confidence on a match because a 13-char
    string in that charset CAN be other things (some session IDs,
    encoded values), and a beginner deserves an honest confidence
    level rather than a false-positive at HIGH
    """
    return (
        len(text) == _DESCRYPT_TOTAL_LENGTH
        and all(c in _DESCRYPT_CHARSET for c in text)
    )


# NetNTLM records are six fields joined by `:`. The NTLM protocol fixes
# how long the challenge and the answers to it are, so these numbers are
# the same for every record. The lengths count hex characters
_NETNTLM_FIELD_COUNT = 6
_NETNTLM_CHALLENGE_LENGTH = 16
_NETNTLMV1_RESPONSE_LENGTH = 48
_NETNTLMV2_HMAC_LENGTH = 32


def _is_hex_field(text: str, length: int) -> bool:
    """
    Return True when text is exactly `length` hex digits
    """
    return len(text) == length and _is_hex(text)


def _is_netntlmv2(text: str) -> bool:
    """
    Return True for a `user::domain:challenge:hmac:blob` record

    We check EVERY field that has a fixed shape, not just one of them.
    A row copied out of a database dump can easily have an empty column
    and an MD5 hash in the right spot, and calling that NetNTLM would
    be a confident lie

    Extra fields at the end are fine. hashcat adds one with the password
    in it once a record is cracked
    """
    fields = text.split(":")
    if len(fields) < _NETNTLM_FIELD_COUNT:
        return False
    # One name per field. `_` is the usual Python name for a value we
    # have to accept but never look at (here the user and the domain)
    _, second, _, challenge, hmac, blob = fields[: _NETNTLM_FIELD_COUNT]
    has_challenge = _is_hex_field(challenge, _NETNTLM_CHALLENGE_LENGTH)
    has_hmac = _is_hex_field(hmac, _NETNTLMV2_HMAC_LENGTH)
    return not second and has_challenge and has_hmac and _is_hex(blob)


def _is_netntlmv1(text: str) -> bool:
    """
    Return True for a `user::domain:lm:nt:challenge` record

    The older version of the format, with different field sizes. hashcat
    accepts a record with an empty LM response, so we do too
    """
    fields = text.split(":")
    if len(fields) < _NETNTLM_FIELD_COUNT:
        return False
    _, second, _, lm, nt, challenge = fields[: _NETNTLM_FIELD_COUNT]
    has_lm = not lm or _is_hex_field(lm, _NETNTLMV1_RESPONSE_LENGTH)
    has_nt = _is_hex_field(nt, _NETNTLMV1_RESPONSE_LENGTH)
    has_challenge = _is_hex_field(challenge, _NETNTLM_CHALLENGE_LENGTH)
    return not second and has_lm and has_nt and has_challenge


# Base64 has two alphabets. The standard one uses `+` and `/`, which mean
# something else inside a link, so a URL-safe one uses `-` and `_`
# instead. One string never mixes the two
_BASE64_CHARSET: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/"
)
_BASE64_URL_CHARSET: frozenset[str] = (_BASE64_CHARSET - {"+", "/"}) | {"-", "_"}

# Base64 writes every 3 bytes as 4 characters, so its length is always a
# multiple of 4. When the last group comes up short, one or two `=` fill
# it. The minimum is our own choice: a shorter text is more likely to be
# something else, like the sum `a+b=`
_BASE64_GROUP_LENGTH = 4
_BASE64_MAX_PADDING = 2
_BASE64_MIN_LENGTH = 12


def _is_base64(text: str) -> bool:
    """
    Return True when the WHOLE string is base64 and looks deliberate

    The whole string, because links, file paths, and plenty of real
    password hashes have a `/` or a `=` in them somewhere

    Deliberate, because `helloworld12` and `/usr/bin/python3` are valid
    base64 by accident: right characters, right length. So we also want
    to see `=` at the end, or a `+` or `/` together with a capital
    letter and a digit. Encoded bytes almost always have those, and
    ordinary text rarely does
    """
    # Long base64 is often broken into lines. The `base64` command on
    # Linux does it after every 76 characters. So glue the lines back
    # together, without the spaces around them. A space INSIDE a line
    # stays, because it means that this is not base64
    text = "".join(line.strip() for line in text.splitlines())
    if len(text) < _BASE64_MIN_LENGTH or len(text) % _BASE64_GROUP_LENGTH != 0:
        return False

    # `<=` between two sets asks "is every item of the left one also in
    # the right one?"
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


# A web token is at least three pieces of base64 with dots between them
_JWT_MIN_DOTS = 2


# =============================================================================
# The actual identifier
# =============================================================================


def identify(raw_input: str) -> list[HashCandidate]:
    """
    Return ranked candidates for what algorithm produced `raw_input`

    Algorithm
    ---------
    Whitespace is trimmed from `raw_input` first. Then the six
    matching steps below run in order — each step's labeled comment
    (`# ----- Step N: ... -----`) inside the function body matches
    the number in this list, so the docstring and the code stay in
    lockstep:

    1. Walk the PREFIX_RULES table. The first prefix that matches
       wins (HIGH confidence). Each table row is unique enough that
       at most one entry can match a given input
    2. Check special formats without a marker, in order — NetNTLMv1/v2
       challenge-response records, MySQL5 (`*<40 hex>`), and the
       legacy 13-char DES crypt. Each has a distinctive shape that
       takes precedence over generic length-based matching
    3. If the input is pure hex, look up its length in
       HEX_LENGTH_RULES and report each candidate. The first entry
       at each length gets MEDIUM confidence (the modern default);
       the rest LOW
    4. If the input has a `$<name>$...` shape but no PREFIX_RULES
       row matched, report the name we found between the `$` signs —
       LOW confidence because we only matched the shape, not a
       specific rule
    5. If the input looks like a JWT (`eyJ` plus dots) or is base64
       from end to end, say so with LOW confidence — neither one
       names an algorithm, but a beginner deserves to know what they
       pasted instead of a silent no-match
    6. If nothing matched at all, return an empty list

    Parameters
    ----------
    raw_input
        The hash string to identify. Whitespace is trimmed before
        analysis but the rest is treated literally — case matters
        because some algorithms use uppercase output

    Returns
    -------
    list[HashCandidate]
        Possibly empty. When non-empty, candidates are ordered by
        confidence (high before medium before low) and within each
        confidence band by likelihood
    """
    # pylint flags this function for having many return statements and
    # many branches. That is the cost of writing it as six numbered,
    # linear steps — each step gets its own short block and returns the
    # moment it finds a match, which is the structure that maps cleanly
    # onto the docstring. Refactoring into helper functions would
    # obscure that line-by-line flow, so we accept the extra returns as
    # a deliberate teaching choice and silence the two warnings. The
    # next line does that, and only for the function it stands in. Move
    # it above the `def` and it covers the whole rest of the file
    # pylint: disable=too-many-return-statements,too-many-branches

    # Trim whitespace — copy-pasted hashes often arrive with trailing
    # newlines or leading spaces. We do not modify case because some
    # formats are case-sensitive
    text = raw_input.strip()

    if not text:
        return []

    # ----- Step 1: prefix rules -----
    # Walk the table top-to-bottom. Entries in PREFIX_RULES are crafted
    # so that no two of them can EVER both match the same input — the
    # first prefix that matches is THE match. So we return it right
    # away instead of continuing the loop. HIGH confidence is the
    # right label because a known prefix is a definitive self-
    # identification: the hash literally announces what algorithm
    # produced it, we are not guessing
    for prefix, algorithm, note in PREFIX_RULES:
        if text.startswith(prefix):
            return [
                HashCandidate(
                    algorithm = algorithm,
                    confidence = "high",
                    reason = f"prefix `{prefix}` — {note}",
                )
            ]

    # ----- Step 2: special formats without a marker -----
    # Formats that do not name themselves but still have unmistakable
    # shapes. We check each in turn before falling through to the
    # generic length-based step

    # NetNTLMv1 / NetNTLMv2 — what AD pentest tools like Responder,
    # ntlmrelayx, and Inveigh capture from the network. They are NOT
    # hashes in the "irreversible function" sense — they are
    # challenge-response records — but every beginner who runs their
    # first AD lab pastes one of these into a hash identifier. The two
    # versions have different field sizes, so no input can be both and
    # it does not matter which one we test first
    if _is_netntlmv2(text):
        return [
            HashCandidate(
                algorithm = "NetNTLMv2",
                confidence = "high",
                reason = "user::domain:challenge:hmac(32 hex):blob shape",
            )
        ]
    if _is_netntlmv1(text):
        return [
            HashCandidate(
                algorithm = "NetNTLMv1",
                confidence = "high",
                reason = "user::domain:lm:nt(48 hex):challenge shape",
            )
        ]

    # MySQL5 — literal `*` + 40 uppercase hex chars
    if _is_mysql5(text):
        return [
            HashCandidate(
                algorithm = "MySQL5",
                confidence = "high",
                reason = "starts with `*` followed by 40 uppercase hex chars",
            )
        ]

    # Traditional 13-char DES crypt — legacy /etc/passwd format
    # with no prefix at all. We report MEDIUM (not HIGH) because the
    # 13-char `./0-9A-Za-z` shape isn't fully unique to DES crypt
    if _is_descrypt(text):
        return [
            HashCandidate(
                algorithm = "DES crypt",
                confidence = "medium",
                reason = "13 chars in `./0-9A-Za-z` — legacy /etc/passwd format",
            )
        ]

    # ----- Step 3: length + hex charset -----
    if _is_hex(text):
        algorithms = HEX_LENGTH_RULES.get(len(text), [])
        candidates: list[HashCandidate] = []
        for index, algorithm in enumerate(algorithms):
            # The first listed algorithm for each length is the modern
            # default and gets MEDIUM confidence. The rest are still
            # possible but less common in 2026 — LOW confidence
            confidence: Confidence = "medium" if index == 0 else "low"
            label = (
                "most likely candidate at this length"
                if index == 0 else "also possible at this length"
            )
            candidates.append(
                HashCandidate(
                    algorithm = algorithm,
                    confidence = confidence,
                    reason = f"{len(text)} hex chars — {label}",
                )
            )
        return candidates

    # ----- Step 4: generic `$name$...` fallback -----
    # If the input starts with `$<name>$...` and <name> looks like a
    # plausible algorithm identifier, it is almost certainly a hash from
    # an algorithm we do not have a specific rule for. Reporting the
    # name we found is strictly better than silence, and the LOW
    # confidence label is honest about not having a rule to confirm it
    if text.startswith("$"):
        # Drop the leading `$`, then look for the second `$` that
        # closes the algorithm-name field. If there's no second `$`,
        # there is no marker here, just a string that happens to start
        # with `$` — fall through
        rest = text[1 :]
        if "$" in rest:
            algo_name = rest.split("$", 1)[0]
            # The PHC standard only allows a-z, 0-9, and `-` in a name.
            # Real tools are looser (`$DCC2$`, `$cram_md5$`), so we
            # take capitals and `_` as well. A name with spaces,
            # punctuation, or non-English letters is almost certainly
            # not a hash format, and we'd rather stay silent than make
            # one up. `isascii` is what rules out the last kind
            is_plausible = algo_name.isascii() and all(
                c.isalnum() or c in "-_" for c in algo_name
            )
            if algo_name and is_plausible:
                return [
                    HashCandidate(
                        algorithm = f"MCF/PHC-style hash ({algo_name})",
                        confidence = "low",
                        reason = f"`${algo_name}$...` shape — no specific rule for it",
                    )
                ]

    # ----- Step 5: shape hints -----
    # Beginners often paste JWTs or base64 into a hash identifier, and
    # may not know that is what they have. Returning a short shape-hint
    # at LOW confidence is more educational than a silent no-match: the
    # user finds out WHAT they pasted
    if text.startswith("eyJ") and text.count(".") >= _JWT_MIN_DOTS:
        # JWTs begin with `eyJ` because their JSON header `{"alg":...}`
        # base64-encodes to a string starting with those three
        # characters. Most compact JSON objects do too, which is why
        # we also look for the dots. Flask, a Python web framework,
        # signs its cookies in the same style, and we cannot tell the
        # two apart without decoding them
        return [
            HashCandidate(
                algorithm = "JWT (not a hash)",
                confidence = "low",
                reason = "`eyJ` plus dots — JWT or Flask session cookie, not a hash",
            )
        ]
    if _is_base64(text):
        # Base64 is a way to WRITE bytes down, not an algorithm. The
        # bytes could be a picture, a sentence, or a raw hash digest,
        # and the shape cannot tell us which. So we name the encoding
        # and say what to do next, without calling it "not a hash"
        return [
            HashCandidate(
                algorithm = "Base64 data",
                confidence = "low",
                reason = "valid base64 — decode it first, it may hold a raw digest",
            )
        ]

    # ----- Step 6: nothing matched -----
    # If we got here, the input has no known prefix, no special
    # shape, no hex length we recognize, no `$name$` marker, and is
    # not a token or base64 either. Returning an empty list is better
    # than returning bad guesses — the CLI prints a clean "No
    # identification possible" message instead
    return []


# =============================================================================
# CLI — argparse + a rich table
# =============================================================================


def _build_argument_parser() -> argparse.ArgumentParser:
    """
    Construct the argparse parser used by main()

    Pulled out into its own function so tests can call it without
    actually running the CLI. Each argument is documented inline
    """
    parser = argparse.ArgumentParser(
        prog = "hashid",
        description = (
            "Identify a hash string by prefix, length, and charset. "
            "Returns ranked candidates with confidence and reasoning."
        ),
    )
    parser.add_argument(
        "hash",
        help = "The hash string to identify (wrap in single quotes if it contains $).",
    )
    parser.add_argument(
        "--top",
        "-n",
        type = int,
        default = 5,
        help = "Show at most this many candidates (default: 5).",
    )
    return parser


def _render_table(
    raw_input: str,
    candidates: list[HashCandidate],
    console: Console,
) -> None:
    """
    Print a rich Table showing the identified candidates

    A Table is a bordered grid. We give it three columns: algorithm,
    confidence (color-coded), and reason
    """
    # The title repeats what the user typed, and that may come out of a
    # file somebody else wrote. Two things make it safe to print
    #   - repr() spells out what you cannot see, the way Python source
    #     code would. A terminal OBEYS codes hidden in the text it shows,
    #     and one of them clears your screen. Spelled out as `\x1b[2J`,
    #     that code is only text. repr() also adds quotes, and [1 :-1]
    #     cuts them off. We go through the text character by character,
    #     because repr() would change some that you CAN see: it doubles
    #     every backslash
    #   - Text() shows a string as it is. In an ordinary string, rich
    #     takes [square brackets] for styling instructions, so `[b]`
    #     would disappear and `[/b]` would crash
    typed = "".join(c if c.isprintable() else repr(c)[1 :-1] for c in raw_input.strip())
    title = Text(f"Candidates for: {typed}", style = "bold cyan")

    table = Table(title = title, show_lines = False)
    table.add_column("algorithm", style = "bold white", no_wrap = True)
    table.add_column("confidence", no_wrap = True)
    table.add_column("reason", style = "dim")

    # Color confidence levels so the eye can scan them quickly.
    # green → yellow → cyan is a gradient that reads "strong, weaker,
    # weakest" without ever colliding with red, which is reserved for
    # the no-match error message printed elsewhere in main(). Painting
    # "low" in red would make three weak-but-valid guesses look like
    # three errors at a glance — broken visual hierarchy
    confidence_colors: dict[Confidence,
                            str] = {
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


# The four algorithms our sibling project ../../beginner/hash-cracker can
# crack. It sticks to fast, unsalted hashes on purpose, so everything
# else we recognize needs a bigger tool
_HASH_CRACKER_ALGORITHMS: frozenset[str] = frozenset(
    {
        "MD5",
        "SHA-1",
        "SHA-256",
        "SHA-512",
    }
)


def main() -> int:
    """
    CLI entry point — return an exit code (0 = ok, 1 = nothing found)

    Wrapping the body in a function (instead of running at module
    import time) means the test suite can import this module without
    accidentally executing the CLI
    """
    parser = _build_argument_parser()
    args = parser.parse_args()
    # argparse makes sure that `--top` is a whole number, but 0 and -1 are
    # whole numbers too. `parser.error` prints our message and stops with
    # exit code 2, just like argparse does for the mistakes it finds
    if args.top < 1:
        parser.error("argument --top/-n: must be at least 1")
    console = Console()

    candidates = identify(args.hash)

    if not candidates:
        # `[red]...[/red]` is rich's inline color markup
        console.print(
            "[red]No identification possible.[/red] "
            "Input did not match any known prefix, special format, "
            "or hex length."
        )
        return 1

    # Trim to the requested top-N
    trimmed = candidates[: args.top]
    _render_table(args.hash, trimmed, console)

    # Helpful nudge — point the user at a cracker that can handle the
    # best guess. Foundations tier is meant to chain into hash-cracker.
    # "If this is" is there because length alone never proves which
    # algorithm made a hash: an NTLM hash looks exactly like an MD5
    best = candidates[0]
    if best.algorithm in _HASH_CRACKER_ALGORITHMS:
        console.print(
            f"\n[dim]Next step: if this is {best.algorithm}, "
            "try ../../beginner/hash-cracker on it.[/dim]"
        )
    elif best.confidence == "high":
        console.print(
            f"\n[dim]Next step: look for {best.algorithm} in the mode list of "
            "hashcat or John the Ripper.[/dim]"
        )

    return 0


# Standard "if invoked directly as a script" guard — the tests and the
# `hashid` command both import this file, and neither wants main() to
# fire just because of that
if __name__ == "__main__":
    sys.exit(main())
