"""
©AngelaMos | 2026
test_hash_identifier.py

Tests for hash_identifier — what it recognizes and what it prints

────────────────────────────────────────────────────────────────────
What "tests" are and why we write them
────────────────────────────────────────────────────────────────────
A test is a tiny Python function that calls our real code with a
known input and then ASSERTS that the result is what we expected.
If the assertion fails, pytest prints a red FAIL message — which
means we changed something and broke a behavior we cared about

Tests are insurance. The first time you write the code, the test
just confirms it works. But six months later when you refactor or
add a new feature, the existing tests catch any accidental breakage.
This is why every senior codebase has tests: not because the code is
hard to write, but because the code is hard to keep WORKING over time

────────────────────────────────────────────────────────────────────
The shape of a pytest test
────────────────────────────────────────────────────────────────────
  def test_<what_we_are_checking>() -> None:
      result = some_function(some_input)
      assert result == expected

Three rules
  1. The function name must start with `test_` — pytest only collects
     functions that match that pattern
  2. The function takes no arguments, unless pytest fills them in (that
     is what fixtures and `@pytest.mark.parametrize` below are for)
  3. Use the `assert` keyword to declare what should be true. If the
     condition is false, the test fails

We follow the "Arrange-Act-Assert" structure inside each test
  - Arrange: set up inputs (the `sample = ...` line)
  - Act:     call the real code (`candidates = identify(sample)`)
  - Assert:  check the result (`assert candidates[0]...`)

────────────────────────────────────────────────────────────────────
Coverage strategy
────────────────────────────────────────────────────────────────────
Every step of identify() runs at least once, and so does every part
of the command line

  - prefix matches (a real hash for every row of PREFIX_RULES)
  - special formats (NetNTLM, MySQL5, DES crypt)
  - hex length matches (every name in HEX_LENGTH_RULES, and real digests
    computed by Python itself)
  - unknown markers, JWTs, and base64
  - the empty / garbage / whitespace fallbacks
  - the command line (the table, `--top`, exit codes, the hint)
  - the demo table in README.md
  - HashCandidate's immutability

A test is only worth something if it can FAIL. So wherever we can,
the expected answer comes from somewhere other than our own code:
another program, a published example, or a name typed in by hand
"""

# Standard library: computes real hashes for us to identify.
import hashlib

# Standard library: `sys.argv` holds what the user typed. The command
# line tests below fill it in themselves.
import sys

# Standard library: a type hint for "something you can call", used to
# describe the helper function that the `run_cli` fixture hands out.
from collections.abc import Callable

# Standard library: the error you get for changing a frozen dataclass.
from dataclasses import FrozenInstanceError

# Standard library: file paths as objects, used to find README.md.
from pathlib import Path

# Third-party: the test runner itself. We use three of its tools below:
# fixtures, `@pytest.mark.parametrize` (one function, many test cases),
# and `pytest.raises` (a test that EXPECTS an error).
import pytest

# Local: our own module, the file hash_identifier.py in this same
# folder. Python wants the name without the `.py`.
from hash_identifier import PREFIX_RULES, HashCandidate, identify, main

# =============================================================================
# Prefix matches (high confidence)
# =============================================================================
# These tests verify Step 1 of identify(): when the input starts with a
# known prefix, we report HIGH confidence. The exact hash payload after
# the prefix does not matter to identify() — it only inspects the
# leading characters


def test_bcrypt_prefix_is_recognized() -> None:
    """
    A real bcrypt hash starts with `$2b$` and should be reported as bcrypt
    """
    # Sample: an actual bcrypt hash for the password "secret" with cost 12.
    # The interesting part for our test is just `$2b$` — we never even
    # decode the rest
    sample = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"

    # Call the function under test. `candidates` is a list of HashCandidate
    candidates = identify(sample)

    # First assert the list is non-empty. `assert <thing>` fails when
    # <thing> is falsy — empty lists are falsy, so this catches the
    # "no candidates returned" bug
    assert candidates
    # Then check the FIRST candidate (highest-priority guess) is bcrypt.
    # `candidates[0]` is the first item; `.algorithm` is the field we
    # check. `==` compares for equality
    assert candidates[0].algorithm == "bcrypt"
    # And confidence must be "high" — prefix matches are definitive
    assert candidates[0].confidence == "high"


def test_argon2id_prefix_is_recognized() -> None:
    """
    Argon2id PHC strings begin with `$argon2id$`
    """
    # PHC format for Argon2id: $argon2id$v=<version>$m=...,t=...,p=...$<salt>$<hash>
    sample = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaA"
    candidates = identify(sample)
    # `any(...)` returns True if at least one element of the iterable
    # makes the inner expression true. We check that AT LEAST ONE
    # candidate is Argon2id — using any() instead of [0] keeps the test
    # robust if we ever add a second guess to the same prefix
    assert any(c.algorithm == "Argon2id" for c in candidates)


# The two tests above are examples to read. The next two are the safety
# net, and together they cover EVERY row of PREFIX_RULES.
#
# Every line is the name we expect, then a real hash of the word
# "password" in that format. The names are typed in by hand, and that is
# the whole point: a test that looked its expected answers up in
# PREFIX_RULES would agree with every typo in PREFIX_RULES.
#
# Adding a row to PREFIX_RULES? Add a line with a real hash here as well
REAL_SAMPLES = """
Argon2id                  $argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$/f4Eo59YEd72evyxby+XBA
Argon2i                   $argon2i$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$kZBUMUJdlEP8KdJixk+0og
Argon2d                   $argon2d$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$sHRlzYlUv4q1pu4D6B7M1w
bcrypt                    $2y$04$EixZaYVK1fsbw1ZfbX3OXej7dKw8H2JhHwa2Zvi3Nr2ZKuEQEvSEK
bcrypt                    $2b$04$EixZaYVK1fsbw1ZfbX3OXej7dKw8H2JhHwa2Zvi3Nr2ZKuEQEvSEK
bcrypt                    $2a$04$EixZaYVK1fsbw1ZfbX3OXej7dKw8H2JhHwa2Zvi3Nr2ZKuEQEvSEK
bcrypt                    $2x$04$EixZaYVK1fsbw1ZfbX3OXej7dKw8H2JhHwa2Zvi3Nr2ZKuEQEvSEK
yescrypt                  $y$j9T$salt$Cw3H19laQT.rHIYMLvuoUzLb8st7PboO9rfxAylYPx9
scrypt                    $7$C6..../....salt$oRJAjG2VnDWZ7aKvWacfi1kKNB.fKt/NZmOcVYrSrD5
SHA-512 crypt             $6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/
SHA-256 crypt             $5$saltsalt$gOjOtoMpVhru2uyjeJSEc/JaLQWOXMNmlOnj6T4AtC.
MD5 crypt                 $1$saltsalt$qjXMvbEw8oaL.CzflDtaK/
Apache MD5-crypt          $apr1$saltsalt$yAAkm4libquA.ZWLHbSBq/
WordPress bcrypt          $wp$2y$04$2Vk.aO5rR991DSVu7dzw.uS5wO5eoFaVQcomkPmKei8rtYaiJO2wO
phpass                    $P$6saltsaltRxaFvRrkynTitytVBZApo0
phpass                    $H$6saltsaltRxaFvRrkynTitytVBZApo0
Drupal 7 (SHA-512)        $S$5saltsaltr80nTZX21ZPJU.NESy4yXLO9juIim.9QAO6ac7FDpSS
Django PBKDF2-SHA256      pbkdf2_sha256$1000$saltsalt$E196ZhRPzw+wA84EjzHwJO1cv/MFJdO6C/sxmUeTYqY=
Django PBKDF2-SHA1        pbkdf2_sha1$1000$saltsalt$6f6/9Uv85mj94wGsyFVjzJ3HHvY=
Django bcrypt-SHA256      bcrypt_sha256$$2b$04$EixZaYVK1fsbw1ZfbX3OXeEba8wpTMTr6bXsiWSPrXJacoiZ9my8C
Django bcrypt             bcrypt$$2b$04$EixZaYVK1fsbw1ZfbX3OXej7dKw8H2JhHwa2Zvi3Nr2ZKuEQEvSEK
Django Argon2             argon2$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$/f4Eo59YEd72evyxby+XBA
Django scrypt             scrypt$16384$saltsalt$8$5$nHUAlQ+6eFg6x5239eI7jHMpp48TrjIK2ityx3jAGomcSIAU889giKVJQdgbcz2XlRMDcy/Fxa0KMskot+Tskw==
PostgreSQL SCRAM-SHA-256  SCRAM-SHA-256$4096:R5o1HMg+PwEwqVTjzTgc9g==$w7bNutv08u8cZFymbvOAuw6fUZsb0TAiiuhYMWmoHtE=:5sH7sOBO7RKK1pOMdeyTz1ZdEUpxSo5bgwKfJLeJZEA=
LDAP SSHA512              {SSHA512}+mohhbPgqahe9B/7Z+88H7b3SYD46/lw5OcuNT7ZU31ZMIPCAd/W5D4cinqsK8jbsRnH37fUuPExEROVvXDpf3NhbHQ=
LDAP SSHA256              {SSHA256}eje4XIkY6sGakInA+loqtNzj+QUo3N7sEIsj3fNge5lzYWx0
LDAP SSHA                 {SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0
LDAP SHA                  {SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=
LDAP SMD5                 {SMD5}swXK27O85U86pZxk/sAN6nNhbHQ=
LDAP MD5                  {MD5}X03MO1qnZdYdgyfeuILPmQ==
LDAP CRYPT                {CRYPT}$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/
"""

# Turn the text into a list of [name, hash] pairs. `rsplit` cuts a line
# apart from the right, and `maxsplit = 1` makes it stop after one cut,
# so the space inside a name like "MD5 crypt" survives
NAMED_SAMPLES = [
    line.rsplit(maxsplit = 1) for line in REAL_SAMPLES.strip().splitlines()
]


# `@pytest.mark.parametrize` runs the test below once per pair. Each pair
# fills in the two parameters, `algorithm` and `sample`
@pytest.mark.parametrize("algorithm,sample", NAMED_SAMPLES)
def test_every_prefix_rule_is_recognized_with_high_confidence(
    algorithm: str,
    sample: str,
) -> None:
    """
    A real hash is named by its marker, whatever the characters after it

    Many of these carry `+`, `/`, or `=`, so a tool that only looked at
    the characters would call them base64
    """
    candidates = identify(sample)
    assert candidates[0].algorithm == algorithm
    assert candidates[0].confidence == "high"


def test_every_prefix_rule_has_a_real_sample() -> None:
    """
    A row of PREFIX_RULES without a line in REAL_SAMPLES is untested
    """
    untested = [
        prefix for prefix, _, _ in PREFIX_RULES
        if not any(sample.startswith(prefix) for _, sample in NAMED_SAMPLES)
    ]
    assert untested == []


def test_notes_name_the_right_linux_default() -> None:
    """
    New Linux systems write `$y$` into /etc/shadow, older ones wrote `$6$`
    """
    assert "current Linux default" in identify("$y$j9T$salt$hash")[0].reason
    assert "older Linux default" in identify("$6$salt$hash")[0].reason


@pytest.mark.parametrize(
    "marker",
    [
        "$2a$",
        "$2b$",
        "$2x$",
        "$2y$",
        "$y$",
        "$7$",
        "$S$",
    ],
)
def test_older_marker_formats_are_not_called_phc(marker: str) -> None:
    """
    These formats have a `$...$` marker but do not follow the PHC rules

    A PHC string writes its settings as `name=value`, like the `t=3` in
    an Argon2 hash. bcrypt just writes `12` and expects you to know
    """
    assert "PHC" not in identify(marker + "salt$hash")[0].reason


# =============================================================================
# Special formats
# =============================================================================
# Step 2 of identify(): formats that have no marker at the front but
# still have unmistakable shapes. Today we recognize NetNTLMv1,
# NetNTLMv2, MySQL5, and DES crypt — distinct records that all benefit
# from the same "check the literal shape before falling back to length"
# path


def test_mysql5_format_is_recognized() -> None:
    """
    MySQL5 = literal `*` followed by 40 uppercase hex chars

    MySQL5 stores SHA-1(SHA-1(password)) printed in uppercase hex with
    a leading asterisk. So the whole hash is exactly 41 characters
    """
    # The * matters — without it, this would just be 40 hex chars
    # and would fall through to the SHA-1 length rule
    sample = "*23AE809DDACAF96AF0FD78ED04B6A265E05AA257"
    candidates = identify(sample)

    # MySQL5 is a definitive shape, so we expect HIGH confidence
    assert candidates[0].algorithm == "MySQL5"
    assert candidates[0].confidence == "high"


def test_mysql5_rejects_lowercase_body() -> None:
    """
    Lowercase hex after the leading `*` is not real MySQL5 output

    MySQL emits uppercase via `%02X`, so a `*` followed by lowercase
    hex is almost certainly hand-edited junk rather than a real
    MySQL5 hash. We would rather return nothing than return a
    confident WRONG answer here
    """
    # Lowercase version of the previous test's body. The leading `*`
    # is the only thing it shares with real MySQL5 output, and the
    # case mismatch alone should disqualify it
    lowercase_body = "23ae809ddacaf96af0fd78ed04b6a265e05aa257"
    candidates = identify("*" + lowercase_body)

    # Either the list is empty (preferred, what we expect today) OR
    # whatever did match must NOT be labeled MySQL5. The `if`
    # guard makes the test robust to future rules that might catch
    # this shape under a different (correct) label — what matters is
    # that we do not LIE and call it MySQL5
    if candidates:
        assert candidates[0].algorithm != "MySQL5"


def test_netntlmv2_format_is_recognized() -> None:
    """
    NetNTLMv2 records from Responder look like
    `user::domain:challenge:hmac:blob`

    The challenge is 16 hex chars, the hmac 32, and the blob is hex of
    any length. The `::` (an empty second field) is part of the format
    """
    # Build a realistic NetNTLMv2 record:
    #   alice :: CORP : <16-char challenge> : <32 hex hmac> : <64 hex blob>
    # The actual hash values do not matter — only the structural
    # shape (field count + hex field lengths) is what identify() checks
    sample = "alice::CORP:1122334455667788:" + "a" * 32 + ":" + "b" * 64
    candidates = identify(sample)

    # NetNTLMv2 is a definitive shape — HIGH confidence
    assert candidates[0].algorithm == "NetNTLMv2"
    assert candidates[0].confidence == "high"


def test_netntlmv1_format_is_recognized() -> None:
    """
    NetNTLMv1 records carry two responses of 48 hex chars, then the challenge

    Layout: `user::domain:lm(48 hex):nt(48 hex):challenge(16 hex)`. The
    field sizes differ from NetNTLMv2 everywhere, so no record can be
    mistaken for the other version
    """
    # Build a realistic NetNTLMv1 record. identify() never decodes the
    # responses — only their length and charset matter
    sample = "alice::CORP:" + "a" * 48 + ":" + "b" * 48 + ":1122334455667788"
    candidates = identify(sample)
    assert candidates[0].algorithm == "NetNTLMv1"
    assert candidates[0].confidence == "high"


# hashcat publishes one example hash for every format it can crack. These
# two are its examples for NetNTLMv2 and NetNTLMv1
HASHCAT_NETNTLMV2 = (
    "0UL5G37JOI0SX::6VB1IS0KA74:ebe1afa18b7fbfa6:aab8bf8675658dd2a939458a1077ba08:"
    "010100000000000031c8aa092510945398b9f7b7dde1a9fb00000000f7876f2b04b700"
)
HASHCAT_NETNTLMV1 = (
    "::5V4T:ada06359242920a500000000000000000000000000000000:"
    "0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920"
)


@pytest.mark.parametrize(
    "record,algorithm",
    [
        (HASHCAT_NETNTLMV2, "NetNTLMv2"),
        # hashcat prints a cracked record with `:password` added at the end
        (HASHCAT_NETNTLMV2 + ":hashcat", "NetNTLMv2"),
        (HASHCAT_NETNTLMV1, "NetNTLMv1"),
        # The LM response can be left empty, and so can the domain
        ("alice::CORP::" + "b" * 48 + ":1122334455667788", "NetNTLMv1"),
        ("alice::::" + "b" * 48 + ":1122334455667788", "NetNTLMv1"),
    ],
)
def test_netntlm_variants_are_recognized(record: str, algorithm: str) -> None:
    """
    Tools do not all write a record the same way, and these all count
    """
    candidates = identify(record)
    assert candidates[0].algorithm == algorithm
    assert candidates[0].confidence == "high"


@pytest.mark.parametrize(
    "row",
    [
        # A database dump row with an empty column and an MD5 hash
        "1:admin::admin@site.com:5f4dcc3b5aa765d61d8327deb882cf99:salt123",
        # A line of secretsdump output, with the file name grep adds
        "corp.ntds:Administrator:500:aad3b435b51404eeaad3b435b51404ee:"
        "31d6cfe0d16ae931b73c59d7e0c089c0:::",
        # NetNTLMv2 with one field wrong: the second is not empty, the
        # challenge is an email address, the hmac is short, the blob is
        # not hex
        "alice:x:CORP:1122334455667788:" + "a" * 32 + ":" + "b" * 64,
        "alice::CORP:alice@site.com:" + "a" * 32 + ":" + "b" * 64,
        "alice::CORP:1122334455667788:" + "a" * 30 + ":" + "b" * 64,
        "alice::CORP:1122334455667788:" + "a" * 32 + ":salt123",
        # NetNTLMv1 with one field wrong: the second is not empty, the LM
        # response is not hex, the NT response is missing, the challenge
        # is short
        "alice:x:CORP:" + "a" * 48 + ":" + "b" * 48 + ":1122334455667788",
        "alice::CORP:none:" + "b" * 48 + ":1122334455667788",
        "alice::CORP:" + "a" * 48 + "::1122334455667788",
        "alice::CORP:" + "a" * 48 + ":" + "b" * 48 + ":1122",
    ],
)
def test_other_colon_separated_rows_are_not_netntlm(row: str) -> None:
    """
    Every field has to fit. One of the right size is not enough
    """
    assert not any("NetNTLM" in c.algorithm for c in identify(row))


def test_descrypt_format_is_recognized() -> None:
    """
    Traditional DES crypt has NO prefix — only length and charset identify it

    Legacy /etc/passwd from pre-shadow Unix systems used this format:
    13 characters drawn from the alphabet `./0-9A-Za-z`. Rare today
    but still turns up in retro CTFs, and hashcat still ships a mode
    (1500) for cracking it
    """
    # A realistic 13-char DES crypt output. Content does not matter
    # for the test — only the length and the all-valid-charset
    # property are what _is_descrypt checks
    sample = "kRq14pmccuMOA"
    candidates = identify(sample)

    assert candidates[0].algorithm == "DES crypt"
    # MEDIUM (not HIGH) confidence because a 13-char `./0-9A-Za-z`
    # string CAN technically be other things (session IDs, random
    # tokens). An honest medium beats a confident false-positive
    assert candidates[0].confidence == "medium"


# =============================================================================
# Hex length matches (medium / low confidence)
# =============================================================================
# Step 3 of identify(): when the input is pure hex, length narrows down
# the algorithm. The FIRST listed algorithm for each length gets
# medium confidence (the modern default); the rest are low


def test_mysql323_length_returns_mysql323_first() -> None:
    """
    16 hex chars points at MySQL323 (legacy MySQL OLD_PASSWORD output)

    MySQL versions before 4.1 stored passwords as a 16-char hex string
    from a custom (now-broken) hash function. Later versions kept it as
    OLD_PASSWORD(), until MySQL removed that in 5.7.5. MariaDB still
    ships it, and the hashes still show up in CTFs and old MySQL
    breach dumps
    """
    # A 16-hex-char string. The content does not matter — only the
    # length and the all-hex charset are what identify() checks
    sample = "5d2e19393cc5ef67"
    candidates = identify(sample)

    # MySQL323 ranks ABOVE CRC-64 because in a security context (a
    # CTF challenge, a breach dump, a password column) MySQL323 is
    # by far the more likely source. A 64-bit CRC almost never
    # arrives at a hash-identifier tool
    assert candidates[0].algorithm == "MySQL323"
    # MEDIUM confidence: length alone is suggestive but cannot rule
    # out the others without seeing the surrounding context
    assert candidates[0].confidence == "medium"


def test_mysql323_length_also_lists_windows_lm() -> None:
    """
    An LM hash, the oldest Windows format, is cracked in halves of 16 hex chars
    """
    # hashcat's published LM example, the first half of LM("HASHCAT")
    algorithms = [c.algorithm for c in identify("299bd128c1101fd6")]
    assert "LM (half)" in algorithms


def test_48_hex_chars_returns_macos_first() -> None:
    """
    48 hex chars is a salted SHA-1 from Mac OS X 10.4 to 10.6

    The first 8 characters are the salt, the other 40 are the SHA-1. The
    Tiger hash has the same size, but you will rarely meet one
    """
    # hashcat's published example for this format
    candidates = identify("86586886b8bd3c379d2e176243a7225e6aae969d293fe9a9")
    assert candidates[0].algorithm == "macOS 10.4-10.6 (salted SHA-1)"
    assert "Tiger-192" in [c.algorithm for c in candidates]


def test_md5_length_returns_md5_first() -> None:
    """
    32 hex chars matches MD5, NTLM, MD4, RIPEMD-128

    MD5 is BY FAR the most common 32-hex hash in the wild, so it must
    be the top candidate. NTLM (a Windows hash) is also 32 hex but
    far less common in pasted hash dumps, so it should appear later
    """
    # The literal MD5 of the string "password". A useful sample because
    # any reader can verify it: `echo -n password | md5sum`
    sample = "5f4dcc3b5aa765d61d8327deb882cf99"
    candidates = identify(sample)

    # Top candidate is MD5
    assert candidates[0].algorithm == "MD5"
    # And we report MEDIUM confidence — length alone is suggestive
    # but not definitive (no prefix to confirm)
    assert candidates[0].confidence == "medium"

    # NTLM should appear in the candidate list as a less-likely option.
    # We pull just the algorithm names into a list using a comprehension,
    # then check membership with `in`
    algorithms = [c.algorithm for c in candidates]
    assert "NTLM" in algorithms


def test_sha256_length_returns_sha256_first() -> None:
    """
    64 hex chars points at SHA-256 first

    SHA3-256 and BLAKE2s also produce 64 hex chars but are rarer in
    real systems, so SHA-256 takes the top spot
    """
    # `"a" * 64` is Python shorthand for "the character 'a' repeated 64
    # times" — a quick way to make a 64-char string for length tests.
    # The actual content does not matter; only the length does
    sample = "a" * 64
    candidates = identify(sample)
    assert candidates[0].algorithm == "SHA-256"


def test_sha1_length_returns_sha1_first() -> None:
    """
    40 hex chars = SHA-1 (RIPEMD-160 as a backup guess)
    """
    sample = "a" * 40
    candidates = identify(sample)
    assert candidates[0].algorithm == "SHA-1"


# The tests above are examples to read. This is the safety net for all of
# HEX_LENGTH_RULES: every length, with the names we expect there, the
# most common one first. Typed in by hand, for the same reason as the
# names in REAL_SAMPLES
NAMES_BY_LENGTH = {
    16: "MySQL323, LM (half), Oracle 10g, CRC-64",
    32: "MD5, NTLM, MD4, RIPEMD-128",
    40: "SHA-1, RIPEMD-160",
    48: "macOS 10.4-10.6 (salted SHA-1), Tiger-192",
    56: "SHA-224, SHA3-224",
    64: "SHA-256, SHA3-256, BLAKE2s-256, RIPEMD-256",
    80: "RIPEMD-320",
    96: "SHA-384, SHA3-384",
    128: "SHA-512, SHA3-512, BLAKE2b-512, Whirlpool",
}


@pytest.mark.parametrize("length,names", NAMES_BY_LENGTH.items())
def test_every_hex_length_lists_its_algorithms(length: int, names: str) -> None:
    """
    Hex of a known length gets all of its names, in the right order
    """
    assert ", ".join(c.algorithm for c in identify("a" * length)) == names


# What Python's hashlib calls each function, and what we call it
HASHLIB_NAMES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "blake2s": "BLAKE2s-256",
    "blake2b": "BLAKE2b-512",
}


@pytest.mark.parametrize("function,algorithm", HASHLIB_NAMES.items())
def test_real_digest_lists_its_algorithm(function: str, algorithm: str) -> None:
    """
    Hash something for real, and the right name has to be on our list

    The length comes from Python here, so a wrong length in
    HEX_LENGTH_RULES has nowhere to hide
    """
    digest = hashlib.new(function, b"password").hexdigest()
    assert algorithm in [c.algorithm for c in identify(digest)]


# =============================================================================
# No-match / edge cases
# =============================================================================
# Always test the boring edge cases. Empty inputs, whitespace-only,
# garbage. These caused real bugs in real codebases more than once


def test_empty_input_returns_no_candidates() -> None:
    """
    Empty string returns an empty list — never blows up
    """
    # Two checks because both of these have caused crashes elsewhere:
    # truly empty AND whitespace-only (which strips down to empty)
    assert identify("") == []
    assert identify("   ") == []


def test_garbage_returns_no_candidates() -> None:
    """
    A string with neither a known prefix nor a hex shape returns []
    """
    # Sentence with spaces and punctuation: cannot be hex, has no
    # known prefix. identify() should return an empty list, not guess
    assert identify("hello, this is not a hash") == []
    # Plain words that happen to use only base64 characters, in the
    # right length for base64
    assert identify("helloworld12") == []
    assert identify("HelloWorld12") == []
    # Pure hex, but nothing we know writes 6 characters
    assert identify("abc123") == []
    # A marker takes two `$` signs, with a name in between
    assert identify("$HOME") == []


def test_input_is_trimmed_of_whitespace() -> None:
    """
    Trailing newlines and leading spaces should not block recognition

    This matters because copy-paste from a terminal often picks up
    invisible whitespace. We strip it inside identify()
    """
    # Note the leading spaces and trailing \n — escaped newline character
    sample = "   5f4dcc3b5aa765d61d8327deb882cf99\n"
    candidates = identify(sample)
    # If trim works, we still recognize MD5 despite the surrounding noise
    assert candidates[0].algorithm == "MD5"


# =============================================================================
# Soft-match fallbacks (shape hints, LOW confidence)
# =============================================================================
# Steps 4 and 5 of identify(): when nothing in the PREFIX_RULES table
# or the special-formats step or the hex-length table fires, we still
# try two soft matches — the generic `$name$...` shape, then "this looks
# like a JWT or base64 data." Both return LOW confidence because shape
# alone is a weaker signal than a known prefix


def test_unknown_marker_falls_back_to_generic() -> None:
    """
    A `$name$...` string from an algorithm we don't have a specific rule
    for is still reported, together with the name between the `$` signs

    This is a SOFT match (LOW confidence) but still beats the
    alternative of returning nothing when the hash names its algorithm
    """
    # The format passlib uses for PBKDF2 with SHA-512. We have no
    # specific rule for it in PREFIX_RULES — but the
    # `$pbkdf2-sha512$...` shape is unambiguous, so the generic
    # fallback should pick it up
    sample = "$pbkdf2-sha512$25000$cnNhbHQ$aGFzaA"
    candidates = identify(sample)

    # The algorithm column names the two format families that look like
    # this, plus the name we extracted, so the user knows WHAT kind of
    # thing they pasted
    assert candidates[0].algorithm == "MCF/PHC-style hash (pbkdf2-sha512)"
    # LOW confidence because we matched on shape only, not on a
    # specific rule that would let us confirm the algorithm
    assert candidates[0].confidence == "low"


@pytest.mark.parametrize("name", ["DCC2", "cram_md5"])
def test_unknown_marker_may_use_capitals_and_underscores(name: str) -> None:
    """
    Real tools use these names, even though the PHC rules do not allow them
    """
    assert name in identify(f"${name}$salt$hash")[0].algorithm


@pytest.mark.parametrize("name", ["", "two words", "ключ"])
def test_implausible_marker_is_not_reported(name: str) -> None:
    """
    Nothing, a space, or non-English letters between the `$` signs is no name
    """
    assert identify(f"${name}$salt$hash") == []


def test_jwt_input_is_called_out_as_not_a_hash() -> None:
    """
    JWTs start with `eyJ` and should be called out as not-a-hash

    Beginners often paste JWTs into a hash identifier because they
    look hash-like. Saying "this is a JWT, not a hash" is more
    useful than silence — it teaches the user what they have
    """
    # A short but real-shaped JWT (header.payload.signature). The
    # signature here is intentionally not real — identify() never
    # validates it, only the leading `eyJ` and the dots matter
    sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig"
    candidates = identify(sample)

    assert candidates
    # The algorithm column should contain "JWT" so the user knows
    # exactly what kind of thing they pasted
    assert "JWT" in candidates[0].algorithm
    # LOW confidence is honest: we are not 100% sure this is a JWT.
    # Flask session cookies have the same shape
    assert candidates[0].confidence == "low"


def test_encoded_json_without_dots_is_not_a_jwt() -> None:
    """
    Most compact JSON objects encode to `eyJ...`, but only a token has the dots
    """
    # base64 of {"user":"alice"}
    candidates = identify("eyJ1c2VyIjoiYWxpY2UifQ==")
    assert candidates[0].algorithm == "Base64 data"


@pytest.mark.parametrize(
    "sample",
    [
        # The sentence "This is not a hash, its base64."
        "VGhpcyBpcyBub3QgYSBoYXNoLCBpdHMgYmFzZTY0Lg==",
        # The 16 raw bytes of MD5("password")
        "X03MO1qnZdYdgyfeuILPmQ==",
        # The 48 raw bytes of SHA-384("secret"), which need no `=`
        "WKd1ukESvjAFrkQHznV9iP2nHUBJe7gCbsrFTU4//HIyzo3jq1rLMK45dg/ufFPt",
        # The 32 raw bytes of SHA-256("secret") in URL-safe base64
        "K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols=",
        # The 64 raw bytes of SHA-512("secret"), on two lines because the
        # `base64` command on Linux starts a new one after 76 characters
        "vSsar3708Jvp9Szi2NWZZ02Bqp1qRCFpbcTZPdBhnWgs5WtNZKnvCXdhztmeD2cmW192CF5bDufK\n"
        "RpayrW/isg==",
        # SHA-384("secret") again, copied out of an indented block
        "WKd1ukESvjAFrkQHznV9iP2nHUBJe7gC\n    bsrFTU4//HIyzo3jq1rLMK45dg/ufFPt",
    ],
)
def test_base64_data_is_recognized(sample: str) -> None:
    """
    Base64 is reported as an encoding, with no claim about what is inside

    Two people can paste base64 that looks alike, and one holds a
    sentence while the other holds a password hash. We cannot tell them
    apart, so we must not say "this is not a hash"
    """
    candidates = identify(sample)
    assert candidates[0].algorithm == "Base64 data"
    assert candidates[0].confidence == "low"
    assert "not a hash" not in candidates[0].reason


@pytest.mark.parametrize(
    "text",
    [
        # Links and settings: a character that base64 does not have
        "https://example.com/login",
        "https://example.com/User1234",
        "password=hunter2",
        # File paths and phone numbers: nothing random about them
        "/etc/passwd",
        "/usr/bin/python3",
        "/home/kali/Downloads",
        "+15551234567",
        # `/` is standard base64 and `-` is URL-safe base64, never both
        "/etc/X11/default-display-manager",
        # Long base64 is broken into lines, but never into words
        "Windows 10 / Server 2019",
        # A sum and a cookie name: too short, and the wrong length
        "a+b=",
        "PHPSESSIONID=",
        # Base32, a relative of base64 that pads with up to six `=`
        "JBSWY3DPEE======",
        # Real password hashes
        "admin:$apr1$JlOdSlVe$ipa1mTAv3LFRBHHzqaIaH/",
        "$md5,rounds=904$iPPKEBnEkp3JV8uX$0L6m7rOFTVFn.SGqo2M9W1",
    ],
)
def test_one_base64_character_does_not_make_it_base64(text: str) -> None:
    """
    Plenty of text has a `+`, `/`, or `=` in it without being base64
    """
    assert not any("Base64" in c.algorithm for c in identify(text))


# =============================================================================
# The command line
# =============================================================================
# These tests run main(), the function behind the `hashid` command.
# `run_cli` is a FIXTURE: a helper pytest builds for every test that
# names it as a parameter. It leans on two helpers that pytest ships
#   - monkeypatch: changes something for one test and puts it back
#     afterwards. We use it to fill in what the user "typed"
#   - capsys: hands us everything the test printed

# A short name for the type of the function that `run_cli` hands out:
# it takes any arguments and returns an exit code and a string
RunCli = Callable[..., tuple[int, str]]

# MD5("password")
MD5_SAMPLE = "5f4dcc3b5aa765d61d8327deb882cf99"


@pytest.fixture
def run_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> RunCli:
    """
    Return a function that runs the CLI and returns (exit code, output)
    """
    # Tell rich it is printing to a wide screen with no color support.
    # Otherwise color codes and line breaks could land in the middle of
    # the text a test is looking for
    monkeypatch.setenv("TTY_COMPATIBLE", "0")
    monkeypatch.setenv("COLUMNS", "200")

    def run(*arguments: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["hashid", *arguments])
        exit_code = main()
        return exit_code, capsys.readouterr().out

    return run


def table_rows(output: str) -> list[str]:
    """
    Pick the rows of the printed table, without its title and header
    """
    return [line for line in output.splitlines() if line.startswith("│")]


def test_table_shows_every_candidate(run_cli: RunCli) -> None:
    """
    The user sees everything identify() returned, in the same order
    """
    exit_code, output = run_cli(MD5_SAMPLE)
    assert exit_code == 0
    # zip() walks through two lists side by side. `strict = True` makes it
    # raise an error when one of them is longer than the other
    for row, candidate in zip(table_rows(output), identify(MD5_SAMPLE), strict = True):
        assert candidate.algorithm in row
        assert candidate.confidence in row
        assert candidate.reason in row


def test_no_match_is_exit_code_1(run_cli: RunCli) -> None:
    """
    A shell script reads the exit code to learn whether anything was found
    """
    exit_code, output = run_cli("helloworld")
    assert exit_code == 1
    assert "No identification possible" in output


@pytest.mark.parametrize("number,rows", [("1", 1), ("3", 3), ("99", 4)])
def test_top_limits_the_table(run_cli: RunCli, number: str, rows: int) -> None:
    """
    An MD5 has four candidates, and `--top` shows at most that many of them
    """
    _, output = run_cli("--top", number, MD5_SAMPLE)
    assert len(table_rows(output)) == rows


@pytest.mark.parametrize("number", ["0", "-1", "three"])
def test_top_must_be_a_number_from_one_up(
    run_cli: RunCli,
    capsys: pytest.CaptureFixture[str],
    number: str,
) -> None:
    """
    argparse reports a mistake on stderr and stops the program with code 2

    It stops by raising SystemExit. `pytest.raises` passes when the code
    inside the `with` block raises that error, and fails when it does not
    """
    with pytest.raises(SystemExit) as stopped:
        run_cli("--top", number, MD5_SAMPLE)
    assert stopped.value.code == 2
    assert "--top" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text",
    [
        "[salt]",
        "[/salt]",
        "ключ",
        r"back\slash",
        """both ' and " quotes""",
    ],
)
def test_visible_characters_are_shown_as_they_are(run_cli: RunCli, text: str) -> None:
    """
    rich uses [tags] to style text, but a hash is never an instruction

    Other alphabets stay readable too. A NetNTLM record starts with a
    user name, and that can be in any language. A backslash stays one
    backslash, and quotes stay bare, although Python source code would
    write them differently
    """
    sample = f"$6${text}$hash"
    _, output = run_cli(sample)
    assert sample in output


@pytest.mark.parametrize(
    "hidden,spelled_out",
    [
        # A terminal clears its screen when it is told to print this
        ("\x1b[2J", r"\x1b[2J"),
        # What Python makes of a byte that is not text. Printing it as it
        # is would crash
        ("\udcff", r"\udcff"),
    ],
)
def test_hidden_characters_are_spelled_out(
    run_cli: RunCli,
    hidden: str,
    spelled_out: str,
) -> None:
    """
    A hash out of somebody else's file must not control your terminal
    """
    _, output = run_cli("{SSHA}" + hidden)
    assert "{SSHA}" + spelled_out in output
    assert hidden not in output


# The four hashes our sibling project hash-cracker can crack, by length
CRACKABLE = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}


@pytest.mark.parametrize("length,algorithm", CRACKABLE.items())
def test_hint_sends_fast_hashes_to_hash_cracker(
    run_cli: RunCli,
    length: int,
    algorithm: str,
) -> None:
    """
    A hash that hash-cracker can crack comes with a pointer to it

    The hint says "if this is", because length alone never proves which
    algorithm made a hash
    """
    exit_code, output = run_cli("a" * length)
    assert exit_code == 0
    assert f"if this is {algorithm}" in output
    assert "beginner/hash-cracker" in output


@pytest.mark.parametrize(
    "sample",
    [
        "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW",
        "*A4B6157319038724E3560894F7F932C8886EBFCF",
        HASHCAT_NETNTLMV2,
    ],
)
def test_hint_sends_other_hashes_to_a_bigger_cracker(
    run_cli: RunCli,
    sample: str,
) -> None:
    """
    hash-cracker rejects these, so the hint must not send anybody there
    """
    _, output = run_cli(sample)
    assert "hashcat or John the Ripper" in output
    assert "beginner/hash-cracker" not in output


@pytest.mark.parametrize("length,algorithm", [(80, "RIPEMD-320"), (96, "SHA-384")])
def test_hint_is_left_out_when_the_guess_is_weak(
    run_cli: RunCli,
    length: int,
    algorithm: str,
) -> None:
    """
    No hint for a medium-confidence guess that hash-cracker cannot crack
    """
    exit_code, output = run_cli("a" * length)
    assert exit_code == 0
    assert algorithm in output
    assert "Next step" not in output


# =============================================================================
# The demo table in README.md
# =============================================================================
# The README shows what the tool says about seven hashes. Nothing forces
# a document to stay true when the code changes, unless a test reads it


def test_readme_demo_table_matches_the_tool() -> None:
    """
    Every row of the demo table shows the real algorithm and reason
    """
    readme = Path(__file__).with_name("README.md").read_text(encoding = "utf-8")
    # A demo row looks like: | `<hash>` | <algorithm> | <reason> |
    rows = [
        line.strip("| ").split(" | ")
        for line in readme.splitlines()
        if line.startswith("| `")
    ]
    assert rows

    for sample, algorithm, reason in rows:
        top = identify(sample.strip("`"))[0]
        assert (top.algorithm, top.reason) == (algorithm, reason)


# =============================================================================
# HashCandidate is immutable
# =============================================================================
# We declared HashCandidate with @dataclass(frozen=True). Frozen means
# you cannot reassign fields after construction — like a sealed envelope.
# This test makes sure the seal actually holds, so future refactors do
# not accidentally drop the `frozen` flag


def test_hash_candidate_is_frozen() -> None:
    """
    Attempting to mutate a HashCandidate must raise an error
    """
    # First, construct a normal instance
    candidate = HashCandidate(
        algorithm = "MD5",
        confidence = "medium",
        reason = "test",
    )

    # This time an error is what we WANT. `pytest.raises` passes when
    # the code inside the `with` block raises FrozenInstanceError, and
    # fails the test when it does not
    with pytest.raises(FrozenInstanceError):
        # `# type: ignore[misc]` tells mypy "I know this is a type error;
        # I am doing it on purpose to verify it actually fails at runtime"
        candidate.algorithm = "SHA-1"  # type: ignore[misc]
