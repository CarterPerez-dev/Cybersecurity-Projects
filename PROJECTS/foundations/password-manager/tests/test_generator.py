"""
©AngelaMos | 2026
test_generator.py

Tests for the password generator — what it produces and what it refuses

Every test below is one Python function whose name starts with `test_`.
pytest discovers them automatically when you run `just test`, and runs
each one in isolation so a failure in one cannot poison another

────────────────────────────────────────────────────────────────────
What the generator must guarantee
────────────────────────────────────────────────────────────────────
1. The result is exactly the requested length
2. Every character class the user enabled appears at least once.
   This is what makes the generated password pass "must contain a
   digit / symbol / uppercase" rules on websites
3. Short or impossible requests are rejected loudly, never silently
   "fixed" to something else
4. Every decision comes from the `secrets` module, so nobody can
   predict the result
5. No character gets changed when the password is pasted into a shell
   between double quotes

────────────────────────────────────────────────────────────────────
A short pytest primer for this file
────────────────────────────────────────────────────────────────────
`assert <expr>`
    pytest fails the test if <expr> is falsy

`pytest.raises(SomeError)`
    A context manager that wraps a code block. The block MUST raise
    SomeError or the test fails. This is how we verify "refuses bad
    input" without having to predict the exact wording of the error

`any(c in pool for c in password)`
    Returns True if AT LEAST one character of password is in pool

`all(c in pool for c in password)`
    Returns True only if EVERY character of password is in pool

`set(...)`
    Builds a Python set, which silently discards duplicates.
    `len({generate_password(16) for _ in range(100)}) == 100` is a
    clean way to assert "100 generated passwords were all unique"

`monkeypatch` (built-in fixture)
    Swaps a function or a value for another one while a single test
    runs, and puts the original back afterwards
"""

# Standard library: the secure random source that generator.py uses.
# One test swaps its functions for predictable ones.
import secrets
# Standard library: a few prebuilt character-set strings (whitespace,
# ascii_lowercase, etc.) — handy for assertions about characters.
import string

# Third-party: the test runner. Used for `pytest.raises` and for the
# `monkeypatch` fixture.
import pytest

# Local: the generator module itself, next to the names imported from
# it below. One test needs the module to lower a limit in it.
import password_manager.generator as generator_module
# Local: the character pools and length minimum. Importing them lets
# the tests stay in sync if production code ever tweaks the alphabet.
from password_manager.constants import (
    DIGITS,
    LOWERCASE_LETTERS,
    MINIMUM_GENERATED_PASSWORD_LENGTH,
    SAFE_SYMBOLS,
    UPPERCASE_LETTERS,
)
# Local: the function under test plus the error type we expect when
# the caller asks for a too-short password.
from password_manager.generator import (
    PasswordTooShortError,
    generate_password,
)


# =============================================================================
# Length — what the user asks for is what they get
# =============================================================================


def test_generate_password_default_length_matches_argument() -> None:
    """
    Verify the generator produces a password of exactly the requested length

    This is the most basic contract: if I ask for length=20, I must
    get back a 20-character string. An off-by-one mistake here would
    break every downstream caller, so it is the first thing we pin
    down
    """
    password = generate_password(20)
    assert len(password) == 20


def test_generate_password_below_minimum_raises() -> None:
    """
    Verify the generator refuses lengths below the project minimum

    Why a minimum at all? A 4-character password is trivially
    crackable even with a slow KDF in front of it. Letting the caller
    produce one silently would betray the user. PasswordTooShortError
    is our way of saying "this is not a number we will produce a
    password for"

    The `with pytest.raises(...)` block fails the test if no
    exception is raised, OR if the wrong exception type is raised —
    so this single line asserts both "an error happened" and "it was
    the right error type"
    """
    with pytest.raises(PasswordTooShortError):
        generate_password(MINIMUM_GENERATED_PASSWORD_LENGTH - 1)


def test_generate_password_with_no_pools_enabled_raises() -> None:
    """
    Verify the generator refuses when every character pool is disabled

    The generator draws characters from a pool built up by combining
    the four character classes (lowercase / uppercase / digits /
    symbols). If the caller sets every flag to False, the pool is
    empty — there is literally nothing to draw from

    Rather than fall back to some default silently, the generator
    raises ValueError so the caller learns about the bug. Silent
    fallbacks in security code are how subtle weaknesses ship to
    production
    """
    with pytest.raises(ValueError):
        generate_password(
            16,
            use_lowercase = False,
            use_uppercase = False,
            use_digits = False,
            use_symbols = False,
        )


# =============================================================================
# Character class coverage — every enabled pool contributes
# =============================================================================


def test_generate_password_contains_at_least_one_from_each_pool() -> None:
    """
    Verify every enabled character class is represented in the output

    Most websites enforce composition rules: "must contain a
    lowercase letter, an uppercase letter, a digit, and a symbol."
    A generator that produced a 16-character password of only
    lowercase letters would pass `len() == 16` but fail half the
    websites the user actually has accounts on

    The fix: after building the pool, the generator guarantees AT
    LEAST one character from each enabled pool ends up in the result.
    We verify that property here by checking each pool with
    `any(c in pool for c in password)`

    One password proves little, because it may have all four kinds by
    pure luck. So we look at 200 of the shortest ones. Without the
    guarantee, about half of them would be missing a kind
    """
    for _ in range(200):
        password = generate_password(MINIMUM_GENERATED_PASSWORD_LENGTH)
        # any(...) returns True if at least one char satisfies the predicate
        assert any(c in LOWERCASE_LETTERS for c in password)
        assert any(c in UPPERCASE_LETTERS for c in password)
        assert any(c in DIGITS for c in password)
        assert any(c in SAFE_SYMBOLS for c in password)


def test_generate_password_only_lowercase_when_others_disabled() -> None:
    """
    Verify disabling every pool except lowercase yields a lowercase-only string

    Useful for passphrases or for systems that refuse symbols / mixed
    case. If we accidentally leaked an uppercase letter or a digit
    into the result here, the generator would be ignoring the user's
    pool selection — a quiet correctness bug

    `all(c in LOWERCASE_LETTERS for c in password)` is True only when
    EVERY character of password is in the lowercase pool
    """
    password = generate_password(
        16,
        use_lowercase = True,
        use_uppercase = False,
        use_digits = False,
        use_symbols = False,
    )
    assert all(c in LOWERCASE_LETTERS for c in password)


def test_generate_password_excludes_symbols_when_disabled() -> None:
    """
    Verify use_symbols=False truly removes all symbols from the result

    Some legacy systems reject special characters. Users need an
    escape hatch — flipping `use_symbols=False` must yield zero
    symbols, never just "fewer symbols." We check this with
    `not any(...)`, which is True only when NO character is in the
    disallowed pool
    """
    password = generate_password(
        16,
        use_symbols = False,
    )
    assert not any(c in SAFE_SYMBOLS for c in password)


# =============================================================================
# Randomness — different every time, and never predictable
# =============================================================================


def test_generate_password_uniqueness_across_calls() -> None:
    """
    Verify successive calls produce distinct passwords

    Two truly-random 16-character passwords colliding has probability
    around 1 / (86 ^ 16), which is ~1e-31. So the chance of 100 calls
    producing 100 unique values is overwhelmingly close to 1

    If this test EVER fails, the generator repeats itself. It cannot
    tell a secure random source from a predictable one, though. With
    `random.choice` all 100 passwords would be different as well. The
    next test takes care of that

    Building a set from the 100 calls and asserting `len(set) == 100`
    is the cleanest way to express "all of them were different"
    """
    passwords = {generate_password(16) for _ in range(100)}
    assert len(passwords) == 100


def test_generate_password_takes_every_decision_from_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify nothing but the `secrets` module decides what comes out

    A password made with `random` looks just as random as one made
    with `secrets`. No amount of looking at passwords would show the
    difference, so we do it the other way round. We swap the two
    functions that the generator uses for versions without any
    randomness

      choice      hands out a, b, c, ... one after the other
      randbelow   always gives the highest number allowed, and with
                  that the shuffle leaves every character in its place

    The password must then be a, b, c, ... as well. If a single
    character or a single swap were decided by something else, it
    would not be
    """
    letters = iter(string.ascii_lowercase)
    monkeypatch.setattr(secrets, "choice", lambda _pool: next(letters))
    monkeypatch.setattr(secrets, "randbelow", lambda bound: bound - 1)

    assert generate_password(16) == string.ascii_lowercase[: 16]


def test_generate_password_mixes_the_guaranteed_characters_in() -> None:
    """
    Verify the one-from-each-pool characters do not stay at the front

    The generator first picks a lowercase letter, an uppercase letter,
    a digit, and a symbol, in this order, and shuffles at the end.
    Without the shuffle every password would start with that pattern,
    and an attacker who knows it has fewer passwords to try

    We look at the first character of 200 passwords. A lowercase letter
    every single time would mean that nothing gets shuffled. Between two
    sets, `a <= b` asks whether everything in a is also in b
    """
    first_characters = {generate_password(8)[0] for _ in range(200)}
    assert not first_characters <= set(LOWERCASE_LETTERS)


# =============================================================================
# Alphabet boundaries — no garbage characters slip in
# =============================================================================


def test_symbols_survive_double_quotes_in_a_shell() -> None:
    """
    Verify the symbol pool has no character that a shell would replace

    People paste passwords into commands, and put double quotes around
    them

        mysql --password="aB3$HOME9x"

    Double quotes do not protect everything. The shell takes `$HOME9x`
    for the name of a variable, finds no such variable, and hands mysql
    the password `aB3`. The login fails although the password on the
    screen is the right one. A backtick, a backslash, and (when you
    type into a terminal) an exclamation mark are special as well

    Quotes would end the text early, and a space is easy to miss when
    you select a password with the mouse
    """
    assert not set(SAFE_SYMBOLS) & set("$`\\!\"' ")


def test_generate_password_only_uses_expected_alphabet() -> None:
    """
    Verify the generator never produces characters outside the configured pools

    A subtle bug would be the generator emitting a tab, a newline, or
    a Unicode character that breaks copy-paste. Building the allowed
    set by hand (union of all four pools) and asserting every char is
    in it catches that

    The defense-in-depth check at the end explicitly looks for
    whitespace — string.whitespace is the standard library's
    canonical set of " \\t\\n\\r\\v\\f", so we cannot mistype it
    """
    password = generate_password(32)
    allowed = set(LOWERCASE_LETTERS + UPPERCASE_LETTERS + DIGITS + SAFE_SYMBOLS)
    assert all(c in allowed for c in password)
    # Defense-in-depth: also check there are no whitespace chars
    assert not any(c in string.whitespace for c in password)


def test_generate_password_accepts_exactly_the_minimum_length() -> None:
    """
    Verify the shortest length we allow really works

    "Below 8 is refused" and "8 is refused" are one typo apart: `<`
    and `<=`. The test for the first one is further up. This one makes
    sure that the limit itself is still allowed
    """
    password = generate_password(MINIMUM_GENERATED_PASSWORD_LENGTH)
    assert len(password) == MINIMUM_GENERATED_PASSWORD_LENGTH


def test_generate_password_needs_room_for_every_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify a password shorter than the number of pools is refused

    One character from each of four pools does not fit into three
    characters. With a minimum length of 8 this cannot happen, so the
    check in the generator waits for the day when somebody lowers the
    minimum. We lower it here, only while this test runs, to see that
    the check does its job
    """
    monkeypatch.setattr(
        generator_module,
        "MINIMUM_GENERATED_PASSWORD_LENGTH",
        1,
    )
    with pytest.raises(PasswordTooShortError):
        generate_password(3)
