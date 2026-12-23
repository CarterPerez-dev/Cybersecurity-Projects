"""
©AngelaMos | 2026
test_vault.py

Tests for the vault module — file format, persistence, entry CRUD

These tests DO touch the filesystem (via pytest's `tmp_path` fixture)
because the vault's whole job is reading and writing files. Every
fixture cleans up after itself when the test ends, so the suite
leaves no debris behind

────────────────────────────────────────────────────────────────────
What is being verified, organized by section
────────────────────────────────────────────────────────────────────
1. Vault creation — `UnlockedVault.create()` writes a file at the
   given path with the right format, the right permissions, and
   refuses to clobber an existing vault

2. Round-trip — save a vault, reopen it, get back exactly what was
   stored. Verify that a wrong password, a missing file, and every
   kind of damage to the file raise the right exceptions

3. Entry dataclass — Entry is frozen (cannot be mutated after
   construction); from_dict refuses corrupted input loudly instead
   of silently filling in defaults for required fields, and turns
   optional fields into text

4. Entry operations — add / get / delete / names. Duplicate
   detection, the `force` overwrite flag, what an overwrite does to
   the two timestamps, sort order, entry-name validation that rejects
   leading/trailing whitespace

5. Master password rotation — change_master_password rotates BOTH
   the salt AND the key. After rotation the old password no longer
   works; the new password unlocks; all entries survive, even if the
   Argon2 settings change along with the password

6. Lifecycle — close() and the context-manager `with` block both
   drop the key + entries from memory when done. A closed vault
   refuses every further operation

7. Persistence — every save produces a fresh nonce, never leaves a
   stale .tmp file, uses the secure 0600 file mode from the very
   first syscall, and reaches the disk in the right order. A save
   that fails keeps the old file, and a save that has replaced the
   file does not fail

8. Overlapping sessions — two processes that have the same vault
   open cannot wipe out each other's changes

────────────────────────────────────────────────────────────────────
A short pytest primer for this file
────────────────────────────────────────────────────────────────────
`tmp_path` (built-in fixture)
    Pytest creates a fresh empty temporary directory for each test
    and passes its Path here. Auto-cleaned at test end

`monkeypatch` (built-in fixture)
    Lets you temporarily replace attributes on objects (functions,
    modules, classes) for the duration of one test. We use it to
    spy on `os.open` and to simulate `os.replace` failing. After
    the test ends, the original attributes are restored

`@pytest.mark.parametrize("name", [v1, v2, v3])`
    Runs the same test function once per value. So a single
    `test_x(name)` becomes 3 separate tests, each with a different
    name. Cleaner than writing 3 near-identical test functions

`fresh_vault` and `master_password` (from conftest.py)
    Fixtures we defined ourselves. Pytest sees them in the test
    function's parameters and wires them in automatically
"""

# Standard library: turns bytes into text and back — the vault file
# stores its binary fields this way, and some tests change them.
import base64
# Standard library: `contextlib.contextmanager` turns a generator into
# something usable in a `with` statement — we build a stand-in for the
# file lock with it.
import contextlib
# Standard library: `dataclasses.replace` lets us copy an Entry with
# one field changed — handy for building "tampered" inputs.
import dataclasses
# Standard library: parse the on-disk vault file so we can assert
# its structure looks right (versions, key names, etc.).
import json
# Standard library: `os.stat` reads filesystem metadata — we use it
# to check the vault file's permission bits.
import os
# Standard library: symbolic names for permission bits (S_IRUSR
# etc.) — makes the perm check read like English.
import stat
# Standard library: runs two pieces of code at the same time — used to
# watch one save wait for another.
import threading
# Standard library: type hints. `Callable` is something you can call,
# `Iterator` is what a generator function returns.
from collections.abc import Callable, Iterator
# Standard library: object-oriented filesystem paths — type hint
# for the `tmp_path` fixture and our own helpers.
from pathlib import Path

# Third-party: the test runner. Used for `pytest.raises` and
# `@pytest.mark.parametrize`.
import pytest

# Local: the vault module itself, next to the names imported from it
# below. Tests need the module to reach `_file_lock` and to swap out
# functions with monkeypatch.
import password_manager.vault as vault_module
# Local: file-mode and format-version constants. Tests assert
# against these so the values stay defined in exactly one place.
from password_manager.constants import (
    VAULT_FILE_MODE,
    VAULT_FORMAT_VERSION,
)
# Local: the one crypto error we expect when an unlock attempt uses
# the wrong master password, the record that holds Argon2 settings, and
# the encrypt function, which one test needs to put unusual contents
# into a vault.
from password_manager.crypto import KdfParameters, WrongPasswordError, encrypt
# Local: the full surface of the vault module — entry record,
# main class, and every error type tests need to raise or catch.
from password_manager.vault import (
    Entry,
    EntryAlreadyExistsError,
    EntryNotFoundError,
    UnlockedVault,
    VaultAlreadyExistsError,
    VaultChangedError,
    VaultClosedError,
    VaultFormatError,
    VaultNotFoundError,
)
# Local: fast KDF parameters from conftest, so Argon2 work in
# tests stays in milliseconds, a save that runs into trouble late, and
# a disk that runs out of space.
from tests.conftest import (
    TEST_KDF_PARAMETERS,
    broken_after_rename,
    nearly_full_disk,
)


# =============================================================================
# Helpers
# =============================================================================

# How long we watch a save that is supposed to be stuck waiting, and how
# long it may take to finish once we let it go. The second one is
# generous, because syncing to a busy disk can be slow
STUCK_SECONDS = 0.3
FINISH_SECONDS = 30

# The date of an old entry. Our timestamps count whole seconds, and a
# test takes far less than one, so two entries made in the same test
# carry the same date. This one cannot be mistaken for "now"
LONG_AGO = "2020-01-01T00:00:00+00:00"


def _sample_entry(password: str = "s3cret") -> Entry:
    """
    Return a fully-populated Entry that tests can drop into a vault

    Centralizing this means every test that wants "an entry" gets a
    consistent shape with username, password, url, and notes set.
    Tests that care about a specific password override it by passing
    one in
    """
    return Entry(
        username = "alice",
        password = password,
        url = "https://example.com",
        notes = "primary account",
    )


def _create_test_vault(
    path: Path,
    master_password: str,
) -> UnlockedVault:
    """
    Tiny convenience wrapper that always uses TEST_KDF_PARAMETERS

    The whole point of test fixtures is to keep noise out of test
    bodies — this exists so every test that needs to call create()
    directly can do so without restating the kdf_parameters kwarg
    every time
    """
    return UnlockedVault.create(
        path,
        master_password,
        kdf_parameters = TEST_KDF_PARAMETERS,
    )


# =============================================================================
# Vault creation
# =============================================================================


def test_create_writes_file_at_path(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify UnlockedVault.create() puts a real file at the path we gave it

    The most basic post-condition: after `create(path, ...)` returns,
    `path` exists on disk. If a future refactor accidentally returned
    an in-memory-only vault that forgot to save, this test catches
    it before the user loses data on the next process restart
    """
    _create_test_vault(vault_path, master_password)
    assert vault_path.exists()


def test_create_refuses_to_overwrite_existing_file(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify create() refuses to clobber a vault that already exists

    `pv init` is a destructive-feeling operation: if it silently
    overwrote an existing vault, a user who mistyped a command could
    lose every credential they had stored. Refusing with
    VaultAlreadyExistsError forces the user to make a conscious
    choice (delete the old file first if they really mean to start
    over)
    """
    _create_test_vault(vault_path, master_password)
    with pytest.raises(VaultAlreadyExistsError):
        _create_test_vault(vault_path, master_password)


def test_create_sets_file_mode_to_0600(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify the vault file is created with restrictive POSIX permissions

    0600 means "the owner can read/write, nobody else can read OR
    write." The contents are encrypted, but whoever can read the file
    can also copy it, and then guess master passwords at home for as
    long as they like. Pin permissions tight at creation time

    `stat.S_IMODE` masks off file-type bits, leaving just the
    permission bits we care about. On Windows POSIX modes do not
    apply at all, so we skip the assertion there
    """
    _create_test_vault(vault_path, master_password)
    mode = stat.S_IMODE(os.stat(vault_path).st_mode)
    # On Windows, POSIX modes do not apply. Skip that platform's check
    if os.name != "nt":
        assert mode == VAULT_FILE_MODE


@pytest.mark.skipif(os.name == "nt", reason = "Windows ignores Unix file modes")
def test_create_keeps_the_vault_folder_private(
    tmp_path: Path,
    master_password: str,
) -> None:
    """
    Verify only the owner can look into the folder create() makes

    The mode of a file protects its contents. It does not hide the
    file. Its size and the time of the last change are visible to
    everybody who may list the folder, so the folder needs a mode of
    its own

    The umask is a setting of the process that takes permissions away
    from new files and folders. With 022, a very common value, a folder
    normally ends up readable for everybody. We set it here, so the
    test does not depend on how your computer is configured

    `& 0o077` keeps only the permission bits of the group and of all
    other users. None of them may be set
    """
    path = tmp_path / "home" / ".password-vault" / "vault.json"
    previous_umask = os.umask(0o022)
    try:
        _create_test_vault(path, master_password)
    finally:
        os.umask(previous_umask)

    mode = stat.S_IMODE(path.parent.stat().st_mode)
    assert mode & 0o077 == 0


def test_create_writes_valid_envelope_json(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify the file create() writes is a valid JSON envelope with the expected fields

    We do not crack open the encrypted payload here — that is
    `unlock`'s job. We just confirm the OUTER envelope has the right
    shape: version field, kdf section naming argon2id, cipher
    section naming aes-256-gcm. If this drifts we lose forward
    compatibility with existing vaults
    """
    _create_test_vault(vault_path, master_password)
    envelope = json.loads(vault_path.read_text(encoding = "utf-8"))
    assert envelope["version"] == VAULT_FORMAT_VERSION
    assert envelope["kdf"]["name"] == "argon2id"
    assert envelope["cipher"]["name"] == "aes-256-gcm"


def test_create_makes_parent_directory_if_missing(
    tmp_path: Path,
    master_password: str,
) -> None:
    """
    Verify create() auto-creates intermediate directories on the way to the vault path

    Users specify vault paths like `~/.config/pv/vault.json` where
    `~/.config/pv` may not exist yet. We make the parent tree on
    their behalf (with `parents=True, exist_ok=True`) so they do not
    have to mkdir first. This test pins down that convenience
    """
    nested = tmp_path / "deep" / "nested" / "dir" / "vault.json"
    _create_test_vault(nested, master_password)
    assert nested.exists()


def test_create_rejects_empty_master_password(
    vault_path: Path,
) -> None:
    """
    Verify create() refuses an empty master password

    Empty master password = no real lock on the vault. derive_key
    refuses internally (see test_crypto.py for the underlying
    check), and create() lets that ValueError bubble up unchanged.
    We confirm here that the rejection makes it all the way out
    """
    with pytest.raises(ValueError):
        _create_test_vault(vault_path, "")


# =============================================================================
# Round-trip — create, save, unlock, read
# =============================================================================


def test_unlock_reads_back_what_was_saved(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify the canonical save → unlock round-trip preserves entry data

    This is THE end-to-end happy-path test: add an entry, save,
    reopen with the same password, every field of the entry
    survives. If this test ever fails the password manager is
    fundamentally broken
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert "github" in reopened.entries
    assert reopened.entries["github"].username == "alice"
    assert reopened.entries["github"].password == "s3cret"


def test_unlock_with_wrong_password_raises(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify unlock() raises WrongPasswordError when the master password is wrong

    The primary security guarantee of the whole project. We create a
    vault with one password, attempt to unlock with a different
    password, and expect a clean WrongPasswordError. NOT a garbled
    plaintext, NOT a silent empty vault, NOT a crypto-library
    InvalidTag exception leaking out — a clean named error
    """
    with pytest.raises(WrongPasswordError):
        UnlockedVault.unlock(fresh_vault.path, "not the right password")


def test_unlock_missing_file_raises(tmp_path: Path) -> None:
    """
    Verify unlock() on a nonexistent file raises VaultNotFoundError

    Distinct from "wrong password" so the CLI can show a different
    message ("no vault at this path" vs "wrong password"). This is
    the only file-related error that does NOT need to be ambiguous
    with the wrong-password case — confirming "this file does not
    exist" is safe information to give attackers
    """
    with pytest.raises(VaultNotFoundError):
        UnlockedVault.unlock(tmp_path / "nope.json", "any-password")


@pytest.mark.parametrize(
    "contents",
    [
        b"this is not json",
        b"\xff\xfe\x00",
        b"[" * 1_000_000,
        b'{"version": ' + b"1" * 5000 + b"}",
    ],
    ids = ["plain-text",
           "not-utf-8",
           "nested-too-deeply",
           "number-too-long"],
)
def test_unlock_invalid_json_raises(
    vault_path: Path,
    contents: bytes,
) -> None:
    """
    Verify unlock() raises VaultFormatError when the file is not valid JSON

    Someone hand-edited the vault, or a disk error corrupted it. We
    cannot proceed but we also should not show a Python traceback —
    catch the error internally and re-raise as our own typed error

    "The error" is really a family of errors. Python's JSON parser
    complains about broken syntax in one way, about bytes that are not
    text in another, and it gives up in yet other ways when brackets
    are nested too deeply or a number has thousands of digits
    """
    vault_path.write_bytes(contents)
    with pytest.raises(VaultFormatError):
        UnlockedVault.unlock(vault_path, "any-password")


def test_unlock_unsupported_version_raises(
    vault_path: Path,
) -> None:
    """
    Verify unlock() refuses a vault with an unknown format version

    Future-proofing. If a future build of pv writes vaults with
    `version: 2`, today's build needs to refuse cleanly (rather than
    try to parse a v2 file with v1 rules and fail mysteriously).
    `VaultFormatError` is the contract — the CLI can render it as
    "this vault was created by a newer version of pv"
    """
    vault_path.write_text(json.dumps({"version": 99, "kdf": {}, "cipher": {}}))
    with pytest.raises(VaultFormatError):
        UnlockedVault.unlock(vault_path, "any-password")


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("kdf", "name", "pbkdf2"),
        ("kdf", "salt", "AAAAAA=="),  # 4 bytes, Argon2 wants at least 8
        ("kdf", "salt", "not base64!"),
        ("kdf", "time_cost", 0),
        ("kdf", "time_cost", 2**32),
        ("kdf", "time_cost", float("inf")),
        ("kdf", "time_cost", "many"),
        ("kdf", "memory_cost", 2**31),  # two terabytes
        ("kdf", "parallelism", 2),  # the vault has memory for one lane
        ("cipher", "name", "aes-256-cbc"),
        ("cipher", "nonce", "AAAAAAAA"),  # 6 bytes instead of 12
        ("cipher", "nonce", "AAAAAAAAAAAAAAAAAAAAAA=="),  # 16 bytes
        ("cipher", "ciphertext", 5),
    ],
)
def test_unlock_rejects_a_damaged_field(
    fresh_vault: UnlockedVault,
    master_password: str,
    section: str,
    field: str,
    value: object,
) -> None:
    """
    Verify one bad value anywhere in the envelope is a VaultFormatError

    We take a vault that works and break exactly one field. The password
    is the right one, so the broken field is the only reason left to
    refuse

    Without a check of our own, most of these would crash deep inside
    argon2-cffi or the cryptography library, with an error that our
    callers know nothing about. The two wrong algorithm names are worse.
    Nothing would crash, and we would open a file that claims to be
    encrypted with something else
    """
    envelope = json.loads(fresh_vault.path.read_text())
    envelope[section][field] = value
    fresh_vault.path.write_text(json.dumps(envelope))

    with pytest.raises(VaultFormatError):
        UnlockedVault.unlock(fresh_vault.path, master_password)


@pytest.mark.parametrize(
    "missing",
    [
        "version",
        "kdf",
        "kdf.name",
        "kdf.salt",
        "kdf.time_cost",
        "kdf.memory_cost",
        "kdf.parallelism",
        "cipher",
        "cipher.name",
        "cipher.nonce",
        "cipher.ciphertext",
    ],
)
def test_unlock_rejects_a_missing_field(
    fresh_vault: UnlockedVault,
    master_password: str,
    missing: str,
) -> None:
    """
    Verify an envelope without one of its fields is a VaultFormatError

    `"kdf.salt".split(".")` gives ["kdf", "salt"]. The star in
    `*section, field` puts the last piece into `field` and whatever
    comes before it into the list `section`, which may be empty
    """
    envelope = json.loads(fresh_vault.path.read_text())
    *section, field = missing.split(".")
    holder = envelope[section[0]] if section else envelope
    del holder[field]
    fresh_vault.path.write_text(json.dumps(envelope))

    with pytest.raises(VaultFormatError):
        UnlockedVault.unlock(fresh_vault.path, master_password)


def test_unlock_refuses_a_modified_ciphertext(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify a vault does not open after somebody changed its contents

    The same property as in test_crypto.py, but for a real file. We flip
    one bit of the encrypted entries and leave the rest alone. The
    master password is correct, and unlock() has to refuse anyway. It
    says WrongPasswordError, because AES-GCM only reports THAT the two do
    not fit together, not which of them is to blame
    """
    envelope = json.loads(fresh_vault.path.read_text())
    ciphertext = bytearray(base64.b64decode(envelope["cipher"]["ciphertext"]))
    ciphertext[0] ^= 0x01
    envelope["cipher"]["ciphertext"] = base64.b64encode(ciphertext).decode()
    fresh_vault.path.write_text(json.dumps(envelope))

    with pytest.raises(WrongPasswordError):
        UnlockedVault.unlock(fresh_vault.path, master_password)


@pytest.mark.parametrize(
    "contents",
    [
        [],  # not a dictionary at all
        None,
        {"github": []},  # a dictionary, but not of entries
        {"github": None},
    ],
    ids = ["list", "null", "entry-is-a-list", "entry-is-null"],
)
def test_unlock_rejects_decrypted_contents_of_the_wrong_shape(
    fresh_vault: UnlockedVault,
    master_password: str,
    contents: object,
) -> None:
    """
    Verify valid JSON is not enough, it has to be a dictionary of entries

    No accident can cause this one. AES-GCM would notice a damaged file
    before we get to see the contents. It takes a program that knows the
    master password and writes something we do not expect, such as a
    vault tool in another language with a bug in it

    We play that program here and encrypt the odd contents with the key
    of the vault
    """
    nonce, ciphertext = encrypt(json.dumps(contents).encode(), fresh_vault.key)
    envelope = json.loads(fresh_vault.path.read_text())
    envelope["cipher"]["nonce"] = base64.b64encode(nonce).decode()
    envelope["cipher"]["ciphertext"] = base64.b64encode(ciphertext).decode()
    fresh_vault.path.write_text(json.dumps(envelope))

    with pytest.raises(VaultFormatError):
        UnlockedVault.unlock(fresh_vault.path, master_password)


# =============================================================================
# Entry — frozen + strict from_dict
# =============================================================================


def test_entry_is_immutable() -> None:
    """
    Verify Entry instances reject attribute assignment after construction

    Frozen dataclass instances raise FrozenInstanceError on any
    attempted attribute write. The whole point is to force every
    "edit" through `UnlockedVault.add_entry`, which is the ONLY
    method that knows how to update the `updated_at` timestamp
    correctly. Making the wrong move impossible at the type level
    beats writing a comment saying "do not do that"

    `# type: ignore[misc]` tells mypy "yes I know this is illegal,
    that is the point of the test"
    """
    entry = Entry(username = "alice", password = "x")
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.password = "y"  # type: ignore[misc]


def test_entry_from_dict_missing_password_raises() -> None:
    """
    Verify Entry.from_dict refuses a dict without a `password` field

    The required fields are username and password. If a vault on
    disk has been corrupted or hand-edited so an entry is missing
    its password, the right answer is to refuse the whole load loud
    enough that the user notices — NOT to invent an empty password
    and pretend everything is fine
    """
    with pytest.raises(VaultFormatError):
        Entry.from_dict({"username": "alice"})


def test_entry_from_dict_missing_username_raises() -> None:
    """
    Verify Entry.from_dict refuses a dict without a `username` field

    Mirror of the missing-password test. Required fields cannot be
    invented from defaults; the load must fail loudly
    """
    with pytest.raises(VaultFormatError):
        Entry.from_dict({"password": "x"})


def test_entry_from_dict_non_string_password_raises() -> None:
    """
    Verify Entry.from_dict refuses a non-string password

    JSON allows numbers, booleans, nulls, and nested objects in any
    field. If somebody hand-edited the decrypted vault to put 12345
    (an int) in the password field, we must refuse rather than try
    to use the int as a password. VaultFormatError is the contract
    """
    with pytest.raises(VaultFormatError):
        Entry.from_dict({"username": "alice", "password": 12345})


def test_entry_from_dict_uses_empty_string_for_missing_timestamps() -> None:
    """
    Verify Entry.from_dict defaults missing timestamps to "" rather than _now_iso()

    The two non-required fields, `created_at` and `updated_at`,
    default to empty strings when absent. Inventing a current
    timestamp on read would make an OLD entry look freshly created,
    which is actively misleading — better to admit "we do not know
    when this was created" with an empty string
    """
    entry = Entry.from_dict({"username": "alice", "password": "x"})
    assert entry.created_at == ""
    assert entry.updated_at == ""


@pytest.mark.parametrize("field", ["url", "notes", "created_at", "updated_at"])
@pytest.mark.parametrize(
    ("value", "text"),
    [
        (1765432100, "1765432100"),
        (None, ""),  # null in the file
    ],
    ids = ["number", "null"],
)
def test_entry_from_dict_turns_optional_fields_into_text(
    field: str,
    value: object,
    text: str,
) -> None:
    """
    Verify Entry.from_dict makes a string of an optional field that is not one

    Everything that works with an Entry relies on its fields being
    strings. If the password is something else we refuse the vault, but
    a timestamp or a note is no reason to lock anybody out. We keep the
    value and turn it into text

    null is how JSON says "nothing here". Python reads it as None, and
    showing the user the word "None" would be silly, so it counts as a
    missing field

    With two `parametrize` decorators pytest runs every combination,
    which makes 8 tests here
    """
    entry = Entry.from_dict({"username": "alice", "password": "x", field: value})
    assert getattr(entry, field) == text


# =============================================================================
# Entry operations
# =============================================================================


def test_add_entry_appears_in_names(fresh_vault: UnlockedVault) -> None:
    """
    Verify an added entry shows up in names()

    The minimum contract for `add_entry`: after calling it, the
    entry name appears in the names() list. If this ever fails, the
    add path is silently dropping data
    """
    fresh_vault.add_entry("github", _sample_entry())
    assert "github" in fresh_vault.names()


def test_names_returns_sorted(fresh_vault: UnlockedVault) -> None:
    """
    Verify names() returns entries in alphabetical order, not insertion order

    Users grep / scan a list of names; alphabetical is what they
    expect. We add entries in scrambled order (zebra, apple, mango)
    and confirm names() yields them in alphabetical order. If we
    accidentally returned insertion order, this test would catch it
    """
    fresh_vault.add_entry("zebra", _sample_entry())
    fresh_vault.add_entry("apple", _sample_entry())
    fresh_vault.add_entry("mango", _sample_entry())
    assert fresh_vault.names() == ["apple", "mango", "zebra"]


def test_add_entry_refuses_duplicate(fresh_vault: UnlockedVault) -> None:
    """
    Verify add_entry refuses a duplicate name when force is False

    Default behavior: do not let the user accidentally overwrite an
    existing entry. They must pass `force=True` explicitly to
    overwrite. EntryAlreadyExistsError is the cleanly-typed signal
    so the CLI can prompt the user with "did you mean to overwrite?"
    """
    fresh_vault.add_entry("github", _sample_entry())
    with pytest.raises(EntryAlreadyExistsError):
        fresh_vault.add_entry("github", _sample_entry())


def test_add_entry_with_force_overwrites(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify add_entry with force=True replaces an existing entry

    The intentional-overwrite path. After a force-replace, the
    entry's data should reflect the NEW values, not the old. We
    confirm the password specifically because that is the field
    users rotate most often
    """
    fresh_vault.add_entry("github", _sample_entry(password = "old"))
    fresh_vault.add_entry(
        "github",
        _sample_entry(password = "new"),
        force = True,
    )
    assert fresh_vault.get_entry("github").password == "new"


def test_overwrite_preserves_created_at(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify a force-overwrite preserves the original created_at timestamp

    When a user rotates a password, the entry's CREATION date should
    not change — only the LAST-UPDATED date. Otherwise the user
    cannot answer "how old is this credential" after a rotation.
    This invariant is a small detail but it is the kind of polish
    that distinguishes a real tool from a homework assignment
    """
    fresh_vault.add_entry(
        "github",
        dataclasses.replace(_sample_entry(),
                            created_at = LONG_AGO),
    )

    fresh_vault.add_entry(
        "github",
        _sample_entry(password = "rotated"),
        force = True,
    )

    assert fresh_vault.get_entry("github").created_at == LONG_AGO


def test_overwrite_bumps_updated_at(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify a force-overwrite records that the entry has just changed

    An Entry is immutable, so the natural way to edit one is to copy it
    with `dataclasses.replace` and change a single field. The copy
    brings the old updated_at along, and add_entry has to replace it

    Timestamps in this format sort like the times they stand for, so
    `>` between two of them means "later than"
    """
    old = dataclasses.replace(_sample_entry(), updated_at = LONG_AGO)
    fresh_vault.add_entry("github", old)

    fresh_vault.add_entry(
        "github",
        dataclasses.replace(old,
                            password = "rotated"),
        force = True,
    )

    assert fresh_vault.get_entry("github").updated_at > LONG_AGO


def test_get_entry_missing_raises(fresh_vault: UnlockedVault) -> None:
    """
    Verify get_entry on a name that does not exist raises EntryNotFoundError

    Returning None on miss would be a quieter API — but quiet
    failures make for hard-to-debug bugs. EntryNotFoundError is
    impossible to ignore: either the caller catches it and handles
    the miss, or it propagates and the CLI shows a clean error
    """
    with pytest.raises(EntryNotFoundError):
        fresh_vault.get_entry("does-not-exist")


def test_delete_entry_removes_it(fresh_vault: UnlockedVault) -> None:
    """
    Verify delete_entry actually removes the entry from names()

    Round-trip: add, delete, confirm it is gone. If delete were
    accidentally a no-op, this test catches it before the user finds
    out the hard way
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.delete_entry("github")
    assert "github" not in fresh_vault.names()


def test_delete_entry_missing_raises(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify delete_entry on a name that does not exist raises EntryNotFoundError

    Mirror of the get_entry missing test. We do not silently succeed
    on a delete that had nothing to delete — that is the kind of
    forgiving behavior that masks real bugs in calling code
    """
    with pytest.raises(EntryNotFoundError):
        fresh_vault.delete_entry("does-not-exist")


@pytest.mark.parametrize(
    "bad_name",
    ["",
     "  ",
     "\t",
     "\n",
     " github",
     "github ",
     " github "],
)
def test_add_entry_rejects_invalid_names(
    fresh_vault: UnlockedVault,
    bad_name: str,
) -> None:
    """
    Verify add_entry rejects empty, whitespace-only, or whitespace-surrounded names

    `@pytest.mark.parametrize` runs this test ONCE PER VALUE in the
    list — so pytest reports 7 separate test results, one per bad
    name. Cleaner than seven near-identical test functions

    The trailing-whitespace case is the subtle one: without this
    check, "github" and "github " would silently become two
    different keys, which looks identical on screen and wastes
    hours of debugging time
    """
    with pytest.raises(ValueError):
        fresh_vault.add_entry(bad_name, _sample_entry())


# =============================================================================
# Master password rotation
# =============================================================================


def test_change_master_password_rotates_key_and_salt(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify change_master_password generates a fresh salt AND a fresh key

    Rotation is not just "encrypt with a new password" — it is
    "generate a NEW salt, derive a NEW key from (new password +
    new salt), re-encrypt." Reusing the old salt would let an
    attacker who got both versions of the file run their guesses
    twice as cheaply. Fresh salt → independent key → independent
    cracking work for each
    """
    fresh_vault.add_entry("github", _sample_entry())
    original_salt = fresh_vault.salt
    original_key = fresh_vault.key

    fresh_vault.change_master_password(
        "an entirely new master pass",
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
    fresh_vault.save()

    assert fresh_vault.salt != original_salt
    assert fresh_vault.key != original_key


def test_change_master_password_old_password_no_longer_unlocks(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify the previous master password stops working after rotation

    The whole point of rotation is "if the old password leaked,
    rotating to a new one kills the leak." We confirm the old
    password is dead by attempting an unlock with it and expecting
    WrongPasswordError
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.change_master_password(
        "the new one",
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
    fresh_vault.save()

    with pytest.raises(WrongPasswordError):
        UnlockedVault.unlock(fresh_vault.path, master_password)


def test_change_master_password_new_password_unlocks_with_entries_intact(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify the new master password unlocks the vault AND all entries are preserved

    The other half of the rotation contract: the user keeps their
    data. Reopen with the new password, every entry that was there
    before is still there with the same password field
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.change_master_password(
        "the new one",
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
    fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, "the new one")
    assert reopened.entries["github"].password == "s3cret"


def test_change_master_password_can_change_the_argon2_settings(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify a vault opens after a rotation to different Argon2 settings

    A rotation is the moment to move an old vault to stronger settings.
    The key and the settings belong together: the file has to say how
    the key was made, or nobody can make it again. If the two ever
    disagreed, neither the old password nor the new one would open the
    vault

    All three values are different from those the vault was created
    with, so none of them can be forgotten without this test noticing
    """
    stronger = KdfParameters(time_cost = 2, memory_cost = 16, parallelism = 2)
    fresh_vault.add_entry("github", _sample_entry())

    fresh_vault.change_master_password("the new one", kdf_parameters = stronger)
    fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, "the new one")
    assert reopened.kdf_parameters == stronger
    assert reopened.names() == ["github"]


def test_change_master_password_rejects_empty(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify change_master_password refuses an empty new password

    The same "empty password = no real lock" rule that applies to
    creation also applies to rotation. We refuse before generating
    a salt — both because there is no reason to generate one we
    will throw away, and because raising sooner gives a cleaner
    error
    """
    with pytest.raises(ValueError):
        fresh_vault.change_master_password("")


# =============================================================================
# Lifecycle — context manager + close()
# =============================================================================


def test_close_zeroes_key_and_drops_entries(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify close() wipes the in-memory secrets

    After `close()`, the AES key field becomes 32 zero bytes and
    the entries dict becomes empty. This is best-effort — Python's
    bytes are immutable so the ORIGINAL key bytes may still live in
    memory until GC runs — but the discipline of "explicitly drop
    secrets when done" matters. A test that pins the post-close
    state guards against accidental refactoring that skips the wipe
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.close()
    assert fresh_vault.entries == {}
    assert fresh_vault.key == bytes(32)


def test_unlocked_vault_works_as_context_manager(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify `with UnlockedVault.create(...) as vault:` triggers close() on exit

    The recommended call site pattern is the with-block, because it
    guarantees secrets get dropped even if the caller forgets to
    call close(). We confirm here that exiting the `with` block
    actually triggers the close behavior (empty entries, zeroed key)
    """
    with _create_test_vault(vault_path, master_password) as vault:
        vault.add_entry("github", _sample_entry())
        assert vault.entries["github"].username == "alice"
    # On block exit, sensitive material is dropped
    assert vault.entries == {}
    assert vault.key == bytes(32)


def test_context_manager_cleans_up_on_exception(
    vault_path: Path,
    master_password: str,
) -> None:
    """
    Verify the context manager wipes secrets even when the body raises

    The HAPPY path is easy — close() runs at normal end-of-block.
    The interesting case is the EXCEPTION path: if user code inside
    the `with` block raises, does Python still invoke __exit__? Yes
    it does, and we confirm here that __exit__ drops secrets all
    the same. Without this guarantee, an unexpected error in user
    code could leave plaintext credentials sitting in memory
    """
    with (
            pytest.raises(RuntimeError),
            _create_test_vault(vault_path,
                               master_password) as vault,
    ):
        vault.add_entry("github", _sample_entry())
        raise RuntimeError("boom")
    assert vault.entries == {}
    assert vault.key == bytes(32)


@pytest.mark.parametrize(
    "operation",
    [
        lambda vault: vault.names(),
        lambda vault: vault.get_entry("github"),
        lambda vault: vault.require_addable("email"),
        lambda vault: vault.add_entry("email", _sample_entry()),
        lambda vault: vault.delete_entry("github"),
        lambda vault: vault.change_master_password("the new one"),
        lambda vault: vault.save(),
    ],
    ids = [
        "names",
        "get_entry",
        "require_addable",
        "add_entry",
        "delete_entry",
        "change_master_password",
        "save",
    ],
)
def test_closed_vault_refuses_every_operation(
    fresh_vault: UnlockedVault,
    operation: Callable[[UnlockedVault],
                        object],
) -> None:
    """
    Verify every method raises VaultClosedError once the vault is closed

    One indent level is all it takes to put `vault.save()` AFTER the
    `with` block instead of inside it. By then the entries are gone
    and the key is 32 zero bytes, which AES accepts like any other
    key. A save that went through would replace the real vault with an
    empty one that the master password cannot open

    Reading has to fail as well. `names()` returning an empty list
    would tell the caller that the vault is empty, which is a wrong
    answer and not a missing one

    A `lambda` is a small function without a name. We put one per
    method into the parameter list, and the test calls whichever one it
    is given. The file on disk must not change in any of the cases
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.save()
    before = fresh_vault.path.read_bytes()
    fresh_vault.close()

    with pytest.raises(VaultClosedError):
        operation(fresh_vault)

    assert fresh_vault.path.read_bytes() == before


# =============================================================================
# Atomicity / persistence
# =============================================================================


def test_save_uses_fresh_nonce_each_time(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify two consecutive saves produce different ciphertext (because the nonce is fresh)

    The save path internally regenerates a nonce on every call.
    Save once → record the nonce + ciphertext. Save again with NO
    entry change → record again. Both fields must differ. If they
    did not, we would either be reusing a nonce (security bug) or
    using a counter (different security bug)
    """
    fresh_vault.save()
    cipher_a = json.loads(fresh_vault.path.read_text())["cipher"]
    fresh_vault.save()
    cipher_b = json.loads(fresh_vault.path.read_text())["cipher"]

    assert cipher_a["nonce"] != cipher_b["nonce"]
    assert cipher_a["ciphertext"] != cipher_b["ciphertext"]


def test_save_does_not_leave_temp_file(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify the .tmp file used during save is gone after save() returns

    The save flow writes vault.json.tmp first, then renames it onto
    vault.json. After the rename, the .tmp name no longer exists —
    the same inode is now reachable under the final name. We
    confirm by stat-ing the .tmp path after a successful save and
    expecting "does not exist." If anyone refactored save() to copy
    instead of rename, the leftover .tmp would fail this test
    """
    fresh_vault.save()
    tmp = fresh_vault.path.with_suffix(fresh_vault.path.suffix + ".tmp")
    assert not tmp.exists()


def test_save_creates_temp_file_with_secure_mode_only(
    fresh_vault: UnlockedVault,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify the .tmp file is created with mode 0600 from the very first syscall

    Plain `Path.write_bytes` would create the file with the
    process's default umask (often 0644 = world-readable). Even if
    we chmod 0600 afterward, there is a microsecond window where
    the .tmp is world-readable, and on a shared system that is
    enough for an attacker to grab a copy

    The fix in vault.py is to use raw `os.open(..., O_CREAT, 0o600)`
    so the file's mode is correct from the first syscall. To VERIFY
    that behavior in a test we use `monkeypatch.setattr` to swap in
    a spy version of `os.open` that records the mode argument used
    for any .tmp file. After save() runs, we assert every recorded
    mode is exactly VAULT_FILE_MODE (0o600)

    `monkeypatch` is a built-in pytest fixture that undoes its
    patches automatically when the test ends — no manual cleanup
    """
    if os.name == "nt":
        pytest.skip("POSIX-only check — Windows ignores Unix file modes")

    captured_modes: list[int] = []
    real_open = os.open

    def spy_open(  # type: ignore[no-untyped-def]
        path,
        flags,
        mode = 0o777,
        *,
        dir_fd = None,
    ):
        # Record the mode used for .tmp files, then defer to the real
        # os.open so the actual write still happens normally
        if str(path).endswith(".tmp"):
            captured_modes.append(mode)
        return real_open(path, flags, mode, dir_fd = dir_fd)

    monkeypatch.setattr(os, "open", spy_open)
    fresh_vault.save()

    assert captured_modes, "no .tmp file was opened during save()"
    assert all(m == VAULT_FILE_MODE for m in captured_modes)


@pytest.mark.skipif(os.name == "nt", reason = "Windows cannot sync a folder")
def test_save_syncs_to_disk_before_and_after_the_rename(
    fresh_vault: UnlockedVault,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify save() flushes the file, renames it, and flushes the folder

    A write first lands in the memory of the operating system, and
    `os.fsync` is the call that forces it onto the disk. The order is
    everything. If the rename got to the disk before the data, a power
    loss in between would leave a vault with nothing in it. And if the
    folder is never flushed, the rename itself can be lost

    We cannot pull the plug in a test. So we watch the calls instead:
    both functions still do their work, and also write down that they
    were called. `os.fstat` tells us whether a sync was for a file or
    for a folder
    """
    events: list[str] = []
    real_fsync = os.fsync
    real_replace = os.replace

    def spy_fsync(fd: int) -> None:
        is_folder = stat.S_ISDIR(os.fstat(fd).st_mode)
        events.append("sync folder" if is_folder else "sync file")
        real_fsync(fd)

    def spy_replace(source: Path, target: Path) -> None:
        events.append("rename")
        real_replace(source, target)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "replace", spy_replace)
    fresh_vault.save()

    assert events == ["sync file", "rename", "sync folder"]


def test_save_cleans_up_temp_file_on_replace_failure(
    fresh_vault: UnlockedVault,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify save() removes the .tmp file when os.replace fails partway through

    Simulated failure mode: we monkey-patch `os.replace` to raise
    OSError. The save flow is "write .tmp, replace .tmp onto
    vault.json." If the replace step blows up, the .tmp is still
    sitting there — left behind it would clutter the directory and
    confuse the NEXT save (which would then try to write to a
    .tmp that already exists). The cleanup in save()'s except
    branch is what we are verifying here

    We save once cleanly first so vault.json itself exists, then
    install the broken replace, then save() again and confirm
    the .tmp does not survive the failed save
    """
    def explode(*_args: object, **_kwargs: object) -> None:
        raise OSError("simulated replace failure")

    # Save once cleanly so the vault file exists
    fresh_vault.save()

    monkeypatch.setattr(os, "replace", explode)
    with pytest.raises(OSError, match = "simulated replace failure"):
        fresh_vault.save()

    tmp = fresh_vault.path.with_suffix(fresh_vault.path.suffix + ".tmp")
    assert not tmp.exists()


def test_save_on_a_nearly_full_disk_keeps_the_old_vault(
    fresh_vault: UnlockedVault,
) -> None:
    """
    Verify a save that runs out of space raises and leaves the old file alone

    A completely full disk is easy to notice, because the very first
    write fails. A NEARLY full disk is the dangerous one. The operating
    system stores the part that fits and reports how many bytes that
    was, without any error. Code that ignores the number goes on to
    rename half a vault over the good one, and every credential is lost

    `nearly_full_disk` (from conftest.py) leaves room for half of the
    file. We expect an OSError, the old vault byte for byte, and no
    leftover .tmp file
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.save()
    before = fresh_vault.path.read_bytes()

    fresh_vault.add_entry("email", _sample_entry())
    with (
            nearly_full_disk(len(before) // 2),
            pytest.raises(OSError),
    ):
        fresh_vault.save()

    assert fresh_vault.path.read_bytes() == before
    tmp = fresh_vault.path.with_suffix(fresh_vault.path.suffix + ".tmp")
    assert not tmp.exists()


@pytest.mark.skipif(os.name == "nt", reason = "Windows has no fcntl lock")
@pytest.mark.parametrize(
    ("module", "function"),
    [
        # In the order in which save() calls them after the rename
        (os, "open"),
        (os, "fsync"),
        (vault_module._fcntl, "flock"),
    ],
    ids = ["open-the-folder", "sync-the-folder", "release-the-lock"],
)
def test_save_cannot_fail_once_the_new_vault_is_in_place(
    fresh_vault: UnlockedVault,
    master_password: str,
    module: object,
    function: str,
) -> None:
    """
    Verify save() keeps quiet about trouble that comes after the rename

    An OSError from save() has a meaning: the OLD vault is still there.
    Callers rely on it, and `pv change-password` tells the user to keep
    the old master password. After the rename that is no longer true

    Trouble is quite possible at that point. Some file systems cannot
    sync a folder, and a folder we may write to does not always let us
    open it. The new vault is in place either way, so there is nothing
    to report
    """
    fresh_vault.add_entry("github", _sample_entry())

    with broken_after_rename(module, function):
        fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert reopened.names() == ["github"]


# =============================================================================
# Overlapping sessions — two processes, one vault
# =============================================================================
# An unlocked vault is a COPY of the file, taken at unlock time. While
# one process waits at a prompt, another one can unlock the same file
# and save it. Two UnlockedVault objects in one test stand in for the
# two processes, because nothing is shared between them but the file


def test_save_refuses_to_overwrite_a_newer_vault(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify save() is refused when another session saved after our unlock

    The first session unlocks the vault and waits. The second one
    unlocks it too, adds an entry, and saves. The first session still
    holds the OLD entries, so its save would write a vault without the
    new one. Both users would see a success message, and one of the
    two entries would be gone

    VaultChangedError tells the caller that its copy is out of date
    """
    first = UnlockedVault.unlock(fresh_vault.path, master_password)
    second = UnlockedVault.unlock(fresh_vault.path, master_password)

    second.add_entry("email", _sample_entry())
    second.save()

    first.add_entry("bank", _sample_entry())
    with pytest.raises(VaultChangedError):
        first.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert reopened.names() == ["email"]


def test_stale_session_cannot_bring_back_the_old_master_password(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify a session opened before a rotation cannot undo that rotation

    A session keeps the key it derived at unlock time. If it could
    still save after another process changed the master password, it
    would encrypt the whole vault under the OLD key again. A user who
    rotated a leaked password would believe the leak is closed while
    the leaked password still opens the vault
    """
    stale = UnlockedVault.unlock(fresh_vault.path, master_password)

    rotated = UnlockedVault.unlock(fresh_vault.path, master_password)
    rotated.change_master_password(
        "a brand new one",
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
    rotated.save()

    with pytest.raises(VaultChangedError):
        stale.save()

    with pytest.raises(WrongPasswordError):
        UnlockedVault.unlock(fresh_vault.path, master_password)
    UnlockedVault.unlock(fresh_vault.path, "a brand new one")


def test_one_session_can_save_many_times(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify a session recognizes the file that it wrote itself

    save() refuses when the file is not the one we read. After our own
    save the file is a different one too, and that is fine. A session
    has to remember what it wrote, or its second save would be refused
    """
    for name in ("a", "b", "c"):
        fresh_vault.add_entry(name, _sample_entry())
        fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert reopened.names() == ["a", "b", "c"]


def test_save_restores_a_vault_that_was_deleted_meanwhile(
    fresh_vault: UnlockedVault,
    master_password: str,
) -> None:
    """
    Verify save() writes the file again when it has disappeared

    With no file at the path there is nothing to overwrite, so nobody
    else's work is at risk. The entries in memory may be the last copy
    there is, and refusing to write them would lose them all
    """
    fresh_vault.add_entry("github", _sample_entry())
    fresh_vault.path.unlink()

    fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert reopened.names() == ["github"]


def test_save_checks_the_file_after_it_gets_the_lock(
    fresh_vault: UnlockedVault,
    master_password: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify save() looks at the file while it holds the lock, not before

    "Check, then write" is only safe when nothing can happen between
    the two. A save that checked first and waited for the lock second
    would overwrite whatever the process ahead of it had just written

    We swap `_file_lock` for a version that lets another session save
    first and only then hands over the real lock. That is what waiting
    in line behind another `pv` looks like from the inside
    """
    other = UnlockedVault.unlock(fresh_vault.path, master_password)
    other.add_entry("email", _sample_entry())
    real_lock = vault_module._file_lock

    @contextlib.contextmanager
    def lock_after_the_other_session(target_path: Path) -> Iterator[None]:
        monkeypatch.setattr(vault_module, "_file_lock", real_lock)
        other.save()
        with real_lock(target_path):
            yield

    monkeypatch.setattr(
        vault_module,
        "_file_lock",
        lock_after_the_other_session,
    )
    with pytest.raises(VaultChangedError):
        fresh_vault.save()

    reopened = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert reopened.names() == ["email"]


def test_create_never_replaces_a_vault_created_meanwhile(
    vault_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify create() refuses when the path is taken while it is working

    create() looks for an existing file first and then spends a moment
    on Argon2. Another process can create a vault at the same path in
    that moment. The early look has already passed, so the decision has
    to be made again when the file is written

    We swap in a derive_key that lets "the other process" finish its
    own create() first. Its password must still open the vault
    """
    real_derive_key = vault_module.derive_key

    def derive_after_the_other_process(*args: object) -> bytes:
        monkeypatch.setattr(vault_module, "derive_key", real_derive_key)
        _create_test_vault(vault_path, "the other password")
        return real_derive_key(*args)

    monkeypatch.setattr(
        vault_module,
        "derive_key",
        derive_after_the_other_process,
    )
    with pytest.raises(VaultAlreadyExistsError):
        _create_test_vault(vault_path, "my password")

    UnlockedVault.unlock(vault_path, "the other password")


@pytest.mark.skipif(os.name == "nt", reason = "Windows has no fcntl lock")
@pytest.mark.parametrize(
    "opened_as",
    ["test-vault.json",
     "link.json"],
    ids = ["same-path",
           "symlink"],
)
def test_save_waits_while_another_process_holds_the_lock(
    fresh_vault: UnlockedVault,
    master_password: str,
    opened_as: str,
) -> None:
    """
    Verify a save cannot start while somebody else holds the file lock

    We take the lock, start a save in a second thread, and confirm that
    it has not finished after a short pause. Once we let go of the lock
    it completes. flock ties a lock to the open file and not to the
    process, so two threads compete for it the way two processes do

    The second case opens the same vault through a symlink. Two names
    for one file must lead to one lock, or the lock protects nothing
    """
    link = fresh_vault.path.with_name("link.json")
    link.symlink_to(fresh_vault.path)
    session = UnlockedVault.unlock(
        fresh_vault.path.with_name(opened_as),
        master_password,
    )
    saved = threading.Event()

    def save_in_background() -> None:
        session.save()
        saved.set()

    with vault_module._file_lock(fresh_vault.path):
        threading.Thread(target = save_in_background, daemon = True).start()
        assert not saved.wait(STUCK_SECONDS)
    assert saved.wait(FINISH_SECONDS)


@pytest.mark.skipif(os.name == "nt", reason = "symlinks need extra rights")
def test_save_through_a_symlink_updates_the_target(
    tmp_path: Path,
    master_password: str,
) -> None:
    """
    Verify a symlinked vault path keeps the link and updates the real file

    People keep the vault in a synced or backed-up folder and put a
    symlink at the default location. os.replace swaps whatever sits at
    the path it is given. Handed the link, it would put a regular file
    in its place, and the copy in the synced folder would never change
    again

    The link exists before the vault does, so this covers create() as
    well as unlock()
    """
    target = tmp_path / "synced" / "vault.json"
    link = tmp_path / "vault.json"
    link.symlink_to(target)

    with _create_test_vault(link, master_password) as vault:
        vault.add_entry("github", _sample_entry())
        vault.save()
    with UnlockedVault.unlock(link, master_password) as vault:
        vault.add_entry("email", _sample_entry())
        vault.save()

    assert link.is_symlink()
    reopened = UnlockedVault.unlock(target, master_password)
    assert reopened.names() == ["email", "github"]
