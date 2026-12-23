"""
©AngelaMos | 2026
conftest.py

Shared pytest fixtures for the test suite

A "fixture" is a setup function pytest runs before a test that needs
it. The test asks for a fixture by listing its name as a parameter,
and pytest wires the result in automatically — no manual `setUp` or
`tearDown` like older unittest-style frameworks. Fixtures defined in
conftest.py are auto-discovered and available to every test file in
the same directory, with no `import` statement needed

────────────────────────────────────────────────────────────────────
Why conftest.py specifically
────────────────────────────────────────────────────────────────────
pytest treats `conftest.py` as a magic filename. Anything defined
there is shared across every test file in the directory (and
subdirectories). This is the canonical place to put

  - Shared fixtures (`@pytest.fixture` functions)
  - Shared test constants (like TEST_KDF_PARAMETERS below)
  - Test-suite-wide hooks (e.g. autouse fixtures)

Tests in test_crypto.py or test_vault.py can reference `vault_path`,
`master_password`, or `fresh_vault` by listing them as parameters,
and pytest finds them here automatically

────────────────────────────────────────────────────────────────────
Two costs we balance when choosing fixture scope
────────────────────────────────────────────────────────────────────
  1. Time — Argon2 derivation is intentionally slow (roughly 50 to
     200 milliseconds per call in production). The suite derives about
     two hundred keys, so real parameters would add ten seconds or
     more to every run
  2. Isolation — tests must NOT share writable state, or one test
     can corrupt another (especially dangerous with disk-based
     tests where leftover files leak across runs)

We solve both: a "fast" KDF parameter set just for tests (so a
derivation takes well under a millisecond) and a fresh temporary
vault path per test (`tmp_path` is a built-in pytest fixture that
auto-creates and auto-cleans a unique temp directory each time)
"""

# Standard library: `contextlib.contextmanager` turns a generator
# function into something usable in a `with` statement.
import contextlib
# Standard library: low-level filesystem functions — one helper below
# puts a stand-in in the place of `os.replace`.
import os
# Standard library: settings of the running Python interpreter — we
# pause its bytecode cache while the disk is "full", and ask which
# operating system we are on.
import sys
# Standard library: type hint for a generator that yields items — the
# return type of a function decorated with contextmanager.
from collections.abc import Iterator
# Standard library: object-oriented filesystem paths — used here as
# a type hint for the `tmp_path` fixture pytest hands us.
from pathlib import Path

# Third-party: the test runner. We need it here to declare fixtures
# with the `@pytest.fixture` decorator.
import pytest

# Local: the KDF parameter record — fixtures build a fast variant of
# this so tests do not wait seconds on real Argon2 work.
from password_manager.crypto import KdfParameters
# Local: the main vault class — one fixture spins up a freshly
# created vault that individual tests can mutate.
from password_manager.vault import UnlockedVault


# =============================================================================
# Fast Argon2 parameters — for tests only, never use these in production
# =============================================================================
# These values are well below OWASP recommendations but they cut each
# derivation from 50 milliseconds or more to well under one. The
# cryptographic correctness of the code is the same regardless of
# parameter strength — Argon2 does the same operations, just fewer of
# them
#
# memory_cost = 8 KiB is the absolute floor that Argon2 accepts when
# parallelism = 1 (the algorithm requires memory_cost >= 8 *
# parallelism — see the Argon2 spec). If you change parallelism here,
# bump memory_cost too or Argon2 will reject the parameter set

TEST_KDF_PARAMETERS = KdfParameters(
    time_cost = 1,
    memory_cost = 8,
    parallelism = 1,
)


# =============================================================================
# A computer that runs out of disk space or memory, on demand
# =============================================================================
# We cannot fill up a real disk in a test, but POSIX has switches with
# the same effect. A "resource limit" tells the operating system how
# much of something this process may use. Because the limit sits in the
# operating system, the code under test runs unchanged and gets a real
# error back


@contextlib.contextmanager
def _lowered_limit(name: str, value: int) -> Iterator[None]:
    """
    Lower one resource limit of this process, and restore it afterwards

    Windows has no such limits, so the test is skipped there
    """
    resource = pytest.importorskip("resource")
    limit = getattr(resource, name)
    soft, hard = resource.getrlimit(limit)
    resource.setrlimit(limit, (value, hard))
    try:
        yield
    finally:
        resource.setrlimit(limit, (soft, hard))


@contextlib.contextmanager
def nearly_full_disk(free_bytes: int) -> Iterator[None]:
    """
    Let every file write store at most `free_bytes`, then fail

    RLIMIT_FSIZE caps how large a file this process may write. A write
    that crosses the cap stores the part that fits and reports a short
    count, and the next one raises OSError. A disk with a few free
    kilobytes does exactly that
    """
    with pytest.MonkeyPatch.context() as patch:
        # The first import of a module writes a cache file, and Python
        # 3.13.0 would leave half of one behind and trip over it later
        patch.setattr(sys, "dont_write_bytecode", True)
        with _lowered_limit("RLIMIT_FSIZE", free_bytes):
            yield


@contextlib.contextmanager
def little_memory(total_bytes: int) -> Iterator[None]:
    """
    Let this process have at most `total_bytes` of memory

    RLIMIT_AS caps the memory a process may reserve. A request beyond
    the cap fails, as it does on a computer that has nothing left to
    give. Only Linux enforces this limit, so other systems skip the test
    """
    if sys.platform != "linux":
        pytest.skip("only Linux enforces a memory limit")
    with _lowered_limit("RLIMIT_AS", total_bytes):
        yield


# =============================================================================
# A save that runs into trouble when the new vault is already in place
# =============================================================================


@contextlib.contextmanager
def broken_after_rename(module: object, function: str) -> Iterator[None]:
    """
    Let one function raise OSError once os.replace has done its work

    os.replace is the step that puts the new vault in the place of the
    old one, and save() has a few more steps after it. To make one of
    those fail, we wait for the real os.replace to finish and only then
    swap in a function that raises. Everything save() does before the
    rename works as usual
    """
    real_replace = os.replace

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("simulated failure after the rename")

    with pytest.MonkeyPatch.context() as patch:

        def replace_then_break(source: Path, target: Path) -> None:
            real_replace(source, target)
            patch.setattr(module, function, refuse)

        patch.setattr(os, "replace", replace_then_break)
        yield


# =============================================================================
# Fixtures
# =============================================================================
# Each `@pytest.fixture` below defines a setup helper. Pytest sees a
# test like `def test_x(vault_path): ...` and matches the parameter
# name against a fixture name — when it finds one, the fixture runs
# first and its return value is wired into the test


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    """
    Provide a path to a fresh, non-existent vault file

    `tmp_path` is a built-in pytest fixture that creates a fresh
    empty temp directory for each test. Combined with our filename,
    every test gets a unique vault path that is auto-cleaned after
    the test ends. No global state, no cleanup code in test bodies
    """
    return tmp_path / "test-vault.json"


@pytest.fixture
def master_password() -> str:
    """
    A reasonable test master password

    Pulled into a fixture so every test uses the same value and a
    future refactor can swap it in one place. The xkcd-inspired
    string is long enough that the empty-password check below
    cannot accidentally accept it
    """
    return "correct horse battery staple"


@pytest.fixture
def fresh_vault(
    vault_path: Path,
    master_password: str,
) -> UnlockedVault:
    """
    Create an empty UnlockedVault using fast test KDF parameters

    Notice we pass kdf_parameters explicitly into create() — no
    monkey-patching of `KdfParameters.defaults` anywhere. The
    constructor takes what it needs as an argument, the test pays
    no global-state tax, and the production code path is untouched

    `fresh_vault` depends on TWO other fixtures (`vault_path` and
    `master_password`). pytest figures out the dependency chain
    automatically — it builds them in the right order so this
    fixture receives an already-resolved path and password
    """
    return UnlockedVault.create(
        vault_path,
        master_password,
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
