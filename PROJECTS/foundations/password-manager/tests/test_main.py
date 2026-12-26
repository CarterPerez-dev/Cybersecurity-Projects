"""
©AngelaMos | 2026
test_main.py

Tests for the command line — what the user types and what comes back

test_vault.py checks the vault by calling Python methods. This file
goes one layer up and runs whole commands, so it covers the glue in
main.py: the prompts, the messages, the exit codes, and the exact text
that reaches the screen

────────────────────────────────────────────────────────────────────
What is being verified, organized by section
────────────────────────────────────────────────────────────────────
1. Display — passwords, names, and paths reach the screen character
   for character. `pv get` is the only way to read a password back, so
   one missing character means the password is lost

2. Refused input — a name, a length, or a master password that will
   not do is refused before the user has done any work for nothing

3. Vaults that do not open — a damaged file, a path that leads
   nowhere, or too little memory ends in one clear sentence

4. Refused saves — when the vault cannot be written, the command says
   so, exits with code 1, and leaves the file on disk alone

5. Finished saves — when the vault has been written, the command never
   says that it was not

6. Documentation — every command our docs tell the user to run exists

────────────────────────────────────────────────────────────────────
A short primer on testing a command line
────────────────────────────────────────────────────────────────────
`CliRunner` (from typer.testing)
    Runs a Typer app inside the test process, as if the user had
    typed the command. The result has an `.exit_code` and an
    `.output` (everything the command printed). Its `input` argument
    plays the keyboard for visible prompts

`getpass`
    Reads hidden input straight from the terminal device, which
    CliRunner cannot reach. The `run_pv` fixture below swaps in a
    function that hands out prepared answers instead

`console.size`
    rich wraps text at the width of the terminal, and a test has no
    terminal. `run_pv` pretends to have a very wide one, so a line
    break never lands inside the text we are looking for
"""

# Standard library: read and write JSON — used to damage a vault file.
import json
# Standard library: `os.name` tells us whether we are on Windows.
import os
# Standard library: regular expressions — used to strip color codes
# from the output and to find the example commands in our docs.
import re
# Standard library: type hints. `Callable` is something you can call
# (the function that run_pv hands to each test), `Iterable` is
# anything you can loop over, `Iterator` is what a generator returns.
from collections.abc import Callable, Iterable, Iterator
# Standard library: object-oriented filesystem paths — used to locate
# the documentation files next to the tests folder.
from pathlib import Path

# Third-party: the test runner. Used for fixtures and for
# `@pytest.mark.parametrize`.
import pytest
# Third-party (Typer): runs our CLI inside the test process and
# captures what it prints.
from typer.testing import CliRunner

# Local: the Typer application — the thing under test — and the two
# consoles it prints to.
from password_manager.main import app, console, error_console
# Local: the vault layer — tests prepare a vault with it and read the
# file back afterwards to see what a command really did.
from password_manager.vault import Entry, UnlockedVault
# Local: fast KDF parameters from conftest, and the three kinds of
# trouble it can cause.
from tests.conftest import (
    TEST_KDF_PARAMETERS,
    broken_after_rename,
    little_memory,
    nearly_full_disk,
)


# =============================================================================
# Helpers
# =============================================================================

# Columns and rows. Wider than any message we print, including one with
# a long file path
WIDE_TERMINAL = (400, 50)

# rich puts invisible codes such as ESC[31m around colored text. They
# are not part of what the user reads, so we remove them
COLOR_CODES = re.compile(r"\x1b\[[0-9;]*m")

# Every string here means something to rich, the library that draws our
# output. To the user it is just a name or a password
RICH_SYNTAX = [
    "Tr0ub[adour]4!xyz",  # looks like a style tag
    "k9[/x]Qz7-pl0m",  # closes a tag that was never opened
    "ab:x:cd:key:99",  # :x: and :key: are emoji names
    r"a\[b]c-12345",  # a backslash escapes a tag
    "[bold]x[/bold]-9",  # a real style
]

# Too small for any vault, so every save runs out of space halfway
TINY_DISK_BYTES = 100

# A key derivation that wants 2 GiB of memory (Argon2 counts in KiB),
# and a computer that has only half of that. The test itself is happy
# with much less
HUGE_MEMORY_COST = 2 * 1024 * 1024
HALF_THE_MEMORY_BYTES = 1024 * 1024 * 1024

# A new master password that `pv` has no reason to refuse
NEW_MASTER_PASSWORD = "a brand new password"

# The tests folder sits directly inside the project folder
PROJECT_ROOT = Path(__file__).parent.parent

# What a finished command gives back: its exit code and printed text
Outcome = tuple[int, str]
RunPv = Callable[..., Outcome]


@pytest.fixture
def run_pv(
    vault_path: Path,
    master_password: str,
    monkeypatch: pytest.MonkeyPatch,
) -> RunPv:
    """
    Provide a function that runs one `pv` command against the test vault

    The function takes the command line as separate strings, plus three
    keyword arguments, and returns the exit code and the printed text

      hidden  answers to the password prompts, in order. Defaults to
              just the master password, which is all most commands ask
      typed   what the user types at the visible prompts, with a
              newline for every press of Enter
      vault   the file to use instead of `vault_path`

    Every command gets an explicit `--vault`, so a test can never
    touch the real vault in your home directory. `catch_exceptions =
    False` makes a crash inside the command crash the test as well, so
    pytest shows the real traceback
    """
    monkeypatch.setattr(console, "size", WIDE_TERMINAL)
    monkeypatch.setattr(error_console, "size", WIDE_TERMINAL)

    def run(
        *command: str,
        hidden: Iterable[str] | None = None,
        typed: str = "",
        vault: Path = vault_path,
    ) -> Outcome:
        answers = iter(hidden or [master_password])
        monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
        result = CliRunner().invoke(
            app,
            [*command,
             "--vault",
             str(vault)],
            input = typed,
            catch_exceptions = False,
        )
        return result.exit_code, COLOR_CODES.sub("", result.output)

    return run


# =============================================================================
# Display — the screen shows exactly what is stored
# =============================================================================


@pytest.mark.parametrize("text", RICH_SYNTAX)
def test_get_shows_every_field_exactly_as_stored(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    text: str,
) -> None:
    """
    Verify `pv get` prints the name and every field without changing them

    By default rich treats a printed string as a small markup
    language: `[red]` switches the color and `:key:` becomes a picture
    of a key. A password is not markup. If rich interprets it, the
    user sees a shorter password than the one in the vault, with no
    hint that anything is missing

    We put the same tricky text into all four fields and into the entry
    name, which the panel shows in its top border
    """
    fresh_vault.add_entry(
        text,
        Entry(
            username = f"user-{text}",
            password = f"password-{text}",
            url = f"url-{text}",
            notes = f"notes-{text}",
        ),
    )
    fresh_vault.save()

    exit_code, output = run_pv("get", text)

    assert exit_code == 0
    top_border = output.splitlines()[0]
    assert f" {text} " in top_border
    for field in ("user", "password", "url", "notes"):
        assert f"{field}-{text}" in output


@pytest.mark.parametrize(
    "password",
    [
        "x" * 1000,  # wider than our pretend terminal
        "hunter2\tx",
        "hunter2 ",  # note the space
    ],
    ids = ["too-long-for-one-line", "tab", "space-at-the-end"],
)
def test_get_prints_the_password_alone_on_the_last_line(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    password: str,
) -> None:
    """
    Verify `pv get` does not reshape a password to make it fit

    rich fits text into the terminal. In a panel, a value that is too
    long continues on the next line, with a border on either side, and
    a tab turns into a few spaces. A password copied from there would
    not be the password anymore

    The last line is also easy to find for a script, which can pick it
    out with `tail -n 1`. So there must be nothing next to the password
    and nothing after it
    """
    fresh_vault.add_entry("github", Entry(username = "alice", password = password))
    fresh_vault.save()

    exit_code, output = run_pv("get", "github")

    assert exit_code == 0
    assert output.splitlines()[-1] == password


def test_list_shows_an_entry_whose_timestamp_is_a_number(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
) -> None:
    """
    Verify one odd timestamp does not keep `pv list` from working

    We store timestamps as text. Another program that writes vaults
    may prefer the number of seconds since 1970, and JSON is happy with
    either. rich is not: its tables take text only. One such entry must
    not hide all the others

    Python does not enforce type hints, so Entry takes the number
    without complaint, and save() writes it into the file
    """
    fresh_vault.add_entry(
        "github",
        Entry(username = "alice",
              password = "x",
              updated_at = 1765432100),
    )
    fresh_vault.add_entry("email", Entry(username = "bob", password = "x"))
    fresh_vault.save()

    exit_code, output = run_pv("list")

    assert exit_code == 0
    assert "1765432100" in output
    assert "email" in output


@pytest.mark.parametrize("name", RICH_SYNTAX)
def test_add_list_and_delete_accept_any_name(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
    name: str,
) -> None:
    """
    Verify an entry name full of rich syntax works in every command

    Entry names come from the user, so `reddit [/r/python]` is as
    valid as `reddit`. One such name must not break the command that
    adds it, and above all it must not break `pv list`, which prints
    the names of all entries at once
    """
    exit_code, output = run_pv(
        "add",
        name,
        hidden = [master_password,
                  "s3cret"],
        typed = "alice\n\n\n",
    )
    assert exit_code == 0
    assert f"Added entry: {name}" in output

    exit_code, output = run_pv("list")
    assert exit_code == 0
    assert name in output

    exit_code, output = run_pv("delete", name)
    assert exit_code == 0
    assert f"Deleted entry: {name}" in output


def test_generated_password_is_printed_exactly_as_stored(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
) -> None:
    """
    Verify `pv add --generate` shows the same password it stores

    The user copies this password from the screen into a website. If the
    two differ by one character, the site and the vault disagree from
    the first day

    We ask for 5,000 characters. A password that long practically
    always contains something rich would rewrite, and it is wider than
    our pretend terminal, so an added line break would show up too
    """
    _, output = run_pv(
        "add",
        "github",
        "--generate",
        "--length",
        "5000",
        typed = "alice\n\n\n",
    )

    vault = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert vault.get_entry("github").password in output


def test_messages_show_names_and_paths_exactly_as_typed(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    tmp_path: Path,
) -> None:
    """
    Verify error messages repeat the user's own words unchanged

    "No entry named: mail" is confusing when the user asked for
    `[work] mail`. The same goes for a file path. A message that names
    a folder which does not exist sends the user to the wrong place
    """
    exit_code, output = run_pv("get", "[work] mail")
    assert exit_code == 1
    assert "No entry named: [work] mail" in output

    elsewhere = tmp_path / "[old]" / "vault.json"
    exit_code, output = run_pv("list", vault = elsewhere)
    assert exit_code == 1
    assert f"No vault at {elsewhere}" in output


def test_list_title_shows_the_path_exactly_as_typed(
    run_pv: RunPv,
    tmp_path: Path,
    master_password: str,
) -> None:
    """
    Verify the title above the table names the right file

    rich centers the title over the table and wraps it to the width of
    the table, so a long path is spread over several lines. We remove
    all whitespace from the output before looking for the path
    """
    path = tmp_path / "[old]" / "vault.json"
    vault = UnlockedVault.create(
        path,
        master_password,
        kdf_parameters = TEST_KDF_PARAMETERS,
    )
    vault.add_entry("github", Entry(username = "alice", password = "x"))
    vault.save()

    exit_code, output = run_pv("list", vault = path)

    assert exit_code == 0
    assert f"Entriesin{path}" in "".join(output.split())


# =============================================================================
# Refused input — say no before the user has done the work
# =============================================================================


@pytest.mark.parametrize(
    ("arguments", "reason"),
    [
        (["github"], "Entry already exists: github"),
        (["github "], "leading or trailing whitespace"),  # note the space
        (["email", "--length", "4"], "must be >= 8"),
    ],
    ids = ["name-is-taken", "stray-space", "length-too-short"],
)
def test_add_refuses_before_it_asks_anything(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    arguments: list[str],
    reason: str,
) -> None:
    """
    Verify `pv add` says no right away when it already knows it has to

    The name and the length are part of the command line, so `pv add`
    can judge them before its first question. If it asked first, the
    user would fill in every field and then hear that it was for
    nothing

    With --generate the stakes are higher. A password that is on the
    screen gets copied, and the user may have pasted it into a website
    by the time the command refuses to store it. The website then has a
    new password, and the vault still has the old one
    """
    fresh_vault.add_entry("github", Entry(username = "alice", password = "x"))
    fresh_vault.save()

    exit_code, output = run_pv(
        "add",
        *arguments,
        "--generate",
        typed = "alice\n\n\n",
    )

    assert exit_code == 1
    assert reason in output
    assert "Username" not in output
    assert "Generated password" not in output


def test_init_wants_a_master_password_of_15_characters(
    run_pv: RunPv,
    vault_path: Path,
) -> None:
    """
    Verify `pv init` refuses 14 characters and accepts 15

    15 is the minimum that the NIST guideline SP 800-63B-4 sets for a
    password that has to do its job alone, without a second factor. A
    master password is one of those

    We write the numbers out instead of importing the limit. Otherwise
    the test would follow along if somebody lowered it
    """
    fourteen = "x" * 14
    exit_code, output = run_pv("init", hidden = [fourteen, fourteen])
    assert exit_code == 1
    assert "at least 15 characters" in output
    assert not vault_path.exists()

    fifteen = "x" * 15
    exit_code, _ = run_pv("init", hidden = [fifteen, fifteen])
    assert exit_code == 0
    UnlockedVault.unlock(vault_path, fifteen)


def test_vault_with_a_short_master_password_still_opens(
    run_pv: RunPv,
    vault_path: Path,
) -> None:
    """
    Verify the length rule is for NEW master passwords only

    A vault may well have a shorter one, for example because another
    program made it. Its owner knows the right password and has to get
    in. A rule that is meant to protect the entries must not lock them
    away
    """
    UnlockedVault.create(
        vault_path,
        "short",
        kdf_parameters = TEST_KDF_PARAMETERS,
    )

    exit_code, _ = run_pv("list", hidden = ["short"])

    assert exit_code == 0


# =============================================================================
# Vaults that do not open — one clear sentence, no traceback
# =============================================================================


def test_damaged_vault_is_reported(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
) -> None:
    """
    Verify a damaged vault file leads to a message and exit code 1

    test_vault.py goes through all the ways a file can be damaged. One of
    them is enough here, because we only want to see that the command
    line passes the news on. The salt in this file is 4 bytes long, and
    Argon2 does not work with fewer than 8
    """
    envelope = json.loads(fresh_vault.path.read_text())
    envelope["kdf"]["salt"] = "AAAAAA=="
    fresh_vault.path.write_text(json.dumps(envelope))

    exit_code, output = run_pv("list")

    assert exit_code == 1
    assert "Vault file is invalid" in output


def test_folder_as_vault_is_refused(run_pv: RunPv, tmp_path: Path) -> None:
    """
    Verify `--vault` does not accept a folder

    It is an easy mistake to give the folder that contains the vault
    instead of the vault itself. Typer checks this for us, before the
    command starts, and uses exit code 2 for "you typed something that
    makes no sense"
    """
    exit_code, output = run_pv("list", vault = tmp_path)

    assert exit_code == 2
    assert "directory" in output


@pytest.mark.skipif(os.name == "nt", reason = "Windows has its own path limits")
@pytest.mark.parametrize(
    ("command", "message"),
    [
        # `list` fails to read the file, `init` fails to create it
        ("list", "Could not open the vault"),
        ("init", "Could not create the vault"),
    ],
    ids = ["list", "init"],
)
def test_impossible_path_is_reported(
    run_pv: RunPv,
    tmp_path: Path,
    command: str,
    message: str,
) -> None:
    """
    Verify a path the operating system refuses leads to a message

    File systems have a limit for the length of a name, usually 255
    bytes. With 300 characters every access to the file fails, and the
    error is not "there is no such file". So the advice to run `pv init`
    would be wrong here: that command fails as well
    """
    exit_code, output = run_pv(
        command,
        hidden = [NEW_MASTER_PASSWORD,
                  NEW_MASTER_PASSWORD],
        vault = tmp_path / ("x" * 300),
    )

    assert exit_code == 1
    assert message in output


def test_vault_that_needs_too_much_memory_is_reported(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
) -> None:
    """
    Verify `pv` blames the memory, not the vault, when Argon2 runs out

    The vault file says how much memory the key derivation takes. A
    vault that was made on a big computer may ask for more than a small
    one has. There is nothing wrong with the file, so "your vault is
    damaged" would be a false alarm about something users care about a
    lot
    """
    envelope = json.loads(fresh_vault.path.read_text())
    envelope["kdf"]["memory_cost"] = HUGE_MEMORY_COST
    fresh_vault.path.write_text(json.dumps(envelope))

    with little_memory(HALF_THE_MEMORY_BYTES):
        exit_code, output = run_pv("list")

    assert exit_code == 1
    assert "Could not open the vault" in output
    assert "Memory allocation error" in output
    assert "invalid" not in output


# =============================================================================
# Refused saves — say so, and leave the vault alone
# =============================================================================


def test_add_refuses_to_overwrite_another_terminal(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
) -> None:
    """
    Verify `pv add` saves nothing when another pv saved in the meantime

    Between unlocking and saving, `pv add` waits for the user to
    answer its prompts. That can take minutes, and a second terminal
    can finish a whole command in that time

    The answers come from a generator, so the code between its two
    `yield` lines runs while the command waits for the second answer.
    By then it has unlocked the vault, and that is the moment "the
    other terminal" saves. The command must refuse, tell the user that
    nothing was saved, and leave the other terminal's entry intact
    """
    def answers() -> Iterator[str]:
        yield master_password
        with UnlockedVault.unlock(fresh_vault.path, master_password) as other:
            other.add_entry("email", Entry(username = "bob", password = "x"))
            other.save()
        yield "s3cret"

    exit_code, output = run_pv(
        "add",
        "github",
        hidden = answers(),
        typed = "alice\n\n\n",
    )

    assert exit_code == 1
    assert "nothing was saved" in output
    vault = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert vault.names() == ["email"]


def test_init_refuses_when_another_terminal_created_the_vault(
    run_pv: RunPv,
    vault_path: Path,
) -> None:
    """
    Verify `pv init` never replaces a vault that appeared after it started

    `pv init` checks for an existing vault before it asks for a
    password. While the user is still typing, another terminal can
    create one. The first command must notice, because replacing that
    vault would leave the other terminal with a password that opens
    nothing
    """
    def answers() -> Iterator[str]:
        yield "my own long password"
        UnlockedVault.create(
            vault_path,
            "the other password",
            kdf_parameters = TEST_KDF_PARAMETERS,
        )
        yield "my own long password"

    exit_code, output = run_pv("init", hidden = answers())

    assert exit_code == 1
    assert f"Vault already exists at {vault_path}" in output
    UnlockedVault.unlock(vault_path, "the other password")


@pytest.mark.parametrize(
    "command",
    ["add email",
     "add email --generate",
     "delete github",
     "change-password"],
)
def test_failed_save_is_reported_and_changes_nothing(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
    command: str,
) -> None:
    """
    Verify a command that cannot write the vault says so and exits with 1

    A full disk is not a bug in our program, so the user should see one
    clear sentence instead of a Python traceback. The two things they
    need to know are that the change was not saved and that the vault
    they had is still there. We check the message, the exit code, and
    the file itself

    A generated password must not show up either. It is not in the
    vault, and a password on the screen looks like one that is

    All commands get the same answers. A command that asks fewer
    questions simply leaves the rest unused
    """
    fresh_vault.add_entry("github", Entry(username = "alice", password = "x"))
    fresh_vault.save()
    before = fresh_vault.path.read_bytes()

    with nearly_full_disk(TINY_DISK_BYTES):
        exit_code, output = run_pv(
            *command.split(),
            hidden = [
                master_password,
                NEW_MASTER_PASSWORD,
                NEW_MASTER_PASSWORD,
            ],
            typed = "alice\n\n\n",
        )

    assert exit_code == 1
    assert "Could not save the vault" in output
    assert "Generated password" not in output
    assert fresh_vault.path.read_bytes() == before


@pytest.mark.parametrize(
    ("command", "vault_name", "message"),
    [
        # `init` needs a path where no vault exists yet
        ("init", "new.json", "Could not create the vault"),
        ("change-password", "test-vault.json", "Could not save the vault"),
    ],
    ids = ["init", "change-password"],
)
def test_too_little_memory_for_a_new_key_is_reported(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    vault_name: str,
    message: str,
) -> None:
    """
    Verify a new master password that Argon2 has no memory for is reported

    Both commands derive a brand-new key, and for that they use the
    default settings. We raise the default for this test, so that it is
    more than our pretend computer has. The vault we already have must
    keep its old master password
    """
    monkeypatch.setattr(
        "password_manager.crypto.ARGON2_MEMORY_KIB",
        HUGE_MEMORY_COST,
    )
    answers = [NEW_MASTER_PASSWORD, NEW_MASTER_PASSWORD]
    if command == "change-password":
        answers.insert(0, master_password)

    with little_memory(HALF_THE_MEMORY_BYTES):
        exit_code, output = run_pv(
            command,
            hidden = answers,
            vault = fresh_vault.path.with_name(vault_name),
        )

    assert exit_code == 1
    assert message in output
    assert "Memory allocation error" in output
    UnlockedVault.unlock(fresh_vault.path, master_password)


def test_failed_init_is_reported_and_leaves_no_vault(
    run_pv: RunPv,
    vault_path: Path,
) -> None:
    """
    Verify `pv init` on a full disk reports the problem and creates nothing

    A half-written vault would be worse than none. The next `pv init`
    would refuse to touch it, and no password would open it
    """
    with nearly_full_disk(TINY_DISK_BYTES):
        exit_code, output = run_pv(
            "init",
            hidden = [NEW_MASTER_PASSWORD,
                      NEW_MASTER_PASSWORD],
        )

    assert exit_code == 1
    assert "Could not create the vault" in output
    assert not vault_path.exists()


# =============================================================================
# Finished saves — never deny that the vault was written
# =============================================================================


@pytest.mark.parametrize(
    ("command", "message", "names"),
    [
        # `names` are the entries the vault has after the command
        ("add email --generate", "Generated password:", ["email", "github"]),
        ("delete github", "Deleted entry: github", []),
        ("change-password", "Master password changed", ["github"]),
    ],
    ids = ["add", "delete", "change-password"],
)
def test_save_counts_even_if_the_folder_cannot_be_synced(
    fresh_vault: UnlockedVault,
    run_pv: RunPv,
    master_password: str,
    command: str,
    message: str,
    names: list[str],
) -> None:
    """
    Verify a command reports success once the new vault is in place

    Syncing the folder comes last, and not every file system can do it.
    By then the new vault has already replaced the old one. If `pv
    change-password` said "could not save" at this point, the user
    would hold on to a master password that opens nothing, and `pv add
    --generate` would keep a password to itself that is in the vault

    We check the exit code, the message, and the vault itself. After
    `pv change-password` that takes the new master password
    """
    fresh_vault.add_entry("github", Entry(username = "alice", password = "x"))
    fresh_vault.save()

    with broken_after_rename(os, "fsync"):
        exit_code, output = run_pv(
            *command.split(),
            hidden = [
                master_password,
                NEW_MASTER_PASSWORD,
                NEW_MASTER_PASSWORD,
            ],
            typed = "alice\n\n\n",
        )

    assert exit_code == 0
    assert message in output
    assert "Could not save" not in output
    if command == "change-password":
        master_password = NEW_MASTER_PASSWORD
    vault = UnlockedVault.unlock(fresh_vault.path, master_password)
    assert vault.names() == names


def test_init_counts_even_if_the_folder_cannot_be_synced(
    run_pv: RunPv,
    vault_path: Path,
) -> None:
    """
    Verify `pv init` does not deny a vault that it has just created

    Somebody who reads "could not create the vault" tries again, and is
    then told that there already is one
    """
    with broken_after_rename(os, "fsync"):
        exit_code, output = run_pv(
            "init",
            hidden = [NEW_MASTER_PASSWORD,
                      NEW_MASTER_PASSWORD],
        )

    assert exit_code == 0
    assert f"Vault created at {vault_path}" in output
    UnlockedVault.unlock(vault_path, NEW_MASTER_PASSWORD)


# =============================================================================
# Documentation — the commands we tell people to type exist
# =============================================================================


@pytest.mark.parametrize(
    "file_name",
    ["README.md",
     "install.sh",
     "justfile",
     "learn/00-OVERVIEW.md"],
)
def test_documented_commands_exist(file_name: str) -> None:
    """
    Verify every `just run -- <command>` in our docs names a real command

    A new user copies these lines before they know anything about the
    tool, so a command that only exists in an example is the first
    thing they trip over. We collect every example from the file and
    ask the real CLI for its help text, which only works for commands
    that exist
    """
    text = (PROJECT_ROOT / file_name).read_text(encoding = "utf-8")
    commands = set(re.findall(r"just run -- ([a-z][a-z-]*)", text))

    assert commands
    for command in sorted(commands):
        result = CliRunner().invoke(app, [command, "--help"])
        assert result.exit_code == 0, f"{file_name} mentions `{command}`"
