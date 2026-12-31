# Hash Identifier

## What this is

A small Python program that looks at a string of weird-looking characters and tells you what kind of cryptographic hash it probably is. You give it something like this:

```
5f4dcc3b5aa765d61d8327deb882cf99
```

and it tells you "that's an MD5 hash" with a reason for why it thinks so.

That's the whole job. It does not crack the hash. It does not turn the hash back into a password. It just answers the question "what flavor of hash is this?" — which is the question you have to answer *first* before any other tool will help you.

## Why anyone needs this

The first thing that happens when a real attack succeeds is that the attacker walks out with a database dump full of password hashes. The hashes look like nonsense, but they are not random — every hash carries clues about how it was made. Once you know the algorithm (MD5, SHA-256, bcrypt, Argon2, whatever) you can hand the hash to a cracking tool like [hashcat](https://hashcat.net) or [John the Ripper](https://www.openwall.com/john/) and start trying to recover the original password.

But here's the thing: a cracking tool has to know which algorithm to try. hashcat has [over 400 hash modes](https://hashcat.net/wiki/doku.php?id=example_hashes), each with a different number. Mode 0 is MD5. Mode 1000 is NTLM, which Windows uses. Mode 3200 is bcrypt. hashcat can guess the mode from the shape of the hash, but MD5 and NTLM hashes have exactly the same shape, so it lists every mode that fits and leaves the choice to you. Choose wrong, and it works through your whole wordlist and finds nothing, even if the password is in there. So before cracking, you identify. That's this tool.

**Real-world moments where you'd reach for this:**

- A pentester finds a dump file on a compromised server full of strings like `$2b$12$EixZaYVK1...` and needs to know what to feed hashcat.
- A CTF challenge hands you a hash and zero hints about what algorithm made it.
- You're reading a breach writeup and want to understand whether the leaked passwords were stored as fast unsalted MD5 (a disaster) or slow salted bcrypt (much better).
- The [2012 LinkedIn breach](https://en.wikipedia.org/wiki/2012_LinkedIn_hack) leaked 6.5 million unsalted SHA-1 hashes. The first thing any researcher had to do before doing *anything* was confirm "yes, these are SHA-1." Forty-character hex strings. Easy. The tool you're about to read would have told them that in milliseconds.

## What you will learn

**Security ideas:**

- What a cryptographic hash actually is (a function that turns any input into a fixed-length jumble that you can't reverse).
- The three signals every hash leaks about itself: its **prefix**, its **length**, and its **character set**.
- Why modern password hashes (`$2b$...`, `$argon2id$...`) *announce themselves* on purpose, and why old fast hashes (MD5, SHA-1) don't.
- The difference between a fast hash (made for speed, terrible for passwords) and a slow hash (made on purpose to resist cracking).
- Why you can never recover the password from a hash, only *guess* the password and check if its hash matches.

**Python ideas (assuming this is your first time):**

- How to read a Python file from top to bottom and understand what it's doing.
- What `import` does and where the standard library ends and third-party packages begin.
- Functions, type hints (`str`, `int`, `list[str]`), and what `-> bool` means after a function signature.
- `@dataclass` — a shortcut for making little record-like objects.
- `frozenset`, `dict`, `list`, `tuple` — the core Python containers and when to pick which.
- How a command-line tool actually starts running (the `hashid` command, and the `if __name__ == "__main__"` line at the bottom of the file).
- How a test file works and why every function in the main code has tests next to it.

**Tools you'll touch:**

- [`uv`](https://github.com/astral-sh/uv) — the modern Python package manager. Like `pip` but 10 to 100 times faster.
- [`just`](https://github.com/casey/just) — a command runner. Instead of memorizing long commands, you type `just test` or `just run`.
- [`rich`](https://github.com/Textualize/rich) — the library that prints the pretty colored table at the end.
- [`pytest`](https://pytest.org) — Python's test runner.
- [`ruff`](https://github.com/astral-sh/ruff) + [`mypy`](https://mypy-lang.org) + [`pylint`](https://pylint.org) — the linters that yell at you if your code is wrong, slow, or sloppy.

## What you need before starting

**Knowledge you should have:**

- You've used a terminal at least once (you know what `cd` and `ls` do).
- You vaguely know that "a hash" is a one-way function. If not, [01-CONCEPTS.md](./01-CONCEPTS.md) will get you there in 10 minutes.
- You can read code, or at least you're willing to. We will explain every Python feature as we hit it.

**Knowledge you do NOT need:**

- Any prior Python experience. The whole point of the **foundations** tier is that you start here.
- Any prior cybersecurity experience.
- Any math beyond "counting." There is no math in this project. Cryptography uses math under the hood, but identifying a hash by its shape doesn't.

**Software you need installed:**

- `curl`, `tar`, and `gzip`. The install script downloads and unpacks `uv` and `just` with them. Almost every computer has all three. If one is missing, the script stops and shows you the command that installs it.
- The `uv` tool (the install script will get this for you if you don't have it).
- The `just` tool (also handled by the install script).
- Python 3.13 or newer, but you don't have to do anything about it. `uv` uses the Python on your machine if it is new enough, and downloads its own copy if it isn't.
- A terminal. Any terminal. On Mac it's Terminal.app or iTerm2; on Linux it's whatever your distro shipped; on Windows it's WSL2 + Ubuntu (we strongly recommend WSL2 instead of native Windows).

You do *not* need an IDE — a text editor is fine. We recommend [VS Code](https://code.visualstudio.com) with the Python extension, but `nano`, `vim`, `helix`, or whatever you already use will work.

## Quick start

From inside `PROJECTS/foundations/hash-identifier/`:

```bash
./install.sh
```

That script will install `uv` and `just` if missing, create a virtual environment (an isolated Python sandbox just for this project), install all the dependencies, and verify the tests pass. It prints what it's doing as it goes — read the output, don't just close the terminal.

If the script had to install `uv` or `just`, it ends by telling you to open a new terminal. Do that. A terminal reads its list of command folders once, when it starts, so the old one does not know about the new folder yet.

Then try the tool:

```bash
just run -- 5f4dcc3b5aa765d61d8327deb882cf99
```

You should see a colored table identifying that string as MD5 (with NTLM, MD4, and RIPEMD-128 as less-likely alternatives — all four produce 32 hex characters, so length alone can't separate them).

Try a few more:

```bash
# bcrypt — modern password hash, announces itself with the $2b$ prefix
just run -- '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW'

# SHA-256 — 64 hex characters
just run -- e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

# A JWT (this is NOT a hash, but the tool will say so politely)
just run -- eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U

# Total garbage — the tool will say "no idea" rather than guess
just run -- helloworld
```

**Note on quoting:** when a hash starts with `$`, you must wrap it in single quotes (`'$2b$...'`). Without quotes, your shell will try to expand `$2` as a shell variable and chop the hash up. This is a shell thing, not a Python thing — every Unix shell does it.

## Project layout

```
hash-identifier/
├── hash_identifier.py        the whole tool — one file, ~800 lines
├── test_hash_identifier.py   tests for what the tool recognizes and what it prints
├── test_scripts.py           tests for install.sh and `just run` (skip these at first)
├── install.sh                one-shot setup script
├── justfile                  shortcuts for run / test / lint / format
├── pyproject.toml            project config: dependencies, linter rules, etc.
├── README.md                 short pointer to this learn/ folder
└── learn/                    you are here
    ├── 00-OVERVIEW.md        quick start (this file)
    ├── 01-CONCEPTS.md        what hashes are and how identification works
    ├── 02-ARCHITECTURE.md    how the code is structured, with diagrams
    ├── 03-IMPLEMENTATION.md  line-by-line walkthrough of the code
    └── 04-CHALLENGES.md      extension ideas if you want to go further
```

One file of code is on purpose. The foundations tier is meant to be readable in one sitting. The intermediate and advanced tiers split into many files; foundations does not.

## Where to go next

1. **[01-CONCEPTS.md](./01-CONCEPTS.md)** — understand *what* a hash is, *why* identification is the first move, and *how* prefix/length/charset clues actually work. Read this even if you think you know it; the framing matters.
2. **[02-ARCHITECTURE.md](./02-ARCHITECTURE.md)** — see the six-step pipeline the tool uses to make a decision, drawn out as a flow diagram.
3. **[03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md)** — read `hash_identifier.py` with us, line by line. Every Python feature gets explained when it first appears.
4. **[04-CHALLENGES.md](./04-CHALLENGES.md)** — extensions you can try on your own once you've absorbed the rest.

## Common problems

**"command not found: just" or "command not found: uv"**
Open a new terminal and try again. The install script puts both tools in `~/.local/bin` and adds that folder to your PATH (the list of folders your terminal searches for commands), but only terminals you open afterwards notice.

Did the script say "Could not write to" and the name of a file? Then it was not allowed to change the file that sets up your PATH. Usually that file belongs to `root`, because it was created with `sudo`. `sudo chown "$USER" ~/.bashrc` gives it back to you (use the file name from the message). Then run `./install.sh` again.

Still missing? Run `./install.sh` again. It is safe to repeat, and it only does what is not done yet. To install `just` by hand instead: `curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`, then `export PATH="$HOME/.local/bin:$PATH"`.

**"error: Unknown attribute `group`"**
Your `just` is too old to read this project's justfile. The one that `apt install just` brings on Ubuntu 24.04 is. Run `./install.sh`: it puts a newer `just` into `~/.local/bin` and makes sure that new terminals find that one first. Then open a new terminal.

**`just run -- $2b$12$...` chops the hash up**
You forgot the single quotes around the hash. Re-run with `just run -- '$2b$12$...'`.

**"ModuleNotFoundError: No module named 'rich'"**
You ran `python hash_identifier.py` directly instead of `just run`. The `just run` recipe uses the virtual environment that has `rich` installed. Either use `just run`, or activate the venv first: `source .venv/bin/activate`, *then* `python hash_identifier.py <hash>`.

**Tests fail right after install**
The last thing `./install.sh` checks is that every test passes. If one doesn't, a file has probably changed by accident: `git status` lists the files that differ from the original. (Downloaded a ZIP instead of using git? Unpack it again.) If nothing has changed, rebuild the virtual environment with `just clean` and then `just setup`. An old `python3` on your machine is not the problem. The project has its own, and `uv run python --version` shows you which. If `just test` fails with `Permission denied` although `./install.sh` ran through, your computer forbids programs in `/tmp`, and the tests start some there. `TMPDIR="$HOME/.cache" just test` puts them somewhere else.
