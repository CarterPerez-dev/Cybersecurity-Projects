<!-- ©AngelaMos | 2026 -->
<!-- 04-CHALLENGES.md -->

# Challenges

Six challenges over one program. They span the five core reverse-engineering
skills, and the sixth removes the training wheels by stripping the symbols. Each
is graded, and each reveals its source only when you are right. The answers are
printed here because this is the teaching document; solve them from the binary
first, then check yourself.

The sample `gate` reads a number from `argv`, compares it against `1337` in a
function called `check`, and prints the secret `the_flag_is_here` when the number
matches. All six challenges are that one program, seen from different angles.
Challenge 05 ships `gate` itself. The other five are builds of their own, each
with a different function name, number and secret, so the source you get for one
challenge does not answer another. The code and the data sit at the same
addresses and file offsets in all six.

## The five skills, mapped to grading

Every challenge is one of three machine-checkable answer categories. That mapping
is what lets a machine grade a craft:

| # | Challenge | Module | Skill | Category |
|---|-----------|--------|-------|----------|
| 01 | Read the hex | hex-reading | read a dump, find a value | found-value |
| 02 | Find the entry point | elf-anatomy | read the ELF header | found-value |
| 03 | Flip the gate | patching | change bytes, change behavior | patched-bytes |
| 04 | Name the function | strings-symbols | read the symbol table | identified-symbol |
| 05 | Find the gate | disassembly | read the assembly | found-value |
| 06 | Gate in the dark | disassembly (stripped) | work without symbols | found-value |

## 01: Read the hex

Mission: a secret string sits in the binary's read-only data. Open the hex
viewer and read the ASCII column to recover it.

Answer: `hidden_in_rodata`, at file offset `0x2004` in `.rodata`.

What it teaches: the two halves of a hex dump. The hex columns are noise to a
human; the ASCII gutter on the right is where a string becomes legible. This is
the first move on any unknown file, and it is free.

## 02: Find the entry point

Mission: every ELF file records where execution begins. Read the header and find
the entry point, the `e_entry` field.

Answer: `0x401060` (decimal `4198496`). Both forms are accepted.

What it teaches: the ELF header is the map to the whole file, and `e_entry` is a
fixed field at offset `0x18`. Learning that the header is a rigid table you can
read by hand, rather than magic, is the foundation for everything else.

## 03: Flip the gate

Mission: the check at file offset `0x1154` is a conditional jump (`jne`, bytes
`75 07`) that skips the unlock path. Overwrite both bytes with one-byte NOP
instructions so the jump is gone and the unlock path always runs. Submit the two
replacement bytes as hex.

Answer: `9090` (two `nop`s), applied at offset `0x1154`.

What it teaches: behavior is bytes. A single conditional jump gates the outcome,
and neutralizing it with two `nop`s forces the success path. The grader applies
your bytes to the original and compares against a known-good patched target with
a static diff, so you are graded on producing the exact edit, and nothing is ever
run. That is also why the mission asks for one-byte NOPs: `66 90` (one `nop` that
is two bytes long) and `eb 00` (a jump to the next instruction) would open the
gate too, but the grader knows a single right result.

## 04: Name the function

Mission: one function decides whether the gate opens. Read the symbol table and
name it.

Answer: `judge` (at `0x401146`, size 30, in `.symtab`). Matched
case-insensitively.

What it teaches: symbols are names attached to addresses, and when they are
present they hand you the map for free. This is the cheap path that the stripped
challenge later takes away.

## 05: Find the gate

Mission: this binary checks a number against a magic value. Disassemble the check
function and find the constant it compares against.

Answer: `1337` (the `cmp ..., 0x539`). Accepted as `1337`, `0x539`, or `539h`.

What it teaches: reading intent out of instructions. The magic number is not a
string and not a symbol; it is an immediate operand inside a `cmp`, and the only
way to it is to read the disassembly of `check`.

## 06: Gate in the dark

Mission: this binary is stripped, so there are no function names to look up.
Discover the functions by their prologue, disassemble the one that checks a
number, and read the constant it compares against.

Answer: `4242` (the `cmp ..., 0x1092`), reached like the one in challenge 05 but
with no symbol table.

What it teaches: the real-world case. Malware and release builds are stripped, so
`04`'s symbol lookup and `05`'s named disassembly both fail here. You find code
by its shape (the `push rbp; mov rbp, rsp` prologue), disassemble by raw address
until the `ret`, and recognize the same gate. This is reverse engineering when
the binary is not trying to help you.

## Extending the platform

Adding a challenge is adding an asset directory, no code change. Each challenge
is a folder under `challenges/` with three files:

```
challenges/07-your-challenge/
  challenge.json   id, module, title, mission, the answer spec, maybe a gate
  target           the compiled binary to analyze
  source.c         the source revealed on a correct answer
```

Compile the target with the flags of the sample, so its addresses stay fixed and
the code keeps the shape these docs describe. Run `strip` on it if it should have
no symbols:

```
gcc -no-pie -fno-stack-protector -O0 source.c -o target
```

The `answer` object in `challenge.json` picks one of the three grading
categories:

```
{ "category": "found_value",      "expected": 1337 }
{ "category": "found_value",      "expected": "hidden_in_rodata" }
{ "category": "identified_symbol","name": "judge" }
{ "category": "patched_bytes",    "offset": 4436, "patch": "9090" }
```

JSON has no hex numbers, so write them in decimal: `4436` is file offset
`0x1154`. If the challenge is about one comparison, put its virtual address next
to `answer`, as in `"gate": 4198733` for `0x40114d`. Once the challenge is
solved, the disassembly marks that instruction and no other.

The loader checks every folder when the server starts. A folder that lacks one of
the three files, that the server may not read, that has a value of the wrong type,
or whose `id` is already taken is skipped, and the other challenges load as usual.
A warning in the API log says which folder it was and what is wrong with it
(`just logs api`, or `just dev-logs api`).

Folders are only read at that moment. `just up` builds the new folder into the
image before it starts. The dev stack has to be restarted: `just dev-down`, then
`just dev-up`.

The loader does not look inside `target`. If that is not a 64-bit ELF, the
challenge is listed all the same, and its Disassembly, Graph and Sections tabs say
why they cannot show it. Progress is stored under the `id`, so a challenge that
gets a new `id` starts out unsolved.

Ideas that fit the existing engine without any new capability:

- A challenge that asks which section holds a given string, graded as an
  identified-symbol on the section name.
- A multi-byte patch that changes a comparison constant rather than removing a
  jump.
- A stripped binary with a decoy function, so function discovery returns more
  than `main` and the gate, and the learner has to pick the real one from the
  disassembly.
- A found-value challenge on a RIP-relative data reference, so the learner has to
  compute an absolute address from an instruction the way `disasm.py` does.

Ideas that need new engine work, and would be real projects: a second
architecture (ARM64 via capstone's other modes), a dynamic-analysis face behind a
separate sandboxed design that preserves the no-execution posture of this
backend, or an auto-laid-out graph view over the existing control-flow graph.
