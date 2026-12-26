<!-- ©AngelaMos | 2026 -->
<!-- 04-no-execution-posture.md -->

# No-Execution Security Posture Research

The single load-bearing security decision for the platform: the backend never
executes any binary. This document enumerates every engine operation and
confirms each is read-only static analysis, and records why patch grading is a
static diff rather than a behavioral test.

## The threat that this design removes

A naive "web app that analyzes binaries" invites users to upload arbitrary
executables that the server then runs or analyzes with tools that themselves
execute code. That path requires sandboxing untrusted native code (containers,
seccomp, resource limits, escape mitigation) and is a large, permanent attack
surface. The platform sidesteps it entirely:

- Challenge binaries are curated and pre-compiled by the author and shipped as
  static assets. Users do not upload binaries to run.
- Every operation the engine performs is reading and parsing bytes, not
  executing them.

If nothing is ever executed, there is no arbitrary-code-execution surface, no
sandbox to escape, and no resource-exhaustion path through a hostile binary.

## Every engine operation is read-only

| Operation | What it does | Executes target? |
|-----------|--------------|------------------|
| hex dump | read bytes, format offset/hex/ascii | no |
| ELF header parse | read fixed-offset fields from bytes | no |
| section walk | read the section header table | no |
| symbol table read | read `.symtab`/`.strtab` bytes | no |
| string extraction | scan bytes for printable runs | no |
| disassembly | capstone decodes bytes to mnemonics | no |
| patch verify | static byte diff of two buffers | no |

Disassembly is decoding, not running: capstone reads instruction bytes and
returns their textual form. It never transfers control to the decoded code.

## Patch grading without execution

The patching module asks the learner to change bytes to alter behavior (for the
sample, flip the `jne` gate so the unlock path always runs). The tempting way to
grade this is to run the patched binary and check its output. That would mean
executing learner-influenced bytes on the server. Rejected.

Instead, each patch challenge ships one known-good edit alongside the original: a
file offset and the bytes to write there. The loader applies it once, which gives
the known-good patched target. Grading is: apply the learner's submitted bytes at
the same offset to the original, then compare the two results with a static byte
diff. Equal means correct. The patched binary is never run. This grades the exact
skill (produce the right byte edit) with zero execution.

## Input constraints at the API boundary

The engine grades totally: a malformed submission is reported as wrong, never as
a crash. Size and range limits are enforced one step earlier, where untrusted
input enters, in `rveng/api/`. The numbers are in `limits.py`.

- Analysis routes accept a challenge id, never an arbitrary uploaded binary to
  analyze or run. The binary analyzed is always a curated challenge asset.
- The submit route accepts an answer: a value, a name, or a patched byte range.
  Submitted bytes are only ever diffed, never assembled into something executed.
- A request body over 64 KiB, an answer over 8192 characters and a function over
  64 KiB that is requested by name are each answered with 413. A session name over
  128 characters is answered with 422. A hex dump returns at most 4096 bytes,
  whatever length was asked for.
- A function requested by address, as in a stripped binary, has no known size to
  check. Its listing and its graph end at the first `ret`, or after 4096 bytes if
  none comes before that, and the answer does not say whether the function goes
  on. That number is the default of `disassemble_at` in `engine/disasm.py`.

## The standing rule

Any future feature that would require executing a binary (running a challenge to
observe behavior, an interactive debugger, dynamic analysis) is out of scope by
default. It may be reconsidered only with a separate design that preserves this
posture, most likely by moving execution to an isolated, disposable sandbox that
is explicitly not the analysis backend. Until then: the backend reads bytes, it
does not run them.

## Facts an adversarial check confirmed

- Enumerated every engine operation; all seven are read-only byte processing.
- Confirmed capstone disassembly is pure decoding with no control transfer to
  the target.
- Confirmed patch grading is achievable as a static diff against a known-good
  target, so the one operation that "sounds like" it needs execution does not.
