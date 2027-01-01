# ©AngelaMos | 2026
# test_cli.nim
#
# The built binary: arguments, output, exit codes, report file and limits
#
# Runs bin/credenum the way a user or a CI job does. Checks that every
# mistake on the command line stops the run with exit code 2, that short
# and long options take their value in each usual form, that dry runs
# and verbose reports name the paths, that no file name can control the
# terminal, that the exit code separates clean, exposed and incomplete
# scans, that the report file is private and never lost silently, and
# that no file in a scanned home can block the scan, stall it for longer
# than the time limit of homes.nim, or exhaust its memory.
#
# Connects to:
#   homes.nim     - newHome, plant, runCli
#   harvester.nim - through the binary

{.used.}

import std/[json, os, sequtils, strutils, unicode, unittest]
from std/posix import geteuid, mkfifo, Mode, Off, truncate, umask
import homes

const
  MemoryLimit = "ulimit -v 400000; "
  Megabyte = 1024 * 1024
  Clean = 0
  Exposed = 1
  Incomplete = 2

let unprivileged = geteuid() != 0

proc homeWithKey(): string =
  result = newHome()
  result.plant(".ssh/id_ed25519", PlainKey)
  setMode(result / ".ssh", 0o700)

suite "command line mistakes":
  test "each one is named on stderr and exits 2 without a report":
    let home = homeWithKey()
    for args in [
      @["--target", home, "--modules", "shh,aws"],
      @["--target", home, "--modules", "ssh,typo"],
      @["--target", home, "--modules", ""],
      @["--target", home, "--modules", "ssh,"],
      @["--target", home, "--format", "jsn"],
      @["--target", home, "--formt", "json"],
      @["--target", home, "--quiet=yes"],
      @["--target", home / "missing"],
      @["--target", home / ".ssh/id_ed25519"],
      @["--target"],
      @["--target", "--quiet"],
      @["--target="],
      @["-t"],
      @["--targt", home],
      @[home],
      @["--target", home, "-x"],
    ]:
      let run = runCli(args)
      checkpoint args.join(" ") & "\n" & run.output & run.errors
      check run.exitCode == Incomplete
      check run.output == ""
      check run.errors.startsWith("credenum: ")

  test "a home that cannot be entered is refused":
    if not unprivileged:
      skip()
    else:
      let home = homeWithKey()
      setMode(home, 0o000)
      let run = runCli(["--target", home])
      setMode(home, 0o700)
      check run.exitCode == Incomplete
      check "Permission denied" in run.errors

suite "option forms":
  test "long and short options take the next argument or an attached value":
    let home = homeWithKey()
    for args in [
      @["--target", home, "--modules", "ssh", "--format", "json"],
      @["--target=" & home, "--modules=ssh", "--format=json"],
      @["--target:" & home, "--modules:ssh", "--format:json"],
      @["-t", home, "-m", "ssh", "-f", "json"],
      @["-t" & home, "-mssh", "-fjson"],
      @["-t:" & home, "-m=ssh", "-f:json"],
      @["--Target", home, "--Quiet", "--MODULES", "SSH", "--Format", "JSON"],
      @["-qt", home, "-m", "ssh", "-f", "json"],
    ]:
      let run = runCli(args)
      checkpoint args.join(" ") & "\n" & run.output & run.errors
      check run.exitCode == Exposed
      let metadata = parseJson(run.output)["metadata"]
      check metadata["target"].getStr == home
      check metadata["modules"].mapIt(it.getStr) == @["ssh"]

  test "-o and -e take a separate value too":
    let home = homeWithKey()
    let report = sandbox / "short_option.json"
    check runCli(["-t", home, "-o", "short_option.json"], sandbox).exitCode == Exposed
    check parseFile(report)["summary"]["high"].getInt == 1
    check runCli(["-t", home, "-e", ".ssh"]).exitCode == Clean

  test "switches have a short form":
    let home = homeWithKey()
    for (short, long) in {"-h": "--help", "-d": "--dry-run"}:
      checkpoint long
      check runCli(["-t", home, short]).output == runCli(["-t", home, long]).output
    check "Target:" notin runCli(["-t", home, "-q"]).output
    check "BROWSER" in runCli(["-t", home, "-v"]).output

  test "a module that is named twice runs once":
    let run = runCli(["-t", homeWithKey(), "-m", "ssh,SSH, ssh", "-f", "json"])
    let report = parseJson(run.output)
    check report["metadata"]["modules"].mapIt(it.getStr) == @["ssh"]
    check report["summary"]["high"].getInt == 1

  test "--help lists every module":
    let help = runCli(["--help"]).output
    check "browser,ssh,cloud,history,keyring,git,apptoken" in help

  test "the target is made absolute, so absolute excludes match it":
    let home = newHome()
    home.plant("projects/legacy/.env", "A=1\n")
    let run = runCli(
      ["--target", ".", "--format", "json", "--exclude", home / "projects/legacy"], home
    )
    let report = parseJson(run.output)
    check report["metadata"]["target"].getStr == home
    check report["summary"]["medium"].getInt == 0

  test "blanks and slashes around exclude entries are ignored":
    let home = newHome()
    home.plant("projects/legacy/.env", "A=1\n")
    home.plant("projects/other/.env", "A=1\n")
    let run =
      runCli(["--target", home, "--exclude", " legacy/, other", "--format", "json"])
    check parseJson(run.output)["summary"]["medium"].getInt == 0

  test "an exclude entry may be written with dots and doubled slashes":
    let home = newHome()
    home.plant("projects/legacy/.env", "A=1\n")
    for entry in [
      "./projects/legacy",
      "projects//legacy",
      "projects/./legacy/.",
      "projects/old/../legacy",
      home & "//projects/legacy/",
      home / "projects" & "/../projects/legacy",
    ]:
      let run = runCli(["--target", home, "--exclude", entry, "--format", "json"])
      checkpoint entry
      check parseJson(run.output)["summary"]["medium"].getInt == 0

suite "scan paths":
  const Paths = [
    ".ssh", ".aws/credentials", ".config/google-chrome", ".bash_history", "**/.env",
    "**/*.kdbx", ".git-credentials", ".docker/config.json",
  ]

  test "--dry-run and --verbose list them for every module":
    let home = newHome()
    for option in ["--dry-run", "--verbose"]:
      let run = runCli(["--target", home, option])
      check run.exitCode == Clean
      for path in Paths:
        checkpoint option & " " & path
        check home / path in run.output

  test "only the chosen modules are listed, without excluded paths":
    let home = newHome()
    for option in ["--dry-run", "--verbose"]:
      let output = runCli(
        ["-t", home, "-m", "cloud,git", "-e", ".aws/credentials,.kube", option]
      ).output
      checkpoint option
      check home / ".aws/config" in output
      check home / ".gitconfig" in output
      check home / ".aws/credentials" notin output
      check home / ".kube" notin output
      check home / ".ssh" notin output

  test "a normal run lists findings only":
    let home = homeWithKey()
    let line = "scanned " & home / ".ssh"
    check line in runCli(["--target", home, "--verbose"]).output
    check line notin runCli(["--target", home]).output

suite "text from the scanned home on the terminal":
  const
    Hostile = {
      "up\e[40A\e[J": "up\\x1B[40A\\x1B[J",
      "title\e]0;owned\a": "title\\x1B]0;owned\\x07",
      "c1\u009B2J": "c1\\xC2\\x9B2J",
      "rub\x7Fout": "rub\\x7Fout",
      "bidi\u202Egpj.exe\u2066": "bidi\\xE2\\x80\\xAEgpj.exe\\xE2\\x81\\xA6",
      "line\nbreak\tand\rreturn": "line\\x0Abreak\\x09and\\x0Dreturn",
      "raw\xE9byte": "raw\\xE9byte",
    }
    Harmless = "caf\u00E9 \u00C0\u041F\u65E5\u672C\u{20BB7}"

  proc withoutColors(output: string): string =
    result = output.multiReplace(("\e[0m", ""), ("\e[1m", ""), ("\e[2m", ""))
    for color in 30 .. 37:
      result =
        result.multiReplace(("\e[" & $color & "m", ""), ("\e[1;" & $color & "m", ""))

  proc controls(output: string): seq[string] =
    for rune in output.withoutColors.runes:
      let code = rune.int
      if (code < 0x20 and code != '\n'.ord) or code in 0x7F .. 0x9F or
          code in 0x202A .. 0x202E or code in 0x2066 .. 0x2069:
        result.add(code.toHex(4))

  test "a file name cannot send control characters, whatever the format":
    let home = newHome()
    for (name, _) in Hostile:
      home.plant(name / ".env", "A=1\n")
    for format in ["terminal", "json", "both"]:
      let run = runCli(["--target", home, "--format", format])
      checkpoint format
      check run.output.controls.len == 0
    let terminal = runCli(["--target", home]).output
    for (_, shown) in Hostile:
      checkpoint shown
      check home / shown / ".env" in terminal

  test "neither can a setting, a secret, an error message or the target":
    let home = newHome() / "x\e[2J"
    home.plant(".gitconfig", "[credential]\n\thelper = \e]0;owned\a\n")
    home.plant(".bash_history", "export API_KEY=\e[2Jabcdef\n")
    home.plant(".docker/config.json", "{")
    for args in [
      @["--target", home],
      @["--target", home, "--dry-run"],
      @["--target", home, "--verbose"],
      @["--target", home / "missing"],
    ]:
      let run = runCli(args)
      checkpoint args.join(" ").escape & "\n" & run.output.escape & run.errors.escape
      check controls(run.output & run.errors).len == 0
      check "x\\x1B[2J" in run.output & run.errors

  test "readable names stay as they are":
    let home = newHome()
    home.plant(Harmless / ".env", "A=1\n")
    check home / Harmless / ".env" in runCli(["--target", home]).output

  test "the JSON report still holds the real name":
    for (name, shown) in Hostile:
      let home = newHome()
      home.plant(name / ".env", "A=1\n")
      let report = parseJson(runCli(["--target", home, "--format", "json"]).output)
      let path = report["modules"][3]["findings"][0]["path"].getStr
      checkpoint shown
      check path == home / (if validateUtf8(name) < 0: name else: shown) / ".env"

suite "exit codes":
  test "0 for a clean home, 1 for a HIGH finding":
    check runCli(["--target", newHome()]).exitCode == Clean
    check runCli(["--target", homeWithKey()]).exitCode == Exposed

  test "2 when a path could not be checked and nothing HIGH was found":
    if not unprivileged:
      skip()
    else:
      let home = newHome()
      home.plant(".aws/credentials", "[default]\n", 0o000)
      let run = runCli(["--target", home])
      check run.exitCode == Incomplete
      check "Permission denied" in run.output
      home.plant(".vault-token", "hvs.FAKE\n")
      check runCli(["--target", home]).exitCode == Exposed

  test "known files are still checked in a home that cannot be listed":
    if not unprivileged:
      skip()
    else:
      let home = newHome()
      home.plant(".git-credentials", "https://bob:hunter2@example.com\n", 0o644)
      setMode(home, 0o311)
      let run = runCli(["--target", home, "--format", "json"])
      setMode(home, 0o755)
      check run.exitCode == Exposed
      check parseJson(run.output)["summary"]["critical"].getInt == 1

suite "report file":
  test "only its owner can read it, also when it replaces an older one":
    discard umask(0o022)
    let home = homeWithKey()
    let path = sandbox / "report.json"
    for _ in 1 .. 2:
      discard runCli(["--target", home, "--format", "json", "--output", path])
      check getFilePermissions(path) == {fpUserRead, fpUserWrite}
      check parseFile(path)["summary"]["high"].getInt == 1
      writeFile(path, "older and longer\n".repeat(1000))
      setMode(path, 0o644)

  test "it is written next to the terminal report":
    let path = sandbox / "with_terminal.json"
    let run = runCli(["--target", homeWithKey(), "--output", path])
    check "SUMMARY" in run.output
    check parseFile(path)["summary"]["high"].getInt == 1

  test "a report that cannot be written is an error":
    let home = newHome()
    for (path, reason) in {
      "/missing/report.json": "No such file or directory",
      "/dev/full": "No space left on device",
    }:
      let run = runCli(["--target", home, "--format", "json", "--output", path])
      checkpoint path
      check run.exitCode == Incomplete
      check run.errors == "credenum: cannot write " & path & ": " & reason & "\n"

  test "a full disk behind a redirect is an error in every format":
    let home = newHome()
    for args in [
      @["--format", "json"],
      @["--format", "terminal"],
      @["--format", "both"],
      @["--quiet"],
      @["--dry-run"],
    ]:
      let run = runCli(@["--target", home] & args, redirect = "/dev/full")
      checkpoint args.join(" ")
      check run.exitCode == Incomplete
      check run.errors == "credenum: cannot write to stdout: No space left on device\n"

suite "limits":
  test "a FIFO does not block the scan":
    for path in [".ssh/agent", ".ssh/config", ".config/gcloud/key.json"]:
      let home = newHome()
      createDir((home / path).parentDir)
      doAssert mkfifo((home / path).cstring, 0o600.Mode) == 0
      checkpoint path
      check runCli(["--target", home]).exitCode in [Clean, Exposed]

  test "a long line does not stall the scan":
    for (path, content) in {
      ".bash_history": "KEY=$,".repeat(Megabyte div 6),
      ".bash_history": ("KEY=".repeat(16_000) & "\"a $B\"\n").repeat(16),
      ".bash_history": ("docker " & "-x mysql ".repeat(7280) & "\n").repeat(16),
      ".bash_history": ("docker exec " & "x exec ".repeat(9360) & "\n").repeat(16),
      ".bash_history": "$(".repeat(Megabyte div 2),
      ".bash_history": "\"a='".repeat(Megabyte div 4),
      ".python_history": "token=\"/".repeat(Megabyte div 8),
      ".kube/config": "a: {token: \"\", ".repeat(Megabyte div 15),
    }:
      let home = newHome()
      home.plant(path, content)
      let run = runCli(["--target", home])
      checkpoint path & " " & content[0 ..< 40]
      check run.exitCode in [Clean, Exposed]
      check "SUMMARY" in run.output

  test "large files do not exhaust memory":
    for (path, content) in {
      ".ssh/core": "",
      ".bash_history": "",
      ".zsh_history": "\n".repeat(48 * Megabyte),
      ".python_history": "a ".repeat(24 * Megabyte),
      ".local/share/fish/fish_history": "- cmd: " & "a ".repeat(15 * Megabyte),
      ".gitconfig": "[".repeat(48 * Megabyte),
      ".docker/config.json": "[" & "{},".repeat(Megabyte div 3 - 2) & "0]",
      ".docker/config.json": "[" & "{},".repeat(4 * Megabyte div 3) & "0]",
      ".kube/config": "[" & "{},".repeat(4 * Megabyte div 3) & "0]",
      ".mozilla/firefox/profiles.ini": "[Profile\nPath=p\n".repeat(Megabyte div 16),
      ".mozilla/firefox/profiles.ini":
        toSeq(1 .. 450_000).mapIt("Path=loop/" & $it).join("\n"),
      ".ssh/config": "StrictHostKeyChecking no\n".repeat(8 * Megabyte div 25),
    }:
      let home = newHome()
      for name in ["logins.json", "cookies.sqlite", "key4.db"]:
        home.plant(".mozilla/firefox/p" / name, "")
      createSymlink("loop", home / ".mozilla/firefox/loop")
      let file = home.plant(path, content)
      if content.len == 0:
        doAssert truncate(file.cstring, Off(1024 * Megabyte)) == 0
      let run =
        runCli(["--target", home, "--quiet", "--format", "both"], setup = MemoryLimit)
      checkpoint path & "\n" & run.output[0 ..< min(run.output.len, 2000)] & run.errors
      check run.errors == ""
      check run.exitCode in [Clean, Exposed, Incomplete]
      check "SUMMARY" in run.output
