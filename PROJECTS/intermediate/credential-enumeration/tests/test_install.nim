# ©AngelaMos | 2026
# test_install.nim
#
# install.sh as a provisioning step
#
# Runs the real installer on a copy of the sources with a throwaway HOME
# and the compiler that built this test. The installer has to exit 0,
# leave a binary that runs, add its directory to PATH once and say when
# the binary depends on the C library of this system. Stand-ins for nim
# and grep check that it explains a compiler it cannot use, also with the
# grep of macOS, which has no -P.
#
# Connects to:
#   homes.nim     - newHome, plant, ProjectDir
#   ../install.sh - through bash

{.used.}

import std/[os, osproc, strtabs, strutils, unittest]
import homes

proc newSources(home: string): string =
  result = home / "credential-enumeration"
  createDir(result)
  copyDir(ProjectDir / "src", result / "src")
  for name in ["install.sh", "config.nims", "credenum.nimble"]:
    copyFile(ProjectDir / name, result / name)

proc install(sources: string, tools: string): tuple[output: string, exitCode: int] =
  let env = newStringTable(
    {
      "HOME": sources.parentDir,
      "SHELL": "/bin/bash",
      "PATH": tools & ":" & getEnv("PATH"),
    }
  )
  execCmdEx("bash install.sh", env = env, workingDir = sources)

suite "install.sh":
  test "exits 0 and leaves a working binary on PATH":
    let home = newHome()
    let sources = newSources(home)
    writeFile(home / ".bashrc", "")
    for _ in 1 .. 2:
      let (output, exitCode) = install(sources, getCurrentCompilerExe().parentDir)
      checkpoint output
      check exitCode == 0
      check ("musl-gcc not found" in output) == (findExe("musl-gcc").len == 0)

    let installed = home / ".credenum/bin/credenum"
    let (version, exitCode) = execCmdEx(quoteShell(installed) & " --version")
    check exitCode == 0
    check version.startsWith("credenum ")
    check readFile(home / ".bashrc").count(".credenum/bin") == 1

  test "a compiler it cannot use is explained":
    let grep =
      "#!/bin/sh\n" &
      "case \"$1\" in -*P*) echo 'grep: invalid option -- P' >&2; exit 2 ;; esac\n" &
      "exec " & quoteShell(findExe("grep")) & " \"$@\"\n"
    for (nim, reason) in {
      "echo 'No installation has been chosen for nim-2.2.6'; exit 1":
        "No installation has been chosen",
      "echo 'not executable' >&2; exit 126": "not executable",
      "echo 'Nim Compiler Version 1.6.14 [MacOSX: arm64]'":
        "Nim 2.2+ required (found 1.6.14)",
    }:
      let home = newHome()
      home.plant("tools/nim", "#!/bin/sh\n" & nim & "\n", 0o755)
      home.plant("tools/grep", grep, 0o755)
      let (output, exitCode) = install(newSources(home), home / "tools")
      checkpoint output
      check exitCode == 1
      check reason in output
      check "Compiling" notin output
