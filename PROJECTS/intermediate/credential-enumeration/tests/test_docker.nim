# ©AngelaMos | 2026
# test_docker.nim
#
# The integration test without Docker
#
# The image needs a network to build, so it is not built here. These tests cover what
# can go wrong before that: a file the Dockerfile copies but a fresh clone lacks
# because Git ignores it, fixtures that no longer match the checks, and checks that
# pass although nothing was found. Git is asked for the files it tracks or could add,
# so an ignored file is caught even if it exists here. One that was never added is
# not, and a copied folder passes if Git lists a single file in it. plant.sh and
# validate.sh run as they do in the image, with the built binary first on PATH.
#
# Connects to:
#   homes.nim               - newHome, binary, ProjectDir
#   tests/docker/Dockerfile - its COPY instructions
#   tests/docker/*.sh       - through bash

{.used.}

import std/[os, osproc, sequtils, strtabs, strutils, unittest]
import homes

const
  DockerDir = ProjectDir / "tests" / "docker"
  FailMark = "\e[0;31mx\e[0m"

proc run(script: string, dir: string): tuple[output: string, exitCode: int] =
  let env = newStringTable({"PATH": dir / "bin" & ":" & getEnv("PATH")})
  execCmdEx(
    "bash " & quoteShell(DockerDir / script) & " " & quoteShell(dir / "homes"),
    env = env,
  )

proc plantHomes(): string =
  result = newHome()
  createDir(result / "bin")
  createSymlink(binary, result / "bin/credenum")
  let planted = run("plant.sh", result)
  doAssert planted.exitCode == 0, planted.output

suite "integration test":
  test "a fresh clone has every file the image copies":
    let (files, exitCode) = execCmdEx(
      "git ls-files --cached --others --exclude-standard", workingDir = ProjectDir
    )
    if exitCode != 0:
      skip()
    else:
      for line in lines(DockerDir / "Dockerfile"):
        let words = line.splitWhitespace()
        if words.len < 3 or words[0] != "COPY" or words[1].startsWith("--from="):
          continue
        for source in words[1 .. ^2]:
          checkpoint source
          check files.splitLines().anyIt(
            it == source or (source.endsWith("/") and it.startsWith(source))
          )

  test "the checks match the planted homes":
    if findExe("ssh-keygen").len == 0:
      skip()
    else:
      let validation = run("validate.sh", plantHomes())
      checkpoint validation.output
      check validation.exitCode == 0

  test "every check fails for a home without credentials":
    if findExe("ssh-keygen").len == 0:
      skip()
    else:
      let dir = plantHomes()
      removeDir(dir / "homes/exposed")
      createSymlink(dir / "homes/harmless", dir / "homes/exposed")
      let validation = run("validate.sh", dir)
      let checks = readFile(DockerDir / "validate.sh").splitLines().countIt(
          it.startsWith("check ")
        )
      checkpoint validation.output
      check validation.exitCode == 1
      check checks > 0
      check validation.output.count(FailMark) >= checks
