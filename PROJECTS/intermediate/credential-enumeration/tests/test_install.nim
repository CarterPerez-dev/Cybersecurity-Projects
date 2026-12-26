# ©AngelaMos | 2026
# test_install.nim
#
# install.sh as a provisioning step
#
# Runs the real installer on a copy of the sources with a throwaway HOME.
# The first test builds with the compiler that built this test: the
# installer has to exit 0, leave a binary that runs and add its directory
# to PATH once. The others put stand-ins for nim and curl first on PATH.
# They check that a compiler it cannot use is named and replaced by a
# downloaded one, that a download with another checksum is refused, and
# that the line for PATH goes into a startup file the shell reads.
#
# Connects to:
#   homes.nim     - newHome, plant, ProjectDir
#   ../install.sh - through bash

{.used.}

import std/[os, osproc, sequtils, strtabs, strutils, unittest]
import homes

const
  StandInCompiler = """
#!/bin/sh
case "$1" in
  --version) echo 'Nim Compiler Version 2.4.4 [Linux: amd64]' ;;
  c)
    for arg; do case "$arg" in -o:*) out="${arg#-o:}" ;; esac; done
    printf '#!/bin/sh\necho credenum built by the stand-in\n' > "$out"
    chmod +x "$out" ;;
esac
"""
  BrokenCompilers = {
    "echo 'No installation has been chosen for nim-2.2.6'; exit 1":
      "No installation has been chosen",
    "echo 'not executable' >&2; exit 126": "not executable",
    "echo 'Nim Compiler Version 1.6.14 [Linux: amd64]'": "nim 1.6.14 is older than 2.2",
  }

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

proc setting(script: string, name: string): string =
  for line in script.splitLines:
    if line.startsWith(name & "="):
      return line.split('"')[1]

proc offerDownload(home: string, sources: string): string =
  ## Puts a curl first on PATH that hands out the stand-in compiler, and
  ## returns the checksum of the archive it hands out
  let root = "nim-" & readFile(sources / "install.sh").setting("NIM_VERSION")
  home.plant("mirror" / root / "bin/nim", StandInCompiler, 0o755)
  for dir in ["config", "lib"]:
    createDir(home / "mirror" / root / dir)
  let archive = home / "mirror/nim.tar.xz"
  discard execProcess(
    "tar", args = ["-C", home / "mirror", "-cJf", archive, root], options = {poUsePath}
  )
  home.plant("tools/curl", "#!/bin/sh\ncp " & quoteShell(archive) & " \"$4\"\n", 0o755)
  execProcess("sha256sum", args = [archive], options = {poUsePath}).split(' ')[0]

proc trust(sources: string, checksum: string) =
  let script = readFile(sources / "install.sh")
  writeFile(
    sources / "install.sh",
    script.multiReplace(
      ["NIM_SHA256_X64", "NIM_SHA256_ARM64"].mapIt((script.setting(it), checksum))
    ),
  )

suite "install.sh":
  test "exits 0 and leaves a working binary on PATH":
    let home = newHome()
    let sources = newSources(home)
    writeFile(home / ".bashrc", "")
    for _ in 1 .. 2:
      let (output, exitCode) = install(sources, getCurrentCompilerExe().parentDir)
      checkpoint output
      check exitCode == 0

    let installed = home / ".credenum/bin/credenum"
    let (version, exitCode) = execCmdEx(quoteShell(installed) & " --version")
    check exitCode == 0
    check version.startsWith("credenum ")
    check readFile(home / ".bashrc").count(".credenum/bin") == 1

  test "a compiler it cannot use is named and replaced for the build":
    for (nim, reason) in BrokenCompilers:
      let home = newHome()
      let sources = newSources(home)
      home.plant("tools/nim", "#!/bin/sh\n" & nim & "\n", 0o755)
      sources.trust(offerDownload(home, sources))
      let (output, exitCode) = install(sources, home / "tools")
      checkpoint output
      check exitCode == 0
      check reason in output
      check "credenum built by the stand-in" in output

  test "a download with another checksum is refused":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", "#!/bin/sh\nexit 1\n", 0o755)
    discard offerDownload(home, sources)
    let (output, exitCode) = install(sources, home / "tools")
    checkpoint output
    check exitCode == 1
    check "does not match its checksum" in output
    check "install failed" in output
    check not dirExists(home / ".credenum")

  test "a new terminal and a new login find it in a home without .bashrc":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 0
    let env = newStringTable({"HOME": home, "PATH": "/usr/bin:/bin"})
    for shell in ["-ic", "-lc"]:
      let found = execProcess(
        "bash", args = [shell, "command -v credenum"], env = env, options = {poUsePath}
      )
      check found.strip() == home / ".credenum/bin/credenum"

  test "an account without .bashrc keeps its .profile in effect":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    writeFile(home / ".profile", "")
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 0
    check ".credenum/bin" in readFile(home / ".profile")
    check not fileExists(home / ".bash_profile")
