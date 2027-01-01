# ©AngelaMos | 2026
# test_install.nim
#
# install.sh as a provisioning step
#
# Runs the real installer with a throwaway HOME, on a copy of the sources
# or piped into bash. The first test builds with the compiler that built
# this test: the installer has to exit 0, leave a binary that runs and add
# its directory to PATH once. The others put stand-ins for nim, curl, git
# and the package manager first on PATH. They check that a compiler it
# cannot use is named and replaced by a downloaded one, which is gone
# afterwards, that a download with another checksum is refused, that a
# clone without all its files is made again, that doas does for sudo, that
# --prefix names a directory, that directories of somebody else are named
# before anything is built, and that the line for PATH goes into a startup
# file the shell reads, or is shown if that cannot be written.
#
# Connects to:
#   homes.nim     - newHome, plant, ProjectDir
#   ../install.sh - through bash

{.used.}

import std/[algorithm, os, osproc, sequtils, strtabs, strutils, unittest]
from std/posix import geteuid
import homes

const
  Clone = ".cache/credenum-src"
  ProjectInClone = "PROJECTS/intermediate/credential-enumeration"
  SystemDirectories = "/usr/bin:/bin"
  OfSomebodyElse = "/usr"
  StoppedByCtrlC = 130
  KeepHome = "readonly HOME\n"
  LastLine = "main </dev/null\n"
  ShowFolders =
    "CACHE_DIR=\"$CACHE_DIR\" CONFIG_DIR=\"$CONFIG_DIR\" INSTALL_DIR=\"$INSTALL_DIR\" env\n"
  FolderVariables = ["XDG_CACHE_HOME", "XDG_CONFIG_HOME", "ZDOTDIR", "NIMBLE_DIR"]
  SeveralOwners =
    KeepHome & """
[() {
    case $1:${THEIRS-}: in
        !:*) shift; ! [ "$@"; return ;;
        -[Ow]*":$2:"*) return 1 ;;
    esac
    case $1:${SHARED-}: in -O*":$2:"*) return 1 ;; esac
    builtin [ "$@"
}
"""
  StandInStat = """
#!/bin/sh
for path; do :; done
case ":$THEIRS:$SHARED:" in *":$path:"*) echo "${OWNER:-root}"; exit ;; esac
PATH=/usr/bin:/bin
exec stat "$@"
"""
  StandInChown = """
#!/bin/sh
printf '%s\n' "$@"
"""
  Belongs = "belongs to $1; run this $2 or choose another directory with --prefix"
  Nameless =
    "belongs to somebody without a name on this system; " &
    "choose another directory with --prefix"
  CannotInstall =
    "  x cannot write to $1; choose another directory with --prefix\nx install failed\n"
  StandInCompiler = """
#!/bin/sh
case "$1" in
  --version) echo 'Nim Compiler Version 2.4.4 [Linux: amd64]' ;;
  c)
    config="$HOME/.config/nim/nim.cfg"
    for arg; do
      case "$arg" in
        -o:*) out="${arg#-o:}" ;;
        --nimcache:*) cache="${arg#--nimcache:}" ;;
        --skipUserCfg) config=/no/such/config ;;
      esac
    done
    [ -f "$arg" ] && [ -d "$TMPDIR" ] && [ ! -e "$config" ] || exit 1
    [ ! -e "$cache/of another compiler" ] || exit 1
    printf '#!/bin/sh\necho credenum built by the stand-in\n' > "$out"
    [ ! -e src/update ] || cat src/update >> "$out"
    chmod +x "$out" ;;
esac
"""
  FailingCompiler = """
#!/bin/sh
[ "$1" = c ] || { echo 'Nim Compiler Version 2.4.4 [Linux: amd64]'; exit; }
for arg; do case "$arg" in --nimcache:*) cache="${arg#--nimcache:}" ;; esac; done
mkdir -p "$cache" && : > "$cache/of another compiler"
exit 1
"""
  CurlOfASnap = """
#!/bin/sh
write_out=200
while [ $# -gt 1 ]; do
  case "$1" in -o) exit 23 ;; -w) write_out="$2"; shift ;; esac
  shift
done
trap 'printf %s "$write_out"' EXIT
"""
  StandInGit = """
#!/bin/sh
[ -d "$PWD" ] || exit 128
project=PROJECTS/intermediate/credential-enumeration
case "$*" in *" pull "*) echo 'echo with an update' > "$2/$project/src/update" ;; esac
case "$NO_SPARSE_CLONES$*" in yes*" sparse-checkout "*) exit 1 ;; esac
[ "$1" = clone ] || exit 0
for folder; do :; done
[ ! -e "$folder" ] || exit 128
case "$*" in *" --sparse "*) ;; *) mkdir -p "$folder/PROJECTS/beginner" ;; esac
case "$*" in *" core.autocrlf=false "*) end= ;; *) end='\r' ;; esac
mkdir -p "$folder/.git" "$folder/$project/src"
printf "version$end\n" > "$folder/$project/credenum.nimble"
: > "$folder/$project/src/harvester.nim"
"""
  InterruptedGit =
    StandInGit.replace(": > \"$folder/$project/src/harvester.nim\"", "kill -KILL $PPID")
  StandInId = """
#!/bin/sh
case "$1" in -un) echo owner ;; UNKNOWN) exit 1 ;; *) echo 1000 ;; esac
"""
  IdOfRoot = """
#!/bin/sh
case "$1" in -un) echo root ;; UNKNOWN) exit 1 ;; *) echo 0 ;; esac
"""
  StandInDoas = """
#!/bin/sh
echo "$*" >> "$HOME/doas.log"
exec "$@"
"""
  StandInGetent = """
#!/bin/sh
[ "$*" = "passwd newcomer" ] || exit 2
echo "newcomer:x:1001:1001::${0%/home/tools/*}/newcomer:/bin/bash"
"""
  TakesCtrlCForItself = "trap '' INT; kill -INT 0\n"
  CompilerThatTakesCtrlC =
    StandInCompiler & "[ \"$1\" = --version ] && exit\n" & TakesCtrlCForItself
  DoasAtItsPassword =
    "#!/bin/sh\necho \"$*\" >> \"$HOME/doas.log\"\n" & TakesCtrlCForItself & "exit 1\n"
  StandInZsh = """
#!/bin/sh
echo "a greeting of .zshenv"
ZDOTDIR="$HOME/settings of zsh"
eval "$2"
"""
  StandInJust = """
#!/bin/sh
[ -f credenum.nimble ]
"""
  StoppedRm = """
#!/bin/sh
kill $$
PATH=/usr/bin:/bin
exec rm "$@"
"""
  StoppingCompiler = """
#!/bin/sh
if [ "$1" = --version ]; then
  echo 'Nim Compiler Version 2.4.4 [Linux: amd64]'
else
  kill -"$SIGNAL" $PPID
fi
"""
  SignalBeforeTrap =
    KeepHome & """
trap() {
  if [ -d "${TMPDIR:-}" ]; then unset -f trap; kill -"$SIGNAL" $$; fi
  builtin trap "$@"
}
"""
  CutOffCopy = """
#!/bin/sh
for copy; do :; done
echo part > "$copy"
"""
  StandInGcc = """
#!/bin/sh
cat > /dev/null
"""
  Packages = """
#!/bin/sh
echo 'Reading package lists...'
for package; do
  [ ! -e "$HOME/$package" ] || cp "$HOME/$package" "$HOME/tools/${package%-utils}"
done
"""
  FishLine = "contains -- \"$1\" $$PATH; or set -gx PATH \"$1\" $$PATH"
  SystemTools = [
    "basename", "bash", "cat", "chmod", "cp", "cut", "date", "dirname", "du", "grep",
    "head", "install", "mkdir", "mktemp", "mv", "rm", "sed", "sha256sum", "sort", "tar",
    "uname", "xz",
  ]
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

proc newMachine(): string =
  result = newHome()
  createDir(result / "tools")
  for tool in SystemTools:
    createSymlink(findExe(tool), result / "tools" / tool)
  result.plant("tools/id", StandInId, 0o755)

proc run(
    command: string, home: string, tools: string, settings: openArray[(string, string)]
): tuple[output: string, exitCode: int] =
  let env = newStringTable(
    {
      "HOME": home,
      "SHELL": "/bin/bash",
      "PATH": tools & ":" & SystemDirectories,
      "CDPATH": ".",
      "BASH_ENV": sandbox.plant("keep-home", KeepHome),
    }
  )
  for (name, value) in settings:
    env[name] = value
  execCmdEx(findExe("setsid") & " --wait " & command, env = env, workingDir = home)

proc install(
    sources: string,
    tools: string,
    args = "",
    settings: openArray[(string, string)] = [],
): tuple[output: string, exitCode: int] =
  ## Runs the installer of the sources from the directory above them. With
  ## CDPATH set, bash prints where a `cd` to such a relative path went.
  let script = quoteShell(sources.extractFilename / "install.sh")
  run("bash " & script & " " & args, sources.parentDir, tools, settings)

proc installPiped(
    home: string, args = "", settings: openArray[(string, string)] = []
): tuple[output: string, exitCode: int] =
  let script = quoteShell(ProjectDir / "install.sh")
  run("bash -s -- " & args & " < " & script, home, home / "tools", settings)

proc runInsteadOfInstalling(
    commands: string,
    home: string,
    args: string,
    settings: openArray[(string, string)],
    shell = "bash",
): string =
  var script = readFile(ProjectDir / "install.sh")
  doAssert script.endsWith(LastLine)
  script.removeSuffix(LastLine)
  let changed = quoteShell(home.plant("changed.sh", script & commands))
  let (output, exitCode) =
    run(shell & " " & changed & " " & args, home, home / "tools", settings)
  doAssert exitCode == 0, output
  output

proc realHome(): string =
  execProcess("bash", args = ["-c", "unset HOME; echo ~"], options = {poUsePath}).strip

proc ownerOf(path: string): string =
  execProcess("stat", args = ["-Lc", "%U", path], options = {poUsePath}).strip

proc leaveToSomebodyElse(
    machine: string, directories: openArray[string], variable = "THEIRS"
): seq[(string, string)] =
  for directory in directories:
    createDir(directory)
  machine.plant("tools/stat", StandInStat, 0o755)
  machine.plant("tools/chown", StandInChown, 0o755)
  @{
    "BASH_ENV": machine.plant("several-owners", SeveralOwners),
    variable: directories.join(":"),
  }

proc setting(script: string, name: string): string =
  for line in script.splitLines:
    if line.startsWith(name & "="):
      return line.split('"')[1]

proc offerDownload(home: string, sources: string, compiler = StandInCompiler): string =
  ## Puts a curl first on PATH that hands out the stand-in compiler, and
  ## returns the checksum of the archive it hands out
  let root = "nim-" & readFile(sources / "install.sh").setting("NIM_VERSION")
  home.plant("mirror" / root / "bin/nim", compiler, 0o755)
  for dir in ["config", "lib"]:
    createDir(home / "mirror" / root / dir)
  let archive = home / "mirror/nim.tar.xz"
  discard execProcess(
    "tar", args = ["-C", home / "mirror", "-cJf", archive, root], options = {poUsePath}
  )
  home.plant("tools/curl", CurlOfASnap & "cat " & quoteShell(archive) & "\n", 0o755)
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

  test "a compiler that fails is replaced for the build":
    for (nim, config) in {FailingCompiler: "", StandInCompiler: "cc = clang\n"}:
      let home = newHome()
      let sources = newSources(home)
      home.plant("tools/nim", nim, 0o755)
      home.plant("tools/just", StandInJust, 0o755)
      sources.trust(offerDownload(home, sources))
      if config != "":
        home.plant(".config/nim/nim.cfg", config)
      let (output, exitCode) = install(sources, home / "tools")
      checkpoint output
      check exitCode == 0
      check "  ! the build with your Nim failed; trying again with one for this " &
        "build only\n" in output
      check "credenum built by the stand-in" in output
      check "dev commands" notin output
      check toSeq(walkDir(home / ".cache")).len == 0

  test "a downloaded compiler that fails as well ends it":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", FailingCompiler, 0o755)
    sources.trust(offerDownload(home, sources, FailingCompiler))
    let (output, exitCode) = install(sources, home / "tools")
    checkpoint output
    check exitCode == 1
    check output.endsWith("  x the build failed\nx install failed\n")
    check not dirExists(home / ".credenum")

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

  test "a downloaded compiler stays out of /tmp and is gone afterwards":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", "#!/bin/sh\nexit 1\n", 0o755)
    home.plant("tools/just", StandInJust, 0o755)
    sources.trust(offerDownload(home, sources))
    let (output, exitCode) =
      install(sources, home / "tools", settings = {"TMPDIR": "/no/such/folder"})
    checkpoint output
    check exitCode == 0
    check toSeq(walkDir(home / ".cache")).len == 0
    check "dev commands" notin output

  test "whoever has a compiler is told where the recipes are":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/just", StandInJust, 0o755)
    let (output, exitCode) = install(sources, home / "tools")
    checkpoint output
    check exitCode == 0
    check "cd " & sources & " && just" in output

  test "the recipes are not mentioned where just cannot read them":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/just", "#!/bin/sh\nexit 1\n", 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 0
    check "dev commands" notin output

  test "a relative cache directory is taken from where it starts":
    for caller in ["USER", "SUDO_USER"]:
      let home = newHome()
      home.plant("tools/nim", StandInCompiler, 0o755)
      let settings = {"XDG_CACHE_HOME": "cache", caller: "newcomer"}
      let (output, exitCode) =
        install(newSources(home), home / "tools", settings = settings)
      checkpoint output
      check exitCode == 0
      check dirExists(home / "cache")
      check toSeq(walkDir(home / "cache")).len == 0

  test "a cache directory that cannot be written is named":
    let home = newHome()
    writeFile(home / ".cache", "")
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 1
    check "cannot write to " & home / ".cache" & "; give the folder back" in output

  test "directories of the home that it needs back are named in one command":
    for (theirs, owner, whose, tool, needed) in [
      (".credenum", "root", "root", "sudo", ".credenum"),
      (".cache", "root", "root", "sudo", ".cache"),
      (
        ".credenum .credenum/bin .cache .cache/credenum-src", "root", "root", "sudo",
        ".credenum .cache",
      ),
      (
        ".cache/credenum-src .credenum", "root", "root", "doas",
        ".credenum .cache/credenum-src",
      ),
      (Clone & "/.git/objects/.theirs", "root", "somebody else", "sudo", Clone),
      (".credenum", "UNKNOWN", "somebody else", "sudo", ".credenum"),
      (".credenum", "root", "root", "", ".credenum"),
    ]:
      let machine = newMachine()
      let home = machine / "my home"
      createDir(home / Clone)
      if tool != "":
        machine.plant("tools/" & tool, StandInDoas, 0o755)
      var settings =
        machine.leaveToSomebodyElse(theirs.splitWhitespace.mapIt(home / it))
      settings.add({"HOME": home, "PATH": machine / "tools", "OWNER": owner})
      let (output, exitCode) = installPiped(machine, settings = settings)
      checkpoint output
      check exitCode == 1

      let asked =
        "  x parts of your home belong to " & whose &
        ". Run this installer again after:  " & (if tool == "": "as root:" else: tool) &
        " "
      let said = output.split(asked, maxsplit = 1)
      require said.len == 2
      let command = quoteShell(said[1].splitLines[0])
      let given = run("bash -c " & command, machine, machine / "tools", [])
      let paths = needed.splitWhitespace.mapIt(home / it)
      check given.output == (@["-R", "owner"] & paths).join("\n") & "\n"

  test "directories that it can do without do not stop it":
    for (directory, isPiped, variable) in [
      (Clone, false, "THEIRS"),
      (Clone / ProjectInClone / "bin", true, "THEIRS"),
      (".cache/other", true, "THEIRS"),
      (".cache", true, "SHARED"),
      (Clone / ".git/objects", true, "SHARED"),
    ]:
      let home = newHome()
      home.plant("tools/nim", StandInCompiler, 0o755)
      home.plant("tools/git", StandInGit, 0o755)
      home.plant(Clone / ProjectInClone / "credenum.nimble", "")
      home.plant(Clone / ProjectInClone / "src/harvester.nim", "")
      home.plant(Clone / ".git/read-only", "", 0o400)
      createSymlink(OfSomebodyElse, home / Clone / ".git/link")
      let settings = home.leaveToSomebodyElse([home / directory], variable)
      let (output, exitCode) =
        if isPiped:
          installPiped(home, settings = settings)
        else:
          install(newSources(home), home / "tools", settings = settings)
      checkpoint output
      check exitCode == 0

  test "a link is not named, because chown does not follow it":
    let home = newMachine()
    let link = home / ".credenum"
    createDir(home / "elsewhere")
    createSymlink(home / "elsewhere", link)
    var settings = home.leaveToSomebodyElse([link])
    settings.add(("PATH", home / "tools"))
    let (output, exitCode) = installPiped(home, settings = settings)
    checkpoint output
    check exitCode == 1
    check CannotInstall % [link / "bin"] in output

  test "nobody is told to use sudo because the home is not theirs":
    let home = newMachine()
    var settings = home.leaveToSomebodyElse([home])
    settings.add(("PATH", home / "tools"))
    let (output, exitCode) = installPiped(home, settings = settings)
    checkpoint output
    check exitCode == 1
    check CannotInstall % [home / ".credenum/bin"] in output

  test "it cleans up even when it is stopped twice":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/rm", StoppedRm, 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 0
    check toSeq(walkDir(home / ".cache")).len == 0

  test "it cleans up when the same signal comes twice in a row":
    for (signal, status) in {"HUP": 129, "INT": StoppedByCtrlC, "TERM": 143}:
      let home = newHome()
      home.plant("tools/nim", StoppingCompiler, 0o755)
      let settings =
        {"SIGNAL": signal, "BASH_ENV": home.plant("signal", SignalBeforeTrap)}
      let (output, exitCode) =
        install(newSources(home), home / "tools", settings = settings)
      checkpoint output
      check exitCode == status
      check toSeq(walkDir(home / ".cache")).len == 0

  test "ctrl-c while git is installed starts no clone":
    let home = newMachine()
    home.plant("git", StandInGit, 0o755)
    home.plant("tools/doas", StandInDoas, 0o755)
    home.plant("tools/apt-get", Packages & TakesCtrlCForItself, 0o755)
    let (output, exitCode) = installPiped(home, settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == StoppedByCtrlC
    check toSeq(walkDir(home / ".cache")).len == 0

  test "ctrl-c while credenum is built installs nothing":
    let home = newHome()
    home.plant("tools/nim", CompilerThatTakesCtrlC, 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == StoppedByCtrlC
    check not dirExists(home / ".credenum")

  test "one ctrl-c at a password is enough":
    for missing in ["git", "gcc"]:
      let home = newMachine()
      home.plant("tools/doas", DoasAtItsPassword, 0o755)
      home.plant("tools/apt-get", Packages, 0o755)
      if missing != "git":
        home.plant("tools/git", StandInGit, 0o755)
      let (output, exitCode) = installPiped(home, settings = {"PATH": home / "tools"})
      checkpoint output
      check exitCode == StoppedByCtrlC
      check readFile(home / "doas.log") == "apt-get update -y\n"

  test "it builds the clone that it is started in":
    for start in ["exec bash -s < install.sh", "exec bash ../install.sh"]:
      let home = newHome()
      let sources = newSources(home)
      copyFile(sources / "install.sh", home / "install.sh")
      home.plant("tools/nim", StandInCompiler, 0o755)
      let script = "cd " & quoteShell(sources) & "; " & start
      let (output, exitCode) =
        run("bash -c " & quoteShell(script), home, home / "tools", [])
      checkpoint output
      check exitCode == 0
      check not dirExists(home / Clone)

  test "a clone is made although the directory it starts in is gone":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", StandInGit, 0o755)
    let installer = quoteShell(ProjectDir / "install.sh")
    let script = "mkdir gone; cd gone; rm -r ../gone; exec bash -s < " & installer
    let (output, exitCode) =
      run("bash -c " & quoteShell(script), home, home / "tools", [])
    checkpoint output
    check exitCode == 0
    check dirExists(home / Clone)

  test "an update builds what is new in the repository":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", StandInGit, 0o755)
    for isUpdate in [false, true]:
      let (output, exitCode) = installPiped(home)
      checkpoint output
      check exitCode == 0
      check ("with an update" in output) == isUpdate

  test "a clone that cannot be updated is built as it is":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", StandInGit, 0o755)
    check installPiped(home).exitCode == 0
    home.plant("tools/git", "#!/bin/sh\nexit 1\n", 0o755)
    let (output, exitCode) = installPiped(home)
    checkpoint output
    check exitCode == 0
    check "pull failed; using existing clone" in output

  test "a repository without the project is named":
    let home = newHome()
    let git = StandInGit.replace("credenum.nimble", "other.nimble")
    home.plant("tools/git", git, 0o755)
    let (output, exitCode) = installPiped(home)
    checkpoint output
    check exitCode == 1
    check "/Cybersecurity-Projects.git has no " & ProjectInClone & "\n" in output

  test "a clone that was interrupted is made again":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", InterruptedGit, 0o755)
    check installPiped(home).exitCode != 0
    home.plant("tools/git", StandInGit, 0o755)
    let (output, exitCode) = installPiped(home)
    checkpoint output
    check exitCode == 0
    check not dirExists(home / Clone / "PROJECTS/beginner")

  test "a clone without the project is made again":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", StandInGit, 0o755)
    createDir(home / Clone / ".git")
    let (output, exitCode) = installPiped(home)
    checkpoint output
    check exitCode == 0

  test "a clone in which the project was renamed is kept":
    let home = newHome()
    let mine = home.plant(Clone / ProjectInClone / "my-scanner.nimble", "")
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/git", "#!/bin/sh\nexit 128\n", 0o755)
    check installPiped(home).exitCode == 1
    check fileExists(mine)

    home.plant("tools/git", StandInGit, 0o755)
    let (output, exitCode) = installPiped(home)
    checkpoint output
    check exitCode == 0
    let kept = toSeq(walkDirs(home / Clone & ".*"))
    require kept.len == 1
    check fileExists(kept[0] / ProjectInClone / "my-scanner.nimble")
    check home / Clone & " is incomplete or was changed. It is kept as " & kept[0] &
      ", and a new clone takes its place\n" in output

  test "a clone gets the line ends of the repository":
    for wholeOnly in ["", "yes"]:
      let home = newHome()
      home.plant("tools/nim", StandInCompiler, 0o755)
      home.plant("tools/git", StandInGit, 0o755)
      let (output, exitCode) =
        installPiped(home, settings = {"NO_SPARSE_CLONES": wholeOnly})
      checkpoint output
      check exitCode == 0
      check readFile(home / Clone / ProjectInClone / "credenum.nimble") == "version\n"

  test "doas installs the packages where there is no sudo":
    let home = newMachine()
    home.plant("git", StandInGit, 0o755)
    home.plant("gcc", StandInGcc, 0o755)
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/doas", StandInDoas, 0o755)
    home.plant("tools/apt-get", Packages, 0o755)
    let (output, exitCode) = installPiped(home, settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == 0
    for packages in ["git ca-certificates", "gcc libc6-dev"]:
      check "apt-get install -y --no-install-recommends " & packages & "\n" in
        readFile(home / "doas.log")

  test "package lists that cannot be renewed do not stop it":
    let home = newMachine()
    home.plant("gcc", StandInGcc, 0o755)
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/doas", StandInDoas, 0o755)
    let refusal = "[ \"$1\" != update ] || exit 1\nfor package"
    home.plant("tools/apt-get", Packages.replace("for package", refusal), 0o755)
    let (output, exitCode) =
      install(newSources(home), home / "tools", settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == 0
    check "apt update had errors; continuing" in output

  test "another package that cannot be configured does not stop it":
    let home = newMachine()
    let sources = newSources(home)
    home.plant("gcc", StandInGcc, 0o755)
    home.plant("tools/apt-get", Packages & "exit 100\n", 0o755)
    sources.trust(offerDownload(home, sources))
    for (tool, package) in {"curl": "curl", "tar": "tar", "xz": "xz-utils"}:
      moveFile(home / "tools" / tool, home / package)
    let (output, exitCode) =
      install(sources, home / "tools", settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == 0
    check "credenum built by the stand-in" in output

  test "Alpine needs no package for the compiler":
    let home = newMachine()
    let sources = newSources(home)
    home.plant("tools/gcc", StandInGcc, 0o755)
    home.plant("tools/apk", "#!/bin/sh\nexit 1\n", 0o755)
    sources.trust(offerDownload(home, sources))
    let (output, exitCode) =
      install(sources, home / "tools", settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == 0
    check "credenum built by the stand-in" in output

  test "what the download needs is installed first where it is missing":
    let home = newMachine()
    let sources = newSources(home)
    home.plant("tools/gcc", StandInGcc, 0o755)
    home.plant("tools/apt-get", Packages, 0o755)
    sources.trust(offerDownload(home, sources))
    for tool in ["curl", "tar"]:
      moveFile(home / "tools" / tool, home / tool)
    let (output, exitCode) =
      install(sources, home / "tools", settings = {"PATH": home / "tools"})
    checkpoint output
    check exitCode == 0
    check "credenum built by the stand-in" in output

  test "--prefix takes a directory below the home directory":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) =
      install(newSources(home), home / "tools", "'--prefix=~/my tools'")
    checkpoint output
    check exitCode == 0
    check fileExists(home / "my tools/credenum")
    check home / "my tools:$PATH" in readFile(home / ".bashrc")

  test "--prefix takes the home directory itself":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools", "'--prefix=~'")
    checkpoint output
    check exitCode == 0
    check fileExists(home / "credenum")

  test "a slash at the end of --prefix adds no second line":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", StandInCompiler, 0o755)
    for directory in ["bin", "bin/"]:
      let (output, exitCode) = install(sources, home / "tools", "--prefix " & directory)
      checkpoint output
      check exitCode == 0
    check readFile(home / ".bashrc").count("export PATH=") == 1

  test "a --prefix that is of no use is named":
    let home = newHome()
    let sources = newSources(home)
    let mine = home.plant("tools/credenum/mine.txt", "")
    home.plant("tools/nim", StandInCompiler, 0o755)
    writeFile(home / "file", "")
    for (directory, problem) in {
      "file": "cannot write to " & home / "file",
      "tools": home / "tools/credenum" & " is a folder",
    }:
      let (output, exitCode) = install(sources, home / "tools", "--prefix " & directory)
      checkpoint output
      check exitCode == 1
      check problem & "; choose another directory" in output
    check toSeq(walkDirRec(home / "tools/credenum")) == [mine]
    check not dirExists(home / ".cache")

  test "a credenum that works stays when the new one is of no use":
    for (tool, script, reason) in [
      (
        "nim",
        StandInCompiler.replace("echo credenum", "exit 126; echo"),
        "the new credenum does not start, so it was not installed",
      ),
      ("install", CutOffCopy & "exit 1\n", ".credenum/bin; choose another directory"),
      ("install", CutOffCopy & "kill $PPID\n", "install failed"),
    ]:
      let home = newHome()
      let sources = newSources(home)
      home.plant("tools/nim", StandInCompiler, 0o755)
      check install(sources, home / "tools").exitCode == 0
      home.plant("tools" / tool, script, 0o755)
      let (output, exitCode) = install(sources, home / "tools")
      checkpoint output
      check exitCode != 0
      check reason in output
      let installed = home / ".credenum/bin/credenum"
      check toSeq(walkDirRec(home / ".credenum")) == [installed]
      check execProcess(installed) == "credenum built by the stand-in\n"

  test "a directory that is on the PATH is not added":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let path = home / "tools" & ":" & SystemDirectories & ":" & home / ".credenum/bin"
    let (output, exitCode) =
      install(newSources(home), home / "tools", settings = {"PATH": path})
    checkpoint output
    check exitCode == 0
    check home / ".credenum/bin" & " already on PATH" in output
    check "still runs" notin output
    check not fileExists(home / ".bashrc")

  test "--prefix without a directory is refused":
    let home = newHome()
    let sources = newSources(home)
    for args in ["--prefix", "--prefix=", "--prefix ''"]:
      let (output, exitCode) = install(sources, home / "tools", args)
      checkpoint output
      check exitCode == 1
      check "--prefix needs a directory" in output

  test "a startup file that cannot be written is named with its line":
    for (shell, files, nextStep) in [
      ("bash", @[".bashrc", ".profile"], "add that line and open a new one"),
      ("sh", @[".profile"], "add that line and log in again"),
      ("ash", @[".profile"], "add that line and log in again"),
      ("dash", @[".profile"], "add that line and log in again"),
      ("ksh93", @[".profile"], "add that line and log in again"),
      ("mksh", @[".profile"], "add that line and log in again"),
    ]:
      let home = newHome()
      home.plant("tools/nim", StandInCompiler, 0o755)
      for file in files:
        createDir(home / file)
      let (output, exitCode) =
        install(newSources(home), home / "tools", settings = {"SHELL": "/bin/" & shell})
      checkpoint output
      check exitCode == 0
      for file in files:
        check "cannot write to " & home / file & ". Add this line to it yourself:  " &
          "export PATH=\"" & home / ".credenum/bin" & ":$PATH\"" in output
      check "yet; " & nextStep & ", or run:" in output

  test "a folder of fish that cannot be written does not stop it":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    writeFile(home / ".config", "")
    let (output, exitCode) =
      install(newSources(home), home / "tools", settings = {"SHELL": "/usr/bin/fish"})
    checkpoint output
    check exitCode == 0
    let line = FishLine % (home / ".credenum/bin")
    check "cannot write to " & home / ".config/fish/conf.d/credenum.fish" &
      ". Add this line to it yourself:  " & line & "\n" in output
    check "yet; add that line and open a new one, or run:" in output

  test "the settings of other shells are left to their user":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) =
      install(newSources(home), home / "tools", settings = {"SHELL": "/usr/bin/tcsh"})
    checkpoint output
    check exitCode == 0
    check "  ! add " & home / ".credenum/bin" &
      " to the front of the PATH in the settings of tcsh yourself\n" in output
    check "export PATH=" notin output
    check not fileExists(home / ".profile")

  test "zsh and fish get the line in the directory that they read":
    let home = newHome()
    let sources = newSources(home)
    home.plant("tools/nim", StandInCompiler, 0o755)
    for (shell, setting, file, line) in [
      ("zsh", "ZDOTDIR", ".zshrc", "export PATH=\"$1:$$PATH\""),
      ("fish", "XDG_CONFIG_HOME", "fish/conf.d/credenum.fish", FishLine),
    ]:
      let directory = home / shell
      createDir(directory)
      let (output, exitCode) = install(
        sources,
        home / "tools",
        settings = {"SHELL": "/usr/bin/" & shell, setting: directory},
      )
      checkpoint output
      check exitCode == 0
      check line % (home / ".credenum/bin") in readFile(directory / file).splitLines

  test "zsh is asked for a directory that it does not export":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    home.plant("tools/zsh", StandInZsh, 0o755)
    createDir(home / "settings of zsh")
    let (output, exitCode) =
      install(newSources(home), home / "tools", settings = {"SHELL": "/usr/bin/zsh"})
    checkpoint output
    check exitCode == 0
    check home / ".credenum/bin:$PATH" in readFile(home / "settings of zsh/.zshrc")

  test "nothing goes into a home that sudo kept":
    if geteuid() == 0:
      skip()
    else:
      for (variable, tool) in {"SUDO_USER": "sudo", "DOAS_USER": "doas"}:
        for args in ["", "'--prefix=~'"]:
          let home = newHome()
          home.plant("tools/id", StandInId, 0o755)
          let settings = {"HOME": OfSomebodyElse, variable: "newcomer"}
          let (output, exitCode) = installPiped(home, args, settings)
          checkpoint output
          check exitCode == 1
          check "run this as newcomer, without " & tool & "; it asks" in output
          check not dirExists(home / ".cache")

  test "it says at once who can write to a directory":
    for (owner, tool, variable, who) in [
      ("root", "sudo", "USER", Belongs % ["root", "with sudo"]),
      ("root", "doas", "USER", Belongs % ["root", "with doas"]),
      ("root", "", "USER", Belongs % ["root", "as root"]),
      ("deploy", "sudo", "USER", Belongs % ["deploy", "with sudo -u deploy"]),
      ("deploy", "", "USER", Belongs % ["deploy", "as deploy"]),
      ("deploy", "", "SUDO_USER", Belongs % ["deploy", "with sudo -u deploy"]),
      ("deploy", "", "DOAS_USER", Belongs % ["deploy", "with doas -u deploy"]),
      ("UNKNOWN", "sudo", "USER", Nameless),
      ("UNKNOWN", "sudo", "SUDO_USER", Nameless),
    ]:
      let machine = newMachine()
      let home = machine / "home"
      let directory = machine / "theirs/new"
      createDir(home)
      if variable != "USER":
        machine.plant("tools/id", IdOfRoot, 0o755)
      if tool != "":
        machine.plant("tools/" & tool, StandInDoas, 0o755)
      var settings = machine.leaveToSomebodyElse([machine / "theirs"])
      settings.add({"HOME": home, "PATH": machine / "tools"})
      settings.add({"OWNER": owner, variable: "newcomer"})
      let args = "--prefix " & quoteShell(directory)
      let (output, exitCode) = installPiped(machine, args, settings)
      checkpoint output
      check exitCode == 1
      check output.endsWith("  x " & directory & " " & who & "\nx install failed\n")
      check toSeq(walkDir(home)).len == 0

  test "nobody needs sudo for a directory of their own":
    for (variable, tool) in {"SUDO_USER": "sudo", "DOAS_USER": "doas"}:
      let home = newMachine()
      home.plant("tools/id", IdOfRoot, 0o755)
      var settings = home.leaveToSomebodyElse([home / "theirs"])
      settings.add({"OWNER": "newcomer", variable: "newcomer"})
      let (output, exitCode) = installPiped(home, "--prefix theirs/new", settings)
      checkpoint output
      check exitCode == 1
      check output.startsWith("  x run this as newcomer, without " & tool & "; it asks")

  test "the owner of a directory behind a link is named":
    if geteuid() == 0:
      skip()
    else:
      for (user, variable) in {IdOfRoot: "SUDO_USER", StandInId: "USER"}:
        let machine = newHome()
        createDir(machine / "home")
        machine.plant("tools/id", user, 0o755)
        createSymlink(OfSomebodyElse, machine / "link")
        let settings = {"HOME": machine / "home", variable: "newcomer"}
        let (output, exitCode) = installPiped(machine, "--prefix link", settings)
        checkpoint output
        check exitCode == 1
        check "  x " & machine / "link" & " belongs to " & ownerOf(OfSomebodyElse) &
          "; run this " in output

  test "directories that sudo kept are left for its own":
    if geteuid() == 0:
      skip()
    else:
      let mine = newHome()
      for (caller, user, home, place, instead) in [
        ("SUDO_USER", IdOfRoot, OfSomebodyElse, OfSomebodyElse, realHome()),
        ("DOAS_USER", IdOfRoot, OfSomebodyElse, OfSomebodyElse, realHome()),
        ("SUDO_USER", IdOfRoot, mine, OfSomebodyElse, mine),
        ("USER", IdOfRoot, mine, OfSomebodyElse, mine),
        ("SUDO_USER", IdOfRoot, mine, mine, ""),
        ("USER", StandInId, OfSomebodyElse, OfSomebodyElse, ""),
      ]:
        mine.plant("tools/id", user, 0o755)
        let directory = place / "not/there/yet"
        var settings = @{"BASH_ENV": "", "HOME": home, caller: "newcomer"}
        for name in FolderVariables:
          settings.add((name, directory))

        var expected = @["CACHE_DIR=" & instead & "/.cache"]
        expected.add("CONFIG_DIR=" & instead & "/.config")
        expected.add("HOME=" & instead)
        if instead == "":
          expected = FolderVariables.mapIt(it & "=" & directory)
          expected.add("CACHE_DIR=" & directory)
          expected.add("CONFIG_DIR=" & directory)
          expected.add("HOME=" & home)

        let shown =
          runInsteadOfInstalling(ShowFolders, mine, "--prefix tools", settings)
        checkpoint shown
        let names = @FolderVariables & @["CACHE_DIR", "CONFIG_DIR", "HOME"]
        check shown.splitLines.filterIt(it.split('=')[0] in names).sorted ==
          expected.sorted

  test "the home is found where nothing names it":
    for shell in ["env -u HOME bash", "env HOME= bash"]:
      let shown = runInsteadOfInstalling(
        ShowFolders, newHome(), "", {"BASH_ENV": ""}, shell
      ).splitLines
      check "HOME=" & realHome() in shown
      check "INSTALL_DIR=" & realHome() & "/.credenum/bin" in shown

  test "root keeps a directory that others can change off its own PATH":
    let machine = newHome()
    let home = machine / "home"
    let line = "export PATH=\"" & machine / "tools" & ":$PATH\"\n"
    machine.plant("home/tools/id", IdOfRoot, 0o755)
    machine.plant("home/tools/nim", StandInCompiler, 0o755)
    let args = "--prefix " & quoteShell(machine / "tools")
    let (output, exitCode) = install(newSources(home), home / "tools", args)
    checkpoint output
    check exitCode == 0
    if geteuid() == 0:
      check line in readFile(home / ".bashrc")
    else:
      check "  ! this terminal does not find credenum yet; add " & machine / "tools" &
        " to the PATH of whoever uses it, or run:\n\n      " & line in output
      check not fileExists(home / ".bashrc")
      check not fileExists(home / ".profile")

      const nobodyCan = "others_can_change() { return 1; }\nwire_path\n"
      discard
        runInsteadOfInstalling(nobodyCan, home, "--prefix /opt/tools", {"BASH_ENV": ""})
      check "export PATH=\"/opt/tools:$PATH\"" in readFile(home / ".bashrc")

  test "what root installs for everybody can be opened by everybody":
    for (user, isForEverybody) in {IdOfRoot: true, StandInId: false}:
      let machine = newHome()
      let home = machine / "home"
      machine.plant("home/tools/id", user, 0o755)
      machine.plant("home/tools/nim", StandInCompiler, 0o755)
      let strict = machine.plant("strict", KeepHome & "umask 077\n")
      let args = "--prefix " & quoteShell(machine / "tools/bin")
      let (output, exitCode) =
        install(newSources(home), home / "tools", args, {"BASH_ENV": strict})
      checkpoint output
      check exitCode == 0
      for directory in ["tools", "tools/bin"]:
        let permissions = getFilePermissions(machine / directory)
        check ({fpOthersRead, fpOthersExec} <= permissions) == isForEverybody

  test "it says who finds credenum after sudo":
    const onlyOwner =
      "credenum is installed for owner only; to use it as newcomer, run the " &
      "installer again without $1\n  ! if a terminal of owner does not find " &
      "credenum, run:"
    for (variable, caller, directory, hint) in [
      ("SUDO_USER", "newcomer", "home/bin", onlyOwner % "sudo"),
      ("DOAS_USER", "newcomer", "home/bin", onlyOwner % "doas"),
      ("SUDO_USER", "newcomer", "home", onlyOwner % "sudo"),
      (
        "SUDO_USER", "newcomer", "everybody",
        "if your terminal does not find credenum, run:",
      ),
      (
        "SUDO_USER", "owner", "home/bin",
        "this terminal does not find credenum yet; open a new one, or run:",
      ),
    ]:
      let machine = newHome()
      let home = machine / "home"
      machine.plant("home/tools/id", StandInId, 0o755)
      machine.plant("home/tools/nim", StandInCompiler, 0o755)
      let args = "--prefix " & quoteShell(machine / directory)
      let (output, exitCode) =
        install(newSources(home), home / "tools", args, {variable: caller})
      checkpoint output
      check exitCode == 0
      check "  credenum is ready.\n\n  ! " & hint & "\n\n      export PATH=\"" &
        machine / directory & ":$PATH\"\n" in output

  test "after sudo it names an older credenum":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let older = home.plant("tools/credenum", "#!/bin/sh\necho older\n", 0o755)
    let (output, exitCode) = install(
      newSources(home), home / "tools", "--prefix bin", {"SUDO_USER": "newcomer"}
    )
    checkpoint output
    check exitCode == 0
    check "find credenum or still runs " & older & ", run:\n" in output

  test "after sudo it names a copy that the caller keeps at home":
    for (user, variable, caller, directory, copy, isNamed) in [
      (IdOfRoot, "SUDO_USER", "newcomer", "tools", ".local/bin", true),
      (IdOfRoot, "DOAS_USER", "newcomer", "tools", ".credenum/bin", true),
      (IdOfRoot, "SUDO_USER", "newcomer", "tools", "bin", false),
      (
        IdOfRoot, "SUDO_USER", "newcomer", "newcomer/.credenum/bin", ".credenum/bin",
        false,
      ),
      (IdOfRoot, "SUDO_USER", "newcomer", "home/bin", ".credenum/bin", false),
      (StandInId, "SUDO_USER", "newcomer", "tools", ".credenum/bin", false),
      (IdOfRoot, "SUDO_USER", "stranger", "tools", ".credenum/bin", false),
      (IdOfRoot, "USER", "newcomer", "tools", ".credenum/bin", false),
    ]:
      let machine = newHome()
      let home = machine / "home"
      machine.plant("home/tools/id", user, 0o755)
      machine.plant("home/tools/nim", StandInCompiler, 0o755)
      machine.plant("home/tools/getent", StandInGetent, 0o755)
      let older =
        machine.plant("newcomer" / copy / "credenum", "#!/bin/sh\necho older\n", 0o755)
      let args = "--prefix " & quoteShell(machine / directory)
      let (output, exitCode) =
        install(newSources(home), home / "tools", args, {variable: caller})
      checkpoint output
      check exitCode == 0
      let hint =
        "  credenum is ready.\n\n  ! if your terminal still runs " & older &
        ", delete that file\n"
      check (hint in output) == isNamed
      check ("delete that file\n" in output) == isNamed

  test "only whoever used sudo is not sent into a clone of root":
    for (user, variable, caller, isSent) in [
      (IdOfRoot, "SUDO_USER", "newcomer", false),
      (IdOfRoot, "DOAS_USER", "newcomer", false),
      (IdOfRoot, "SUDO_USER", "root", true),
      (IdOfRoot, "USER", "root", true),
      (StandInId, "SUDO_USER", "newcomer", true),
    ]:
      let home = newHome()
      home.plant("tools/id", user, 0o755)
      home.plant("tools/nim", StandInCompiler, 0o755)
      home.plant("tools/git", StandInGit, 0o755)
      home.plant("tools/just", StandInJust, 0o755)
      let (output, exitCode) = installPiped(home, settings = {variable: caller})
      checkpoint output
      check exitCode == 0
      check ("&& just" in output) == isSent

  test "whoever used sudo is sent into a clone of their own":
    let machine = newHome()
    let home = machine / "home"
    machine.plant("home/tools/id", IdOfRoot, 0o755)
    machine.plant("home/tools/nim", StandInCompiler, 0o755)
    machine.plant("home/tools/just", StandInJust, 0o755)
    let sources = newSources(machine)
    let settings = {"SUDO_USER": "newcomer", "HOME": home}
    let (output, exitCode) = install(sources, home / "tools", settings = settings)
    checkpoint output
    check exitCode == 0
    check "cd " & sources & " && just" in output

  test "it says which credenum a terminal runs":
    let home = newHome()
    let sources = newSources(home)
    let installed = home / ".credenum/bin/credenum"
    let another = home.plant("tools/credenum", "#!/bin/sh\necho another\n", 0o755)
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) = install(sources, home / "tools")
    checkpoint output
    check exitCode == 0
    check "still runs " & another &
      "; open a new one, and delete that file if it runs there too, or run:" in output
    check "existing install" notin output

    let path = home / "tools" & ":" & SystemDirectories & ":" & installed.parentDir
    let (again, exitCodeAgain) =
      install(sources, home / "tools", settings = {"PATH": path})
    checkpoint again
    check exitCodeAgain == 0
    check "existing install at " & installed & ", updating" in again
    check another & " comes first on your PATH" in again
    check "export PATH=" notin again

  test "a new terminal and a new login find it in a home without .bashrc":
    let home = newHome()
    home.plant("tools/nim", StandInCompiler, 0o755)
    let (output, exitCode) = install(newSources(home), home / "tools")
    checkpoint output
    check exitCode == 0
    let env = newStringTable({"HOME": home, "PATH": SystemDirectories})
    for shell in ["-ic", "-lc"]:
      let ask = ["--wait", "bash", shell, "command -v credenum"]
      let found = execProcess("setsid", args = ask, env = env, options = {poUsePath})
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
