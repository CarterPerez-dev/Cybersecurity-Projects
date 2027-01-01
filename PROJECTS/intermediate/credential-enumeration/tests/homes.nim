# ©AngelaMos | 2026
# homes.nim
#
# Throwaway home directories for the scan and command line tests
#
# newHome creates an empty home under one temporary root and plant adds
# a file with an exact mode, so permission rules can be tested on real
# files. scan runs the real collectors in process, runCli runs the built
# binary with a time limit and an empty HOME of its own. setMode changes
# the mode of a path. The remaining procs pick findings and errors out of
# a Report.
#
# The root has to be reachable for every user, because severities depend
# on the parent directories. Its destructor removes it when the test
# program ends. An exit proc would run too late for that, after the
# module's strings are freed. CREDENUM_BIN selects another binary than
# bin/credenum.
#
# Connects to:
#   config.nim - defaultConfig
#   runner.nim - runCollectors
#   types.nim  - Category, Finding, Report

import std/[os, osproc, sequtils, strtabs, strutils, tempfiles]
from std/posix import Mode, chmod
import types
import config
import runner

const
  PlainKey* =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n" &
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
  ProjectDir* = currentSourcePath().parentDir.parentDir
  CliTimeLimit = 10

type
  TempRoot = object
    path: string

  CliRun* = object
    output*: string
    errors*: string
    exitCode*: int

proc `=destroy`(root: TempRoot) =
  try:
    removeDir(root.path)
  except CatchableError:
    discard
  `=destroy`(root.path)

let
  root = TempRoot(path: createTempDir("credenum_tests_", ""))
  binary* = absolutePath(getEnv("CREDENUM_BIN", ProjectDir / "bin" / "credenum"))

template sandbox*(): string =
  root.path

var homeCount = 0

proc setMode*(path: string, mode: int) =
  doAssert chmod(path.cstring, mode.Mode) == 0, "cannot change the mode of " & path

setMode(sandbox, 0o755)

for dir in parentDirs(sandbox):
  doAssert fpOthersExec in getFilePermissions(dir),
    dir & " is closed to other users, set TMPDIR to a directory that is not"

proc newHome*(mode = 0o755): string =
  inc homeCount
  result = sandbox / ("home" & $homeCount)
  createDir(result)
  setMode(result, mode)

proc plant*(
    home: string, path: string, content: string, mode = 0o600
): string {.discardable.} =
  result = home / path
  createDir(result.parentDir)
  writeFile(result, content)
  setMode(result, mode)

proc scan*(
    home: string, modules: seq[Category] = @[], exclude: seq[string] = @[]
): Report =
  var conf = defaultConfig()
  conf.targetDir = home
  conf.excludePatterns = exclude
  if modules.len > 0:
    conf.enabledModules = modules
  runCollectors(conf)

proc findings*(report: Report): seq[Finding] =
  for res in report.results:
    result.add(res.findings)

proc findings*(report: Report, path: string): seq[Finding] =
  report.findings.filterIt(it.path == path)

proc errors*(report: Report): seq[string] =
  for res in report.results:
    result.add(res.errors)

proc highest*(found: seq[Finding]): string =
  if found.len == 0:
    "none"
  else:
    $found.mapIt(it.severity).max

proc describe*(found: seq[Finding]): string =
  found.mapIt($it.severity & " " & it.path & ": " & it.description).join("\n")

proc runCli*(
    args: openArray[string], cwd = sandbox, setup = "", redirect = ""
): CliRun =
  doAssert fileExists(binary), binary & " is missing, run `just build`"
  let
    errorPath = sandbox / "stderr"
    emptyHome = sandbox / "empty"
  var command =
    setup & "exec timeout " & $CliTimeLimit & " " & quoteShell(binary) & " " &
    args.mapIt(quoteShell(it)).join(" ") & " 2> " & quoteShell(errorPath)
  if redirect.len > 0:
    command &= " > " & quoteShell(redirect)
  createDir(emptyHome)
  let (output, exitCode) = execCmdEx(
    command,
    options = {},
    env = newStringTable({"HOME": emptyHome, "PATH": getEnv("PATH")}),
    workingDir = cwd,
  )
  CliRun(output: output, errors: readFile(errorPath), exitCode: exitCode)
