# ©AngelaMos | 2026
# history.nim
#
# Shell history and environment file collector
#
# Scans for secrets leaked through shell history and .env files.
# scanHistoryFile reads the newest 50000 lines of each history file
# (bash, zsh, fish, sh, Python) and the first MaxCommandLength bytes of
# each line. decodeEntry turns a line into the command that was typed:
# zsh escapes some bytes, fish entries are YAML. The timestamp that zsh
# writes in front needs no decoding, because it reads like a command of
# its own. Each command is checked for a secret assignment, capped at 20
# reported findings, and, if it has none, for a client that was given a
# credential on the command line, capped at 10. Both caps report the
# total. A secret is shown as its variable name and a redacted value from
# redactLine, a command only by program and flag, so nothing else of the
# line reaches the report. scanEnvFiles recursively walks subdirectories
# up to depth 5 looking for .env, .env.local, .env.production, and
# .env.staging files, skipping hidden dirs other than .config and .local,
# and common vendored paths.
#
# Connects to:
#   collectors/base.nim     - expandHome, readFileContent, walkEntries,
#                              addStoreFinding, makeFinding,
#                              makeFindingWithCred, escalate, redactValue
#   collectors/commands.nim - findAssignment, credentialCommand
#   config.nim              - HistoryFiles, EnvFilePatterns,
#                              MaxHistoryBytes, MaxCommandLength

{.push raises: [].}

import std/[monotimes, options, os, strutils, tables, times]
import ../types
import ../config
import base
import commands

const
  MaxHistoryLines = 50000
  MaxSecretFindings = 20
  MaxCommandFindings = 10
  MaxEnvDepth = 5
  FishEntry = "- cmd: "
  ZshMeta = '\x83'
  ZshMetaMask = 0x20

proc unmetafy(line: string): string =
  var i = 0
  while i < line.len:
    if line[i] == ZshMeta and i < line.high:
      inc i
      result.add(chr(line[i].ord xor ZshMetaMask))
    else:
      result.add(line[i])
    inc i

proc decodeEntry(line: string, format: HistoryFormat): string =
  case format
  of hfShell, hfPython:
    result = line
  of hfZsh:
    result = unmetafy(line)
  of hfFish:
    if line.startsWith(FishEntry):
      result = line[FishEntry.len .. ^1].multiReplace(("\\n", "\n"), ("\\\\", "\\"))

proc redactLine*(line: string, format = hfShell): string =
  let secret = findAssignment(line, format)
  if secret.isSome:
    let (name, value) = secret.get
    result = name & "=" & redactValue(value, 4)

proc matchesSecretPattern*(line: string, format = hfShell): bool =
  findAssignment(line, format).isSome

proc matchesCommandPattern*(line: string): bool =
  credentialCommand(line).len > 0

proc scanHistoryFile(
    config: HarvestConfig,
    fileName: string,
    format: HistoryFormat,
    result: var CollectorResult,
) =
  let path = expandHome(config, fileName)
  let content = readFileContent(config, path, result, MaxHistoryBytes)
  if content.isNone:
    return

  let olderLines = content.get.count('\n') - MaxHistoryLines
  var lineNumber = 0
  var secretCount = 0
  var commandCount = 0

  for line in content.get.splitLines():
    inc lineNumber
    if lineNumber <= olderLines:
      continue

    let command = decodeEntry(line[0 ..< min(line.len, MaxCommandLength)], format)
    let where = "(line ~" & $lineNumber & ")"

    if matchesSecretPattern(command, format):
      inc secretCount
      if secretCount <= MaxSecretFindings:
        var cred = Credential(
          source: path,
          credType: "history_secret",
          preview: redactLine(command, format),
          metadata: initTable[string, string](),
        )
        cred.setMeta("line_region", $lineNumber)

        result.findings.add(
          makeFindingWithCred(
            path,
            "Secret in shell history " & where,
            catHistory,
            escalate(svHigh, path),
            cred,
          )
        )
    elif matchesCommandPattern(command):
      inc commandCount
      if commandCount <= MaxCommandFindings:
        result.findings.add(
          makeFinding(
            path,
            "Sensitive command in history " & where & ": " & credentialCommand(command),
            catHistory,
            escalate(svMedium, path),
          )
        )

  if secretCount > MaxSecretFindings:
    result.findings.add(
      makeFinding(
        path,
        $secretCount & " total secret patterns found (showing first " &
          $MaxSecretFindings & ")",
        catHistory,
        svInfo,
      )
    )
  if commandCount > MaxCommandFindings:
    result.findings.add(
      makeFinding(
        path,
        $commandCount & " total sensitive commands found (showing first " &
          $MaxCommandFindings & ")",
        catHistory,
        svInfo,
      )
    )

proc walkForEnv(
    config: HarvestConfig, dir: string, depth: int, result: var CollectorResult
) =
  if depth > MaxEnvDepth:
    return
  for kind, path in walkEntries(config, dir, result):
    case kind
    of pcFile, pcLinkToFile:
      let name = path.extractFilename()
      if name in EnvFilePatterns:
        addStoreFinding(config, path, "Environment file: " & name, catHistory, result)
    of pcDir:
      let dirName = path.extractFilename()
      if dirName.startsWith(".") and dirName notin [".config", ".local"]:
        continue
      if dirName in
          ["node_modules", "vendor", ".git", "__pycache__", ".venv", "venv", ".cache"]:
        continue
      walkForEnv(config, path, depth + 1, result)
    of pcLinkToDir:
      discard

proc scanEnvFiles(config: HarvestConfig, result: var CollectorResult) =
  walkForEnv(config, config.targetDir, 0, result)

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("history", catHistory)
  let start = getMonoTime()

  for (fileName, format) in HistoryFiles:
    scanHistoryFile(config, fileName, format, result)

  scanEnvFiles(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
