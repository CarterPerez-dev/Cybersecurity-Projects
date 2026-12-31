# ©AngelaMos | 2026
# harvester.nim
#
# CLI entry point and argument parser
#
# Parses command-line flags via std/parseopt (--target, --modules,
# --exclude, --format, --output, --dry-run, --quiet, --verbose,
# --help, --version) into a HarvestConfig. An option takes its value
# attached or as the next argument, in its long and its short form.
# Anything the parser does not know stops the run, because a mistyped
# flag, module or target must not look like a clean scan. Dispatches to
# renderDryRun for --dry-run, which lists the paths of every enabled
# module, otherwise calls runCollectors to execute all enabled modules,
# stamps the report with a UTC ISO 8601 timestamp, saves it when
# --output is given, and prints it with renderTerminal, renderJson, or
# both. exitCode reports critical or high severity findings as 1, a scan
# that could not check every path as 2, and a clean scan as 0. Errors of
# the run itself, such as a report that did not reach stdout, also exit
# with 2.
#
# Connects to:
#   config.nim          - defaultConfig, AppVersion, ModuleNames/
#                          Descriptions, exit codes
#   types.nim           - HarvestConfig, OutputFormat, Severity, Report
#   collectors/base.nim - directoryProblem, scanTargets
#   runner.nim          - runCollectors orchestrates module execution
#   output/terminal.nim - renderTerminal for ANSI output
#   output/json.nim     - renderJson and saveJson for structured output
#   output/text.nim     - writeText for stdout, printableText

{.push raises: [].}

import std/[os, parseopt, strutils, times]
from std/posix import STDOUT_FILENO
import types
import config
import runner
import collectors/base
import output/terminal
import output/json
import output/text

const
  ShortSwitches = {'d', 'q', 'v', 'h'}
  Switches =
    ["dry-run", "dry", "d", "quiet", "q", "verbose", "v", "help", "h", "version"]

proc fail(message: string, hint = "") {.noreturn.} =
  try:
    stderr.writeLine BinaryName & ": " & printableText(message) & hint
  except CatchableError:
    discard
  quit(ExitIncomplete)

proc usageError(message: string) {.noreturn.} =
  fail(message, "\nRun '" & BinaryName & " --help' for usage.")

proc print(text: string) =
  let problem = writeText(STDOUT_FILENO, text)
  if problem.len > 0:
    fail("cannot write to stdout: " & problem)

proc printHelp() =
  try:
    stdout.writeLine ColorBold & BinaryName & ColorReset & " v" & AppVersion
    stdout.writeLine ""
    stdout.writeLine "  Post-access credential exposure detection for Linux systems"
    stdout.writeLine ""
    stdout.writeLine ColorBold & "USAGE:" & ColorReset
    stdout.writeLine "  " & BinaryName & " [flags]"
    stdout.writeLine ""
    stdout.writeLine ColorBold & "FLAGS:" & ColorReset
    stdout.writeLine "  -t, --target <path>       Target home directory (default: current user)"
    stdout.writeLine "  -m, --modules <list>      Comma-separated modules: " &
      ModuleNames.join(",")
    stdout.writeLine "  -e, --exclude <patterns>  Comma-separated names or paths to skip"
    stdout.writeLine "  -f, --format <fmt>        Output format: terminal, json, both (default: terminal)"
    stdout.writeLine "  -o, --output <path>       Write JSON output to file, readable only by you"
    stdout.writeLine "  -d, --dry-run             List scan targets without reading files"
    stdout.writeLine "  -q, --quiet               Suppress banner, show findings only"
    stdout.writeLine "  -v, --verbose             Show all scanned paths including empty modules"
    stdout.writeLine "  -h, --help                Show this help"
    stdout.writeLine "      --version             Show version"
    stdout.writeLine ""
    stdout.writeLine ColorBold & "EXIT CODES:" & ColorReset
    stdout.writeLine "  " & $ExitClean &
      "  No HIGH or CRITICAL findings, every path was checked"
    stdout.writeLine "  " & $ExitExposed & "  HIGH or CRITICAL findings"
    stdout.writeLine "  " & $ExitIncomplete &
      "  Invalid arguments, unreadable paths, or the report was not written"
    stdout.writeLine ""
    stdout.writeLine ColorBold & "EXAMPLES:" & ColorReset
    stdout.writeLine "  " & BinaryName & "                           Scan current user"
    stdout.writeLine "  " & BinaryName & " --format json             JSON output"
    stdout.writeLine "  " & BinaryName &
      " --modules ssh,git,cloud   Scan specific modules"
    stdout.writeLine "  " & BinaryName & " --target /home/victim     Scan another user"
    stdout.writeLine "  " & BinaryName & " --dry-run                 Preview scan paths"
    stdout.writeLine ""
  except CatchableError:
    discard

proc printVersion() =
  try:
    stdout.writeLine BinaryName & " " & AppVersion
  except CatchableError:
    discard

proc parseModules*(input: string): seq[Category] =
  result = @[]
  let parts = input.split(",")
  for part in parts:
    let name = part.strip().toLowerAscii()
    for cat in Category:
      if ModuleNames[cat] == name and cat notin result:
        result.add(cat)

proc parseExcludes(input: string): seq[string] =
  for part in input.split(","):
    let pattern = normalizedPath(part.strip())
    if pattern.len > 0:
      result.add(pattern)

proc optionValue(parser: var OptParser, option: string): string =
  result = parser.val
  if result.len == 0:
    parser.next()
    if parser.kind == cmdArgument:
      result = parser.key
  if result.len == 0:
    usageError("option '" & option & "' needs a value")

proc parseCli(): HarvestConfig =
  result = defaultConfig()

  var parser = initOptParser(
    commandLineParams(), shortNoVal = ShortSwitches, allowWhitespaceAfterColon = false
  )

  while true:
    parser.next()
    case parser.kind
    of cmdEnd:
      break
    of cmdShortOption, cmdLongOption:
      let name = parser.key.toLowerAscii()
      let option = (if parser.kind == cmdLongOption: "--" else: "-") & parser.key
      if name in Switches and parser.val.len > 0:
        usageError("option '" & option & "' takes no value")

      case name
      of "target", "t":
        result.targetDir = parser.optionValue(option)
      of "modules", "m":
        let modules = parser.optionValue(option)
        for part in modules.split(","):
          if parseModules(part).len == 0:
            usageError("unknown module '" & part.strip() & "'")
        result.enabledModules = parseModules(modules)
      of "exclude", "e":
        result.excludePatterns = parseExcludes(parser.optionValue(option))
      of "format", "f":
        let format = parser.optionValue(option)
        case format.toLowerAscii()
        of "terminal":
          result.outputFormat = fmtTerminal
        of "json":
          result.outputFormat = fmtJson
        of "both":
          result.outputFormat = fmtBoth
        else:
          usageError("unknown format '" & format & "'")
      of "output", "o":
        result.outputPath = parser.optionValue(option)
      of "dry-run", "dry", "d":
        result.dryRun = true
      of "quiet", "q":
        result.quiet = true
      of "verbose", "v":
        result.verbose = true
      of "help", "h":
        printHelp()
        quit(ExitClean)
      of "version":
        printVersion()
        quit(ExitClean)
      else:
        usageError("unknown option '" & option & "'")
    of cmdArgument:
      usageError("unexpected argument '" & parser.key & "'")

  try:
    result.targetDir = normalizedPath(absolutePath(result.targetDir))
  except CatchableError as e:
    fail("cannot resolve " & result.targetDir & ": " & e.msg)

proc renderDryRun(conf: HarvestConfig): string =
  result = ColorBold & "Dry run — scan targets:" & ColorReset & "\n\n"
  for cat in conf.enabledModules:
    result.add(
      "  " & ColorCyan & ModuleNames[cat] & ColorReset & ": " & ModuleDescriptions[cat] &
        "\n"
    )
    for path in scanTargets(conf, cat):
      result.add("    " & printableText(path) & "\n")
  result.add(
    "\n" & ColorDim & "  Target: " & printableText(conf.targetDir) & ColorReset & "\n\n"
  )

proc exitCode(report: Report): int =
  if report.summary[svHigh] + report.summary[svCritical] > 0:
    return ExitExposed
  for res in report.results:
    if res.errors.len > 0:
      return ExitIncomplete
  result = ExitClean

proc main() =
  let conf = parseCli()

  let targetProblem = directoryProblem(conf.targetDir)
  if targetProblem.len > 0:
    fail("cannot scan " & conf.targetDir & ": " & targetProblem)

  if conf.dryRun:
    print(renderDryRun(conf))
    quit(ExitClean)

  var report = runCollectors(conf)

  {.cast(raises: []).}:
    report.metadata.timestamp = now().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")

  var fileProblem = ""
  if conf.outputPath.len > 0:
    fileProblem = saveJson(report, conf.outputPath)

  case conf.outputFormat
  of fmtTerminal:
    print(renderTerminal(report, conf.quiet, conf.verbose))
  of fmtJson:
    print(renderJson(report))
  of fmtBoth:
    print(renderTerminal(report, conf.quiet, conf.verbose))
    print(renderJson(report))

  if fileProblem.len > 0:
    fail("cannot write " & conf.outputPath & ": " & fileProblem)

  quit(exitCode(report))

when isMainModule:
  main()
