# ©AngelaMos | 2026
# types.nim
#
# Domain types for the credential enumeration tool
#
# Defines the core type hierarchy: Severity (info through critical) and
# Category (browser, ssh, cloud, history, keyring, git, apptoken) as
# string-backed enums. Finding captures a discovered credential exposure
# with path, severity, description, optional Credential detail,
# permissions, modification time, and file size. CollectorResult groups
# findings from a single module with the paths it looked at, timing and
# error tracking. Report aggregates all collector results with metadata
# (timestamp, target, version, duration, module list) and a severity
# summary array. HarvestConfig holds CLI-parsed runtime options.
# HistoryFormat names the syntax a history file is written in, and
# CommandRule describes which flags of a program carry a credential.
# ConfigSyntax lists the characters that separate a key from its value,
# start a comment behind a value, and separate several entries on one
# line. AppTarget names the data directory of a desktop application and
# the files in it that hold secrets. CollectorProc defines the nimcall
# signature all collector modules implement.
#
# Connects to:
#   config.nim           - constructs HarvestConfig via defaultConfig and
#                           fills the HistoryFormat, CommandRule and
#                           ConfigSyntax tables
#   collectors/base.nim  - makeFinding/makeFindingWithCred build Findings
#   output/json.nim      - serializes Report/Finding/Credential to JSON
#   output/terminal.nim  - renders Report/Finding with severity badges

{.push raises: [].}

import std/[options, tables]

type
  Severity* = enum
    svInfo = "info"
    svLow = "low"
    svMedium = "medium"
    svHigh = "high"
    svCritical = "critical"

  Category* = enum
    catBrowser = "browser"
    catSsh = "ssh"
    catCloud = "cloud"
    catHistory = "history"
    catKeyring = "keyring"
    catGit = "git"
    catApptoken = "apptoken"

  Credential* = object
    source*: string
    credType*: string
    preview*: string
    metadata*: Table[string, string]

  Finding* = object
    path*: string
    category*: Category
    severity*: Severity
    description*: string
    credential*: Option[Credential]
    permissions*: string
    modified*: string
    size*: int64

  CollectorResult* = object
    name*: string
    category*: Category
    targets*: seq[string]
    findings*: seq[Finding]
    durationMs*: int64
    errors*: seq[string]

  ReportMetadata* = object
    timestamp*: string
    target*: string
    version*: string
    durationMs*: int64
    modules*: seq[string]

  Report* = object
    metadata*: ReportMetadata
    results*: seq[CollectorResult]
    summary*: array[Severity, int]

  OutputFormat* = enum
    fmtTerminal = "terminal"
    fmtJson = "json"
    fmtBoth = "both"

  HarvestConfig* = object
    targetDir*: string
    enabledModules*: seq[Category]
    excludePatterns*: seq[string]
    outputFormat*: OutputFormat
    outputPath*: string
    dryRun*: bool
    quiet*: bool
    verbose*: bool

  HistoryFormat* = enum
    hfShell
    hfZsh
    hfFish
    hfPython

  FlagKind* = enum
    fkSecret
    fkAttachedSecret
    fkUserAndPassword

  CommandRule* = object
    programs*: seq[string]
    flags*: seq[(string, FlagKind)]
    switches*: string
    phrase*: string

  ConfigSyntax* = object
    separators*: set[char]
    commentMarks*: set[char]
    itemMarks*: set[char]

  AppTarget* = object
    path*: string
    description*: string
    secretFiles*: seq[string]
    fileDescription*: string

  CollectorProc* = proc(config: HarvestConfig): CollectorResult {.nimcall, raises: [].}
