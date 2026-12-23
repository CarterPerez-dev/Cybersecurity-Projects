# 03-IMPLEMENTATION.md

# Implementation

This document walks through the actual code: how each component works, why it's structured the way it is, and what patterns to look for when reading or extending the codebase.

## File Structure

```
src/
├── harvester.nim          # Entry point — CLI parsing, main orchestration
├── runner.nim             # Collector dispatch — maps categories to collectors
├── types.nim              # Type definitions — Finding, Report, Severity, etc
├── config.nim             # Constants — every path, pattern, threshold, color
├── collectors/
│   ├── base.nim           # Shared utils — file ops, permissions, factories
│   ├── browser.nim        # Firefox + Chromium credential stores
│   ├── ssh.nim            # SSH keys, config, authorized_keys
│   ├── git.nim            # .git-credentials, tokens, config helpers
│   ├── cloud.nim          # AWS, GCP, Azure, Kubernetes
│   ├── history.nim        # Shell history files, .env files
│   ├── commands.nim       # Finds credentials in one recorded command line
│   ├── keyring.nim        # GNOME, KDE, KeePass, pass, Bitwarden
│   └── apptoken.nim       # DB creds, dev tokens, infra tokens, Docker
└── output/
    ├── terminal.nim       # Color terminal with box drawing
    ├── json.nim           # Structured JSON output, report file
    └── text.nim           # Makes scanned text safe to print, writes finished text
```

## The Zero-Exception Foundation

Every source file opens with:

```nim
{.push raises: [].}
```

This Nim pragma tells the compiler: no procedure in this file may propagate a catchable exception. Any call to a function that might raise (file I/O, string parsing, etc.) must be wrapped in try/except within this file. The compiler enforces this at compile time and will reject code that could propagate an uncaught exception.

This matters for a security tool because crashing mid-scan means partial results, missed findings, and unreliable output.

Where an operation genuinely can't avoid exceptions (like parsing JSON), the pattern is:

```nim
  try:
    result = parseJson(content.get)
  except CatchableError:
    res.addError("parse", path, "invalid JSON")
```

The exception is caught immediately and turned into an entry in the error list of the module, so the report says which file was not checked.

The guarantee has a gap. Nim distinguishes catchable errors, such as a missing file, from Defects, such as slicing a string with an invalid range. Defects count as bugs, so `raises: []` does not track them, and a compiled tool can still crash with one. A single unexpected line in somebody's history file is enough if a parser miscalculates an index. `runCollector` in `runner.nim` is the safety net for that case.

## Entry Point: harvester.nim

### CLI Parsing

The `parseCli` function builds a `HarvestConfig` from command-line arguments using Nim's stdlib `parseopt`:

```nim
proc parseCli(): HarvestConfig =
  result = defaultConfig()

  var parser = initOptParser(
    commandLineParams(), shortNoVal = ShortSwitches, allowWhitespaceAfterColon = false
  )
```

`ShortSwitches` tells the parser which short flags don't take values. That is what lets it read `-qv` as two switches and `-mssh` as `-m` with the value `ssh`.

`parseopt` only sees values that are attached, as in `--format=json` or `-fjson`. For `--format json` it reports an option without a value and then an argument. `optionValue` joins the two:

```nim
proc optionValue(parser: var OptParser, option: string): string =
  result = parser.val
  if result.len == 0:
    parser.next()
    if parser.kind == cmdArgument:
      result = parser.key
  if result.len == 0:
    usageError("option '" & option & "' needs a value")
```

Because only the options that need a value call it, `--quiet --format json` works without a list of long flags that take none.

The parser loop compares `parser.key.toLowerAscii()`, so `--Target`, `--target`, and `--TARGET` all work. Each recognized flag updates the result config. Everything else ends in `usageError`, which prints the reason to stderr and exits with code 2:

```nim
      else:
        usageError("unknown option '" & option & "'")
    of cmdArgument:
      usageError("unexpected argument '" & parser.key & "'")
```

Ignoring what it doesn't know would be the worst thing this parser could do. `--modules shh` would run no module at all and report a clean home.

### Module Parsing

The `parseModules` function converts comma-separated module names to a sequence of `Category` values:

```nim
proc parseModules*(input: string): seq[Category] =
  result = @[]
  let parts = input.split(",")
  for part in parts:
    let name = part.strip().toLowerAscii()
    for cat in Category:
      if ModuleNames[cat] == name and cat notin result:
        result.add(cat)
```

This iterates through every `Category` enum value and checks if the module name matches. A module that is named twice is added once, because running it again would double its findings and the counts in the summary. The proc skips unknown names, so `parseCli` first calls it for each name on its own and stops when the result is empty. The `ModuleNames` array in config.nim maps each Category to its string name, so the mapping is defined in one place. `--help` prints the same array.

### Main Orchestration

The `main` function is the control flow hub:

```nim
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
```

After that it saves the report if `--output` is given, prints it in the chosen format, and calls `fail` if either could not be written.

Printing goes through a small helper, because output can fail as well:

```nim
proc print(text: string) =
  let problem = writeText(STDOUT_FILENO, text)
  if problem.len > 0:
    fail("cannot write to stdout: " & problem)
```

`credenum > report.txt` on a full disk would otherwise leave an empty file and exit with 0. A script that only looks at the exit code would take that for a clean scan.

`renderDryRun` calls `scanTargets` in base.nim for every enabled module. It joins the paths in `ModuleTargets` with the target directory and leaves out the ones that `--exclude` covers, so the preview matches what a real run would look at. The runner stores the same list in each `CollectorResult`, and `--verbose` prints it above the findings of the module.

`directoryProblem` asks the system for `<target>/.`, which needs search permission on the target. One call covers a target that doesn't exist, one that is a file, and one that belongs to somebody else, and returns the matching reason. A home that can be entered but not listed (mode `0711`) is still scanned, because the files at known paths can be checked.

The timestamp is set after the scan completes (not before) so it reflects when results were produced. The `{.cast(raises: []).}` pragma is used around the time formatting because `now()` and `format()` could technically raise, but in practice never do with valid format strings. The cast tells the compiler "I know what I'm doing here."

The exit code comes from the report:

```nim
proc exitCode(report: Report): int =
  if report.summary[svHigh] + report.summary[svCritical] > 0:
    return ExitExposed
  for res in report.results:
    if res.errors.len > 0:
      return ExitIncomplete
  result = ExitClean
```

MEDIUM, LOW, and INFO findings don't trigger a non-zero exit. This keeps the tool useful in CI pipelines where you want to fail on genuine exposures but not on informational notes. A path that could not be checked does, because "nothing found" and "nothing looked at" are different results.

## Runner: runner.nim

### Collector Dispatch

The `getCollector` function is the routing table:

```nim
proc getCollector(cat: Category): CollectorProc =
  case cat
  of catBrowser: browser.collect
  of catSsh: ssh.collect
  of catCloud: cloud.collect
  of catHistory: history.collect
  of catKeyring: keyring.collect
  of catGit: git.collect
  of catApptoken: apptoken.collect
```

Nim's case statement on an enum is exhaustive: if you add a new `Category` value without adding a case branch, the compiler will reject the code. This compile-time guarantee prevents the "forgot to wire up the new module" class of bug.

The return type `CollectorProc` is a function pointer type defined in types.nim:

```nim
CollectorProc = proc(config: HarvestConfig): CollectorResult {.nimcall, raises: [].}
```

The `{.nimcall, raises: [].}` calling convention means the function uses Nim's native calling convention and cannot raise catchable exceptions. This contract is enforced at the type level.

### Keeping Modules Apart

`runCollector` calls one collector and catches what `raises: []` leaves open:

```nim
proc runCollector*(
    cat: Category, collector: CollectorProc, config: HarvestConfig
): CollectorResult =
  try:
    result = collector(config)
  except Defect as e:
    result = newCollectorResult(ModuleNames[cat], cat)
    result.errors.add("Module stopped before it finished: " & e.msg)
  result.targets = scanTargets(config, cat)
  result.errors = result.errors.toOrderedSet.toSeq
```

Catching a Defect is normally a bad idea, because the program is in a state its author did not expect. Here the state is one `CollectorResult` that is thrown away. The alternative is worse: a home whose owner found a way to crash one parser would get no report at all.

The last two lines add the paths that the module looks at, for `--verbose`, and remove repeated errors. Two searches in one module can meet the same closed directory.

### Result Aggregation

The `runCollectors` function iterates enabled modules, runs each collector, and builds the report:

```nim
proc runCollectors*(config: HarvestConfig): Report =
  let start = getMonoTime()

  var results: seq[CollectorResult] = @[]
  var moduleNames: seq[string] = @[]

  for cat in config.enabledModules:
    moduleNames.add(ModuleNames[cat])
    results.add(runCollector(cat, getCollector(cat), config))

  let elapsed = getMonoTime() - start

  var summary: array[Severity, int]
  for res in results:
    for finding in res.findings:
      inc summary[finding.severity]
```

The use of `getMonoTime()` (monotonic clock) instead of `now()` for timing is important. Monotonic time is immune to clock adjustments and NTP corrections. If the system clock changes during a scan, `getMonoTime()` still gives an accurate duration.

The summary array uses `Severity` as the index type, so `summary[svCritical]` directly gives the count of critical findings. The `inc` proc increments in-place without allocation.

## Base Utilities: collectors/base.nim

### The Gate to the Scanned Files

Collectors never open a file themselves. They ask base.nim, and pass it the config and their own result:

```nim
proc entryMode(config: HarvestConfig, path: string, res: var CollectorResult): Mode =
  if matchesExclude(path, config.excludePatterns, config.targetDir):
    return
  var statBuf: Stat
  if stat(path.cstring, statBuf) == 0:
    result = statBuf.st_mode
  elif errno notin [ENOENT, ENOTDIR]:
    res.addError("access", path, $strerror(errno))
```

`safeFileExists` and `safeDirExists` test the type bits of that mode. An excluded or missing path has mode 0, which is neither a file nor a directory. Every other failure, usually `Permission denied`, is recorded. Because the exclude check comes first, an excluded directory cannot cause an error either.

`readFileContent` builds on the same check and returns an `Option[string]`:

```nim
  let content = readFileContent(config, configPath, result)
  if content.isNone:
    return
```

`none` means there is nothing to say about this file: it is missing, excluded, unreadable or too large, and in the last two cases the error is already recorded. This is why the scanner never prints "0 static keys" for a credentials file it could not open.

The file is opened with `O_NONBLOCK`, checked again with `fstat`, and read only up to a limit. All three are about the owner of the scanned home, who controls what the scanner meets. Opening a FIFO normally blocks until someone writes to it, and a 1 GiB sparse file takes no disk space but would take 1 GiB of memory.

`walkEntries` does the same for directories. It is an iterator, so a collector uses it like `walkDir`:

```nim
iterator walkEntries*(
    config: HarvestConfig, dir: string, res: var CollectorResult
): tuple[kind: PathComponent, path: string] =
  try:
    for kind, path in walkDir(dir, checkDir = true, skipSpecial = true):
      if not matchesExclude(path, config.excludePatterns, config.targetDir):
        yield (kind, path)
  except OSError as e:
    res.addError("list", dir, e.msg.splitLines()[0])
```

`checkDir = true` matters. Without it, `walkDir` treats a directory it may not open like an empty one. `skipSpecial = true` leaves out FIFOs, sockets and devices, also behind symlinks.

### Permission Inspection

The permission checking functions use POSIX `stat` directly:

```nim
proc getNumericPerms*(path: string): int =
  var statBuf: Stat
  if stat(path.cstring, statBuf) == 0:
    statBuf.st_mode.int and 0o7777
  else:
    -1

proc getPermsString*(path: string): string =
  let perms = getNumericPerms(path)
  if perms < 0:
    "unknown"
  else:
    toOct(perms, 4)
```

The `stat` syscall retrieves file metadata from the kernel. The mode field contains the permission bits in the lower 12 bits (mask `0o7777`). The `toOct` function converts to octal representation. Twelve bits are four octal digits, and all four are needed. The first is usually 0, which gives the familiar "0600" and "0644", but it also holds the set-user-ID, set-group-ID and sticky bits. A shared directory with mode `2755` would otherwise be reported as `0755`.

The world-readable and group-readable checks look at one bit of the file and one of every directory above it:

```nim
proc isReachable(path: string, readBit: int, searchBits: int): bool =
  let perms = getNumericPerms(path)
  if perms < 0 or (perms and readBit) == 0:
    return false
  try:
    for dir in parentDirs(expandFilename(path), inclusive = false):
      if (getNumericPerms(dir) and searchBits) == 0:
        return false
  except OSError:
    discard
  result = true

proc isWorldReadable*(path: string): bool =
  isReachable(path, WorldReadBit, WorldSearchBit)
```

`WorldReadBit` is the constant `0o004` from config.nim. The bitwise AND isolates just the "others read" bit. `expandFilename` resolves symlinks first, so the directories that are checked are the ones the file is really in. If the path cannot be resolved, the file counts as exposed.

### Severity from Permissions

`escalate` raises the severity of a file that holds a credential:

```nim
proc escalate*(base: Severity, path: string): Severity =
  if isWorldReadable(path):
    svCritical
  elif isGroupReadable(path):
    max(base, svHigh)
  else:
    base
```

Collectors call it only after they found a credential. A `known_hosts` file is normally `0644`, and escalating it would make every home CRITICAL.

`directorySeverity` grades a directory such as `~/.ssh` by its permissions alone:

```nim
proc directorySeverity*(path: string): Severity =
  let perms = getNumericPerms(path)
  if perms < 0 or (perms and NonOwnerBits) == 0:
    svInfo
  elif isWorldReadable(path) or isGroupReadable(path):
    svMedium
  else:
    svLow
```

Negative perms means the stat call failed (the directory doesn't exist or we can't read metadata). `NonOwnerBits` is `0o077`, everything that the group and others may do. If none of those bits is set, the directory is private and INFO. A set-group-ID bit on top, as in `2700`, does not change that, because it lets nobody in.

The rest depends on whether somebody else can list the directory. That is MEDIUM, and never more, because the read bit of a directory only reveals names. A file inside has a mode of its own, and `escalate` looks at that one. LOW is left for a directory that is looser than it should be but shows nothing, such as a `0755` `~/.ssh` in a home that nobody else can enter.

For the data directories of desktop applications, the files inside have to be looked up first. `addAppFindings` takes an `AppTarget`, reports the directory, and then checks the files that hold a secret:

```nim
  for pattern in target.secretFiles:
    for path in matchingFiles(config, appDir / pattern, res):
      let severity = escalate(svInfo, path)
      if severity > svInfo:
        res.findings.add(makeFinding(path, target.fileDescription, category, severity))
```

A private session file adds nothing to the report. One that other users can read is CRITICAL or HIGH, with its own path, so the report says which file to fix.

### Finding Factories

The two factory functions construct `Finding` objects with consistent metadata:

```nim
proc makeFinding*(
  path: string,
  description: string,
  category: Category,
  severity: Severity
): Finding =
  Finding(
    path: path,
    category: category,
    severity: severity,
    description: description,
    credential: none(Credential),
    permissions: getPermsString(path),
    modified: getModifiedTime(path),
    size: getFileSizeBytes(path)
  )
```

Every finding automatically gets the current permissions, modification time, and file size of the target path. Collectors don't need to remember to look these up. The `makeFindingWithCred` variant takes an additional `Credential` parameter wrapped in `some()`.

### Value Redaction

The `redactValue` function shows the first N characters and replaces the rest:

```nim
proc redactValue*(value: string, showChars: int = 4): string =
  var length = 0
  for bytes, _ in value.characters:
    if length < showChars:
      result.add(bytes)
    inc length
  if length <= showChars:
    result = "*".repeat(length)
  else:
    result.add("*".repeat(min(length - showChars, MaxMaskLength)))
```

For values shorter than or equal to `showChars`, the entire value is masked. For longer values, the first 4 characters are shown. This gives enough context to identify the credential type (e.g., "ghp_" for GitHub tokens, "AKIA" for AWS keys) without exposing the full secret.

It counts characters, not bytes. Cutting `abcé` after 4 bytes would leave half of the `é` in the report, and strict JSON parsers reject a document with a broken character. `characters` comes from text.nim and does not trust the encoding either: a byte that belongs to no valid character counts as one of its own. The functions of the standard library take the length of a character from its first byte. In a password typed on a Latin-1 terminal they read `ü`, the byte `FC`, as the start of a 6-byte character, and "4 characters" can then be 24 bytes of the password. The mask stops at 32 stars, so one very long value cannot fill the report.

## Collector Implementations

### SSH Collector: ssh.nim

The SSH collector has four sub-scanners: `scanKeys`, `scanConfig`, `scanAuthorizedKeys`, and `scanKnownHosts`.

**Key scanning** is the most complex sub-scanner. `walkForKeys` walks `~/.ssh/` and its subdirectories, follows symlinks to files, and looks for a line that is a private key header:

```nim
proc privateKeyType(content: string): string =
  for line in content.splitLines():
    for (header, keyType) in SshKeyHeaders:
      if line.strip(leading = false) == header:
        return keyType
```

`SshKeyHeaders` in config.nim maps all six PEM headers to a key type. The header has to be a whole line, but not the first one. `openssl pkcs12` writes "Bag Attributes" above a key, and `ssh-keygen` still accepts the file. A note that only mentions a header does not match.

Only the first 64 KiB of each file are read. That is enough for the header and the start of the body, which is where encryption detection looks:

```nim
proc isEncrypted*(content: string): bool =
  let start = content.find(OpenSshHeader)
  if start >= 0:
    let body = content[start + OpenSshHeader.len .. ^1].strip(trailing = false)
    return body.startsWith(OpenSshMagic) and not body.startsWith(OpenSshNoCipher)
  result = EncryptedPkcs8Header in content or EncryptedPemMarker in content
```

PEM and PKCS#8 say in clear text that they are encrypted. The OpenSSH format, the default since OpenSSH 7.8, puts the cipher name into the base64 body, so there is no word to search for. The two constants are computed from the binary format when the tool is compiled:

```nim
  OpenSshMagic* = encode("openssh-key-v1\0")
  OpenSshNoCipher* = encode("openssh-key-v1\0" & "\0\0\0\4none" & "\0")
```

An unprotected key names the cipher `none`, so its body starts with `OpenSshNoCipher`. Every other body with the right magic is protected, whatever the cipher. A body without the magic is not a valid key, and it counts as unprotected so that the finding is not played down.

The severity calculation combines encryption status and permissions:

```nim
  let sev = escalate(if encrypted: svInfo else: svHigh, path)
```

An unencrypted key starts at HIGH. An encrypted key starts at INFO. Then permissions override upward: a key that everyone can read is CRITICAL regardless of encryption. One that its group can read is at least HIGH.

**Config scanning** counts host entries and looks for weak settings. ssh is generous about how a line is written: `StrictHostKeyChecking no`, `StrictHostKeyChecking=no`, `stricthostkeychecking "no"` and `StrictHostKeyChecking off` all mean the same. A search for one spelling would miss the others, so `parseOption` reduces every line to a keyword and its first value:

```nim
proc parseOption(line: string): tuple[keyword: string, value: string] =
  let words = line.replace('=', ' ').splitWhitespace(maxsplit = 2)
  if words.len > 1:
    result.keyword = words[0].strip(chars = Quotes).toLowerAscii()
    result.value = words[1].strip(chars = Quotes).toLowerAscii()
```

What counts as weak is a table in config.nim, with every value that ssh accepts for it:

```nim
  SshWeakSettings* = [
    ("passwordauthentication", @["yes", "true"], "PasswordAuthentication enabled"),
    ("stricthostkeychecking", @["no", "false", "off"], "StrictHostKeyChecking disabled"),
  ]
```

To see how ssh reads a line, ask it: `ssh -G -F file host` prints the resulting configuration without connecting. The spellings in `tests/test_ssh.nim` were checked that way.

Weak settings are MEDIUM findings because they weaken the SSH connection security but don't directly expose credentials. A setting that is repeated for several hosts is one finding with its number, `StrictHostKeyChecking disabled (3 times)`. A `Host` line counts as one entry, with or without a pattern in it. Only `Host *` does not, because it names no host.

### Browser Collector: browser.nim

**Firefox scanning** starts by reading `profiles.ini` to find profile directories:

```nim
  var seen: HashSet[string]

  for line in profilesIni.get.splitLines():
    let entry = line.strip()
    if not entry.toLowerAscii().startsWith("path="):
      continue

    let profile = entry.split('=', maxsplit = 1)[1]
    let profileDir =
      if profile.startsWith("/"):
        profile
      else:
        firefoxPath / profile

    if not safeDirExists(config, profileDir, result) or
        seen.containsOrIncl(realPath(profileDir)):
      continue
```

This is a minimal INI parser. Only the profile sections have a `Path=` line, so it doesn't need to track sections. The `maxsplit = 1` is important because profile paths themselves might contain `=` characters.

`seen` is there because the file belongs to the scanned user. It can name one profile ten thousand times, and each mention would add three findings to the report. The set holds the real path, since a symlink gives the same directory as many names as somebody cares to write down.

For each profile, the scanner checks three credential files:

```nim
let credFiles = [
  (FirefoxLoginsFile, "Firefox stored logins database"),
  (FirefoxCookiesDb, "Firefox cookies database"),
  (FirefoxKeyDb, "Firefox key database")
]

for (fileName, desc) in credFiles:
  addStoreFinding(config, profileDir / fileName, desc, catBrowser, result)
```

`addStoreFinding` in base.nim reports a file that is a finding by existing. It starts at MEDIUM and calls `escalate`. Browser credential files are MEDIUM even with correct permissions, because the files themselves contain sensitive data (encrypted passwords, session cookies) that could be exfiltrated and attacked offline.

`scanFirefox` does this for both directories in `FirefoxDirs`, since a home can have profiles in the old and in the XDG location.

**Chromium scanning** follows a similar pattern but handles multiple browser variants (Chrome, Brave, Vivaldi, Chromium) and numbered profiles (`Default`, `Profile 1`, `Profile 2`, etc.).

### Cloud Collector: cloud.nim

**AWS scanning** demonstrates the most detailed credential analysis. `parseAwsFile` reads both `~/.aws/credentials` and `~/.aws/config` line by line, counting profiles and classifying key types:

```nim
    elif key == "aws_access_key_id" and value.len > 0:
      if value.startsWith(AwsStaticKeyPrefix):
        inc result.staticKeys
      elif value.startsWith(AwsSessionKeyPrefix):
        inc result.sessionKeys
      else:
        inc result.otherKeys
```

Static keys (prefix `AKIA`) are long-lived and escalate severity to HIGH. Session keys (prefix `ASIA`) are temporary and less dangerous. Other keys belong to S3-compatible services such as MinIO, which use the same file. The distinction matters for remediation prioritization. A file without any key is INFO.

The two files need one parser because the AWS CLI accepts keys in both. They differ in their section names: every section of the credentials file is a profile, while the config file marks profiles with `[default]` and `[profile name]` and has other sections, such as `[sso-session name]`, that are not.

**Google Cloud and Azure** files are JSON, so `readJson` parses them and the collector looks at fields instead of searching the text. A workload identity file contains the text `service_account_impersonation_url`, but its `type` is `external_account` and it holds no secret. `holdsSecret` searches a parsed document for a key from a list with a non-empty value, at any depth.

**Kubernetes scanning** reads the kubeconfig to count contexts and users, and grades it by what the user entries hold:

```nim
  let sev =
    if hasSecretEntry(content.get, KubeSecretKeys, YamlSyntax):
      escalate(svHigh, kubePath)
    elif hasSecretEntry(content.get, KubeKeyFileKeys, YamlSyntax):
      svHigh
    else:
      svMedium
```

A token, a client key and a password all provide direct API access, so each is HIGH. `client-key` only names another file. Whoever can read the kubeconfig does not get that key, so it is HIGH but not escalated. A user that runs an `exec` plugin stores nothing and stays MEDIUM.

`hasSecretEntry` is the counterpart of `holdsSecret` for line-based files. It splits a line into keys and values, compares the end of the key with the list, and ignores comments, empty values and `${...}` references. How a line is split depends on the format, so config.nim describes each one:

```nim
  YamlSyntax* = ConfigSyntax(
    separators: {':'}, commentMarks: {'#'}, itemMarks: {'{', '}', '[', ']', ','}
  )
  NpmrcSyntax* = ConfigSyntax(separators: {'='}, commentMarks: {'#', ';'})
  MyCnfSyntax* = ConfigSyntax(separators: {'='}, commentMarks: {'#'})
```

The comment marks matter for a line such as `password: "" # set in CI`, which holds no password. They differ on purpose. In an `.npmrc`, `;abc` is a comment, while in YAML it is a password that happens to start with a semicolon.

The item marks are for the other way to write YAML. `kubectl` also reads `user: {token: abc}`, with several entries on one line, and JSON, which is a form of that style. A search that expects one key per line grades such a file as harmless.

The counts come from `countItems`, which finds a top-level section and counts the items of its list. The standard library has no YAML parser, but for the usual layout indentation is enough:

```nim
    let indent = line.find(entry[0])
    let isItem = entry == "-" or entry.startsWith("- ")
    if indent == 0 and not isItem:
      return
    if isItem:
      if itemIndent < 0:
        itemIndent = indent
      if indent == itemIndent:
        inc result
```

The first item of a section sets the indentation, and only items at that depth count. Looking for `- name:` instead would go wrong in two ways. A user with an `exec` plugin has a list of environment variables with `- name:` entries of its own, one level deeper. And YAML does not care about the order of keys, so a context may start with `- name:` or with `- context:`. For a list in brackets, `countFlowItems` follows the same idea with the depth of the brackets.

### History Collector: history.nim

`scanHistoryFile` reads one history file and asks two questions about each line. Is a secret assigned to a variable (HIGH)? If not, does a program get a credential on its command line (MEDIUM)? The answers come from `commands.nim`, which only knows about single command lines.

**Decoding** comes first, because the shells don't store plain commands. `HistoryFiles` in config.nim gives every file a format, and `decodeEntry` undoes it. zsh escapes some bytes of non-ASCII text. fish writes YAML, with the command after `- cmd: `. The timestamp that zsh writes in front, as in `: 1700000000:0;command`, needs no decoding. It reads like a command of its own, the shell's no-op `:` with a number as its argument.

**Splitting a line into words** is the basis of both searches, because a text search goes wrong too often. `mysql -psecret` has a password on it and `docker run --name mysql -p 3306:3306 mysql:8` does not, although both contain `mysql` followed by `-p`. In `grep "TOKEN=" .env` a quote follows the equals sign, but it ends the text instead of opening a value. `splitCommands` therefore splits a line into commands and words the way a shell does, with quotes and backslashes, and puts a marker where the shell would expand something. Text in quotes and in `$(...)` can be a script of its own, so it is split again. That is how the client in `ssh host 'mysql -psecret'` or `alias db='mysql -psecret'` is found.

**Finding assignments** then means looking at each word. What follows the equals sign is the value:

```nim
proc assignmentIn(word: Word, exported: bool): Option[Assignment] =
  var eq = word.text.find('=')
  while eq in 0 ..< word.bare:
    let name = nameBefore(word.text, eq)
    if isSecretName(name, exported) and not isReference(word.text, eq + 1):
      # The value is the rest of the word. Copying it for more than one
      # equals sign would take quadratic time on a hostile line.
      return secretAssignment(name, word.text[eq + 1 .. ^1], exported)
    eq = word.text.find('=', eq + 1)
```

`word.bare` is the number of characters in front of the first quote. An equals sign behind it is part of the quoted text and is judged where that text is split, with its own quotes resolved. In `ssh host "TOKEN=\"$TOKEN\" ./run"` the outer shell sees one word, and only the second round sees that the value is a variable.

`isSecretName` compares the end of the name with two lists. `SecretNameEndings` holds words that are clear in any case, such as `TOKEN`, `PASSWORD` and `API_KEY`. `SecretVariableEndings` holds endings such as `KEY` and `_PASS`, which only count in capitals, the way environment variables are written, or on a line with `export`. Other lower-case ones are usually ordinary options, such as `nokey=1` for `ffprobe`.

A variable doesn't have to be exported to count, so `GITHUB_TOKEN=abc gh pr list` and `docker run -e API_KEY=abc app` are found as well. `sort --key=2` is not, because a name directly behind a dash is a flag.

`isReference` and `secretAssignment` sort out the values that are no secret:

- an expansion, as in `$(gh auth token)` or `"$OTHER_KEY"`, also behind a scheme as in `"Bearer $TOKEN"`
- the path of a key file, as in `~/.keys/id`
- a search pattern, as in `grep "TOKEN=.*"`
- an empty value, and a setting such as `REQUIRE_PASSWORD=true`

Those lines contain no secret, and reporting them would punish the people who do it right. A `$` in single quotes is not expanded by the shell, so it belongs to the value. A slash needs a second look, because one in 64 base64 secrets starts with one. `isPath` takes `/home/bob/key` for a path and `/K7MDENG` for a secret, since a capital letter comes before the next slash.

**Finding credentials on command lines** starts with a table in config.nim. It says what to look for in the arguments of each program:

```nim
    CommandRule(
      programs: @["redis-cli"], flags: @[("-a", fkSecret), ("--pass", fkSecret)]
    ),
```

`fkSecret` means the value of the flag is the secret. `fkUserAndPassword` expects `user:password`, so `curl -u admin`, which asks for the password, is not reported. `curl -u sk_live_abc:` is, because APIs such as Stripe's take the key as the user name and leave the password empty. `fkAttachedSecret` is for `mysql -p`, which also asks unless the password is attached. Two things are searched for without a rule, because they mean the same for every program: an `Authorization:` header with a literal value, and a URL with `user:password@`.

Most clients count wherever their name stands, so a wrapper that the tool has never heard of cannot hide `sshpass` or `mysqldump`. `mysql` and `mariadb` are different. They are also common names of hosts, containers and images, which are followed by ports: `ssh mysql -p2222`, `docker run -d mysql -p3306:3306`. For these two, `ProgramSearch` follows the words to the place where a program can stand. That is the first word, or a later one behind `sudo`, `find -exec`, `docker exec` and similar wrappers. Some wrappers take a host or a container first, and `findsProgram` skips it:

```
docker exec -it mysql mysql -psecret
                |     |
                |     program
                container
```

**What the report shows** is never a piece of the original line. A command is described by the program and the flag from the matching rule, a secret by its variable name and `redactValue`. Masking the secret inside the line instead would mean parsing shell quoting without a single mistake, and one mistake puts a password into the report.

```
Secret in shell history (line ~12)
  API_KEY=sk-p*************
Sensitive command in history (line ~40): curl with -u
```

**History line limits** keep the work bounded:

```nim
  let olderLines = content.get.count('\n') - MaxHistoryLines
  var lineNumber = 0

  for line in content.get.splitLines():
    inc lineNumber
    if lineNumber <= olderLines:
      continue

    let command = decodeEntry(line[0 ..< min(line.len, MaxCommandLength)], format)
```

A developer who's been using the same shell for years might have hundreds of thousands of history entries. `MaxHistoryLines` is 50,000, and the loop skips the oldest lines, because secrets in recent ones are most likely still valid. Line numbers still count from the start of the file. The loop uses the `splitLines` iterator, which holds one line at a time. The `splitLines` proc would build a sequence of all lines first.

A single line is cut at `MaxCommandLength`, 64 KiB, before anything looks at it. The cut alone would not be enough. A loop that searches for the end of the value at every equals sign looks harmless, and so does one that checks all remaining words for every word that could be a program. Both take time proportional to the square of the line length. With such a loop, one line of 128 KiB that repeats `KEY=$,` keeps a scanner busy for seconds and one of 1 MiB for minutes, and nothing is printed until the last module is done. Whoever wrote that line may be the one under investigation. Both searches therefore go over the words of a line once, and the "limits" suite in `tests/test_cli.nim` runs such lines against a time limit.

At most 20 secrets and 10 commands are listed per file. If there are more, one extra finding gives the total.

**Recursive .env scanning** uses depth-limited directory walking:

```nim
proc walkForEnv(
    config: HarvestConfig, dir: string, depth: int, result: var CollectorResult
) =
  if depth > MaxEnvDepth:
    return
```

The depth limit of 5 and directory exclusions (`node_modules`, `vendor`, `.git`, `__pycache__`, `.venv`, `.cache`) keep the recursive walk fast. Without these limits, scanning a directory with deeply nested `node_modules` would take minutes.

### Keyring Collector: keyring.nim

The keyring collector scans five different credential stores. The KeePass scanner is notable for its recursive file search:

```nim
proc walkForKdbx(
    config: HarvestConfig, dir: string, depth: int, result: var CollectorResult
) =
  if depth > 5:
    return
```

KeePass database files (`.kdbx`) can be stored anywhere in the home directory, not just in a standard location. The recursive walk finds them wherever they are, while the depth limit and directory exclusions prevent runaway scanning.

The pass (password-store) scanner counts GPG-encrypted entries. Most stores sort them into folders, such as `work/aws/root.gpg`, so `countPassEntries` walks those too:

```nim
  for kind, path in walkEntries(config, dir, res):
    case kind
    of pcFile, pcLinkToFile:
      if path.endsWith(PassEntryExtension):
        inc result
    of pcDir:
      if not path.extractFilename().startsWith("."):
        result += countPassEntries(config, path, depth + 1, res)
    of pcLinkToDir:
      discard
```

Hidden folders are left out, because `pass` keeps its Git history in `.git`. The count of entries tells the user (or attacker) how many credentials are stored, even though the entries themselves are GPG-encrypted and not directly readable. If a folder could not be listed, the error is all there is to report. A smaller count would be a guess.

### App Token Collector: apptoken.nim

The app token collector describes the data directories of desktop applications as data rather than code. `AppTarget` is defined in types.nim, and each application is one entry:

```nim
const AppTargets = [
  AppTarget(
    path: SlackDir,
    description: "Slack desktop session data",
    secretFiles: ElectronSecretFiles,
    fileDescription: "Slack session file",
  ),
  ...
]
```

`ElectronSecretFiles` in config.nim lists where applications built on Electron keep a session: the `Cookies` database, and the `.ldb` and `.log` files in `Local Storage/leveldb`. `addAppFindings` in base.nim treats each entry the same way (see [Severity from Permissions](#severity-from-permissions)). The keyring collector uses it for Bitwarden.

Configuration files need one more question, because most of them exist with and without a credential in them. `ConfigTargets` lists each file with the keys that carry a secret and a description for both cases:

```nim
  ConfigTarget(
    path: GhCliHosts,
    secretKeys: GhCliSecretKeys,
    syntax: YamlSyntax,
    withSecret: "GitHub CLI OAuth token",
    withoutSecret: "GitHub CLI configuration",
  ),
```

`scanConfigFile` handles all of them with `hasSecretEntry` or, for JSON, `holdsSecret`. With a secret the file is HIGH and escalates. Without one it is INFO, or not reported at all when `withoutSecret` is empty. Searching the file for the word `token` or `password` is not enough. `gh` writes a `hosts.yml` without a token when the token is in the system keyring, and Helm writes `password: ""` for every public repository.

Rclone has a third case. It can encrypt its configuration with a password, and then starts the file with `RCLONE_ENCRYPT_V0:`. The target names that marker as `encryptionMarker`, and `scanConfigFile` grades such a file like an SSH key with a passphrase: INFO as long as it is private, and escalated once others can read it, because they can guess the password offline. The search for secret keys comes first, so a marker in a comment cannot hide a token below it.

The database credential scanning is more detailed. For PostgreSQL's `.pgpass`:

```nim
    var entryCount = 0
    for line in pgpass.get.splitLines():
      if line.strip().len > 0 and not line.strip().startsWith("#"):
        inc entryCount
```

Non-comment, non-empty lines are counted as connection entries. The count goes into the credential metadata so the output can show "PostgreSQL password file with 3 entries" rather than just "PostgreSQL password file found."

## Output Rendering

### Terminal Renderer: terminal.nim

The terminal renderer handles the complexity of aligning text in box-drawn tables when strings contain invisible ANSI color codes and multi-byte UTF-8 characters.

**Visual length calculation** strips ANSI escape sequences and counts only visible characters:

```nim
proc visualLen(s: string): int =
  var i = 0
  while i < s.len:
    if s[i] == '\e':
      while i < s.len and s[i] != 'm':
        inc i
      if i < s.len:
        inc i
    elif (s[i].ord and 0xC0) == 0x80:
      inc i
    else:
      inc result
      inc i
```

ANSI escapes start with `\e` and end at `m`. UTF-8 continuation bytes have the pattern `10xxxxxx` (the `0xC0` mask checks the top two bits). Only non-escape, non-continuation bytes count as visible characters. This is necessary because a string like `"\e[31mERROR\e[0m"` is 5 visible characters ("ERROR") but 14 bytes long.

**Box rows** use this visual length to pad each line to `BoxWidth` characters:

```nim
proc boxRow(content: string): string =
  let padding = BoxWidth - visualLen(content) - 1
  content & " ".repeat(max(padding, 0)) & BoxVertical & "\n"
```

The `-1` accounts for the closing `BoxVertical` character. This keeps the borders aligned regardless of how many color codes or Unicode characters are in the content. A path is never cut, so a long one pushes the border out.

Like every proc in this file, `boxRow` returns text instead of printing it. A proc that prints has to deal with a failing `stdout.write`, and under `raises: []` the easy way out is `except CatchableError: discard`, which hides a full disk. `renderTerminal` returns the whole report, and `main` finds out whether it got through.

**Severity badges** combine color and label:

```nim
proc sevBadge(sev: Severity): string =
  SeverityColors[sev] & ColorBold & " " & SeverityLabels[sev] & " " & ColorReset
```

The `SeverityColors` and `SeverityLabels` arrays are indexed by the `Severity` enum, so looking up the color for a severity is a direct array access.

### Untrusted Text: text.nim

A file name may contain any byte except `/` and NUL, including the escape sequences that a terminal acts on. Suppose the owner of the scanned home creates a directory with the name `x\e[40A\e[J` and puts a `.env` file in it. Printed as it is, the name moves the cursor up 40 lines and clears the rest of the screen. The report about the unprotected key above it is gone, and the administrator never knows.

`printableText` therefore handles every string that comes from the scanned home before it reaches the terminal: paths, descriptions, previews, errors and the target.

```nim
proc printableText*(text: string): string =
  for rune in validText(text).runes:
    if isControl(rune):
      result.add(spellOut($rune))
    else:
      result.add(rune)
```

The directory shows up as `x\x1B[40A\x1B[J`. In bash, `$'x\x1B[40A\x1B[J'` is that name again, so the finding can still be acted on.

`isControl` works on decoded characters, not on bytes. Besides the 32 classic control characters it covers DEL, the range U+0080 to U+009F, where U+009B starts a sequence just like `\e[`, and the bidirectional overrides, which can make `gpj.exe` read as `exe.jpg`. The bytes `0x80` to `0x9F` on their own say nothing: `À` is encoded as `C3 80`, and must stay an `À`.

`validText` comes first, because text has to be valid UTF-8 before it can be decoded. It writes every byte that is not as `\xNN`. The test is in `characters`, which `redactValue` uses as well:

```nim
    let rune = text.runeAt(i)
    let encoded = $rune
    let isValid =
      rune.int <= LastCodePoint and rune.int notin Surrogates and
      text.continuesWith(encoded, i)
```

Decoding and encoding again must give the same bytes. That catches stray bytes, cut-off characters, and overlong forms such as `E0 80 9B`, a disguise for `\e` that lenient decoders accept.

### JSON Renderer: json.nim

The JSON renderer converts each type to a `JsonNode` with recursive functions:

```nim
proc findingToJson(f: Finding): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["path"] = newJString(validText(f.path))
    result["category"] = newJString($f.category)
    result["severity"] = newJString($f.severity)
    result["description"] = newJString(validText(f.description))
    result["permissions"] = newJString(f.permissions)
    result["modified"] = newJString(f.modified)
    result["size"] = newJInt(f.size)
    if f.credential.isSome:
      result["credential"] = credentialToJson(f.credential.get())
```

The `{.cast(raises: []).}` block is needed because Nim's JSON operations technically can raise, but in practice won't when building objects from known-good data. The cast is scoped to just the JSON construction block.

The `$` operator on enum values produces the string representation ("browser", "critical", etc.) defined by the enum value assignments in types.nim.

Every string that comes from the scanned home passes `validText` first. A JSON document has to be valid UTF-8, and `newJString` does not check. One directory called `caf\xE9` would make the whole report unreadable for a strict parser such as Python's.

Control characters are a different matter here, because JSON can represent them without losing the original name. The standard library writes the first 32 as `\u001B` and so on, but leaves DEL, U+009B and the bidirectional overrides as they are. `renderJson` passes the finished document through `printableJson`, which escapes those as well. A parser reads the same text either way, and `credenum --format json` is safe to look at.

`saveJson` writes the document to the `--output` file:

```nim
  var statBuf: Stat
  let isFile = fstat(fd, statBuf) == 0 and S_ISREG(statBuf.st_mode)
  if isFile and (fchmod(fd, ownerOnly) != 0 or ftruncate(fd, 0) != 0):
    result = $strerror(errno)
  else:
    result = writeText(fd, renderJson(report))
```

The file is created with mode `0600`, and an older report with a wider mode is tightened before anything is written to it. The `isFile` test keeps `--output /dev/null` from changing the mode of the device when root runs the tool. `writeText` in text.nim checks every `write`, and `saveJson` checks `close` as well, because a full disk shows up there and `writeFile` would not notice.

## Testing Strategy

`just test` builds the binary and then compiles and runs `tests/test_all.nim`, which imports all other suites.

### Unit Tests: test_all.nim

The unit tests cover pure functions that don't require filesystem state:

**Redaction tests** verify boundary conditions:

```nim
suite "redactValue":
  test "short value fully redacted":
    check redactValue("abc", 4) == "***"

  test "value longer than showChars":
    check redactValue("mysecret", 4) == "myse****"
```

**Key detection tests** validate all six key headers plus negative cases:

```nim
suite "isPrivateKey":
  test "OpenSSH key":
    check isPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\ndata")
  test "public key rejected":
    check isPrivateKey("-----BEGIN PUBLIC KEY-----\ndata") == false
```

**Pattern matching tests** cover both true positives and true negatives:

```nim
suite "matchesSecretPattern":
  test "export with KEY=":
    check matchesSecretPattern("export API_KEY=some_value")
  test "non-secret assignment":
    check matchesSecretPattern("export PATH=/usr/bin") == false
```

**Text tests** check what the terminal gets to see:

```nim
suite "printableText":
  test "control and bidirectional characters are spelled out byte by byte":
    check printableText("a\e[2J\tb\n") == "a\\x1B[2J\\x09b\\x0A"
```

**Module parsing tests** verify the CLI-to-Category conversion including edge cases:

```nim
suite "parseModules":
  test "single module":
    check parseModules("ssh") == @[catSsh]
  test "unknown module ignored":
    check parseModules("fake,nonexistent").len == 0
```

### Scan Tests: test_*.nim

Most rules of this tool are about real files: their modes, their parent directories, links, and content in a dozen formats. These suites build a home for every case and run the real collectors on it. `homes.nim` keeps that short:

```nim
  test "a readable file in a closed home is not CRITICAL":
    let home = newHome(0o700)
    let env = home.plant("app/.env", "A=1\n", 0o644)
    check home.scan().findings(env).highest == "medium"
    setMode(home, 0o755)
    check home.scan().findings(env).highest == "critical"
```

`test_ssh`, `test_history`, `test_cloud`, `test_git`, `test_apptoken` and `test_stores` cover the collectors. `test_scan` holds the rules that apply to all of them: listed scan paths, excludes, exposure, unreadable paths and hostile files. `test_cli` runs the built binary to check arguments, output, exit codes, the report file, run time and memory use. `test_install` runs `install.sh` with a throwaway home. `test_docker` runs the scripts of the integration test, which is described below, without Docker.

Most suites pair a list of inputs that must be found with one that must stay quiet. A scanner that reports everything passes the first list, and one that reports nothing passes the second.

Run the tests as a normal user. The ones about unreadable files are skipped for root, because root can read everything.

### Integration Tests: Docker

The Docker-based integration test runs the static binary on a system that has nothing else of this project on it, against homes whose content is known exactly.

**The Dockerfile** uses a multi-stage build:

Stage 1 (builder): Compiles credenum from source using the official Nim Alpine image, producing a static binary.

Stage 2 (runtime): Ubuntu 24.04 with a `testuser` account and `ssh-keygen`. Ubuntu creates homes as `0750`, so the image opens the home to `0755`. Then it runs `plant.sh`.

**The planting script** creates two homes. `exposed` has credentials of all 7 categories, `harmless` has the same tools without a credential in them. Each file gets an exact mode:

```bash
key 0644 id_rsa_unprotected -t rsa -b 2048 -N ""

plant 0644 .aws/credentials <<'EOF'
[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
```

The AWS credentials at `0644` are readable for every user, which is CRITICAL. The unprotected SSH key is `0644` too, but `~/.ssh` is `0700`, so it stays HIGH. The files are generated instead of committed for two reasons: the SSH keys come from the real `ssh-keygen`, and files such as `.env`, which most repositories ignore, cannot go missing in a fresh clone.

**The validation script** scans both homes. Each `check` names one finding of the exposed home completely:

```bash
section cloud
check critical .aws/credentials          "AWS credentials file: 2 profiles, 1 static keys, 1 session keys"
```

A looser check is worth little. Searching the report for `static keys` also succeeds on "0 static keys", and says nothing about the severity. After the checks, the number of findings has to equal the number of checks, so a finding that nobody expected fails the test as well. The harmless home must produce nothing above INFO and exit code 0.

A test can be wrong in the same way as the code it tests. `test_docker.nim` runs `validate.sh` twice as part of `just test`: against the planted homes, where every check has to pass, and with the exposed home replaced by the harmless one, where every check has to fail.

Running integration tests: `just docker-test` builds the Docker image and runs the validation.

## Build System

### Nim Compiler Configuration: config.nims

The `config.nims` file configures the Nim compiler without command-line flags:

```nim
switch("mm", "orc")
```

ORC is Nim's modern memory management. It combines reference counting with a cycle collector, providing deterministic cleanup without a traditional garbage collector pause.

**Musl static linking:**

```nim
when defined(musl):
  var muslGcc = findExe("musl-gcc")
  if muslGcc.len > 0:
    switch("gcc.exe", muslGcc)
    switch("gcc.linkerexe", muslGcc)
  switch("passL", "-static")
```

When `-d:musl` is passed, the binary is linked statically and runs on any Linux system regardless of its C library. If `musl-gcc` is installed, the compiler uses it instead of the system gcc. If not, gcc links glibc statically. That gives the same independence at about three times the size, and needs the static version of glibc, which Debian and Ubuntu install together with gcc and Fedora packages as `glibc-static`.

**Cross-compilation:**

```nim
when defined(zigcc):
  const zigcc = thisDir() & "/scripts/zigcc"
  switch("cc", "clang")
  switch("clang.exe", zigcc)
  switch("clang.linkerexe", zigcc)

when defined(crossX86):
  switch("passC", "-target x86_64-linux-musl")
  switch("passL", "-target x86_64-linux-musl")
  switch("os", "linux")
  switch("cpu", "amd64")
```

[Zig](https://ziglang.org/download/) comes with a C compiler that can build for other architectures, and with the musl sources to link against. Passing target triples through `-passC` and `-passL` produces static binaries for them without needing a full cross-compilation sysroot. The compiler is called `zig cc`, two words, but Nim quotes the name of the C compiler and would look for one program with a space in its name. `scripts/zigcc` is a one-line script that closes the gap.

### Justfile Build Targets

The Justfile organizes commands by group:

**dev** group: `build` (debug), `run` (build + execute), `scan` (build + scan current user), `check` (type check without compilation)

**prod** group: `release` (optimized), `release-static` (static), `release-small` (static + UPX), `build-x86` (cross-compile x86_64 with Zig), `build-arm64` (cross-compile ARM64 with Zig)

**test** group: `test` (build, then unit and scan tests), `docker-build` (build test image), `docker-test` (full integration test)

**lint** group: `fmt` (format with nph), `fmt-check` (verify formatting)

The Justfile uses shell variables for DRY configuration:

```just
bin     := "bin/credenum"
src     := "src/harvester.nim"
```

All build targets reference these variables, so changing the binary name or entry point requires editing one line.

## Code Organization Principles

**One file per concern.** Each collector is its own file. Types are separate from config. Output renderers are separate from each other. This means you can understand the browser collector by reading `browser.nim` alone.

**Constants separate from logic.** All paths, patterns, thresholds, colors, and labels live in `config.nim`. Collectors import `config` to get their scan targets. This separation means you can audit every credential path the tool checks by reading one file.

**Shared utilities in base, not duplicated.** Permission checking, file reading, finding construction, and redaction are in `base.nim`. No collector reimplements file stat calls or finding construction.

**Types define the contract.** The `CollectorProc` type ensures every collector has the same signature. The `Report` type defines what output renderers receive. The `Severity` enum's ordering determines comparison behavior. These types are the architecture, enforced by the compiler.

## Extending the Code

### Adding a New Collector

1. Add a new `Category` value in `types.nim` (e.g., `catContainer = "container"`)
2. Add the module name, its description and the paths it looks at to `ModuleNames`, `ModuleDescriptions` and `ModuleTargets` in `config.nim`. The compiler rejects the arrays until all three have the entry. From then on the module runs by default and appears in `--help`, `--dry-run` and `--verbose`
3. Create `collectors/container.nim`:
   - Start with `{.push raises: [].}`
   - Import `../types`, `../config`, `base`
   - Implement `proc collect*(config: HarvestConfig): CollectorResult`
   - Use `newCollectorResult`, `makeFinding`, `makeFindingWithCred` from base.nim
4. Import and route in `runner.nim`:
   - `import collectors/container`
   - Add `of catContainer: container.collect` to the case statement
5. Add a suite in `tests/` and import it in `test_all.nim`
6. Plant a file for it in `tests/docker/plant.sh` and add the check to `validate.sh`

### Adding a New Scan Target to an Existing Collector

1. Add the path constant to `config.nim` (e.g., `PodmanConfig* = ".config/containers/auth.json"`), and to `ModuleTargets` if no listed directory or array covers it
2. Add scanning logic to the relevant collector (e.g., `apptoken.nim`). Read the file with `readFileContent` or `readJson`, and call `escalate` only when it holds a credential
3. Add the file to the collector's suite in `tests/`, once with and once without a credential
4. Plant the file in `tests/docker/plant.sh` and add the check to `validate.sh`

### Adding a New Output Format

1. Add a value to `OutputFormat` in `types.nim`
2. Create `output/sarif.nim` with a render proc that returns the document. Pass scanned strings through `validText`, or through `printableText` if the format cannot escape control characters
3. Add the case branch and CLI flag handling in `harvester.nim`

## Dependencies

The project uses only Nim's standard library. No external packages are required.

| Import | Purpose |
|--------|---------|
| `std/parseopt` | CLI argument parsing |
| `std/os` | File operations, path manipulation, home directory |
| `std/posix` | POSIX stat for permission inspection, bounded reads, checked writes |
| `std/strutils` | String operations (split, strip, find, contains) |
| `std/unicode` | Taking scanned text apart into characters |
| `std/times` | Timestamp formatting |
| `std/monotimes` | Performance timing |
| `std/options` | Optional[Credential] for findings, content of files that may be unreadable |
| `std/tables` | Credential metadata key-value pairs, options of the wrappers in `config.nim` |
| `std/sets`, `std/sequtils` | Removing duplicates, building constant lists |
| `std/json` | JSON output construction, reading JSON credential files |
| `std/base64` | OpenSSH key prefixes, computed at compile time |
| `std/unittest` | Test framework |
| `std/osproc`, `std/tempfiles` | Running the binary and creating throwaway homes in tests |

Zero external dependencies means no supply chain risk, no version conflicts, and no network access needed to build. The entire project compiles from a fresh Nim installation.

## Next Steps

- Read [04-CHALLENGES.md](./04-CHALLENGES.md) for extension ideas ranging from new collectors to remediation automation
- Try adding a new scan target to an existing collector. Start with something simple like adding Docker Compose credential detection to the apptoken collector
