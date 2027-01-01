# ©AngelaMos | 2026
# base.nim
#
# Shared collector utilities and Finding constructors
#
# Foundation layer used by all seven collector modules, and the only place that touches the scanned
# files. safeFileExists, safeDirExists, readFileHead, readFileContent and readJson apply the exclude
# patterns first, stay silent about a path that is missing or of the wrong type (such as a FIFO),
# record every other one they cannot look up or read in the module's error list, and read only up to
# a limit. A collector therefore gets content or nothing, never an empty string that stands for a
# failure. walkEntries leaves out excluded entries and special files, but records every directory it
# cannot open, even a missing one. A directory that may be missing or excluded has to pass
# safeDirExists first. readFileHead opens with O_NONBLOCK, because a path can be swapped for a FIFO
# after the check, and a plain open would then wait for a writer. directoryProblem explains why a
# scan target cannot be entered, and scanTargets lists what a module looks at in it.
#
# Wraps POSIX stat for permission inspection (getPermsString, getNumericPerms). isWorldReadable and
# isGroupReadable also check that every parent directory lets the other users through. escalate
# raises the severity of a file that holds a credential by those two checks. directorySeverity never
# goes above medium, because whoever can list a directory only learns the names in it.
#
# hasSecretEntry and holdsSecret look for a key with a real value in line-based and JSON
# configuration files. Not a real value are an empty one, null, a comment and a ${...} reference.
# entries splits a line by the ConfigSyntax of its format. In YAML one line can hold several
# entries, as in user: {token: abc}. closingQuote finds the end of a quoted text. makeFinding and
# makeFindingWithCred construct Finding objects (auto-populates permissions, modification time,
# and file size). addStoreFinding reports a file that is a finding by existing, addAppFindings the
# data directory of an application and each secret file in it that other users can read. Also
# provides redactValue for credential preview masking and setMeta for metadata insertion.
#
# Connects to:
#   types.nim       - Finding, Credential, Severity, Category, HarvestConfig, AppTarget,
#                      ConfigSyntax
#   config.nim      - ModuleTargets, permission bits and read limits
#   output/text.nim - characters, so that a preview shows whole ones

{.push raises: [].}

import std/[json, options, os, posix, strutils, tables, times]
import ../types
import ../config
import ../output/text

const
  Blanks* = {' ', '\t'}
  Quotes* = {'"', '\''}
  CommentMarks = {'#', ';'}
  ReferenceMark = "${"
  EmptyValues = ["", "null", "~"]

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

proc getModifiedTime*(path: string): string =
  try:
    let info = getFileInfo(path)
    result = $info.lastWriteTime.utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'")
  except CatchableError:
    result = "unknown"

proc getFileSizeBytes*(path: string): int64 =
  try:
    result = os.getFileSize(path)
  except CatchableError:
    result = -1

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

proc isGroupReadable*(path: string): bool =
  isReachable(path, GroupReadBit, GroupSearchBits)

proc expandHome*(config: HarvestConfig, subpath: string): string =
  result = config.targetDir / subpath

proc realPath*(path: string): string =
  try:
    result = expandFilename(path)
  except OSError:
    result = path

proc matchesExclude*(path: string, patterns: seq[string], root = ""): bool =
  let below =
    if path.startsWith(root & "/"):
      path[root.len .. ^1] & "/"
    else:
      path & "/"
  for pattern in patterns:
    if pattern.startsWith("/"):
      if (path & "/").startsWith(pattern & "/"):
        return true
    elif ("/" & pattern & "/") in below:
      return true

proc scanTargets*(config: HarvestConfig, category: Category): seq[string] =
  for target in ModuleTargets[category]:
    let path = expandHome(config, target)
    if not matchesExclude(path, config.excludePatterns, config.targetDir):
      result.add(path)

proc addError*(res: var CollectorResult, action: string, path: string, reason: string) =
  res.errors.add("Cannot " & action & " " & path & ": " & reason)

proc directoryProblem*(path: string): string =
  var statBuf: Stat
  if stat(cstring(path & "/."), statBuf) != 0:
    result = $strerror(errno)

proc entryMode(config: HarvestConfig, path: string, res: var CollectorResult): Mode =
  if matchesExclude(path, config.excludePatterns, config.targetDir):
    return
  var statBuf: Stat
  if stat(path.cstring, statBuf) == 0:
    result = statBuf.st_mode
  elif errno notin [ENOENT, ENOTDIR]:
    res.addError("access", path, $strerror(errno))

proc safeFileExists*(
    config: HarvestConfig, path: string, res: var CollectorResult
): bool =
  S_ISREG(entryMode(config, path, res))

proc safeDirExists*(
    config: HarvestConfig, path: string, res: var CollectorResult
): bool =
  S_ISDIR(entryMode(config, path, res))

iterator walkEntries*(
    config: HarvestConfig, dir: string, res: var CollectorResult
): tuple[kind: PathComponent, path: string] =
  try:
    for kind, path in walkDir(dir, checkDir = true, skipSpecial = true):
      if not matchesExclude(path, config.excludePatterns, config.targetDir):
        yield (kind, path)
  except OSError as e:
    res.addError("list", dir, e.msg.splitLines()[0])

proc readFileHead*(
    config: HarvestConfig, path: string, limit: int, res: var CollectorResult
): Option[string] =
  if not safeFileExists(config, path, res):
    return

  let fd = posix.open(path.cstring, O_RDONLY or O_NONBLOCK or O_CLOEXEC)
  if fd < 0:
    res.addError("read", path, $strerror(errno))
    return
  defer:
    discard posix.close(fd)

  var statBuf: Stat
  if fstat(fd, statBuf) != 0 or not S_ISREG(statBuf.st_mode):
    res.addError("read", path, "not a regular file")
    return

  var content = newString(min(limit, statBuf.st_size.int))
  var filled = 0
  while filled < content.len:
    let count = posix.read(fd, addr content[filled], content.len - filled)
    if count < 0:
      res.addError("read", path, $strerror(errno))
      return
    if count == 0:
      break
    filled += count
  content.setLen(filled)
  result = some(content)

proc readFileContent*(
    config: HarvestConfig, path: string, res: var CollectorResult, limit = MaxFileBytes
): Option[string] =
  result = readFileHead(config, path, limit + 1, res)
  if result.isSome and result.get.len > limit:
    res.errors.add(
      "Skipped " & path & ": larger than " & formatSize(limit, includeSpace = true)
    )
    result = none(string)

proc readJson*(
    config: HarvestConfig, path: string, res: var CollectorResult
): JsonNode =
  let content = readFileContent(config, path, res, MaxJsonBytes)
  if content.isNone:
    return nil
  if content.get.isEmptyOrWhitespace:
    return newJNull()
  try:
    result = parseJson(content.get)
  except CatchableError:
    res.addError("parse", path, "invalid JSON")

proc isSecretEntry(key: string, value: string, endings: openArray[string]): bool =
  if value in EmptyValues or value.startsWith(ReferenceMark):
    return false
  let name = key.toLowerAscii()
  for ending in endings:
    if name.endsWith(ending):
      return true

proc closingQuote*(text: string, start: int): int =
  result = start + 1
  while result < text.len and text[result] != text[start]:
    inc result, (if text[result] == '\\': 2 else: 1)
  result = min(result, text.len)

proc plainTextEnd(line: string, start: int, syntax: ConfigSyntax): int =
  result = start
  while result < line.len and line[result] notin syntax.itemMarks:
    if line[result] in syntax.commentMarks and
        line[result - 1] in Blanks + syntax.separators:
      return
    if line.continuesWith(ReferenceMark, result):
      result = max(result, line.find('}', result))
    inc result

iterator entries(
    line: string, syntax: ConfigSyntax
): tuple[key: string, value: string] =
  var start = 0
  while true:
    let cut = line.find(syntax.separators + syntax.itemMarks, start)
    if cut < 0:
      break
    let key = line[start ..< cut].strip(chars = Blanks + Quotes)
    start = cut + 1
    if line[cut] in syntax.itemMarks:
      continue

    while start < line.len and line[start] in Blanks:
      inc start
    if start < line.len and line[start] in Quotes:
      let close = closingQuote(line, start)
      yield (key, line[start + 1 ..< close])
      start = plainTextEnd(line, close + 1, syntax)
    else:
      let close = plainTextEnd(line, start, syntax)
      yield (key, line[start ..< close].strip())
      start = close
    if start < line.len and line[start] in syntax.commentMarks:
      break

proc hasSecretEntry*(
    content: string, endings: openArray[string], syntax: ConfigSyntax
): bool =
  for line in content.splitLines():
    let entry = line.strip()
    if entry.len == 0 or entry[0] in CommentMarks:
      continue
    for key, value in entries(entry, syntax):
      if isSecretEntry(key, value, endings):
        return true

proc holdsSecret*(node: JsonNode, endings: openArray[string]): bool =
  if node.isNil:
    return false
  case node.kind
  of JObject:
    for key, value in node:
      if value.kind == JString and isSecretEntry(key, value.getStr, endings):
        return true
      if holdsSecret(value, endings):
        return true
  of JArray:
    for item in node:
      if holdsSecret(item, endings):
        return true
  else:
    discard

proc makeFinding*(
    path: string, description: string, category: Category, severity: Severity
): Finding =
  Finding(
    path: path,
    category: category,
    severity: severity,
    description: description,
    credential: none(Credential),
    permissions: getPermsString(path),
    modified: getModifiedTime(path),
    size: getFileSizeBytes(path),
  )

proc makeFindingWithCred*(
    path: string,
    description: string,
    category: Category,
    severity: Severity,
    cred: Credential,
): Finding =
  Finding(
    path: path,
    category: category,
    severity: severity,
    description: description,
    credential: some(cred),
    permissions: getPermsString(path),
    modified: getModifiedTime(path),
    size: getFileSizeBytes(path),
  )

proc newCollectorResult*(name: string, category: Category): CollectorResult =
  CollectorResult(
    name: name, category: category, findings: @[], durationMs: 0, errors: @[]
  )

proc escalate*(base: Severity, path: string): Severity =
  if isWorldReadable(path):
    svCritical
  elif isGroupReadable(path):
    max(base, svHigh)
  else:
    base

proc addStoreFinding*(
    config: HarvestConfig,
    path: string,
    description: string,
    category: Category,
    res: var CollectorResult,
) =
  if safeFileExists(config, path, res):
    res.findings.add(makeFinding(path, description, category, escalate(svMedium, path)))

proc directorySeverity*(path: string): Severity =
  let perms = getNumericPerms(path)
  if perms < 0 or (perms and NonOwnerBits) == 0:
    svInfo
  elif isWorldReadable(path) or isGroupReadable(path):
    svMedium
  else:
    svLow

iterator matchingFiles(
    config: HarvestConfig, pattern: string, res: var CollectorResult
): string =
  let (dir, name, extension) = splitFile(pattern)
  if name != "*":
    if safeFileExists(config, pattern, res):
      yield pattern
  elif safeDirExists(config, dir, res):
    for kind, path in walkEntries(config, dir, res):
      if kind in {pcFile, pcLinkToFile} and path.endsWith(extension):
        yield path

proc addAppFindings*(
    config: HarvestConfig,
    target: AppTarget,
    category: Category,
    res: var CollectorResult,
) =
  let appDir = expandHome(config, target.path)
  if not safeDirExists(config, appDir, res):
    return
  res.findings.add(
    makeFinding(appDir, target.description, category, directorySeverity(appDir))
  )
  for pattern in target.secretFiles:
    for path in matchingFiles(config, appDir / pattern, res):
      let severity = escalate(svInfo, path)
      if severity > svInfo:
        res.findings.add(makeFinding(path, target.fileDescription, category, severity))

proc setMeta*(cred: var Credential, key: string, val: string) =
  {.cast(raises: []).}:
    cred.metadata[key] = val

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
