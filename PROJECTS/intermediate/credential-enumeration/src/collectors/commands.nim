# ©AngelaMos | 2026
# commands.nim
#
# Credential detection in recorded command lines
#
# splitCommands splits a line into simple commands and their words the
# way a shell does, honouring quotes, backslashes and separators, and
# replaces every expansion by a marker. Command substitutions and quoted
# text are split again as lines of their own, so the client in
# ssh host 'mysql -psecret' and in alias db='mysql -psecret' is found.
# Each word remembers how many of its characters came before the first
# quote. What follows is judged where the quoted text is split, so every
# equals sign is judged once and with the quotes around it resolved.
#
# findAssignment returns the first secret variable that is given a
# literal value. Names like password and api_key count in any case, other
# names ending in KEY only in capitals or on a line with export, because
# lower-case ones are ordinary options (nokey=1). Not a secret are an
# empty value, an on/off value (REQUIRE_PASSWORD=true), one the shell
# fills in later ($VAR, $(command), also behind a scheme as in
# "Bearer $VAR"), the path of a key file, and a search pattern. A secret
# in base64 may start with a slash like a path, but has a capital letter
# before the next one. A quote that stays open to the end of the line
# holds a secret, because it starts a pasted key. fish sets variables
# without an equals sign, and a literal in Python always has quotes, so
# both are read separately.
#
# credentialCommand looks for a client that is given a credential. The
# CommandRules in config.nim say which of its flags carry one. A client
# counts wherever its name stands, except for the ServerNames, which are
# also common names of hosts, containers and images. For those,
# ProgramSearch follows the words to a place where a program can stand:
# the first word, or a later one behind sudo, find -exec, the fields of a
# crontab line, docker exec and similar wrappers. The host or container
# that some of them take first is skipped. An Authorization header counts
# for any program. The result names the program and the flag from those
# rules and never repeats text from the line. hasUrlPassword finds
# user:password@host in any URL.
#
# Connects to:
#   types.nim               - HistoryFormat, CommandRule, FlagKind
#   config.nim              - SecretNameEndings, SecretVariableEndings,
#                              SwitchValues, AuthSchemes, PathStarts,
#                              PatternStarts, AuthorizationHeader,
#                              CommandRules, ServerNames, CommandStarts,
#                              CommandWrappers, TargetWrappers,
#                              ContainerExec, WrapperValueFlags,
#                              MaxCommandNesting
#   collectors/base.nim     - closingQuote, Blanks, Quotes
#   collectors/history.nim  - calls both searches for every history line
#   collectors/apptoken.nim - hasUrlPassword for MongoDB connection strings

{.push raises: [].}

import std/[options, sequtils, strutils, tables]
import ../types
import ../config
import base

type
  Assignment* = tuple[name: string, value: string]
  FlagUse = tuple[value: string, attached: bool]

  Word = tuple[text: string, bare: int]
  Command = seq[Word]

  TargetState = enum
    tsNone
    tsExpected
    tsUncertain

  ProgramSearch = object
    programs: array[CommandRules.len, string]
    isWrapped: bool
    isFound: bool
    target: TargetState
    valueFlags: string

const
  Expansion = '\0'
  LateExpansion = " " & Expansion
  Separators = {';', '&', '|', '(', ')', '\n'}
  WordEnds = Blanks + {'<', '>'}
  EscapedInQuotes = {'$', '`', '"', '\\'}
  UserInfoEnds = Blanks + Quotes + {'/', '?', '#'}
  SubscriptTail = Blanks + Quotes + {']'}
  FlagMarks = {'-', '/', '$', Expansion}
  SecretChars = Letters + Digits + {'\n', '\x80' .. '\xFF'}
  ScheduleChars = Digits + {'*', '/', ',', '-'}
  ExportCommand = "export "
  FishSetCommand = "set"
  MaxNameLength = 128

proc textAt(command: Command, index: int): string =
  if index in command.low .. command.high:
    result = command[index].text

proc isSecretName(name: string, exported = false): bool =
  let upper = name.toUpperAscii()
  let variable = if exported: upper else: name
  SecretNameEndings.anyIt(upper.endsWith(it)) or
    SecretVariableEndings.anyIt(variable.endsWith(it))

proc isSwitch(value: string): bool =
  value.toLowerAscii() in SwitchValues

proc isScheme(value: string): bool =
  value.toLowerAscii() in AuthSchemes

proc isLiteral(value: string): bool =
  value.len > 0 and value[0] != Expansion and LateExpansion notin value

proc isPath(text: string, at: int): bool =
  if text.continuesWith("/", at):
    let next = text.find({'/'} + UppercaseLetters, at + 1)
    return next < 0 or text[next] == '/'
  result = PathStarts.anyIt(text.continuesWith(it, at))

proc isReference(text: string, at = 0): bool =
  text.continuesWith($Expansion, at) or isPath(text, at) or
    PatternStarts.anyIt(text.continuesWith(it, at))

proc secretAssignment(
    name: string, value: string, exported = false
): Option[Assignment] =
  let secret = value.strip(chars = Quotes)
  if isSecretName(name, exported) and isLiteral(secret) and not isReference(secret) and
      not isSwitch(secret) and secret.contains(SecretChars):
    result = some((name, secret))

proc nameBefore(text: string, eq: int): string =
  var last = eq - 1
  while last >= 0 and text[last] in SubscriptTail:
    dec last
  var first = last
  while first >= 0 and text[first] in IdentChars:
    dec first
  if last - first <= MaxNameLength and (first < 0 or text[first] notin FlagMarks):
    result = text[first + 1 .. last]

proc substitution(line: string, start: int): Slice[int] =
  if line[start] == '`':
    let close = line.find('`', start + 1)
    return start + 1 .. (if close < 0: line.high else: close - 1)
  if line.continuesWith("$(", start):
    var depth = 0
    for i in start + 1 .. line.high:
      if line[i] == '(':
        inc depth
      elif line[i] == ')':
        dec depth
        if depth == 0:
          return start + 2 .. i - 1
    return start + 2 .. line.high
  result = start .. start - 1

proc splitCommands(line: string, depth = 0): seq[Command] =
  var
    command: Command = @[]
    nested: seq[Command] = @[]
    word = ""
    bare = -1
    inWord = false
    quote = ' '
    i = 0

  template endWord() =
    if inWord:
      if bare < 0:
        bare = word.len
      let quoted = word[bare .. ^1]
      if depth < MaxCommandNesting and quoted.contains(Blanks + {'='}):
        nested.add(splitCommands(quoted, depth + 1))
      command.add((word, bare))
      word = ""
      bare = -1
      inWord = false

  template endCommand() =
    endWord()
    if command.len > 0:
      result.add(command)
      command = @[]
    result.add(nested)
    nested = @[]

  while i < line.len:
    let c = line[i]
    if quote == '\'':
      if c == '\'':
        quote = ' '
      else:
        word.add(c)
    elif c == '\\' and i < line.high:
      inc i
      let isKept =
        if quote == '"':
          line[i] notin EscapedInQuotes
        else:
          line[i] in Letters + Digits
      if isKept:
        word.add(c)
      word.add(line[i])
      inWord = true
    elif c == '$' and quote == ' ' and i < line.high and line[i + 1] in Quotes:
      discard
    elif c in {'$', '`'}:
      word.add(Expansion)
      inWord = true
      if depth < MaxCommandNesting:
        let inner = substitution(line, i)
        if inner.len > 0:
          nested.add(splitCommands(line[inner], depth + 1))
          i = inner.b + 1
    elif quote == '"':
      if c == '"':
        quote = ' '
      else:
        word.add(c)
    elif c in Quotes:
      quote = c
      inWord = true
      if bare < 0:
        bare = word.len
    elif c in WordEnds:
      endWord()
    elif c in Separators:
      endCommand()
    else:
      word.add(c)
      inWord = true
    inc i
  if quote != ' ':
    word.add('\n')
  endCommand()

proc assignmentIn(word: Word, exported: bool): Option[Assignment] =
  var eq = word.text.find('=')
  while eq in 0 ..< word.bare:
    let name = nameBefore(word.text, eq)
    if isSecretName(name, exported) and not isReference(word.text, eq + 1):
      # The value is the rest of the word. Copying it for more than one
      # equals sign would take quadratic time on a hostile line.
      return secretAssignment(name, word.text[eq + 1 .. ^1], exported)
    eq = word.text.find('=', eq + 1)

proc shellAssignment(command: Command, exported: bool): Option[Assignment] =
  for i, word in command:
    let next = command.textAt(i + 1)
    result = assignmentIn(word, exported)
    if word.text == "=" and next.len > 0 and command[i + 1].bare == 0:
      let variable = command.textAt(i - 1)
      result = secretAssignment(nameBefore(variable, variable.len), next, exported)
    if result.isSome and not (isScheme(result.get.value) and next.startsWith(Expansion)):
      return
  result = none(Assignment)

proc fishAssignment(command: Command): Option[Assignment] =
  var at = 0
  while at < command.len and command[at].text != FishSetCommand:
    inc at
  inc at
  while command.textAt(at).startsWith('-'):
    inc at
  let variable = command.textAt(at)
  result = secretAssignment(nameBefore(variable, variable.len), command.textAt(at + 1))

proc pythonAssignment(line: string): Option[Assignment] =
  var eq = -1
  var i = 0
  while i < line.len:
    let c = line[i]
    if c in Quotes:
      let close = closingQuote(line, i)
      if eq >= 0:
        result = secretAssignment(nameBefore(line, eq), line[i + 1 ..< close])
      if result.isSome:
        return
      i = close
    if c notin Blanks:
      eq = if c == '=': i else: -1
    inc i

proc findAssignment*(command: string, format = hfShell): Option[Assignment] =
  if format == hfPython:
    return pythonAssignment(command)
  if format != hfFish and '=' notin command:
    return
  let exported = ExportCommand in command
  for words in splitCommands(command):
    result = shellAssignment(words, exported)
    if result.isNone and format == hfFish:
      result = fishAssignment(words)
    if result.isSome:
      return

proc isAssignmentWord(word: string): bool =
  let eq = word.find('=')
  eq > 0 and word[0 ..< eq].allCharsInSet(IdentChars)

proc programName(word: string): string =
  if ':' notin word:
    result = word[word.rfind('/') + 1 .. ^1].strip(trailing = false, chars = {'\\'})

proc isSchedule(field: string): bool =
  field.startsWith('@') or (field.len > 0 and field.allCharsInSet(ScheduleChars))

proc takesNextWord(flag: string, valueFlags: string): bool =
  if flag.startsWith('-') and not flag.startsWith("--"):
    for i in 1 .. flag.high:
      if flag[i] in valueFlags:
        return i == flag.high

proc findsProgram(search: var ProgramSearch, name: string, previous: string): bool =
  let isFirst = previous.len == 0 or previous in CommandStarts
  let mayBeValue = previous.startsWith("--") and '=' notin previous
  if isFirst or name == ContainerExec:
    search = ProgramSearch()
  elif search.isFound:
    return false
  elif search.target == tsExpected:
    search.target = if mayBeValue: tsUncertain else: tsNone
    return false

  result = true
  if name in TargetWrappers and not (isFirst and name == ContainerExec):
    search.isWrapped = true
    search.target = tsExpected
    search.valueFlags = TargetWrappers.getOrDefault(name)
  elif name in CommandWrappers:
    search.isWrapped = true
    search.target = tsNone
  elif not search.isWrapped and isSchedule(name):
    search.target = tsUncertain
  elif search.target == tsUncertain and not mayBeValue:
    search.target = tsNone
  elif not (search.isWrapped and previous.startsWith('-')):
    search.isFound = true

proc visit(search: var ProgramSearch, command: Command, index: int) =
  var word = command[index].text
  let previous = command.textAt(index - 1)
  let isOption = index == 0 and '=' in word
  let isValue =
    previous in WrapperValueFlags or
    (search.target != tsNone and takesNextWord(previous, search.valueFlags))
  if isOption:
    word = word[word.find('=') + 1 .. ^1]
  elif word.startsWith('-') or isAssignmentWord(word) or isValue:
    return

  let name = programName(word)
  let canBeProgram = isOption or search.findsProgram(name, previous)
  for rule in CommandRules.low .. CommandRules.high:
    if name in CommandRules[rule].programs and (canBeProgram or name notin ServerNames):
      search.programs[rule] = name

proc flagUse(
    command: Command, index: int, flag: string, switches: string
): Option[FlagUse] =
  let word = command[index].text
  if word == flag:
    return some((command.textAt(index + 1), false))
  if flag.startsWith("--"):
    if word.startsWith(flag & "="):
      return some((word[flag.len + 1 .. ^1], true))
  elif not word.startsWith("--"):
    let at = word.find(flag[1])
    if at > 0 and word[1 ..< at].allIt(it in switches):
      if at == word.high:
        return some((command.textAt(index + 1), false))
      return some((word[at + 1 .. ^1], true))

proc passwordOf(userInfo: string): string =
  let colon = userInfo.find(':')
  if colon >= 0:
    result = userInfo[colon + 1 .. ^1]

proc credentialFlag(command: Command, index: int, rule: CommandRule): string =
  for (flag, kind) in rule.flags:
    let use = flagUse(command, index, flag, rule.switches)
    if use.isNone:
      continue
    let (value, attached) = use.get
    let secret =
      case kind
      of fkSecret:
        value
      of fkAttachedSecret:
        if attached: value else: ""
      of fkUserAndPassword:
        if value.endsWith(':'):
          value[0 ..< value.high]
        else:
          passwordOf(value)
    if isLiteral(secret):
      return flag

proc holdsPhrase(word: string, phrase: string): bool =
  if phrase.len == 0 or word.len <= phrase.len:
    return false
  let at = word.toLowerAscii().find(phrase)
  if at < 0:
    return false
  let text = word[at + phrase.len .. ^1].strip()
  result = isLiteral(text) and not isScheme(text)

proc clientCredential(command: Command): string =
  var search = ProgramSearch()
  for index in command.low .. command.high:
    let word = command[index].text
    for rule, program in search.programs:
      if program.len == 0:
        continue
      let phrase = CommandRules[rule].phrase
      if holdsPhrase(word, phrase):
        return program & " with " & phrase.strip(chars = {' ', ':', '\''})
      if word.startsWith('-'):
        let flag = credentialFlag(command, index, CommandRules[rule])
        if flag.len > 0:
          return program & " with " & flag
    search.visit(command, index)

proc hasUrlPassword*(text: string): bool =
  var at = text.find("://")
  while at >= 0:
    let first = at + "://".len
    let close = text.find(UserInfoEnds, first)
    let authority = text[first ..< (if close < 0: text.len else: close)]
    let password = passwordOf(authority[0 ..< max(authority.rfind('@'), 0)])
    if password.len > 0 and password[0] notin {'$', '`'}:
      return true
    at = text.find("://", first)

proc credentialCommand*(command: string): string =
  let commands = splitCommands(command)
  for words in commands:
    result = clientCredential(words)
    if result.len > 0:
      return
  for words in commands:
    if words.anyIt(holdsPhrase(it.text, AuthorizationHeader)):
      return "authorization header"
  if hasUrlPassword(command):
    result = "URL with embedded password"
