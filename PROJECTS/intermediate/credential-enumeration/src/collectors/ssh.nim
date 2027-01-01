# ©AngelaMos | 2026
# ssh.nim
#
# SSH key and configuration collector
#
# Scans the target's ~/.ssh directory for credential exposure across
# four areas. scanKeys walks the directory and its subdirectories for
# files with a line that is a private key header, following symlinks to
# files but not to directories. Each key is classified as encrypted or
# unencrypted: PEM and PKCS#8 say so in clear text, the OpenSSH format
# names its cipher at the start of the base64 body. Unencrypted keys are
# HIGH, and escalate raises any key that other users can read.
# scanConfig counts the host entries of ssh_config and looks for the
# settings in SshWeakSettings. A setting that is repeated for several
# hosts is one finding with its number. parseOption reads a line in the
# forms ssh accepts, with blanks or an equals sign and with quotes around
# a word, but not inside one. scanAuthorizedKeys counts non-comment
# public key entries. scanKnownHosts counts known host entries. Also
# reports a .ssh directory that is open to more users than its owner.
#
# Connects to:
#   collectors/base.nim - expandHome, safeDirExists, walkEntries,
#                          readFileHead, readFileContent, makeFinding,
#                          makeFindingWithCred, escalate,
#                          directorySeverity
#   config.nim          - SshDir, SshKeyHeaders, OpenSshHeader,
#                          OpenSshMagic, OpenSshNoCipher,
#                          EncryptedPkcs8Header, EncryptedPemMarker,
#                          SshKeyReadLimit, MaxSshDepth, SshSafeDirPerms,
#                          SshConfig, SshHostKeyword, SshAllHosts,
#                          SshWeakSettings, SshAuthorizedKeys,
#                          SshKnownHosts

{.push raises: [].}

import std/[monotimes, options, os, strutils, tables, times]
import ../types
import ../config
import base

proc privateKeyType(content: string): string =
  for line in content.splitLines():
    for (header, keyType) in SshKeyHeaders:
      if line.strip(leading = false) == header:
        return keyType

proc isPrivateKey*(content: string): bool =
  privateKeyType(content).len > 0

proc isEncrypted*(content: string): bool =
  let start = content.find(OpenSshHeader)
  if start >= 0:
    let body = content[start + OpenSshHeader.len .. ^1].strip(trailing = false)
    return body.startsWith(OpenSshMagic) and not body.startsWith(OpenSshNoCipher)
  result = EncryptedPkcs8Header in content or EncryptedPemMarker in content

proc scanKeyFile(config: HarvestConfig, path: string, result: var CollectorResult) =
  let head = readFileHead(config, path, SshKeyReadLimit, result)
  if head.isNone or not isPrivateKey(head.get):
    return

  let encrypted = isEncrypted(head.get)
  let keyType = privateKeyType(head.get)
  let sev = escalate(if encrypted: svInfo else: svHigh, path)

  let desc =
    if encrypted:
      keyType & " private key (passphrase-protected)"
    else:
      keyType & " private key (no passphrase)"

  var cred = Credential(
    source: path,
    credType: "ssh_private_key",
    preview: keyType & " key",
    metadata: initTable[string, string](),
  )
  cred.setMeta("encrypted", $encrypted)
  cred.setMeta("permissions", getPermsString(path))

  result.findings.add(makeFindingWithCred(path, desc, catSsh, sev, cred))

proc walkForKeys(
    config: HarvestConfig, dir: string, depth: int, result: var CollectorResult
) =
  if depth > MaxSshDepth:
    return
  for kind, path in walkEntries(config, dir, result):
    case kind
    of pcFile, pcLinkToFile:
      scanKeyFile(config, path, result)
    of pcDir:
      walkForKeys(config, path, depth + 1, result)
    of pcLinkToDir:
      discard

proc scanKeys(config: HarvestConfig, result: var CollectorResult) =
  let sshPath = expandHome(config, SshDir)
  if not safeDirExists(config, sshPath, result):
    return

  let sev = directorySeverity(sshPath)
  if sev > svInfo:
    result.findings.add(
      makeFinding(
        sshPath,
        "SSH directory permissions " & getPermsString(sshPath) & " (expected " &
          SshSafeDirPerms & ")",
        catSsh,
        sev,
      )
    )

  walkForKeys(config, sshPath, 0, result)

proc parseOption(line: string): tuple[keyword: string, value: string] =
  let words = line.replace('=', ' ').splitWhitespace(maxsplit = 2)
  if words.len > 1:
    result.keyword = words[0].strip(chars = Quotes).toLowerAscii()
    result.value = words[1].strip(chars = Quotes).toLowerAscii()

proc scanConfig(config: HarvestConfig, result: var CollectorResult) =
  let configPath = expandHome(config, SshDir / SshConfig)
  let content = readFileContent(config, configPath, result)
  if content.isNone:
    return

  var hostCount = 0
  var weakCounts: array[SshWeakSettings.len, int]

  for line in content.get.splitLines():
    let (keyword, value) = parseOption(line)
    if keyword == SshHostKeyword and value != SshAllHosts:
      inc hostCount
    for i, (setting, weakValues, _) in SshWeakSettings:
      if keyword == setting and value in weakValues:
        inc weakCounts[i]

  if hostCount > 0:
    result.findings.add(
      makeFinding(
        configPath, "SSH config with " & $hostCount & " host entries", catSsh, svInfo
      )
    )

  for i, (_, _, description) in SshWeakSettings:
    if weakCounts[i] == 0:
      continue
    var desc = "Weak SSH setting: " & description
    if weakCounts[i] > 1:
      desc &= " (" & $weakCounts[i] & " times)"
    result.findings.add(makeFinding(configPath, desc, catSsh, svMedium))

proc scanAuthorizedKeys(config: HarvestConfig, result: var CollectorResult) =
  let akPath = expandHome(config, SshDir / SshAuthorizedKeys)
  let content = readFileContent(config, akPath, result)
  if content.isNone:
    return

  var keyCount = 0
  for line in content.get.splitLines():
    if line.strip().len > 0 and not line.strip().startsWith("#"):
      inc keyCount

  if keyCount > 0:
    result.findings.add(
      makeFinding(akPath, $keyCount & " authorized public keys", catSsh, svInfo)
    )

proc scanKnownHosts(config: HarvestConfig, result: var CollectorResult) =
  let khPath = expandHome(config, SshDir / SshKnownHosts)
  let content = readFileContent(config, khPath, result)
  if content.isNone:
    return

  var hostCount = 0
  for line in content.get.splitLines():
    if line.strip().len > 0 and not line.strip().startsWith("#"):
      inc hostCount

  if hostCount > 0:
    result.findings.add(
      makeFinding(khPath, $hostCount & " known hosts", catSsh, svInfo)
    )

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("ssh", catSsh)
  let start = getMonoTime()

  scanKeys(config, result)
  scanConfig(config, result)
  scanAuthorizedKeys(config, result)
  scanKnownHosts(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
