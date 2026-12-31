# ©AngelaMos | 2026
# git.nim
#
# Git credential store and token collector
#
# Scans for Git-related credential exposure in three areas.
# scanGitCredentials reads the two files git-credential-store uses by
# default and counts their URL entries, which hold the passwords in
# plaintext (severity high, critical if readable by everyone).
# scanGitConfig reads ~/.gitconfig and ~/.config/git/config once each.
# scanHelpers lists the credential helpers of all credential sections,
# flagging the "store" helper as medium severity since it persists
# plaintext, and names only the program of a helper because its
# arguments may hold a secret. scanTokens searches for GitHub token
# prefixes (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_) and GitLab token
# prefixes (glpat-), reporting one token of each provider per file with
# a redacted preview.
#
# Connects to:
#   collectors/base.nim - expandHome, readFileContent, getPermsString,
#                          makeFinding, makeFindingWithCred, escalate,
#                          redactValue
#   config.nim          - GitCredentialFiles, GitConfigFiles,
#                          GitCredentialSection, GitStoreHelper,
#                          GitStoreCommand, GitHubTokenPatterns,
#                          GitLabTokenPatterns

{.push raises: [].}

import std/[monotimes, options, sequtils, sets, strutils, tables, times]
import ../types
import ../config
import base

const
  TokenChars = IdentChars + {'-'}
  TokenPreviewLength = 20
  TokenShownChars = 8

proc scanGitCredentials(config: HarvestConfig, result: var CollectorResult) =
  for subpath in GitCredentialFiles:
    let credPath = expandHome(config, subpath)
    let content = readFileContent(config, credPath, result)
    if content.isNone:
      continue

    var credCount = 0
    for line in content.get.splitLines():
      if "://" in line:
        inc credCount

    if credCount == 0:
      continue

    var cred = Credential(
      source: credPath,
      credType: "git_plaintext_credentials",
      preview: $credCount & " stored credentials",
      metadata: initTable[string, string](),
    )
    cred.setMeta("count", $credCount)
    cred.setMeta("permissions", getPermsString(credPath))

    result.findings.add(
      makeFindingWithCred(
        credPath,
        "Plaintext Git credential store with " & $credCount & " entries",
        catGit,
        escalate(svHigh, credPath),
        cred,
      )
    )

proc helperName(command: string): string =
  let program = command.split({' ', '\t', '='}, maxsplit = 1)[0]
  if program == GitStoreHelper or GitStoreCommand in command:
    GitStoreHelper
  else:
    program

proc credentialHelpers(content: string): OrderedSet[string] =
  var section = ""
  for line in content.splitLines():
    var entry = line.strip()
    if entry.startsWith("["):
      let close = entry.find(']')
      section = entry[0 .. close].toLowerAscii()
      entry = entry[close + 1 .. ^1].strip()
    if not section.startsWith(GitCredentialSection):
      continue

    let parts = entry.split('=', maxsplit = 1)
    if parts.len < 2 or parts[0].strip().toLowerAscii() != "helper":
      continue
    let command = parts[1].strip(chars = {' ', '\t', '"'})
    if command.len > 0:
      result.incl(helperName(command))
    elif section == GitCredentialSection & "]":
      result.clear()

proc scanHelpers(path: string, content: string, result: var CollectorResult) =
  let helpers = credentialHelpers(content)
  if helpers.len == 0:
    return
  let sev = if GitStoreHelper in helpers: svMedium else: svInfo
  result.findings.add(
    makeFinding(
      path, "Git credential helper configured: " & helpers.toSeq.join(", "), catGit, sev
    )
  )

proc scanTokens(
    path: string,
    content: string,
    prefixes: openArray[string],
    credType: string,
    description: string,
    result: var CollectorResult,
) =
  for prefix in prefixes:
    let first = content.find(prefix)
    if first < 0:
      continue

    var last = first
    while last < min(first + TokenPreviewLength, content.len) and
        content[last] in TokenChars:
      inc last

    let cred = Credential(
      source: path,
      credType: credType,
      preview: redactValue(content[first ..< last], TokenShownChars),
      metadata: initTable[string, string](),
    )
    result.findings.add(
      makeFindingWithCred(path, description, catGit, escalate(svHigh, path), cred)
    )
    return

proc scanGitConfig(config: HarvestConfig, result: var CollectorResult) =
  for subpath in GitConfigFiles:
    let path = expandHome(config, subpath)
    let content = readFileContent(config, path, result)
    if content.isNone:
      continue

    scanHelpers(path, content.get, result)
    scanTokens(
      path, content.get, GitHubTokenPatterns, "github_token",
      "GitHub personal access token detected", result,
    )
    scanTokens(
      path, content.get, GitLabTokenPatterns, "gitlab_token",
      "GitLab personal access token detected", result,
    )

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("git", catGit)
  let start = getMonoTime()

  scanGitCredentials(config, result)
  scanGitConfig(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
