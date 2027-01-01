# ©AngelaMos | 2026
# cloud.nim
#
# Cloud provider configuration collector
#
# Scans for credential exposure across four cloud platforms. scanAws
# parses ~/.aws/credentials and ~/.aws/config with one parser for
# profile counts, static keys (AKIA prefix), session keys (ASIA prefix)
# and keys of S3-compatible services, plus SSO and MFA settings, and
# looks for tokens in the AWS CLI caches. scanGcp grades the application
# default credentials and the accounts gcloud keeps by the type named in
# the file, and walks the top level of the gcloud config directory for
# additional service account key files. scanAzure checks the token caches
# and the service principal store. scanKubernetes parses ~/.kube/config
# to count contexts and users and to find tokens, client keys and
# passwords. kubectl reads any YAML there, so also the flow style with
# braces and JSON, which is a form of it. countItems counts the list
# items of one top-level section in either style. Lists inside an item,
# such as the env entries of an exec plugin, lie deeper than the item and
# do not count. Severity follows from what the file holds, and only files
# that hold a credential are escalated for being readable by others.
#
# Connects to:
#   collectors/base.nim - expandHome, safeDirExists, walkEntries,
#                          readFileContent, readJson, hasSecretEntry,
#                          holdsSecret, closingQuote, makeFinding,
#                          makeFindingWithCred, escalate
#   config.nim          - Aws*, Gcp*, Azure* and Kube* paths, key prefixes,
#                          credential types and secret key names, YamlSyntax

{.push raises: [].}

import std/[json, monotimes, options, os, strutils, tables, times]
import ../types
import ../config
import base

type AwsFile = object
  profiles: int
  staticKeys: int
  sessionKeys: int
  otherKeys: int
  hasSso: bool
  hasMfa: bool

proc parseAwsFile(content: string, isConfig: bool): AwsFile =
  for line in content.splitLines():
    let entry = line.strip()
    if entry.startsWith("["):
      let section = entry.strip(chars = {'[', ']', ' '}).toLowerAscii()
      if not isConfig or section == AwsDefaultSection or
          section.startsWith(AwsProfileSection):
        inc result.profiles
      continue

    let parts = entry.split('=', maxsplit = 1)
    if parts.len < 2:
      continue
    let key = parts[0].strip().toLowerAscii()
    let value = parts[1].strip()

    if key.startsWith("sso_"):
      result.hasSso = true
    elif key == "mfa_serial":
      result.hasMfa = true
    elif key == "aws_access_key_id" and value.len > 0:
      if value.startsWith(AwsStaticKeyPrefix):
        inc result.staticKeys
      elif value.startsWith(AwsSessionKeyPrefix):
        inc result.sessionKeys
      else:
        inc result.otherKeys

proc scanAwsFile(
    config: HarvestConfig, subpath: string, label: string, result: var CollectorResult
) =
  let path = expandHome(config, subpath)
  let content = readFileContent(config, path, result)
  if content.isNone:
    return

  let isConfig = subpath == AwsConfig
  let aws = parseAwsFile(content.get, isConfig)
  let keyCount = aws.staticKeys + aws.sessionKeys + aws.otherKeys

  var desc = label & ": " & $aws.profiles & " profiles"
  if aws.hasSso:
    desc &= ", SSO configured"
  if aws.hasMfa:
    desc &= ", MFA configured"
  if keyCount > 0 or not isConfig:
    desc &=
      ", " & $aws.staticKeys & " static keys, " & $aws.sessionKeys & " session keys"
  if aws.otherKeys > 0:
    desc &= ", " & $aws.otherKeys & " other keys"

  if keyCount == 0:
    result.findings.add(makeFinding(path, desc, catCloud, svInfo))
    return

  var cred = Credential(
    source: path,
    credType: "aws_credentials",
    preview: $aws.profiles & " profiles, " & $aws.staticKeys & " static keys",
    metadata: initTable[string, string](),
  )
  cred.setMeta("profiles", $aws.profiles)
  cred.setMeta("static_keys", $aws.staticKeys)
  cred.setMeta("session_keys", $aws.sessionKeys)

  let base = if aws.staticKeys > 0: svHigh else: svMedium
  result.findings.add(
    makeFindingWithCred(path, desc, catCloud, escalate(base, path), cred)
  )

proc scanTokenFile(
    config: HarvestConfig,
    path: string,
    endings: openArray[string],
    base: Severity,
    description: string,
    result: var CollectorResult,
) =
  if holdsSecret(readJson(config, path, result), endings):
    result.findings.add(makeFinding(path, description, catCloud, escalate(base, path)))

proc scanAws(config: HarvestConfig, result: var CollectorResult) =
  scanAwsFile(config, AwsCredentials, "AWS credentials file", result)
  scanAwsFile(config, AwsConfig, "AWS config", result)

  for subpath in AwsCacheDirs:
    let cacheDir = expandHome(config, subpath)
    if safeDirExists(config, cacheDir, result):
      for _, path in walkEntries(config, cacheDir, result):
        if path.endsWith(".json"):
          scanTokenFile(
            config, path, AwsCacheKeys, svMedium, "AWS CLI cached credentials", result
          )

proc gcpCredentialType(content: JsonNode): string =
  let named = content{"type"}.getStr()
  if named == GcpServiceAccount or named in GcpUserCredentials:
    result = named
  elif holdsSecret(content, GcpSecretKeys):
    result = "unknown type"

proc scanGcpFile(
    config: HarvestConfig, path: string, label: string, result: var CollectorResult
) =
  let content = readJson(config, path, result)
  if content.isNil:
    return

  let credType = gcpCredentialType(content)
  if credType.len == 0:
    result.findings.add(
      makeFinding(path, label & " (no stored secret)", catCloud, svInfo)
    )
    return

  var cred = Credential(
    source: path,
    credType: "gcp_credentials",
    preview: credType,
    metadata: initTable[string, string](),
  )
  cred.setMeta("type", credType)

  let base = if credType == GcpServiceAccount: svHigh else: svMedium
  result.findings.add(
    makeFindingWithCred(
      path, label & " (" & credType & ")", catCloud, escalate(base, path), cred
    )
  )

proc scanGcp(config: HarvestConfig, result: var CollectorResult) =
  let gcpDir = expandHome(config, GcpConfigDir)
  let adcPath = expandHome(config, GcpAppDefaultCreds)
  let accountsDir = expandHome(config, GcpAccountsDir)

  scanGcpFile(config, adcPath, "GCP application default credentials", result)

  if safeDirExists(config, gcpDir, result):
    for _, path in walkEntries(config, gcpDir, result):
      if path.endsWith(".json") and path != adcPath and
          readJson(config, path, result){"type"}.getStr() == GcpServiceAccount:
        result.findings.add(
          makeFinding(
            path, "GCP service account key file", catCloud, escalate(svHigh, path)
          )
        )

  if safeDirExists(config, accountsDir, result):
    for _, path in walkEntries(config, accountsDir, result):
      scanGcpFile(config, path / GcpAccountFile, "gcloud account credentials", result)

proc scanAzure(config: HarvestConfig, result: var CollectorResult) =
  let azDir = expandHome(config, AzureDir)
  if not safeDirExists(config, azDir, result):
    return

  let findingCount = result.findings.len
  for subpath in [AzureAccessTokens, AzureMsalTokenCache]:
    scanTokenFile(
      config,
      expandHome(config, subpath),
      AzureTokenKeys,
      svMedium,
      "Azure token cache",
      result,
    )
  scanTokenFile(
    config,
    expandHome(config, AzureServicePrincipals),
    AzurePrincipalKeys,
    svHigh,
    "Azure service principal secret",
    result,
  )

  if result.findings.len == findingCount:
    result.findings.add(
      makeFinding(azDir, "Azure CLI configuration directory", catCloud, svInfo)
    )

proc countBlockItems(list: string): int =
  var itemIndent = -1
  for line in list.splitLines():
    let entry = line.strip()
    if entry.len == 0 or entry.startsWith("#"):
      continue
    let indent = line.find(entry[0])
    let isItem = entry == "-" or entry.startsWith("- ")
    if indent == 0 and not isItem:
      return
    if isItem:
      if itemIndent < 0:
        itemIndent = indent
      if indent == itemIndent:
        inc result

proc countFlowItems(list: string): int =
  var depth = 0
  var startsValue = true
  var i = 0
  while i < list.len:
    let c = list[i]
    if c in Quotes and startsValue:
      i = closingQuote(list, i)
    elif c in {'[', '{'}:
      if depth == 1:
        inc result
      inc depth
    elif c in {']', '}'}:
      dec depth
      if depth == 0:
        return
    if c notin Whitespace:
      startsValue = c in YamlSyntax.itemMarks + YamlSyntax.separators
    inc i

proc countItems(content: string, section: string): int =
  let text = "\n" & content
  for marker in ["\n" & section & ":", "\"" & section & "\":"]:
    let at = text.find(marker)
    if at < 0:
      continue
    let list = text[at + marker.len .. ^1]
    if list.strip(trailing = false).startsWith('['):
      return countFlowItems(list)
    return countBlockItems(list)

proc scanKubernetes(config: HarvestConfig, result: var CollectorResult) =
  let kubePath = expandHome(config, KubeConfig)
  let content = readFileContent(config, kubePath, result)
  if content.isNone:
    return

  let contextCount = countItems(content.get, KubeContextSection)
  let userCount = countItems(content.get, KubeUserSection)
  let hasTokenAuth = hasSecretEntry(content.get, KubeTokenKeys, YamlSyntax)
  let hasCertAuth = hasSecretEntry(content.get, KubeCertificateKeys, YamlSyntax)

  let sev =
    if hasSecretEntry(content.get, KubeSecretKeys, YamlSyntax):
      escalate(svHigh, kubePath)
    elif hasSecretEntry(content.get, KubeKeyFileKeys, YamlSyntax):
      svHigh
    else:
      svMedium

  var cred = Credential(
    source: kubePath,
    credType: "kubernetes_config",
    preview: $contextCount & " contexts, " & $userCount & " users",
    metadata: initTable[string, string](),
  )
  cred.setMeta("contexts", $contextCount)
  cred.setMeta("users", $userCount)
  cred.setMeta("token_auth", $hasTokenAuth)
  cred.setMeta("cert_auth", $hasCertAuth)

  result.findings.add(
    makeFindingWithCred(
      kubePath,
      "Kubernetes config: " & $contextCount & " contexts, " & $userCount & " users",
      catCloud,
      sev,
      cred,
    )
  )

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("cloud", catCloud)
  let start = getMonoTime()

  scanAws(config, result)
  scanGcp(config, result)
  scanAzure(config, result)
  scanKubernetes(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
