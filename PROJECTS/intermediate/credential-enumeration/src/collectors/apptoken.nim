# ©AngelaMos | 2026
# apptoken.nim
#
# Application token and database credential collector
#
# Scans for credential exposure across desktop apps, databases, package
# registries, and infrastructure tools. AppTargets lists the data directories of
# desktop applications (Slack, Discord, VS Code) with the files in them that
# hold a session or secrets, which are findings of their own once other users
# can read them. ConfigTargets lists the configuration files that hold a
# credential only sometimes (MySQL, npm, PyPI, GitHub CLI, Terraform, Helm,
# Rclone, VS Code settings) with the keys that carry it, and scanConfigFile
# reads each one: a key with a real value is a credential, an empty value or a
# ${...} reference is not. scanDbCredFiles inspects .pgpass (PostgreSQL entry
# count) and .mongorc.js (MongoDB logins). scanDockerConfig checks
# .docker/config.json for registry authentication tokens. scanNetrc parses
# .netrc for machine entries with passwords. scanVaultToken reports a Vault
# token file. A file that holds a credential is HIGH and escalates when other
# users can read it, a file that does not is INFO, or for npm, Helm and Vault no
# finding at all. An encrypted Rclone configuration starts at INFO and escalates
# as well, because whoever can read it can guess the password offline.
#
# Connects to:
#   collectors/base.nim     - expandHome, safeFileExists, readFileContent,
#                              readJson, hasSecretEntry, holdsSecret,
#                              makeFinding, makeFindingWithCred, escalate,
#                              addAppFindings
#   collectors/commands.nim - hasUrlPassword
#   config.nim              - PgPass, MyCnf, MongoRc, DockerConfig, NetrcFile,
#                              NpmrcFile, PypircFile, GhCliHosts,
#                              TerraformCreds, VaultTokenFile, HelmRepos,
#                              RcloneConf, SlackDir, DiscordDir, VsCodeDir,
#                              VsCodeUserSettings and their secret keys,
#                              secret files and syntaxes,
#                              RcloneEncryptionMarker

{.push raises: [].}

import std/[json, monotimes, options, strutils, tables, times]
import ../types
import ../config
import base
import commands

type ConfigTarget = object
  path: string
  secretKeys: seq[string]
  syntax: ConfigSyntax
  isJson: bool
  encryptionMarker: string
  withSecret: string
  withoutSecret: string

const AppTargets = [
  AppTarget(
    path: SlackDir,
    description: "Slack desktop session data",
    secretFiles: ElectronSecretFiles,
    fileDescription: "Slack session file",
  ),
  AppTarget(
    path: DiscordDir,
    description: "Discord desktop session data",
    secretFiles: ElectronSecretFiles,
    fileDescription: "Discord session file",
  ),
  AppTarget(
    path: VsCodeDir,
    description: "VS Code configuration directory",
    secretFiles: VsCodeSecretFiles,
    fileDescription: "VS Code state database (extension secrets)",
  ),
]

const ConfigTargets = [
  ConfigTarget(
    path: VsCodeUserSettings,
    secretKeys: VsCodeSecretKeys,
    isJson: true,
    withSecret: "VS Code user settings (contains secrets)",
    withoutSecret: "VS Code user settings",
  ),
  ConfigTarget(
    path: MyCnf,
    secretKeys: MyCnfSecretKeys,
    syntax: MyCnfSyntax,
    withSecret: "MySQL configuration (contains password)",
    withoutSecret: "MySQL configuration",
  ),
  ConfigTarget(
    path: NpmrcFile,
    secretKeys: NpmrcSecretKeys,
    syntax: NpmrcSyntax,
    withSecret: "npm registry authentication token",
  ),
  ConfigTarget(
    path: PypircFile,
    secretKeys: PypircSecretKeys,
    syntax: PypircSyntax,
    withSecret: "PyPI configuration (contains credentials)",
    withoutSecret: "PyPI configuration",
  ),
  ConfigTarget(
    path: GhCliHosts,
    secretKeys: GhCliSecretKeys,
    syntax: YamlSyntax,
    withSecret: "GitHub CLI OAuth token",
    withoutSecret: "GitHub CLI configuration",
  ),
  ConfigTarget(
    path: TerraformCreds,
    secretKeys: TerraformSecretKeys,
    isJson: true,
    withSecret: "Terraform Cloud API token",
    withoutSecret: "Terraform CLI configuration",
  ),
  ConfigTarget(
    path: HelmRepos,
    secretKeys: HelmSecretKeys,
    syntax: YamlSyntax,
    withSecret: "Helm repository credentials",
  ),
  ConfigTarget(
    path: RcloneConf,
    secretKeys: RcloneSecretKeys,
    syntax: RcloneSyntax,
    encryptionMarker: RcloneEncryptionMarker,
    withSecret: "Rclone cloud storage configuration (contains credentials)",
    withoutSecret: "Rclone cloud storage configuration",
  ),
]

proc scanConfigFile(
    config: HarvestConfig, target: ConfigTarget, result: var CollectorResult
) =
  let path = expandHome(config, target.path)
  var hasSecret = false
  var isEncrypted = false

  if target.isJson:
    let content = readJson(config, path, result)
    if content.isNil:
      return
    hasSecret = holdsSecret(content, target.secretKeys)
  else:
    let content = readFileContent(config, path, result)
    if content.isNone:
      return
    hasSecret = hasSecretEntry(content.get, target.secretKeys, target.syntax)
    isEncrypted =
      target.encryptionMarker.len > 0 and target.encryptionMarker in content.get

  if hasSecret:
    result.findings.add(
      makeFinding(path, target.withSecret, catApptoken, escalate(svHigh, path))
    )
  elif isEncrypted:
    result.findings.add(
      makeFinding(
        path, target.withoutSecret & " (encrypted)", catApptoken, escalate(svInfo, path)
      )
    )
  elif target.withoutSecret.len > 0:
    result.findings.add(makeFinding(path, target.withoutSecret, catApptoken, svInfo))

proc holdsMongoLogin(content: string): bool =
  for line in content.splitLines():
    if line.strip().startsWith("//"):
      continue
    if MongoLoginCall in line or hasUrlPassword(line) or
        hasSecretEntry(line, MongoSecretKeys, MongoRcSyntax):
      return true

proc scanDbCredFiles(config: HarvestConfig, result: var CollectorResult) =
  let pgpassPath = expandHome(config, PgPass)
  let pgpass = readFileContent(config, pgpassPath, result)
  if pgpass.isSome:
    var entryCount = 0
    for line in pgpass.get.splitLines():
      if line.strip().len > 0 and not line.strip().startsWith("#"):
        inc entryCount

    let sev =
      if entryCount > 0:
        escalate(svHigh, pgpassPath)
      else:
        svInfo

    var cred = Credential(
      source: pgpassPath,
      credType: "postgresql_credentials",
      preview: $entryCount & " database connection entries",
      metadata: initTable[string, string](),
    )
    cred.setMeta("entry_count", $entryCount)

    result.findings.add(
      makeFindingWithCred(
        pgpassPath,
        "PostgreSQL password file with " & $entryCount & " entries",
        catApptoken,
        sev,
        cred,
      )
    )

  let mongoPath = expandHome(config, MongoRc)
  let mongoRc = readFileContent(config, mongoPath, result)
  if mongoRc.isSome:
    let hasCreds = holdsMongoLogin(mongoRc.get)
    result.findings.add(
      makeFinding(
        mongoPath,
        "MongoDB RC file" & (if hasCreds: " (may contain credentials)" else: ""),
        catApptoken,
        if hasCreds:
          escalate(svHigh, mongoPath)
        else:
          svInfo,
      )
    )

proc scanNetrc(config: HarvestConfig, result: var CollectorResult) =
  let path = expandHome(config, NetrcFile)
  let content = readFileContent(config, path, result)
  if content.isNone:
    return

  var machineCount = 0
  var hasPassword = false
  var previous = ""

  for line in content.get.splitLines():
    if line.strip().startsWith("#"):
      continue
    for token in line.toLowerAscii().splitWhitespace():
      if token == "machine":
        inc machineCount
      if previous == "password":
        hasPassword = true
      previous = token

  if not hasPassword:
    result.findings.add(
      makeFinding(
        path,
        "Netrc file with " & $machineCount & " entries and no password",
        catApptoken,
        svInfo,
      )
    )
    return

  var cred = Credential(
    source: path,
    credType: "netrc_credentials",
    preview: $machineCount & " machine entries",
    metadata: initTable[string, string](),
  )
  cred.setMeta("machines", $machineCount)
  cred.setMeta("has_password", $hasPassword)

  result.findings.add(
    makeFindingWithCred(
      path,
      "Netrc credential file with " & $machineCount & " entries",
      catApptoken,
      escalate(svHigh, path),
      cred,
    )
  )

proc scanVaultToken(config: HarvestConfig, result: var CollectorResult) =
  let path = expandHome(config, VaultTokenFile)
  if safeFileExists(config, path, result) and getFileSizeBytes(path) > 0:
    result.findings.add(
      makeFinding(path, "HashiCorp Vault token", catApptoken, escalate(svHigh, path))
    )

proc scanDockerConfig(config: HarvestConfig, result: var CollectorResult) =
  let dockerPath = expandHome(config, DockerConfig)
  let content = readJson(config, dockerPath, result)
  if content.isNil:
    return

  if not holdsSecret(content{"auths"}, DockerSecretKeys):
    result.findings.add(
      makeFinding(dockerPath, "Docker configuration", catApptoken, svInfo)
    )
    return

  let cred = Credential(
    source: dockerPath,
    credType: "docker_registry_auth",
    preview: "Registry authentication tokens present",
    metadata: initTable[string, string](),
  )

  result.findings.add(
    makeFindingWithCred(
      dockerPath,
      "Docker configuration with registry auth tokens",
      catApptoken,
      escalate(svHigh, dockerPath),
      cred,
    )
  )

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("apptoken", catApptoken)
  let start = getMonoTime()

  for target in AppTargets:
    addAppFindings(config, target, catApptoken, result)

  for target in ConfigTargets:
    scanConfigFile(config, target, result)

  scanDbCredFiles(config, result)
  scanDockerConfig(config, result)
  scanNetrc(config, result)
  scanVaultToken(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
