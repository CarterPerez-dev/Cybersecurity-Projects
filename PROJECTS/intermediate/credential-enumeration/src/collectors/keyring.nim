# ©AngelaMos | 2026
# keyring.nim
#
# Desktop keyring and password manager collector
#
# Detects credential stores from five sources. scanGnomeKeyring walks
# ~/.local/share/keyrings for .keyring database files. scanKdeWallet
# checks ~/.local/share/kwalletd for .kwl wallets, which sit next to a
# .salt file each. scanKeePass recursively searches up to depth 5 for
# .kdbx database files, skipping vendored directories and the hidden
# ones other than .config, .local, .keepass and .keepassxc.
# scanPassStore checks ~/.password-store and counts the GPG-encrypted
# entries in its folders, five levels deep and without the hidden ones.
# scanBitwarden checks for Bitwarden desktop and CLI local vaults. The
# severity of a database or vault file is based on its permissions
# (world-readable escalates to critical), a password store is always
# INFO. A directory that cannot be listed is an error only, never a
# statement about how many entries it has.
#
# Connects to:
#   collectors/base.nim - expandHome, safeDirExists, walkEntries,
#                          addStoreFinding, addAppFindings, makeFinding,
#                          makeFindingWithCred
#   config.nim          - GnomeKeyringDir, KdeWalletDir, PassStoreDir,
#                          BitwardenDirs, BitwardenSecretFiles, the file
#                          extension of each store, MaxPassDepth

{.push raises: [].}

import std/[monotimes, os, strutils, tables, times]
import ../types
import ../config
import base

proc scanGnomeKeyring(config: HarvestConfig, result: var CollectorResult) =
  let keyringDir = expandHome(config, GnomeKeyringDir)
  if not safeDirExists(config, keyringDir, result):
    return

  let findingCount = result.findings.len
  let errorCount = result.errors.len
  for _, path in walkEntries(config, keyringDir, result):
    if path.endsWith(GnomeKeyringExtension):
      addStoreFinding(config, path, "GNOME Keyring database", catKeyring, result)

  if result.findings.len == findingCount and result.errors.len == errorCount:
    result.findings.add(
      makeFinding(
        keyringDir, "GNOME Keyring directory (no databases found)", catKeyring, svInfo
      )
    )

proc scanKdeWallet(config: HarvestConfig, result: var CollectorResult) =
  let walletDir = expandHome(config, KdeWalletDir)
  if not safeDirExists(config, walletDir, result):
    return

  for _, path in walkEntries(config, walletDir, result):
    if path.endsWith(KdeWalletExtension):
      addStoreFinding(config, path, "KDE Wallet database", catKeyring, result)

proc walkForKdbx(
    config: HarvestConfig, dir: string, depth: int, result: var CollectorResult
) =
  if depth > 5:
    return
  for kind, path in walkEntries(config, dir, result):
    case kind
    of pcFile, pcLinkToFile:
      if path.endsWith(KeePassExtension):
        addStoreFinding(config, path, "KeePass database file", catKeyring, result)
    of pcDir:
      let dirName = path.extractFilename()
      if dirName.startsWith(".") and
          dirName notin [".config", ".local", ".keepass", ".keepassxc"]:
        continue
      if dirName in
          ["node_modules", "vendor", ".git", "__pycache__", ".venv", "venv", ".cache"]:
        continue
      walkForKdbx(config, path, depth + 1, result)
    of pcLinkToDir:
      discard

proc scanKeePass(config: HarvestConfig, result: var CollectorResult) =
  walkForKdbx(config, config.targetDir, 0, result)

proc countPassEntries(
    config: HarvestConfig, dir: string, depth: int, res: var CollectorResult
): int =
  if depth > MaxPassDepth:
    return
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

proc scanPassStore(config: HarvestConfig, result: var CollectorResult) =
  let passDir = expandHome(config, PassStoreDir)
  if not safeDirExists(config, passDir, result):
    return

  let errorCount = result.errors.len
  let entryCount = countPassEntries(config, passDir, 0, result)
  if result.errors.len > errorCount:
    return

  var cred = Credential(
    source: passDir,
    credType: "pass_store",
    preview: $entryCount & " encrypted entries",
    metadata: initTable[string, string](),
  )
  cred.setMeta("entry_count", $entryCount)

  result.findings.add(
    makeFindingWithCred(
      passDir,
      "pass (password-store) with " & $entryCount & " entries",
      catKeyring,
      svInfo,
      cred,
    )
  )

proc scanBitwarden(config: HarvestConfig, result: var CollectorResult) =
  for dir in BitwardenDirs:
    let target = AppTarget(
      path: dir,
      description: "Bitwarden local vault data",
      secretFiles: BitwardenSecretFiles,
      fileDescription: "Bitwarden vault file",
    )
    addAppFindings(config, target, catKeyring, result)

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("keyring", catKeyring)
  let start = getMonoTime()

  scanGnomeKeyring(config, result)
  scanKdeWallet(config, result)
  scanKeePass(config, result)
  scanPassStore(config, result)
  scanBitwarden(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
