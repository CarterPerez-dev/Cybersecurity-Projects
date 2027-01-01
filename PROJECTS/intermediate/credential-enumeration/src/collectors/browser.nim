# ©AngelaMos | 2026
# browser.nim
#
# Browser credential store collector
#
# Detects Firefox and Chromium-family browser credential databases.
# scanFirefox checks both directories Firefox uses, ~/.mozilla/firefox
# and since version 147 ~/.config/mozilla/firefox. scanFirefoxRoot
# parses profiles.ini to discover profile directories, then checks each
# for logins.json (stored passwords), cookies.sqlite, and key4.db (master
# key database). A directory is checked once, however often and in
# whatever spelling the file names it, and MaxProfilesBytes bounds the
# number of names that cannot be looked up, such as those behind a
# symlink loop, because each of those is an error. scanChromium iterates
# four browser paths (Chrome, Chromium, Brave, Vivaldi) and their
# Default/Profile N subdirectories looking for Login Data, Cookies, and
# Web Data (autofill and payment methods) SQLite databases. Severity
# escalates based on file permissions (world-readable = critical,
# group-readable = high, owner-only = medium).
#
# Connects to:
#   collectors/base.nim - expandHome, safeDirExists, walkEntries,
#                          readFileContent, realPath, addStoreFinding
#   config.nim          - FirefoxDirs, FirefoxProfilesIni, FirefoxLoginsFile,
#                          FirefoxCookiesDb, FirefoxKeyDb, ChromiumDirs,
#                          ChromiumLoginData, ChromiumCookies,
#                          ChromiumWebData, MaxProfilesBytes

{.push raises: [].}

import std/[monotimes, options, os, sets, strutils, times]
import ../types
import ../config
import base

proc scanFirefoxRoot(
    config: HarvestConfig, firefoxPath: string, result: var CollectorResult
) =
  let profilesIni =
    readFileContent(config, firefoxPath / FirefoxProfilesIni, result, MaxProfilesBytes)
  if profilesIni.isNone:
    return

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

    let credFiles = [
      (FirefoxLoginsFile, "Firefox stored logins database"),
      (FirefoxCookiesDb, "Firefox cookies database"),
      (FirefoxKeyDb, "Firefox key database"),
    ]

    for (fileName, desc) in credFiles:
      addStoreFinding(config, profileDir / fileName, desc, catBrowser, result)

proc scanFirefox(config: HarvestConfig, result: var CollectorResult) =
  for firefoxDir in FirefoxDirs:
    scanFirefoxRoot(config, expandHome(config, firefoxDir), result)

proc scanChromium(config: HarvestConfig, result: var CollectorResult) =
  for chromiumDir in ChromiumDirs:
    let basePath = expandHome(config, chromiumDir)
    if not safeDirExists(config, basePath, result):
      continue

    let browserName = chromiumDir.split("/")[^1]

    let defaultProfile = basePath / "Default"
    var profileDirs: seq[string] = @[]

    if safeDirExists(config, defaultProfile, result):
      profileDirs.add(defaultProfile)

    for kind, path in walkEntries(config, basePath, result):
      if kind in {pcDir, pcLinkToDir} and path.extractFilename().startsWith("Profile "):
        profileDirs.add(path)

    for profileDir in profileDirs:
      let credFiles = [
        (ChromiumLoginData, browserName & " stored login database"),
        (ChromiumCookies, browserName & " cookies database"),
        (ChromiumWebData, browserName & " web data (autofill, payment methods)"),
      ]

      for (fileName, desc) in credFiles:
        addStoreFinding(config, profileDir / fileName, desc, catBrowser, result)

proc collect*(config: HarvestConfig): CollectorResult =
  result = newCollectorResult("browser", catBrowser)
  let start = getMonoTime()

  scanFirefox(config, result)
  scanChromium(config, result)

  let elapsed = getMonoTime() - start
  result.durationMs = elapsed.inMilliseconds
