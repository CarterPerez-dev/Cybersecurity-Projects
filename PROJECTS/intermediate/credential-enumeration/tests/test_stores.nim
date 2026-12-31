# ©AngelaMos | 2026
# test_stores.nim
#
# Browser profiles, keyrings and password manager databases
#
# Places each store where its program really writes it and checks that it
# is found: both Firefox roots, a profile that is named several times,
# the four Chromium browsers, symlinked databases, KDE wallets next to
# their salt files, a keyring directory without databases, and a password
# store with folders. A Bitwarden vault is graded by who can read its
# file, not by who can list the directory.
#
# Connects to:
#   homes.nim              - newHome, plant, scan, findings, errors, highest
#   collectors/browser.nim - through runCollectors
#   collectors/keyring.nim - through runCollectors

{.used.}

import std/[options, os, sequtils, strutils, tables, unittest]
from std/posix import geteuid
import types
import homes

suite "browser profiles":
  test "Firefox is found in the old and the new directory, also in both":
    let home = newHome()
    for root in [".mozilla/firefox", ".config/mozilla/firefox"]:
      home.plant(root / "profiles.ini", "[Profile0]\nIsRelative=1\nPath=abc.default\n")
      let logins = home.plant(root / "abc.default/logins.json", "{}")
      checkpoint root
      check home.scan(@[catBrowser]).findings(logins).highest == "medium"
    check home.scan(@[catBrowser]).findings.len == 2

  test "a Firefox profile is reported once, however often it is named":
    let home = newHome()
    let root = home / ".mozilla/firefox"
    let logins = home.plant(".mozilla/firefox/abc.default/logins.json", "{}")
    let other = home.plant(".mozilla/firefox/work/logins.json", "{}")
    createSymlink("abc.default", root / "linked")
    let names = [
      "abc.default",
      "abc.default",
      "./abc.default/",
      "linked",
      root / "abc.default",
      "work",
    ]
    home.plant(
      ".mozilla/firefox/profiles.ini",
      names.mapIt("[Profile0]\nPath=" & it & "\n").join(),
    )
    check home.scan(@[catBrowser]).findings.mapIt(it.path) == @[logins, other]

  test "every Chromium browser is found where it keeps its profiles":
    for root in [
      ".config/google-chrome", ".config/chromium",
      ".config/BraveSoftware/Brave-Browser", ".config/vivaldi",
    ]:
      let home = newHome()
      let logins = home.plant(root / "Default/Login Data", "")
      let second = home.plant(root / "Profile 1/Cookies", "")
      let report = home.scan(@[catBrowser])
      checkpoint root
      check report.findings(logins).highest == "medium"
      check report.findings(second).highest == "medium"

suite "keyrings and password databases":
  test "a symlinked KeePass database is found":
    let home = newHome()
    createDir(home / "shared")
    writeFile(sandbox / "passwords.kdbx", "")
    setMode(sandbox / "passwords.kdbx", 0o600)
    createSymlink(sandbox / "passwords.kdbx", home / "shared/passwords.kdbx")
    let found = home.scan(@[catKeyring]).findings(home / "shared/passwords.kdbx")
    check found.highest == "medium"

  test "a keyring directory without databases is INFO":
    let home = newHome()
    home.plant(".local/share/keyrings/user.keystore", "")
    let found = home.scan(@[catKeyring]).findings
    check found.len == 1
    check found.highest == "info"
    check found.allIt("GNOME Keyring" in it.description)

  test "a KDE wallet is one finding and its salt file is none":
    let home = newHome()
    let wallet = home.plant(".local/share/kwalletd/kdewallet.kwl", "")
    home.plant(".local/share/kwalletd/kdewallet.salt", "")
    let found = home.scan(@[catKeyring]).findings
    check found.mapIt(it.path) == @[wallet]
    check found.highest == "medium"

  test "a Bitwarden vault is graded by the mode of its file":
    for dir in [".config/Bitwarden", ".config/Bitwarden CLI"]:
      let home = newHome()
      let vault = home.plant(dir / "data.json", "{}")
      setMode(home / dir, 0o700)
      check home.scan(@[catKeyring]).findings.mapIt((it.path, $it.severity)) ==
        @[(home / dir, "info")]
      setMode(home / dir, 0o755)
      check home.scan(@[catKeyring]).findings.highest == "medium"
      setMode(vault, 0o644)
      check home.scan(@[catKeyring]).findings(vault).highest == "critical"
      setMode(home / dir, 0o700)
      check home.scan(@[catKeyring]).findings.highest == "info"

suite "password store":
  proc entryCount(report: Report): seq[string] =
    for finding in report.findings:
      result.add(finding.credential.get.metadata.getOrDefault("entry_count"))

  test "entries are counted down to the fifth folder, without the Git history":
    let home = newHome()
    for entry in ["top", "email/a", "email/b", "work/vpn", "1/2/3/4/5/deep"]:
      home.plant(".password-store" / entry & ".gpg", "")
    home.plant(".password-store/1/2/3/4/5/6/deeper.gpg", "")
    home.plant(".password-store/.gpg-id", "0x1234\n")
    home.plant(".password-store/work/README", "")
    home.plant(".password-store/.git/old.gpg", "")
    let report = home.scan(@[catKeyring])
    check report.entryCount == @["5"]
    check report.findings[0].description == "pass (password-store) with 5 entries"

  test "nothing is claimed about a store with a folder that cannot be listed":
    if geteuid() == 0:
      skip()
    else:
      let home = newHome()
      home.plant(".password-store/top.gpg", "")
      home.plant(".password-store/work/vpn.gpg", "")
      let closed = home / ".password-store/work"
      setMode(closed, 0o000)
      let report = home.scan(@[catKeyring])
      setMode(closed, 0o700)
      check report.errors == @["Cannot list " & closed & ": Permission denied"]
      check report.findings.len == 0
