# ©AngelaMos | 2026
# test_ssh.nim
#
# Private keys, the directory and the client configuration in ~/.ssh
#
# The key fixtures are the header and first body line that ssh-keygen
# writes. For the OpenSSH format that line carries the cipher name, which
# is all the scanner reads. Covers four of the ciphers ssh-keygen offers,
# the PEM and PKCS#8 forms, keys in subdirectories, symlinked keys,
# symlink loops and files that only mention a key header. The directory
# is graded apart from the keys in it. The weak ssh_config settings are
# written in many forms, all of which `ssh -G` accepts.
#
# Connects to:
#   homes.nim          - newHome, plant, scan, findings, highest
#   collectors/ssh.nim - through runCollectors

{.used.}

import std/[options, os, sequtils, strutils, tables, unittest]
import types
import homes

const
  OpenSshHeader = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
  ProtectedKeys = {
    "aes256-ctr":
      "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABB+GWb3QB\n",
    "aes128-ctr":
      "b3BlbnNzaC1rZXktdjEAAAAACmFlczEyOC1jdHIAAAAGYmNyeXB0AAAAGAAAABBAyvqAQG\n",
    "aes256-gcm":
      "b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA\n",
    "chacha20-poly1305":
      "b3BlbnNzaC1rZXktdjEAAAAAHWNoYWNoYTIwLXBvbHkxMzA1QG9wZW5zc2guY29tAAAABm\n",
  }
  PlainPem =
    "-----BEGIN RSA PRIVATE KEY-----\n" & "MIIEowIBAAKCAQEA3uj7ajUND6F0jeGXEvByV6OL\n"
  ProtectedPem =
    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n" &
    "DEK-Info: AES-128-CBC,22437DCD55912C772435F31D917234D7\n\n"
  PlainPkcs8 =
    "-----BEGIN PRIVATE KEY-----\n" &
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCzaHekllqkb6at\n"
  ProtectedPkcs8 =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" &
    "MIIFNTBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQXu4RxErwd7LACW4W\n"

  HostCheckingOff = [
    "StrictHostKeyChecking no", "StrictHostKeyChecking=no",
    "StrictHostKeyChecking = no", "StrictHostKeyChecking   no",
    "StrictHostKeyChecking\tno", "StrictHostKeyChecking \"no\"",
    "StrictHostKeyChecking 'no'", "\"StrictHostKeyChecking\" no",
    "stricthostkeychecking NO", "StrictHostKeyChecking no # lab only",
    "StrictHostKeyChecking off", "StrictHostKeyChecking=\"off\"",
    "StrictHostKeyChecking false",
  ]
  PasswordsAllowed = [
    "PasswordAuthentication yes", "PasswordAuthentication=yes",
    "passwordauthentication\t\"yes\"", "PasswordAuthentication true",
  ]
  SafeSettings = [
    "StrictHostKeyChecking yes", "StrictHostKeyChecking accept-new",
    "StrictHostKeyChecking=ask", "PasswordAuthentication no",
    "PasswordAuthentication=false", "# StrictHostKeyChecking no",
    "#PasswordAuthentication yes", "HostName no", "StrictHostKeyChecking",
  ]

proc encryptedFlag(found: seq[Finding]): string =
  found[0].credential.get.metadata.getOrDefault("encrypted")

proc scanConfig(settings: string): seq[string] =
  let home = newHome()
  let config = home.plant(".ssh/config", settings)
  home.scan(@[catSsh]).findings(config).mapIt(it.description)

proc scanDirectory(mode: int, homeMode = 0o755): seq[Finding] =
  let home = newHome(homeMode)
  createDir(home / ".ssh")
  setMode(home / ".ssh", mode)
  home.scan(@[catSsh]).findings(home / ".ssh")

suite "passphrase detection":
  test "a protected OpenSSH key is INFO whatever the cipher":
    for (cipher, body) in ProtectedKeys:
      let home = newHome()
      let key = home.plant(".ssh/id_ed25519", OpenSshHeader & body)
      let found = home.scan(@[catSsh]).findings(key)
      checkpoint cipher
      check found.highest == "info"
      check found[0].description == "OpenSSH private key (passphrase-protected)"
      check found.encryptedFlag == "true"

  test "an OpenSSH key without a passphrase is HIGH":
    let home = newHome()
    let key = home.plant(".ssh/id_ed25519", PlainKey)
    let found = home.scan(@[catSsh]).findings(key)
    check found.highest == "high"
    check found.encryptedFlag == "false"

  test "PEM and PKCS#8 keys are told apart as well":
    for (content, severity) in {
      PlainPem: "high", ProtectedPem: "info", PlainPkcs8: "high", ProtectedPkcs8: "info"
    }:
      let home = newHome()
      let key = home.plant(".ssh/id_rsa", content)
      checkpoint content.splitLines()[0]
      check home.scan(@[catSsh]).findings(key).highest == severity

suite "where private keys are found":
  test "in the subdirectories of ~/.ssh, five levels down":
    let home = newHome()
    let deepest = home.plant(".ssh/1/2/3/4/5/id_deploy", PlainKey)
    let beyond = home.plant(".ssh/1/2/3/4/5/6/id_deploy", PlainKey)
    let report = home.scan(@[catSsh])
    check report.findings(deepest).highest == "high"
    check report.findings(beyond).len == 0

  test "behind a symlink":
    let home = newHome()
    home.plant("dotfiles/id_ed25519", PlainKey)
    createDir(home / ".ssh")
    createSymlink("../dotfiles/id_ed25519", home / ".ssh/id_ed25519")
    let report = home.scan(@[catSsh])
    check report.findings(home / ".ssh/id_ed25519").highest == "high"

  test "once each, even when a directory links back to itself":
    let home = newHome()
    let key = home.plant(".ssh/id_ed25519", PlainKey)
    createSymlink(".", home / ".ssh/loop")
    let keys = home.scan(@[catSsh]).findings.filterIt("private key" in it.description)
    check keys.mapIt(it.path) == @[key]

  test "after the text openssl puts in front of a PEM key":
    let home = newHome()
    let bag =
      home.plant(".ssh/bag.pem", "Bag Attributes\n    friendlyName: vpn\n" & PlainPkcs8)
    let blank = home.plant(".ssh/blank.pem", "\n" & PlainPem)
    let report = home.scan(@[catSsh])
    check report.findings(bag).highest == "high"
    check report.findings(blank).highest == "high"

  test "but not in public keys, notes or dangling links":
    let home = newHome()
    home.plant(".ssh/id_ed25519.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@host\n")
    home.plant(
      ".ssh/notes.txt", "A key starts with -----BEGIN RSA PRIVATE KEY----- on top\n"
    )
    createSymlink("missing", home / ".ssh/dangling")
    setMode(home / ".ssh", 0o700)
    let report = home.scan(@[catSsh])
    check report.findings.len == 0
    check report.errors.len == 0

suite "permissions of ~/.ssh":
  test "listing the names in it is MEDIUM, a key inside has its own grade":
    for (mode, readableKey) in {0o755: "critical", 0o750: "high"}:
      let home = newHome()
      let key = home.plant(".ssh/id_ed25519", OpenSshHeader & ProtectedKeys[0][1])
      setMode(home / ".ssh", mode)
      let report = home.scan(@[catSsh])
      check report.findings(home / ".ssh").highest == "medium"
      check report.findings(key).highest == "info"
      setMode(key, 0o644)
      check home.scan(@[catSsh]).findings(key).highest == readableKey

  test "a directory that is looser than needed but shows nothing is LOW":
    check scanDirectory(0o711).highest == "low"
    check scanDirectory(0o755, homeMode = 0o700).highest == "low"
    check scanDirectory(0o700).len == 0

  test "the mode is reported with its set-ID and sticky bits":
    for (mode, text) in {0o2755: "2755", 0o3777: "3777", 0o755: "0755"}:
      let found = scanDirectory(mode)
      check found.mapIt(it.permissions) == @[text]
      check found.mapIt(it.description) ==
        @["SSH directory permissions " & text & " (expected 0700)"]

  test "bits that let nobody else in are not a finding":
    for mode in [0o2700, 0o1700]:
      check scanDirectory(mode).len == 0

suite "ssh_config":
  test "a weak setting is found in every form ssh accepts":
    for (settings, finding) in {
      @HostCheckingOff: "Weak SSH setting: StrictHostKeyChecking disabled",
      @PasswordsAllowed: "Weak SSH setting: PasswordAuthentication enabled",
    }:
      for setting in settings:
        checkpoint setting.escape
        check scanConfig("Host *\n  " & setting & "\n") == @[finding]

  test "a weak setting that is repeated is one finding with its number":
    check scanConfig(
      "Host *\n  StrictHostKeyChecking no\n  PasswordAuthentication yes\n" &
        "Match user bob\n  StrictHostKeyChecking=off\n"
    ) ==
      @[
        "Weak SSH setting: PasswordAuthentication enabled",
        "Weak SSH setting: StrictHostKeyChecking disabled (2 times)",
      ]

  test "safe values, comments and other keywords are not weak settings":
    for setting in SafeSettings:
      checkpoint setting.escape
      check scanConfig("Host *\n  " & setting & "\n").len == 0

  test "every Host line counts except the one for all hosts":
    let found = scanConfig(
      "Host *.corp.net\nHost\tbastion\nHost=db1\nhost web1 web2\nHost *\n" &
        "Host \"*\"\nHostName example.com\n# Host old\n"
    )
    check found == @["SSH config with 4 host entries"]
