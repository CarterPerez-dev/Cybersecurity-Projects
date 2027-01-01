# ©AngelaMos | 2026
# test_scan.nim
#
# Rules that hold for every collector
#
# Homes with files for every collector, and small ones made for a single
# rule, check that the paths a module lists are the ones it looks at,
# that --exclude reaches all of them, that exposure depends on the parent
# directories, that a path the scanner cannot open is an error and never
# a statement about its content, and that special files, oversized files
# and raw bytes in the scanned home neither stop the scan nor break the
# JSON report.
#
# Connects to:
#   config.nim      - ModuleTargets
#   homes.nim       - newHome, plant, scan, findings, errors, highest
#   output/json.nim - reportToJson
#   runner.nim      - through scan

{.used.}

import std/[json, options, os, sequtils, strutils, unicode, unittest]
from std/posix import geteuid, mkfifo, Mode, Off, truncate
import types
import config
import output/json as report_json
import homes

const
  StaticAwsKey = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
  Stores = {
    ".mozilla/firefox/p/logins.json": "{}",
    ".config/google-chrome/Default/Login Data": "",
    ".ssh/id_ed25519": PlainKey,
    ".aws/credentials": StaticAwsKey,
    ".config/gcloud/deploy.json": "{\"type\": \"service_account\"}",
    ".kube/config": "users:\n- name: a\n  user:\n    token: abc\n",
    ".bash_history": "export API_KEY=abcdefgh\n",
    "app/.env": "DB_PASSWORD=x\n",
    ".local/share/keyrings/login.keyring": "",
    ".local/share/kwalletd/kdewallet.kwl": "",
    "vault/passwords.kdbx": "",
    ".git-credentials": "https://bob:hunter2@example.com\n",
    ".gitconfig": "[credential]\n\thelper = store\n",
    ".pgpass": "db:5432:app:bob:hunter2\n",
    ".npmrc": "//registry.npmjs.org/:_authToken=npm_FAKE\n",
  }
  WithSecret = [
    ".ssh/id_ed25519", ".aws/credentials", ".config/gcloud/deploy.json", ".kube/config",
    ".bash_history", "app/.env", ".git-credentials", ".pgpass", ".npmrc",
    ".mozilla/firefox/p/logins.json", "vault/passwords.kdbx",
  ]
  Listed = [
    (".ssh", "id_ed25519", catSsh),
    (".ssh/work", "id_ed25519", catSsh),
    (".config/gcloud", "deploy.json", catCloud),
    (".local/share/keyrings", "login.keyring", catKeyring),
    (".local/share/kwalletd", "kdewallet.kwl", catKeyring),
    (".password-store", "mail.gpg", catKeyring),
    (".config/google-chrome", "First Run", catBrowser),
    ("app", ".env", catHistory),
    ("vault", "passwords.kdbx", catKeyring),
  ]
  Read = [
    (".ssh/id_ed25519", catSsh),
    (".ssh/config", catSsh),
    (".ssh/authorized_keys", catSsh),
    (".ssh/known_hosts", catSsh),
    (".aws/credentials", catCloud),
    (".aws/config", catCloud),
    (".config/gcloud/application_default_credentials.json", catCloud),
    (".azure/service_principal_entries.json", catCloud),
    (".kube/config", catCloud),
    (".bash_history", catHistory),
    (".git-credentials", catGit),
    (".gitconfig", catGit),
    (".mozilla/firefox/profiles.ini", catBrowser),
    (".pgpass", catApptoken),
    (".my.cnf", catApptoken),
    (".netrc", catApptoken),
    (".docker/config.json", catApptoken),
  ]
  Megabyte = 1024 * 1024
  ReadLimits = {
    ".docker/config.json": Megabyte,
    ".mozilla/firefox/profiles.ini": Megabyte,
    ".gitconfig": 8 * Megabyte,
    ".bash_history": 64 * Megabyte,
  }

let unprivileged = geteuid() != 0

proc fullHome(mode = 0o600): string =
  result = newHome()
  result.plant(".mozilla/firefox/profiles.ini", "[Profile0]\nPath=p\n")
  for (path, content) in Stores:
    result.plant(path, content, mode)

proc makeFifo(path: string) =
  createDir(path.parentDir)
  doAssert mkfifo(path.cstring, 0o600.Mode) == 0

suite "listed scan paths":
  proc covers(target: string, path: string): bool =
    let parts = target.split("**/", maxsplit = 1)
    if parts.len == 1:
      path == target or path.startsWith(target & "/")
    elif parts[1].startsWith("*"):
      path.endsWith(parts[1][1 .. ^1])
    else:
      path.extractFilename() == parts[1]

  test "every finding lies at a path its module lists":
    for res in fullHome().scan().results:
      check res.findings.len > 0 or res.category == catApptoken
      for finding in res.findings:
        checkpoint finding.path
        check res.targets.anyIt(it.covers(finding.path))

  test "every listed path is looked at by its module":
    if not unprivileged:
      skip()
    else:
      for category in Category:
        for target in ModuleTargets[category]:
          let path = target.multiReplace(("**/*", "app/x"), ("**/", "app/"))
          var mentions: seq[string] = @[]
          for isDir in [false, true]:
            let home = newHome()
            if isDir:
              createDir(home / path)
              setMode(home / path, 0o000)
            else:
              home.plant(path, "content", 0o000)
            let report = home.scan(@[category])
            setMode(home / path, 0o700)
            mentions.add(report.findings.mapIt(it.path) & report.errors)
          checkpoint target
          check mentions.anyIt(path in it)

suite "exclude":
  test "every collector skips an excluded name":
    let home = fullHome()
    for (path, _) in Stores:
      checkpoint path
      check home.scan().findings(home / path).len == 1
      check home.scan(exclude = @[path.extractFilename()]).findings(home / path).len == 0

  test "a relative path of several parts and an absolute path both work":
    let home = newHome()
    let old = home.plant("projects/legacy/.env", "A=1\n")
    let current = home.plant("projects/current/.env", "A=1\n")
    let keys = home.plant(".aws/credentials", StaticAwsKey)
    for pattern in ["projects/legacy", home / "projects/legacy"]:
      let report = home.scan(exclude = @[pattern])
      checkpoint pattern
      check report.findings(old).len == 0
      check report.findings(current).len == 1
      check report.findings(keys).len == 1
    check home.scan(exclude = @[".aws/credentials"]).findings(keys).len == 0

  test "a name in the path of the target itself does not count":
    let home = newHome() / "legacy/bob"
    let env = home.plant("app/.env", "A=1\n")
    let old = home.plant("legacy/.env", "A=1\n")
    let report = home.scan(exclude = @["legacy"])
    check report.findings(env).len == 1
    check report.findings(old).len == 0

  test "part of a name does not match":
    let home = newHome()
    let env = home.plant("projects/legacy/.env", "A=1\n")
    for pattern in ["proj", "legac", "env", "", home / "projects/legac"]:
      checkpoint pattern
      check home.scan(exclude = @[pattern]).findings(env).len == 1

  test "an excluded path is not opened":
    if not unprivileged:
      skip()
    else:
      let home = newHome()
      home.plant("private/data", "")
      setMode(home / "private", 0o000)
      let report = home.scan(exclude = @["private"])
      setMode(home / "private", 0o700)
      check report.errors.len == 0

suite "exposure":
  test "a readable file in a closed home is not CRITICAL":
    let home = newHome(0o700)
    let env = home.plant("app/.env", "A=1\n", 0o644)
    let keys = home.plant(".aws/credentials", StaticAwsKey, 0o644)
    check home.scan().findings(env).highest == "medium"
    check home.scan().findings(keys).highest == "high"
    setMode(home, 0o755)
    check home.scan().findings(env).highest == "critical"
    check home.scan().findings(keys).highest == "critical"

  test "a home open to its group exposes files to the group":
    let home = newHome(0o750)
    let env = home.plant("app/.env", "A=1\n", 0o644)
    check home.scan().findings(env).highest == "high"

  test "a symlinked file is judged where it really is":
    let home = newHome(0o700)
    let shared = newHome(0o755)
    let key = shared.plant("id_ed25519", PlainKey, 0o644)
    createDir(home / ".ssh")
    createSymlink(key, home / ".ssh/id_ed25519")
    check home.scan().findings(home / ".ssh/id_ed25519").highest == "critical"

  test "a secret everyone can read is CRITICAL, one the group can read is HIGH":
    for (mode, severity) in {0o644: "critical", 0o640: "high"}:
      let home = fullHome(mode)
      let report = home.scan()
      for path in WithSecret:
        checkpoint path & "\n" & report.findings(home / path).describe
        check report.findings(home / path).highest == severity

  test "files that hold no secret are not raised by their mode":
    let home = newHome()
    let harmless = [
      home.plant(".ssh/config", "Host web\n  User bob\n", 0o644),
      home.plant(".ssh/authorized_keys", "ssh-ed25519 AAAA bob\n", 0o644),
      home.plant(".ssh/known_hosts", "web ssh-ed25519 AAAA\n", 0o644),
      home.plant(".aws/config", "[default]\nregion = x\n", 0o644),
      home.plant(".gitconfig", "[credential]\n\thelper = cache\n", 0o644),
    ]
    for path in harmless:
      checkpoint path
      check home.scan().findings(path).highest == "info"

suite "unreadable paths":
  test "a directory that cannot be listed is an error and never called empty":
    if not unprivileged:
      skip()
    else:
      for (dir, file, category) in Listed:
        let home = newHome()
        home.plant(dir / file, "")
        setMode(home / dir, 0o111)
        let report = home.scan(@[category])
        setMode(home / dir, 0o700)
        checkpoint dir & "\n" & report.findings.describe
        check report.errors == @["Cannot list " & home / dir & ": Permission denied"]
        check report.findings.allIt("directory permissions" in it.description)

  test "a file that cannot be read is an error and nothing is said about it":
    if not unprivileged:
      skip()
    else:
      for (path, category) in Read:
        let home = newHome()
        home.plant(path, "content", 0o000)
        let report = home.scan(@[category])
        checkpoint path & "\n" & report.findings.describe
        check report.errors == @["Cannot read " & home / path & ": Permission denied"]
        check report.findings(home / path).len == 0

  test "a known file in a closed directory is an error":
    if not unprivileged:
      skip()
    else:
      let home = newHome()
      let keys = home.plant(".aws/credentials", StaticAwsKey)
      setMode(home / ".aws", 0o000)
      let report = home.scan(@[catCloud])
      setMode(home / ".aws", 0o700)
      check "Cannot access " & keys & ": Permission denied" in report.errors

  test "missing files are not errors":
    let home = newHome()
    check home.scan().errors.len == 0
    home.plant(".aws", "a file where a directory is expected\n")
    check home.scan().errors.len == 0

suite "hostile homes":
  test "a FIFO is neither opened nor reported":
    let home = newHome()
    for path in [
      "app/.env", "vault/passwords.kdbx", ".local/share/kwalletd/kdewallet.kwl",
      ".aws/credentials",
    ]:
      makeFifo(home / path)
    check home.scan().findings.len == 0

  test "a FIFO is not counted as an entry of the password store":
    let home = newHome()
    makeFifo(home / ".password-store/mail.gpg")
    check home.scan().findings.mapIt(it.description) ==
      @["pass (password-store) with 0 entries"]

  test "an oversized file is named instead of loaded":
    for (path, limit) in ReadLimits:
      let home = newHome()
      let file = home.plant(path, "")
      doAssert truncate(file.cstring, Off(limit + 1)) == 0
      let report = home.scan()
      checkpoint path & "\n" & report.errors.join("\n")
      check report.errors.len == 1
      check report.errors.allIt(it.startsWith("Skipped " & file & ": larger than "))
      check report.findings(file).len == 0

  test "a report about raw bytes is valid UTF-8":
    for (path, content) in {
      ".bash_history": "sshpass -p x ssh u@h " & "a".repeat(38) & "\u00E9 more\n",
      ".zsh_history": "curl -u bob:\xD0\x83\xBF\xD0\xB0 https://example.com\n",
      "caf\xE9/.env": "A=1\n",
      ".gitconfig": "[credential]\n\thelper = caf\xE9\n",
    }:
      let home = newHome()
      home.plant(path, content)
      let report = home.scan()
      checkpoint path.escape
      check report.findings.len == 1
      check validateUtf8($reportToJson(report)) < 0

  test "raw bytes are spelled out in the target, sources, previews and errors":
    let home = newHome() / "caf\xE9"
    let shown = home.parentDir / "caf\\xE9"
    home.plant(".bash_history", "export API_KEY=\xFC1234567\n")
    createDir(home / ".docker")
    createSymlink("config.json", home / ".docker/config.json")
    let report = reportToJson(home.scan(@[catHistory, catApptoken]))
    let credential = report["modules"][0]["findings"][0]["credential"]
    check report["metadata"]["target"].getStr == shown
    check credential["source"].getStr == shown / ".bash_history"
    check credential["preview"].getStr == "API_KEY=\\xFC123****"
    check report["modules"][1]["errors"][0].getStr ==
      "Cannot access " & shown / ".docker/config.json" &
      ": Too many levels of symbolic links"

  test "a preview shows four characters, whatever the encoding":
    for (value, shown) in {
      "abc\u00E9-FAKE": "abc\u00E9*****",
      "Gr\u00FC\u00DFe2024!": "Gr\u00FC\u00DF******",
      "Gr\xFC\xDFe2024!": "Gr\xFC\xDF******",
      "\xFCbergr\xF6\xDFe\xFCndung7": "\xFCber************",
      "\xFC\xFC\xFC\xFC": "****",
    }:
      let home = newHome()
      home.plant(".bash_history", "export API_KEY=" & value & "\n")
      let found = home.scan().findings
      checkpoint value.escape
      check found[0].credential.get.preview == "API_KEY=" & shown

  test "an invalid byte in a path is spelled out, valid text is left alone":
    let home = newHome()
    home.plant("caf\xE9/.env", "A=1\n")
    home.plant("caf\u00E9/.env", "A=1\n")
    let paths = reportToJson(home.scan(@[catHistory]))["modules"][0]["findings"].mapIt(
      it["path"].getStr
    )
    check home / "caf\\xE9/.env" in paths
    check home / "caf\u00E9/.env" in paths
