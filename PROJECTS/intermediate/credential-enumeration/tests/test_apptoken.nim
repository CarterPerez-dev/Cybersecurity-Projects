# ©AngelaMos | 2026
# test_apptoken.nim
#
# Configuration files of tools that may or may not hold a credential
#
# Each tool appears twice: with the file it leaves behind when nobody is
# logged in or the secret lives in a keyring, which must not be reported
# above INFO at any file mode, and with a credential in it, which must be
# HIGH and CRITICAL once everyone can read it. Comments behind a value are
# written the way each format reads them. An encrypted file is INFO until
# others can read it. The session files of desktop applications are
# graded by who can read them, not by who can list the directory around
# them.
#
# Connects to:
#   homes.nim               - newHome, plant, scan, findings, highest
#   collectors/apptoken.nim - through runCollectors

{.used.}

import std/[os, sequtils, strutils, unittest]
import types
import homes

const
  WithoutCredential = [
    (
      ".docker/config.json",
      "{\"auths\": {\"https://index.docker.io/v1/\": {}}, \"credsStore\": \"secretservice\"}",
    ),
    (".docker/config.json", "{\n\t\"auths\": {}\n}"),
    (".docker/config.json", ""),
    (
      ".config/helm/repositories.yaml",
      "repositories:\n- name: bitnami\n  password: \"\"\n  url: https://charts.bitnami.com\n",
    ),
    (".config/gh/hosts.yml", "github.com:\n    git_protocol: https\n    user: bob\n"),
    (".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"),
    (".npmrc", "; _authToken=old\nsave-exact=true\n"),
    (".npmrc", "//registry.npmjs.org/:_authToken= ; set in CI\n"),
    (".npmrc", "_auth = # set in CI\n"),
    (".npmrc", "_auth=# set in CI\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: \"\" # none\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: # none\n"),
    (".config/helm/repositories.yaml", "[{name: a, password: '', url: https://a}]\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: ${HELM_PASSWORD}\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: null # none\n"),
    (".config/helm/repositories.yaml", "- url: https://a # {password: abc}\n"),
    (".config/helm/repositories.yaml", "- url: \"https://a\" # {password: abc}\n"),
    (".config/gh/hosts.yml", "github.com:\n    oauth_token: null\n    user: bob\n"),
    (".my.cnf", "[client]\npassword= # use login-path\n"),
    (".terraform.d/credentials.tfrc.json", "{\"credentials\": {}}"),
    (".terraform.d/credentials.tfrc.json", ""),
    (".my.cnf", "[client]\n# password goes in the keyring\nuser=bob\n"),
    (".my.cnf", "[client]\npassword\n"),
    (".pypirc", "[pypi]\nusername = __token__\n# password: see keyring\n"),
    (".config/rclone/rclone.conf", "[keybase]\ntype = local\n"),
    (".mongorc.js", "// author: bob, no password here\nprompt = \"> \"\n"),
    (".netrc", "machine example.com login bob\n"),
    (".netrc", "# password lives in the keyring\nmachine example.com login bob\n"),
    (".pgpass", "# hostname:port:database:username:password\n"),
    (".vault-token", ""),
    (".config/Code/User/settings.json", "{\"editor.fontSize\": 14,}"),
    (
      ".config/Code/User/settings.json",
      "{\n  // tokens live in the environment\n  \"api.token\": \"${env:API_TOKEN}\"\n}",
    ),
  ]

  WithCredential = [
    (
      ".docker/config.json",
      "{\"auths\": {\"r.example.com\": {\"auth\": \"Ym9iOng=\"}}}",
    ),
    (".docker/config.json", "{\"auths\": {\"r\": {\"identitytoken\": \"abc\"}}}"),
    (
      ".config/helm/repositories.yaml",
      "repositories:\n- name: private\n  password: hunter2\n",
    ),
    (".config/gh/hosts.yml", "github.com:\n    oauth_token: gho_FAKE\n    user: bob\n"),
    (".npmrc", "//registry.npmjs.org/:_authToken=npm_FAKE\n"),
    (".npmrc", "_auth = Ym9iOng=\n"),
    (".npmrc", "_password = \"#abc\" ; base64\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: '#abc'\n"),
    (".config/helm/repositories.yaml", "- name: a\n  password: ;abc\n"),
    (".config/helm/repositories.yaml", "[{name: a, password: abc}]\n"),
    (".config/helm/repositories.yaml", "[{name: a#b, password: abc}]\n"),
    (".my.cnf", "[client]\npassword = hunter2 # old\n"),
    (".my.cnf", "[client]\npassword = \"#abc\"\n"),
    (".my.cnf", "[client]\npassword = ;abc\n"),
    (".pypirc", "[pypi]\npassword = #abc\n"),
    (".config/rclone/rclone.conf", "# RCLONE_ENCRYPT_V0:\n[ftp]\npass = abc\n"),
    (
      ".terraform.d/credentials.tfrc.json",
      "{\"credentials\": {\"app.terraform.io\": {\"token\": \"abc\"}}}",
    ),
    (".my.cnf", "[client]\npassword = \"hunter2\"\n"),
    (".pypirc", "[pypi]\nusername = __token__\npassword = pypi-FAKE\n"),
    (".pypirc", "[pypi]\npassword: pypi-FAKE\n"),
    (
      ".config/rclone/rclone.conf",
      "[drive]\ntype = drive\ntoken = {\"access_token\":\"abc\"}\n",
    ),
    (".config/rclone/rclone.conf", "[s3]\ntype = s3\nsecret_access_key = abc\n"),
    (".mongorc.js", "db.auth(\"bob\", \"hunter2\")\n"),
    (".mongorc.js", "conn = new Mongo(\"mongodb://bob:hunter2@db\")\n"),
    (".netrc", "machine example.com\nlogin bob\npassword hunter2\n"),
    (".netrc", "machine example.com login bob password\thunter2\n"),
    (".netrc", "machine example.com\n\tlogin bob\n\tpassword\n\thunter2\n"),
    (".pgpass", "db.example.com:5432:app:bob:hunter2\n"),
    (".vault-token", "hvs.FAKE\n"),
    (".config/Code/User/settings.json", "{\"api.token\": \"abc\", /* c */ \"a\": 1}"),
  ]

proc scanFile(path: string, content: string, mode: int): Report =
  let home = newHome()
  home.plant(path, content, mode)
  home.scan(@[catApptoken])

proc atFile(report: Report, path: string): seq[Finding] =
  report.findings.filterIt(it.path.endsWith("/" & path))

suite "tool configuration files":
  test "nothing above INFO without a credential, whoever can read the file":
    for (path, content) in WithoutCredential:
      for mode in [0o600, 0o644]:
        let report = scanFile(path, content, mode)
        checkpoint path & " " & content & "\n" & report.findings.describe
        check report.atFile(path).highest in ["none", "info"]
        check report.errors.len == 0

  test "the description says whether there is a credential":
    var claims: seq[string] = @[]
    for (path, content) in WithCredential:
      claims.add(scanFile(path, content, 0o600).atFile(path).mapIt(it.description))
    for (path, content) in WithoutCredential:
      for finding in scanFile(path, content, 0o600).atFile(path):
        checkpoint path & ": " & finding.description
        check finding.description notin claims

  test "a stored credential is HIGH, or CRITICAL when everyone can read it":
    for (path, content) in WithCredential:
      checkpoint path & " " & content
      check scanFile(path, content, 0o600).atFile(path).highest == "high"
      check scanFile(path, content, 0o644).atFile(path).highest == "critical"

  test "an encrypted rclone configuration is INFO until others can read it":
    const
      path = ".config/rclone/rclone.conf"
      encrypted =
        "# Encrypted rclone configuration File\n\nRCLONE_ENCRYPT_V0:\n" &
        "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=\n"
    for (mode, severity) in {0o600: "info", 0o640: "high", 0o644: "critical"}:
      let found = scanFile(path, encrypted, mode).atFile(path)
      check found.highest == severity
      check found.mapIt(it.description) ==
        @["Rclone cloud storage configuration (encrypted)"]

  test "a JSON file that cannot be parsed is an error, not a clean result":
    for path in [".docker/config.json", ".terraform.d/credentials.tfrc.json"]:
      let report = scanFile(path, "{\"auths\": {\"r\": {\"auth\": \"Ym9", 0o600)
      checkpoint path
      check report.errors.len == 1
      check report.atFile(path).len == 0

suite "desktop application data":
  const Sessions = {
    ".config/Slack": "Cookies",
    ".config/Slack": "Local Storage/leveldb/000005.ldb",
    ".config/discord": "Local Storage/leveldb/000003.log",
    ".config/Code": "User/globalStorage/state.vscdb",
  }

  test "a private session is INFO, also in a directory others can list":
    for (dir, session) in Sessions:
      let home = newHome()
      home.plant(dir / session, "")
      setMode(home / dir, 0o700)
      checkpoint dir / session
      check home.scan(@[catApptoken]).findings.mapIt((it.path, $it.severity)) ==
        @[(home / dir, "info")]
      setMode(home / dir, 0o755)
      check home.scan(@[catApptoken]).findings.mapIt((it.path, $it.severity)) ==
        @[(home / dir, "medium")]

  test "a session others can read is CRITICAL, for the group HIGH":
    for (dir, session) in Sessions:
      let home = newHome()
      let file = home.plant(dir / session, "", 0o644)
      checkpoint dir / session
      check home.scan(@[catApptoken]).findings(file).highest == "critical"
      setMode(file, 0o640)
      check home.scan(@[catApptoken]).findings(file).highest == "high"

  test "readable files without a session in them are not findings":
    let home = newHome()
    for name in ["Preferences", "Local Storage/leveldb/LOG", "logs/default/x.log"]:
      home.plant(".config/Slack" / name, "", 0o644)
    setMode(home / ".config/Slack", 0o755)
    check home.scan(@[catApptoken]).findings.mapIt(it.path) == @[home / ".config/Slack"]
