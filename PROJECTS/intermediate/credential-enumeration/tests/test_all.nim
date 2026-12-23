# ©AngelaMos | 2026
# test_all.nim
#
# Entry point of the test program and unit tests for pure functions
#
# Importing the test_* modules runs their suites, which scan real files
# in throwaway homes or run the built binary. The suites below exercise
# exported helpers. redactValue covers short, long, exact-length, and
# empty strings. isPrivateKey validates detection of six PEM header
# formats (OpenSSH, RSA, ECDSA, DSA, PKCS8 with and without
# encryption) and rejection of public keys and non-key content.
# isEncrypted checks the PEM marker and the cipher name of the OpenSSH
# format versus unencrypted keys. matchesSecretPattern verifies
# detection of export-prefixed and bare KEY=/SECRET=/TOKEN=/PASSWORD=
# assignments while rejecting PATH exports and ordinary commands.
# matchesCommandPattern tests curl with auth headers and -u flag, wget
# with authorization header and password, mysql -p, psql password, and
# sshpass detection, rejecting safe commands. matchesExclude validates
# exact filename and directory segment matching without false positives
# on partial or embedded substrings. directorySeverity confirms svInfo
# for nonexistent paths. parseModules tests single, multiple,
# whitespace-padded, full-set, empty, unknown, and repeated module string
# parsing, and defaultConfig that no module is left out by default.
# redactLine checks export-prefixed quoted, unquoted, and single-quoted
# value redaction and that a line without a secret is not repeated.
# runCollector checks that a crash stays inside its module. validText
# rewrites only invalid bytes, printableText and printableJson also what
# a terminal would act on.
#
# Connects to:
#   types.nim              - Category enum values for parseModules
#   config.nim             - defaultConfig
#   collectors/base.nim    - redactValue, matchesExclude,
#                             directorySeverity
#   collectors/ssh.nim     - isPrivateKey, isEncrypted
#   collectors/history.nim - matchesSecretPattern,
#                             matchesCommandPattern, redactLine
#   harvester.nim          - parseModules
#   runner.nim             - runCollector
#   output/text.nim        - validText, printableText, printableJson
#   test_*.nim             - suites for the collectors, the command line,
#                             install.sh and the integration test

import std/[json, sequtils, unittest, strutils]
import types
import config
import runner
import collectors/base
import collectors/ssh
import collectors/history
import harvester
import output/text
import test_ssh
import test_history
import test_cloud
import test_git
import test_apptoken
import test_stores
import test_scan
import test_cli
import test_install
import test_docker

suite "redactValue":
  test "short value fully redacted":
    check redactValue("abc", 4) == "***"

  test "value longer than showChars":
    check redactValue("mysecret", 4) == "myse****"

  test "exact showChars length":
    check redactValue("abcd", 4) == "****"

  test "empty string":
    check redactValue("", 4) == ""

  test "the mask of a long value has a fixed length":
    check redactValue("abcd".repeat(1000), 4) == "abcd" & "*".repeat(32)

  test "a byte that is not valid UTF-8 counts as one character":
    check redactValue("\xFCbcdefgh", 4) == "\xFCbcd****"
    check redactValue("ab\xE2\x82", 4) == "****"

suite "isPrivateKey":
  test "OpenSSH key":
    check isPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\ndata")

  test "RSA key":
    check isPrivateKey("-----BEGIN RSA PRIVATE KEY-----\ndata")

  test "ECDSA key":
    check isPrivateKey("-----BEGIN EC PRIVATE KEY-----\ndata")

  test "DSA key":
    check isPrivateKey("-----BEGIN DSA PRIVATE KEY-----\ndata")

  test "generic PKCS8 key":
    check isPrivateKey("-----BEGIN PRIVATE KEY-----\ndata")

  test "encrypted PKCS8 key":
    check isPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\ndata")

  test "public key rejected":
    check isPrivateKey("-----BEGIN PUBLIC KEY-----\ndata") == false

  test "random text rejected":
    check isPrivateKey("this is not a key") == false

  test "empty string rejected":
    check isPrivateKey("") == false

suite "isEncrypted":
  test "ENCRYPTED marker":
    check isEncrypted(
      "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\ndata"
    )

  test "OpenSSH key with a cipher":
    check isEncrypted(
      "-----BEGIN OPENSSH PRIVATE KEY-----\n" &
        "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABB+GWb3QB\n"
    )

  test "OpenSSH key without a cipher":
    check isEncrypted(
      "-----BEGIN OPENSSH PRIVATE KEY-----\n" &
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    ) == false

  test "OpenSSH header over other content":
    check isEncrypted(
      "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1\ndata"
    ) == false

suite "matchesSecretPattern":
  test "export with KEY=":
    check matchesSecretPattern("export API_KEY=some_value")

  test "export with SECRET=":
    check matchesSecretPattern(
      "export AWS_SECRET_ACCESS_KEY=abc123"
    )

  test "bare TOKEN= at start":
    check matchesSecretPattern("TOKEN=abcdef12345")

  test "bare PASSWORD=":
    check matchesSecretPattern("PASSWORD=hunter2")

  test "psql connection string":
    check matchesSecretPattern(
      "psql password=secret host=db.example.com"
    )

  test "non-secret assignment":
    check matchesSecretPattern("export PATH=/usr/bin") == false

  test "ordinary command":
    check matchesSecretPattern("ls -la /tmp") == false

  test "empty string":
    check matchesSecretPattern("") == false

suite "matchesCommandPattern":
  test "curl with auth header":
    check matchesCommandPattern(
      "curl -H \"Authorization: Bearer token\" https://api.example.com"
    )

  test "curl with lowercase -h auth":
    check matchesCommandPattern(
      "curl -h \"authorization: bearer token\" https://api.example.com"
    )

  test "curl with -u flag":
    check matchesCommandPattern(
      "curl -u user:pass https://api.example.com"
    )

  test "wget with authorization header":
    check matchesCommandPattern(
      "wget --header=\"Authorization: Basic abc\" https://example.com"
    )

  test "wget with password":
    check matchesCommandPattern(
      "wget --password=secret https://files.example.com/data.zip"
    )

  test "mysql with -p flag":
    check matchesCommandPattern("mysql -u root -psecret mydb")

  test "psql with password":
    check matchesCommandPattern(
      "psql -c \"ALTER USER app PASSWORD 'secret'\""
    )

  test "sshpass command":
    check matchesCommandPattern("sshpass -p 'mypass' ssh user@host")

  test "safe curl rejected":
    check matchesCommandPattern("curl https://example.com") == false

  test "safe git command rejected":
    check matchesCommandPattern("git push origin main") == false

  test "empty string rejected":
    check matchesCommandPattern("") == false

suite "matchesExclude":
  test "exact filename match":
    check matchesExclude("/home/user/.env", @[".env"])

  test "directory segment match":
    check matchesExclude("/home/user/.git/config", @[".git"])

  test "no false positive on partial name":
    check matchesExclude(
      "/home/user/.venv/lib/site.py", @[".env"]
    ) == false

  test "no match on embedded substring":
    check matchesExclude(
      "/home/user/environment/data", @[".env"]
    ) == false

  test "empty patterns":
    check matchesExclude("/home/user/.env", @[]) == false

suite "directorySeverity":
  test "returns svInfo for a missing path":
    check directorySeverity("/nonexistent/path/abc123") == svInfo

suite "parseModules":
  test "single module":
    check parseModules("ssh") == @[catSsh]

  test "multiple modules":
    let mods = parseModules("ssh,git,cloud")
    check mods.len == 3
    check mods.contains(catSsh)
    check mods.contains(catGit)
    check mods.contains(catCloud)

  test "with whitespace":
    let mods = parseModules(" browser , keyring ")
    check mods.len == 2
    check mods.contains(catBrowser)
    check mods.contains(catKeyring)

  test "all modules":
    let mods = parseModules(
      "browser,ssh,cloud,history,keyring,git,apptoken"
    )
    check mods.len == 7

  test "empty string":
    check parseModules("").len == 0

  test "unknown module ignored":
    check parseModules("fake,nonexistent").len == 0

  test "repeated module listed once":
    check parseModules("ssh,git,ssh") == @[catSsh, catGit]

suite "defaultConfig":
  test "every module is enabled":
    check defaultConfig().enabledModules == toSeq(Category)

suite "redactLine":
  test "export with quoted value":
    let got = redactLine("export KEY=\"secret\"")
    check got.contains("KEY=")
    check got.contains("\"") == false

  test "export with unquoted value":
    let got = redactLine("export API_KEY=mysecretvalue")
    check got.contains("API_KEY=")
    check got.contains("myse")
    check got.contains("cretvalue") == false

  test "a line without a secret is not repeated":
    check redactLine("no assignment here") == ""
    check redactLine("export PATH=/usr/bin") == ""

  test "single-quoted value":
    let got = redactLine("export TOKEN='abcdefgh'")
    check got.contains("TOKEN=")
    check got.contains("'") == false

proc crash(config: HarvestConfig): CollectorResult {.nimcall, raises: [].} =
  let empty: seq[string] = @[]
  result.name = empty[config.excludePatterns.len]

suite "runCollector":
  test "a crash becomes an error of the module":
    let res = runCollector(catSsh, crash, defaultConfig())
    check res.name == "ssh"
    check res.category == catSsh
    check res.findings.len == 0
    check res.errors.len == 1
    check res.errors[0].startsWith("Module stopped before it finished: ")

suite "validText":
  test "valid text is unchanged":
    for text in ["", "plain", "caf\u00E9", "\u041F\u0430\u0440\u043E\u043B\u044C"]:
      check validText(text) == text

  test "each invalid byte is spelled out":
    check validText("caf\xE9/x") == "caf\\xE9/x"
    check validText("\xFF\xFEa") == "\\xFF\\xFEa"
    check validText("cut\xC3") == "cut\\xC3"

  test "surrogates, overlong forms and codes past the last one are invalid":
    for bytes in [
      "\xED\xA0\x80", "\xC0\x9B", "\xE0\x82\x9B", "\xF0\x80\x82\x9B",
      "\xF4\x90\x80\x80",
    ]:
      check validText(bytes) == bytes.mapIt("\\x" & it.ord.toHex(2)).join()

suite "printableText":
  test "control and bidirectional characters are spelled out byte by byte":
    check printableText("a\e[2J\tb\n") == "a\\x1B[2J\\x09b\\x0A"
    check printableText("\x7F\u009B\u202E\u2069") ==
      "\\x7F\\xC2\\x9B\\xE2\\x80\\xAE\\xE2\\x81\\xA9"

  test "other text is unchanged":
    for text in ["", "plain", "\u00C0\u00A0\u00E9", "\u05D0\u200F\u65E5\u{20BB7}"]:
      check printableText(text) == text

suite "printableJson":
  test "the document has no control characters and means the same":
    let document = pretty(%*{"path": "a\e\x7F\u009B\u202Eb\u00E9\n"})
    let printable = printableJson(document)
    check "\"a\\u001B\\u007F\\u009B\\u202Eb\u00E9\\n\"" in printable
    check parseJson(printable) == parseJson(document)
