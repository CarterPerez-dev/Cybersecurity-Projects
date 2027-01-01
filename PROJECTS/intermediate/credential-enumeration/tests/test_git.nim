# ©AngelaMos | 2026
# test_git.nim
#
# Git credential files, credential helpers and tokens in Git config
#
# Covers both files git-credential-store reads, the usual ways a config
# names the store helper, helpers that follow or replace it, helper
# commands that contain a secret, and the GitHub and GitLab token
# prefixes.
#
# Connects to:
#   homes.nim          - newHome, plant, scan, findings, highest
#   collectors/git.nim - through runCollectors

{.used.}

import std/[options, os, sequtils, strutils, unittest]
import types
import homes

const GitHubHelper =
  "[credential \"https://github.com\"]\n\thelper = \n" &
  "\thelper = !/usr/bin/gh auth git-credential\n"

proc scanConfig(content: string, path = ".gitconfig", mode = 0o600): seq[Finding] =
  let home = newHome()
  home.plant(path, content, mode)
  home.scan(@[catGit]).findings

suite "Git credential files":
  test "both default locations are read":
    for path in [".git-credentials", ".config/git/credentials"]:
      let home = newHome()
      home.plant(path, "https://bob:hunter2@example.com\n")
      let found = home.scan(@[catGit]).findings(home / path)
      checkpoint path
      check found.highest == "high"

suite "Git credential helpers":
  test "the plaintext store is MEDIUM however it is written":
    for helper in [
      "store", "store --file ~/.creds", "\"store --file=/tmp/creds\"",
      "/usr/lib/git-core/git-credential-store",
      "!git credential-store --file /tmp/creds",
    ]:
      checkpoint helper
      check scanConfig("[credential]\n\thelper = " & helper & "\n").highest == "medium"
    check scanConfig("[credential] helper = store\n").highest == "medium"

  test "a helper for one host does not hide the store":
    let found = scanConfig("[credential]\n\thelper = store\n" & GitHubHelper)
    check found.len == 1
    check found.highest == "medium"
    check found[0].description == "Git credential helper configured: store, !/usr/bin/gh"

  test "an empty value in the same section switches the store off":
    let found =
      scanConfig("[credential]\n\thelper = store\n\thelper =\n\thelper = cache\n")
    check found.highest == "info"
    check found[0].description == "Git credential helper configured: cache"

  test "helpers that keep no plaintext are INFO at any file mode":
    check scanConfig("[credential]\n\thelper = cache\n", mode = 0o644).highest == "info"
    check scanConfig(GitHubHelper, mode = 0o644).highest == "info"

  test "the arguments of a helper are not repeated":
    let found =
      scanConfig("[credential]\n\thelper = \"!f() { echo password=hunter2; }; f\"\n")
    check found.len == 1
    check found.allIt("hunter2" notin it.description)

suite "tokens in Git config":
  test "every GitHub and GitLab prefix is HIGH, or CRITICAL when exposed":
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-"]:
      let config = "[url \"https://oauth2:" & prefix & "11FAKEfake@example.com/\"]\n"
      checkpoint prefix
      check scanConfig(config).highest == "high"
      check scanConfig(config, ".config/git/config", 0o644).highest == "critical"

  test "the preview is the start of the token and nothing after it":
    let found = scanConfig("[url \"https://oauth2:ghp_FAKEfake@example.com/\"]\n")
    check found[0].credential.get.preview == "ghp_FAKE****"
