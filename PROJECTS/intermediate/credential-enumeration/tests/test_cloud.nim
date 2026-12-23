# ©AngelaMos | 2026
# test_cloud.nim
#
# Cloud provider credential files
#
# Checks that a file is graded by what it holds: long-lived AWS keys in
# either AWS file, tokens in the AWS CLI caches, Google service account
# keys against files that only name an account, Azure tokens and service
# principal secrets, and the inline credentials of a kubeconfig against
# one that runs a plugin. A kubeconfig is graded, and its contexts and
# users are counted, in the layout kubectl writes and in the others that
# it reads: names first, flow style and JSON.
#
# Connects to:
#   homes.nim            - newHome, plant, scan, findings, highest
#   collectors/cloud.nim - through runCollectors

{.used.}

import std/[json, options, sequtils, strutils, tables, unittest]
import types
import homes

const
  StaticKeys =
    "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n" &
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
  SessionKeys =
    "[default]\naws_access_key_id = ASIAIOSFODNN7EXAMPLE\n" &
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n" &
    "aws_session_token = FwoGZXIvYXdzEXAMPLE\n"
  CompatibleStoreKeys =
    "[minio]\naws_access_key_id = minioadmin\naws_secret_access_key = minioadmin\n"
  ServiceAccount =
    "{\"type\": \"service_account\", \"private_key\": \"-----BEGIN PRIVATE KEY-----\"}"
  UserCredentials =
    "{\"type\": \"authorized_user\", \"client_secret\": \"x\", \"refresh_token\": \"1//x\"}"
  WorkloadIdentity =
    "{\"type\": \"external_account\", \"service_account_impersonation_url\": " &
    "\"https://iamcredentials.googleapis.com/v1/x:generateAccessToken\"}"
  WrittenByKubectl = """
apiVersion: v1
clusters:
- cluster:
    server: https://c.example.com
  name: c
contexts:
- context:
    cluster: c
    user: a
  name: dev
- context:
    cluster: c
    user: b
  name: prod
- context:
    cluster: c
    user: b
  name: stage
current-context: ""
kind: Config
users:
- name: a
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      args:
      - eks
      - get-token
      command: aws
      env:
      - name: AWS_PROFILE
        value: dev
      - name: AWS_REGION
        value: eu-west-1
      interactiveMode: IfAvailable
      provideClusterInfo: false
- name: b
  user:
    password: x
    username: u
"""
  NamesFirst = """
users:
  - name: a

    user:
      exec:
        env:
          - name: AWS_PROFILE
            value: dev
contexts:
  - name: dev
    context:
      cluster: c
# production
  - name: prod
    context:
      cluster: c
preferences: {}
"""

proc scanFile(path: string, content: string, mode = 0o600): seq[Finding] =
  let home = newHome()
  home.plant(path, content, mode)
  home.scan(@[catCloud]).findings

suite "AWS":
  test "keys are graded the same in both files":
    for path in [".aws/credentials", ".aws/config"]:
      checkpoint path
      check scanFile(path, StaticKeys).highest == "high"
      check scanFile(path, StaticKeys, 0o644).highest == "critical"
      check scanFile(path, SessionKeys).highest == "medium"
      check scanFile(path, SessionKeys, 0o644).highest == "critical"
      check scanFile(path, CompatibleStoreKeys).highest == "medium"

  test "a file without keys is INFO even when everyone can read it":
    for path in [".aws/credentials", ".aws/config"]:
      let found = scanFile(path, "[default]\nregion = eu-west-1\n", 0o644)
      checkpoint path
      check found.len == 1
      check found.highest == "info"

  test "only profile sections of the config count as profiles":
    let found = scanFile(
      ".aws/config",
      "[default]\nregion = x\n[profile dev]\nsso_session = corp\n" &
        "[sso-session corp]\nsso_region = x\n[services local]\n",
    )
    check found[0].description == "AWS config: 2 profiles, SSO configured"

  test "credentials in the AWS CLI caches are found":
    for (path, content) in {
      ".aws/sso/cache/0a1b.json":
        "{\"accessToken\": \"aoa\", \"region\": \"eu-west-1\"}",
      ".aws/cli/cache/2c3d.json":
        "{\"Credentials\": {\"AccessKeyId\": \"ASIA\", \"SecretAccessKey\": \"x\"}}",
    }:
      checkpoint path
      check scanFile(path, content).highest == "medium"
      check scanFile(path, content, 0o644).highest == "critical"
    check scanFile(".aws/sso/cache/0a1b.json", "{\"region\": \"eu-west-1\"}").len == 0

suite "Google Cloud":
  const adc = ".config/gcloud/application_default_credentials.json"

  test "a service account key is HIGH and user credentials are MEDIUM":
    check scanFile(adc, ServiceAccount).highest == "high"
    check scanFile(adc, UserCredentials).highest == "medium"
    check scanFile(".config/gcloud/deploy.json", ServiceAccount).highest == "high"

  test "both are CRITICAL when everyone can read them":
    check scanFile(adc, ServiceAccount, 0o644).highest == "critical"
    check scanFile(adc, UserCredentials, 0o644).highest == "critical"
    check scanFile(".config/gcloud/deploy.json", ServiceAccount, 0o644).highest ==
      "critical"

  test "workload identity federation keeps no secret in the file":
    check scanFile(adc, WorkloadIdentity, 0o644).highest == "info"
    check scanFile(".config/gcloud/wif.json", WorkloadIdentity).len == 0

  test "a private key counts whatever type the file names":
    check scanFile(adc, "{\"type\": \"new_kind\", \"private_key\": \"x\"}").highest ==
      "medium"

  test "the accounts gcloud keeps are graded by the same rule":
    const accounts = ".config/gcloud/legacy_credentials"
    check scanFile(accounts & "/ci@example.com/adc.json", ServiceAccount).highest ==
      "high"
    check scanFile(accounts & "/bob@example.com/adc.json", UserCredentials).highest ==
      "medium"

suite "Azure":
  test "a service principal secret is HIGH, or CRITICAL when exposed":
    const
      path = ".azure/service_principal_entries.json"
      entry =
        "[{\"client_id\": \"app\", \"tenant\": \"t\", \"client_secret\": \"s3cr3t\"}]"
    check scanFile(path, entry).highest == "high"
    check scanFile(path, entry, 0o644).highest == "critical"

  test "a token cache is graded only while it holds tokens":
    const path = ".azure/msal_token_cache.json"
    check scanFile(path, "{\"RefreshToken\": {\"k\": {\"secret\": \"0.AX\"}}}").highest ==
      "medium"
    check scanFile(path, "{\"RefreshToken\": {}, \"AccessToken\": {}}", 0o644).highest ==
      "info"

suite "Kubernetes":
  proc kubeconfig(user: string): string =
    "apiVersion: v1\nkind: Config\nusers:\n- name: admin\n  user:\n" & user.indent(4)

  const
    clientKey = "client-certificate-data: LS0t\nclient-key-data: LS0t\n"
    plugin = "exec:\n  command: aws\n  args:\n  - eks\n  - get-token\n"
    flowLists =
      "contexts: [\n  {name: bob's, context: {cluster: c, user: a}},\n" &
      "  {name: \"prod {eu]\", context: {cluster: c, user: b}}\n]\n" &
      "users: [{name: a, user: {exec: {command: aws, env: [{name: X, value: y}]}}}]\n"

  let document = %*{
    "kind": "Config",
    "contexts": [
      {"name": "dev", "context": {"cluster": "c", "user": "a"}},
      {"name": "pr\"od]", "context": {"cluster": "c", "user": "b"}},
    ],
    "users": [
      {"name": "a", "user": {"exec": {"env": [{"name": "TOKEN", "value": "x"}]}}},
      {"name": "b", "user": {"username": "u", "password": "x"}},
      {"name": "c", "user": {"token": "x"}},
    ],
  }

  test "a client key, token or password in the file is HIGH":
    for user in [
      clientKey, "token: abc\n", "username: admin\npassword: hunter2\n",
      "auth-provider:\n  config:\n    refresh-token: abc\n",
    ]:
      checkpoint user
      check scanFile(".kube/config", kubeconfig(user)).highest == "high"
      check scanFile(".kube/config", kubeconfig(user), 0o644).highest == "critical"

  test "a path to a client key is HIGH but not exposed with the file":
    let user = "client-certificate: /certs/admin.crt\nclient-key: /certs/admin.key\n"
    check scanFile(".kube/config", kubeconfig(user)).highest == "high"
    check scanFile(".kube/config", kubeconfig(user), 0o644).highest == "high"

  test "a user that runs a credential plugin stays MEDIUM":
    check scanFile(".kube/config", kubeconfig(plugin)).highest == "medium"
    check scanFile(".kube/config", kubeconfig(plugin), 0o644).highest == "medium"

  test "JSON and flow style are graded like the usual layout":
    for (users, severity) in {
      "[{name: a, user: {token: abc}}]": "high",
      "\n- name: a\n  user: {token: abc}": "high",
      "\n- name: a\n  user: { username: u, password: \"{abc\" }": "high",
      "\n- name: a\n  user: {client-certificate-data: x, client-key-data: x}": "high",
      "\n- name: a\n  user: {client-key: /certs/admin.key}": "high",
      "[{\"name\":\"a\",\"user\":{\"token\":\"abc\"}}]": "high",
      "\n- name: a\n  user: {token: \"\", tokenFile: /run/token}": "medium",
      "\n- name: a\n  user: {token: null, exec: {args: [get-token]}}": "medium",
      "[{\"name\":\"token\",\"user\":{\"token\":\"\"}}]": "medium",
    }:
      checkpoint users
      check scanFile(".kube/config", "users: " & users & "\n").highest == severity
      let wholeFile = "{\"users\": " & users & "}"
      if users.startsWith("["):
        check scanFile(".kube/config", wholeFile).highest == severity
    for text in [$document, document.pretty]:
      checkpoint text
      check scanFile(".kube/config", text).highest == "high"
      check scanFile(".kube/config", text, 0o644).highest == "critical"

  test "contexts and users are counted as kubectl counts them":
    for (config, contexts, users) in [
      (WrittenByKubectl, 3, 2),
      (NamesFirst, 2, 1),
      ($document, 2, 3),
      (document.pretty, 2, 3),
      (flowLists, 2, 1),
      ("\"users\":\n- name: a\n", 0, 1),
      ("current-context: users:eu\nusers:\n- name: a\n", 0, 1),
      ("contexts: []\nusers: null\n", 0, 0),
      ("users:\n- name: a\n---\n- name: b\n", 0, 1),
    ]:
      let found = scanFile(".kube/config", config)
      checkpoint config
      check found.mapIt(it.description) ==
        @["Kubernetes config: " & $contexts & " contexts, " & $users & " users"]
      let metadata = found[0].credential.get.metadata
      check metadata.getOrDefault("contexts") == $contexts
      check metadata.getOrDefault("users") == $users

  test "the metadata names the kinds of login that are stored":
    for (user, token, certificate) in [
      ("token: abc\n", "true", "false"),
      (clientKey, "false", "true"),
      ("token: \"\"\n# token: old\n", "false", "false"),
      (plugin, "false", "false"),
    ]:
      let found = scanFile(".kube/config", kubeconfig(user))
      let metadata = found[0].credential.get.metadata
      checkpoint user
      check metadata.getOrDefault("token_auth") == token
      check metadata.getOrDefault("cert_auth") == certificate
