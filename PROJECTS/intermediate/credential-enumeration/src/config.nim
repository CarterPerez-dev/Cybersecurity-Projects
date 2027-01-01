# ©AngelaMos | 2026
# config.nim
#
# Application constants and default configuration
#
# Central repository for the configurable values of the tool. The line
# and finding limits of the history scan, the depth of the .env and
# KeePass searches and the width of the report stand in the files that
# use them. Defines the exit codes, the human-readable names and
# descriptions of the modules, filesystem paths for each collector
# target (Firefox/Chromium browser dirs, SSH paths and key
# headers/encryption markers, AWS/GCP/Azure/Kubernetes config paths,
# shell history files with their formats, .env file patterns,
# keyring/wallet/password store dirs, Git credential files and token
# prefixes, and application token paths from Docker to Terraform to
# rclone). ModuleTargets sums those paths up per module for --dry-run
# and --verbose. For files that may or may not hold a secret it lists
# the key names that carry one, written in lower case and compared with
# the end of the name in the file, and the syntax of each file format.
# For shell history it lists secret variable names, how a value starts
# that is a path or a search pattern, the credential flags of common
# clients, and the wrappers a client can run behind. TargetWrappers take
# a host, container or similar before the client. Next to each stand its
# short options that take a value. Also defines read limits, permission
# constants, ANSI color codes, severity color/label mappings,
# box-drawing characters for terminal output, the ASCII banner, and the
# defaultConfig factory proc.
#
# Connects to:
#   types.nim               - Category, Severity, HarvestConfig, OutputFormat,
#                              HistoryFormat, CommandRule, ConfigSyntax
#   collectors/*.nim         - all collectors reference path/pattern constants
#   output/terminal.nim     - banner, colors, box characters, severity labels
#   harvester.nim           - defaultConfig, ModuleNames, ModuleDescriptions,
#                              exit codes

{.push raises: [].}

import std/[base64, os, sequtils, tables]
import types

const
  AppVersion* = "0.1.0"
  BinaryName* = "credenum"

  ExitClean* = 0
  ExitExposed* = 1
  ExitIncomplete* = 2

  AllModules* = toSeq(Category)

  ModuleNames*: array[Category, string] = [
    catBrowser: "browser",
    catSsh: "ssh",
    catCloud: "cloud",
    catHistory: "history",
    catKeyring: "keyring",
    catGit: "git",
    catApptoken: "apptoken",
  ]

  ModuleDescriptions*: array[Category, string] = [
    catBrowser: "Browser credential stores",
    catSsh: "SSH keys and configuration",
    catCloud: "Cloud provider configurations",
    catHistory: "Shell history and environment files",
    catKeyring: "Keyrings and password stores",
    catGit: "Git credential stores",
    catApptoken: "Application tokens and database configs",
  ]

const
  FirefoxDirs* = [".mozilla/firefox", ".config/mozilla/firefox"]
  FirefoxProfilesIni* = "profiles.ini"
  FirefoxLoginsFile* = "logins.json"
  FirefoxCookiesDb* = "cookies.sqlite"
  FirefoxKeyDb* = "key4.db"

  ChromiumDirs* = [
    ".config/google-chrome", ".config/chromium", ".config/BraveSoftware/Brave-Browser",
    ".config/vivaldi",
  ]
  ChromiumLoginData* = "Login Data"
  ChromiumCookies* = "Cookies"
  ChromiumWebData* = "Web Data"

const
  SshDir* = ".ssh"
  SshConfig* = "config"
  SshAuthorizedKeys* = "authorized_keys"
  SshKnownHosts* = "known_hosts"

  OpenSshHeader* = "-----BEGIN OPENSSH PRIVATE KEY-----"
  OpenSshMagic* = encode("openssh-key-v1\0")
  OpenSshNoCipher* = encode("openssh-key-v1\0" & "\0\0\0\4none" & "\0")
  EncryptedPkcs8Header* = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
  EncryptedPemMarker* = "Proc-Type: 4,ENCRYPTED"

  SshKeyHeaders* = {
    OpenSshHeader: "OpenSSH",
    "-----BEGIN RSA PRIVATE KEY-----": "RSA",
    "-----BEGIN EC PRIVATE KEY-----": "ECDSA",
    "-----BEGIN DSA PRIVATE KEY-----": "DSA",
    "-----BEGIN PRIVATE KEY-----": "PKCS#8",
    EncryptedPkcs8Header: "PKCS#8",
  }

  SshKeyReadLimit* = 64 * 1024
  MaxSshDepth* = 5
  SshSafeKeyPerms* = "0600"
  SshSafeDirPerms* = "0700"

  SshHostKeyword* = "host"
  SshAllHosts* = "*"
  SshWeakSettings* = [
    ("passwordauthentication", @["yes", "true"], "PasswordAuthentication enabled"),
    ("stricthostkeychecking", @["no", "false", "off"], "StrictHostKeyChecking disabled"),
  ]

const
  AwsCredentials* = ".aws/credentials"
  AwsConfig* = ".aws/config"
  AwsStaticKeyPrefix* = "AKIA"
  AwsSessionKeyPrefix* = "ASIA"
  AwsDefaultSection* = "default"
  AwsProfileSection* = "profile "
  AwsCacheDirs* = [".aws/sso/cache", ".aws/cli/cache"]
  AwsCacheKeys* = ["accesstoken", "refreshtoken", "secretaccesskey"]

  GcpConfigDir* = ".config/gcloud"
  GcpAppDefaultCreds* = ".config/gcloud/application_default_credentials.json"
  GcpAccountsDir* = ".config/gcloud/legacy_credentials"
  GcpAccountFile* = "adc.json"
  GcpServiceAccount* = "service_account"
  GcpUserCredentials* = [
    "authorized_user", "impersonated_service_account",
    "external_account_authorized_user",
  ]
  GcpSecretKeys* = ["private_key", "refresh_token", "client_secret"]

  AzureDir* = ".azure"
  AzureAccessTokens* = ".azure/accessTokens.json"
  AzureMsalTokenCache* = ".azure/msal_token_cache.json"
  AzureServicePrincipals* = ".azure/service_principal_entries.json"
  AzureTokenKeys* = ["accesstoken", "refreshtoken", "secret"]
  AzurePrincipalKeys* = ["client_secret", "client_assertion"]

  KubeConfig* = ".kube/config"
  KubeContextSection* = "contexts"
  KubeUserSection* = "users"
  KubeSecretKeys* = ["token", "client-key-data", "password", "client-secret"]
  KubeKeyFileKeys* = ["client-key"]
  KubeTokenKeys* = ["token"]
  KubeCertificateKeys* = ["client-certificate-data"]

const
  HistoryFiles* = {
    ".bash_history": hfShell,
    ".zsh_history": hfZsh,
    ".local/share/fish/fish_history": hfFish,
    ".sh_history": hfShell,
    ".python_history": hfPython,
  }

  SecretNameEndings* = [
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIALS", "APIKEY",
    "API_KEY", "ACCESS_KEY", "SECRET_KEY", "PRIVATE_KEY",
  ]
  SecretVariableEndings* = ["KEY", "_PASS", "SSHPASS", "MYSQL_PWD", "REDISCLI_AUTH"]
  SwitchValues* = ["0", "1", "true", "false", "yes", "no", "on", "off"]
  AuthSchemes* = ["bearer", "basic", "token", "digest"]
  PathStarts* = ["~/", "./", "../"]
  PatternStarts* = [
    ".*", ".+", "(.", "([", "[^", "[[", "[A-", "[a-", "[0-", "\\K", "\\S", "\\w", "\\d",
    "%s", "=",
  ]
  AuthorizationHeader* = "authorization:"

  CommandRules* = [
    CommandRule(
      programs: @["curl"],
      flags: @[
        ("-u", fkUserAndPassword),
        ("--user", fkUserAndPassword),
        ("-U", fkUserAndPassword),
        ("--proxy-user", fkUserAndPassword),
        ("--oauth2-bearer", fkSecret),
      ],
      switches: "012346afgijklnpqsvBGIJLMNORSVZ#:",
      phrase: AuthorizationHeader,
    ),
    CommandRule(
      programs: @["wget", "wget2"],
      flags: @[
        ("--password", fkSecret),
        ("--http-password", fkSecret),
        ("--ftp-password", fkSecret),
        ("--proxy-password", fkSecret),
      ],
      phrase: AuthorizationHeader,
    ),
    CommandRule(
      programs: @[
        "mysql", "mysqladmin", "mysqlbinlog", "mysqlcheck", "mysqldump", "mysqlimport",
        "mysqlpump", "mysqlsh", "mysqlshow", "mysqlslap", "mysql_upgrade", "mariadb",
        "mariadb-admin", "mariadb-binlog", "mariadb-check", "mariadb-dump",
        "mariadb-import", "mariadb-show", "mariadb-slap", "mariadb-upgrade",
      ],
      flags: @[("-p", fkAttachedSecret), ("--password", fkAttachedSecret)],
      phrase: "identified by '",
    ),
    CommandRule(programs: @["psql"], phrase: "password '"),
    CommandRule(programs: @["sshpass"], flags: @[("-p", fkSecret)]),
    CommandRule(
      programs: @["redis-cli"], flags: @[("-a", fkSecret), ("--pass", fkSecret)]
    ),
  ]

  ServerNames* = ["mysql", "mariadb"]
  CommandStarts* = [
    "--", "-exec", "-execdir", "-ok", "-okdir", "if", "then", "elif", "else", "do",
    "while", "until", "!", "{",
  ]
  CommandWrappers* = [
    "sudo", "doas", "runuser", "env", "eval", "exec", "command", "nohup", "setsid",
    "time", "nice", "ionice", "stdbuf", "strace", "watch", "xargs", "parallel",
    "proxychains", "proxychains4", "torsocks", "screen", "tmux", "new", "new-session",
    "docker", "docker-compose", "compose", "podman", "nerdctl", "kubectl", "oc",
  ]
  ContainerExec* = "exec"
  TargetWrappers* = {
    "ssh": "BbcDEeFIiJLlmOoPpQRSWw",
    "rsh": "cln",
    ContainerExec: "cenuw",
    "run": "acehlmpuvw",
    "timeout": "ks",
    "chroot": "",
    "flock": "cEw",
  }.toTable
  WrapperValueFlags* = [
    "-u", "-g", "-h", "--user", "--group", "--name", "--hostname", "--net", "--network",
    "--network-alias", "--link", "--volumes-from", "--volume", "--mount", "--env",
    "--env-file", "--publish", "--workdir", "--label", "--restart", "--pod",
    "--container", "--namespace",
  ]
  MaxCommandLength* = 64 * 1024
  MaxCommandNesting* = 3

  EnvFileName* = ".env"
  EnvFilePatterns* = [".env", ".env.local", ".env.production", ".env.staging"]

const
  GnomeKeyringDir* = ".local/share/keyrings"
  GnomeKeyringExtension* = ".keyring"
  KdeWalletDir* = ".local/share/kwalletd"
  KdeWalletExtension* = ".kwl"
  KeePassExtension* = ".kdbx"
  PassStoreDir* = ".password-store"
  PassEntryExtension* = ".gpg"
  MaxPassDepth* = 5
  BitwardenDirs* = [".config/Bitwarden", ".config/Bitwarden CLI"]
  BitwardenSecretFiles* = @["data.json"]

const
  GitCredentialFiles* = [".git-credentials", ".config/git/credentials"]
  GitConfigFiles* = [".gitconfig", ".config/git/config"]
  GitCredentialSection* = "[credential"
  GitStoreHelper* = "store"
  GitStoreCommand* = "credential-store"
  GitHubTokenPatterns* = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]
  GitLabTokenPatterns* = ["glpat-"]

const
  SlackDir* = ".config/Slack"
  DiscordDir* = ".config/discord"
  ElectronSecretFiles* =
    @["Cookies", "Local Storage/leveldb/*.ldb", "Local Storage/leveldb/*.log"]
  VsCodeDir* = ".config/Code"
  VsCodeSecretFiles* = @["User/globalStorage/state.vscdb"]
  VsCodeUserSettings* = ".config/Code/User/settings.json"
  VsCodeSecretKeys* = @["token", "password", "secret", "apikey", "api_key", "api-key"]
  PgPass* = ".pgpass"
  MyCnf* = ".my.cnf"
  MyCnfSecretKeys* = @["password"]
  MongoRc* = ".mongorc.js"
  MongoSecretKeys* = ["password", "pwd"]
  MongoLoginCall* = "auth("
  DockerConfig* = ".docker/config.json"
  DockerSecretKeys* = @["auth", "identitytoken", "registrytoken", "password"]

const
  NetrcFile* = ".netrc"
  NpmrcFile* = ".npmrc"
  NpmrcSecretKeys* = @["_authtoken", "_auth", "_password"]
  PypircFile* = ".pypirc"
  PypircSecretKeys* = @["password"]
  GhCliHosts* = ".config/gh/hosts.yml"
  GhCliSecretKeys* = @["oauth_token"]
  TerraformCreds* = ".terraform.d/credentials.tfrc.json"
  TerraformSecretKeys* = @["token"]
  VaultTokenFile* = ".vault-token"
  HelmRepos* = ".config/helm/repositories.yaml"
  HelmSecretKeys* = @["password"]
  RcloneConf* = ".config/rclone/rclone.conf"
  RcloneSecretKeys* = @[
    "pass", "password", "password2", "token", "secret", "key", "key_pem", "credentials",
    "sas_url",
  ]
  RcloneEncryptionMarker* = "RCLONE_ENCRYPT_V0:"

const
  AnyDir = "**/"

  ModuleTargets*: array[Category, seq[string]] = [
    catBrowser: @FirefoxDirs & @ChromiumDirs,
    catSsh: @[SshDir],
    catCloud:
      @[AwsCredentials, AwsConfig] & @AwsCacheDirs &
      @[GcpConfigDir, AzureDir, KubeConfig],
    catHistory: HistoryFiles.mapIt(it[0]) & EnvFilePatterns.mapIt(AnyDir & it),
    catKeyring:
      @[GnomeKeyringDir, KdeWalletDir, PassStoreDir] & @BitwardenDirs &
      @[AnyDir & "*" & KeePassExtension],
    catGit: @GitCredentialFiles & @GitConfigFiles,
    catApptoken: @[
      SlackDir, DiscordDir, VsCodeDir, PgPass, MyCnf, MongoRc, DockerConfig, NetrcFile,
      NpmrcFile, PypircFile, GhCliHosts, TerraformCreds, VaultTokenFile, HelmRepos,
      RcloneConf,
    ],
  ]

const
  YamlSyntax* = ConfigSyntax(
    separators: {':'}, commentMarks: {'#'}, itemMarks: {'{', '}', '[', ']', ','}
  )
  NpmrcSyntax* = ConfigSyntax(separators: {'='}, commentMarks: {'#', ';'})
  MyCnfSyntax* = ConfigSyntax(separators: {'='}, commentMarks: {'#'})
  PypircSyntax* = ConfigSyntax(separators: {'=', ':'})
  RcloneSyntax* = ConfigSyntax(separators: {'='})
  MongoRcSyntax* = ConfigSyntax(separators: {'=', ':'})

  MaxFileBytes* = 8 * 1024 * 1024
  MaxJsonBytes* = 1024 * 1024
  MaxProfilesBytes* = 1024 * 1024
  MaxHistoryBytes* = 64 * 1024 * 1024
  MaxMaskLength* = 32

const
  OwnerOnlyFilePerms* = 0o600
  NonOwnerBits* = 0o077
  GroupReadBit* = 0o040
  WorldReadBit* = 0o004
  GroupSearchBits* = 0o011
  WorldSearchBit* = 0o001

const
  Banner* = """
   ██████╗██████╗ ███████╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
  ██╔════╝██╔══██╗██╔════╝██╔══██╗██╔════╝████╗  ██║██║   ██║████╗ ████║
  ██║     ██████╔╝█████╗  ██║  ██║█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
  ██║     ██╔══██╗██╔══╝  ██║  ██║██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
  ╚██████╗██║  ██║███████╗██████╔╝███████╗██║ ╚████║╚██████╔╝██║ ╚═╝ ██║
   ╚═════╝╚═╝  ╚═╝╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝"""

  BannerTagline* = "Post-access credential exposure detection"

const
  ColorReset* = "\e[0m"
  ColorBold* = "\e[1m"
  ColorDim* = "\e[2m"
  ColorRed* = "\e[31m"
  ColorGreen* = "\e[32m"
  ColorYellow* = "\e[33m"
  ColorBlue* = "\e[34m"
  ColorMagenta* = "\e[35m"
  ColorCyan* = "\e[36m"
  ColorWhite* = "\e[37m"
  ColorBoldRed* = "\e[1;31m"
  ColorBoldGreen* = "\e[1;32m"
  ColorBoldYellow* = "\e[1;33m"
  ColorBoldMagenta* = "\e[1;35m"
  ColorBoldCyan* = "\e[1;36m"

  SeverityColors*: array[Severity, string] = [
    svInfo: ColorDim,
    svLow: ColorCyan,
    svMedium: ColorYellow,
    svHigh: ColorBoldMagenta,
    svCritical: ColorBoldRed,
  ]

  SeverityLabels*: array[Severity, string] = [
    svInfo: "INFO",
    svLow: "LOW",
    svMedium: "MEDIUM",
    svHigh: "HIGH",
    svCritical: "CRITICAL",
  ]

const
  BoxTopLeft* = "┌"
  BoxTopRight* = "┐"
  BoxBottomLeft* = "└"
  BoxBottomRight* = "┘"
  BoxHorizontal* = "─"
  BoxVertical* = "│"
  BoxTeeRight* = "├"
  BoxTeeLeft* = "┤"
  BoxCross* = "┼"
  Bullet* = "●"
  Arrow* = "▸"
  CheckMark* = "✓"
  CrossMark* = "✗"

proc defaultConfig*(): HarvestConfig =
  HarvestConfig(
    targetDir: getHomeDir(),
    enabledModules: AllModules,
    excludePatterns: @[],
    outputFormat: fmtTerminal,
    outputPath: "",
    dryRun: false,
    quiet: false,
    verbose: false,
  )
