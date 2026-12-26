# 01-CONCEPTS.md

# Security Concepts

This document covers the security fundamentals behind credential enumeration: what credentials exist on a typical Linux system, where they live, why they're exposed, and what real attackers do with them.

## Credential Exposure and Post-Access Enumeration

### What It Is

Credential exposure is when authentication material (passwords, tokens, private keys, API secrets) is stored in a way that allows unauthorized access. Post-access enumeration is the phase of an attack where, having gained some level of access to a system, the attacker systematically searches for additional credentials to expand their reach.

This is one of the first things attackers do after landing on a machine. Not because it's clever, but because it works. Developer workstations accumulate credentials like lint. AWS keys in `~/.aws/credentials`. SSH private keys without passphrases in `~/.ssh/`. GitHub tokens in `~/.gitconfig`. Database passwords in `~/.pgpass`. Vault tokens in `~/.vault-token`. Most of these files sit there for months or years, rarely audited, often with permissions looser than they need to be.

### Why It Matters

The Uber breach in September 2022 is the textbook example. The attacker logged in with the password of a contractor, probably bought on the dark web, and [repeated the login](https://www.uber.com/newsroom/security-update/) until the contractor approved one of the two-factor requests. What came next is known from the attacker's own messages: according to [GitGuardian's summary](https://blog.gitguardian.com/uber-breach-2022/), a PowerShell script on the internal network contained hardcoded admin credentials for Uber's password vault, and the vault opened AWS, Google Cloud, Slack and the HackerOne dashboard. The initial compromise was social engineering; the escalation was credential harvesting.

The LastPass breach of 2022 shows that a home computer can be the way into a company. The attacker [compromised the private machine of a DevOps engineer](https://www.techtarget.com/cybersecurity/news/365532032/LastPass-breach-tied-to-hack-of-engineers-home-computer) through a vulnerable media application and installed a keylogger. It captured the master password of the engineer's corporate vault, and the vault held the decryption keys for the backups in cloud storage. A password store protects its content only until somebody controls the machine on which it is opened.

In the Codecov supply chain attack of 2021, the attacker [added one line](https://about.codecov.io/security-update/) to the Bash Uploader, a script that customers ran in their CI pipelines. During 108 periods between January 31 and April 1, it sent all environment variables of the pipeline to a server of the attacker. Every token, key and password that a build kept in its environment was exposed.

### MITRE ATT&CK Mapping

This project directly implements detection for these techniques:

| Technique ID | Name | What We Detect |
|-------------|------|----------------|
| T1552 | Unsecured Credentials | Parent technique for all credential exposure |
| T1552.001 | Credentials In Files | AWS credentials, .pgpass, .my.cnf, .netrc, .git-credentials, .env files |
| T1552.003 | Shell History | Secrets in shell history (export TOKEN=, curl -u), command patterns |
| T1552.004 | Private Keys | SSH keys (encrypted/unencrypted), GCP service account keys |
| T1555 | Credentials from Password Stores | GNOME Keyring, KDE Wallet |
| T1555.003 | Credentials from Web Browsers | Firefox logins.json/key4.db, Chromium Login Data |
| T1555.005 | Password Managers | KeePass databases, pass store, Bitwarden vaults |
| T1539 | Steal Web Session Cookie | Firefox cookies.sqlite, Chromium Cookies database |

## Linux File Permissions

### What They Are

Every file on a Linux system has three sets of permissions: owner, group, and others (world). Each set can have read (r=4), write (w=2), and execute (x=1) bits. When you see `0600` on an SSH key, that means the owner can read and write it, but nobody else can see it. When you see `0644`, the owner can read/write but the group and everyone else can read it.

### Why This Is Critical for Credentials

File permissions are the primary defense for credential files on disk. An SSH private key with `0644` permissions can be read by any user who can reach it. On a shared server with open home directories, any compromised service running as any user can steal that key. On a single-user workstation, malware running as a different user (or a container escape) gets immediate access.

OpenSSH itself refuses to use a private key with overly permissive permissions. It will print `WARNING: UNPROTECTED PRIVATE KEY FILE!` and refuse to authenticate. PostgreSQL clients do something similar: they [ignore a `~/.pgpass`](https://www.postgresql.org/docs/current/libpq-pgpass.html) that the group or others can access. But most credential files have no such guard. Your AWS credentials file at `~/.aws/credentials` doesn't care about its own permissions. Neither does `~/.git-credentials` or `~/.vault-token`. They'll be read by their respective tools regardless of how exposed they are.

A guard like that is a warning, not protection. The client stops using the file, but the file is still there, and everyone else can still read the password in it.

### How the Permission Model Works

```
Permission bits:   Owner   Group   Others
                   rwx     rwx     rwx
0600 =             rw-     ---     ---    (owner read/write only)
0644 =             rw-     r--     r--    (everyone can read)
0700 =             rwx     ---     ---    (owner full access, directory)
0755 =             rwx     r-x     r-x    (everyone can read/enter directory)
```

The mode of the file is only half of the answer. To open a file, a user also needs the execute bit, called search permission, on every directory above it. A `0644` `.env` in a `0700` home cannot be read by anyone else, while the same file in a `0755` home is open to every user. `useradd` creates homes as `0700` on Debian 13 and `0750` on Ubuntu 22.04, but still as `0755` on Debian 12. The tool therefore follows the path up to the root, after resolving symlinks, before it calls a file exposed.

For a file that holds a credential, the tool checks:

| Condition | Severity | Reasoning |
|-----------|----------|-----------|
| World-readable (others has read bit, `0o004`) and every parent directory lets others through (`0o001`) | CRITICAL | Any user or process on the system can read the file |
| Group-readable (group has read bit, `0o040`) and reachable for the group | At least HIGH | Users sharing the group can read it; common in shared hosting |
| Anything else | Set by the content | A key without a passphrase is still HIGH at `0600` |

A file without a credential is not raised by its mode. An SSH config, a `known_hosts` file or an AWS config that only names a region is normally `0644` and stays INFO.

A directory such as `~/.ssh` is graded lower, because its mode means something else. The read bit of a directory only lets somebody list the names in it. To read a file inside, they need the read bit of that file, and the tool grades the file on its own:

| Condition | Severity | Reasoning |
|-----------|----------|-----------|
| Everyone or the group can list it (e.g., `0755` or `0750`) | MEDIUM | The names show which keys and tools are in use |
| Open to others, but not for listing (e.g., `0711`, or `0755` in a `0700` home) | LOW | More permissive than best practice but reveals nothing yet |
| Closed to everyone but the owner (`0700`) | INFO, or no finding | Correct permissions |

With the usual umask of `022`, `mkdir ~/.ssh` creates a `0755` directory. With a `0600` key in it, that is a MEDIUM finding to clean up, not an exposed key.

### Real World: The Capital One Breach Connection

The 2019 Capital One breach involved [a misconfigured WAF that allowed SSRF](https://krebsonsecurity.com/2019/08/what-we-can-learn-from-the-capital-one-hack/), which was used to query the EC2 instance metadata service and retrieve IAM role credentials. While that's a cloud-specific attack path, the underlying principle is the same: credentials that are accessible to processes that shouldn't have them. On a Linux workstation, overly permissive file permissions create the same class of exposure at the filesystem level.

## Browser Credential Storage

### How Browsers Store Credentials

Firefox and Chromium-based browsers both store credentials locally in the user's home directory.

**Firefox** uses a profile-based system rooted at `~/.mozilla/firefox/`. Version 147 added support for the XDG layout, `~/.config/mozilla/firefox/`, so both can exist. Each profile directory contains:
- `logins.json` - Stored usernames and passwords (encrypted with a key from key4.db)
- `key4.db` - NSS key database that holds the encryption key for logins.json
- `cookies.sqlite` - Session cookies that can be used for session hijacking

Firefox profiles are listed in `profiles.ini`. A user might have multiple profiles (personal, work), each with their own credential stores.

**Chromium-based browsers** (Chrome, Brave, Vivaldi, Chromium) store data under `~/.config/<browser>/Default/` (and numbered profiles like `Profile 1`, `Profile 2`). The directory is `google-chrome`, `chromium` or `vivaldi`, and `BraveSoftware/Brave-Browser` for Brave:
- `Login Data` - SQLite database of stored passwords
- `Cookies` - Session cookies
- `Web Data` - Autofill data, saved payment methods

How much the files are worth to a thief depends on where the key is. Firefox does not encrypt cookies at all, and it keeps the key for the passwords next to them. Unless the user has set a primary password, whoever has both files can decrypt every login. On Linux, Chromium encrypts passwords and cookie values with a key from the system keyring (GNOME Keyring or KWallet). Without a keyring, for example on a minimal desktop, it falls back to a fixed key that is part of its source code, which protects nothing. Either way the files reveal which sites have stored credentials.

### Why This Matters

The [CircleCI breach](https://circleci.com/blog/jan-4-2023-incident-report/), disclosed in January 2023, began with malware on an engineer's laptop. It stole the cookie of a session that had already passed two-factor authentication. With it, the attacker impersonated the engineer, generated access tokens for production, and copied customer secrets (environment variables, keys, tokens). No password had to be cracked. The session cookie was enough.

Browser credential databases being world-readable (0644) is a CRITICAL finding because it means any process on the system can read the encrypted credentials and session cookies. Encryption helps only if the key is out of reach, and a session cookie works without a password or a second factor.

## SSH Key Security

### How SSH Keys Work

SSH key pairs consist of a private key (stored locally) and a public key (placed on remote servers in `~/.ssh/authorized_keys`). The private key proves your identity. If someone has your private key, they can authenticate as you to any server that trusts the corresponding public key.

Private keys come in several formats:
- OpenSSH format (`-----BEGIN OPENSSH PRIVATE KEY-----`) - modern default
- RSA PEM (`-----BEGIN RSA PRIVATE KEY-----`) - legacy format
- ECDSA PEM (`-----BEGIN EC PRIVATE KEY-----`) - elliptic curve
- DSA PEM (`-----BEGIN DSA PRIVATE KEY-----`) - deprecated but still found
- PKCS#8 (`-----BEGIN PRIVATE KEY-----`, or `-----BEGIN ENCRYPTED PRIVATE KEY-----` with a passphrase) - generic wrapper

### Passphrase Protection

Private keys can optionally be encrypted with a passphrase. Without the passphrase, the key file is useless to an attacker. But an unencrypted key is immediately usable.

The older formats say in clear text that they are encrypted: PEM with a `Proc-Type: 4,ENCRYPTED` line, PKCS#8 with its header. The OpenSSH format does not. Its header line is the same for both, and the cipher name sits inside the base64 body:

```
openssh-key-v1\0   magic, 15 bytes
\0\0\0\4  none     length and name of the cipher: none, or aes256-ctr by default
```

Searching such a file for the text `aes256-ctr` finds nothing. Because base64 encodes 3 bytes as 4 characters and the parts line up, the body of every unprotected key starts with the same 32 characters, `b3BlbnNzaC1rZXktdjEAAAAABG5vbmUA`. You can check this with `head -2` on two keys from `ssh-keygen`, one with and one without a passphrase.

The severity breakdown:

| Key State | Permissions | Severity | Why |
|-----------|------------|----------|-----|
| Unencrypted | World-readable | CRITICAL | Anyone can steal and immediately use the key |
| Encrypted | World-readable | CRITICAL | Passphrase can be brute-forced offline |
| Unencrypted | Owner-only | HIGH | Correct permissions but no defense-in-depth |
| Encrypted | Owner-only | INFO | Both protections in place |

### SSH Config Weaknesses

The SSH config file (`~/.ssh/config`) can also reveal security issues:
- `PasswordAuthentication yes` - allows password-based auth, weaker than key-based
- `StrictHostKeyChecking no` - disables host key verification, enabling machine-in-the-middle attacks. ssh also accepts `off`, quotes, and an equals sign (`StrictHostKeyChecking=no`)
- Host entries reveal which servers the user connects to, giving attackers a target list

### Real World: Worms That Read ~/.ssh

Two pieces of malware show how far one readable key goes. The [Panchan botnet](https://www.akamai.com/blog/security-research/new-p2p-botnet-panchan), discovered in March 2022, needs two files that most SSH users have: it takes the key from `~/.ssh/id_rsa` and tries it on every address in `~/.ssh/known_hosts`. [SSH-Snake](https://sysdig.com/blog/ssh-snake/), released in January 2024, is more thorough. It collects private keys from all the usual places, reads the shell history for `ssh`, `scp` and `rsync` commands to learn where they are used, and repeats all of it on every host it gets into. When Sysdig described it that February, it knew of about 100 victims.

This tool looks at the same places: the keys in `~/.ssh`, `known_hosts`, the SSH config and the shell history. A key with a passphrase does not help such a worm, because nobody is there to type it.

## Cloud Provider Credentials

### AWS

AWS credentials live in `~/.aws/credentials` in INI format with profiles. Each profile can contain:
- `aws_access_key_id` - starts with `AKIA` for static keys or `ASIA` for temporary session keys
- `aws_secret_access_key` - the secret component
- `aws_session_token` - present for temporary credentials

Static keys (`AKIA`) are long-lived and the highest risk. They work until explicitly rotated or deleted. Session keys (`ASIA`) are temporary but still dangerous during their validity window. The companion file `~/.aws/config` contains profiles, region settings, and optionally SSO or MFA configurations. It can hold the same keys, and the AWS CLI uses them from there too, so both files are graded by the same rule. The CLI also caches temporary credentials in `~/.aws/cli/cache/` and SSO tokens in `~/.aws/sso/cache/`.

A world-readable AWS file with keys is a CRITICAL finding. Any static key found there can be used to make API calls to AWS services with whatever permissions the associated IAM user or role has.

### GCP

Google Cloud credentials are stored in `~/.config/gcloud/`. The most sensitive file is `application_default_credentials.json`, which can contain either user credentials (from `gcloud auth application-default login`) or a service account key (a JSON file with a private key). Service account keys are HIGH severity because they don't expire and often have broad permissions. User credentials are MEDIUM. They hold a refresh token, which gets new access tokens without a login, but the user can revoke it and it can expire. A third type, `external_account`, is used for workload identity federation. It mentions a service account but only describes where to get a token, so it is INFO. The type is always named in the `type` field of the file.

### Azure

Azure CLI stores its token cache at `~/.azure/msal_token_cache.json`. Versions before 2.30 used `~/.azure/accessTokens.json`, which may still be there after an update. Both contain OAuth tokens that can be used to make Azure API calls. On a multi-user system, a readable token cache means other users can impersonate the authenticated Azure user. When someone logs in as a service principal, the CLI keeps its `client_secret` in clear text in `~/.azure/service_principal_entries.json`. That secret does not expire with a session, so it is HIGH.

### Kubernetes

The Kubernetes config at `~/.kube/config` contains cluster contexts, user definitions, and authentication data. This can include:
- Bearer tokens (direct API access)
- Client certificates with their private key (`client-key-data`, or `client-key` with a path)
- Basic auth passwords
- Auth provider configurations, and `exec` plugins that fetch a token when needed

A Kubernetes config with a token, a client key or a password is HIGH severity because it often provides cluster-admin or broad namespace access. A certificate with its key is as good as a token: whoever has the file can log in with it. A config that only runs a plugin holds no secret and is MEDIUM. Attackers know what these are worth: the [Hildegard malware](https://unit42.paloaltonetworks.com/hildegard-malware-teamtnt/) of the TeamTNT group, detected in January 2021, broke into Kubernetes clusters and searched the hosts for cloud keys, SSH keys, Docker credentials and Kubernetes service tokens.

## Shell History as an Attack Surface

### What's in Shell History

Shell history files (`~/.bash_history`, `~/.zsh_history`, `~/.local/share/fish/fish_history`) record every command typed in a terminal session. Developers routinely type secrets directly into their shells:

**Secret assignments:**
```
export API_KEY=sk-proj-abc123...
export DATABASE_URL=postgresql://admin:password@prod.db:5432/app
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
PGPASSWORD=hunter2 psql -h prod.db
```

**Credential-bearing commands:**
```
curl -H "Authorization: Bearer ghp_xxxx" https://api.github.com/repos
curl -u admin:s3cret https://internal-api.corp.net/deploy
curl -u sk_live_xxxx: https://api.stripe.com/v1/charges
mysql -u root -pMyPassword production_db
sshpass -p 'server_pass' ssh deploy@prod.server.com
```

The Stripe line looks like a user name without a password. Several APIs take the key as the user name, so the key is what leaks here.

**Not a leak, because the secret is not on the line:**
```
export GITHUB_TOKEN=$(gh auth token)
curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/repos
export GOOGLE_APPLICATION_CREDENTIALS=~/keys/deploy.json
mysql -u root -p production_db
grep "API_KEY=" .env
```

The first two store only the way to get the secret, and the third the path of the file that holds it. `mysql -p` without an attached value asks for the password, and `grep` only names the variable. Typing commands like this keeps secrets out of history.

These entries persist in history files indefinitely unless explicitly cleared. On a compromised workstation, shell history is one of the first places an attacker checks.

### Environment Files

Beyond shell history, `.env` files scattered across project directories contain application secrets. These files follow the `KEY=value` pattern and are used by frameworks and tools to load configuration. A recursive scan of the home directory commonly finds `.env`, `.env.local`, `.env.production`, and `.env.staging` files containing database passwords, API keys, and service tokens.

### Real World: The Dropbox Breach

In November 2022, Dropbox [disclosed](https://dropbox.tech/security/a-recent-phishing-campaign-targeting-dropbox) that an attacker had copied 130 of its code repositories from GitHub. Employees had been lured to a fake CircleCI login page, where they entered their GitHub password and a one-time code. The repositories contained credentials, mostly API keys used by developers, and all of them had to be replaced. Whoever can read the files has the secrets in them, no matter how they got in. A `.env` file in a home directory is the same problem on a smaller scale.

## Keyrings and Password Managers

### Desktop Keyrings

Linux desktop environments provide system-level credential storage:

**GNOME Keyring** (`~/.local/share/keyrings/`) stores passwords, SSH key passphrases, and application secrets in `.keyring` files. The default keyring is unlocked when the user logs in and stays unlocked for the session. If the keyring files are readable by other users, the encrypted contents can be exfiltrated for offline attack.

**KDE Wallet** (`~/.local/share/kwalletd/`) serves the same purpose for KDE desktops. Each wallet is a `.kwl` file. The `.salt` file next to it goes into the key derivation and holds no secrets.

### Password Manager Databases

**KeePass** databases (`.kdbx` files) can exist anywhere in the home directory. They're encrypted with a master password (and optionally a key file), but finding a KeePass database tells an attacker that a password vault exists and is worth targeting. The database file plus a keylogger for the master password gives access to every stored credential.

**pass** (password-store) at `~/.password-store/` uses GPG-encrypted files organized as directories. Each `.gpg` file is one credential. The number of entries reveals the scope of stored credentials.

**Bitwarden** stores local vault data at `~/.config/Bitwarden/` and `~/.config/Bitwarden CLI/`. Like KeePass, the vault is encrypted, but its presence and accessibility are worth documenting. The directory is INFO as long as it is private. If other users can read the vault file in it, `data.json`, they can take it away and guess the master password offline, so that is CRITICAL.

## Git Credential Storage

### Plaintext Git Credentials

The file `~/.git-credentials` stores credentials in plaintext URL format: `https://user:token@github.com`. This file is created when using the `store` credential helper (`git config credential.helper store`). Git reads `~/.config/git/credentials` as well, and writes to it when it is the only one of the two that exists. Each line is a full URL with embedded authentication. This is HIGH severity by default and CRITICAL if world-readable.

### Credential Helpers

Git config files (`~/.gitconfig`, `~/.config/git/config`) specify credential helpers. There can be several: `gh auth setup-git` adds a helper for github.com and leaves an existing `store` helper in place for every other host. The `store` helper saves to `.git-credentials` in plaintext. Other helpers like `cache` (temporary in-memory), `osxkeychain`, or `gnome-keyring` are more secure but their configuration still reveals how the user manages Git authentication.

### Token Patterns

GitHub tokens follow known prefixes: `ghp_` (classic PAT), `github_pat_` (fine-grained PAT), `gho_` (OAuth), `ghu_` (user-to-server), `ghs_` (server-to-server), `ghr_` (refresh). GitLab tokens start with `glpat-`. Finding these patterns in Git config files means tokens have been hardcoded, likely inadvertently.

### Real World: The Mercedes-Benz Leak

In January 2024, security researchers [found a GitHub token](https://techcrunch.com/2024/01/26/mercedez-benz-token-exposed-source-code-github/) in a public repository of a Mercedes-Benz employee. It had been online since September and gave unrestricted access to the company's internal GitHub Enterprise Server, with source code, cloud access keys, blueprints, and internal design documents. This is the exact class of exposure Git credential scanning detects.

## Application Tokens and Database Credentials

### Database Credential Files

Several database clients support credential files in the home directory:

- `~/.pgpass` - PostgreSQL password file. Format: `hostname:port:database:username:password`, one entry per line. PostgreSQL clients ignore the file unless it is closed to the group and others, but they leave it where it is
- `~/.my.cnf` - MySQL client configuration. Can contain `[client]` sections with `password=` entries
- `~/.mongorc.js` - Startup file of the legacy `mongo` shell, may contain authentication commands. Its successor `mongosh` reads `~/.mongoshrc.js` instead

`redis-cli` has no such file. Its password shows up in shell history instead, as `redis-cli -a` or `REDISCLI_AUTH=`.

These files, and the ones below, often exist without a credential in them. `docker logout` leaves `{"auths": {}}` behind, Helm writes `password: ""` for a public repository, and an `.npmrc` can refer to `${NPM_TOKEN}`. The tool reads the value before it calls such a file a finding: with a credential it is HIGH, without one it is INFO or not reported.

### Development Tokens

- `~/.npmrc` - npm registry authentication. Contains `_authToken=` for package publishing
- `~/.pypirc` - PyPI credentials for publishing Python packages
- `~/.config/gh/hosts.yml` - GitHub CLI OAuth tokens

### Infrastructure Tokens

- `~/.terraform.d/credentials.tfrc.json` - Terraform Cloud API tokens
- `~/.vault-token` - HashiCorp Vault authentication token
- `~/.config/helm/repositories.yaml` - Helm chart repository credentials
- `~/.config/rclone/rclone.conf` - Rclone cloud storage credentials (may contain OAuth tokens or API keys)
- `~/.docker/config.json` - Docker registry authentication tokens

Rclone can encrypt its configuration with a password. Such a file is graded like an SSH key with a passphrase: INFO as long as it is private, and CRITICAL when everyone can read it, because the password can be guessed offline.

### Application Data

Desktop applications store session data locally:
- Slack (`~/.config/Slack/`) - Workspace session tokens
- Discord (`~/.config/discord/`) - Authentication tokens
- VS Code (`~/.config/Code/`) - Extension credentials, potentially including SSH keys and API tokens in settings

The tool reports each of these directories as INFO as long as it is private. The files that matter are `Cookies` and the databases in `Local Storage/leveldb/` for Slack and Discord, and `User/globalStorage/state.vscdb` for VS Code. Each of them is a finding of its own when other users can read it.

## Common Pitfalls

**Assuming encryption means safety.** An encrypted SSH key that other users can read is still a CRITICAL finding. The encrypted key can be exfiltrated and the passphrase brute-forced offline with tools like John the Ripper. Encryption is defense-in-depth, not a substitute for proper permissions.

**Ignoring "just config" files.** AWS config (`~/.aws/config`) usually has no secrets, but nothing stops it from holding access keys. Even without them it reveals account structure, regions, and whether MFA is required. Kubernetes config without tokens still shows cluster endpoints and namespaces. This reconnaissance data helps attackers plan further exploitation.

**Forgetting about temporary files.** Shell history accumulates over time. A secret exported six months ago is still in `.bash_history` unless manually cleaned. Environment files in project directories may have been created during development and never removed after deployment.

**Trusting single-user systems.** "I'm the only user on this machine" doesn't mean credentials are safe. Malware, container escapes, browser exploits, and compromised applications all run as processes with some level of file system access. World-readable credentials are accessible to all of them.

## How These Concepts Relate

```
                            ┌──────────────────────┐
                            │   Initial Access      │
                            │  (phishing, exploit,  │
                            │   stolen creds, etc)  │
                            └──────────┬───────────┘
                                       │
                                       ▼
                            ┌──────────────────────┐
                            │  Post-Access          │
                            │  Enumeration          │
                            │  (this tool)          │
                            └──────────┬───────────┘
                                       │
              ┌──────────────┬─────────┼─────────┬────────────────┐
              ▼              ▼         ▼         ▼                ▼
      ┌──────────────┐ ┌─────────┐ ┌───────┐ ┌─────────┐ ┌───────────┐
      │ SSH Keys     │ │ Cloud   │ │ Git   │ │ Browser │ │ App       │
      │ T1552.004    │ │ T1552.001│ │Tokens │ │ T1555.003│ │ Tokens    │
      └──────┬───────┘ └────┬────┘ └───┬───┘ └────┬────┘ └─────┬─────┘
             │              │          │           │            │
             ▼              ▼          ▼           ▼            ▼
      ┌──────────────┐ ┌─────────┐ ┌───────┐ ┌─────────┐ ┌───────────┐
      │ Lateral      │ │ Cloud   │ │ Source │ │ Session │ │ Database  │
      │ Movement     │ │ Pivot   │ │ Code  │ │ Hijack  │ │ Access    │
      │              │ │         │ │ Access │ │         │ │           │
      └──────────────┘ └─────────┘ └───────┘ └─────────┘ └───────────┘
```

Each credential type enables a different escalation path. SSH keys enable lateral movement to other servers. Cloud credentials pivot into cloud infrastructure. Git tokens expose source code repositories. Browser cookies enable session hijacking. Application tokens give direct access to databases and services.

The common thread is file permissions. Every finding in this tool comes down to: is the credential file accessible to more entities than it should be, and is the credential itself protected (encrypted, passphrase-protected) or in plaintext?

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why is an unencrypted SSH key with 0600 permissions rated HIGH rather than CRITICAL? What would push it to CRITICAL?
2. An attacker finds `~/.aws/credentials` with two profiles: one using `AKIA` keys and one using `ASIA` keys. Which is more concerning and why?
3. Why does this tool scan for `.env` files recursively but limits depth to 5 directories? What would happen without a depth limit?
4. A Firefox logins.json file is encrypted. Why is it still a finding?
5. How does shell history scanning differ from environment file scanning in terms of what's detected and why the severity differs?

## Further Reading

**Essential:**
- [MITRE ATT&CK: Unsecured Credentials](https://attack.mitre.org/techniques/T1552/) - The framework mapping for everything this tool detects
- [MITRE ATT&CK: Credentials from Password Stores](https://attack.mitre.org/techniques/T1555/) - Browser and keyring credential theft
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) - Hardening guides for each Linux distribution, including file permissions

**Deep Dives:**
- [Uber Security Update (2022)](https://www.uber.com/newsroom/security-update/) - How a contractor's password became access to internal tools
- [CircleCI Security Incident (2023)](https://circleci.com/blog/jan-4-2023-incident-report/) - Session cookie theft leading to customer secrets
- [LastPass Breach (2022)](https://www.techtarget.com/cybersecurity/news/365532032/LastPass-breach-tied-to-hack-of-engineers-home-computer) - Keylogger on a home computer leading to cloud backups
- [SSH-Snake (2024)](https://sysdig.com/blog/ssh-snake/) - A worm that lives on private keys and shell history

**Historical Context:**
- [Codecov Supply Chain Attack (2021)](https://about.codecov.io/security-update/) - Environment variable exfiltration from CI pipelines
- [Hildegard and TeamTNT (2021)](https://unit42.paloaltonetworks.com/hildegard-malware-teamtnt/) - Credential search inside Kubernetes clusters
