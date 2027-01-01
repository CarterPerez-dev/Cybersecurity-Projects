<!--
©AngelaMos | 2026
CONFIGURATION.md
-->

# Configuration Guide

Step-by-step setup for running `cre` against real systems. Read top-to-bottom on first install; come back as a reference later.

> **TL;DR:** `cre` is configured entirely via **environment variables** (no config file required). Every integration is opt-in — set the env vars for the integrations you want, leave the rest unset, and the daemon adapts. Run `cre run` and watch the boot output to see which integrations actually wired up.

---

## Table of contents

1. [Required env vars](#1-required-env-vars)
2. [Database setup (Postgres)](#2-database-setup-postgres)
3. [Generate the cryptographic keys](#3-generate-the-cryptographic-keys)
4. [Define your policies](#4-define-your-policies)
5. [Seed your inventory](#5-seed-your-inventory)
6. [Wire AWS Secrets Manager](#6-wire-aws-secrets-manager)
7. [Wire HashiCorp Vault](#7-wire-hashicorp-vault)
8. [Try the GitHub rotator (emulator only)](#8-try-the-github-rotator-emulator-only)
9. [Wire Telegram (notifications + commands)](#9-wire-telegram-notifications--commands)
10. [Run as a systemd service](#10-run-as-a-systemd-service)
11. [Verify and audit](#11-verify-and-audit)
12. [Rotate the keys of cre itself](#12-rotate-the-keys-of-cre-itself)
13. [Security checklist before production](#13-security-checklist-before-production)

---

## 1. Required env vars

Bare minimum to boot. The database can also be `postgres://...`, and each key is 64 hex chars (32 bytes):

```bash
export DATABASE_URL="sqlite:/var/lib/cre/cre.db"
export CRE_KEK_HEX="$(openssl rand -hex 32)"
export CRE_HMAC_KEY_HEX="$(openssl rand -hex 32)"
```

Optional but worth setting: the interval of the scheduler, 60 seconds by default, and the SQLite file to use when `DATABASE_URL` is not set:

```bash
export CRE_TICK_SECONDS=60
export CRE_DB_PATH=/var/lib/cre/cre.db
```

Every command looks for the database in the same order: `--db`, `DATABASE_URL`, `CRE_DB_PATH`, then `./cre.db`. `--db` takes `sqlite:PATH`, a plain SQLite path, or `postgres://...`. Only `run`, `watch` and `migrate` set up a database. The other commands exit with code 78 when the SQLite file is missing or the database holds no `cre` tables, so a mistyped name cannot pass for an empty database.

`check`, `export` and `audit verify` only read. They change nothing in the database and leave no file beside it, even if they are interrupted. A SQLite backup may lie in a folder that they cannot write to, and `--db` may name a symbolic link. If somebody changes the file while they read it, they read it again, and give up with an error after five attempts. If the database comes from an older version of `cre` whose schema they cannot read any more, they exit with code 78 and leave the upgrade to `cre migrate`. `rotate` and `secret show` write to the database anyway, so they bring the schema up to date themselves.

Four more have defaults that rarely need a change:

| Variable | Default | Purpose |
|---|---|---|
| `CRE_SEAL_INTERVAL_SECONDS` | 300 | How often the daemon signs the new audit entries, if it has a signing key |
| `CRE_AUDIT_FAILURE_MODE` | `panic` | What the daemon and `cre rotate` do when they cannot write the audit log. `panic` ends them with exit code 2. With `warn` they go on without a record and raise one critical alert per outage, and their exit code is 2 when they end later |
| `CRE_HTTP_CONNECT_TIMEOUT_S` | 5 | Seconds that AWS, Vault, GitHub and Telegram have to accept a connection |
| `CRE_HTTP_READ_TIMEOUT_S` | 30 | Seconds that they have to answer. However high it is, and however slowly an answer comes in, a rotation ends its requests after 15 minutes at most (see [When a rotation fails](#when-a-rotation-fails)) |

A variable that is set but empty counts as not set. A value that `cre` cannot use, such as `CRE_TICK_SECONDS=5m`, is never replaced by the default: every command that needs the variable exits with code 78 and names it.

Everything else (AWS, Vault, GitHub, Telegram) is **opt-in** — set those vars only if you want those integrations.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The command did what it was told. For `check`, `audit verify` and `verify-bundle`, nothing was wrong |
| 1 | `check`: at least one violation. `rotate`: the rotation failed, and the old secret is still in use. Everything else: an error, such as a database that does not answer |
| 2 | `audit verify` and `verify-bundle`: a check failed. `rotate`: the last step failed, and the new secret may be in use already, or not every step could be recorded. `run` and `watch`: the audit log did not get everything, which also counts if the gap is days old by then |
| 64 | A mistake in the command line |
| 78 | A mistake in the configuration. `check` also uses it for everything that keeps it from checking, so that code 1 always means a violation |
| 130, 143 | Ctrl+C or TERM ended the command at once. `rotate`, `run` and `watch` only do that for the second one, and it may have cut off a rotation |

Errors go to stderr. So `cre check --output=json > violations.json` leaves the file empty when nothing could be checked.

---

## 2. Database setup (Postgres)

For production, use Postgres. SQLite is for the Tier 1 demo and small single-host deployments.

Use two roles. `cre_owner` owns the tables and changes the schema. `cre` is what the daemon connects as, and it owns nothing.

### Create the roles and the database

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE cre_owner LOGIN PASSWORD 'change-me-owner';
CREATE ROLE cre LOGIN PASSWORD 'change-me-daemon';
CREATE DATABASE cre_prod OWNER cre_owner;
SQL
```

### Create the schema

Run this from the project directory, as the owner:

```bash
export DATABASE_URL="postgres://cre_owner:change-me-owner@db.internal:5432/cre_prod"
cre migrate
PGPASSWORD=change-me-owner psql -h db.internal -U cre_owner -d cre_prod -f config/postgres-grants.sql
```

`cre migrate` creates the tables, the indexes and the trigger that refuses `UPDATE`, `DELETE` and `TRUNCATE` on `audit_events`. It grants nothing; [`config/postgres-grants.sql`](config/postgres-grants.sql) does that for the role named `cre`.

### Set DATABASE_URL for the daemon

```bash
export DATABASE_URL="postgres://cre:change-me-daemon@db.internal:5432/cre_prod"
```

Some characters have a meaning of their own in a URL. If one of them is in the password or in the name of the role, write `%40` for `@`, `%2F` for `/`, `%3F` for `?`, `%23` for `#`, `%3A` for `:`, `%2B` for `+` and `%25` for `%`. Otherwise `cre` exits with code 78. Only a plain `%` can go unnoticed, and then the server refuses the password.

### Upgrades

Stop the daemon, repeat "Create the schema" with the new version, and start it again. If you forget the migration or the grants, the daemon exits with code 78 and names the step that is missing.

If the daemon's role `cre` owns the tables, hand them over before that, as a superuser connected to `cre_prod`:

```sql
REASSIGN OWNED BY cre TO cre_owner;
```

`cre run` brings the schema up to date by itself when its role owns the tables. That is convenient for SQLite and for a throwaway database, and it is what the next paragraph warns about.

### Why the daemon must not own the tables

On the audit tables the daemon role can add rows and read them, and nothing else. It cannot disable the trigger, and it cannot grant itself `UPDATE`, because both need ownership. A role that owns `audit_events` can do both in two statements, even after you revoke its privileges. Someone who gets hold of the daemon's connection string can still add entries, but they cannot sign them without `CRE_HMAC_KEY_HEX`, so `cre audit verify` reports the log as broken.

---

## 3. Generate the cryptographic keys

Three distinct keys, each 32 random bytes (64 hex chars). The first line is for `CRE_KEK_HEX`, the second for `CRE_HMAC_KEY_HEX`, and the third for `CRE_SIGNING_KEY_HEX`, which is optional:

```bash
openssl rand -hex 32
openssl rand -hex 32
openssl rand -hex 32
```

| Variable | What it does | Loss impact |
|---|---|---|
| `CRE_KEK_HEX` | Wraps every per-row DEK that encrypts a credential ciphertext | **All credentials become unreadable**. KEK is the master crypto root. |
| `CRE_HMAC_KEY_HEX` | Seed of the audit-log HMAC ratchet | No entry written under it can be HMAC-verified again, because every check starts from the seed. Keep the seeds you replace (see [section 12](#12-rotate-the-keys-of-cre-itself)). The hash chain and the signed batches still verify. |
| `CRE_SIGNING_KEY_HEX` | Ed25519 key that signs audit batches and evidence bundles. Without it nothing is sealed, and `cre export` refuses to write a bundle. | Existing batches and bundles still verify, because that takes the public key only. Set a new one as [section 12](#12-rotate-the-keys-of-cre-itself) describes. |

Publish the public half of the signing key where your auditors can get it without going through the evidence itself:

```bash
cre audit public-key > audit_pubkey.hex
```

### Where to store these

- **Development:** plain env vars in your shell or `.envrc` (gitignored)
- **Production:** `/etc/cre/cre.env`, which only the `cre` user can read ([section 10](#10-run-as-a-systemd-service)), and a second copy in your password manager or secrets manager, because a backup of the database is of no use without the KEK
- **Never:** in Git, even in private repos. Even in `.env` files committed by accident.

`cre` reads the keys from its environment and from nowhere else. It does not talk to a KMS or an HSM.

---

## 4. Define your policies

Policies are **Crystal source files** in `policies/`. Every `.cr` file in that directory and its subfolders is compiled into the binary, so a change needs a rebuild. The repository ships none, only an example: a fresh build enforces nothing until you add a policy. The path in the `require` line of a policy file is relative to that file, so one in `policies/payments/` needs `require "../../src/cre/policy/dsl"`.

```bash
cp policies/production.cr.example policies/production.cr
$EDITOR policies/production.cr
shards build cre --release
./bin/cre policy list
```

Without Crystal on your machine, run `./scripts/install.sh` instead of `shards build`. It compiles your policies into the `cre` on your PATH, so ask that one: `cre policy list`. To install it for everybody on the machine, run `sudo ./scripts/install.sh --prefix /usr/local/bin` in the clone with your policies. If you have installed `cre` for yourself before, delete `~/.local/bin/cre`, because your terminal finds that one first.

If you used `install.sh` without a clone of your own, the source is in `~/.cache/cre-src/PROJECTS/intermediate/credential-rotation-enforcer`. Add the file to `policies/` there and run the installer again. It updates the source and leaves your policies alone. Keep a copy of them elsewhere, because tools that free disk space may empty `~/.cache`.

### Example: `policies/production.cr`

```crystal
require "../src/cre/policy/dsl"
include CRE::Policy::Dsl

policy "shared-signing-keys" do
  description "Signing keys in Secrets Manager rotate every 30 days"
  match { |c| c.kind.aws_secretsmgr? && c.tag(:env) == "prod" }
  max_age 30.days
  warn_at 25.days
  enforce :rotate_immediately
  notify_via :telegram, :structured_log
end

policy "vault-database-logins" do
  description "Vault database logins rotate weekly"
  match { |c| c.kind.vault_dynamic? }
  max_age 7.days
  enforce :rotate_immediately
  notify_via :structured_log
end

policy "github-tokens" do
  description "GitHub tokens are replaced by hand, so only report the old ones"
  match { |c| c.kind.github_pat? }
  max_age 90.days
  enforce :notify_only
  notify_via :telegram
end

policy "local-env-files" do
  match { |c| c.kind.env_file? }
  max_age 30.days
  enforce :rotate_immediately
end
```

### Validation

Two kinds of mistake stop the build:

1. **Enum autocast** — `enforce :foo_bar` fails if `:foo_bar` isn't an `Action`. The compiler words it as `undefined constant Action`.
2. **Typed Proc matchers** — `c.kund` (typo) fails because `Credential` has no `kund` method

A third kind only shows when the binary starts: a policy without `match`, `max_age` or `enforce`, with a `notify_via` channel that does not exist, or with a `warn_at` that is not shorter than its `max_age`, raises `BuilderError`, and every `cre` command stops with it. Run `./bin/cre policy list` after each build.

`cre run` prints the names of the compiled policies when it starts. `cre check` exits with code 78 when there are none, because it could never report a violation.

### What each line does

| Line | Effect |
|---|---|
| `match` | Which credentials the policy is for. A credential should match one policy only. When it matches two, `cre` enforces neither, raises a critical alert, and `cre check` exits with code 1. This does not wait until the credential is due, so `cre check` in CI finds the mistake early. |
| `max_age` | Older credentials violate the policy. The age counts from `last_rotated_at`, or from `created_at` for a credential that was never rotated. |
| `enforce` | `:rotate_immediately` rotates an overdue credential. `:notify_only` reports it. |
| `warn_at` (optional) | Between this age and `max_age`, `cre` warns that the credential is due soon. |
| `notify_via` (optional) | Who is told: `:telegram`, `:structured_log` or both. This covers warnings, violations and the rotations that the policy starts, also when `cre` was killed in the middle of one. Without this line, both are told. What the daemon has to say about a rotation that a person has started goes to both. |

The audit log records everything, whatever `notify_via` says. A warning, a violation or a conflict is reported when it begins, and again every 24 hours while it lasts.

---

## 5. Seed your inventory

`cre` doesn't auto-discover credentials. You tell it what exists by inserting rows into the `credentials` table, on Postgres as `cre_owner`. Each rotator looks for specific tags.

### Tag schema by rotator kind

| `kind` | Required tags | Optional tags |
|---|---|---|
| `AwsSecretsmgr` | `secret_arn`; `json_key` when the secret is a JSON document | `value_length` (default 32), `env`, `team` |
| `VaultDynamic` | `role_path` (e.g. `database/creds/myrole`); `deliver_to` for the daemon to rotate it | `current_lease_id` |
| `GithubPat` | `name`, `scopes` (JSON array as string); `deliver_to` for the daemon to rotate it | `old_pat_id`, `expires_in_days` (default 90) |
| `EnvFile` | `path`, `key` | `bytes` (default 32) |

`value_length` and `bytes` say how many random bytes a new value is made of. `cre` writes them as URL-safe Base64, so 32 bytes become 43 characters. Below 16 the value could be guessed, so the rotation fails and nothing is changed. The same happens with a tag that is no whole number.

Every tag value is a JSON string, numbers included: `"32"`, not `32`. A row that does not parse is skipped, logged on every tick, and makes `cre check` exit with code 1. The other credentials are not affected.

`cre` keeps `current_lease_id` and `old_pat_id` up to date itself: each rotation stores the id of what it issued, so that the next one can revoke it. It does that before the old login is revoked, so for a moment the tag names both, separated by a comma. An id that could not be revoked stays in the tag in the same way, and the next rotation tries it again. Set one by hand only when the application already uses a login that the first rotation should revoke.

### Seed examples

The statements below work on Postgres and on SQLite. Save the ones you need as `seed.sql`, adapt them, and run `psql "$DATABASE_URL" -f seed.sql` or `sqlite3 /var/lib/cre/cre.db < seed.sql`.

- `id` is a UUID of your own, in lower case. `uuidgen` prints one; on macOS it uses capital letters, so pipe it through `tr A-Z a-z`.
- `created_at` is the day on which the secret was created. The policies count its age from there, so a secret that is already too old is rotated on the first tick.
- On Postgres you can leave out `id`, `created_at` and `updated_at`. The table then fills in a random UUID and the current time.

#### AWS Secrets Manager credential

```sql
INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at)
VALUES (
  '0b6f2c1e-6c1d-4f7e-9a53-3d2a8f5e7b01',
  'cre-managed/webhook-signing-key',
  'AwsSecretsmgr',
  'webhook-signing-key',
  '{"secret_arn":"cre-managed/webhook-signing-key","env":"prod","team":"platform","value_length":"24"}',
  '2026-01-15T00:00:00Z',
  '2026-01-15T00:00:00Z'
);
```

#### Vault dynamic-secrets credential

```sql
INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at)
VALUES (
  '7d1a9e44-2b3c-4a86-8e0f-5c9b1d6a4f02',
  'database/creds/postgres-readonly',
  'VaultDynamic',
  'postgres-readonly',
  '{"role_path":"database/creds/postgres-readonly","deliver_to":"/etc/myapp/secrets/db.json"}',
  '2026-01-15T00:00:00Z',
  '2026-01-15T00:00:00Z'
);
```

#### GitHub token (emulator only)

```sql
INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at)
VALUES (
  'c3e85b70-9f42-4d15-b6a8-1e7f0c2d9a03',
  'gh-deploy-bot',
  'GithubPat',
  'deploy-bot',
  '{"name":"deploy-bot","scopes":"[\"repo\",\"read:org\"]","expires_in_days":"90","deliver_to":"/etc/myapp/secrets/github-token"}',
  '2026-01-15T00:00:00Z',
  '2026-01-15T00:00:00Z'
);
```

#### Local `.env` file

```sql
INSERT INTO credentials (id, external_id, kind, name, tags, created_at, updated_at)
VALUES (
  'e92d4f16-1c0b-47a9-a7d3-8b5e6f3c0d04',
  '/etc/myapp/.env::API_KEY',
  'EnvFile',
  'myapp-API_KEY',
  '{"path":"/etc/myapp/.env","key":"API_KEY","bytes":"32"}',
  '2026-01-15T00:00:00Z',
  '2026-01-15T00:00:00Z'
);
```

The file has to belong to `cre`, as the next section explains.

### Files that `cre` replaces

These are the `.env` files and the `deliver_to` files described below. `cre` writes the new version next to the old one, as `<name>.pending.<random>`, and renames it, so nobody ever reads half a file. The new version has the owner, group and mode of the old one. If `cre` cannot keep them, the rotation fails and the old file stays as it is, because otherwise the application could lose access to its own secrets.

Only root can give a file away. So the file has to belong to `cre`, and the application reads it through the group. With the `cre` user from [section 10](#10-run-as-a-systemd-service) and an application that runs as `myapp`:

```bash
sudo chown cre:myapp /etc/myapp /etc/myapp/.env
sudo chmod 2750 /etc/myapp
sudo chmod 0640 /etc/myapp/.env
```

The `2` in `2750` gives new files in the directory the group `myapp`. Without it, `cre` has to be a member of that group. An access control list on the file is not copied.

The path has to name the file itself: `cre` refuses a symbolic link, because whoever can write to the directory could point it at a file of `cre`'s own.

In a `.env` file, every line that sets the key gets the new value and stays where it is, so that a later line such as `DATABASE_URL=postgres://app:${DB_PASS}@db/app` still works. All other lines are left alone. Everything behind the `=` is replaced, a comment included.

A value that takes more than one line is refused, because the rest of it would stay in the file. Shells and dotenv libraries do not always agree on where a value ends, so `cre` also refuses one that leaves a quote or a bracket open, ends with a backslash, or has a backslash in front of a closing quote. If a rotation fails for that reason, write the old value on one line in plain quotes.

### Handing a new secret to its consumer

AWS secrets and `.env` files are read where `cre` writes them. A Vault login is different: Vault issues it to `cre`, and the application has to receive it before the old one is revoked.

**Unattended: the `deliver_to` tag.** It names a file. Once the new login is verified, `cre` replaces that file, and only then revokes the old lease. The file has to exist, and the rules of the previous section apply:

```bash
sudo install -d -o cre -g myapp -m 2750 /etc/myapp/secrets
sudo install -o cre -g myapp -m 0640 /dev/null /etc/myapp/secrets/db.json
```

The file then holds `{"username":"...","password":"..."}`. The application has to read it again when it changes, or when its login is rejected. If the file is missing or `cre` cannot replace it, the rotation fails, the new lease is revoked and the old login stays valid. If Vault does not even revoke the new lease, the reason of the failure ends with `the new secret could not be withdrawn and stays valid`, and the next rotation revokes it. If the old lease cannot be revoked afterwards, the application keeps the new login, `cre` raises a critical alert, and the next rotation revokes that lease too.

The daemon does not rotate a Vault credential that has no `deliver_to` tag. It logs the reason on every tick, and the policy violation stays open.

**By hand: `cre secret show`.** The first command issues the new login and revokes the old one, the second prints the new one:

```bash
cre rotate <credential-id>
cre secret show <credential-id>
```

Every rotated secret, of any kind, is stored encrypted under `CRE_KEK_HEX`. `cre secret show` prints the current one, and `--version=<version-id>` an older one. A secret opens only as the version it was stored as, and only under the KEK that it was stored under. If it does not open, the error says which of the two is wrong:

- `the KEK does not open the key of this secret`: `CRE_KEK_HEX` is another key than it was then, or somebody changed the stored row.
- `AEAD authentication failed`: the key is right, and somebody changed the stored row or moved it.

`cre rotate` gets you a new secret in both cases.

While a rotation is running, and after one that was cut off, there may be a second secret that is already in use. `cre secret show` then prints the current one as usual, and a warning on stderr names the version of the other. If that was the first rotation of the credential, there is no current one yet, and the error names the version instead.

Which version counts as the current one is not protected. That is a plain column of the `credentials` table, which you edit yourself, so whoever can write to that table can point it back at an older version, and `cre secret show` prints that one.

Each call of `cre secret show` adds a `secret.read` entry to the audit log, and prints nothing if that entry cannot be written. `cre rotate` records its steps there, so both commands need `CRE_HMAC_KEY_HEX` too. The entries name the operating-system account, as in `cli:cre`. If that shell was opened with `sudo`, they also name who did that, as in `cli:cre (sudo: alice)`. The second name comes from the environment: it tells you whom to ask, but whoever has a shell as `cre` can change it.

### When a rotation fails

The daemon leaves the credential alone for 1 minute, then for 2, 4 and so on, up to 6 hours. It does not try again on every tick, because an attempt has side effects: on AWS each one stores another version of the secret. A successful rotation resets the wait, and so does a restart of the daemon. `cre rotate` and `/rotate` never wait, so use one of them once you have fixed the cause.

`cre` asks Vault for a login only once per attempt. If Vault creates one and its answer gets lost on the way, the rotation fails, and nobody knows that login. It stays valid until its TTL ends, so do not make the `default_ttl` of the role longer than [section 7](#7-wire-hashicorp-vault) asks for. The same happens on every attempt when Vault takes longer than `CRE_HTTP_READ_TIMEOUT_S` to create a login. Raise that value if your database is slow.

A rotation also updates the row of its credential. If you edit or delete that row by hand, commit at once, because on Postgres it is locked until then. A rotation waits for 30 seconds, and then fails with `another session has locked the row`. If it has a new secret by then, that is withdrawn, and the daemon goes on with the next credential. If you lock the row after the application has got the new secret, there is no way back: the rotation ends as `Inconsistent`, and the alert names the version that is in use. On SQLite an open transaction locks the whole database, and `cre` waits for 5 seconds.

Only one rotation of a credential runs at a time. Ctrl+C does not cut it off, and neither does a terminal that goes away, as when your SSH connection breaks: the daemon and `cre rotate` finish it first and then end. Only a second Ctrl+C ends them at once. If the daemon has to go on after you have logged out, run it [under systemd](#10-run-as-a-systemd-service) or with `nohup`.

A rotation has 15 minutes. After 12 of them it sends no more requests, fails with `no time was left for the request`, and uses the rest to withdraw the new secret. One that is still open after 15 minutes counts as cut off, for example because `cre` was killed in the middle of it. The daemon looks for such rotations when it starts and on every tick, whether their credential is due or not. It marks them as `Inconsistent` and raises a critical alert. `cre rotate` does the same for its own credential and prints the alert above its result. `cre check` only looks at policies and says nothing about them. The alert ends in one of two ways:

- `the secret it issued is stored as version ... and may be in use`: the application has either this login or the old one. The next rotation revokes both of them. If no policy rotates the credential soon, start it with `cre rotate <credential-id>`. If the application has no working login until then, `cre secret show <credential-id> --version=<version-id>` prints this one.
- `a secret it issued may still be valid`: take it seriously. The rotation was cut off before it could store the login, so `cre` does not know it, and it stays valid until its TTL ends.

The interrupted rotation may also leave a file named `*.pending.*` next to the `.env` or `deliver_to` file, with the new secret in it. A later rotation of the same file removes it.

If `cre` is killed right after a rotation has ended, the audit log may not know how it ended. The daemon, or the next `cre rotate`, adds that entry once 15 minutes have passed, and dates it with the end of the rotation. If the rotation ended as `Inconsistent`, it also raises the alert again, because the first one may have got lost.

Not every rotation that is still open after 15 minutes is dead. A laptop that was closed goes on where it was. `cre` then finds that another process has closed its rotation. It touches neither the credential nor a file any more, withdraws the new login unless the application has it already, and ends with `another process has closed this rotation`.

---

## 6. Wire AWS Secrets Manager

### What it can rotate

Values that Secrets Manager alone defines: a signing key, a webhook secret, a token that both sides read from there. `cre` stores a random value under `AWSPENDING`, reads it back and moves `AWSCURRENT` to it.

It cannot rotate a password that a database or service also has to accept. AWS's own rotation functions change it there in their `setSecret` step, and `cre` has no such step. If you point it at an RDS secret, the secret changes, the database keeps the old password, and every client that reads the secret is locked out.

If the secret is a JSON document, name the field to replace in the `json_key` tag. The other fields stay as they are. Without the tag the rotation fails before anything is written.

### IAM permissions

Create an IAM user (or assumable role) with this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CreRotation",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:PutSecretValue",
        "secretsmanager:UpdateSecretVersionStage"
      ],
      "Resource": "arn:aws:secretsmanager:*:*:secret:cre-managed/*"
    }
  ]
}
```

> Scope `Resource` tightly. `arn:aws:secretsmanager:*:*:secret:cre-managed/*` means CRE can only touch secrets prefixed `cre-managed/` — anything else in your account is off-limits even if the daemon is compromised.

### Env vars

```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_REGION="us-east-1"
# Optional - for STS assumed roles:
# export AWS_SESSION_TOKEN="..."
# Optional - for LocalStack / Tier 2 testing:
# export AWS_ENDPOINT="http://127.0.0.1:47566"
```

### Verify

After restart, boot output should show `rotators: env_file, aws_secretsmgr`. If it only shows `env_file`, your AWS env vars aren't being read.

### Instance profiles and temporary keys

`cre` takes the keys from its environment only. It does not read an instance profile, IRSA or `~/.aws/credentials`. Keys from `aws sts assume-role` work when `AWS_SESSION_TOKEN` is set as well. They expire, and `cre` reads them only once, so restart it with new ones before that.

---

## 7. Wire HashiCorp Vault

### Vault server requirements

- Database secrets engine enabled at `database/`
- A role configured (e.g., `vault write database/roles/myrole ...`), with a `default_ttl` longer than the `max_age` of the policy that rotates it. `cre` replaces a login, it does not keep its lease alive in between.
- A token with `read` on `database/creds/*` and `update` on `sys/leases/revoke` and `sys/leases/renew`
- For unattended rotation, a `deliver_to` file (see [section 5](#handing-a-new-secret-to-its-consumer))

### Token policy example

`cre-policy.hcl`:

```hcl
path "database/creds/*" {
  capabilities = ["read"]
}
path "sys/leases/revoke" {
  capabilities = ["update"]
}
path "sys/leases/renew" {
  capabilities = ["update"]
}
```

```bash
vault policy write cre-policy cre-policy.hcl
vault token create -policy=cre-policy -ttl=720h
# capture the .auth.client_token from output
```

### Env vars

```bash
export VAULT_ADDR="https://vault.internal:8200"
export VAULT_TOKEN="hvs.CAESI..."
```

### Verify

Boot output should show `rotators: env_file, ..., vault_dynamic`.

---

## 8. Try the GitHub rotator (emulator only)

GitHub has no API that creates a personal access token. [`POST /credentials/revoke`](https://docs.github.com/en/rest/credentials/revoke) can revoke one, but nothing can issue its successor. The [REST endpoints for them](https://docs.github.com/en/rest/orgs/personal-access-tokens) belong to organizations, accept calls from GitHub Apps only, and can list tokens or revoke their access, not issue one. The `github_pat` rotator therefore cannot rotate a real token. It is here to show the four-step contract against an HTTP API that issues tokens, and it runs against the emulator in `docker/fake-github`. `just demo-full` uses that emulator already. To use it with a database of your own, start it alone:

```bash
docker compose -f docker/docker-compose.yml up -d fake-github
export GITHUB_TOKEN="any-value"
export GITHUB_API_BASE="http://127.0.0.1:47700"
```

Without `GITHUB_API_BASE` the rotator stays off, even when `GITHUB_TOKEN` is set, and `cre run` prints a note about it.

### What to do about real GitHub tokens

- Add each one to the inventory and let a `:notify_only` policy report it when it gets old, as `github-tokens` in section 4 does. Replace it in GitHub's settings, then set `last_rotated_at` in its row.
- For automation, prefer a GitHub App. Its [installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) expire after one hour, so there is nothing left to rotate except the app's private key.

---

## 9. Wire Telegram (notifications + commands)

### Create the bot

1. Open Telegram, search for `@BotFather`
2. `/newbot`, give it a name + username
3. Save the token (`123456:ABC-DEF...`) — that's `TELEGRAM_TOKEN`

### Find your chat ID

The bot can only message chats you've started a conversation with first.

1. Open your bot in Telegram, send it any message (e.g. `/start`)
2. Visit `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser
3. Find `"chat":{"id":123456789,...}` — that's your chat ID

For group chats: add the bot to the group, send `/status@your_bot` there, then call `getUpdates` — you'll see a negative chat ID like `-1001234567890`. The name has to be in the message, because in a group Telegram shows a bot only what is meant for it.

### Env vars

Both lists of chats are comma-separated, and a chat is always a number. A name such as `@alice` stops the daemon at its start with exit code 78:

```bash
export TELEGRAM_TOKEN="123456:ABC-DEF..."
export TELEGRAM_VIEWER_CHATS="123456789,987654321"
export TELEGRAM_OPERATOR_CHATS="123456789"
```

> Anyone in `OPERATOR_CHATS` can `/rotate` any credential. Anyone in `VIEWER_CHATS` (and operators) can `/status`, `/queue`, `/history`, `/alerts`, `/help`.

### Available commands

| Command | Tier | Purpose |
|---|---|---|
| `/status` | viewer | Quick health snapshot |
| `/queue` | viewer | Rotations that are running |
| `/history <credential-id>` | viewer | Last 10 audit events for one credential |
| `/alerts` | viewer | Last 10 alerts from the audit log |
| `/help` | viewer | Command list |
| `/rotate <credential-id>` | operator | Manually trigger rotation; the audit log records it as `telegram:<chat-id>` |

`/rotate` answers with the reason when the daemon would not rotate the credential, for example because its `deliver_to` tag is missing, or because an earlier rotation of it may still be running.

In a group, write the bot's name behind the command, as in `/status@your_bot`. A command that names another bot gets no answer.

### Verify

Boot output: `telegram: enabled`. Open Telegram, send `/status`, you should get a reply within 2 seconds.

The chats also receive violations, warnings, critical alerts and failed rotations. A policy whose `notify_via` line leaves out `:telegram` sends nothing here.

Notices that come within three seconds share one message, the most urgent first. Telegram limits the length of a message. When many credentials are overdue at once, the last line therefore says how many notices are left out, and `cre check` lists every violation. If Telegram cannot be reached, `cre` tries a message three times, then drops it and logs a warning. When only the answer of Telegram gets lost, the message arrives twice. The audit log has all of it in any case.

---

## 10. Run as a systemd service

### Create the user and install the binary

```bash
sudo useradd --system --user-group --home-dir /var/lib/cre --shell /usr/sbin/nologin cre
sudo install -m 0755 bin/cre /usr/local/bin/cre
sudo install -d -o root -g cre -m 0750 /etc/cre
sudo install -o cre -g cre -m 0600 /dev/null /etc/cre/cre.env
sudo install -o root -g cre -m 0640 audit_pubkey.hex /etc/cre/audit_pubkey.hex   # from section 3
```

### `/etc/systemd/system/cre.service`

```ini
[Unit]
Description=Credential Rotation Enforcer
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=cre
Group=cre
StateDirectory=cre
StateDirectoryMode=0700
WorkingDirectory=/var/lib/cre
ExecStart=/usr/local/bin/cre run
EnvironmentFile=/etc/cre/cre.env
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

# Hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
# Every directory that holds a managed .env file or a deliver_to file
ReadWritePaths=/etc/myapp
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=true

[Install]
WantedBy=multi-user.target
```

`ProtectSystem=strict` makes the whole file system read-only for `cre`. `StateDirectory` creates `/var/lib/cre` and exempts it. `ReadWritePaths` exempts the directories of your applications: replace `/etc/myapp` with yours, and remove the line if `cre` manages no files. systemd does not start the service when a listed directory is missing.

Two things to leave out of this unit:

- **The database URL.** Every local user can read the unit file and the command line of every process. The password belongs in `cre.env`, where `DATABASE_URL` is.
- **`MemoryDenyWriteExecute=true`.** Crystal compiles every regular expression with the JIT of PCRE2, which writes machine code into memory and then executes it. With this directive `cre` exits at startup with `Regex JIT compile error: NOMEMORY`.

### `/etc/cre/cre.env` (mode 0600, owner cre:cre)

```
DATABASE_URL=postgres://cre:change-me-daemon@db.internal:5432/cre_prod

CRE_KEK_HEX=...
CRE_HMAC_KEY_HEX=...
CRE_SIGNING_KEY_HEX=...
CRE_TICK_SECONDS=60

AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
AWS_REGION=us-east-1

VAULT_ADDR=https://vault.internal:8200
VAULT_TOKEN=hvs....

TELEGRAM_TOKEN=123456:...
TELEGRAM_VIEWER_CHATS=123456789
TELEGRAM_OPERATOR_CHATS=123456789
```

### Enable

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cre
sudo systemctl status cre
journalctl -u cre -f      # follow logs
```

### Stop

`systemctl stop cre` lets the rotation that is running finish and writes what is left for the audit log. systemd waits for that, 90 seconds by default, and then kills the daemon. Set `TimeoutStopSec=` in the unit if one of your APIs is slower than that. [When a rotation fails](#when-a-rotation-fails) says what happens to a rotation that was killed.

`cre` does not wait for ever for a database that does not answer, for example because somebody has locked a table. After 30 seconds it gives up on the audit events that it could not write, withdraws the new secret of a rotation that is not finished, and exits with code 2. The log then says `gave up on audit events that could not be written within 30s`.

`cre` also ends by itself, with exit code 2, when it cannot write to the audit log, because it does not rotate without a record. systemd starts it again after `RestartSec=`.

---

## 11. Verify and audit

These commands need the daemon's variables. Open a shell as the user that may read them:

```bash
sudo -u cre bash
set -a; . /etc/cre/cre.env; set +a
```

They find the database through `DATABASE_URL`. Do not put a URL with a password into `--db`: it would show up in `ps`.

### Live monitoring

```bash
cre watch
```

`just tui-demo` shows a synthetic preview of the screen for 8 seconds, without a daemon. `cre watch` is the daemon itself, with a screen in front. Run it instead of `cre run`, not beside it, or both will evaluate policies and rotate. Its log lines would spoil the screen, so they go to `cre-watch.log` in the current directory, or to the file that `--log=PATH` names.

### One-shot CI gate

```bash
cre check --output=json > violations.json
# exit code 0 = no violations, 1 = violations found, 78 = nothing could be checked
```

Code 78 means that the binary has no policies, that there is no `cre` database under that name, or that the database does not answer. A mistake in the command line gives 64. The reason is on stderr, never in `violations.json`. If you pipe the output into another program, the shell reports that program's exit code, so set `pipefail` or write to a file as above.

### Audit chain integrity

```bash
cre audit verify --public-key=/etc/cre/audit_pubkey.hex
#   hash chain: OK
#   HMAC ratchet: OK
#   Merkle batches: OK (sealed up to seq 14890, root b4408ee10a2b84d5...)
# audit chain valid: 14892 entries
```

The exit code is 2 when a layer fails, and also when the log is empty, because an empty log looks the same as one that was wiped. On a new installation that has not logged anything yet, add `--allow-empty`.

The batches have to cover the log from its first entry on, so that nobody can hide a change by deleting the batch over it. The third layer therefore fails when a batch is missing, and also when there is none. A daemon with `CRE_SIGNING_KEY_HEX` seals a batch when it starts, every 5 minutes, and when it stops, if anything has happened since the last one. The record of the last batch is itself an entry and waits for the next one, so the log is usually a little longer than what is sealed.

**Entries cut off the end.** Somebody who can delete the last entries and the batches over them leaves a shorter log that is valid. No check of the log itself can notice. Keep the `sealed up to` line where that person cannot change it, for example in the mail that your cron job sends. The batch that it names must still exist later, with the same root:

```sql
SELECT encode(merkle_root, 'hex') FROM audit_batches WHERE end_seq = 14890;   -- Postgres
SELECT lower(hex(merkle_root)) FROM audit_batches WHERE end_seq = 14890;      -- SQLite
```

### Compliance evidence export

```bash
cre export --framework=soc2 --out=/tmp/q1-evidence.zip
unzip -l /tmp/q1-evidence.zip
# audit_batches.json, audit_log.ndjson, control_mapping.json, README.md,
# public_key.pem, manifest.json, manifest.sig
```

`cre export` needs `CRE_SIGNING_KEY_HEX`. Hand the ZIP to your auditor, and `audit_pubkey.hex` over another channel. They check the bundle offline:

```bash
cre verify-bundle q1-evidence.zip --public-key=audit_pubkey.hex
#   checksums: OK (5 files)
#   manifest signature: OK (key 1 of 1)
#   hash chain: OK (14892 entries)
#   Merkle batches: OK (212)
# bundle valid
```

This checks the signature, every file checksum, the hash chain and the signed batches. Without a key from outside the bundle it fails on purpose: a forger can sign a bundle too, and would put the matching key in it. `--integrity-only` skips that question and says so in its result.

`key 1 of 1` is the key of the list that signed the bundle. Once you have changed the signing key, that line matters: see [Signing key](#signing-key) below.

---

## 12. Rotate the keys of cre itself

The crypto roots are themselves credentials. They have lifetimes too.

### KEK rotation

Annual or on suspected compromise:

1. Generate a new KEK
2. Update `CRE_KEK_HEX` in `/etc/cre/cre.env` and raise `CRE_KEK_VERSION` by one (it is 1 when it is not set)
3. Restart the daemon
4. Keep the old KEK together with its number

New secrets are stored under the new KEK. The ones that are stored already stay under the old one, because `cre` does not encrypt them again. The daemon never reads them. `cre secret show` does, and answers `kek version mismatch (sealed=1, kek=2)`. Give it the old key for that call:

```bash
CRE_KEK_HEX=<old key> CRE_KEK_VERSION=1 cre secret show <credential-id>
```

If the old KEK may have leaked, a new one does not protect what is stored under the old one. Whoever has that key and a copy of the database can read it. So rotate those credentials too, with `cre rotate` after the restart.

### HMAC ratchet

The audit log's HMAC key moves forward by itself every 1024 entries, and a restarted daemon carries on where the stored entries end. Replace the seed only when it may have leaked:

1. Add the current value of `CRE_HMAC_KEY_HEX` to the end of `CRE_HMAC_KEY_HEX_PREVIOUS` in `/etc/cre/cre.env` (comma-separated, oldest first)
2. Set a new `CRE_HMAC_KEY_HEX`
3. Restart the daemon

New entries start a new ratchet under the new seed, and the daemon logs a warning when that happens. If you see it without having changed the key, the daemon has the wrong key or somebody altered the newest entry. `cre audit verify` needs the replaced seeds to check the entries that were written under them, and it rejects an entry that uses a replaced seed after the new one has come into use. The daemon itself does not read `CRE_HMAC_KEY_HEX_PREVIOUS`.

### Signing key

The batches that the old key has signed stay in the log, so whoever verifies it needs the public keys of both. Hand out the new one first, because a key that has not signed anything yet does no harm in the list:

1. Run `cre audit verify --public-key=audit_pubkey.hex` and keep the `sealed up to` line
2. Generate a new key, and add its public half below the old one with `cre audit public-key >> audit_pubkey.hex` in a shell where `CRE_SIGNING_KEY_HEX` is the new key
3. Replace `/etc/cre/audit_pubkey.hex` with that file, and send it to your auditors, together with the day of the change
4. Set the new `CRE_SIGNING_KEY_HEX` in `/etc/cre/cre.env` and restart the daemon

`cre audit verify` and `cre verify-bundle` read one public key per line, oldest first. In `CRE_AUDIT_PUBLIC_KEY_HEX` the same list is separated by commas. Each batch names the key it was signed with by a number that starts at 1, and `signature invalid on [4..6], which names signing key 2` means that the second key is missing from the list, unless somebody has forged the batch.

The daemon logs a warning when it seals the first batch under another key. If you see it without having changed the key, the daemon has the wrong key or somebody altered the last batch.

A replaced key cannot sign batches behind the change, and `cre verify-bundle` rejects a bundle that is signed with it once a batch in there needs the new key. But if the replaced key has leaked, whoever has it can still make something that looks as if it were from before the change:

- **A bundle.** This takes no access to the database, because the forger can leave out every batch that needs the new key, or invent the whole log. `cre verify-bundle` accepts such a bundle as `key 1 of 2, which only counts for a bundle from before key 2 was in use`. A bundle that was made after the change but is signed with the replaced key is a forgery, so your auditors need to know the day of the change.
- **A shorter log.** Whoever can write to the database as well could delete the newer batches and sign the rest again. The lines that you keep from `cre audit verify` show that: the batch each of them names has to be there still, with the same root.

---

## 13. Security checklist before production

- [ ] `cre policy list` names your policies
- [ ] `CRE_KEK_HEX`, `CRE_HMAC_KEY_HEX` and `CRE_SIGNING_KEY_HEX` are different random 32-byte values
- [ ] `/etc/cre/cre.env` has mode `0600`, owner `cre:cre`, never committed to Git
- [ ] The database password is in `cre.env`, not in the unit file or on a command line
- [ ] The daemon connects as a role that owns no tables, with the rights in `config/postgres-grants.sql`
- [ ] Every Vault credential has a `deliver_to` file that its application can read
- [ ] Every managed `.env` file belongs to `cre`, and its application reads it through the group
- [ ] AWS IAM scope is narrow (`Resource: arn:aws:secretsmanager:*:*:secret:cre-managed/*`)
- [ ] Vault token is scoped (no root tokens); rotated periodically itself
- [ ] Telegram operator chats list is short and audited (each chat ID is a person)
- [ ] systemd hardening directives applied (`NoNewPrivileges`, `ProtectSystem=strict`, etc.)
- [ ] `cre audit verify --public-key=...` runs as a periodic cron job, with the daemon's variables, and pages on any exit code other than 0
- [ ] The output of that job is kept where nobody with access to the database can change it
- [ ] Your auditors have `audit_pubkey.hex` from you directly, not from a bundle
- [ ] Compliance bundle export tested end-to-end with a sample auditor walkthrough
- [ ] Backup strategy for the database includes the `audit_events` table (point-in-time recovery preferred over snapshots — protects the chain). On SQLite, back up with `sqlite3 cre.db "VACUUM INTO 'backup.db'"`: while the daemon runs, the newest entries are in `cre.db-wal`, and a copy of `cre.db` alone misses them. `cre audit verify --db=backup.db` checks such a file without changing it. A backup from a much older version of `cre` may have a schema that it cannot read. It says so, and `cre migrate --db=copy.db` brings a copy of the file up to date

---

## Appendix A: Boot output decoder

When you start `cre run`, expect output like:

```
cre running. PID 4242, tick 60s, db postgres://****:****@db.internal:5432/cre_prod
policies: shared-signing-keys, vault-database-logins, github-tokens, local-env-files
rotators: env_file, aws_secretsmgr, vault_dynamic
envelope: AES-256-GCM (KEK v1)
audit batches: every 300s
telegram: enabled
2026-04-29T15:00:00.000Z   INFO - cre.rotation_worker: registered rotator: env_file
2026-04-29T15:00:00.001Z   INFO - cre.rotation_worker: registered rotator: aws_secretsmgr
2026-04-29T15:00:00.002Z   INFO - cre.rotation_worker: registered rotator: vault_dynamic
2026-04-29T15:00:00.005Z   INFO - cre.engine: engine started
```

`policies: ...` lists the policies compiled into the binary. `policies: none compiled in, so nothing will be enforced` means that `policies/` held no `.cr` file when it was built.

`rotators: ...` lists the rotators that successfully wired. If you set `AWS_ACCESS_KEY_ID` but `aws_secretsmgr` is missing, your env var didn't propagate to the daemon — check `systemctl show cre -p Environment` or the EnvironmentFile path.

`telegram: (disabled)` means either `TELEGRAM_TOKEN` is unset or the chat-ID lists are empty. With token + at least one chat, you'll see `telegram: enabled`.

## Appendix B: One-line setup recipes

| Need | Command |
|---|---|
| Tier 1 demo | `just demo` |
| Live TUI preview | `just tui-demo` |
| Full Docker stack | `just demo-full` then `just demo-full-down` |
| Any command against that stack | `just demo-cre audit verify` |
| Check that all four rotators work in it | `just demo-full-check` |
| Format + lint + test | `just ci` |
| The specs that need Postgres | `just db-up`, `just test-integration`, `just db-down` |
| List all recipes | `just` |
