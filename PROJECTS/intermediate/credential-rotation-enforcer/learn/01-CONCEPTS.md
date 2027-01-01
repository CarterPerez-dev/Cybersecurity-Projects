<!--
©AngelaMos | 2026
01-CONCEPTS.md
-->

# Concepts - Credential Rotation, in Practice and in History

## Why credential rotation is its own discipline

A credential is a fact in shared state: "this token authorizes this principal." The longer that fact stays in shared state, the more places it can leak from. Compromise has a half-life: every commit, every CI log, every laptop, every backup tape extends the radius. Rotation is the discipline of forcing the fact to expire on a schedule **shorter than the time-to-discover** of the leakage paths you can't see.

The post-2020 industry consensus has shifted significantly:

- **NIST SP 800-63B-4** (final July 2025): *prohibits* periodic password rotation for human credentials. It says nothing about service accounts, API keys, or machine identities, because machine-to-machine authentication is outside its scope.
- **NIST SP 800-57 Pt1 Rev5**: cryptoperiod-driven rotation per key type (DEKs, KEKs, signing keys, MACs).
- **PCI DSS v4.0.1** (mandatory March 2025): the 90-day rule (8.3.9) only applies where a password is the sole factor, and dynamic analysis of the account's security posture can replace it. Passwords of application and system accounts have to change as often as the entity's own risk analysis says (8.6.3).
- **CA/Browser Forum SC-081v3**: TLS certificate lifetimes shrink to 47 days by 2029.

So the practical answer in 2026 is not "rotate everything every 90 days" - it's **risk-based rotation** for human credentials, **cryptoperiod-driven rotation** for keys, and **JIT / ephemeral / workload-identity** for the highest-risk service-to-service paths.

## Real breaches that motivated this design

| Year | Incident | Root credential failure |
|---|---|---|
| 2020 | SolarWinds Sunburst | Stolen SAML signing certificates: forged logins to the victims' cloud services worked until the certificates were replaced |
| 2021 | Codecov bash uploader | One leaked GCS upload key, no rotation, 2 months of supply-chain access |
| 2022 | Heroku/Travis OAuth | Stolen OAuth tokens that GitHub users had granted to both services opened the private repositories of dozens of organizations, npm among them |
| 2023 | Storm-0558 (Microsoft) | MSA signing key from 2016 still worked, because Microsoft had stopped the manual rotation in 2021; how it was stolen is not known |
| 2023 | Okta support breach | HAR files containing session tokens - no exfil-detection, no token binding |
| 2024 | Snowflake / UNC5537 | Customer credentials leaked years prior, never rotated, no MFA |
| 2024 | Microsoft Midnight Blizzard | Password spray on a legacy test account without MFA, then a legacy test OAuth app with access to the corporate environment |
| 2025 | tj-actions CVE-2025-30066 | GitHub Actions token theft via supply-chain action |

The pattern repeats: **time** is the attacker's ally. Each row above had at least one credential that lived too long in shared state.

## What this enforcer prevents (and doesn't)

**Prevents:**
- Stale credentials living past their expected lifetime (policy violation -> notify or auto-rotate)
- Forgetting to log a rotation (audit-log automatic via bus subscriber - the orchestrator can't bypass it, whether the daemon, the CLI or a Telegram chat asked for the rotation)
- Audit-log tampering (3-layer integrity: chain + HMAC ratchet + Ed25519 batch signing)
- Unauthorized rotation triggers (Telegram bot ACL, CLI requires explicit credential ID)

**Does NOT prevent:**
- Compromise of the KEK itself (it is in the daemon's environment, because `cre` cannot use a KMS or an HSM)
- Attacker who already exfiltrated a valid credential before rotation (rotate ASAP, but the fact already escaped)
- Insider running `cre rotate <id>` legitimately but with malicious intent (audit log captures it, with the account that ran it; doesn't stop it)
- Somebody changing a secret behind `cre`'s back (it looks at the age of a credential and never compares the value)
- DNS hijack of api.telegram.org by somebody who also has a valid certificate for that name (TLS stops everybody else, and Telegram has no option for mTLS)

## The Four-Step Rotation Contract, Explained

Modeled on the four steps of an AWS Secrets Manager rotation function: `createSecret`, `setSecret`, `testSecret`, `finishSecret`. The rule is: **between step 2 and step 4, both old AND new credentials are valid.** This is the dual-version safety guarantee. Concurrent consumers using either credential succeed; nobody crashes mid-rotation.

```
                     time -->
   step 1 (generate)    step 2 (apply)    step 3 (verify)    step 4 (commit)
        |                   |                   |                   |
   old: usable          old: usable         old: usable          old: REVOKED
   new: pending         new: usable         new: usable          new: current
        |                                                            |
        +-- rollback OK --+                +--+--+                   v
        upstream pending     verify failed?   |    irreversible
        artifact deletable   rollback_apply   |
                             revokes new      |
                                              v
                                              if verify passes,
                                              proceed to commit
```

Step 4 is the only **irreversible** step. By design. If step 4 fails partially (commit succeeded for new but old wasn't actually revoked), the orchestrator marks the rotation `inconsistent` and surfaces an alert - we honestly tell you "this needs a human" rather than silently corrupting state.

### Who has to learn about the new secret

The guarantee only holds if two parties get the new secret in time.

**The system that checks it.** This is what AWS's `setSecret` step does: it changes the password in the database. Whether a rotator needs an equivalent depends on who defines the secret:

| Secret | Who defines it | What rotating it takes |
|---|---|---|
| Vault database login | Vault creates the user in the database | Nothing more, the login works when Vault returns it |
| Webhook signing key in Secrets Manager | The value in Secrets Manager itself | Nothing more, both sides read it from there |
| RDS password stored in Secrets Manager | The database | A `setSecret` step for that database. This project has none, so its AWS rotator must not be used for one: the secret would change and the database would refuse it |

**The application that uses it.** An application reads AWS secrets and `.env` files where the rotator writes them. A Vault login goes to the rotator only. Before step 4 revokes the old login, the orchestrator therefore stores the new one encrypted and writes it to the file named in the credential's `deliver_to` tag. If that fails, it withdraws the new login and the old one stays in use. For the same reason the daemon does not rotate a Vault credential without that tag: revoking a login that nobody has replaced is an outage, not a rotation.

## Audit-log integrity, three layers deep

| Layer | Mechanism | Defends against |
|---|---|---|
| **Hash chain** | Each row's `content_hash = SHA256(prev_hash \|\| record)`, where `prev_hash` is the `content_hash` of the row before and `record` repeats every plain column | A row that was edited, replaced or taken out of the middle, as long as nobody recomputed the hashes behind it |
| **HMAC ratchet** | Each row HMAC'd with key `K_n`; after 1024 rows the next key is `K_m = SHA256(K_n \|\| "ratchet-v<m>")` with `m = n + 1`. `K_1` is the seed in `CRE_HMAC_KEY_HEX` | Someone with write access to the database who did recompute the hashes. The seed is not in the database. It is in the daemon's environment, so this layer does not stop someone who can read that |
| **Ed25519 Merkle batches** | Every 5 minutes by default, if anything happened: build Merkle root over `content_hash` leaves; sign root with Ed25519 | Auditor can verify with **only the public key + the batches**, no DB access required |

These layers are only as good as what they check. Three details matter here:

- **Every column an auditor reads is inside the hashed record.** `occurred_at`, `event_type`, `actor` and `target_id` exist as plain columns so that they can be queried. If the hash covered only the event's details, someone could turn `rotation.failed` into `rotation.completed` in the plain column and every hash would still match. So the record repeats these columns and verification compares them.
- **Verification follows the links.** Checking that each row matches its own hash is not enough: a row overwritten with a copy of its neighbour passes that test. Each `prev_hash` has to equal the hash of the row before, and the first one has to be 32 zero bytes.
- **A missing batch counts as a broken one.** A signature only helps while it is there. Whoever changes a row could delete the batch that contradicts them, so verification expects the batches to cover the log from its first entry on, each one starting where the one before it ends.

Verification is exposed as a CLI command:
```
$ cre audit verify --public-key=/etc/cre/audit_pubkey.hex
  hash chain: OK
  HMAC ratchet: OK
  Merkle batches: OK (sealed up to seq 14890, root b4408ee10a2b84d5...)
audit chain valid: 14892 entries
```

The HMAC ratchet replays from the seed key supplied via `CRE_HMAC_KEY_HEX`, so the verifier needs the *same* seed the writer used. When the seed is replaced, the verifier needs the old ones too, in `CRE_HMAC_KEY_HEX_PREVIOUS`.

Merkle batches and `cre export` bundles are signed under `CRE_SIGNING_KEY_HEX` and verified with the matching public key. The bundle contains that key, but a verifier must not take it from there: whoever forges a bundle signs it with a key of their own and puts the matching public key in. `cre verify-bundle` therefore passes only when the auditor supplies the key, which the operator hands over separately (`cre audit public-key`).

A signing key has a lifetime too. The batches that the replaced key has signed stay as they are, because nobody can sign them anew without giving up the proof that they are old. So the verifier takes a list of public keys, oldest first, and walks along it: each batch has to fit the key of the batch before it or a later one. Were any order allowed, whoever steals an old key could still sign batches today. The signature over a whole bundle has to fit the key of its last batch or a later one, for the same reason. One case remains that no signature can settle: a bundle in which nothing needs the new key looks like one from before the change, whenever it was made. The auditor therefore has to know the day of the change.

### What the ratchet does not give you

Changing a MAC key as you go has a well-known use, called forward security. The logger throws each key away once it has moved on, so somebody who takes over the machine today finds no key that could re-sign yesterday's entries.

That works only if the seed is not on the machine, because every later key can be computed from it. Here the daemon reads the seed from its environment each time it starts, and any process of the same user can read that environment in `/proc/<pid>/environ`. So this ratchet stops someone who has the database, not someone who has the daemon's host. Real forward security would leave the seed with an offline verifier and give the daemon the current key only.

### What no layer can see

A log whose last entries were cut off, together with the batches over them, is a valid log that ends earlier. Only something outside the database can show that it once went further. That is why `cre audit verify` prints the end and the root of the last batch: write them down somewhere else, and check later that this batch still exists.

## Compliance Framework Coverage

The export bundle (`cre export --framework=soc2`) maps audit events to specific framework controls. Per `src/cre/compliance/control_mapping.cr`:

- **SOC 2** - CC6.1 (logical access), CC6.6 (threats from outside the system boundary), CC4.1 (evaluation of controls), CC7.1 (detecting changes), CC7.2 (detecting anomalies)
- **PCI DSS v4.0.1** - 8.3.9 / 8.6.3 (changing passwords), 10.2.1 (audit logging), 10.3.2 / 10.3.4 (protecting the log from changes and detecting them)
- **ISO 27001:2022** - A.5.16 / A.5.17 / A.5.18 (identity & access), A.8.5 (secure auth), A.8.15 (logging)
- **HIPAA Security Rule** - 164.308(a)(5)(ii)(D) (password mgmt), 164.308(a)(6)(ii) (incident response), 164.312(b) (audit controls)
