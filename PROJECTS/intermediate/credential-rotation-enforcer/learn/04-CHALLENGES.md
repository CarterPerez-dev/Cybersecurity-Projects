<!--
©AngelaMos | 2026
04-CHALLENGES.md
-->

# Extension Challenges

Pick one and ship it as a PR.

## Beginner

### 1. Add a fifth rotator: PostgreSQL `ALTER USER`
A new file `src/cre/rotators/postgres_user.cr` that rotates a Postgres role's password directly via `ALTER USER ... PASSWORD ...`. Use the existing 4-step contract; verify by opening a fresh connection with the new password. The application does not find the new password anywhere by itself, so `needs_delivery?` has to return true.

The new file is not enough, because Crystal compiles only what something requires. The section "Rotators" in [02-ARCHITECTURE.md](02-ARCHITECTURE.md) lists the four steps that connect a rotator, and the two specs that fail until you have added a seed statement and the environment variables. Add unit specs in `spec/unit/rotators/postgres_user_spec.cr`.

### 2. Slack notifier subscriber
Mirror `TelegramSubscriber` against Slack's `chat.postMessage`. Add chat ID allowlist, channel-id parameterization, and message formatting. The notifier is a new file in `src/cre/notifiers/`. `Bootstrap.wire_telegram` in `src/cre/cli/bootstrap.cr` shows how to build one from environment variables, and `Daemon` in `src/cre/cli/daemon.cr` has to start it and stop it. Then it works with `cre run` and with `cre watch`.

### 3. Add `notify_via :slack` to the Channel enum
Once you have a Slack notifier, add `Slack` to `Channel` in `src/cre/policy/policy.cr`, and write a policy in `policies/` that uses it. The notifier decides what it sends: let it ask `ev.notifies?(Policy::Channel::Slack)` when it subscribes, as `TelegramSubscriber#start` does. Add specs like the ones in `spec/unit/notifiers/channels_spec.cr`.

## Intermediate

### 4. Web dashboard via SSE
Add `src/cre/web/` with a Lucky/Kemal HTTP server that subscribes to the bus and pushes events as Server-Sent Events to an HTMX dashboard. Reuse `Tui::State` as the data model - it already has the right shape. The point of the event bus is that this is a *new subscriber*, not a rewrite.

### 5. ML-KEM hybrid wrap for KEK
Add `algorithm_id = 0x03` to envelope encryption: hybrid Curve25519 + ML-KEM-768 (Kyber) for the DEK wrap. Protects captured ciphertexts against a future quantum attack. Note: ML-KEM needs OpenSSL 3.5 or newer; you may need to update LibCrypto FFI bindings.

### 6. OpenTimestamps anchoring
Anchor each `audit_batches` Merkle root to the Bitcoin blockchain via OpenTimestamps. Adds a fourth integrity layer: even if the entire DB and signing key are compromised, an offline auditor with a Bitcoin full node can verify when each batch existed. Update `src/cre/audit/batch_sealer.cr` to publish OTS proofs alongside Ed25519 signatures.

## Advanced

### 7. SPIFFE/SPIRE workload identity rotator
Add a rotator that *replaces* static credentials with SPIFFE SVIDs (X.509 + JWT). Demonstrates the alternative to rotating a long-lived secret: a short-lived identity that a workload gets by attestation. SPIFFE and SPIRE have been graduated CNCF projects since 2022. Touch points: new client in `src/cre/spiffe/`, new rotator in `src/cre/rotators/spiffe.cr`, and the other steps for a new rotator as in challenge 1.

### 8. Crash recovery state machine
When the daemon is killed between, say, a successful `apply` and the start of `verify`, the `rotations` row is left in `Verifying` state. Today `RotationOrchestrator#close_abandoned_rotations` takes the simple way out: once the rotation is 15 minutes old, the next tick of a daemon marks the row as `Inconsistent` and raises a critical alert. The credential is not touched until somebody or some policy rotates it again. A secret that the old rotation had stored is revoked then. One that it had issued and not stored yet stays valid, and nothing cleans it up.

Implement the recovery protocol: on boot, scan `rotations` for non-terminal states; for each, decide based on `(rotator_kind, state)` whether to withdraw the new secret with `rollback_apply`, finish the rotation, or mark it as `Inconsistent`. Two problems make this harder than it looks. `rollback_apply` needs the new secret, and the row does not contain it, so something has to be stored, encrypted, as soon as `generate` returns. And a second process may still be working on the row, so you need a better sign of life than its age. Add `src/cre/engine/recovery.cr` with explicit state-machine semantics, wire it into `Engine#start`, and add a SQL fixture spec in `spec/unit/engine/recovery_spec.cr` that builds each kind of "stale" row and asserts the right outcome.

### 9. Multi-tenant support
Wire `tenant_id` end-to-end: a new migration adds the column on `credentials` / `credential_versions` / `rotations` / `audit_events`; the AAD construction in `SecretStore` extends to `cred=<id>|kind=<k>|version=<v>|tenant=<t>`; `Audit::Canonical` writes the new column into the hashed record and compares it, because the hash chain does not cover it otherwise; policy matchers gain `c.tenant == "tenant-x"`; and Postgres row-level security policies enforce isolation at the DB level. The biggest design decision: per-tenant KEKs (each tenant rotates independently, but bootstrap juggles N keys) vs shared KEK with tenant-bound DEKs (simpler config, the AAD does the isolation work).

### 10. JIT credential broker
Replace the rotation contract entirely for some credential types: instead of rotating, *issue* a fresh ephemeral credential on each access (5-15 minute TTL). Requires a new `Broker` abstraction alongside `Rotator`, integration with AWS STS / GCP service account impersonation / Vault dynamic, and consumer-side token refresh logic in the example apps.

## Evaluation rubric (for self-review)

A great extension PR:
- Has unit tests in `spec/unit/<area>/` mirroring the source layout
- Has a focused commit message explaining the *why*, not just the *what*
- Doesn't break existing tests (`crystal spec spec/` should be green)
- Puts new behavior into new files and changes only a few lines in the existing ones; if it has to rewrite the orchestrator or the bus, the abstraction is probably wrong
- Surfaces failure modes honestly (e.g., the JIT broker should clearly document the consumer-side complexity it shifts)
