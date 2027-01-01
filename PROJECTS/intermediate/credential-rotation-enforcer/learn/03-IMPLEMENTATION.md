<!--
©AngelaMos | 2026
03-IMPLEMENTATION.md
-->

# Implementation Walkthrough

This document points you at the most important code paths. Read it with `tree src/` open in another window.

## The Policy DSL (statically- and registration-time validated)

A policy is a Crystal file in `policies/`. `src/cre.cr` requires that whole directory with its subfolders, so a policy is part of the binary and takes effect when you rebuild. `cre policy list` shows what a binary contains, and `cre check` exits with 78 when that is nothing: a check that knows no policy would otherwise report success every time.

`src/cre/policy/dsl.cr` declares the DSL inside `module CRE::Policy::Dsl`. A policy file opts in explicitly:

```crystal
require "../src/cre/policy/dsl"
include CRE::Policy::Dsl

policy "production-aws-secrets" do
  match { |c| c.kind.aws_secretsmgr? && c.tag(:env) == "prod" }
  max_age 30.days
  enforce :rotate_immediately
  notify_via :telegram, :structured_log
end
```

`with builder yield` makes every Builder method callable receiver-less inside the block. Two flavors of typo-detection apply:

- **Compile time** — `enforce :rotate_immediatly` (single Symbol arg → `Action` enum) is rejected by Crystal's autocast. `match { |c| c.kund }` (typo on a Credential getter) breaks compilation pointing at the policy file.
- **Registration time** — `notify_via :telegrm, :slak` uses a splat-Symbol overload that runs `Channel.parse?` on each value and raises `BuilderError("unknown channel 'telegrm' in policy '<name>'")` when `cre` starts. Splat autocast doesn't reach into Symbols, so this layer is the next-best thing.

`Builder#build` also raises `BuilderError` on missing required fields (`matcher`, `max_age`, `enforce_action`), and on a `warn_at` that is not shorter than `max_age`, because such a warning would never be sent. A policy like that compiles, and then every `cre` command stops before it does anything. Either way, a misformed policy never reaches a running daemon.

## From a Policy to a Rotation

`src/cre/policy/finding.cr` compares every credential with every policy and returns `Finding` records. Two kinds of finding are mistakes in the policies themselves, and they count for a credential of any age: `Conflict`, when two policies match, and `MatcherError`, when a `match` block raises an exception. The other credentials are evaluated as usual.

`Evaluator#act_on` in `src/cre/policy/evaluator.cr` publishes `RotationScheduled` for an overdue credential on every tick, together with the `rotation_anchor` it saw. `RotationWorker` in `src/cre/engine/rotation_worker.cr` takes these requests while it rotates something else, and `enqueue` keeps one per credential. When a request gets its turn, `obsolete?` drops it if it has been settled since:

- The credential has another `rotation_anchor` by now. The policy also asks while the rotation it asked for is running, and without this check the worker would rotate the credential a second time right afterwards.
- The last rotation of the credential failed, and its pause (`Backoff`) is not over.

A request from a person carries no anchor, and neither check applies to it.

## The Event Bus (fanout via Crystal channels)

`src/cre/engine/event_bus.cr` exposes `subscribe(buffer:, overflow:)` returning a `Channel(Event)`. A block picks the events that go into it, as in `bus.subscribe(&.is_a?(Events::SchedulerTick))`; without one the subscriber gets everything. The `run` method spawns a single dispatcher fiber that reads from `@inbox` and forwards to each subscriber's channel.

`dispatch` handles a full buffer in the way the subscriber chose:
- `Drop` — `select … else` drops the event and logs a warn.
- `Block` — `select … when timeout(@block_send_timeout)` waits up to `@block_send_timeout` (default 5s) and only then drops, logging the stall. This isolates the bus from a stuck subscriber: head-of-line blocking is bounded.
- `Wait` — a plain `send`, for the audit log only. It accepts the head-of-line blocking that the other two avoid, because an audit log must not lose an event.

A subscriber that wants no more events closes its channel. The dispatcher looks for closed channels before each event and forgets them.

`publish` ends with `Fiber.yield`, which gives every other fiber a turn. All fibers share one thread, and each keeps it until it has to wait. A network call waits, but reading a file or SQLite just blocks the thread. Rotating 300 `.env` files in a row would keep every signal waiting until the last one is done, so `systemctl stop` would seem to have no effect. As it is, a signal is noticed between two events. With SQLite the audit subscriber has also written an event by the time the next one is published, so little is lost if the process gets killed.

## Where the Rotators Come From

`Bootstrap.register_rotators` in `src/cre/cli/bootstrap.cr` hands the worker a rotator for every integration whose environment variables are set and not empty:

```crystal
worker.register(:env_file, Rotators::EnvFileRotator.new)

if (vault_addr = ENV["VAULT_ADDR"]?.presence) && (vault_token = ENV["VAULT_TOKEN"]?.presence)
  client = Vault::Client.new(addr: vault_addr, token: vault_token)
  worker.register(:vault_dynamic, Rotators::VaultDynamicRotator.new(client))
end
```

`RotationWorker#rotator_for_kind` looks it up by the kind of the credential. `symbol_for_kind` translates between the two, and because its `case … in` has to cover every member of `CredentialKind`, the compiler shows you the place when you add a kind. [02-ARCHITECTURE.md](02-ARCHITECTURE.md) lists the steps for a new rotator.

## The 4-step Orchestrator

`src/cre/engine/rotation_orchestrator.cr` runs the contract:

```
generate -> rotator-specific (often produces the new value + cloud version_id)
apply    -> rotator-specific (often no-op for cloud rotators where generate already exposed)
verify   -> read back, byte-equal check
commit   -> promote new -> AWSCURRENT, demote old -> AWSPREVIOUS
```

Each step publishes `RotationStepStarted` and either `RotationStepCompleted` or `RotationStepFailed` to the bus. Every one of these events repeats what the `Events::Origin` of the request says: who asked (`system`, `cli:<account>` or `telegram:<chat id>`), which the audit log records as the actor, and which notifiers may report it. The notifiers are also kept in the row of the rotation (`RotationRecord#channels`), for the process that has to report it after a crash. `Bootstrap.cli_actor` asks the operating system for the account. The user behind `sudo` is only added to it, because `SUDO_USER` is a variable that anybody can set.

Before the first step, `settle_earlier_rotation` looks for an open row of the same credential in `rotations`. One that began less than 15 minutes ago (`Rotator::TIME_LIMIT`) belongs to a rotation that may still be running, and `RotationInFlight` stops this one. An older one counts as cut off, so its row is closed as `Inconsistent`, with a critical alert. Then `claim` inserts the row of this rotation, which fails if another process was faster, and the credential is read once more: that other process may have rotated it a moment ago, and its new login is the one to revoke now.

A limit of 15 minutes only means something if a rotation keeps to it, whatever `CRE_HTTP_READ_TIMEOUT_S` says and however many old leases there are to revoke. So the steps run inside `Http.within(Rotator::WORKING_TIME)`. After 12 minutes no request starts or goes on waiting any more, and the three minutes that are left are for withdrawing the new secret.

A process that was asleep, on a laptop for example, cannot keep to it, and another one may have closed its rotation by the time it wakes up. Two methods find that out, and both raise `RotationTakenOver`:

- `advance` writes the next state after `generate` and after `apply`. `RotationsRepo#update_state` only changes a row that is still open and says whether it did.
- `hold` wraps everything that changes the credential or a file. Its block runs inside `Persistence#while_in_flight`, so nobody can close the rotation before the change is complete.

An operator may edit the credential at the same time. `change` therefore looks at the row first, locks it only if there is something to change, and then applies the change to what is there by now.

Between `verify` and `commit`, while the old secret still works, the orchestrator hands the new one over:

1. `store` seals `new_secret.plaintext` with the optional `Crypto::Envelope` (AES-256-GCM, AAD = `cred=<id>|kind=<k>|version=<version id>`) and inserts a `credential_versions` row with the wrapped DEK + KEK version. That row has the id of the rotation. In the same transaction, `pending_version_id` of the credential gets this id as well, and the tags name the lease of the new secret next to the old one.
2. `Delivery.deliver` writes the new version of the file named in the credential's `deliver_to` tag. `StagedFile.write` puts it next to the live one, with the same owner, group and mode. Then the block gets the rename that puts it in place, and the orchestrator makes that rename inside `hold`. Without the tag nothing happens.

Both run before `commit` because `commit` revokes the old secret. If the new one existed only in memory at that point, any error after it would leave the consumer with no working secret at all. Delivery comes last, right before `commit`. Anything that fails behind it would withdraw a secret that the consumer has already read. The variable `handed_over` keeps track of that: it decides whether a failure may still withdraw the new secret.

`pending_version_id` is what remains when the process dies in between. Nobody can tell from the outside whether the file already holds the new login, so `cre secret show` prints the current version with a warning that names the pending one. The next rotation needs no special case for it. The tags name both leases by then, and it revokes whatever the tags name, so both are gone once a newer login is in use.

Failure handling has two regimes:

- **anything before commit fails** — `rotator.rollback_apply(c, new_secret)` reverses the cloud-side mutation and the stored version is marked as revoked; rotation moves to `Failed`; the old secret stays in use; bus emits `RotationStepFailed` + `RotationFailed`. If the rollback fails as well, for example because Vault is gone by now, the reason says that the new secret stays valid, the version is not marked as revoked, and the next rotation revokes it.
- **commit fails** — partial cross-call commit sequences (e.g., AWS `UpdateSecretVersionStage` 5xx half-way through) cannot be reliably reversed client-side. The rotation transitions to `Inconsistent` (a terminal state distinct from `Failed`), and the orchestrator emits a critical `AlertRaised` so operators know to intervene. It does that before it emits `RotationFailed`: once the audit log has that event, the rotation is settled for good, and a crash right behind it would swallow the alert. The alert names the stored version, which `cre secret show <credential-id> --version=<version id>` prints. For a rotator with `needs_delivery?` the new secret is in use by then, so `record_failure` updates the credential row as after a success, except that `next_tags` also lists what could not be revoked.

The `.env` rotator belongs to the first regime, although its `commit` is what puts the new secret in use. That `commit` is a single rename (`commits_by_rename?`), so when it fails, the old file is still in place, and the rotation can end as `Failed`.

After `commit`, `make_current` updates the credential row: it bumps `last_rotated_at`, sets `current_version_id` to the new version's id, demotes the old one to `previous_version_id`, and merges in the rotator's `next_tags`. For Vault that is the lease it just issued, which the next rotation revokes. It reads the row again first, so a tag that an operator edited during the rotation survives. The same transaction closes the rotation as `Completed`. Only then does the bus get the last two events, so the audit log never calls a rotation complete that the database does not. If the process dies before they are written, `AuditSubscriber#record_missing_ends` adds the last one later. [02-ARCHITECTURE.md](02-ARCHITECTURE.md) explains how it finds out that something is missing.

That update is what stops the policy evaluator from re-scheduling the same rotation on every tick — `Policy#overdue?` keys on `c.rotation_anchor` (which is `last_rotated_at || created_at`), not on `updated_at`.

The orchestrator never directly calls audit. Audit happens automatically because `AuditSubscriber` is on the bus listening for these exact event types — the orchestrator can't forget to log. `Engine` starts that subscriber before anything else, and `cre rotate` runs its one rotation inside an `Engine` too. And because the orchestrator's path is the only path that runs `versions.insert` + `credentials.update`, persistence-side state stays consistent with the audit-log narrative.

## The AWS Rotator (read, replace one field, compare and swap)

`src/cre/rotators/aws_secrets.cr` shares its secrets with people and with other tools, so it has to leave alone what it does not own:

- `generate` reads the current value first. When that value is a JSON object, only the field named in the `json_key` tag changes, and every other field is copied. Without the tag it refuses, because replacing a whole JSON document with a random string would break everyone who reads one of its fields.
- `commit` moves the `AWSCURRENT` label with `RemoveFromVersionId` set to the version that `generate` read. AWS refuses the move when another version holds the label by then, so a value that someone stored during the rotation is not lost.

It has no step that tells another system about the new value. [01-CONCEPTS.md](01-CONCEPTS.md) explains which secrets that rules out.

## The `.env` Rotator (change one value, keep the file)

`src/cre/rotators/env_file.cr` edits a file that belongs to an application, so the same care applies:

- `assign` puts the new value into the line that sets the key and leaves the line where it is. Its place matters: a shell reads from top to bottom, so if `DB_PASS=...` moved to the end of the file, a line above it such as `DATABASE_URL=postgres://app:${DB_PASS}@db/app` would get an empty password.
- Everything behind the `=` is replaced. In `KEY=abc #1` the value is `abc` for a shell and `abc #1` for `docker run --env-file`, so keeping the rest of the line would leave part of the old secret in it for one of the two.
- A value that goes on in the next line is refused, because its second half would stay behind. Programs disagree here as well: in `KEY='abc\'` the value ends for a shell, while Node's dotenv takes `\'` as an escaped quote and may read on. So `ONE_LINE` does not look for values that are open at the end. It matches those that end on their line for every reader, and `assign` refuses the rest.
- `verify` sets the key once more in the staged file and expects that nothing changes.
- `commit` compares the staged file with the live one again before the rename. An operator, or the rotation of another key in the same file, may have changed it since `apply`, and then it stages the file anew.

How the file is written, and why nothing in its directory is trusted, is described in [02-ARCHITECTURE.md](02-ARCHITECTURE.md).

## SigV4 Signer (the AWS-flavored work)

`src/cre/aws/signer.cr` implements RFC-style AWS SigV4:

```
canonical_request = method + canonical_uri + canonical_query +
                    canonical_headers + signed_headers + payload_hash
string_to_sign    = "AWS4-HMAC-SHA256\n" + amz_date + "\n" +
                    credential_scope + "\n" + sha256(canonical_request)
signing_key       = HMAC chain (kSecret -> kDate -> kRegion -> kService -> kSigning)
signature         = HMAC(signing_key, string_to_sign)
```

The `Authorization` header is built from `algorithm + Credential=... + SignedHeaders=... + Signature=...`. Includes `X-Amz-Security-Token` when an STS session token is supplied.

Two test files cover the signer:
- `spec/unit/aws/signer_spec.cr` — idempotence + Authorization-header regex shape, the order of the query parameters and the port in `Host`.
- `spec/unit/aws/signer_aws_vector_spec.cr` — uses the AWS reference suite's `get-vanilla` inputs (access key, secret, region, service, fixed timestamp) and locks in a regression vector for the exact signature our signer produces. We always emit `X-Amz-Content-SHA256`. AWS [requires it for S3 only](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html), and the other services accept a request that has it. So the signed-headers list is `host;x-amz-content-sha256;x-amz-date` — slightly different from AWS's vanilla vector, so we lock in our own bytes rather than match theirs. Any future change to canonicalization, key derivation, or header ordering trips the test.

## Audit Log Integrity (three-layer)

`src/cre/audit/audit_log.cr` writes Layers 1 + 2 on every `append`, inside `AuditRepo#exclusively`, so no other process can write in between:
- `Canonical.build` puts the event id, time, type, actor, target and details into one JSON record, which goes into the `payload` column
- `latest_hash` from the DB (genesis = 32 zero bytes for an empty log)
- `content_hash = HashChain.next_hash(prev_hash, record)`
- `AuditLog#ratchet_after` rebuilds the ratchet from the seed and the position of the newest row; `hmac = HmacRatchet#sign(content_hash)`; ratchet rolls every 1024 rows
- All three columns plus `hmac_key_version` get persisted in one `INSERT` per row

`AuditLog` takes its position from the newest row every time. A daemon that restarts, or a second process that writes, continues where the log ends. When the newest row does not verify under the current seed, the seed was replaced, and the ratchet starts again at version 1.

The key of version 500 is 499 hashes away from the seed, and the version comes out of a row that anybody with `INSERT` rights could have written. A forged version in the billions would keep the daemon hashing for half an hour, with the log locked. So `key_at` first compares the version with the number of entries: version `v` needs `(v - 1) * 1024` of them, and a version that the log cannot have reached is not computed.

Verification is split into three independently-callable methods:
- `verify_hash_chain` — walks every entry, recomputes `SHA256(prev_hash || record)`, compares against `content_hash`. Each `prev_hash` has to be the `content_hash` of the entry before, and `Canonical.covers?` compares every plain column with its copy in the record. A gap in `seq` is no error, because Postgres uses up a sequence value for an insert that is rolled back. A removed row shows as a broken link.
- `verify_hmac_ratchet(seed_key, previous_seeds)` — replays the ratchet from the seed `CRE_HMAC_KEY_HEX`, recomputes each row's HMAC against `content_hash`, and accepts an `hmac_key_version` only if it is the current one, the next one, or a new start at 1. After a new start only this seed or a later one counts, so a seed that was replaced cannot come back. Catches an attacker who fixed up the hash chain but doesn't have the seed.
- `batch_problem(verifiers)` — for every row in `audit_batches`, refetch the corresponding `content_hash` leaves, recompute the Merkle root, then verify the Ed25519 signature over `(start_seq, end_seq, root)`. The rows also have to follow one another without a gap, starting at 1, and a log with entries has to have at least one. The method names the first thing that is wrong. The rules are in `BatchChain`, which `cre verify-bundle` applies to an exported bundle as well.

After a change of the signing key, one public key does not fit all batches. `batch_problem` therefore takes a list in the order in which the keys were used. A batch may need the same key as the one before it or a later one, never an earlier one, so somebody who gets hold of a replaced key cannot add batches behind the change. The `signing_key_version` in the row plays no part in this, because the signature does not cover it. It is there to tell people which key they are missing.

An exported bundle also holds the entries behind the last batch, and nothing vouches for those but the signature over the manifest. `BatchChain.check` therefore returns the keys that are still in play at its end as well, and `VerifyBundle#verify_signature` accepts the manifest under one of them only. With any key from the list, whoever has a replaced one could cut those entries off and sign the bundle again.

`src/cre/audit/batch_sealer.cr` builds Layer 3 entries:
- Read the entries behind the last batch. If all of them are records of earlier seals, stop: sealing them would add another record, and an idle daemon would go on like that for ever
- Build a Merkle tree (`Merkle.root`) over each row's `content_hash`
- Sign `(start_seq, end_seq, root)` with Ed25519 via `Signing::Ed25519Signer`
- Set `signing_key_version`: the number of the last batch if that one verifies under the current key, otherwise the next number
- Insert into `audit_batches`

`src/cre/audit/batch_sealer_scheduler.cr` is the fiber that actually drives the sealer in `cre run` / `cre watch`: it calls `seal_pending` once on start, again every `CRE_SEAL_INTERVAL_SECONDS` (default 300s), and once more on shutdown. Every successful seal publishes a typed `AuditBatchSealed` event, which the audit subscriber writes back into the audit log under `audit.batch.sealed` — closing the loop with the SOC 2 / PCI-DSS / ISO / HIPAA control mapping that already keys on that event type.

Crystal's stdlib OpenSSL doesn't expose Ed25519 high-level wrappers, so `src/cre/audit/signing.cr` reaches into LibCrypto via FFI: `EVP_PKEY_new_raw_private_key`, `EVP_DigestSign`, etc. Public-key verification is symmetrical: `Ed25519Verifier#verify(message, signature)`.

## AEAD Envelope Encryption

`src/cre/crypto/aead.cr` does AES-256-GCM via LibCrypto FFI (stdlib `OpenSSL::Cipher` doesn't expose `auth_data=` / `auth_tag` for GCM). The envelope (`src/cre/crypto/envelope.cr`) generates a 32-byte DEK per row, encrypts plaintext with AES-256-GCM(plaintext, DEK, AAD), then wraps the DEK with KEK using a separate AEAD (with its own AAD `kek-wrap|v<version>`). Both ciphertexts are `nonce(12) || tag(16) || body`.

Decrypting requires the KEK to unwrap the DEK, then the DEK + AAD to decrypt the payload. Three things can go wrong, each at another point, so `Envelope#open` can say which one it was:

1. Another KEK version: the numbers are compared before anything is decrypted (`kek version mismatch`).
2. Another key under the same number: the unwrap fails its tag check, and the error says that the KEK does not open the key of this secret.
3. Another AAD, or a changed secret: the unwrap works and the inner layer fails its tag check (`AEAD authentication failed`).

`src/cre/engine/secret_store.cr` builds the AAD for both directions, so sealing and opening cannot drift apart. `cre secret show` is the command that opens a stored version.

## TUI

`src/cre/tui/state.cr` holds a rolling view of active rotations + recent events. `apply(ev)` takes in one event; pure update logic, easy to test. The bus drops events when the terminal cannot keep up, so nothing in there may count on having seen all of them. The progress of a rotation, for example, follows from the name of its step and not from the number of events so far.

`src/cre/tui/snapshotter.cr` asks the database every 5 seconds for what the events cannot tell: the numbers in the status line, such as the rotations completed in the last 24 hours, and whether the rotations on the screen are still running.

`src/cre/tui/renderer.cr` paints the four panels to any IO. ANSI escapes via `src/cre/tui/ansi.cr` (stdlib only). The renderer's `pad` helper accounts for ANSI escape widths so column alignment is correct under colors. The reason of a failed rotation may quote the answer of a server, so every event goes through `CRE.one_line` first. Otherwise a line break in it would break the frame, and an escape sequence would reach the terminal.

`src/cre/tui/tui.cr` ties it together: subscribes to the bus (Drop overflow), spawns a tick fiber + an event fiber, both calling `maybe_render` which throttles to `refresh_interval`. Both rescue an error and log it. In Crystal an exception that nobody rescues ends only the fiber it happens in, so without this the daemon would go on behind a screen that stands still.

Crystal's `Log` writes to STDOUT by default, which is where the TUI draws. `Watch` in `src/cre/cli/commands/watch.cr` therefore sends the log to a file before anything else can write to it.

## Telegram Bot

`src/cre/notifiers/telegram.cr` is a thin HTTP::Client wrapper for the Telegram Bot API. Errors get the bot token redacted before they hit logs — Telegram requires the token in the URL path, so the redaction is best-effort, but it stops the obvious leak.

`src/cre/notifiers/telegram_bot.cr` does long-poll `getUpdates` and dispatches commands. Auth is by chat-ID allowlist; viewer tier (`/status`, `/queue`, `/history`, `/alerts`) is read-only; operator tier adds `/rotate`. `/history` and `/alerts` read the newest entries of one credential or of one type from the audit log, with `AuditRepo#for_target` and `AuditRepo#of_type`.

`/rotate <id>` publishes `RotationScheduled` to the bus, which the `RotationWorker` consumes (see `src/cre/engine/rotation_worker.cr`) and hands off to `RotationOrchestrator`. An event gets no answer, though, and an operator who mistypes an id in an incident needs one. So the bot looks the credential up and asks `RotationWorker#ensure_rotatable` before it confirms anything. That method makes the checks at which the worker would drop the request later, and raises the reason:

- `RotationRefused`: there is no rotator for this kind, tags are missing, or the new secret would reach nobody (`needs_delivery?` without a `deliver_to` tag).
- `RotationInFlight`: an earlier rotation of the credential may still be running. `cre rotate` prints the same sentence, because both get it from `RotationOrchestrator#abandoned_rotations`.

In a group, Telegram delivers `/status@name_of_the_bot`, and a bot that is an administrator there also gets the commands meant for other bots. `poll_once` therefore asks for the bot's own name (`getMe`) before it takes the first update, and leaves the commands for others alone.

`telegram_subscriber.cr` is the other direction: it sends violations, alerts and failed rotations to the chats, unless the policy's `notify_via` line leaves out `:telegram`. One evaluation can find hundreds of violations, while a bot may send only 20 messages a minute to a group and no message may be longer than 4096 characters. So notices that come within three seconds share a message. `compose` puts the most urgent ones first, and its last line counts those that do not fit and names `cre check`, which lists every violation. A subscriber that dropped them without a word would leave the operator with the wrong picture until the reminder on the next day.

## Persistence Layer Shape

`src/cre/persistence/repos.cr` declares the abstract repos (`CredentialsRepo`, `VersionsRepo`, `RotationsRepo`, `AuditRepo`) and the record types (`RotationRecord`, `AuditEntry`, `AuditBatch`, plus the `RotationState` enum). `RotationState::Inconsistent` is included in `TERMINAL_STATES` alongside `Completed` / `Failed` / `Aborted`.

Both adapters apply schema changes through `Migrations::Step` records keyed on a monotonic `version`. The `schema_migrations` table tracks which versions have run; new alterations land as new `Step.new(N, ["ALTER TABLE ..."])` entries instead of editing the soup of `IF NOT EXISTS` statements. A step and its version number are committed in one transaction, so a step that fails half-way leaves nothing behind and runs again next time.

Commands that only read (`check`, `export`, `audit verify`) never run a step, because the database may be a backup that has to stay as it is. `Migrations::OLDEST_READABLE` is the step from which on every column that these commands read is there. `Bootstrap.with_existing_database` refuses an older schema with exit code 78 and names `cre migrate`.

For SQLite, not writing is not enough. In WAL mode, SQLite creates two files beside the database for everybody who opens it: the log `cre.db-wal`, and an index of that log, `cre.db-shm`. It deletes them at the end, but not if the process is killed. If that process ran under another account, the files belong to that account, and the daemon may not be able to open its own database any more. So these commands open the file through `ReadOnlyFile` in `src/cre/persistence/sqlite/read_only_file.cr`. It looks at what is there already, and chooses a way to read it that needs no new file:

| Beside `cre.db` | What that means | How `cre` reads it |
|---|---|---|
| the log and its index | a daemon has the database open, or was killed | as usual, with the locks of SQLite |
| only the log | somebody has copied the files | without locks (`vfs=unix-none`), with an index in memory |
| no log | nobody has the database open | `immutable=1`, which tells SQLite that the file does not change |

In the last two cases nothing keeps a daemon from starting meanwhile, and what it writes into `cre.db` could lead to wrong results. A lock would be a file again, so `cre` looks afterwards: `ReadOnlyFile#changed?` compares the size and the time of the files with those from before. If they differ, `Bootstrap.with_existing_database` runs its block again, at most five times in all. Usually the second time is enough, because the daemon has the database open by then, and the first row of the table applies. Since the block may run twice, `cre audit verify` prints its findings after it, and `cre export` writes its file after it.

A few smaller things belong to it:

- An index that is there already may change, because everybody who reads leaves marks in it. It has nothing that is not in the log.
- A file named `cre.db-journal` means that somebody was killed in the middle of a change, on a database that no daemon has switched to WAL mode yet. SQLite undoes that change first, for a reader as well, because `cre.db` may have only a part of it.
- `PRAGMA query_only` makes SQLite refuse every write, so a mistake in `cre` cannot change a backup either.
- A daemon that was killed leaves its last entries in `cre.db-wal`, and whoever closes the database last moves them into `cre.db`. `NO_CHECKPOINT_ON_CLOSE` turns that off.
- SQLite looks for both files beside the target of a symbolic link. `ReadOnlyFile` resolves the path first, or it would look in the wrong folder and miss them.

`credentials` rows are written by hand, so one of them may not parse. `CredentialsRepo#all` logs such a row and returns the others, because one typo must not stop enforcement for every other credential. `cre check` asks for the `unreadable` rows as well and reports each one, so the typo is not silent either.

`audit_events` is the most carefully guarded table in the schema:
- Postgres has the `audit_events_no_update` trigger (raises `audit_events is append-only` on UPDATE/DELETE/TRUNCATE).
- SQLite gets parity via two `BEFORE UPDATE` / `BEFORE DELETE` triggers using `RAISE(ABORT, '...')`.
- On Postgres the daemon's role does not own the table and has only `SELECT` and `INSERT` on it (`config/postgres-grants.sql`), so it cannot disable the trigger.
- The repo's `INSERT` has no `OR IGNORE` / `ON CONFLICT … DO NOTHING`, so a constraint failure raises into the application instead of silently dropping.
- When a write fails, the audit subscriber ends the process with exit code 2. A daemon that went on without a record would defeat the purpose of the log. If you prefer that anyway, set `CRE_AUDIT_FAILURE_MODE=warn`: it then goes on, and raises one critical alert per outage. `AuditSubscriber#lost_entries?` remembers the gap, so the process still ends with exit code 2 when it is stopped later.

`audit_batches` has the same triggers and grants. These guards act at write time. The verification described above works without them.
