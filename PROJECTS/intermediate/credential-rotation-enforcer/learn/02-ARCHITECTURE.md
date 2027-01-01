<!--
©AngelaMos | 2026
02-ARCHITECTURE.md
-->

# Architecture

## System overview

```
┌─────────────────────────────────────────────────────────────┐
│                       cre  (single Crystal binary)          │
│                                                             │
│   ┌──────────────────────────────────────────────────────┐  │
│   │                   Event Bus                          │  │
│   │             (typed Crystal channels)                 │  │
│   └────┬─────┬─────┬─────┬─────┬─────┬─────┬────────────┘  │
│        │     │     │     │     │     │     │               │
│   ┌────▼─┐ ┌─▼──┐ ┌▼───┐ ┌▼──┐ ┌▼────┐ ┌──▼──┐ ┌──────┐    │
│   │Sched │ │Rot.│ │Pol.│ │TUI│ │Tele.│ │Audit│ │Notify│    │
│   │ulers │ │Reg │ │Eval│ │   │ │Bot  │ │Log  │ │      │    │
│   └──┬───┘ └─┬──┘ └─┬──┘ └───┘ └─────┘ └──┬──┘ └──────┘    │
│      │       │      │                     │                 │
│      └───────┴──────┴─────────────────────┘                 │
│                       │                                     │
│              ┌────────▼─────────┐                           │
│              │  Persistence     │ ◄── SQLite (Tier 1)       │
│              │  (PG / SQLite)   │ ◄── PostgreSQL (T2/T3)    │
│              └──────────────────┘                           │
└─────────────────────────────────────────────────────────────┘
```

All long-lived components are **fibers in one OS process**. The bus is in-process - Crystal channels are nanosecond-scale, so the architectural overhead is essentially free.

## Components

### Event Bus (`src/cre/engine/event_bus.cr`)

Fanout dispatch via Crystal channels. Each subscriber gets its own bounded channel, says which events it wants, and chooses an overflow policy:

| Subscriber | Gets | Overflow | Reason |
|---|---|---|---|
| `AuditSubscriber` | everything | `Wait` (buffer 256) | Never drop audit events; compliance requirement |
| `RotationWorker` | `RotationScheduled`, `SchedulerTick` | `Block` (buffer 32) | It takes requests while it rotates, so the buffer does not fill up |
| `Evaluator` | `SchedulerTick` | `Drop` (buffer 1) | A dropped tick is followed by the next one |
| `Tui` | everything | `Drop` (buffer 64) | Stale UI is fine; can't block engine |
| `LogNotifier` | everything | `Drop` (buffer 64) | Best-effort structured logs |
| `TelegramSubscriber` | violations, alerts, failed rotations | `Block` (buffer 32) | It takes notices while it sends, so the buffer does not fill up |

The dispatcher is a single fiber reading from the inbox channel and writing to subscriber channels. The mode decides what it does when a subscriber's buffer is full:

- `Drop`: non-blocking `select … else …` — logs a warn and drops the event.
- `Block`: `select … when timeout(@block_send_timeout) …` — if the buffer stays full past the timeout (5 seconds), the bus drops that one event, logs the stall, and moves on.
- `Wait`: a plain `send` without a time limit. Nothing is lost, and everything else in the daemon stands still until the database has caught up.

`Wait` is for the audit log only, because an audit log with silent gaps is worse than a daemon that pauses.

A subscriber that also publishes needs care, because the inbox is limited too (1,024 events). Say the evaluator finds 700 overdue credentials and publishes 1,400 events. If the bus had to wait until the evaluator takes an event, while the evaluator waits for room in the inbox, neither would move until the timeout drops one event, and then the next. Two rules keep that from happening:

- The bus does not wait for a subscriber that publishes from the fiber that empties its channel. That is why the evaluator uses `Drop`.
- Where the bus does wait, that fiber does nothing else. `RotationWorker` takes requests in one fiber and rotates in another, so a rotation that waits for a slow API holds up nothing but the next rotation. `TelegramSubscriber` does the same with its notices, because sending a message can take seconds. The audit subscriber publishes one event, the alert that a write has failed, and it does that from a fiber of its own.

### Policies and findings (`src/cre/policy/`)

`Finding.for` says what the policies have to say about one credential: `DueSoon`, `Overdue`, `Conflict` (two policies match, so none is enforced) or `MatcherError`. The evaluator acts on findings, `cre check` and the TUI show them. All three call the same function, so the daemon cannot enforce something that `cre check` does not report.

The evaluator runs on every tick, and a violation usually outlives a tick. So it separates two things:

- **Rotating** is requested on every tick for as long as the credential is overdue. That is what tries a failed rotation again.
- **Reporting** happens when a finding is new, and then every 24 hours while it lasts. `Evaluator` remembers what it has reported and forgets it once the finding is gone.

An event carries the channels from the policy's `notify_via` line, and the rotation it starts passes them on to all of its own events (`Events::Origin`). They are also in the row of the rotation, in the column `notify_via`, because after a crash another process has to report how that rotation ended. Each notifier asks `Event#notifies?` whether an event is for it. The audit subscriber does not ask.

### Rotators (`src/cre/rotators/`)

The abstract `Rotator` class exposes the four lifecycle methods plus `rollback_apply`. Rotators receive their cloud client through their constructor (DI). `Bootstrap.register_rotators` builds one for every integration whose environment variables are set, and `RotationWorker` looks it up by the kind of the credential.

Three more methods have defaults that a rotator overrides when it has to:

- `needs_delivery?` - true when the new secret is in no place its consumer reads, as with a Vault login. The orchestrator then refuses to run without a KEK, and the daemon skips a credential that has no `deliver_to` tag.
- `next_tags` - what the next rotation has to revoke: the lease this one issued and, as long as they are still valid, the ones before it. The orchestrator writes these tags to the credential row when it stores the new secret, and again without the old leases once `commit` has revoked them.
- `commits_by_rename?` - true when `commit` only replaces a file, as for a `.env` file. Such a commit runs inside `while_in_flight`, which [When a rotation is cut off](#when-a-rotation-is-cut-off) explains.

A fifth rotator, say for passwords of Postgres roles, takes four steps:

1. Write `src/cre/rotators/postgres_user.cr`.
2. Add `PostgresUser` to `CredentialKind` in `src/cre/domain/credential.cr`. The `kind` column of the inventory uses the same spelling.
3. Add a branch to `RotationWorker#symbol_for_kind`. Without it the build stops and names the missing kind.
4. `require` the file in `src/cre/cli/bootstrap.cr` and build the rotator in `register_rotators`. Crystal compiles only what something requires, so without this step the new file is ignored and nothing tells you.

Two specs then ask for the rest. `rotator_spec.cr` wants the variables that turn the rotator on in `CliSpec::EVERY_INTEGRATION`, and `sqlite_persistence_spec.cr` wants a seed statement in `CONFIGURATION.md`.

### Requests that must not be repeated (`src/cre/http/retry.cr`)

`CRE::Http.request` tries up to three times when a connection breaks or the server answers with an error such as 502. That is right for reading a secret or revoking a lease, where a second request does no harm. It is wrong for a request that creates something. If Vault has created a login and only its answer got lost, a second request creates a second login, and nobody ever learns the name of the first one. Such a request has to pass `attempts: 1`, as `Vault::Client#read_dynamic` does. The rotation then fails, and the policies start it over after a pause.

One attempt still does not mean one request. When a connection breaks or times out before the answer is in, the `HTTP::Client` of Crystal 1.20 connects again and repeats the request by itself, without a word to its caller. Newer versions are more careful, but `cre` does not count on that: `OneShotClient` refuses any second connection.

Three attempts with a long timeout add up, and the operator chooses the timeout. `Http.within` therefore gives all requests of a block a common deadline: once it has passed, no request starts any more, and one that is waiting for its answer stops waiting. A rotation runs inside such a block. The deadline is a property of the fiber, so the messages that the Telegram fiber sends at the same time are not cut short.

A read timeout alone cannot keep such a promise, because it starts again with every byte that arrives. A server that sends one byte every 20 seconds never runs into a timeout of 30 seconds and can hold a request for hours. `PunctualSocket` therefore asks before each read how much time is left, and allows no more than that. It stands below the TLS layer: a single encrypted record can come in many small pieces as well, and so can the handshake.

### Replacing a file (`src/cre/rotators/staged_file.cr`)

`EnvFileRotator` and `Delivery` replace files that an application reads. `StagedFile.write` creates the new version next to the live one, with the same owner, group and mode, and a rename then puts it in place. A rename is atomic, so a reader gets the old file or the new one, never a mixture.

The application may be able to write to that directory. Then whoever has taken over the application can prepare it. Suppose `cre` wrote to a name that can be guessed, such as `.env.pending.4242`: a symbolic link with that name, pointing at `cre`'s own database, would make `cre` destroy it. That is why nothing in there is trusted:

- The staged file has a random name and is created with `O_EXCL`, which fails when the name exists instead of following a link.
- Owner and mode are set through the open file and not by name, because somebody could have swapped the file behind the name by then.
- `EnvFileRotator` opens the live file with `O_NOFOLLOW`. Otherwise a link to `/etc/cre/cre.env` would copy `cre`'s keys into a file that the application can read.

`EnvFileRotator#commit` compares the live file with the staged one again right before the rename. If somebody has changed another line since `apply`, it stages the file anew, so that change is not lost.

### Handing over a new secret (`src/cre/engine/secret_store.cr`, `src/cre/engine/delivery.cr`)

`commit` revokes the old secret, so the new one has to be in safe hands before it runs:

```
verify returned true
   |
   v
SecretStore#store    seal with the KEK, insert a credential_versions row
   |                 (in the same transaction: pending_version_id names it,
   |                 and the tags name the old lease and the new one)
   v
Delivery.deliver     replace the file named in the deliver_to tag
   |                 (StagedFile.write, then rename)
   v
commit               revoke the old secret
   |
   v
credentials row      last_rotated_at, version pointers, next_tags
                     (in the same transaction: the rotation is Completed)
```

A failure above `commit` withdraws the new secret, and the old one stays in use. Delivery is the last step that can fail this way, because once the consumer has read the new secret, withdrawing it would lock the consumer out.

Each arrow is a point at which the process can die. That is why the changes that belong together are in one transaction, and why the version has the id of its rotation: whatever the crash leaves behind, the rows agree with each other, and `pending_version_id` says which rotation the stored secret belongs to.

When `commit` itself fails, the consumer is already on the new login. The rotation ends as `Inconsistent` and raises a critical alert, but the credential counts as rotated, and both leases stay in its `current_lease_id` tag for the next rotation to revoke. If the row were left as it was, every tick would issue one more login and lose track of the last.

`cre secret show <credential-id>` reads the stored version back. It writes an audit event before it prints, so there is no way to read a secret through `cre` that leaves no trace. While `pending_version_id` is set, the current version may not be the one in use, and a warning names the other.

### Persistence (`src/cre/persistence/`)

Two adapters behind one interface:
- `Sqlite::SqlitePersistence` - single connection (`max_pool_size=1`) so SQLite's writer-serialization is safe; `busy_timeout=5000` so that a second writer waits for its turn; `synchronous=FULL` so that a committed entry survives a power cut; `BEFORE UPDATE` and `BEFORE DELETE` triggers on `audit_events` and `audit_batches` refuse every change (`audit_events is append-only`). `Engine#start` switches the file to `journal_mode=WAL`, so that the daemon can write while `cre audit verify` reads a long log. The mode is stored in the file, which is why commands that only read do not set it: verifying a backup must not change the backup. For the same reason they do not upgrade an older schema, and they leave the last entries of a killed daemon in `cre.db-wal`, where they have found them. In this mode SQLite also creates two files beside the database for everybody who opens it, and they stay if that process is killed. So these commands read it in a way that needs no new file (`ReadOnlyFile`, see [03-IMPLEMENTATION.md](03-IMPLEMENTATION.md#persistence-layer-shape)). Used for Tier 1 demo.
- `Postgres::PostgresPersistence` - JSONB tags, `BIGSERIAL` audit seq, triggers on `audit_events` and `audit_batches` refusing UPDATE/DELETE/TRUNCATE, and a partial unique index on `rotations(credential_id) WHERE state NOT IN ('Completed','Failed','Aborted','Inconsistent')`. The states are spelled the way `RotationState#to_s` stores them, because Postgres compares text by case. Used for Tier 2/3.

`RotationsRepo#insert` returns false while the credential has a rotation in flight. On Postgres the partial unique index decides that, on SQLite a condition inside the `INSERT`. Looking first and inserting afterwards would not be enough, because two processes can look at the same moment.

Both backends migrate the same way: a `schema_migrations` table and version-tracked `Step` records, each applied in one transaction with its version number. Adding a column is a one-line `Step.new(N, ["ALTER TABLE ..."])` instead of editing a soup of `IF NOT EXISTS`. Two processes that find the same step missing take turns, and the second one finds it done. The repo contracts (`CredentialsRepo`, `VersionsRepo`, `RotationsRepo`, `AuditRepo`) are identical between adapters, so the rest of the system stays backend-agnostic.

`AuditRepo#exclusively(&)` gives its block the audit log to itself, across processes: `BEGIN IMMEDIATE` on SQLite, a transaction with `pg_advisory_xact_lock` on Postgres. An append has to read the last hash and write the next one as a single step. Two processes that read the same last hash would both link to it, and the chain would fork.

`Persistence#while_in_flight(rotation_id, &)` does the same for one rotation. Its block runs in a transaction as well, in which nobody else can close that rotation: `BEGIN IMMEDIATE` on SQLite, `SELECT ... FOR UPDATE` on its row on Postgres. If the rotation has been closed already, the block does not run, and the method returns false.

The row of the credential needs more care on Postgres, because people edit it by hand. While their transaction is open, the row is locked, and somebody may have left for lunch without a commit. One fiber of the daemon rotates all credentials, one after the other, so a single forgotten `COMMIT` must not hold it up:

- A rotation locks the row only when it is about to change it (`CredentialsRepo#find_to_change`), so that it does not overwrite what the person has changed.
- It waits no longer than 30 seconds for any lock (`Postgres.waiting_at_most`). Then it fails, withdraws its new secret, and the next credential gets its turn. The limit already holds for its first statement: the row of a rotation refers to its credential, so if somebody is about to delete the credential, Postgres waits for the end of that transaction before it accepts the row.
- Whoever closes a rotation that was cut off does not wait at all. It passes `wait: false`, which is `SKIP LOCKED` on Postgres, and the next tick tries again. The audit subscriber also passes over a locked row when it looks for rotations whose end is missing in the log, because the bus waits for it.

On Postgres the audit record is stored as `json`, while tags are `jsonb`. `jsonb` stores the parsed value and prints it in its own key order and spacing. That is fine for tags, but `content_hash` covers the text of the record, so the column has to return the exact text that was hashed.

### Crypto layers (`src/cre/crypto/`, `src/cre/audit/`)

```
+--------------------+
|   Plaintext        |
+--------------------+
          |
          | AES-256-GCM(plain, DEK, AAD = cred|kind|version, nonce 96b)
          v
+--------------------+
|  ciphertext + tag  | -> credential_versions.ciphertext
+--------------------+

+----+
| DEK| (32 random bytes per row)
+----+
   |
   | KEK_v.wrap(DEK)  (envelope encryption)
   v
+--------------------+
|   wrapped DEK       | -> credential_versions.dek_wrapped + kek_version
+--------------------+

KEK source, in every tier:
  env var CRE_KEK_HEX (64 hex chars = 32 bytes)
```

Per-row DEKs collapse the AES-GCM nonce-reuse birthday concern (each row's DEK encrypts exactly one message). AAD-binding prevents ciphertext-swap attacks where an attacker with DB write tries to swap a low-privilege row's ciphertext into a high-privilege row. Because the AAD also names the version, an old secret of the same credential cannot be copied over the current one either.

The AAD protects the rows of `credential_versions`, not the pointer to them. `current_version_id` is a plain column of `credentials`, a table that operators edit by hand and that nothing signs. Whoever can write there can point a credential back at an older version, which opens as usual, and `cre secret show` prints it. The daemon does not read stored secrets, so rotations are not affected.

`algorithm_id` is reserved for crypto agility:
- `0x01` = AES-256-GCM (today)
- `0x02` = XChaCha20-Poly1305 (long nonce, simpler)
- `0x03` = ML-KEM hybrid wrap (post-quantum forward secrecy)

### Audit log integrity stack

Three layers, increasingly hard to bypass:

```
+-------------------------------------------------+
|  Layer 3: Ed25519-signed Merkle batches         |
|    audit_batches table, sealed every 5 minutes, |
|    signed over (start_seq, end_seq, root),      |
|    each starting where the last one ended       |
|    Auditor verifies with public key only.       |
+-------------------------------------------------+
                    |
                    | leaves: content_hash[]
                    v
+-------------------------------------------------+
|  Layer 2: HMAC ratchet                          |
|    K_v signs each row's content_hash; every     |
|    1024 rows -> K_w = SHA256(K_v||"ratchet-vw") |
|    with w = v + 1. K_1, the seed, is never in   |
|    the database                                 |
+-------------------------------------------------+
                    |
                    v
+-------------------------------------------------+
|  Layer 1: Hash chain                            |
|    content_hash = SHA256(prev_hash || record)   |
|    record = every plain column + event details  |
|    prev_hash = content_hash of the row before   |
+-------------------------------------------------+
                    |
                    v
+-------------------------------------------------+
|  PostgreSQL audit_events, audit_batches tables  |
|    - owned by another role than the daemon's    |
|    - daemon role: SELECT and INSERT only        |
|    - UPDATE/DELETE/TRUNCATE trigger refuses     |
+-------------------------------------------------+
```

The triggers are not what makes the log trustworthy, because whoever owns the table can disable them. They stop mistakes and injected SQL at write time, and the three layers do not depend on them. Two things follow for Postgres:

- The daemon connects as a role that owns no table (`config/postgres-grants.sql`). An owner can grant itself any right that was revoked from it, so an `INSERT`-only grant means something only for a role that is not the owner.
- Only the owner role can change the schema, so `cre migrate` runs as that role. The daemon checks at start which migrations were applied. With all of them in place it changes nothing, and with one missing it stops and names the command to run.

SQLite has no roles: anyone who can write the database file can drop the triggers.

## Concurrency

| Scope | Bound | Mechanism |
|---|---|---|
| Per-credential | 1 active rotation | `RotationsRepo#insert` refuses a second one, across processes. The daemon, `cre rotate` and `/rotate` all go through `RotationOrchestrator`, which raises `RotationInFlight` then |
| Daemon | 1 rotation at a time | `RotationWorker` keeps one waiting request per credential. A policy's request carries the `rotation_anchor` it was made for, and the worker drops it if the credential has been rotated since |
| Retries | 1 minute, doubling up to 6 hours | `Backoff`, per credential, for requests from policies. A person's request always runs |
| Per-rotation lifecycle | 1 step at a time | Orchestrator runs `generate -> apply -> verify -> commit` sequentially; `rollback_apply` fires on any failure before commit; commit failure marks the rotation `inconsistent` and raises a critical alert |
| Changes of a rotation | 1 process, as long as its row is open | `Persistence#while_in_flight` around each change to the credential row and around the rename of a file |
| Engine event bus | per-subscriber buffer + overflow mode | `EventBus#dispatch` (see the subscriber table above) |
| Audit log | 1 writer, across processes | `AuditRepo#exclusively`; the last hash and the ratchet position are read from the log inside the lock, never kept in memory |

Inside one process, Crystal fibers + bounded channels = clean rate limiting without threads or locks. The audit lock is there for the other processes: a second daemon, `cre rotate` and `cre secret show` append to the same log.

### When a rotation is cut off

The row in `rotations` is written before the first step and closed after the last. If the process dies in between, the row stays open, and nothing in the database says whether somebody is still working on it. `Rotator::TIME_LIMIT` answers that: a rotation younger than 15 minutes counts as running, and `RotationInFlight` is raised for a second one. An older one counts as cut off. Its row is closed as `Inconsistent`, `rotation.failed` records the step it was in, and a critical alert is raised. Two places do that:

- `RotationWorker` looks for such rows on every tick. Otherwise nobody would hear of a rotation that somebody had started by hand until the credential is due again, which can take a year.
- `settle_earlier_rotation` does it before a new rotation of the same credential starts.

The interrupted rotation may have issued a login already:

- If it had stored that login, `pending_version_id` names the version, which has the id of the rotation. The alert names it too. The tags name its lease beside the old one, so the next rotation revokes both.
- If it was cut off before that, no row mentions the login. It stays valid until its TTL ends, and the alert is all that `cre` can do about it.

To tell the two apart, `close_interrupted` looks for a version with the id of the rotation. It does not ask the credential row, which a person may have locked, or broken with a typo in the tags. And it closes each rotation on its own, so one that cannot be closed does not hide the others.

An age is not a proof, though. The requests of a rotation end after 12 minutes (`WORKING_TIME`), and the rest of the time is for withdrawing the new secret. But a process can also be suspended, for example with the laptop it runs on, and wake up an hour later. It then goes on with the very next instruction, as if nothing had happened:

```
  A                                         B
  stores login 1
  ... asleep for an hour ...                closes A's row
                                            delivers login 2, revokes login 1
  puts login 1 into the file                                      <- locked out
```

Looking at the own row before the rename would not be enough, because A can fall asleep between the look and the rename. This is a well-known problem of every lock with a time limit, and the usual answer is called fencing: the resource itself refuses whoever holds an outdated lock. A file cannot do that, but the database can hold B back for a moment. So A renames the file inside `while_in_flight`. Either its row is still open, and then B cannot close it before the rename is done, or it is closed, and then A renames nothing. The same holds for everything that A writes to the credential row. Once it has lost its row, all that is left to do is to withdraw its own login.

One gap is left, and it is a few microseconds wide. If A falls asleep inside the block, a Postgres server waits for about two hours. Then it gives up on the connection, and the lock is gone. When A wakes up, it still makes its rename, but its transaction fails. So the rotation ends as `Inconsistent`, and A raises an alert.

What A does outside of that block may come too late, so it must do no harm then. Revoking is such a step: A only revokes logins that are older than its own, or its own, and B has replaced all of these. AWS does the fencing itself: `commit` names the version that it replaces, and AWS refuses if another one is current by now.

There is one more moment at which a crash does harm: the rotation has ended, its row says so, and the process dies before the audit log says so too. The secret is fine, but the log never learns how the rotation ended, and if it ended as `Inconsistent`, the alert is lost as well. The entry cannot be part of the transaction that ends the rotation, because the orchestrator only publishes an event, and another fiber writes it.

The usual answer is called an outbox: the row itself remembers that something still has to be said. When a rotation ends, its column `recorded` is false. `AuditSubscriber` writes the entry and sets it to true. At every start and on every tick it also looks for rotations that ended at least 15 minutes ago and are still not marked. They get their entry then, with the time at which they ended, and an `Inconsistent` one raises an alert. If the process dies between the entry and the mark, the log has the same entry twice. That is harmless, because both name the same rotation. A missing one would not be. That is also why the alert comes first: it is in the log before the entry, and the entry before the mark. In any other order, a second crash at the wrong moment would leave a rotation that is marked and an alert that nobody has raised.

What the interrupted rotation had staged on disk can be cleaned up. New secrets go into a file named `*.pending.*` first, which then replaces the live one by a rename. When such a file is older than the limit, nobody is working on it any more, and the next rotation of the same file deletes it (`StagedFile.write` looks for them first).

## Lifecycle (cre run, cre watch)

`Daemon` in `src/cre/cli/daemon.cr` builds every part, starts them and stops them again. Both commands use it, so they cannot drift apart. `cre watch` adds the TUI and writes the log to a file.

```
1. Validate the keys and the optional settings (hard-fail if one is missing or malformed)
2. Open persistence (PG or SQLite); migrate! (versioned Step list)
3. Build Envelope from KEK; build optional Ed25519Signer from CRE_SIGNING_KEY_HEX
4. Register rotators, and Telegram if TELEGRAM_TOKEN + chat IDs are set (Bootstrap)
5. cre watch only: start TUI + Snapshotter
6. Start AuditSubscriber and EventBus.run (dispatcher fiber)
7. Start LogNotifier, Telegram, RotationWorker, PolicyEvaluator
8. Start BatchSealerScheduler if signer present (default every 5min)
9. Start Scheduler (SchedulerTick every CRE_TICK_SECONDS), last, so that nobody misses its first tick
10. Block on StopSignal until INT (Ctrl+C), TERM (systemd, docker stop) or HUP (the terminal is gone) arrives
```

Graceful shutdown follows the work through the daemon:

1. The scheduler, the evaluator, the Telegram bot and the worker are told to stop, so nobody asks for another rotation. An evaluation that is running ends at the credential it has reached. Requests that are still waiting are dropped, and the policies ask again after the next start.
2. `Engine#drain` publishes `ShutdownRequested` and waits on `AuditSubscriber#await_drain`. The audit subscriber sends on a private completion channel as soon as it processes that event, which proves it has written everything queued before it.
3. `RotationWorker#stop` returns once the rotation that is running has finished. Closing the database before that would leave a new secret behind that no row mentions.
4. `BatchSealerScheduler#stop` seals a last batch.
5. `Engine#stop` drains once more, because the last rotation and the last batch have published events of their own. Then the bus closes its inbox and subscriber channels, and each subscriber fiber exits.

Each of these steps needs the database, and another session may have locked a table there for as long as it likes. So `Daemon#stop` gives none of them more than 30 seconds (`DRAIN_LIMIT`), except the rotation, whose API may be slow (`Rotator::TIME_LIMIT`).

When a drain takes longer than that, the audit log has stopped answering, and up to 1,280 events may be waiting on the bus. The evaluator or a rotation may also be stuck in `EventBus#publish`, because there is no room left. The engine then logs that audit events are lost and closes the bus. `publish` raises `EventBus::Closed` for everybody who was waiting, and a rotation treats that like any other error: it withdraws its new secret and closes its row. `cre run` exits with code 2.

A single request to stop often arrives as two signals. `timeout` sends TERM twice, and when an SSH connection breaks, the shell and the kernel send a HUP each. If the second one counted, it would cut off the very rotation that the first one waits for. So `StopSignal` takes everything that arrives within a tenth of a second (`ONE_REQUEST`) for one request. After that it gives INT and TERM their default effect back, and a second Ctrl+C ends the process at once, whatever it is waiting for. HUP never does that, because nobody repeats it on purpose. A process that `nohup` has started ignores HUP from the beginning, and `StopSignal` leaves it like that, so `nohup cre run` goes on after you have logged out.

`cre rotate` has no shutdown to go through, but the same reason to finish its one rotation. `StopSignal.defer` lets it do that: the first signal only makes it say so.

Crystal calls a handler a moment after the signal has arrived, and if it is gone by then, Crystal ends the process with exit code 1. That would look like a rotation that has failed. So the handlers stay when the rotation is over. For the same reason `StopSignal` changes the effect of a second Ctrl+C with `LibC.signal` and not with `Signal#reset`, which would remove the handler: a signal that comes at that very moment has arrived already and still needs it.
