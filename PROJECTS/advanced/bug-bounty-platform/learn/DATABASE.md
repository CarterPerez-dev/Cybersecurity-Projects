# Database Design Deep Dive

This document explains the database schema of the Bug Bounty Platform, the decisions behind it, and how the schema changes over time.

---

## Table of Contents

1. [Schema Overview](#schema-overview)
2. [Entity Relationships](#entity-relationships)
3. [Table Schemas](#table-schemas)
4. [Design Decisions](#design-decisions)
5. [Requests at the Same Time](#requests-at-the-same-time)
6. [Indexes and Performance](#indexes-and-performance)
7. [Migrations](#migrations)
8. [Common Queries](#common-queries)

---

## Schema Overview

The platform uses **PostgreSQL 18** with 8 tables:

| Table | Holds |
|-------|-------|
| `users` | Accounts of researchers, companies, and admins |
| `refresh_tokens` | Hashes of the refresh tokens behind every session |
| `programs` | Bug bounty programs |
| `assets` | What a program covers: domains, APIs, apps |
| `reward_tiers` | Bounty range of a program for each severity |
| `reports` | Vulnerability reports |
| `comments` | Discussion of a report, including internal notes |
| `attachments` | Details of files that belong to a report. There is no upload route yet, so the table stays empty |

---

## Entity Relationships

Each line shows a table below the one it belongs to, and its foreign keys:

```
users
├── refresh_tokens       user_id
└── programs             company_id
    ├── assets           program_id
    ├── reward_tiers     program_id
    └── reports          program_id, researcher_id (users), duplicate_of_id (reports)
        ├── comments     report_id, author_id (users)
        └── attachments  report_id, comment_id (comments)
```

---

## Table Schemas

The statements below show what the migrations create. Two things hold for all tables:

- Only `created_at` has a default in the database. The other defaults, such as the status of a new report, are in the models, and SQLAlchemy adds them. A row that you insert by hand has to name every column that is `NOT NULL`
- Types like `userrole` are PostgreSQL enums. The comment behind such a column lists its values

### users

**Purpose:** Accounts of researchers, companies, and admins

```sql
CREATE TABLE users (
    id UUID PRIMARY KEY,
    email VARCHAR(320) NOT NULL CHECK (email = lower(email)),
    hashed_password VARCHAR(1024) NOT NULL,
    full_name VARCHAR(255),
    is_active BOOLEAN NOT NULL,
    is_verified BOOLEAN NOT NULL,
    role userrole NOT NULL,  -- unknown, user, company, admin
    token_version INTEGER NOT NULL,
    company_name VARCHAR(255),
    bio TEXT,
    website VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX ix_users_email ON users (email);
```

**Key Fields:**

- `id` - UUID v7 (sorted by time, globally unique)
- `email` - Always in lowercase, so that two spellings of one address cannot become two accounts
- `hashed_password` - Argon2id hash, never the password
- `is_active` - An admin turns it off to suspend an account
- `is_verified` - A mark that an admin can set. Addresses are not verified by the platform
- `role` - `user` for new accounts. `unknown` is what the app reads when the database holds a role it does not know, see [Enum Values](#enum-values)
- `token_version` - Raised to make every access token of the account invalid
- `company_name`, `bio`, `website` - Meant for a company profile. No route writes them yet

**Design Decisions:**

1. **Single user table** - Researchers and companies share it
   - Alternative: Separate `researchers` and `companies` tables
   - Reason: They sign in the same way, and one person can do both
   - Trade-off: Some columns are empty for most accounts

2. **Hard deletes** - A deleted user is gone, together with their programs, reports, and comments
   - Alternative: A `deleted_at` column that every query has to respect
   - Reason: Deleting personal data has to mean it. To keep the data, suspend the account with `is_active` instead

3. **Token versioning** - One number instead of a list of blocked tokens
   - Alternative: Store every revoked access token until it expires
   - Reason: Nothing to look up in a second table and nothing to clean up

4. **There is always an admin** - The last active one cannot be deleted, suspended, or given another role. The attempt ends with a 409, because nobody would be left to undo it (`UserService.require_another_admin`)

### programs

**Purpose:** Bug bounty programs

```sql
CREATE TABLE programs (
    id UUID PRIMARY KEY,
    company_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) NOT NULL,
    description TEXT,
    rules TEXT,
    response_sla_hours INTEGER NOT NULL,
    status programstatus NOT NULL,  -- draft, active, paused, closed
    visibility programvisibility NOT NULL,  -- public, private, invite_only
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX ix_programs_slug ON programs (slug);
CREATE INDEX ix_programs_status ON programs (status);
CREATE INDEX ix_programs_company_id ON programs (company_id);
```

**Key Fields:**

- `company_id` - The owner. Any account can create a program, whatever its role is
- `slug` - Name of the program in its address (`/programs/acme-corp`)
- `status` - A new program is a draft
- `visibility` - Who can see the program
  - `public`: in the public list while the program is active
  - `private`: not listed, but open to everyone who has the link
  - `invite_only`: only the owner and admins
- `response_sla_hours` - How quickly the company promises to respond, 72 hours unless it says otherwise

**Design Decisions:**

1. **Slug for URLs** - `/programs/acme-corp` and not `/programs/018d3f54-8c3a-7000-a234-56789abcdef0`
   - Reason: People can read it, remember it, and type it
   - It is unique and cannot be changed, so links keep working
   - `mine` is reserved. `/api/v1/programs/mine` lists your own programs, and a program with that slug could never be reached

2. **Four states**
   - Draft: Only the owner and admins can see it
   - Active: Accepts reports
   - Paused and closed: Still visible, but no new reports. The two differ in what they tell the researcher, not in what the platform does

3. **The response time is a promise** - Researchers see it on the program page. Nothing measures yet whether the company keeps it

### reports

**Purpose:** Vulnerability reports submitted by researchers

```sql
CREATE TABLE reports (
    id UUID PRIMARY KEY,
    program_id UUID NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    researcher_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    title VARCHAR(500) NOT NULL,
    description TEXT NOT NULL,
    steps_to_reproduce TEXT,
    impact TEXT,
    severity_submitted severity NOT NULL,  -- critical, high, medium, low, informational
    severity_final severity,
    status reportstatus NOT NULL,  -- see the workflow below
    cvss_score NUMERIC(3, 1),
    cwe_id VARCHAR(20),
    bounty_amount INTEGER,
    duplicate_of_id UUID REFERENCES reports (id) ON DELETE SET NULL,
    triaged_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    disclosed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE INDEX ix_reports_program_id ON reports (program_id);
CREATE INDEX ix_reports_researcher_id ON reports (researcher_id);
CREATE INDEX ix_reports_status ON reports (status);
CREATE INDEX ix_reports_duplicate_of_id ON reports (duplicate_of_id);
```

**Key Fields:**

- `severity_submitted` - The researcher's assessment
- `severity_final` - The company's assessment, which may differ
- `cvss_score` - Common Vulnerability Scoring System, 0.0 to 10.0
- `cwe_id` - Common Weakness Enumeration, for example `CWE-79` for cross-site scripting
- `bounty_amount` - In cents. It counts as earned while the report is accepted, resolved or disclosed (`ACCEPTED_STATUSES` in `backend/app/report/Report.py`), so an amount on a rejected report adds nothing to any total
- `duplicate_of_id` - The report that this one repeats
- `triaged_at`, `resolved_at`, `disclosed_at` - When the report reached each of these stages

**Design Decisions:**

1. **Two severity fields** - Submitted and final
   - Reason: Researchers tend to rate their own findings high, and the company can correct that without erasing what they wrote
   - Both see both values
   - The severity filter of the admin panel uses the final one as soon as it is set

2. **A fixed workflow**

   | From | The company can move it to |
   |------|---------------------------|
   | `new` | `triaging` |
   | `triaging` | `needs_more_info`, `accepted`, `duplicate`, `informative`, `not_applicable` |
   | `needs_more_info` | `triaging` |
   | `accepted` | `resolved` |
   | `resolved` | `disclosed` |

   - `NEXT_STATUSES` in `backend/app/report/Report.py` holds these steps. Triage answers every other step with a 422, and the triage page offers only the steps that are possible
   - An admin can set any status, for example to reopen a report that was closed by mistake
   - The researcher can change the text while the report is `new`, `triaging` or `needs_more_info`. Later it is what the decision was based on, and the answer is a 409
   - `Report.move_to` changes the status and the three timestamps together. A report that goes back loses the times of the stages it has left

3. **Duplicates link to the original** - `duplicate_of_id`
   - The original must be another report of the same program and must not be a duplicate itself, so links cannot form a circle (`Report.can_duplicate`). [Locks](#requests-at-the-same-time) make this true for two links at the same moment as well
   - The triage page asks for the address or the ID of the original once the status is `duplicate`. The link is optional, because the original may have come from somewhere else

4. **CVSS and CWE** - Industry-standard classification
   - CVSS says how bad it is (4.0 to 6.9 is medium), CWE says what kind of mistake it is
   - Both are optional

5. **Reputation is calculated, not stored** - `reputation()` in `backend/app/report/repository.py`
   - Every accepted report adds points: 40 for critical, 20 for high, 10 for medium, 5 for low, 1 for informational. The final severity counts, or the submitted one while there is no final one
   - Reason: A stored score needs a correction each time a status or a severity changes, and the first place that forgets it makes the number wrong forever. The query needs one pass over the reports of a researcher, which has an index

### refresh_tokens

**Purpose:** The refresh tokens that keep users signed in

```sql
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL,  -- SHA-256
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id UUID NOT NULL,
    device_id VARCHAR(255),
    device_name VARCHAR(100),
    ip_address VARCHAR(45),
    expires_at TIMESTAMPTZ NOT NULL,
    is_revoked BOOLEAN NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX ix_refresh_tokens_token_hash ON refresh_tokens (token_hash);
CREATE INDEX ix_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX ix_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX ix_refresh_tokens_expires_at ON refresh_tokens (expires_at);
```

**Key Fields:**

- `token_hash` - SHA-256 hash of the token
- `family_id` - Shared by all tokens that descend from one login
- `ip_address` - Where the login or refresh came from. 45 characters are enough for any IPv6 address
- `device_id`, `device_name` - Room for clients that identify themselves. The login route does not fill them yet
- `expires_at` - 7 days after the token was issued, unless `REFRESH_TOKEN_EXPIRE_DAYS` says otherwise
- `is_revoked`, `revoked_at` - Set when the token has been used or its session has ended

**Design Decisions:**

1. **Hash tokens** - The token itself is never stored
   - Whoever gets a copy of the database cannot sign in with it
   - The app hashes the token it receives and looks for the hash

2. **Token rotation** - Each refresh creates a new token
   - The old one is marked as revoked, and the row stays so that a second use can be recognized
   - The new one has the same `family_id`
   - If a revoked token is used again, the whole family is revoked

3. **One family per login** - A user can be signed in on several devices
   - Logout revokes the family of that session
   - Logout-all and password changes revoke all tokens of the user

4. **No cleanup job** - Each new token takes the expired ones of its user with it
   - `RefreshTokenRepository.create_token` deletes them in the same transaction
   - Reason: A login or refresh happens anyway, and a job would need its own process and monitoring

[SECURITY.md](./SECURITY.md#token-refresh-flow) explains the flow.

### assets

**Purpose:** Scope of a program

```sql
CREATE TABLE assets (
    id UUID PRIMARY KEY,
    program_id UUID NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    asset_type assettype NOT NULL,  -- domain, api, mobile_app, source_code, hardware, other
    identifier VARCHAR(500) NOT NULL,
    in_scope BOOLEAN NOT NULL,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE INDEX ix_assets_program_id ON assets (program_id);
```

**Key Fields:**

- `identifier` - The asset itself: `*.example.com`, a URL, the package name of an app
- `in_scope` - `false` tells researchers to stay away from it, which matters as much as what they may test

**Design Decisions:**

1. **Separate table** - Not a list inside `programs`
   - Reason: Entries can be added, changed, and removed one at a time, and a query can find every program that covers a domain

2. **At most 200 per program** - One more is refused with a 422 (`PROGRAM_ASSETS_MAX`)
   - Reason: Whoever opens the program loads all of them

### reward_tiers

**Purpose:** Bounty range for each severity

```sql
CREATE TABLE reward_tiers (
    id UUID PRIMARY KEY,
    program_id UUID NOT NULL REFERENCES programs (id) ON DELETE CASCADE,
    severity severity NOT NULL,  -- critical, high, medium, low, informational
    min_bounty INTEGER NOT NULL,
    max_bounty INTEGER NOT NULL,
    currency VARCHAR(3) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

ALTER TABLE reward_tiers ADD CONSTRAINT uq_reward_tiers_program_id UNIQUE (program_id, severity);
ALTER TABLE reward_tiers ADD CONSTRAINT ck_reward_tiers_bounty_range CHECK (max_bounty >= min_bounty);

CREATE INDEX ix_reward_tiers_program_id ON reward_tiers (program_id);
```

**Key Fields:**

- `min_bounty`, `max_bounty` - In cents, so 50000 is $500.00. Both are 0 unless the request says otherwise. A maximum below the minimum is refused with a 422, and the check constraint refuses what does not come through the API
- `currency` - Always `USD`

**Design Decisions:**

1. **Cents, not dollars** - `0.1 + 0.2` is not `0.3` for a computer that calculates with fractions. Integers have no such surprises
   - Only `frontend/src/core/lib/money.ts` knows dollars. `formatMoney` writes them for a page, and `parseMoney` reads what somebody types into a field, with a point or a comma before the cents
   - `parseMoney` puts the digits together and never multiplies a fraction, because `1.15 * 100` is `114.99999999999999`. What could mean two things, such as `1,000`, is refused at the field

2. **One tier per severity** - The unique constraint and the request schema both refuse a second range for the same severity. Otherwise a program could promise two different amounts for one finding

3. **One currency** - `bounty_amount` in `reports` and all totals are plain numbers. Tiers in several currencies would end in sums that add euros to dollars. A second currency needs a column on every amount first

### comments

**Purpose:** Discussion between researcher and company

```sql
CREATE TABLE comments (
    id UUID PRIMARY KEY,
    report_id UUID NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    author_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    is_internal BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE INDEX ix_comments_report_id ON comments (report_id);
CREATE INDEX ix_comments_author_id ON comments (author_id);
```

**Key Fields:**

- `content` - Plain text. The pages show it as it is, with its line breaks
- `is_internal` - Notes for the company alone. They are left out of every answer to the researcher, and a comment by the researcher is never internal

### attachments

**Purpose:** Files that prove a finding, such as screenshots

```sql
CREATE TABLE attachments (
    id UUID PRIMARY KEY,
    report_id UUID NOT NULL REFERENCES reports (id) ON DELETE CASCADE,
    comment_id UUID REFERENCES comments (id) ON DELETE SET NULL,
    filename VARCHAR(255) NOT NULL,
    storage_path VARCHAR(500) NOT NULL,
    mime_type VARCHAR(100) NOT NULL,
    size_bytes BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ
);

CREATE INDEX ix_attachments_report_id ON attachments (report_id);
CREATE INDEX ix_attachments_comment_id ON attachments (comment_id);
```

The table is prepared for uploads, and the details of a report already contain an `attachments` list. The route that accepts files is still missing, so the list is always empty.

**Design Decisions:**

1. **Details only** - `storage_path` would name the place of the file outside the database
   - Reason: Large files make backups and queries slow
   - What an upload route has to add: a limit for the size, a check of the content instead of the name, and the deletion of the file when its row goes away. The database can only delete the row

---

## Design Decisions

### UUID v7 Primary Keys

| | Can be guessed | Created without the database | Sorted by time |
|---|---|---|---|
| Counter (`1, 2, 3`) | Yes | No | Yes |
| UUID v4 | No | Yes | No |
| UUID v7 | No | Yes | Yes |

A counter tells everybody how many reports there are, and the next address is one digit away. A UUID v4 is random from start to end, so each new row lands in a different place of the index. A UUID v7 starts with the time, and new rows go to the end:

```
018d3f54-8c3a-7000-a234-56789abcdef0
^^^^^^^^ ^^^^                          time in milliseconds: 2024-01-25 06:35:22.042 UTC
              ^                        version
               ^^^ ^^^^ ^^^^^^^^^^^^   random, except for two bits that are fixed
```

`UUIDMixin` in `backend/app/core/Base.py` gives every model such an ID. The `uuid6` package creates it in Python, so the app does not have to ask the database for it.

Two things to keep in mind:
- An ID gives away when its row was created
- Hard to guess is not a permission. Every route checks who is asking, see [SECURITY.md](./SECURITY.md#resource-ownership)

### Enum Values

SQLAlchemy stores the name of an enum member by default:

```python
class ReportStatus(StrEnum):
    NEW = "new"

status: Mapped[ReportStatus] = mapped_column(sa.Enum(ReportStatus))

# The database stores: NEW
```

Rename `NEW` to `SUBMITTED` in Python, and no row in the database can be read any more. The models use `SafeEnum` from `backend/app/core/enums.py`, a column type that stores the value:

```python
status: Mapped[ReportStatus] = mapped_column(SafeEnum(ReportStatus))

# The database stores: new
```

Now the name can change and the data stays valid.

`SafeEnum` also takes an `unknown_value`. If a newer version of the app adds a role and an older one reads the row, the older one gets `UserRole.UNKNOWN` instead of an error. On PostgreSQL, SQLAlchemy reads the column with a type of the driver, and `SafeEnum.adapt` hands the value on to that one. Such an account can do what every account can, and never what only an admin can. The value is only for reading: no request schema accepts it, and changing the name of the account leaves the stored role as it is.

### Cascade Deletes

When a row is deleted, what happens to the rows that refer to it?

1. `ON DELETE CASCADE` - They are deleted too
2. `ON DELETE SET NULL` - They stay without the reference
3. `ON DELETE RESTRICT` - The deletion is refused

This schema uses `CASCADE` for everything that makes no sense on its own: the reports of a program, the comments of a report, the sessions of a user. The two exceptions are links between equals. A duplicate stays when its original is deleted (`duplicate_of_id`), and a file stays when its comment is deleted (`comment_id`).

Deleting an account is therefore final for others as well: the reports that a researcher has written disappear from the inbox of the company. Suspend the account to keep them.

**SQLAlchemy has to leave it to the database.** By default it loads every child of a deleted object and deletes the rows one by one. The collections are therefore declared with `passive_deletes`:

```python
reports: Mapped[list[Report]] = relationship(
    back_populates = "program",
    cascade = "all, delete-orphan",
    passive_deletes = True,  # ON DELETE CASCADE removes the rows
    lazy = "raise",
)
```

One `DELETE FROM programs` is enough then, however many reports, comments and attachments hang on the program. SQLite ignores `ON DELETE` unless `PRAGMA foreign_keys = ON` is set for the connection, which `backend/conftest.py` does for the tests.

### Lazy Loading Disabled

SQLAlchemy loads a relationship when somebody reads it:

```python
user = await session.get(User, user_id)
programs = user.programs  # Wants to send a query here
```

In synchronous code this works and hides a query in every pass of a loop, the N+1 problem. With an async session it fails: nothing awaits the query, and SQLAlchemy raises `MissingGreenlet`, which says little about the cause.

`lazy = "raise"` turns it into a clear message, `'User.programs' is not available due to lazy='raise'`. The query has to say what it needs:

```python
stmt = select(User).where(User.id == user_id).options(selectinload(User.programs))
user = await session.scalar(stmt)
programs = user.programs  # Already there
```

---

## Requests at the Same Time

Two requests can read the same state and then both act on it. Each of them is correct alone, and together they break a rule. The database is the only place that sees both.

**Unique constraints and foreign keys** settle who was first. Six sign-ups with the same address can all find it free, but only one `INSERT` succeeds. `DatabaseSessionManager.session` in `backend/app/core/database.py` turns the failure of the others into a 409:

```python
except Exception as error:
    await session.rollback()
    if is_conflict(error):
        raise ConflictError(
            "Another request changed the same data first, try again"
        ) from error
    raise
```

`is_conflict` accepts only what a second attempt can solve:

- A unique value is taken
- A row that the request refers to or changes has just been deleted
- Two transactions wait for each other, and PostgreSQL has ended this one to let the other go on (a deadlock)

A database that is gone or hangs is another matter. `is_outage` recognizes it, and the visitor gets a 503 that asks to try again later. Any other error is a mistake in the app and stays a 500, so that it gets noticed.

**Row locks** make the second request wait. `BaseRepository.lock` reads a row and holds it until the transaction ends:

| Rule | Locked row |
|------|------------|
| A refresh token works once, and no session survives a password change | The user |
| Saving reward tiers replaces the previous ones as a whole | The program |
| A program has no more than 200 assets | The program |
| Triage follows the workflow, and duplicates never form a circle | The program, then the report |
| The researcher cannot change a report that is closed | The report |
| There is always an active admin | All active admins |

Triage needs both locks. Two links between duplicates concern two reports, and only the program is the same for both. The order matters too: deleting a program locks the program first and its reports after that. If triage did it the other way round, each of the two could hold what the other one is waiting for.

The lock is `FOR NO KEY UPDATE`. It holds off other requests that lock the row, but not the ones that insert something that refers to it, such as a new report.

SQLite has no row locks and lets only one transaction write at a time, so `backend/tests/postgres` tests these rules with overlapping transactions on PostgreSQL.

---

## Indexes and Performance

### When to Index

An index makes finding rows faster and writing them slower. It is worth it for columns that

1. appear in `WHERE` clauses of frequent queries
2. are foreign keys. PostgreSQL does not index them by itself, and it needs them for joins and for every cascade
3. have to be unique

Skip it for columns that are rarely searched and for tables that stay small.

### Our Indexes

| Purpose | Indexes |
|---------|---------|
| Unique values | `ix_users_email`, `ix_programs_slug`, `ix_refresh_tokens_token_hash` |
| Foreign keys | All of them: `ix_programs_company_id`, `ix_reports_program_id`, `ix_reports_researcher_id`, `ix_reports_duplicate_of_id`, `ix_comments_report_id` and so on |
| Filters | `ix_programs_status`, `ix_reports_status`, `ix_refresh_tokens_family_id`, `ix_refresh_tokens_expires_at` |

The names come from `NAMING_CONVENTION` in `backend/app/core/Base.py`. Fixed names matter for migrations, which have to name what they drop.

**A foreign key without an index is easy to overlook,** because everything works as long as the table is small. Hardly any query searches for `duplicate_of_id`. But whenever a report is deleted, PostgreSQL has to find the reports that point to it, and without the index it reads the whole table for each one. Deleting a program with 2,000 of 50,000 reports takes about 17 seconds that way, and the [deadline for a statement](./ARCHITECTURE.md#connection-pooling) ends it before that. With the index it takes a fraction of a second. A test in `backend/tests/postgres/test_migrations.py` fails for every foreign key that has none.

### Query Performance

**Slow:** loads every report and throws most of them away

```python
reports = (await session.scalars(select(Report))).all()
new_reports = [report for report in reports if report.status == ReportStatus.NEW]
```

**Fast:** the database filters, and the index tells it where to look

```python
stmt = select(Report).where(Report.status == ReportStatus.NEW)
new_reports = (await session.scalars(stmt)).all()
```

`EXPLAIN ANALYZE` shows what PostgreSQL does. In a table with 100,000 reports, of which 2,000 are new:

```sql
EXPLAIN ANALYZE SELECT * FROM reports WHERE status = 'new';
-- Index Scan using ix_reports_status on reports

EXPLAIN ANALYZE SELECT * FROM reports WHERE status = 'resolved';
-- Seq Scan on reports
```

The second one is not a mistake. When nearly all rows match, reading the table from start to end is cheaper than going through the index. An index on a column with few values helps when the query asks for the rare ones.

Tables that keep growing are loaded in pages. The routes that list programs, reports and users take `page` and `size`, and a size above `PAGINATION_MAX_SIZE` (100) is refused with a 422. The route for the comments on a report takes `page` only and returns 20 at a time, because each of them can be long.

The long texts of programs and reports are not part of any list. They stay in the database until somebody opens the program or the report, see [SECURITY.md](./SECURITY.md#length-limits). `Program.excerpt` is calculated by the database with `substr`, so that the start of a description can be listed without the rest.

---

## Migrations

### Why Alembic?

The models describe the schema a new database gets. A database that already holds data has to be changed step by step, and each step is a migration: a Python file with an `upgrade()` and a `downgrade()`. Alembic keeps the number of the last step in the database and runs the ones that are missing.

### Creating Migrations

```python
# 1. Change a model
class User(Base, UUIDMixin, TimestampMixin):
    github_username: Mapped[str | None] = mapped_column(String(39), default = None)
```

```bash
# 2. Generate the migration
just migration "Add GitHub username"
```

```python
# 3. Review it: backend/alembic/versions/<date>_<time>_add_github_username.py
def upgrade() -> None:
    op.add_column('users', sa.Column('github_username', sa.String(length=39), nullable=True))

def downgrade() -> None:
    op.drop_column('users', 'github_username')
```

```bash
# 4. Apply it
just migrate head
```

These recipes run Alembic in the backend container of the development stack, so start it with `just dev-start` first. The new file belongs to you, not to root. There is no recipe for production: the backend image runs `alembic upgrade head` each time it starts.

The recipes that end in `-local` do the same without Docker. They take `DATABASE_URL` and `SECRET_KEY` from the environment.

### Migration Best Practices

1. **Always review generated migrations** - Alembic may not detect everything. It compares columns but not the members of an enum, so a new role in Python needs a hand-written `ALTER TYPE userrole ADD VALUE`
2. **Test the way back** - Ensure `downgrade()` works. Dropping a table leaves its enum types behind, and the next upgrade fails unless `downgrade()` drops them too
3. **Watch large tables** - Creating an index blocks writes to the table until it is done
4. **Use migrations for data as well** - A new rule needs data that follows it

**Example: a new column that every row needs**

```python
def upgrade() -> None:
    op.add_column('users', sa.Column('locale', sa.String(length=5), nullable=True))
    op.execute("UPDATE users SET locale = 'en'")
    op.alter_column('users', 'locale', nullable=False)
```

Adding the column as `NOT NULL` right away fails on every database that already has users.

**Example: a new rule that existing rows break.** The constraint for one reward tier per severity cannot be created while a program has two. The migration deletes all but the latest first:

```python
def upgrade() -> None:
    op.execute(
        """
        DELETE FROM reward_tiers older USING reward_tiers newer
        WHERE older.program_id = newer.program_id
            AND older.severity = newer.severity
            AND (older.created_at, older.id) < (newer.created_at, newer.id)
        """
    )
    op.create_unique_constraint(...)
```

**Stop when the data leaves a choice.** The migration that puts emails into lowercase ends with an error if two accounts differ only by letter case, and it names them. Merging them would hand one account to the owner of the other, and one of them may have been created for exactly that purpose. Rename or delete the wrong one, then run the migration again.

### Testing Migrations

Most tests run on SQLite with tables built from the models. They never touch a migration, and SQLite has no enum types or row locks. The tests in `backend/tests/postgres` cover that part. They run every migration up, down and up again, and they are skipped unless `TEST_DATABASE_URL` names a PostgreSQL server:

```bash
cd backend
TEST_DATABASE_URL=postgresql+asyncpg://postgres:PASSWORD@localhost:4420/postgres \
    uv run --extra dev pytest tests/postgres
```

Each test creates its own database and drops it again. The server from `just dev-up` listens on port 4420, and its password is `POSTGRES_PASSWORD` in `.env`.

---

## Common Queries

`session.scalars` returns the objects of a `SELECT`, and `session.scalar` the first one or `None`.

### Active Programs

```python
stmt = (
    select(Program)
    .where(
        Program.status == ProgramStatus.ACTIVE,
        Program.visibility == ProgramVisibility.PUBLIC,
    )
    .order_by(Program.created_at.desc())
    .limit(20)
)
programs = (await session.scalars(stmt)).all()
```

### Latest Comments on a Report

```python
stmt = (
    select(Comment)
    .where(Comment.report_id == report_id)
    .order_by(Comment.created_at.desc())
    .limit(20)
)
comments = (await session.scalars(stmt)).all()
```

### Number of Reports by Status

```python
stmt = (
    select(Report.status, func.count())
    .where(Report.program_id == program_id)
    .group_by(Report.status)
)
counts = dict((await session.execute(stmt)).all())
```

### Inbox of a Company

```python
stmt = (
    select(Report)
    .join(Program, Report.program_id == Program.id)
    .where(Program.company_id == user_id)
    .order_by(Report.created_at.desc())
    .limit(20)
)
reports = (await session.scalars(stmt)).all()
```

### Duplicates of a Report

```python
stmt = select(Report).where(Report.duplicate_of_id == report_id)
duplicates = (await session.scalars(stmt)).all()
```

---

## Conclusion

Key takeaways:

1. **UUID v7** - IDs that cannot be guessed and still sort by time
2. **Enum values** - Store the value, so names can change
3. **Constraints and locks** - The app checks first for a good message, the database decides
4. **Calculated values** - What can be derived is not stored
5. **Indexes** - For foreign keys, unique values, and frequent filters
6. **Migrations** - The schema of a running system changes in small steps that can be undone

For more information:
- System architecture: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Design patterns: [PATTERNS.md](./PATTERNS.md)
- Security features: [SECURITY.md](./SECURITY.md)
- Hands-on tutorial: [GETTING-STARTED.md](./GETTING-STARTED.md)
