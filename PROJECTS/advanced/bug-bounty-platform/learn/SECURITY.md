# Security Features Explained

This document explains how the Bug Bounty Platform protects accounts, reports and itself, which attacks each part is meant for, and where the limits are.

---

## Table of Contents

1. [Security Overview](#security-overview)
2. [Authentication](#authentication)
3. [Authorization](#authorization)
4. [Password Security](#password-security)
5. [Token Security](#token-security)
6. [Input Validation](#input-validation)
7. [Rate Limiting](#rate-limiting)
8. [Common Vulnerabilities Prevented](#common-vulnerabilities-prevented)
9. [Security Best Practices](#security-best-practices)

---

## Security Overview

A request passes several checks, in this order, before it changes anything:

```
┌──────────────────────────────────────────────────────────┐
│  1. Rate limit                                           │
│     - 100 req/min for each route                         │
│     - Counted per account or IP address                  │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  2. Authentication                                       │
│     - Signed access token, valid for 15 minutes          │
│     - Account still exists, is active, and has not       │
│       ended its sessions since                           │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  3. Role                                                 │
│     - Only for the admin panel                           │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  4. Input validation                                     │
│     - Types, lengths and formats                         │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  5. Ownership                                            │
│     - Is this program or report yours?                   │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  6. Storage                                              │
│     - Passwords as Argon2id hashes                       │
│     - Refresh tokens as SHA-256 hashes                   │
│     - Constraints that hold whatever the app does        │
└──────────────────────────────────────────────────────────┘
```

A stranger who sends nonsense gets a 429 or a 401 and learns nothing about the rules behind it. Only a body that is not JSON at all is refused earlier.

Login, sign-up and password changes have a stricter limit of 20 requests per minute, and it counts last. It is there to protect the expensive password hashing, and a request with a mistake in it never gets that far.

**Defense in depth:** Each check assumes that the ones before it can fail.

---

## Authentication

### Access Tokens

The access token is a JWT, a signed piece of JSON:

```json
{
  "sub": "018d3f54-8c3a-7000-a234-56789abcdef0",  // ID of the user
  "type": "access",
  "token_version": 0,  // has to match the user in the database
  "iat": 1704122556,  // issued at
  "exp": 1704123456  // expires 15 minutes later
}
```

The client sends it with every request:

```
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

**What the signature is for:** Nobody can write a token for somebody else's ID without `SECRET_KEY`. The content is not secret, anyone who has the token can read it.

**What the signature cannot do:** It proves what was true when the token was issued. The account may have been deleted, suspended, or stripped of its admin role since. `get_current_user` in `backend/app/core/dependencies.py` therefore loads the user on every request, a lookup by primary key. The role is not in the token for the same reason: a role that was taken away is gone with the next request.

### Two-Token System

| | Access token | Refresh token |
|---|---|---|
| Valid for | 15 minutes | 7 days, once |
| Format | JWT | 32 random bytes |
| Sent | In the `Authorization` header of every request | As a cookie, used by `/auth/refresh` and `/auth/logout` |
| Kept by the browser | In memory, scripts of the page can read it | In an `HttpOnly` cookie, scripts cannot read it |
| Kept by the server | Not at all | As a hash in `refresh_tokens` |

**Why two?** The token that travels with every request and that scripts can reach should not be worth much. The one that is worth a week should be out of their reach. Injected code can use the session while the page is open, but it cannot take it home.

The frontend never writes the access token to `localStorage`. After a reload it has none and gets a new one with the cookie.

### Login Flow

```
┌──────────────────────────────────────────────────────────┐
│  1. POST /api/v1/auth/login                              │
│     - A form with username (the email) and password      │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  2. Verify password (Argon2id)                           │
│     - The same work if the account does not exist        │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  3. Generate access token (JWT)                          │
│     - Signed with SECRET_KEY                             │
│     - Expires in 15 minutes                              │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  4. Generate refresh token                               │
│     - 32 random bytes                                    │
│     - SHA-256 hash stored in DB                          │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  5. Return both tokens                                   │
│     - access_token in the body                           │
│     - refresh_token as an HttpOnly cookie                │
└──────────────────────────────────────────────────────────┘
```

**On the wire:**

```http
POST /api/v1/auth/login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=user%40example.com&password=ValidPass123
```

```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=Pdy8_hNd...; HttpOnly; Max-Age=604800; Path=/; SameSite=strict; Secure

{
  "access_token": "eyJhbGciOiJI...",
  "token_type": "bearer",
  "user": { "id": "...", "email": "user@example.com", "role": "user", ... }
}
```

OAuth2 defines login as a form with a field called `username`, and the interactive API documentation can log in because the route follows it. JSON gets a 422. `Secure` is left out while `ENVIRONMENT` is `development`.

**The core of `AuthService.authenticate`** in `backend/app/auth/service.py`:

```python
user = await UserRepository.get_by_email(self.session, address) if address else None
hashed_password = user.hashed_password if user else None

is_valid, new_hash = await verify_password_with_timing_safety(password, hashed_password)
if not is_valid or user is None:
    raise InvalidCredentials()

user = await UserRepository.lock(self.session, user.id)
if user is None or user.hashed_password != hashed_password:
    raise InvalidCredentials()

if not user.is_active:
    raise InvalidCredentials()
```

- `verify_password_with_timing_safety` also runs for an address without an account, see [Timing-Safe Verification](#timing-safe-verification)
- Every failure looks the same from outside, including a suspended account
- The user is read again after the slow check. Somebody may have changed the password in the meantime, and the old one must not open a session after that

### Token Refresh Flow

```
┌──────────────────────────────────────────────────────────┐
│  1. Access token expires (after 15 min)                  │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  2. Browser sends the refresh_token cookie               │
│     POST /api/v1/auth/refresh                            │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  3. Verify refresh token                                 │
│     - Hash token and find its account in DB              │
│     - Lock the account, then read the token              │
│     - Check not revoked                                  │
│     - Check not expired                                  │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  4. Token rotation                                       │
│     - Mark old refresh token as revoked                  │
│     - Create new refresh token in the same family        │
│     - Store new hash in DB                               │
└────────────────────────┬─────────────────────────────────┘
                         │
┌────────────────────────▼─────────────────────────────────┐
│  5. Return new tokens                                    │
│     - access_token in the body                           │
│     - refresh_token as an HttpOnly cookie                │
└──────────────────────────────────────────────────────────┘
```

The route takes no body. A refresh token anywhere but in the cookie is ignored, and the answer is a 401.

**Why rotate refresh tokens?**
- Each refresh token is single-use
- A copy is worthless once its owner has refreshed
- A second use of the same token shows that two parties hold it

**Why lock the account?**

Two requests can send the same token at the same moment. If both read it before either one revokes it, both get a new token. `AuthService.refresh_tokens` locks the user row first and reads the token after that, so the second request waits and then finds the token revoked.

Login, logout and password change lock the same row. A session cannot appear while another request is ending all sessions of the account.

### Token Rotation Attack Detection

**Scenario:** Attacker steals refresh token

```
10:00  Attacker copies token A
10:05  Attacker refreshes with A and gets B. A is revoked
10:15  The user's browser refreshes with A: reuse detected
10:15  A and B belong to one family, so B is revoked too
```

**Detection mechanism:**

```python
if stored_token.is_revoked:
    if not stored_token.was_just_revoked:
        await RefreshTokenRepository.revoke_family(
            self.session,
            stored_token.family_id
        )
        await self.session.commit()
    raise TokenRevokedError()
```

Every login starts a family, and each token a refresh creates stays in it. Revoking the family ends the session for the attacker and for the user, who has to log in again. Sessions on other devices are other families and go on. An access token that was already handed out works until it expires, which takes 15 minutes at most by default.

**Why commit before raising?** An exception rolls back everything the request has written. Without the commit the family would be alive again as soon as the client got its 401.

**Why does the family survive when the token was only just revoked?** All tabs of a browser share one cookie. When two of them refresh at the same moment, the slower one arrives with a token that was revoked a moment ago. That is not theft. For `TOKEN_REUSE_GRACE_SECONDS` (10) after a token was revoked, using it again is refused but does not end the session. The price is that theft goes unnoticed if the attacker and the user refresh with the same token within those ten seconds.

The frontend avoids the situation where it can. `refreshInTurn` in `frontend/src/core/api/api.config.ts` holds a browser lock during a refresh, so the tabs go one after the other.

### Token Versioning

**Problem:** An access token is not stored anywhere, so there is nothing to delete when it has to stop working.

**Solution:** The user has a version number, and every access token carries a copy of it. `get_current_user` compares the two:

```python
user = await UserRepository.get_by_id(db, user_id)

if user is None:
    raise TokenError()

if payload.get("token_version") != user.token_version:
    raise TokenRevokedError()
```

Adding 1 to `users.token_version` makes all access tokens of the account invalid at once. That happens when the user changes the password and when the user logs out of all devices.

A normal logout does not raise it, because the other devices of the user would have to refresh as well. It revokes the refresh tokens of its own session. The browser forgets the access token, but a copy of it works until it expires.

**Refresh tokens need their own step.** They carry no version, and a refresh hands out an access token with the current one. If a password change only raised the version, whoever holds a stolen refresh cookie could simply refresh. `RefreshTokenRepository.end_all_sessions` is therefore the only place that raises it, and it revokes the refresh tokens as well:

```python
user.token_version += 1
result = await session.execute(
    update(RefreshToken).where(
        RefreshToken.user_id == user_id,
        RefreshToken.is_revoked == False,
    ).values(is_revoked = True, revoked_at = datetime.now(UTC))
)
```

Nobody can forget one half of it. Logging out everywhere calls it, and so does `UserService.change_password`:

```python
hashed = await hash_password(new_password)

current = await UserRepository.lock(self.session, user.id)
if current is None or current.token_version != token_version:
    raise TokenRevokedError()

await UserRepository.update_password(self.session, current, hashed)
await RefreshTokenRepository.end_all_sessions(self.session, current.id)
```

`token_version` is the number the user had when the request came in. The user is read again after the slow hashing, as in the login. Somebody who knows the old password could otherwise send a change of their own at the same moment and replace the new password a moment after it was set.

The route then opens a new session for the device that made the change, so only the other devices have to log in again.

---

## Authorization

### Role-Based Access Control (RBAC)

**Roles:**
- `USER` - Every new account. It can submit reports, create programs and triage the reports to its own programs
- `COMPANY` - Marks the account of a company. It has the same rights as `USER`
- `ADMIN` - Platform admin (can access admin panel)

A fourth value, `UNKNOWN`, stands for a role in the database that this version of the app does not know. It never opens the admin panel, and no request can give it to an account. The admin panel shows it and leaves it alone until an admin picks another role.

**The first admin** is the account that signs up with the address in `ADMIN_EMAIL`. This works only while there is no admin yet. From then on, admins appoint each other in the admin panel. Addresses are not verified, so sign up with this one before anybody else can reach the site.

**The last admin** cannot be deleted, suspended or demoted, not even by themselves. The request gets a 409. `UserRepository.lock_active_admins` locks all admins while it counts them, because two admins who remove each other at the same moment would otherwise both still see the other one.

**Implementation** in `backend/app/core/dependencies.py` and `backend/app/admin/routes.py`:

```python
class RequireRole:
    def __init__(self, *allowed_roles: UserRole) -> None:
        self.allowed_roles = allowed_roles

    async def __call__(
        self,
        user: Annotated[User, Depends(get_current_active_user)],
    ) -> User:
        if user.role not in self.allowed_roles:
            raise PermissionDenied(...)
        return user

AdminOnly = Annotated[User, Depends(RequireRole(UserRole.ADMIN))]

@router.get("/stats")
async def get_platform_stats(
    admin_service: AdminServiceDep,
    _: AdminOnly,
) -> PlatformStatsResponse:
    return await admin_service.get_platform_stats()
```

FastAPI resolves `AdminOnly` before it calls the route. Without the role, the function never runs.

### Resource Ownership

A role says what kind of user somebody is. It does not say whether this program is theirs. The services check that after loading the program, with `require_owner` in `backend/app/program/service.py`:

```python
program = require_visible(program, user, str(program_id))
if program.company_id != user.id:
    raise NotProgramOwner()  # 403
return program
```

`require_visible` comes first and answers with a 404 to whoever may not even [know the program](#program-visibility). A 403 only goes to somebody who can open it anyway.

Admins get the same 403 here. They have routes of their own under `/api/v1/admin`, so an admin who uses the site like everybody else cannot change somebody's program by accident.

**Authorization matrix:**

| Action | USER and COMPANY | ADMIN |
|--------|------------------|-------|
| Submit report (active programs of others that they can see) | Yes | Yes |
| Create program | Yes | Yes |
| Read report | As its researcher or the owner of the program | The same, and a list of all reports |
| Triage report | Own programs | Own programs, and an override for all others |
| Delete program | Own programs | All programs |
| Look up an account by ID | Own account | All accounts |
| View admin panel | No | Yes |

The admin override (`PATCH /api/v1/admin/reports/{id}`) may set any status. Triage has to follow the workflow in [DATABASE.md](./DATABASE.md#reports).

**One forgotten line opens a route.** `backend/tests/integration/test_access.py` has a table with every route and what each kind of visitor gets there: nobody, a stranger, the researcher, the owner, an admin, a suspended account. A route that is missing in the table fails the tests, so a new one cannot be added without this decision.

**An ID is not a permission.** Report and program responses contain the IDs of researchers and companies. If any signed-in user could look up an account by its ID, each of these IDs would lead to an email address. `UserService.get_visible_user` answers 404 to everyone but the owner and admins, the same as for an account that does not exist.

### Program Visibility

A draft can hold internal host names long before the company is ready to publish them. `Program.is_visible_to` decides who sees a program:

```python
def is_visible_to(self, viewer: User | None) -> bool:
    if viewer is not None and (viewer.id == self.company_id
                               or viewer.role == UserRole.ADMIN):
        return True

    return (
        self.status != ProgramStatus.DRAFT
        and self.visibility != ProgramVisibility.INVITE_ONLY
    )
```

| Program | In the public list | Who can open it |
|---------|--------------------|-----------------|
| Public | While it is active | Everyone |
| Private | No | Everyone who has the link |
| Invite only | No | Owner and admins |
| Any draft | No | Owner and admins |

Every route that takes a program applies this rule, whether it reads the program, changes it, lists its reports or sends one. There are no invitations yet, so an invite only program is closed to all researchers.

**The refusal must not confirm that the program exists.** `require_visible` in `backend/app/program/service.py` answers the same for a hidden program and for one that is not there: 404 to a signed-in user and 401 to an anonymous visitor. That has to hold for all routes. A `DELETE` that says 403 for a draft and 404 for a random ID gives away what the `GET` keeps to itself. The 401 is there for the owner. The frontend keeps the access token in memory only, so the first request after a page reload is anonymous. It refreshes the session on a 401 and repeats the request, but a 404 would be the final answer. One hint remains: slugs are unique, so creating a program with a taken slug fails with a 409.

---

## Password Security

### Argon2id Hashing

A password hash is for the day the database leaks. Until then the rate limit stops guessing, after that only the price of a guess does.

| Algorithm | Made for | Price of a guess |
|-----------|----------|------------------|
| MD5, SHA-256 | Checksums | Almost nothing, a graphics card tries billions per second |
| bcrypt | Passwords | Computing time |
| Argon2id | Passwords | Computing time and 64 MiB of memory |

Memory is what makes the difference. A graphics card has thousands of cores but not 64 MiB for each of them.

**Implementation:**

```python
password_hasher = PasswordHash.recommended()
password_threads = ThreadPoolExecutor(max_workers = PASSWORD_HASHING_THREADS)

async def run_in_password_thread(operation, *args):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(password_threads, operation, *args)

async def hash_password(password: str) -> str:
    return await run_in_password_thread(password_hasher.hash, password)
```

**Why threads of their own?** Hashing takes long enough to stall every other request if it runs on the event loop, so it belongs in a thread. But each hash also holds 64 MiB while it runs. The shared pool of asyncio has up to 32 threads, which makes 2 GiB in every worker process, while the backend container may use 1 GiB for all four workers. A burst of 20 sign-ups would be enough for the kernel to kill them. With one password thread per worker (`PASSWORD_HASHING_THREADS`), hashing needs at most 256 MiB and the other requests wait their turn.

**Hash format:**

```
$argon2id$v=19$m=65536,t=3,p=4$salt$hash
│         │    │       │   │
│         │    │       │   └─ Parallelism (4 threads)
│         │    │       └─ Time cost (3 iterations)
│         │    └─ Memory cost (64 MiB)
│         └─ Version 19
└─ Algorithm (argon2id)
```

The settings are part of each hash, so they can be raised later. Login notices a hash with old settings and replaces it, because that is the one moment when the password is known.

### Timing-Safe Verification

**Vulnerable code:**

```python
user = await UserRepository.get_by_email(session, email)
if user is None:
    raise InvalidCredentials()  # Skips the expensive part

if not await verify_password(password, user.hashed_password):
    raise InvalidCredentials()
```

Both failures give the same answer, but not after the same time. Argon2 takes tens of milliseconds and the early return takes next to none. Whoever sends a list of addresses and watches the clock learns which of them have an account, and on a platform for vulnerability reports that is worth something.

**Secure code**, from `backend/app/core/security.py`:

```python
DUMMY_HASH = password_hasher.hash("dummy_password_for_timing_attack_prevention")

async def verify_password_with_timing_safety(
    plain_password: str,
    hashed_password: str | None,
) -> tuple[bool, str | None]:
    if hashed_password is None:
        await run_in_password_thread(password_hasher.verify, plain_password, DUMMY_HASH)
        return False, None
    return await verify_password(plain_password, hashed_password)
```

An unknown address now costs one hash as well. Comparing a password with a hash needs no such care, because Argon2 does the same work for a right and a wrong one.

Sign-up cannot hide it: an address that is taken gets a 409. The [rate limit](#rate-limiting) keeps that from being used for long lists.

### Password Requirements

**Enforced via Pydantic, with types from `backend/app/core/field_types.py`:**

```python
def require_password_strength(password: str) -> str:
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain at least one uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError("Password must contain at least one lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one digit")
    return password

ExactPassword = Annotated[str,
                          StringConstraints(
                              strip_whitespace = False,
                              max_length = PASSWORD_MAX_LENGTH,
                          )]

NewPassword = Annotated[ExactPassword,
                        StringConstraints(min_length = PASSWORD_MIN_LENGTH),
                        AfterValidator(require_password_strength)]
```

**Requirements:**
- Minimum 8 characters
- Maximum 128 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit

Sign-up, password changes and accounts created by an admin all use `NewPassword`, so there is no weaker way in. `newPasswordSchema` in `frontend/src/api/types/auth.types.ts` repeats the rules, so the forms can name the broken one without asking the server.

**Passwords are never trimmed.** The request schemas remove spaces at both ends of every other text field. Login receives the password exactly as it was typed, so a password that was trimmed at sign-up would never match again.

---

## Token Security

### Storing Refresh Tokens

The database never sees the token. `create_refresh_token` in `backend/app/core/security.py` returns the token for the cookie and the hash for the table:

```python
raw_token = secrets.token_urlsafe(32)
token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
```

Whoever gets a copy of the database, from a backup for example, holds hashes. The refresh route hashes what it receives, so a hash sent as a token leads nowhere.

**Why SHA-256 here and Argon2 for passwords?** Passwords are short and people reuse them, so guessing has to be expensive. A token is 32 random bytes. No computer guesses that, however fast the hash is, and a fast hash keeps the refresh route cheap.

### JWT Secret Key

**Generate strong secret:**

```bash
openssl rand -hex 32
```

`just setup` runs this and writes the result to `SECRET_KEY` in `.env`. The key in `.env.example` is blank, and the backend does not start without one.

**Requirements:**
- At least 32 characters, which the settings enforce
- Random (`openssl rand` or the `secrets` module, not `random`)
- Never committed to Git

**Keep throwaway keys out of production.** A key that is written in a repository, a test or a tutorial is public. Start such keys with `dev-only` and the settings refuse them unless `ENVIRONMENT=development`:

```python
secret_key = self.SECRET_KEY.get_secret_value()
if (secret_key.startswith(DEVELOPMENT_KEY_PREFIX)
        and self.ENVIRONMENT != Environment.DEVELOPMENT):
    raise ValueError(...)
```

**If the key is compromised,** the attacker can sign a token for any account whose ID and version they know, admins included. Replace the key and restart the backend. Every access token stops working at once. Refresh tokens are not signed and stay valid, so the browsers get new access tokens without a login.

### Token Expiration

**Access token: 15 minutes** (`ACCESS_TOKEN_EXPIRE_MINUTES`, 5 to 60)
- The time a copied token stays useful after a normal logout
- Shorter means more refreshes, longer means a longer window

**Refresh token: 7 days** (`REFRESH_TOKEN_EXPIRE_DAYS`, 1 to 30)
- Every refresh starts the 7 days again, so an active user stays signed in
- A user who stays away for 7 days has to log in

**Expired refresh tokens are deleted.** Every refresh adds a row, up to 96 a day for one session. `RefreshTokenRepository.create_token` removes the expired rows of the same user before it adds a new one, so the table does not grow forever and needs no cleanup job. Revoked rows stay until they expire, because a second use of such a token is how theft gets noticed.

---

## Input Validation

### Request Schemas

Every request body is a Pydantic model. FastAPI builds it before it calls the route, so the code behind it only ever sees data that follows the rules. From `backend/app/program/schemas.py`:

```python
class ProgramCreate(BaseSchema):
    name: str = Field(min_length = 1, max_length = PROGRAM_NAME_MAX_LENGTH)
    slug: ProgramSlug
    description: str | None = Field(
        default = None,
        max_length = PROGRAM_DESCRIPTION_MAX_LENGTH
    )
    rules: str | None = Field(default = None, max_length = PROGRAM_RULES_MAX_LENGTH)
    response_sla_hours: int = Field(
        default = RESPONSE_SLA_HOURS_DEFAULT,
        ge = RESPONSE_SLA_HOURS_MIN,
        le = RESPONSE_SLA_HOURS_MAX
    )
    visibility: ProgramVisibility = ProgramVisibility.PUBLIC
```

`BaseSchema` adds two rules for all of them. It removes spaces at both ends of a text, so a name of three spaces is empty and gets refused. And it refuses the NUL character, which PostgreSQL cannot store.

**The rules have to match the database.** Whatever the schema lets through and the column refuses ends in a 500: a text that is too long, a number above 2,147,483,647, a missing value. `backend/tests/unit/test_schemas.py` compares every field with its column.

**Changes with `PATCH` know three cases:**

| The body contains | What happens |
|-------------------|--------------|
| `{"description": "New"}` | The value is replaced |
| `{}` | The value stays |
| `{"description": null}` | The value is removed. Fields that need one, such as the name, answer with a 422 |

**What validation is not for:** A title may contain quotes and angle brackets, and both are perfectly valid text. SQL injection and cross-site scripting are prevented where the text is used, see [below](#common-vulnerabilities-prevented).

### Error Responses

```http
HTTP/1.1 422 Unprocessable Entity

{
  "detail": [
    {
      "loc": ["body", "password"],
      "msg": "Password must contain at least one uppercase letter",
      "type": "value_error"
    }
  ]
}
```

The answer names the field and the rule, but not the value. FastAPI would send the rejected input back, and here that is a password somebody nearly uses. `validation_exception_handler` in `backend/app/factory.py` leaves it out.

### Length Limits

Limits are constants in `backend/app/core/constants.py`, shared by the models and the schemas:

```python
EMAIL_MAX_LENGTH = 320
FULL_NAME_MAX_LENGTH = 255
PROGRAM_NAME_MAX_LENGTH = 255
PROGRAM_SLUG_MAX_LENGTH = 100
REPORT_TITLE_MAX_LENGTH = 500
REPORT_DESCRIPTION_MAX_LENGTH = 50000
REPORT_STEPS_MAX_LENGTH = 50000
REPORT_IMPACT_MAX_LENGTH = 10000
COMMENT_MAX_LENGTH = 20000
```

Long texts are stored in `Text` columns, which have no limit of their own, so the schema is the only place that can refuse them.

The forms have copies of these numbers in `frontend/src/config.ts`, so that a field can say what is wrong before anything is sent. That is a service for the user and no protection. The rules for a slug are copied as well, because no page asks for an address that a program cannot have. `backend/tests/unit/test_frontend_limits.py` fails when a copy differs.

**A limit for each text is not enough.** An answer with many of them adds them up, and the backend holds several copies while it builds the answer. All four workers share 1 GiB, so a few such answers at the same moment would get a worker killed. The number of texts in an answer is therefore limited too:

| Answer | What keeps it small |
|--------|---------------------|
| Lists of programs and reports | They contain no long text, only the first 300 characters of the description of each program (`PROGRAM_EXCERPT_LENGTH`) |
| Comments on a report | They come 20 at a time (`COMMENTS_PER_PAGE`), the newest first |
| A program with its scope | It has at most 200 assets (`PROGRAM_ASSETS_MAX`) |

The lists do not even load the texts, because what is loaded takes up memory whether it is sent or not. All of their queries use the options from `summary` in `ProgramRepository` or `ReportRepository`:

```python
@classmethod
def summary(cls) -> list[ORMOption]:
    return [
        defer(Program.description, raiseload = True),
        defer(Program.rules, raiseload = True),
    ]
```

`raiseload` turns an attempt to read such a column anyway into an error.

The same thought applies to the size of a page. `size` stops at 100, however many rows the client would like.

**Requests need a limit as well.** JSON grows when it is parsed: the two characters `{}` become an object of 64 bytes. nginx refuses every body over 1 MB (`client_max_body_size`), and a report with the longest texts stays below that.

### One Account per Email Address

`Bob@Example.com` and `bob@example.com` are the same mailbox at practically every provider. If they were two accounts, a stranger could sign up with a different spelling of somebody else's address. `NormalizedEmail` puts every address into lowercase before anything looks at it:

```python
NormalizedEmail = Annotated[EmailStr, AfterValidator(str.lower)]
```

The request schemas and the `ADMIN_EMAIL` setting use this type, and login passes the name it receives through the same validator. The database backs it up with a unique index and `CHECK (email = lower(email))`.

---

## Rate Limiting

### Why Rate Limiting?

**Attacks prevented:**
- Brute-force password guessing
- API abuse (scraping, spam)
- DoS attacks with expensive requests

**Implementation:**

```python
from slowapi.util import get_remote_address

limiter = AppLimiter(  # A slowapi Limiter with apply_default
    key_func = get_identifier,  # Whose requests are counted together
    key_style = "endpoint",  # Which requests: all URLs of one route
    storage_uri = f"shared+{settings.REDIS_URL}",  # All workers count in Redis
    default_limits = [settings.RATE_LIMIT_DEFAULT],
)

app = FastAPI(dependencies = [Depends(limiter.apply_default)])

@router.post("/login")
@limiter.limit(settings.RATE_LIMIT_AUTH, key_func = get_remote_address)
async def login(...):
    ...
```

**Which limit applies:**
- `RATE_LIMIT_DEFAULT` counts each route and each client separately. 100 requests for the program list use up the quota of that route, not the one of the report list
- `RATE_LIMIT_AUTH` replaces it on login, sign-up and password changes. These routes run Argon2, so each request costs the server far more than it costs the client

**Why a dependency?** slowapi comes with `SlowAPIMiddleware` for the default limit, but the middleware only finds routes that are listed on the app object itself. In the FastAPI version of this project, routes added with `include_router` are not in that list and pass without being counted. A dependency of the app runs for every route, wherever it was declared. The only pages it does not reach are those that FastAPI adds by itself: `/docs`, `/redoc` and `/openapi.json`. They contain nothing secret and ask no database, and nginx limits them like everything under `/api`.

**Why count by route and not by URL?** Slugs and IDs are part of the URL. With a counter for each URL, somebody who tries out a thousand program slugs starts a thousand counters and never reaches a limit.

**Configuration:**

```bash
# .env
RATE_LIMIT_DEFAULT=100/minute
RATE_LIMIT_AUTH=20/minute
```

**Response when rate limited:**

```http
HTTP/1.1 429 Too Many Requests
X-RateLimit-Limit: 20
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1704123456.392395
Retry-After: 59

{
  "detail": "Rate limit exceeded: 20 per 1 minute",
  "type": "RateLimitExceeded"
}
```

slowapi has a handler of its own, which answers with a different shape. `rate_limit_exception_handler` in `backend/app/factory.py` replaces it, so a client can read this error like [all others](./ARCHITECTURE.md#errors).

**When Redis is down,** every worker counts for itself, so four workers allow up to four times as many requests until Redis is back. `SharedStorage` in `backend/app/core/rate_limit.py` holds the counters and decides who counts:

- **Nobody waits for long.** A Redis that accepts connections and never answers is worse than one that refuses them, because every request would hang in the limiter. A container that was stopped is gone from the name service too, and the lookup can take many seconds to say so. Nothing can interrupt it, so a thread asks Redis, and the request waits for `REDIS_TIMEOUT_SECONDS` (1) at most. The first request without an answer is counted in memory, and the ones after it do not ask
- **No visitor finds out whether Redis is back.** One thread asks every `REDIS_RETRY_SECONDS` (5). It does not send a ping but counts, because a Redis without free memory answers the one and refuses the other
- **Nobody gets a new quota.** A worker remembers the last count that Redis has told it, and goes on from there

The log has one line when it begins, `redis_lost` with the reason, and `redis_back` when it is over.

### Per-User Rate Limiting

**Signed-in users are counted by account, everyone else by address:**

```python
def get_identifier(request: Request) -> str:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        with contextlib.suppress(jwt.InvalidTokenError):
            return f"user:{decode_access_token(token)['sub']}"

    return get_remote_address(request)
```

People behind one address, in an office for example, do not use up each other's quota that way.

**The key must be something the client cannot choose.** Anyone can write a token with a random user ID in it, and each new ID would come with a fresh quota. `decode_access_token` checks the signature first, so a made-up token counts for nothing and the address is used.

**Login and sign-up always count by address.** Someone who guesses passwords can sign up for many accounts. If a valid token changed the key, each of those accounts would add 20 more guesses per minute.

**Password changes count by account.** The request contains the current password, so whoever has got hold of an access token could guess it from many addresses.

### The Address Behind a Proxy

The backend only ever talks to nginx, so the address of its connection is always nginx's. Counting by that address puts all visitors into one quota, and 20 bad logins by anyone lock out everyone. The visitor's address has to travel in the `X-Forwarded-For` header:

1. A tunnel or TLS proxy adds the visitor's address to the end of the header.
2. nginx takes the last address in the header (`real_ip_header` in `infra/nginx/nginx.prod.conf`). Its own limits use that address too.
3. nginx replaces the header with this one address (`proxy_set_header X-Forwarded-For $remote_addr`).
4. The backend accepts the header because of `FORWARDED_ALLOW_IPS`, and `request.client.host` is the visitor.

Whatever the visitor writes into the header ends up in front of the real address, where nginx does not look. This only holds while nginx is the only way in. `compose.yml` does not publish the backend's port, because a client that reached it directly could pick its own address.

---

## Common Vulnerabilities Prevented

### SQL Injection

**Vulnerable code:**

```python
query = text(f"SELECT * FROM users WHERE email = '{email}'")
result = await session.execute(query)
```

**Attack:**

```
email = nobody' OR '1'='1

SELECT * FROM users WHERE email = 'nobody' OR '1'='1'
```

The input has become part of the statement, and the condition is true for every user.

**Secure code:**

```python
stmt = select(User).where(User.email == email)
result = await session.execute(stmt)
```

SQLAlchemy writes a placeholder (`WHERE users.email = $1`) and hands over the value separately. Whatever it contains, the database treats it as a value. All queries of this project are built like this.

### Cross-Site Scripting (XSS)

A report about cross-site scripting contains cross-site scripting, so this platform receives such input every day.

**Vulnerable code:**

```jsx
<div dangerouslySetInnerHTML={{ __html: comment.content }} />
```

**Secure code:**

```jsx
<div>{comment.content}</div>
```

React puts the value into the page as text. `<script>alert(1)</script>` appears on the screen exactly like that and does not run. The project shows all user input this way and never uses `dangerouslySetInnerHTML`. If you add Markdown one day, its output needs a sanitizer, because Markdown may contain HTML.

**Second line of defense:** `frontend/index.html` sets a Content Security Policy. The page may load scripts from its own origin only, and send requests only there and to GitHub. It is not strict: `'unsafe-inline'` still allows scripts in the page itself, so it limits what injected code can load and where it can send data, but not whether it runs.

### Cross-Site Request Forgery (CSRF)

Another website can make a visitor's browser send requests here, and the browser adds the cookies of this site by itself. The attacker cannot read the answer, but the request has happened.

**Most routes ignore cookies.** They want the access token in the `Authorization` header, which only the frontend can add. A forged request arrives without it and gets a 401.

**Two routes rely on the cookie alone:** `/auth/refresh` and `/auth/logout`. The cookie is therefore set with `SameSite=Strict`, and browsers leave it out of every request that another site has started.

A subdomain is not another site for that rule. See [Secure Defaults](#3-secure-defaults) for what this means for `CORS_ORIGINS`.

### Insecure Direct Object References (IDOR)

**Vulnerable code:**

```python
@router.get("/reports/{report_id}")
async def get_report(report_id: UUID, user: CurrentUser, session: DBSession):
    return await ReportRepository.get_by_id(session, report_id)
```

Everybody who is signed in can read every report whose ID they get hold of. The route knows who is asking and does not use it.

**Secure code**, from `ReportService.require_side`, which every route for a single report calls first:

```python
if report is not None:
    program = await ProgramRepository.get_by_id(self.session, report.program_id)
    if program is not None and user.id in (
            report.researcher_id,
            program.company_id,
    ):
        return report, program
raise ReportNotFound(str(report_id))
```

- Only the two sides of a report can open it. Everybody else gets the same 404 as for a report that does not exist, whatever they try to do with it. The wrong one of the two sides, such as a researcher who tries to triage, gets a 403
- Permission is not always yes or no. The researcher may read the comments, but not the internal notes of the company. `ReportService.list_comments` leaves them out of the query, so the number of comments does not give them away either

---

## Security Best Practices

### 1. Least Privilege

Give everything only the rights it needs:

- `UserCreate` has no `role`, so nobody can sign up as an admin
- The backend and nginx run as normal users in their containers, not as root
- PostgreSQL, Redis and the backend publish no port in production

### 2. Defense in Depth

Rules that must never break are checked twice. The schema refuses a second reward tier for the same severity, and so does a unique constraint. The app looks for the email address before it creates an account, and the database decides if two requests come at the same time.

Encryption in transit is up to the deployment. nginx speaks plain HTTP on `127.0.0.1`, and the tunnel or proxy in front of it adds HTTPS. The database is not encrypted on disk by the project.

### 3. Secure Defaults

**Default to secure, opt-in to insecure:**

```python
# BAD - default allows everything
CORS_ORIGINS = ["*"]

# GOOD - default allows no other origin
CORS_ORIGINS = []
```

The bundled frontend is served from the same origin as the API and needs no entry. The refresh token is a cookie, so a listed origin on the same site, such as another subdomain, can call `/auth/refresh` for whoever is signed in and read the new access token. List only origins you control. The settings refuse `*` as long as `CORS_ALLOW_CREDENTIALS` is on.

### 4. Security Headers

nginx adds them to every response, see `infra/nginx/prod.nginx`:

```nginx
add_header_inherit merge;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-XSS-Protection "1; mode=block" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
```

- `X-Frame-Options` keeps other sites from showing the platform in a frame and tricking visitors into clicking on it
- `nosniff` stops the browser from guessing that a file is a script
- `Referrer-Policy` keeps the path of a report out of the requests that a click on an external link causes
- `X-XSS-Protection` only matters to very old browsers

**`add_header` has a trap.** A `location` that sets one header of its own drops all headers from the level above. Here the pages and the static files set `Cache-Control`, so exactly the responses that need the protection would go out without it. `add_header_inherit merge` keeps both. It needs nginx 1.29.3 or newer. `always` adds the headers to error responses too.

### 5. Error Messages

**Don't leak information in errors:**

```python
# BAD - reveals whether the address has an account
if user is None:
    raise HTTPException(status_code = 404, detail = "User not found")
if not await verify_password(password, user.hashed_password):
    raise HTTPException(status_code = 401, detail = "Invalid password")

# GOOD - one answer, after the same work
is_valid, _ = await verify_password_with_timing_safety(password, hashed_password)
if not is_valid or user is None:
    raise InvalidCredentials()
```

`if user is None or not await verify_password(...)` looks shorter and is wrong. Python skips the second part when the first is true, and the [difference in time](#timing-safe-verification) is back.

### 6. Logging and Monitoring

Worth watching:
- Failed logins, many for one account or many from one address
- Refresh tokens that are used a second time
- Changes to roles

This project does not write such events yet. It only logs what is broken: every error that ends in a 500, a database or a Redis that does not answer, a component that fails its health check, and a stored password hash that cannot be read, which looks like a wrong password to the user. `get_logger` in `backend/app/core/logging.py` returns the logger to start from. In `AuthService.authenticate` it could look like this:

```python
if not is_valid or user is None:
    logger.warning(
        "login_failed",
        user_id = str(user.id) if user else None,
        ip_address = ip_address,
    )
    raise InvalidCredentials()
```

- The line comes after the password check, so it does not bring back the difference in time
- Log the ID and not what was typed. People type their password into the wrong field

### 7. Dependency Security

```bash
# Known vulnerabilities
cd backend && uv audit  # Still experimental
cd frontend && pnpm audit

# Updates within the allowed versions
cd backend && uv lock --upgrade
cd frontend && pnpm update
```

The lockfiles `uv.lock` and `pnpm-lock.yaml` hold exact versions and checksums. The images install exactly those, so an update is always a change that somebody can review. Dependabot proposes them every week.

### 8. Secrets Management

**Never commit secrets to Git.** `.gitignore` excludes every `.env` file. `.env.example` lists the names and leaves the secrets blank.

**Keep them out of logs as well:**

```python
class Settings(BaseSettings):
    model_config = SettingsConfigDict(hide_input_in_errors = True)

    SECRET_KEY: SecretStr = Field(..., min_length = 32)
```

`SecretStr` prints as asterisks. `hide_input_in_errors` keeps the value out of the error message when the settings are refused.

**For larger deployments, use a secret manager** such as AWS Secrets Manager, HashiCorp Vault or Azure Key Vault. It records who has read a secret and makes it easy to replace.

---

## Conclusion

1. **Authentication** - Short access tokens, rotating refresh tokens, a version that ends them all
2. **Authorization** - Roles for the admin panel, ownership for everything else
3. **Password security** - Argon2id, and the same work for unknown accounts
4. **Token security** - Hashes in the database, a cookie that scripts cannot read
5. **Input validation** - Rules that match the database, answers that do not repeat the input
6. **Rate limiting** - Per account or address, with keys the client cannot choose
7. **Known gaps** - No verified email addresses, no log of security events, a permissive Content Security Policy

For more information:
- System architecture: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Design patterns: [PATTERNS.md](./PATTERNS.md)
- Database design: [DATABASE.md](./DATABASE.md)
- Hands-on tutorial: [GETTING-STARTED.md](./GETTING-STARTED.md)
