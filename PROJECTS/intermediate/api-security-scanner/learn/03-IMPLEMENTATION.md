# Implementation Guide

This document walks through the actual code. We'll build key features step by step and explain the decisions along the way.

## File Structure Walkthrough
```
backend/
├── main.py              # Application entry point
├── factory.py           # FastAPI app factory with middleware
├── config.py            # Settings with their defaults, read from the environment
├── core/
│   ├── database.py      # SQLAlchemy engine and session factory, limits for PostgreSQL
│   ├── outage.py        # What a caller reads while the database is away
│   ├── rate_limit.py    # Request limits for each client and route
│   ├── security.py      # Password hashing, JWT creation/validation
│   ├── dependencies.py  # FastAPI dependency for the logged in user
│   └── enums.py         # Type-safe enums for status, severity, test types
├── models/
│   ├── Base.py          # Base model with common fields (id, timestamps)
│   ├── User.py          # User authentication model
│   ├── Scan.py          # Scan metadata model
│   └── TestResult.py    # Individual test results model
├── repositories/
│   ├── user_repository.py         # User database operations
│   ├── scan_repository.py         # Scan database operations
│   └── test_result_repository.py  # Test result database operations
├── routes/
│   ├── auth.py          # Registration and login endpoints
│   └── scans.py         # Scan CRUD endpoints
├── schemas/
│   ├── user_schemas.py        # Pydantic models for user data
│   ├── scan_schemas.py        # Pydantic models for scan data
│   └── test_result_schemas.py # Pydantic models for test results
├── services/
│   ├── auth_service.py  # Authentication business logic
│   └── scan_service.py  # Scan orchestration business logic
├── scanners/
│   ├── base_scanner.py      # Common HTTP logic, retry handling
│   ├── egress.py            # Connections that only lead to public addresses, and end in time
│   ├── rate_limit_scanner.py # Rate limiting detection
│   ├── auth_scanner.py      # Authentication vulnerability detection
│   ├── sqli_scanner.py      # SQL injection detection
│   ├── idor_scanner.py      # IDOR/BOLA detection
│   └── payloads.py          # Attack payloads organized by type
└── tests/
    ├── conftest.py          # SQLite database, API client, two accounts, fake clock and target
    ├── fake_target.py       # Answers the scanners instead of the network
    └── test_*.py            # The scanners and their limits, the API, accounts, outages, deployment
```

## Building Authentication

### Step 1: Password Hashing with Bcrypt

What we're building: Secure password storage that protects user credentials even if the database is compromised.

The code lives in `hash_password` in `backend/core/security.py`:
```python
import bcrypt
from config import settings

def hash_password(password: str) -> str:
    """
    Hash a plain text password using bcrypt
    """
    password_bytes = password.encode("utf-8")  # Convert string to bytes
    salt = bcrypt.gensalt(settings.BCRYPT_ROUNDS)  # Generate random salt, 12 rounds
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")  # Convert bytes back to string for storage
```

**Why this code works:**
- **`encode` and `decode`**: Bcrypt requires byte input, not strings. The encoding/decoding dance converts between Python strings and byte arrays. The hash goes back to a string because SQLAlchemy's `String` column type expects one.
- **`bcrypt.gensalt()`** generates a unique salt for each password. The salt is embedded in the output hash, so you don't store it separately.
- **`bcrypt.hashpw()`** does the actual hashing. With 12 rounds, this intentionally takes about 0.2 seconds. That's the point - makes brute forcing expensive. Every further round doubles the time. The tests set `BCRYPT_ROUNDS` to 4, the least that bcrypt allows, because nobody attacks their passwords.

Bcrypt can only hash 72 bytes, and `hashpw` raises an error for anything longer. `UserCreate` in `schemas/user_schemas.py` therefore refuses such a password at registration. It counts bytes and not characters: 35 letters like `é` take up 70 of them.

The verification function (`verify_password`):
```python
def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plain text password against a hashed password
    """
    password_bytes = plain_password.encode("utf-8", "surrogatepass")
    hashed_bytes = hashed_password.encode("utf-8")

    if len(password_bytes) > BCRYPT_MAX_PASSWORD_BYTES:
        return False

    return bcrypt.checkpw(password_bytes, hashed_bytes)
```

**What's happening:**
1. Convert both inputs to bytes
2. Turn down a password that is too long to belong to any stored hash
3. `bcrypt.checkpw()` extracts the salt from `hashed_bytes` (it's embedded in the hash)
4. Hashes `password_bytes` with that same salt
5. Compares the result - if they match, password is correct

Step 2 keeps a login with a long password from ending in a 500, because `checkpw` raises an error for it just like `hashpw`. In step 1, `surrogatepass` does the same for a password that is not valid Unicode, like `"\ud800"` in JSON. It is a wrong password, and the login has to say so.

`login_user` in `services/auth_service.py` calls this function for every login, even if nobody has the address:
```python
HASH_OF_AN_UNKNOWN_ACCOUNT = hash_password(token_urlsafe())

user = UserRepository.get_by_email(db, login_data.email)
stored_hash = user.hashed_password if user else HASH_OF_AN_UNKNOWN_ACCOUNT
is_right = verify_password(login_data.password, stored_hash)

if not user or not is_right:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email or password",
    )
```

It looks like wasted work. But if the function returned as soon as the query finds nothing, an unknown address would get its answer after 2 milliseconds and a known one after 200. The message says "email or password" so that nobody learns which addresses have an account, and the clock would tell them. The sign-up still does, with "Email already registered". Where that has to stay a secret, the page says the same in both cases and the difference goes to the address by mail.

Computers get faster, and one day `BCRYPT_ROUNDS` has to go up. That changes no hash that is already stored, because a new one takes the password, and nobody has it. The login has it for a moment. So after a right password `login_user` also does this:
```python
if needs_rehash(user.hashed_password):  # "$2b$12$..." says that it took 12 rounds
    hashed_password = hash_password(login_data.password)
    UserRepository.update_password_hash(db, user.id, hashed_password)
```

Until its next login an account keeps the old hash. Its check takes another time than the one of `HASH_OF_AN_UNKNOWN_ACCOUNT`, so for that long the clock tells them apart again.

**Common mistakes here:**
```python
# Wrong - storing plaintext
user.password = password  # Database breach = everyone's password leaked

# Wrong - using weak hashing
import hashlib
user.password = hashlib.md5(password.encode()).hexdigest()  # Fast = easy to brute force

# Wrong - forgetting to salt
user.password = hashlib.sha256(password.encode()).hexdigest()  # Rainbow tables break this

# Right - bcrypt with automatic salting
user.hashed_password = hash_password(password)  # Secure
```

### Step 2: JWT Token Creation

Now we need to create authentication tokens after successful login.

In `create_access_token` in `core/security.py`:
```python
from datetime import UTC, datetime, timedelta
import jwt
from config import settings

def create_access_token(
    data: dict[str, str],
    expires_delta: timedelta | None = None
) -> str:
    """
    Create a JWT access token
    """
    to_encode = data.copy()  # Don't modify the original dict

    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    else:
        expire = datetime.now(UTC) + timedelta(
            minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES  # 1440 = 24 hours
        )

    to_encode.update({"exp": expire})  # Add expiration claim

    encoded_jwt = jwt.encode(
        to_encode,
        settings.SECRET_KEY,  # MUST be random, 256+ bits
        algorithm=settings.ALGORITHM  # "HS256"
    )
    return encoded_jwt
```

**Key parts explained:**

**`data.copy()`** - Copy the data dict because we're about to modify it. If we mutated the original, the caller would find an `exp` in it that he never put there. `login_user` passes in `{"sub": "1", "email": "user@example.com"}`, the ID and the address of the account.

**`expire`** - Calculate when the token expires. If no `expires_delta` is passed, default to 24 hours from `config.py`. The `exp` claim is part of the JWT standard - libraries automatically check it.

**`jwt.encode()`** - This is where the magic happens. The function:
1. Converts `to_encode` dict to JSON
2. Base64 encodes it as the payload
3. Creates a header: `{"alg": "HS256", "typ": "JWT"}`
4. Computes HMAC-SHA256 signature using `SECRET_KEY`
5. Joins header.payload.signature with periods

The result looks like:
```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwiZW1haWwiOiJ1c2VyQGV4YW1wbGUuY29tIiwiZXhwIjoxNzM4MzY4MDAwfQ.signature_here
```

**Why we do it this way:**
JWTs are stateless. The server doesn't need to store session data. When a request comes in with a JWT, the server verifies the signature and trusts the payload. This means you can scale horizontally - any backend instance can validate any token without coordinating with other instances or a shared session store.

**Alternative approaches:**
- **Session-based auth**: Store session ID in cookie, look up user data on each request. Simpler but requires session storage (Redis, database). Doesn't scale as easily.
- **OAuth 2.0 with refresh tokens**: Short-lived access tokens (15 min) + long-lived refresh tokens. More secure (can revoke refresh tokens) but more complex to implement.

### Step 3: Token Validation

When a protected endpoint receives a request, we need to validate the JWT and load the user.

The dependency injection function `get_current_user` in `core/dependencies.py`:
```python
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from .security import decode_token
from .database import get_db
from repositories.user_repository import UserRepository
from schemas.user_schemas import UserResponse

security = HTTPBearer()  # Extracts "Authorization: Bearer <token>" header

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> UserResponse:
    """
    FastAPI dependency to extract and verify the current authenticated user
    """
    try:
        # Decode and verify the JWT
        payload = decode_token(credentials.credentials)
        user_id = int(payload.get("sub", ""))

        # Load user from database
        user = UserRepository.get_by_id(db, user_id)

        # The token names the account twice, and both have to fit
        if not user or user.email != payload.get("email"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
                headers={"WWW-Authenticate": "Bearer"},
            )

        # A valid token does not outlive the account's right to use it
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account is inactive",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return UserResponse.model_validate(user)

    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
```

**What's happening:**

**`HTTPBearer()`** is FastAPI's built-in extractor for `Authorization: Bearer <token>` headers. It parses the header and gives us the token string in `credentials.credentials`.

**`def`, not `async def`** - the function waits for the database. FastAPI runs plain functions in a thread pool, an async one would block the event loop while it waits.

**`decode_token()`** lives in `security.py`:
```python
def decode_token(token: str) -> dict[str, str]:
    """
    Decode and verify a JWT token
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM]  # Only accept HS256
        )
        return payload
    except jwt.InvalidTokenError as e:
        raise ValueError(f"Invalid token: {str(e)}") from e
```

This verifies:
- Signature is valid (token wasn't tampered with)
- Algorithm matches expected (prevents "none" algorithm attack)
- Token hasn't expired (checks `exp` claim automatically)

**`int(payload.get("sub", ""))`** - Extract the `sub` (subject) claim. This is the user ID we put in the token during login, as a string because the JWT standard wants one. If it is missing or not a number, `int` raises a `ValueError`, and that ends in the same 401 as a bad signature, with the `WWW-Authenticate` header per HTTP standards.

**`user.email != payload.get("email")`** - Neither the address nor the ID is enough on its own. An address can get a second account after the first one is deleted, and a token with nothing but the address would open that one for whoever has the old token. An ID is only unique within one database. Throw the database away with `docker compose -f dev.compose.yml down -v`, and the next user who signs up gets ID 1 again, while a token from an hour ago still has a valid signature, because `SECRET_KEY` has not changed. `tests/test_auth_api.py` tries both.

**`UserRepository.get_by_id()`** - Load the full user record from the database. We could skip this and just use the ID from the token, but the record tells us two things the token cannot:
- User still exists (wasn't deleted after token was issued)
- User is still active (wasn't deactivated)

Both cases answer 401. For the inactive account a 403 would fit the meaning, but the frontend clears the stored token and returns to the login page only on a 401. `login_user` in `services/auth_service.py` answers 403 when such a user tries to log in again.

**`UserResponse.model_validate()`** - Convert SQLAlchemy model to Pydantic schema. This excludes `hashed_password` from the response (Pydantic schema doesn't include it).

**`except ValueError`** - Catch `ValueError` from `decode_token()` and `int()` and convert to HTTP 401. The `from None` suppresses the chained exception traceback - cleaner error messages for clients.

### Testing Authentication

How to verify this works with the development stack (`docker compose -f dev.compose.yml up`):
```bash
# Register a user
curl -X POST http://localhost:44800/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "password": "SecurePass123"
  }'

# Response: {"id": 1, "email": "test@example.com", ...}

# Login
curl -X POST http://localhost:44800/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "test@example.com",
    "password": "SecurePass123"
  }'

# Response: {"access_token": "eyJ...", "token_type": "bearer"}

# Use token to access protected endpoint
curl http://localhost:44800/scans/ \
  -H "Authorization: Bearer eyJ..."

# Response: [list of scans]
```

Expected output: First request creates user, second returns JWT, third returns scans array (empty initially).

If you see `401 Unauthorized`, check:
- Token is being sent in header (not query param, not body)
- Format is `Bearer <token>`, the token alone is refused
- Token hasn't expired (24 hours from login)
- User still exists in database and is active
- `SECRET_KEY` is still the one the token was signed with

The production stack does not publish the backend. There the same requests go through nginx at `http://localhost:44380/api/`.

## Building SQL Injection Detection

### The Problem

We need to detect three types of SQL injection:
1. **Error-based** - Database errors leak information
2. **Boolean-based blind** - Responses differ for true/false conditions
3. **Time-based blind** - Database delays reveal injection

### The Solution

Use payload libraries and response analysis to detect each type. The scanner lives in `backend/scanners/sqli_scanner.py`.

### Implementation

Before any payload, `scan` requests the target as it is and ends the test if the answer is not a success (`get_successful_response`). A 404 or a 401 would be the answer to every payload as well, and a scanner that looks for database errors in 404 pages finds none and calls the target safe.

All payloads take the same way to the target:
```python
@property
def parameter(self) -> str:
    query = parse_qsl(urlsplit(self.target_url).query, keep_blank_values=True)
    return query[0][0] if query else DEFAULT_PARAMETER  # "id"

def _send_payload(self, payload: str, **kwargs: Any) -> requests.Response:
    return self.make_request(
        "GET",
        "/",
        params={self.parameter: payload},
        retry=False,
        **kwargs,
    )

def _answers_to(self, payloads: list[str]) -> Iterator[tuple[str, requests.Response]]:
    for payload in payloads:
        try:
            yield payload, self._send_payload(payload)
        except requests.RequestException:
            self.dropped_payloads += 1
```

- **`parameter`** is the first query parameter of the URL the user entered, because that is one the endpoint reads. The clean result names it, so nobody takes it for a statement about the other parameters.
- **`params`** replaces that parameter in the URL and leaves the others alone (`build_url` in `base_scanner.py`). It also encodes the payload. Pasted into the URL as it is, the `#` in `' OR 1=1#` would start a fragment and never leave the scanner.
- **`retry=False`** because a 500 is a possible answer to a payload and not a hiccup.
- **`dropped_payloads`** counts requests that got no answer. A firewall that resets every connection with a quote in it does not make the application behind it safe. If payloads were dropped and the others found nothing, `scan` raises `ScanInconclusiveError`.

Starting with error-based detection:
```python
def _test_error_based_sqli(self) -> dict[str, Any]:
    """
    Test for error based SQL injection

    Detects database errors in responses indicating SQLi vulnerability
    """
    error_signatures = SQLiPayloads.get_error_signatures()

    basic_payloads = SQLiPayloads.BASIC_AUTHENTICATION_BYPASS

    for payload, response in self._answers_to(basic_payloads):
        response_text_lower = response.text.lower()

        # Look for database error signatures
        for db_type, signatures in error_signatures.items():
            for signature in signatures:
                if signature in response_text_lower:
                    return {
                        "vulnerable": True,
                        "parameter": self.parameter,
                        "database_type": db_type,
                        "payload": payload,
                        "status_code": response.status_code,
                        "error_signature": signature,
                        "response_excerpt": response.text[:500],
                    }

    return {
        "vulnerable": False,
        "payloads_tested": len(basic_payloads),
        "description": "No database errors detected",
    }
```

**Key parts explained:**

**`error_signatures`** - Loaded from `SQLiPayloads` in `scanners/payloads.py`. These are database-specific error messages:
```python
ERROR_SIGNATURES = {
    "mysql": [
        "sql syntax",
        "mysql_fetch",
        "mysql error",
    ],
    "postgres": [
        "postgresql",
        "pg_query",
        "error: syntax error",
    ],
    "mssql": [
        "sqlserver jdbc driver",
        "sqlexception",
    ],
}
```

**`basic_payloads`** - Payloads like `' OR '1'='1`, `' OR 1=1--`, `admin'--`, from the same class.

**`_answers_to`** - Makes a request with the payload in the query parameter. If the backend does:
```python
query = f"SELECT * FROM users WHERE id = {request.args['id']}"
```

And we send `id=' OR 1=1--`, it becomes:
```sql
SELECT * FROM users WHERE id = ' OR 1=1--'
```

That's invalid SQL. Database returns error: `"You have an error in your SQL syntax"`.

**`response_text_lower`** - Convert response to lowercase for case-insensitive matching. Error messages vary: "SQL syntax", "Sql Syntax", "sql syntax".

**`if signature in response_text_lower`** - Check each signature against response. If `"sql syntax"` appears in the HTML, we found SQLi. The evidence says which parameter and payload worked, what database type was detected, and what the error looked like (first 500 chars).

**The last `return`** - No errors found across all payloads = not vulnerable (to error-based SQLi at least).

### Boolean-Based Blind Detection

When errors are suppressed, check if responses differ for true vs false conditions.

Code of `_test_boolean_based_sqli`:
```python
def _test_boolean_based_sqli(self, normal: requests.Response) -> dict[str, Any]:
    """
    Test for boolean based blind SQL injection

    Compares responses from true vs false conditions to detect SQLi
    """
    boolean_payloads = SQLiPayloads.BOOLEAN_BASED_BLIND

    # True conditions: 1' AND 1=1--
    true_payloads = [
        p for p in boolean_payloads
        if "AND '1'='1" in p or "AND 1=1" in p
    ]
    # False conditions: 1' AND 1=2--
    false_payloads = [
        p for p in boolean_payloads
        if "AND '1'='2" in p or "AND 1=2" in p or "AND 1=0" in p
    ]

    true_lengths = [len(r.text) for _, r in self._answers_to(true_payloads)]
    false_lengths = [len(r.text) for _, r in self._answers_to(false_payloads)]

    if not true_lengths or not false_lengths:
        return {
            "vulnerable": False,
            "description": "Payloads got no answer to compare",
        }

    # Calculate averages
    avg_true = statistics.mean(true_lengths)
    avg_false = statistics.mean(false_lengths)

    length_diff = abs(avg_true - avg_false)

    # Significant difference indicates SQLi
    if length_diff > 100 and avg_true != avg_false:
        return {
            "vulnerable": True,
            "parameter": self.parameter,
            "baseline_length": len(normal.text),
            "true_condition_avg_length": avg_true,
            "false_condition_avg_length": avg_false,
            "length_difference": length_diff,
            "confidence": "HIGH" if length_diff > 500 else "MEDIUM",
        }

    return {
        "vulnerable": False,
        "description": "No boolean-based SQLi detected",
        "length_difference": length_diff,
    }
```

**What's happening:**

**`normal`** - The response to the untouched target, which `scan` requested at the start. Its length goes into the evidence for comparison.

**`true_payloads` and `false_payloads`** - Split payloads into "always true" and "always false" conditions.

They fit a query that puts the value in quotes, like `WHERE id = '{id}'`. The quote in the payload ends the value, and `--` turns the quote that is left over into a comment.

True condition example: `1' AND 1=1--`
```sql
SELECT * FROM users WHERE id = '1' AND 1=1--'
```
The `1=1` is always true, so if vulnerable, this returns data.

False condition example: `1' AND 1=2--`
```sql
SELECT * FROM users WHERE id = '1' AND 1=2--'
```
The `1=2` is never true, so if vulnerable, this returns empty result.

**`true_lengths` and `false_lengths`** - Send multiple true and false payloads, record response lengths.

**`avg_true` and `avg_false`** - Calculate average length for true vs false. Statistical approach reduces false positives from network variance.

**`length_diff`** - If difference is significant (>100 bytes) and not zero, likely vulnerable. A difference of 500+ bytes is high confidence - probably seeing full records vs empty results.

**Why this works:**
If SQLi exists, true conditions return data (longer response), false conditions return nothing (shorter response). If no SQLi, both are treated as invalid input and return the same error page.

### Time-Based Blind Detection

Most sophisticated technique. Use database sleep functions to measure injection.

Code of `_test_time_based_sqli`:
```python
def _test_time_based_sqli(self, delay_seconds: int = 5) -> dict[str, Any]:
    """
    Test for time based blind SQL injection

    Uses baseline timing comparison with statistical analysis
    for false positive reduction
    """
    # Establish baseline timing
    baseline_mean, baseline_stdev = self.get_baseline_timing("/")

    threshold = baseline_mean + (3 * baseline_stdev)
    expected_delay_time = baseline_mean + delay_seconds

    all_time_payloads = SQLiPayloads.TIME_BASED_BLIND

    # Group by database type
    delay_payloads = {
        "mysql": [p for p in all_time_payloads if "SLEEP" in p],
        "postgres": [p for p in all_time_payloads if "pg_sleep" in p],
        "mssql": [p for p in all_time_payloads if "WAITFOR" in p],
    }

    for db_type, payloads in delay_payloads.items():
        for payload in payloads:
            delay_times = self._measure_delays(
                payload,
                delay_seconds,
                needed=expected_delay_time - 1,
            )

            # Slow with the delay, fast without it
            if delay_times:
                avg_delay = statistics.mean(delay_times)
                confidence = "HIGH" if avg_delay >= expected_delay_time else "MEDIUM"

                return {
                    "vulnerable": True,
                    "parameter": self.parameter,
                    "database_type": db_type,
                    "payload": payload,
                    "baseline_time": f"{baseline_mean:.3f}s",
                    "response_time": f"{avg_delay:.3f}s",
                    "expected_delay": f"{expected_delay_time:.3f}s",
                    "confidence": confidence,
                    "individual_times": [f"{t:.3f}s" for t in delay_times],
                }
```

And the measurement itself, `_measure_delays` and `_time_answer`:
```python
def _measure_delays(self, payload: str, delay_seconds: int, needed: float) -> list[float]:
    without_delay = payload.replace(str(delay_seconds), "0")  # SLEEP(5) -> SLEEP(0)
    timeout = settings.SCANNER_CONNECTION_TIMEOUT + delay_seconds

    try:
        first = self._time_answer(payload, timeout)
        if first < needed or self._time_answer(without_delay, timeout) >= needed:
            return []
        second = self._time_answer(payload, timeout)
    except requests.RequestException:
        self.dropped_payloads += 1  # The payload got lost, which says nothing
        return []

    return [first, second] if second >= needed else []

def _time_answer(self, payload: str, timeout: float) -> float:
    try:
        response = self._send_payload(payload, timeout=timeout)
    except requests.ReadTimeout:
        self.dropped_payloads += 1  # Swallowed, unless the delay is confirmed
        return timeout

    return getattr(response, "request_time", 0.0)
```

**Important details:**

**`get_baseline_timing()`** - Comes from `base_scanner.py`:
```python
def get_baseline_timing(
    self,
    endpoint: str,
    samples: int | None = None
) -> tuple[float, float]:
    """
    Establish baseline response time for an endpoint

    Takes multiple samples and calculates mean and standard deviation
    """
    if samples is None:
        samples = settings.DEFAULT_BASELINE_SAMPLES  # 5

    times = []

    for _ in range(samples):
        response = self.make_request("GET", endpoint)
        times.append(getattr(response, "request_time", 0.0))

    return statistics.mean(times), statistics.stdev(times)
```

This makes 5 normal requests and calculates average and standard deviation. Example results:
- Mean: 0.15s
- Stdev: 0.02s

**`threshold`** - Calculate threshold: `mean + 3*stdev`. With example above: `0.15 + 3*0.02 = 0.21s`. Any response over 0.21s is "unusually slow" (99.7% confidence if normally distributed). It only goes into the evidence, the decision depends on the expected delay.

**`expected_delay_time`** - Expected delay: `baseline + 5s`. If baseline is 0.15s and we inject `SLEEP(5)`, we expect ~5.15s response.

**`delay_payloads`** - Group payloads by database. MySQL uses `SLEEP(5)`, Postgres uses `pg_sleep(5)`, MSSQL uses `WAITFOR DELAY '0:0:5'`.

**`needed`** - An answer that takes at least 4.15s counts as delayed. The 1 second tolerance accounts for a baseline that was measured in a slow moment.

**`_measure_delays()`** - A slow answer proves nothing on its own. The page may be slow for every unusual value, or the server may have had a bad moment. So the scanner changes only the number: the same payload with a delay of zero has to come back fast, and the first one slow again. A payload without effect costs one request, which matters when a test may only send 50.

**`requests.ReadTimeout`** - The target accepted the request and did not answer in 15 seconds. That is a database that sleeps once per row, or a firewall that swallowed the payload and leaves the scanner waiting. The request with the zero tells them apart. Until then it counts as dropped, so a test that cannot confirm the delay ends without a verdict. Any other failure means the request never got through, for example because a firewall reset the connection.

**Why this works:**
Payloads like `1'; SELECT SLEEP(5)--` execute the sleep if SQLi exists. The response takes 5 extra seconds. Without SQLi, the payload is just treated as invalid input and returns immediately.

## Security Implementation

### JWT Signature Validation

Critical to prevent token forgery. The none algorithm attack test `_test_none_algorithm` in `auth_scanner.py`:
```python
def _test_none_algorithm(self) -> dict[str, Any]:
    """
    Test if server accepts JWT with 'none' algorithm

    Critical vulnerability: allows unsigned tokens to be accepted
    """
    header, payload, signature = self.auth_token.split(".")

    none_variants = AuthPayloads.get_jwt_none_variants()
    # ["none", "None", "NONE", "nOnE", "NoNe", "NOne"]

    for variant in none_variants:
        # Create malicious header
        malicious_header = self._base64url_encode(
            json.dumps({"alg": variant, "typ": "JWT"}).encode()
        )

        # Remove signature (trailing period means "no signature")
        malicious_token = f"{malicious_header}.{payload}."

        response = self._request_with_token(malicious_token)

        if self.is_success(response):
            return {
                "vulnerable": True,
                "vulnerability_type": "JWT None Algorithm",
                "algorithm_variant": variant,
                "status_code": response.status_code,
                "recommendations": [
                    "Reject tokens with 'none' algorithm (all case variations)",
                    "Explicitly verify signature before accepting tokens",
                    "Use allowlist of accepted algorithms",
                ],
            }

    return {
        "vulnerable": False,
        "description": "None algorithm properly rejected",
    }
```

There is no `try` in here. If the connection breaks between two variants, the exception ends the whole authentication test and becomes a result without a verdict. Catching it here and returning `"vulnerable": False` would declare a target safe because it could not be reached.

**What this prevents:**

Normal JWT: `header.payload.signature`
```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.signature
```

Malicious JWT: `header.payload.` (no signature)
```
eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.
```

Decoded malicious header:
```json
{"alg": "none", "typ": "JWT"}
```

Decoded malicious payload:
```json
{"sub": "admin"}
```

If the server accepts this, attacker can forge tokens with any user identity.

**How to defend:**

The project's JWT validation (`decode_token` in `core/security.py`) explicitly specifies algorithms:
```python
payload = jwt.decode(
    token,
    settings.SECRET_KEY,
    algorithms=[settings.ALGORITHM]  # ["HS256"] - none not in this list
)
```

The `algorithms` parameter is an allowlist. The library will reject tokens with `alg: none` because it's not in `["HS256"]`.

**What NOT to do:**
```python
# BAD - accepts any algorithm
payload = jwt.decode(token, settings.SECRET_KEY)

# BAD - doesn't verify signature
payload = jwt.decode(token, settings.SECRET_KEY, options={"verify_signature": False})

# BAD - allows none
payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256", "none"])
```

### IDOR Prevention Pattern

The authorization check is part of the query, in `get_by_id` in `repositories/scan_repository.py`:
```python
@staticmethod
def get_by_id(db: Session, scan_id: int, user_id: int) -> Scan | None:
    """
    Get a scan of a user by ID with test results loaded
    """
    return (
        db.query(Scan)
        .options(joinedload(Scan.test_results))
        .filter(Scan.id == scan_id, Scan.user_id == user_id)  # CRITICAL: only the owner's
        .first()
    )
```

`get_scan_by_id` in `services/scan_service.py` turns "nothing found" into an answer:
```python
@staticmethod
def get_scan_by_id(db: Session, scan_id: int, user_id: int) -> ScanResponse:
    """
    Get a scan of the user
    """
    scan = ScanRepository.get_by_id(db, scan_id, user_id)

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=SCAN_NOT_FOUND,
        )

    return ScanResponse.model_validate(scan)
```

**What the answer gives away:**
- Request scan 999 (doesn't exist) → 404 "Scan not found"
- Request scan 123 (exists, belongs to someone else) → 404 "Scan not found"

Nothing, and that is the point. A 403 for the second one would be just as safe for the content of the scan, but the difference would say which IDs are in use.

**Why in the query:**
The other way is to load the scan and then compare `scan.user_id` with `user_id`. That works as long as everybody who loads a scan remembers the `if`. `user_id` is a parameter without a default here, so a caller that forgets the owner fails at once, and `delete` finds the scan with the same function.

**How to test it:**
It takes two accounts. With one, every request is for a scan of its own, and the tests stay green when the check is gone. `tests/test_scan_access.py` lets a second user read, list, and delete the scan of the first one, and compares the answers with those for an ID that was never used.

## Data Flow Example

Let's trace a complete request through the system: User creates a scan that tests for SQLi.

### Request Comes In

Entry point: `create_scan` in `routes/scans.py`
```python
@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.API_RATE_LIMIT_SCAN)  # "15/minute"
def create_scan(
    request: Request,
    scan_request: ScanRequest,  # Pydantic validates this
    db: Session = Depends(get_db),  # Injects database session
    current_user: UserResponse = Depends(get_current_user),  # Validates JWT
) -> ScanResponse:
    """
    Create and execute a new security scan
    """
    client = identify_client(request)
    return ScanService.run_scan(db, current_user.id, scan_request, client)
```

At this point:
- `scan_request` is validated by Pydantic (correct URL format, valid test types)
- `current_user` is authenticated (JWT was valid, user exists in database and is active)
- `db` is a fresh SQLAlchemy session
- `client` is the address the request came from, or its IPv6 network. The same function names the clients for the rate limits (`core/rate_limit.py`)
- Rate limiting checked - if the client exceeded 15 scans/minute, request was rejected before this function runs
- The function runs in a thread of FastAPI's thread pool, because it is a plain `def`. A scan can take minutes, and in an `async def` handler nobody else would get an answer until it is over

What happens next: Call service layer to orchestrate the scan.

### Processing Layer

Service orchestrates scanners, `run_scan` in `services/scan_service.py`:
```python
# Map test types to scanner classes
scanner_mapping: dict[TestType, type[BaseScanner]] = {
    TestType.RATE_LIMIT: RateLimitScanner,
    TestType.AUTH: AuthScanner,
    TestType.SQLI: SQLiScanner,
    TestType.IDOR: IDORScanner,
}

@staticmethod
def run_scan(
    db: Session,
    user_id: int,
    scan_request: ScanRequest,
    client: str,
) -> ScanResponse:
    with occupy_slot(client):
        db.commit()  # Gives the database connection back before the slow part
        started_at = datetime.now(UTC)
        tests = sorted(
            scan_request.tests_to_run,
            key=lambda test_type: test_type is TestType.RATE_LIMIT,
        )
        results = [ScanService._run_test(test_type, scan_request) for test_type in tests]
```

`occupy_slot` in the same file counts the scans that are running, all of them and those of each client:
```python
running_scans: Counter[str] = Counter()
running_scans_lock = Lock()

@contextmanager
def occupy_slot(client: str) -> Iterator[None]:
    retry_after = {"Retry-After": str(settings.SCANNER_MAX_SECONDS_PER_TEST)}

    with running_scans_lock:
        if running_scans[client] >= settings.SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT:  # 3
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Scans from your address are still running, "
                "please wait for one of them to end",
                headers=retry_after,
            )
        if running_scans.total() >= settings.SCANNER_MAX_CONCURRENT_SCANS:  # 10
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Too many scans are running, please try again in a minute",
                headers=retry_after,
            )
        running_scans[client] += 1

    try:
        yield  # The scan runs here
    finally:
        with running_scans_lock:
            running_scans[client] -= 1
            if not running_scans[client]:
                del running_scans[client]
```

Each test runs in `_run_test`:
```python
@staticmethod
def _run_test(test_type: TestType, scan_request: ScanRequest) -> TestResultCreate:
    try:
        scanner = scanner_mapping[test_type](
            target_url=str(scan_request.target_url),
            auth_token=scan_request.auth_token,
            max_requests=scan_request.max_requests,
        )

        with scanner.session:
            return scanner.scan()  # Execute the actual test

    except Exception as e:
        # No verdict - return error result instead of failing entire scan
        return TestResultCreate(
            test_name=test_type,
            status=ScanStatus.ERROR,
            severity=Severity.INFO,
            details=f"No verdict: {str(e)}",
            evidence_json={"error": str(e)},
            recommendations_json=[
                "Check target URL is accessible",
                "Verify authentication token if provided",
            ],
        )
```

This code:
- Takes one of 10 scan slots. FastAPI has 40 threads for all requests of a worker, so without a limit a handful of users could occupy every one of them with scans and nobody could even log in
- Leaves slots for others. The targets decide how long a scan takes, and somebody who scans his own slow server could otherwise keep all 10 to himself. What counts is the client and not the account, because anybody can create ten accounts
- Ends the transaction that `get_current_user` opened when it read the user. The session returns its connection to the pool, which has 15 at most, and takes a new one when the results are saved
- Runs the rate limit test last. It uses up what the target allows, so the other tests need their answers before it
- Maps test type enums to actual scanner classes
- Instantiates each scanner with target URL, auth token and request limit
- Calls `scanner.scan()` which returns `TestResultCreate` with findings
- Catches exceptions so one failing scanner doesn't kill the entire scan
- Frees the slot in `finally`, otherwise the first crash would cost one for good

### Storage/Output

Save results to database, `run_scan` continues:
```python
    scan = ScanRepository.create_scan(
        db=db,
        user_id=user_id,
        target_url=str(scan_request.target_url),
        scan_date=started_at,
        commit=False,
    )
    db.flush()  # INSERT INTO scans, so scan.id exists

    # Save all results
    for result in results:
        TestResultRepository.create_test_result(
            db=db,
            scan_id=scan.id,
            test_name=result.test_name,
            status=result.status,
            severity=result.severity,
            details=result.details,
            evidence_json=result.evidence_json,
            recommendations_json=result.recommendations_json,
            commit=False,
        )

    db.commit()  # Scan and results become visible together
    db.refresh(scan)  # Reload scan with test_results relationship populated

    return ScanResponse.model_validate(scan)
```

Nothing is stored before the tests are done. A scan that gets cut off, for example because the container stops, leaves no entry behind. One without results would look like a clean scan in the list.

The result is a JSON response containing the scan with nested test results:
```json
{
  "id": 42,
  "user_id": 1,
  "target_url": "https://api.example.com/users",
  "scan_date": "2026-02-04T10:30:00Z",
  "created_at": "2026-02-04T10:30:01Z",
  "test_results": [
    {
      "id": 101,
      "scan_id": 42,
      "test_name": "sqli",
      "status": "vulnerable",
      "severity": "critical",
      "details": "Error-based SQL injection detected: mysql",
      "evidence_json": {
        "parameter": "id",
        "database_type": "mysql",
        "payload": "' OR 1=1--",
        "error_signature": "sql syntax"
      },
      "recommendations_json": [
        "Use parameterized queries (prepared statements)",
        "Never concatenate user input into SQL queries"
      ]
    }
  ]
}
```

## Error Handling Patterns

### Database Errors with Automatic Rollback

The `get_db()` dependency handles transaction management:
```python
# core/database.py
def get_db() -> Generator[Session]:
    """
    FastAPI dependency for database sessions
    """
    db = SessionLocal()
    try:
        yield db  # Provide session to route handler
    finally:
        db.close()  # Always close, even if exception raised
```

If an exception occurs during request processing:
1. FastAPI catches it
2. Control returns to finally block
3. `db.close()` runs
4. SQLAlchemy automatically rolls back uncommitted transaction
5. Connection returned to pool

Example error scenario:
```python
@router.post("/scans/")
def create_scan(db: Session = Depends(get_db), ...):
    scan = ScanRepository.create_scan(db, ..., commit=False)
    db.flush()  # INSERT INTO scans

    # Something goes wrong here
    raise ValueError("Oops")

    # This never runs
    TestResultRepository.create_test_result(db, ..., commit=False)
    db.commit()
```

If every repository call committed on its own:
- Scan record would be inserted
- Test result would not be inserted
- Database left in inconsistent state

With a single commit at the end and the `get_db()` cleanup:
- ValueError propagates to FastAPI
- `db.close()` runs
- Scan INSERT is rolled back
- Database remains consistent

**What NOT to do:**
```python
# Bad - commits half of the work
db = SessionLocal()
try:
    scan = ScanRepository.create_scan(db, ...)  # Commits by default
    raise ValueError("Oops")
finally:
    db.close()

# Scan is committed, error occurs after - inconsistent state
```

### Scanner Timeout Recovery

Scanners send their requests with two methods of `base_scanner.py`. `send_once` makes one attempt and returns or raises whatever comes of it:
```python
def send_once(
    self,
    method: str,
    endpoint: str,
    *,
    params: dict[str, str] | None = None,
    timeout: float | None = None,
    **kwargs: Any,
) -> requests.Response:
    """
    Send one request without spacing and return whatever comes back
    """
    self.session.cookies.clear()  # Every request starts as a new visitor
    started = time.monotonic()

    try:
        response = self.session.request(
            method,
            self.build_url(endpoint, params),
            timeout=timeout or settings.SCANNER_CONNECTION_TIMEOUT,
            **kwargs,
        )
    except requests.RequestException:
        self._require_time()  # Out of time explains a timeout better
        raise

    # Track timing for time-based detection
    setattr(response, "request_time", time.monotonic() - started)

    return response
```

The limits of the test are missing here on purpose. The target can answer with a redirect, and then the session sends another request on its own, or twenty. So the limits sit where every request has to pass, in the adapter of the session. `LimitedAdapter.send` asks the scanner for permission before each one:
```python
def _claim_request(self, timeout: float) -> float:
    if self.request_count >= self.max_requests:
        raise ScanInconclusiveError(
            f"Stopped at the limit of {self.max_requests} requests, "
            "before all checks ran"
        )

    timeout = min(timeout, self._require_time())  # Raises after 40 seconds
    self.request_count += 1
    self.last_request_time = time.monotonic()

    return timeout
```

`make_request` adds spacing and retry logic with exponential backoff:
```python
def make_request(
    self,
    method: str,
    endpoint: str,
    *,
    retry: bool = True,
    **kwargs: Any,
) -> requests.Response:
    """
    Make HTTP request with spacing, retry logic and rate limit handling
    """
    retries = settings.DEFAULT_RETRY_COUNT if retry else 0  # 3 retries
    failures = 0

    while True:
        self._wait_before_request()  # Implement request spacing

        try:
            response = self.send_once(method, endpoint, **kwargs)
        except (requests.Timeout, requests.ConnectionError):
            if failures == retries:
                raise  # Give up after 3 retries
        else:
            # Handle 429 Too Many Requests
            if response.status_code == 429:
                self._wait_for_rate_limit(response)
                continue  # Try again after waiting
            if response.status_code < 500 or failures == retries:
                return response

        # Handle server errors and lost connections with backoff
        self._pause(settings.DEFAULT_RETRY_BACKOFF**failures)  # 1s, 2s, 4s
        failures += 1
```

**Retry scenarios:**

1. **Timeout**: Wait 1s, retry. Still timeout? Wait 2s, retry. Still timeout? Wait 4s, retry. Still timeout? Raise exception. With 10 seconds per request that is 47 seconds, so in practice the 40 second limit of the test ends it first and the result says so.

2. **Connection refused**: Same exponential backoff strategy. A refused connection fails at once, so this one gives up after 7 seconds.

3. **429 Rate Limited**: Read `Retry-After` header, wait that long, retry. No exponential backoff needed - server told us exactly how long to wait. If the header is missing or asks for more time than the test has left, raise `ScanInconclusiveError`. The rate limit test uses `send_once` instead, because a 429 is what it is looking for.

4. **500 Server Error**: Exponential backoff for 3 retries, then return the 500 response (don't raise exception). Let caller decide how to handle. Requests with a payload pass `retry=False` and get the first answer, whatever it is.

### A Target That Never Finishes

`timeout=10` does not end a request after 10 seconds. It is the timeout of the socket, and that one starts anew whenever something arrives. A server that sends one byte every 9 seconds never runs into it:
```
HTTP/1.1 200 OK
X-Padding: aaaaaaaaaaaaaaaa...
```

The line goes on for as long as the server likes, and the scan keeps its slot until then. Looking at the clock between two reads of the body does not help. `http.client` reads the status line, the headers, the size of every chunk, and the trailers by itself, and urllib3 reads a compressed body until something comes out of it. All of that happens within a single call, where the scanner is not asked.

These reads have one thing in common: they come from the file that `http.client` makes of the socket. `TargetConnection` in `scanners/egress.py` puts a reader of its own in that place:
```python
def _begin_answer(self, connected: socket.socket, *args: Any, **options: Any) -> HTTPResponse:
    response = TargetResponse(connected, *args, **options)
    source = response.fp.detach()
    reader = PunctualReader(connected, source, lambda: self.timeout)
    response.fp = BufferedReader(reader)
    return response
```

`PunctualReader` sets the timeout of the socket again before every read:
```python
def readinto(self, buffer: Buffer) -> int | None:
    self.connected.settimeout(self.find_timeout())
    return self.source.readinto(buffer)
```

And the timeout of the connection is a property that knows the time:
```python
@property
def timeout(self) -> float:
    return min(self.longest_wait, self.time_left())
```

`longest_wait` is the timeout of the request, 10 seconds. `time_left` is `_require_time` of the scanner. With 30 seconds left, a read may wait for 10. With 4 left it may wait for 4, and with none `_require_time` raises `ScanInconclusiveError`. urllib3 asks for the same property when it connects, so the connection, the TLS handshake, and sending the request end in time as well.

The lookup of a name is different. `getaddrinfo` has no timeout and nothing can interrupt it, so `look_up` gives it a thread of its own and stops waiting when the time is over.

`tests/test_time_limit.py` starts real servers that send one part of an answer after the other a byte at a time, and measures how long each of them can hold a test.

A target can also use up time without any wait, by what its answer makes Python do. Nothing looks at the clock while a library works, so such an answer must not get that far:
- **Headers.** `http.client` accepts a hundred of them with 64 KB each, and the cookie jar of Python works on the right six megabytes for almost half a minute. `TargetResponse` in `scanners/egress.py` refuses an answer with more than 64 KB of headers in all.
- **The charset.** `requests` decodes a body with the charset that the target names, and Python knows some that no website uses. The time for `punycode` grows with the square of the length, which makes more than two minutes for a megabyte. `_read_body` in `base_scanner.py` reads such a body as UTF-8.

## Performance Optimizations

### Before: Naive Database Queries (N+1 Problem)
```python
# Bad - triggers N+1 queries
@router.get("/scans/")
def get_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scans = db.query(Scan).filter(Scan.user_id == user.id).all()
    # SQL: SELECT * FROM scans WHERE user_id = 1

    for scan in scans:
        print(scan.test_results)  # Each access triggers new query!
        # SQL: SELECT * FROM test_results WHERE scan_id = 42
        # SQL: SELECT * FROM test_results WHERE scan_id = 43
        # ... repeated for each scan

    return scans
```

With 10 scans that makes 11 queries, 1 for the scans and 1 for the results of each scan. That is where the name comes from: N+1.

### After: Eager Loading with joinedload
```python
# Good - single query with JOIN
def get_by_user(db: Session, user_id: int) -> list[Scan]:
    return (
        db.query(Scan)
        .options(joinedload(Scan.test_results))  # Load relationship in same query
        .filter(Scan.user_id == user_id)
        .all()
    )
    # SQL: SELECT scans.*, test_results.*
    #      FROM scans
    #      LEFT JOIN test_results ON scans.id = test_results.scan_id
    #      WHERE scans.user_id = 1
```

Single query loads everything. Accessing `scan.test_results` uses already-loaded data, no additional query.

**The difference:**
- Before: 11 queries for 10 scans, 101 for 100
- After: 1 query, however many scans there are

You can count them yourself. The development stack runs with `DEBUG=true`, and SQLAlchemy then writes every query to the log of the backend.

### Request Connection Pooling

Base scanner reuses HTTP session (`_create_session` in `base_scanner.py`):
```python
def __init__(self, target_url: str, auth_token: str | None = None, ...):
    self.target_url = target_url
    self.auth_token = auth_token
    self.session = self._create_session()  # Created once

def _create_session(self) -> requests.Session:
    """
    Create persistent HTTP session with proper headers
    """
    session = requests.Session()
    session.trust_env = settings.SCANNER_ALLOW_PRIVATE_TARGETS

    session.headers.update({
        "User-Agent": f"{settings.APP_NAME}/{settings.VERSION}",
        "Accept": "application/json",
    })

    if self.auth_token:
        session.headers.update({"Authorization": f"Bearer {self.auth_token}"})

    session.hooks["response"].append(self._read_body)

    adapter = LimitedAdapter(self._claim_request, self._require_time)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    return session
```

The adapter does two jobs. It asks `_claim_request` before every request, and it takes its connections from the pools in `scanners/egress.py`. These refuse internal addresses, which [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) explains, and ask `_require_time` how long they may wait, which is the section above. `trust_env` belongs to the addresses: `requests` would use a proxy that is named in `HTTP_PROXY`, and a proxy looks names up by itself, where our check does not see the address.

The hook reads the body of every response. `requests` would do that on its own, but without a limit, and a target that answers with ten gigabytes would fill the memory of the worker. `_read_body` stops after 1 MB.

**Why this matters:**

Without session (making new request each time):
```python
# Each call creates new TCP connection
requests.get("https://api.example.com/endpoint1")  # Connect, TLS handshake, request, close
requests.get("https://api.example.com/endpoint2")  # Connect, TLS handshake, request, close
# 2 connections, 2 TLS handshakes
```

With session:
```python
session = requests.Session()
session.get("https://api.example.com/endpoint1")  # Connect, TLS handshake, request, keep-alive
session.get("https://api.example.com/endpoint2")  # Reuse connection, request
# 1 connection, 1 TLS handshake
```

TLS handshake takes 50-100ms. Over 50 requests, that's 2.5-5 seconds saved, which counts when a test has 40.

## Configuration Management

### Loading Config

All settings loaded from environment via Pydantic:
```python
# config.py
from functools import lru_cache
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file="../.env",  # Load from .env file
        env_file_encoding="utf-8",
        case_sensitive=True,  # DATABASE_URL != database_url
        extra="ignore",  # .env also holds keys for the compose files
        hide_input_in_errors=True  # Keep a rejected SECRET_KEY out of the logs
    )

    # Required fields (no default)
    DATABASE_URL: str
    SECRET_KEY: str

    # Optional fields (have defaults)
    APP_NAME: str = "API Security Tester"
    DEBUG: bool = False
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440

    @field_validator("SECRET_KEY")
    @classmethod
    def reject_guessable_key(cls, value: str) -> str:
        """Refuse a signing key that anyone could use to forge a login"""
        if len(value) < SECRET_KEY_MIN_LENGTH or SECRET_KEY_PLACEHOLDER in value:
            raise ValueError(
                f"needs at least {SECRET_KEY_MIN_LENGTH} random characters, "
                "create a key with: openssl rand -hex 32"
            )
        return value

    @property
    def cors_origins_list(self) -> list[str]:
        """Convert comma-separated string to list"""
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",")]

@lru_cache
def get_settings() -> Settings:
    """
    Get cached settings instance

    @lru_cache ensures settings are loaded only once
    """
    return Settings()

settings = get_settings()
```

**Validation:**

Pydantic validates types at startup:
```python
# .env contains:
# DEBUG=not_a_boolean

# When Settings() instantiates:
# ValidationError: 1 validation error for Settings
# DEBUG
#   Input should be a valid boolean, unable to interpret input
```

Application crashes immediately with clear error instead of mysterious runtime failures.

`reject_guessable_key` uses the same mechanism for a value that has the right type and is still wrong. HS256 is symmetric: whoever knows `SECRET_KEY` can sign a token for any account. An example value from a public repository is known to everybody, and nothing would look broken while it is in use. So the application refuses to start with one.

**Why cache with `@lru_cache`:**

Imports do not need the cache. Python runs `config.py` once and hands the finished module to everyone who imports it later:
```python
from config import settings  # Runs config.py, which loads .env
from config import settings  # Same module, same object
```

Calls do:
```python
get_settings() is get_settings()  # True with the cache, False without it
```

Without `@lru_cache`, every call would read `.env` and validate all settings again, and a file that changed in between would give two parts of the application different values. That matters as soon as you use `Depends(get_settings)` in a route, which FastAPI calls for every request.

## Database/Storage Operations

### Creating Records with Transactions

Repository method with explicit commit control:
```python
# repositories/scan_repository.py
@staticmethod
def create_scan(
    db: Session,
    user_id: int,
    target_url: str,
    scan_date: datetime | None = None,
    commit: bool = True  # Allow caller to control commit
) -> Scan:
    """
    Create a new scan
    """
    scan = Scan(
        user_id=user_id,
        target_url=target_url,
        scan_date=scan_date or datetime.now(UTC),
    )
    db.add(scan)

    if commit:
        db.commit()  # Flush to database
        db.refresh(scan)  # Reload to get auto-generated ID

    return scan
```

**Important details:**

- **Transaction management**: The `commit` parameter lets callers batch operations. `run_scan` passes `commit=False` everywhere and creates scan and results in a single transaction.
- **Refresh after commit**: `db.refresh` reloads the object from database. This populates auto-generated fields like `id`, `created_at`, `updated_at`.
- **Foreign key constraints**: PostgreSQL enforces `test_results.scan_id` references `scans.id`. The scan has to reach the database before its results do, but it does not have to be committed. `db.flush()` sends the INSERT and fills in `scan.id`, and later statements of the same transaction can refer to it.
- **`scan_date`**: The service stores the scan after the tests are done and passes the time they started.

### One Commit for All Results

A commit after every result:
```python
for result in results:
    TestResultRepository.create_test_result(db=db, ...)  # Commits by default
# 4 commits for 4 results
```

What `run_scan` does:
```python
for result in results:
    TestResultRepository.create_test_result(db=db, ..., commit=False)

db.commit()  # Single commit for the scan and all 4 results
```

A commit is the expensive part, because PostgreSQL waits until the data is safely on the disk. One commit for all results waits once instead of four times, and it stores either all of them or none.

## Common Implementation Pitfalls

### Pitfall 1: Forgetting to Validate JWT Algorithm

**Symptom:**
Attacker sends token with `"alg": "none"` and gains admin access.

**Cause:**
```python
# Problematic code - accepts any algorithm
payload = jwt.decode(token, settings.SECRET_KEY)

# Attacker sends:
# eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.
# (header: {"alg": "none"}, payload: {"sub": "admin"}, no signature)

# Library accepts it because no algorithm restriction
```

**Fix:**
```python
# Correct - explicitly allow only HS256
payload = jwt.decode(
    token,
    settings.SECRET_KEY,
    algorithms=["HS256"]  # Reject "none" and other algorithms
)
```

**Why this matters:**
Without algorithm validation, JWT security is completely bypassed. Attacker can forge tokens with any claims.

### Pitfall 2: SQL Injection in Raw Queries

**Symptom:**
Attacker sends `email=admin'--` and gets admin access.

**Cause:**
```python
# Vulnerable - concatenating user input
email = request.get("email")
query = f"SELECT * FROM users WHERE email = '{email}'"
db.execute(text(query))

# Becomes: SELECT * FROM users WHERE email = 'admin'--'
# Comment (--) removes password check
```

**Fix:**
```python
# Correct - parameterized query
email = request.get("email")
db.execute(
    text("SELECT * FROM users WHERE email = :email"),
    {"email": email}
)

# SQLAlchemy escapes the email value safely
```

Or better, use ORM:
```python
# Best - ORM automatically parameterizes
db.query(User).filter(User.email == email).first()
```

**Why this matters:**
String concatenation treats user input as SQL code. Parameterization treats it as data.

### Pitfall 3: Missing Authorization Check

**Symptom:**
User can view other users' scans by changing scan ID in URL.

**Cause:**
```python
# Vulnerable - no ownership check
@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(404)
    return scan  # Returns any scan, regardless of ownership
```

**Fix:**
```python
# Correct - ask for the scan of this user
@router.get("/scans/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    scan = ScanRepository.get_by_id(db, scan_id, current_user.id)
    if not scan:
        raise HTTPException(404)

    return scan
```

**Why this matters:**
Authentication proves who you are. Authorization proves what you can access. Both are required.

## Debugging Tips

### Issue Type 1: JWT Token Appears Invalid But Format Looks Correct

**Problem:** Getting 401 errors when using a token that decodes properly on jwt.io.

**How to debug:**

1. Check token expiration:
```python
import datetime
import jwt

token = "eyJ..."
decoded = jwt.decode(token, options={"verify_signature": False})  # Only for debugging
print(decoded)
# {"sub": "1", "email": "user@example.com", "exp": 1704067200}

exp_time = datetime.datetime.fromtimestamp(decoded["exp"])
now = datetime.datetime.now()
print(f"Expires: {exp_time}, Now: {now}, Valid: {exp_time > now}")
```

2. Verify secret key matches:
```python
# In Python shell with access to settings
from config import settings
print(f"SECRET_KEY: {settings.SECRET_KEY}")
# Make sure this matches the key used to create the token
```

3. Check algorithm matches:
```python
# Decode header without verification
import base64
import json

token = "eyJ..."
header = token.split(".")[0]
# Add padding if needed
padding = 4 - (len(header) % 4)
if padding != 4:
    header += "=" * padding

decoded_header = json.loads(base64.urlsafe_b64decode(header))
print(decoded_header)
# {"alg": "HS256", "typ": "JWT"}

# Make sure "alg" matches settings.ALGORITHM
```

**Common causes:**
- Token expired (check `exp` claim)
- Wrong secret key (dev vs prod environments)
- Algorithm mismatch (created with HS256, verifying with RS256)

### Issue Type 2: All Tests Return an Error

**Problem:** All test results return `status="error"`, which means the scanner could not test the target.

**How to debug:**

1. Look at the `details` of a result. They start with "No verdict:" and say why:

| Details contain | Meaning |
|-----------------|---------|
| `Target answered HTTP 401` | Target needs a token, pass it as `auth_token` |
| `Target answered HTTP 404` | There is no endpoint at this URL |
| `Stopped at the limit of 40 seconds` | Target is too slow or does not answer at all |
| `Target rate limited the scan` | Target answered 429 and the wait it asked for is too long or missing |
| `has no public address` | Target is internal, or its name does not exist. The production stack does not scan either unless `SCANNER_ALLOW_PRIVATE_TARGETS` is set |
| `NameResolutionError` | DNS issue. Only shown where internal targets are allowed, like in the development stack |
| `CERTIFICATE_VERIFY_FAILED` | TLS problem, for example a self-signed certificate |
| `Connection refused` | Nothing listens there. For the scanner, `localhost` is its own container and not your machine |

2. Test target is accessible from the backend container:
```bash
docker exec apisec_backend_dev python -c "
import requests
response = requests.get('https://target-api.com/endpoint', timeout=10)
print(response.status_code, response.elapsed, response.history)
"

# Check:
# - Does connection succeed?
# - How long does the response take?
# - Are there redirects?
```

3. Check time limits if the target is slow:
```python
# config.py
SCANNER_CONNECTION_TIMEOUT: int = 10  # For a connection, and for the next piece of an answer
SCANNER_MAX_SECONDS_PER_TEST: int = 40  # For all requests of a test
```

To give a slow target more time, raise the second value. `proxy_read_timeout` in both files in `conf/nginx/` and `timeout` in `frontend/src/lib/api.ts` have to grow with it, because they have to outlast all four tests and the time it takes to store the results. `tests/test_deployment.py` does the calculation for you.

4. Try with another target:
```bash
# 20 requests are the least the rate limit test needs
curl -X POST http://localhost:44800/scans/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "target_url": "https://httpbin.org/get",
    "tests_to_run": ["rate_limit"],
    "max_requests": 20
  }'
```

**Common causes:**
- Target requires VPN or is behind firewall
- Target rate limiting scanner (ironically)
- DNS resolution failing in Docker network
- TLS certificate issues (self-signed, expired)

### Issue Type 3: Database Deadlock Errors

**Problem:** Intermittent `DeadlockDetected` errors under concurrent load.

**How to debug:**

1. Check transaction order:
```sql
-- PostgreSQL query to see locks
SELECT
  pid,
  state,
  query_start,
  state_change,
  query
FROM pg_stat_activity
WHERE state = 'active';
```

2. Look for transaction patterns:
```python
# Problematic pattern - different order
# Thread 1:
UPDATE scans SET ... WHERE id = 1;
UPDATE test_results SET ... WHERE scan_id = 1;

# Thread 2:
UPDATE test_results SET ... WHERE scan_id = 2;
UPDATE scans SET ... WHERE id = 2;

# Thread 1 locks scans.id=1, waits for test_results
# Thread 2 locks test_results.scan_id=2, waits for scans
# = Deadlock
```

3. Fix by consistent ordering:
```python
# Both threads update in same order = no deadlock
# Always update parent (scans) before child (test_results)
UPDATE scans SET ... WHERE id = ?;
UPDATE test_results SET ... WHERE scan_id = ?;
```

**Common causes:**
- Multiple transactions updating same rows in different orders
- Long-running transactions holding locks
- Missing indexes causing table scans that lock many rows

## Code Organization Principles

### Why Routes Stay Thin

Routes in `routes/scans.py` are intentionally simple:
```python
@router.post("/", response_model=ScanResponse)
def create_scan(
    request: Request,
    scan_request: ScanRequest,
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> ScanResponse:
    client = identify_client(request)
    return ScanService.run_scan(db, current_user.id, scan_request, client)
```

Just 3 steps:
1. Dependency injection provides db and current_user
2. Take what the service needs out of the request, which the service itself never sees
3. Call service layer and return result

**All business logic lives in services.** Routes handle HTTP concerns:
- Parsing request
- Validating with Pydantic
- Checking authentication
- Serializing response

This makes routes easy to test:
```python
# Test route with mocked service
def test_create_scan(mock_service):
    mock_service.run_scan.return_value = fake_scan

    response = client.post("/scans/", json={...})

    assert response.status_code == 201
    assert mock_service.run_scan.called
```

No need to mock database, scanners, or any complex logic. Service is mocked, route just handles HTTP.

### Naming Conventions

- `*Repository` = Data access classes (UserRepository, ScanRepository)
- `*Service` = Business logic classes (AuthService, ScanService)
- `*Scanner` = Security test implementations (SQLiScanner, AuthScanner)
- `*Create`, `*Request`, `*Response` = Pydantic validation models (UserCreate, ScanRequest, ScanResponse)
- `get_*` functions = FastAPI dependencies (get_db, get_current_user)
- `_private_method` = Internal helper (not part of public interface)

Following these patterns makes it easier to find code. Need to add a database query? Look in repositories. Need to change business logic? Look in services.

## Extending the Code

### Adding a New Security Test (XSS Example)

Want to add XSS (Cross-Site Scripting) detection? Here's the complete process:

**1. Create scanner** `backend/scanners/xss_scanner.py`. The payloads are already there, in `XSSPayloads` in `payloads.py`:
```python
from typing import Any

from .base_scanner import BaseScanner
from .payloads import XSSPayloads
from core.enums import TestType, ScanStatus, Severity
from schemas.test_result_schemas import TestResultCreate

class XSSScanner(BaseScanner):
    """
    Tests for Cross-Site Scripting vulnerabilities
    """

    def scan(self) -> TestResultCreate:
        self.get_successful_response()  # No verdict if the target answers 404

        reflected_test = self._test_reflected_xss()

        if reflected_test["vulnerable"]:
            return TestResultCreate(
                test_name=TestType.XSS,
                status=ScanStatus.VULNERABLE,
                severity=Severity.HIGH,
                details=f"Reflected XSS detected: {reflected_test['payload']}",
                evidence_json=reflected_test,
                recommendations_json=[
                    "Encode user input before rendering in HTML",
                    "Use Content-Security-Policy headers",
                    "Validate input on server side",
                ],
            )

        return TestResultCreate(
            test_name=TestType.XSS,
            status=ScanStatus.SAFE,
            severity=Severity.INFO,
            details="No XSS vulnerabilities detected",
            evidence_json=reflected_test,
            recommendations_json=[],
        )

    def _test_reflected_xss(self) -> dict[str, Any]:
        payloads = XSSPayloads.get_basic_payloads()

        for payload in payloads:
            response = self.make_request("GET", "/", params={"q": payload}, retry=False)

            # Check if payload appears unencoded in response
            if payload in response.text:
                return {
                    "vulnerable": True,
                    "payload": payload,
                    "status_code": response.status_code,
                }

        return {"vulnerable": False}
```

**2. Add enum value** in `backend/core/enums.py`:
```python
class TestType(StrEnum):
    # ... existing
    XSS = "xss"
```

**3. Tell the database**. The column `test_name` has the type `testtype`, a list of values that Postgres keeps itself. SQLAlchemy creates it together with the tables and never changes it afterwards. A new database gets the new list. One that exists keeps the old one, and saving an XSS result fails with `invalid input value for enum testtype: "XSS"`. Add the value while the development stack is running:
```bash
docker exec apisec_db_dev psql -U apiuser -d apisecurity \
  -c "ALTER TYPE testtype ADD VALUE 'XSS'"
```

It has to be `XSS` and not `xss`, because SQLAlchemy stores the name of the enum member. If you don't need the data, `docker compose -f dev.compose.yml down -v` throws it away instead, and the next start creates a new database.

**4. Register scanner** in `backend/services/scan_service.py`:
```python
from scanners.xss_scanner import XSSScanner

scanner_mapping: dict[TestType, type[BaseScanner]] = {
    # ... existing
    TestType.XSS: XSSScanner,
}
```

**5. Update frontend** in `frontend/src/config/constants.ts`. The form shows a checkbox for every test type in there, and its validation accepts the same list:
```typescript
export const SCAN_TEST_TYPES = {
  // ... existing
  XSS: 'xss',
} as const

export const TEST_TYPE_LABELS: Record<ScanTestType, string> = {
  // ... existing
  [SCAN_TEST_TYPES.XSS]: 'Cross-Site Scripting',
}
```

**6. Make room for a fifth test** in `backend/config.py`. Nginx and the frontend wait 180 seconds for a scan, and five tests of 40 seconds take longer than that:
```python
SCANNER_MAX_SECONDS_PER_TEST: int = 33
```

Five times 33 are 165 seconds. The other 15 are not too many, because the results have to be stored before the scan can answer. If the database is slow, that takes up to twice `DATABASE_PATIENCE_SECONDS`, which is 10.

That's it. Routes, schemas, and repositories stay as they are, because they accept whatever `TestType` lists.

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has extension ideas from adding stored XSS detection to implementing custom scanner plugins
2. **Modify scanners** - Change SQLi payload timing thresholds, add new auth bypass techniques, implement DOM-based XSS detection
3. **Read related projects** - The docker-security-audit project builds on container scanning concepts, network-traffic-analyzer goes deeper into packet analysis
