# 02-ARCHITECTURE.md

# System Architecture

This document breaks down how the system is designed and why certain architectural decisions were made.

## High Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          Client Browser                          │
└────────────────────────┬────────────────────────────────────────┘
                         │ HTTP (in production behind a proxy with TLS)
                         ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Nginx Reverse Proxy                         │
│  - Routes /api/* → Backend (FastAPI)                            │
│  - Routes /* → Frontend (Static Files)                          │
│  - Handles compression, caching                                 │
└──────────────┬─────────────────────────┬────────────────────────┘
               │                         │
               ▼                         ▼
┌──────────────────────────┐   ┌─────────────────────────────────┐
│   Backend (FastAPI)      │   │   Frontend (React/Vite)         │
│  ┌────────────────────┐  │   │  ┌───────────────────────────┐  │
│  │     Routes         │  │   │  │    Components             │  │
│  │  /auth, /scans     │  │   │  │  Auth, Scan UI            │  │
│  └─────────┬──────────┘  │   │  └─────────┬─────────────────┘  │
│            ▼              │   │            │                    │
│  ┌────────────────────┐  │   │  ┌───────────────────────────┐  │
│  │    Services        │  │   │  │    TanStack Query         │  │
│  │  Business Logic    │  │   │  │  Server State Mgmt        │  │
│  └─────────┬──────────┘  │   │  └─────────┬─────────────────┘  │
│            ▼              │   │            │                    │
│  ┌────────────────────┐  │   │  ┌───────────────────────────┐  │
│  │   Repositories     │  │   │  │    Zustand Stores         │  │
│  │  Data Access       │  │   │  │  Local State Mgmt         │  │
│  └─────────┬──────────┘  │   │  └───────────────────────────┘  │
│            │              │   │                                 │
│  ┌─────────▼──────────┐  │   └─────────────────────────────────┘
│  │    Scanners        │  │
│  │  RateLimit, Auth,  │  │
│  │  SQLi, IDOR        │  │
│  └────────────────────┘  │
└──────────────┬────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────────┐
│                    PostgreSQL Database                           │
│  Tables: users, scans, test_results                             │
└─────────────────────────────────────────────────────────────────┘
```

### Component Breakdown

**Nginx Reverse Proxy**
- Purpose: Single entry point for all HTTP traffic
- Responsibilities: Route requests based on path, serve static files, compress responses, set cache headers for static assets
- Interfaces: Listens on port 80, which is published as `127.0.0.1:44380`, proxies to backend on internal port 8000. It does not speak HTTPS, that is the job of the proxy in front of a production deployment

**FastAPI Backend**
- Purpose: REST API server providing authentication and scanning services
- Responsibilities: Validate requests, enforce authentication, execute security scans, store results, return JSON responses
- Interfaces: Exposes HTTP endpoints at `/auth/*` and `/scans/*`, connects to PostgreSQL for data persistence

**React Frontend**
- Purpose: User interface for creating scans and viewing results
- Responsibilities: Form validation, API communication, state management, result visualization
- Interfaces: Communicates with backend via `/api` prefix, renders in browser

**PostgreSQL Database**
- Purpose: Persistent storage for users, scans, and test results
- Responsibilities: Data integrity, relationship enforcement, query optimization
- Interfaces: Accepts connections from backend on port 5432, enforces foreign key constraints

**Scanner Modules**
- Purpose: Execute security tests against target APIs
- Responsibilities: Send HTTP requests, analyze responses, detect vulnerabilities, collect evidence
- Interfaces: Inherit from `BaseScanner`, return `TestResultCreate` schemas

## Data Flow

### Primary Use Case: Creating and Running a Scan

Step by step walkthrough of what happens when a user submits a new scan:

```
1. User submits form → Frontend validates (Zod schema)
   Input: { targetUrl, authToken, testsToRun, maxRequests }
   Validation happens in scanSchema in frontend/src/lib/validation.ts

2. Frontend → POST /api/scans/ → Nginx
   Adds Authorization header with JWT from localStorage
   Request routed based on /api prefix

3. Nginx → Backend (create_scan in routes/scans.py)
   Proxy passes to http://backend:8000/scans/
   Preserves headers including Authorization
   Adds the client address in X-Forwarded-For
   Waits up to 180 seconds for the answer

4. Route handler → Dependencies check auth
   get_current_user() in core/dependencies.py extracts JWT, validates,
   loads user from DB, refuses deactivated accounts
   @limiter.limit("15/minute") - rate limits this endpoint

5. Route → Service layer (ScanService.run_scan in services/scan_service.py)
   Takes one of the 10 scan slots of this worker, or answers 503
   Answers 429 if 3 scans of the same client are running already
   Gives the database connection back while the scan runs

6. Service → Scanner modules (scanners/*.py)
   Loops through requested tests (rate_limit, auth, sqli, idor)
   Instantiates appropriate scanner class for each test
   Each scanner inherits from BaseScanner

7. Scanner → Target API
   Connects to public addresses only, unless the settings allow others
   Makes HTTP requests below the URL the user entered
   Implements retry logic, request spacing, timeout handling
   Stops at 40 seconds or at the requested number of requests
   Base logic in backend/scanners/base_scanner.py

8. Scanner analyzes responses → Returns TestResultCreate
   Detects vulnerabilities based on:
   - Status codes (429 for rate limiting)
   - Response content (SQL errors)
   - Timing differences (blind SQLi)
   - Header patterns (JWT algorithms)
   A test without a usable answer raises an exception instead,
   the service turns it into a result with status "error"

9. Service saves scan and results → Repositories → Database
   ScanRepository.create_scan() and
   TestResultRepository.create_test_result() for each scanner output
   One transaction, so a scan is never stored without its results

10. Service → Route → JSON response
    ScanResponse includes full scan with nested test_results
    Frontend receives and redirects to /scans/{id}

11. Frontend fetches full scan → GET /api/scans/{id}
    TanStack Query caches result
    Renders TestResultCard for each result
```

Example with code references:

```python
# Step 4 and 5: Route handler
@router.post("/", response_model=ScanResponse)
@limiter.limit(settings.API_RATE_LIMIT_SCAN)  # "15/minute"
def create_scan(
    request: Request,
    scan_request: ScanRequest,
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),  # Auth check
) -> ScanResponse:
    client = identify_client(request)
    return ScanService.run_scan(db, current_user.id, scan_request, client)

# Step 6: Service picks the scanner for each test
scanner_mapping: dict[TestType, type[BaseScanner]] = {
    TestType.RATE_LIMIT: RateLimitScanner,
    TestType.AUTH: AuthScanner,
    TestType.SQLI: SQLiScanner,
    TestType.IDOR: IDORScanner,
}

scanner = scanner_mapping[test_type](
    target_url=str(scan_request.target_url),
    auth_token=scan_request.auth_token,
    max_requests=scan_request.max_requests,
)

with scanner.session:
    return scanner.scan()  # Execute the test

# Step 9: Save to database
scan = ScanRepository.create_scan(
    db=db,
    user_id=user_id,
    target_url=str(scan_request.target_url),
    scan_date=started_at,
    commit=False,
)
db.flush()  # Assigns scan.id without ending the transaction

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

db.commit()
```

`create_scan` is a plain function although FastAPI supports async handlers. It blocks for as long as the scan takes, and an async handler that blocks stops the event loop and with it every other request of that worker. FastAPI runs plain functions in a thread pool, where they only occupy a thread.

### Secondary Use Case: User Registration Flow

```
1. User fills registration form → Frontend validates
   Zod schema checks: email format, password strength (8+ chars, 72 bytes at most,
   uppercase, lowercase, number)
   registerSchema in frontend/src/lib/validation.ts, UserCreate checks the same again

2. POST /api/auth/register → Rate limited to 15/minute
   Prevents automated account creation abuse
   register in backend/routes/auth.py

3. Service hashes password with bcrypt
   hash_password in core/security.py uses bcrypt.gensalt() and hashpw()
   Salt automatically generated per password
   bcrypt cannot hash more than 72 bytes, which is why step 1 has that limit

4. Repository creates user record
   UserRepository.create_user(email, hashed_password)
   Sets is_active=True, created_at=UTC timestamp

5. Database checks the unique index on the email
   Refuses the record if the email is taken, the service answers 400

6. Response returns user data (NOT password)
   UserResponse schema excludes hashed_password field
   Frontend redirects to login page
```

It is tempting to look the email up first and only insert if nothing is found. Two requests that arrive together would both find nothing, and the second insert would fail with an error nobody expects. The index cannot be fooled that way, so `register_user` relies on it alone.

## Design Patterns

### Repository Pattern

**What it is:**
Abstraction layer between business logic and data access. All database queries go through repository classes that provide clean interfaces.

**Where we use it:**
- `repositories/user_repository.py` - User CRUD operations
- `repositories/scan_repository.py` - Queries for the scans of one user, with eager loading
- `repositories/test_result_repository.py` - Stores the results of a scan

**Why we chose it:**
Keeps services clean and testable. Services call `UserRepository.get_by_email(db, email)` instead of writing raw queries. If we switch from SQLAlchemy to a different ORM or database entirely, we only change repository implementations, not service logic.

**Trade-offs:**
- Pros: Testable (mock repositories), maintainable (queries in one place), flexible (swap implementations)
- Cons: Extra layer of abstraction, more files to navigate, can feel like overkill for simple CRUD

Example implementation:

```python
# repositories/user_repository.py
class UserRepository:
    """
    Repository for User database operations
    """
    @staticmethod
    def get_by_id(db: Session, user_id: int) -> User | None:
        return db.query(User).filter(User.id == user_id).first()

    @staticmethod
    def get_by_email(db: Session, email: str) -> User | None:
        return db.query(User).filter(User.email == email).first()

    @staticmethod
    def create_user(
        db: Session,
        email: str,
        hashed_password: str,
        commit: bool = True
    ) -> User:
        user = User(email=email, hashed_password=hashed_password)
        db.add(user)
        if commit:
            db.commit()
            db.refresh(user)
        return user
```

Services use it:

```python
# services/auth_service.py
hashed_password = hash_password(user_data.password)

try:
    user = UserRepository.create_user(
        db=db,
        email=user_data.email,
        hashed_password=hashed_password,
    )
except IntegrityError:
    db.rollback()
    raise HTTPException(status_code=400, detail="Email already registered") from None
```

### Dependency Injection (FastAPI's Depends)

**What it is:**
FastAPI's dependency injection system automatically provides values to route handler parameters. Used for database sessions, authentication, rate limiting.

**Where we use it:**
Every route handler in `routes/auth.py` and `routes/scans.py` uses dependencies:

```python
# routes/scans.py
@router.post("/", response_model=ScanResponse)
@limiter.limit(settings.API_RATE_LIMIT_SCAN)
def create_scan(
    request: Request,  # Injected by FastAPI
    scan_request: ScanRequest,  # Parsed and validated from request body
    db: Session = Depends(get_db),  # Database session injected
    current_user: UserResponse = Depends(get_current_user),  # Auth check injected
) -> ScanResponse:
    client = identify_client(request)
    return ScanService.run_scan(db, current_user.id, scan_request, client)
```

**Why we chose it:**
Clean separation of concerns. The route handler doesn't know how to:
- Get a database session (handled by `get_db`)
- Validate JWT tokens (handled by `get_current_user`)
- Parse request bodies (handled by Pydantic)

This makes testing easier - mock the dependencies, not the entire request cycle.

**Trade-offs:**
- Pros: Testable, reusable, explicit dependencies, automatic cleanup (session closing)
- Cons: "Magic" behavior for beginners, debugging can be tricky if dependency fails

The `get_current_user` dependency implementation (`core/dependencies.py`):

```python
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> UserResponse:
    """
    FastAPI dependency to extract and verify the current authenticated user
    """
    try:
        payload = decode_token(credentials.credentials)
        user_id = int(payload.get("sub", ""))

        user = UserRepository.get_by_id(db, user_id)

        if not user or user.email != payload.get("email"):
            raise HTTPException(status_code=401, detail="User not found")

        if not user.is_active:
            raise HTTPException(status_code=401, detail="Account is inactive")

        return UserResponse.model_validate(user)

    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")
```

### Template Method (BaseScanner Abstract Class)

**What it is:**
Define the skeleton of an algorithm in a base class, let subclasses override specific steps. All scanners share common HTTP logic but implement their own `scan()` method.

**Where we use it:**
`scanners/base_scanner.py` provides common functionality:

```python
class BaseScanner(ABC):
    def __init__(self, target_url: str, auth_token: str | None = None, max_requests: int | None = None):
        self.target_url = target_url
        self.auth_token = auth_token
        self.max_requests = max_requests or settings.SCANNER_MAX_REQUESTS_PER_TEST
        self.session = self._create_session()
        self.started_at = time.monotonic()
        self.last_request_time = 0.0
        self.request_count = 0

    def build_url(self, endpoint: str, params: dict[str, str] | None = None) -> str:
        """URL below the target: "/" is the target itself, "/42" a path below it"""

    def send_once(self, method: str, endpoint: str, *, params=None, timeout=None, **kwargs: Any) -> requests.Response:
        """One request, counted against the limits on requests and time"""

    def make_request(self, method: str, endpoint: str, *, retry: bool = True, **kwargs: Any) -> requests.Response:
        """send_once with spacing, retries, and waiting when the target answers 429"""

    def get_successful_response(self) -> requests.Response:
        """The target itself, or no verdict if it does not answer with a 2xx status"""

    def get_baseline_timing(self, endpoint: str, samples: int | None = None) -> tuple[float, float]:
        """Statistical baseline for time-based detection"""

    @abstractmethod
    def scan(self) -> TestResultCreate:
        """Must be implemented by specific scanner classes"""
```

Subclasses implement `scan()`:

```python
# scanners/sqli_scanner.py
class SQLiScanner(BaseScanner):
    def scan(self) -> TestResultCreate:
        normal = self.get_successful_response()

        error_based_test = self._test_error_based_sqli()
        if error_based_test["vulnerable"]:
            return self._create_vulnerable_result(...)

        boolean_based_test = self._test_boolean_based_sqli(normal)
        if boolean_based_test["vulnerable"]:
            return self._create_vulnerable_result(...)

        time_based_test = self._test_time_based_sqli()
        if time_based_test["vulnerable"]:
            return self._create_vulnerable_result(...)

        if self.dropped_payloads:
            raise ScanInconclusiveError(...)

        return TestResultCreate(status=ScanStatus.SAFE, ...)
```

A test can end in three ways: it found something, it found nothing, or it could not tell. The third one is an exception, `ScanInconclusiveError` or whatever `requests` raises, because a `return` for it is too easy to forget. A scanner that catches an error and moves on ends at the last line, and a server that is switched off comes out as safe.

**Why we chose it:**
Eliminates code duplication. Request spacing, retry logic, session management, and the limits on time and requests - written once in `BaseScanner`, used by all four scanner types.

**Trade-offs:**
- Pros: DRY principle, consistent behavior, easy to add new scanners
- Cons: Tight coupling to base class, inheritance can be limiting

## Layer Separation

The backend uses a three-layer architecture:

```
┌────────────────────────────────────┐
│    Layer 1: Routes                 │
│    - HTTP request/response         │
│    - Validation (Pydantic)         │
│    - Auth checks (dependencies)    │
│    - Rate limiting                 │
└────────────────┬───────────────────┘
                 ↓
┌────────────────────────────────────┐
│    Layer 2: Services               │
│    - Business logic                │
│    - Orchestration                 │
│    - Transaction management        │
│    - Error handling                │
└────────────────┬───────────────────┘
                 ↓
┌────────────────────────────────────┐
│    Layer 3: Repositories           │
│    - Database queries              │
│    - Data access only              │
│    - No business logic             │
└────────────────────────────────────┘
```

### Why Layers?

Separation makes each layer testable in isolation:
- Test routes with mocked services
- Test services with mocked repositories
- Test repositories against a real test database

It also enforces single responsibility. Routes don't write SQL. Services don't parse HTTP headers. Repositories don't implement business rules.

### What Lives Where

**Layer 1: Routes** (`routes/auth.py`, `routes/scans.py`)
- Files: Route handler functions decorated with `@router.get/post/delete`
- Imports: Can import from services, schemas, dependencies
- Forbidden: Direct database access, business logic, calling repositories directly

Example route:

```python
# routes/scans.py
@router.get("/{scan_id}", response_model=ScanResponse)
@limiter.limit(settings.API_RATE_LIMIT_DEFAULT)
def get_scan(
    request: Request,
    scan_id: int = Path(ge=1, le=POSTGRES_MAX_INTEGER),
    db: Session = Depends(get_db),
    current_user: UserResponse = Depends(get_current_user),
) -> ScanResponse:
    """
    Get a specific scan by ID
    """
    return ScanService.get_scan_by_id(db, scan_id, current_user.id)
```

The bounds on `scan_id` are those of the column it is compared with. A Python `int` has no maximum, a PostgreSQL `INTEGER` ends at 2147483647, and comparing it with anything larger is an error and not an empty result. The route turns that away with a 422 before a query is built. `skip` and `limit` of `get_user_scans` have bounds for the same reason.

**Layer 2: Services** (`services/auth_service.py`, `services/scan_service.py`)
- Files: Service classes with static methods
- Imports: Repositories, models, schemas, utilities
- Forbidden: Request and response objects, direct SQL queries. They do raise `HTTPException`, so the status code of an error is decided where the error is found

Example service method:

```python
# services/scan_service.py
@staticmethod
def run_scan(
    db: Session,
    user_id: int,
    scan_request: ScanRequest,
    client: str,
) -> ScanResponse:
    # Execute each requested test, without holding a database connection.
    # Too many scans at once end here, with a 503 or a 429
    with occupy_slot(client):
        db.commit()
        started_at = datetime.now(UTC)
        tests = sorted(
            scan_request.tests_to_run,
            key=lambda test_type: test_type is TestType.RATE_LIMIT,
        )
        results = [ScanService._run_test(test_type, scan_request) for test_type in tests]

    # Save the scan and all results in one transaction
    scan = ScanRepository.create_scan(..., scan_date=started_at, commit=False)
    db.flush()

    for result in results:
        TestResultRepository.create_test_result(db=db, scan_id=scan.id, ..., commit=False)

    db.commit()
    db.refresh(scan)
    return ScanResponse.model_validate(scan)
```

The order is deliberate. The login check has already used the session, and a session keeps its connection until the transaction ends. The first `db.commit()` ends it. Without that line every running scan would hold one of the 15 connections of the pool for as long as its target takes to answer, and leave few for everybody else.

`sorted()` moves the rate limit test to the end, because `False` comes before `True`, and leaves the others in the order of the request. That test sends requests until the target refuses them. Any test after it would be refused as well and end without a verdict.

**Layer 3: Repositories** (`repositories/user_repository.py`, `repositories/scan_repository.py`, `repositories/test_result_repository.py`)
- Files: Repository classes with static methods for database operations
- Imports: Models, SQLAlchemy, config
- Forbidden: Business logic, HTTP handling, calling other repositories

Example repository method:

```python
# repositories/scan_repository.py
@staticmethod
def get_by_user(
    db: Session,
    user_id: int,
    skip: int = 0,
    limit: int | None = None
) -> list[Scan]:
    """
    Get all scans for a user with pagination
    """
    if limit is None:
        limit = settings.DEFAULT_PAGINATION_LIMIT

    return (
        db.query(Scan)
        .options(joinedload(Scan.test_results))  # Eager load relationships
        .filter(Scan.user_id == user_id)
        .order_by(Scan.scan_date.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
```

## Data Models

### User Model

```python
# models/User.py
class User(BaseModel):
    """
    Stores authentication credentials and user information
    """
    __tablename__ = "users"

    email = Column(
        String(settings.EMAIL_MAX_LENGTH),  # 255 chars
        unique=True,
        nullable=False,
        index=True,  # Fast lookups by email
    )
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
```

**Fields explained:**
- `id`: Auto-incrementing primary key (inherited from `BaseModel`)
- `email`: Unique identifier for login, indexed for fast authentication queries
- `hashed_password`: Bcrypt hash, never stored in plaintext, never returned in API responses
- `is_active`: Soft delete flag, allows disabling accounts without losing data. [Turning an Account Off](#turning-an-account-off) shows how
- `created_at`, `updated_at`: Timestamps inherited from `BaseModel`

**Relationships:**
- One-to-many with Scan: `user.scans` returns all scans created by this user
- Defined by the relationship `user` in the Scan model, whose `backref` adds `scans` to this one

### Scan Model

```python
# models/Scan.py
class Scan(BaseModel):
    """
    Stores metadata about scans performed on target URLs
    """
    __tablename__ = "scans"

    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),  # Delete scans when user deleted
        nullable=False,
        index=True,
    )
    target_url = Column(
        String(settings.URL_MAX_LENGTH),  # 2048 chars
        nullable=False,
    )
    scan_date = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    user = relationship(
        "User",
        backref=backref(
            "scans",
            cascade="all, delete-orphan",
            passive_deletes=True,  # Leave it to ON DELETE CASCADE
        ),
    )
    test_results = relationship(
        "TestResult",
        back_populates="scan",
        cascade="all, delete-orphan",  # Delete results when scan deleted
    )
```

**Fields explained:**
- `user_id`: Foreign key to users table, indexed for filtering scans by user
- `target_url`: URL that was scanned, up to 2048 chars for long query strings
- `scan_date`: When scan was initiated, timezone-aware datetime in UTC
- `CASCADE`: When user is deleted, their scans are deleted. When scan is deleted, its test results are deleted

**Relationships:**
- Many-to-one with User: `scan.user` gets the user who created it
- One-to-many with TestResult: `scan.test_results` gets all vulnerability findings

`ondelete="CASCADE"` alone is not enough when a user is deleted. SQLAlchemy takes care of its relationships itself, and without a `cascade` that means: it sets `user_id` of every scan to NULL before it deletes the user. The column does not allow that, so the whole deletion fails. `cascade` tells it that the scans go too, and `passive_deletes` that it does not have to load them all for that, because the database deletes them.

### TestResult Model

```python
# models/TestResult.py
class TestResult(BaseModel):
    """
    Stores individual test results for each security scan
    """
    __tablename__ = "test_results"

    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    test_name = Column(
        Enum(TestType),  # rate_limit, auth, sqli, idor
        nullable=False,
        index=True,
    )
    status = Column(
        Enum(ScanStatus),  # vulnerable, safe, error
        nullable=False,
        index=True,
    )
    severity = Column(
        Enum(Severity),  # critical, high, medium, low, info
        nullable=False,
        index=True,
    )
    details = Column(Text, nullable=False)
    evidence_json = Column(JSON, nullable=False, default=dict)
    recommendations_json = Column(JSON, nullable=False, default=list)
```

**Fields explained:**
- `scan_id`: Foreign key to scans table, which scan this result belongs to
- `test_name`: Enum constraining values to valid test types, indexed for filtering by test. SQLAlchemy stores the name of the member and not its value, so `rate_limit` in the API is `RATE_LIMIT` in the table
- `status`: Enum for vulnerable/safe/error, indexed for finding all vulnerabilities
- `severity`: Enum for CRITICAL/HIGH/MEDIUM/LOW/INFO, indexed for prioritization
- `details`: Text description of what was found
- `evidence_json`: JSON storing response codes, payloads, timings - varies by test type
- `recommendations_json`: Array of strings with remediation steps

**Why JSON columns:**
Evidence varies by test type:
- Rate limit test: `{"rate_limit_info": {...}, "bypass_details": {"bypass_method": "IP Header Spoofing", ...}}`
- SQLi test: `{"database_type": "mysql", "payload": "' OR 1=1--", "error_signature": "sql syntax", ...}`
- Auth test: `{"algorithm_variant": "none", "status_code": 200, ...}`

JSON flexibility lets each scanner store relevant data without schema changes.

**Text from a target:**
`details` and `evidence_json` quote the target, and a target can answer with anything. Two kinds of characters do no harm there and break things here. PostgreSQL stores no NUL in a text, so the scan could not be saved. And half of a surrogate pair cannot be written as UTF-8, so no answer that contains one could be sent, which is every list with that scan in it. `requests` decodes a body with the character set that the target names, and `charset=utf-7` is all it takes to get such a half. `Storable` in `schemas/test_result_schemas.py` puts a replacement character in their place, when a result is created and again when it is read.

## Security Architecture

### Threat Model

What we're protecting against:

1. **Unauthorized access to scan data** - Users should only see their own scans. Attacker tries to view or delete scan ID 123 when they only created scan ID 456. Defense: Every query in `repositories/scan_repository.py` asks for the owner as well, so the scan of somebody else is not found. The answer is the same 404 as for a scan that does not exist, and does not tell which IDs are in use.

2. **Token theft and replay** - Attacker steals JWT from network traffic or XSS. Defense: HTTPS in production, which the stack leaves to the proxy in front of it, limited token lifetime (24 hours from `ACCESS_TOKEN_EXPIRE_MINUTES` in `config.py`), httpOnly cookies (not implemented but recommended, the frontend keeps the token in localStorage). Deactivating the account stops a stolen token at once, because `get_current_user` checks `is_active` on every request.

3. **Brute force login attempts** - Attacker tries common passwords against accounts. Defense: The rate limit on `login` in `routes/auth.py` allows 20 attempts per minute, client, and gunicorn worker. With the four workers of the production image that adds up to 80 at most. A client is an IPv4 address or an IPv6 network. bcrypt makes password verification slow.

4. **SQL injection in scanner payloads** - Malicious user creates scan with SQLi payload as target URL hoping to exploit our database. Defense: All database access uses parameterized queries via SQLAlchemy, never concatenation.

5. **Resource exhaustion** - Attacker submits scans repeatedly, or scans a server of his own that answers slowly or never stops sending. Defense: Rate limiting on scan creation (15/minute), at most 10 scans at the same time per worker, and limits for every test: 40 seconds, max_requests (50 at most), and 1 MiB per response with 64 KiB of headers. The 40 seconds also hold against a server that sends one byte at a time, [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows how. A test that is named twice in a request runs once. The rate limit alone would not protect the 10 slots: a scan of a slow server lasts 160 seconds, so four of them per minute keep all slots taken. That is why a single client gets 3 at most.

6. **Forged tokens** - Attacker signs a token for any user himself because he knows or guesses the signing key. Defense: `SECRET_KEY` has no default in production, and the settings refuse one that is shorter than 32 characters or still an example value.

7. **Server-side request forgery (SSRF)** - A user scans `http://db:5432` or `http://169.254.169.254`, and the results tell him what runs in a network he cannot reach himself. Defense: The scanners only connect to public addresses, everything else ends the test with an error. More on that below.

8. **Finding out who has an account** - Attacker logs in with a list of addresses and compares the answers. Defense: An unknown address and a wrong password get the same message after the same work, `login_user` checks the password in both cases. After a change of `BCRYPT_ROUNDS` that is only true for accounts that have logged in since, [Authentication Flow](#authentication-flow) explains why. The sign-up does tell that an address is taken. Hiding that takes a mail to the address in question, which this project cannot send, so the 15 sign-ups per minute are the only thing that slows it down.

What we're NOT protecting against (out of scope):

- **DDoS attacks** - Application-level rate limiting can't stop volumetric network floods. Requires infrastructure defenses (CloudFlare, AWS Shield).
- **Database compromise** - If attacker gains direct database access, they can read all data. Requires infrastructure hardening, encrypted columns for sensitive data.

### Where Scans May Connect To

Sending requests to a URL that a stranger typed in is the whole point of this application, and it is also the definition of SSRF. The backend can reach the database, and depending on where it runs, a lot more. Refused, reset, and unanswered connections all look different in the results, so without a check a scan is a port scanner for that network.

The check is in `TargetConnection` in `scanners/egress.py`, at the point where a connection is opened:

```python
def _new_conn(self) -> socket.socket:
    host, longest_wait = self.host, self.longest_wait
    addresses = self._find_addresses()[:MOST_ADDRESSES]  # Raises if none is allowed
    seconds_left = self.timeout
    deadline = time.monotonic() + seconds_left

    while True:
        self.timeout = seconds_left / len(addresses)
        self.host = addresses.pop(0)  # Connect to the address, not to the name
        try:
            connected = super()._new_conn()
        except HTTPError:
            seconds_left = deadline - time.monotonic()
            if not addresses or seconds_left <= 0:
                raise
        else:
            self.timeout = longest_wait
            connected.settimeout(self.timeout)
            return connected
        finally:
            self.host = host  # TLS still verifies the name
```

Many names have more than one address, and not every one of them has to work. An address that swallows the connection request without an answer would use up the whole timeout, so each one only gets its share of what is left. More than ten are never tried. The addresses come from the DNS server of the target, and if it named a thousand strangers, every request of a scan would become a thousand connections.

`is_public` decides about each address. Python's `ipaddress` knows most of what does not belong to the internet, but not all of it. `64:ff9b::a00:5` counts as global there, and a network with a NAT64 gateway turns it into `10.0.0.5`. So `is_public` looks at the IPv4 address inside, and of all other IPv6 addresses it only accepts `2000::/3`, the range that is in use on the internet.

Checking the URL in `ScanRequest` would be simpler and would not work, for two reasons:
- **Redirects.** A public server can answer with `Location: http://db:5432/`. Every step of a redirect opens its own connection, so every step is checked here
- **Names that change.** An attacker controls the DNS server of his own domain. It can name a public address when the URL is checked and `127.0.0.1` a moment later, when the connection is made. Here the name is looked up once, and the connection goes to the address that passed the check

A name that does not exist gets the same error as an internal one. With two different errors, the scanner would still tell which names exist in the internal network.

Scanning an internal API is a legitimate use. `SCANNER_ALLOW_PRIVATE_TARGETS=true` turns the check off. `dev.compose.yml` does that by default, because it only listens on 127.0.0.1 and the only user is you. In production it depends on who can register.

### Defense Layers

Multiple layers of security create defense in depth:

```
Layer 1: Network (Docker, Nginx)
    ↓ Only nginx is published in production, limit on the size of requests
Layer 2: Application (FastAPI)
    ↓ JWT validation, rate limits per client, input validation
Layer 3: Business Logic (Services)
    ↓ Limits for scans, transaction management
Layer 4: Data Access (Repositories)
    ↓ Queries that ask for the owner, parameterized
```

**Why multiple layers?**
If one defense fails, others catch the attack. Example: `target_url` reaches the database although it can contain a quote or a semicolon, because the validation in layer 2 only makes sure that it is a URL. The parameterized query in layer 4 stores it as text.

### Authentication Flow

Complete JWT authentication cycle:

**1. Registration** (`register_user` in `services/auth_service.py`):
```python
# Hash password with bcrypt
hashed_password = hash_password(user_data.password)
# Bcrypt automatically generates salt, BCRYPT_ROUNDS is 12 by default

# Store hashed password
user = UserRepository.create_user(
    db=db,
    email=user_data.email,
    hashed_password=hashed_password,
)
```

**2. Login** (`login_user` in `services/auth_service.py`):
```python
# Verify password, against a hash of nobody if the address has no account
user = UserRepository.get_by_email(db, login_data.email)
stored_hash = user.hashed_password if user else HASH_OF_AN_UNKNOWN_ACCOUNT
is_right = verify_password(login_data.password, stored_hash)

if not user or not is_right:
    raise HTTPException(status_code=401, detail="Invalid email or password")

if not user.is_active:
    raise HTTPException(status_code=403, detail="Account is inactive")

# Hash the password anew if BCRYPT_ROUNDS has changed
if needs_rehash(user.hashed_password):
    hashed_password = hash_password(login_data.password)
    UserRepository.update_password_hash(db, user.id, hashed_password)

# Create JWT with expiration
access_token = create_access_token(
    data={"sub": str(user.id), "email": user.email},  # "sub" is always a string
    expires_delta=timedelta(minutes=1440)  # 24 hours
)

return TokenResponse(access_token=access_token, token_type="bearer")
```

Without `HASH_OF_AN_UNKNOWN_ACCOUNT` the message would be the same and the time would not: 0.2 seconds for bcrypt if the address has an account, 2 milliseconds if it has none. Whoever measures that knows who is registered here.

The same work for everybody also takes hashes with the same number of rounds. A stored hash keeps the rounds it was made with, and only a login has the password that a new one is made from. So after a change of `BCRYPT_ROUNDS` every account gets its new hash at its next login. Until then the clock tells it apart from an address without an account, for example with 0.2 seconds against 0.4 after a change from 12 to 13. For an account that nobody uses any more that stays so until you delete it.

**3. Protected endpoint access** (`get_current_user` in `core/dependencies.py`):
```python
# Extract token from Authorization header
credentials: HTTPAuthorizationCredentials = Depends(security)
# security = HTTPBearer() from fastapi.security

# Decode and verify token
payload = decode_token(credentials.credentials)
user_id = int(payload.get("sub", ""))

# Load user from database, its address has to be the one in the token
user = UserRepository.get_by_id(db, user_id)
if not user or user.email != payload.get("email"):
    raise HTTPException(status_code=401)
if not user.is_active:
    raise HTTPException(status_code=401)

return UserResponse.model_validate(user)
```

The ID alone would not do. `docker compose down -v` throws the database away and leaves `.env` with the `SECRET_KEY`. The signature of a token from the old database is still right, and the first user of the new one gets ID 1 again. A restored backup has the same effect on everybody who signed up after it was made.

A deactivated account gets a 401 here and not a 403, because the frontend ends the session on a 401.

**4. Route handler receives authenticated user**:
```python
@router.post("/scans/")
def create_scan(
    current_user: UserResponse = Depends(get_current_user),  # Authenticated
    ...
):
    # current_user is guaranteed to be valid at this point
    return ScanService.run_scan(db, current_user.id, ...)
```

### Turning an Account Off

The application has no admin page, and no route that changes somebody else's account. Whoever runs the stack does it in the container of the backend:

```bash
docker exec -i apisec_backend_prod python - alice@example.com <<'EOF'
import sys

from core.database import SessionLocal
from repositories.user_repository import UserRepository

with SessionLocal() as db:
    user = UserRepository.get_by_email(db, sys.argv[1])
    UserRepository.update_active_status(db, user.id, is_active=False)
EOF
```

From then on every token of the account gets a 401, and a login with the right password a 403. The same command with `is_active=True` turns it on again.

To delete the account with all its scans, put `UserRepository.delete(db, user.id)` in place of the last line. That cannot be undone. In the development stack the container is called `apisec_backend_dev`.

### Rate Limiting Strategy

There are limits in two places, and a third where you could add one:

**1. Application level** - SlowAPI per-endpoint limits. All routes share the limiter in `backend/core/rate_limit.py`, and `create_app` in `backend/factory.py` tells the application how to answer when it says no:
```python
# core/rate_limit.py
limiter = Limiter(key_func=identify_client, key_style="endpoint")

# factory.py
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
```

Applied to routes:
```python
# routes/auth.py
@router.post("/register", ...)
@limiter.limit(settings.API_RATE_LIMIT_REGISTER)  # "15/minute"
def register(...):

@router.post("/login", ...)
@limiter.limit(settings.API_RATE_LIMIT_LOGIN)  # "20/minute"
def login(...):

# routes/scans.py
@router.post("/", ...)
@limiter.limit(settings.API_RATE_LIMIT_SCAN)  # "15/minute"
def create_scan(...):

@router.get("/{scan_id}", ...)
@limiter.limit(settings.API_RATE_LIMIT_DEFAULT)  # "100/minute", for all IDs together
def get_scan(...):
```

Three things decide what these numbers mean in practice.

The first is what belongs to one counter. `key_style="endpoint"` makes it the route. By default SlowAPI takes the path of the URL, and then every scan ID has a counter of its own: 100 requests per minute for `/scans/1`, 100 more for `/scans/2`, and no limit at all for somebody who tries one ID after the other.

The second is who counts as a client. Every request reaches the backend from the nginx container, so without further help all users would share one counter, and 20 failed logins by one of them would lock out the rest. nginx passes the real address on in `X-Forwarded-For`, and `FORWARDED_ALLOW_IPS` in both compose files tells uvicorn and gunicorn to believe that header only from private networks. They read it from the right and take the first address that is not one of those. A client can put whatever it likes on the left, nginx appends the address it really sees. The value `*` would turn that around: it takes the leftmost address, the one the client wrote.

Users in a private network of your own are the exception. Their addresses look like those of a proxy, so they are skipped, and what the client wrote on the left counts after all. If your users are in such a network, replace the three ranges in `compose.yml` with the one of the stack. `docker network inspect apisec_network_prod` shows it under `Subnet`.

What comes out of all this is an address, and for IPv6 that is too narrow. A customer gets a network of 2^64 addresses or more and could use a new one for every request, so `identify_client` counts the `/64` network.

The third is where the counters live, which is the memory of each worker. The production image runs four, so a client whose requests happen to spread evenly gets four times the limit. Making it exact takes a shared store such as Redis, which SlowAPI supports through `storage_uri`.

**2. Scanner-level** - Outgoing requests to targets are spaced (`_wait_before_request` in `base_scanner.py`):
```python
def _wait_before_request(self) -> None:
    """
    Implement request spacing to avoid overwhelming target
    """
    interval = settings.SCANNER_REQUEST_INTERVAL_MS / 1000  # 0.2s
    jitter = random.uniform(0, settings.DEFAULT_JITTER_MS / 1000)  # Random variation, up to 0.1s
    since_last_request = time.monotonic() - self.last_request_time

    self._pause(max(0.0, interval - since_last_request) + jitter)
```

This prevents scanners from hammering target APIs and getting IP banned. The rate limit test is the exception. It has to hit a limit to find it, so it sends its requests back to back, one at a time and never more than the user allows.

**3. Nginx level** - Not used, neither of the two configs limits anything. A limit there stops a flood before it reaches Python:
```nginx
# In the http block
set_real_ip_from 172.16.0.0/12;
real_ip_header X-Forwarded-For;
limit_req_zone $binary_remote_addr zone=api_limit:10m rate=100r/m;

# In location /api/
limit_req zone=api_limit burst=20 nodelay;
```

The first two lines are the same question as above. nginx runs in a container as well and sees all requests come from the Docker network, so without them all users would share one limit here too.

## Storage Strategy

### PostgreSQL

**What we store:**
- User accounts (email, hashed password)
- Scan metadata (target URL, timestamp)
- Test results (findings, evidence, recommendations)

**Why PostgreSQL:**
- Relational data with foreign keys (scans → users, test_results → scans)
- JSON column support for flexible evidence storage
- ACID transactions for data integrity
- Mature, well-documented, widely deployed

Alternatives considered:
- MongoDB: Better for schema-less data, but we have clear relationships and benefit from foreign key constraints
- SQLite: Simpler setup, but doesn't handle concurrent writes well (multiple scans running simultaneously)

**Schema design:**

```sql
-- What SQLAlchemy creates from the models when the backend starts
-- (each table also gets an index on its id)
CREATE TYPE testtype AS ENUM ('RATE_LIMIT', 'AUTH', 'SQLI', 'IDOR');
CREATE TYPE scanstatus AS ENUM ('VULNERABLE', 'SAFE', 'ERROR');
CREATE TYPE severity AS ENUM ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO');

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    hashed_password VARCHAR NOT NULL,
    is_active BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE UNIQUE INDEX ix_users_email ON users (email);

CREATE TABLE scans (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target_url VARCHAR(2048) NOT NULL,
    scan_date TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX ix_scans_user_id ON scans (user_id);

CREATE TABLE test_results (
    id SERIAL PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    test_name testtype NOT NULL,
    status scanstatus NOT NULL,
    severity severity NOT NULL,
    details TEXT NOT NULL,
    evidence_json JSON NOT NULL,
    recommendations_json JSON NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX ix_test_results_scan_id ON test_results (scan_id);
CREATE INDEX ix_test_results_test_name ON test_results (test_name);
CREATE INDEX ix_test_results_status ON test_results (status);
CREATE INDEX ix_test_results_severity ON test_results (severity);
```

`create_all` only creates what is missing. It never changes a table or a type that exists, so a new column or a new test type does not reach a database that was created before. This project has no migrations, you change such a database by hand. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) does that when it adds a test type.

**Indexes explained:**
- `users.email`: Fast login lookups (WHERE email = ?), and one account for each address
- `scans.user_id`: Fast filtering (WHERE user_id = ?)
- `test_results.scan_id`: Fast joins (JOIN scans WHERE scan_id = ?)
- `test_results.status`: Fast vulnerability queries (WHERE status = 'VULNERABLE')
- `test_results.severity`: Fast filtering by severity (WHERE severity = 'CRITICAL')

### Connection Pooling

Database connections are expensive to create. SQLAlchemy maintains a pool:

```python
# core/database.py, build_engine
create_engine(
    url,
    pool_pre_ping=True,  # Verify connections before use (handles DB restarts)
    pool_timeout=settings.DATABASE_PATIENCE_SECONDS,  # Wait for a free connection
    echo=settings.DEBUG,  # Log all SQL when DEBUG=True
)
```

Default pool size: 5 connections, overflow: 10 (up to 15 total). Every gunicorn worker has a pool of its own.

That last part does not come for free. gunicorn runs with `--preload`, so it imports the app once and then forks the workers, and a fork copies open sockets. `create_app` has just created the tables at that point, over a connection that would now sit in the pool of all four workers. They would talk to PostgreSQL over the same socket at the same time and read each other's answers, including the scans of other users. So `create_app` closes it before the fork:

```python
# factory.py
Base.metadata.create_all(bind=engine)
engine.dispose()
```

Session lifecycle managed by dependency:

```python
# core/database.py
def get_db() -> Generator[Session]:
    """
    FastAPI dependency for database sessions
    """
    db = SessionLocal()
    try:
        yield db  # Provide to route handler
    finally:
        db.close()  # Always close, even if exception
```

## Configuration

### Environment Variables

All configuration lives in `.env` and `config.py`:

```python
# config.py
class Settings(BaseSettings):
    # Application
    APP_NAME: str = "API Security Tester"
    VERSION: str = "1.0.1"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str  # Required, no default
    DATABASE_PATIENCE_SECONDS: int = 5  # For a connection, and for every answer

    # Security - JWT and passwords
    SECRET_KEY: str  # Required, refused if it is short or an example value
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    BCRYPT_ROUNDS: int = 12  # One more doubles the work. Accounts follow at their next login

    # Rate limiting
    API_RATE_LIMIT_LOGIN: str = "20/minute"
    API_RATE_LIMIT_REGISTER: str = "15/minute"
    API_RATE_LIMIT_SCAN: str = "15/minute"
    API_RATE_LIMIT_DEFAULT: str = "100/minute"  # Reading and deleting scans

    # Scanner limits
    SCANNER_ALLOW_PRIVATE_TARGETS: bool = False
    SCANNER_MAX_CONCURRENT_SCANS: int = 10  # Per worker
    SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT: int = 3  # Per worker as well
    SCANNER_MAX_REQUESTS_PER_TEST: int = 50  # Upper bound for max_requests
    SCANNER_MAX_SECONDS_PER_TEST: int = 40
    SCANNER_CONNECTION_TIMEOUT: int = 10  # For every single wait
```

`SCANNER_MAX_SECONDS_PER_TEST` is tied to other files. A scan answers when its last test is done and the results are stored, so four times this value plus twice `DATABASE_PATIENCE_SECONDS` has to stay below the `proxy_read_timeout` of both nginx configs and the `timeout` in `frontend/src/lib/api.ts`, all 180 seconds. `tests/test_deployment.py` checks that.

**Why centralized config:**
- One place for everything that can be set from outside. What belongs to a single test, like the delay of a payload, stays a constant in the file of its scanner
- Type validation with Pydantic
- Easy to change without touching code
- Different values for dev/test/prod

**Configuration strategy:**
Every field of `Settings` can be set in `.env`. Both stacks hand the whole file to the backend with `env_file`, and Compose also reads it for the ports, the database and the frontend. `.env.example` lists the settings you are most likely to change. After a change, run `docker compose up -d` again (with `-f dev.compose.yml` for the development stack). `docker compose restart` keeps the old values. On Kubernetes or a cloud platform, set the same environment variables there.

Settings to put into `.env` for production:
- `SECRET_KEY` - Generate with `openssl rand -hex 32`. The stack does not start without it
- `POSTGRES_PASSWORD` - The default is published in `compose.yml`. Set it before the first start, because Postgres only reads it when it creates the database
- `CORS_ORIGINS` - Your domain. Only pages from other origins need it, the frontend calls the API through its own

What a compose file lists under `environment` wins over `.env`. `compose.yml` uses that to set `DEBUG` to `false` and to build `DATABASE_URL` from the `POSTGRES_` values, whatever `.env` says about the two.

## Performance Considerations

### Bottlenecks

Where this system gets slow under load:

1. **Scanner HTTP requests** - Each test makes up to 50 HTTP requests to external APIs, one after the other. Can't parallelize much without overwhelming targets. Against a clean target that answers in 50 ms, the SQL injection test takes about 7 seconds, most of it spent on spacing its 30 requests, and all four tests take about 10. If the target is slow, a test stops at 40 seconds and reports that it could not finish, so a scan never takes much longer than 160.

2. **Database queries with relationships** - Loading `scan.test_results` triggers N+1 queries if not eager loaded. With 10 scans that makes 11 queries (1 for the scans + 1 for the results of each scan), and with 100 scans 101. Solved with `joinedload()` in repositories:

```python
# repositories/scan_repository.py
return (
    db.query(Scan)
    .options(joinedload(Scan.test_results))  # Single query with JOIN
    .filter(Scan.user_id == user_id)
    .all()
)
```

3. **Password hashing on login** - Bcrypt is intentionally slow (prevents brute force). Each login takes about 0.2 seconds of CPU time, also one with an address that nobody has. Under load, authentication becomes bottleneck. Mitigated by rate limiting login attempts, and by the token: only the login itself hashes a password, no later request does.

### Optimizations

What we did to make it faster:

- **Request pooling** - `BaseScanner` reuses `requests.Session()` which maintains connection pools to targets. Avoids TCP handshake overhead on each request.

- **Database indexes** - Foreign keys and commonly queried columns (email, user_id, status) are indexed. Queries that would do table scans become index lookups.

- **Response pagination** - Scan list queries use LIMIT/OFFSET to avoid loading thousands of records:

```python
# repositories/scan_repository.py
@staticmethod
def get_by_user(
    db: Session,
    user_id: int,
    skip: int = 0,
    limit: int | None = None  # Default 100 from config
) -> list[Scan]:
    if limit is None:
        limit = settings.DEFAULT_PAGINATION_LIMIT

    return (
        db.query(Scan)
        .options(joinedload(Scan.test_results))
        .filter(Scan.user_id == user_id)
        .order_by(Scan.scan_date.desc())
        .offset(skip)
        .limit(limit)  # Only load requested page
        .all()
    )
```

  The route accepts a `limit` from 1 to 1000 (`MAX_PAGINATION_LIMIT`). Without a maximum, `?limit=1000000` would bring the thousands of records back.

- **Enum columns** - `test_name`, `status`, `severity` use Postgres ENUMs, not strings. Smaller storage, faster comparisons, enforced validity.

### Scalability

**Vertical scaling** (more CPU/RAM on single server):
- Database: Increase `max_connections` in Postgres config
- Backend: Run more gunicorn workers (4 workers in production Dockerfile)
- Frontend: Nginx already efficient, bottleneck is unlikely here

Current limits with single server:
- Database can handle ~100 concurrent connections
- Each of the 4 backend workers runs its handlers in 40 threads
- Scanners are the real limit - each scan occupies one of those threads for as long as it runs. A worker therefore runs 10 scans at the same time at most and answers 503 to the next one, which leaves 30 threads for everything else. A single client gets 3 of the 10, its next scan is answered with a 429

**Horizontal scaling** (more servers):
Solved already:
- Scanners are stateless, can run on any backend instance
- JWT is stateless, so no shared session state (Redis) is needed

Challenges:
- Database requires connection pooling strategy (PgBouncer)
- Load balancer required (nginx, AWS ALB)

What needs to change:
- Add load balancer in front of backend
- Configure shared session store or rely solely on JWT
- Database connection pool management (PgBouncer)
- Consider async task queue (Celery, RQ) for long-running scans

## Design Decisions

### Decision 1: Synchronous scanners despite FastAPI async

**What we chose:**
Scanners use synchronous `requests` library, not async `httpx` or `aiohttp`.

**Alternatives considered:**
- `httpx` async HTTP client - Could run all tests concurrently
- `aiohttp` - Similar benefits, different API

**Trade-offs:**
Pros of sync:
- Simpler code, easier to reason about timing
- Time-based SQLi detection requires precise timing control
- Baseline timing calculation needs sequential requests
- Standard `requests` library is battle-tested

Cons of sync:
- Can't run multiple tests concurrently within a scan
- Every running scan occupies a thread, so the number of scans at the same time has to be limited
- The route handlers have to be plain functions. An `async def` handler that calls a synchronous scanner blocks the event loop, and gunicorn kills a worker whose event loop does not respond for 30 seconds
- Slower for scans with many tests

**Why we made this choice:**
Accuracy over speed. Time-based blind SQL injection detection (`_test_time_based_sqli` in `sqli_scanner.py`) requires:
1. Establish baseline response time (multiple samples)
2. Send delay payload
3. Measure if response is slower by expected amount, and fast again once the payload asks for no delay

Async concurrency would introduce timing noise. A delay of 5.1s vs 5.3s could be network jitter, not SQLi. Sequential requests with controlled spacing give cleaner signals.

### Decision 2: Repository pattern over Active Record

**What we chose:**
Repository pattern - `UserRepository.get_by_email(db, email)` instead of `User.find_by_email(email)`.

**Alternatives considered:**
- Active Record (Django-style) - Models have class methods for queries
- Data Mapper (raw SQL) - Write SQL strings directly

**Trade-offs:**
Pros of repository:
- Clear separation: models define structure, repositories define queries
- Testable: mock repositories in unit tests
- Flexible: swap ORM without changing service code

Cons of repository:
- More files, more navigation
- Extra abstraction layer
- Can feel like overkill for simple CRUD

**Why we made this choice:**
Testability and maintainability. Services like `AuthService.login_user()` call `UserRepository.get_by_email()`. In tests, mock the repository to return a fake user without touching the database.

If we later migrate from SQLAlchemy to another ORM, we only change repository implementations. Services remain unchanged.

### Decision 3: JWT without refresh tokens

**What we chose:**
Single long-lived JWT (24 hours), no refresh token mechanism.

**Alternatives considered:**
- Short access tokens (15 min) + refresh tokens (30 days)
- Session-based auth with server-side storage

**Trade-offs:**
Pros of current approach:
- Simpler implementation, no refresh endpoint
- Stateless - no session storage needed
- Works across multiple backend instances immediately

Cons of current approach:
- Can't invalidate a single token before expiration
- If token stolen, attacker has access for up to 24 hours, unless someone notices and deactivates the account
- No way to force logout on all devices other than deactivating the account or replacing `SECRET_KEY`, which logs everybody out

**Why we made this choice:**
Simplicity for educational project. Adding refresh tokens requires:
- Refresh token storage (database or Redis)
- Refresh endpoint with rotation logic
- Token revocation tracking
- More complex frontend token management

For a production app, you'd implement refresh tokens. For learning how JWT works, this is clearer.

### Decision 4: Docker Compose for local development

**What we chose:**
Run everything in Docker containers with `dev.compose.yml`, even for local development.

**Alternatives considered:**
- Local Postgres + local Python + local Node (no Docker)
- Docker for services, local for development
- Kubernetes locally (minikube, kind)

**Trade-offs:**
Pros of Docker Compose:
- Identical environment for all developers
- Spin up entire stack with one command
- Hot reload still works with volume mounts
- Production architecture matches dev (Docker in both)

Cons of Docker Compose:
- Slower file system on Mac (volume mounts)
- Extra resource usage (containers overhead)
- Learning curve for Docker debugging

**Why we made this choice:**
"Works on my machine" is eliminated. Every developer gets Postgres 18, Python 3.13, Node 26 regardless of their host OS. New team member runs `docker compose -f dev.compose.yml up` and they're ready.

Volume mounts preserve hot reload:
```yaml
# dev.compose.yml
volumes:
  - ./backend:/app  # Maps local backend/ to container /app
  # Changes to backend/*.py trigger uvicorn reload
```

## Deployment Architecture

Production deployment uses optimized containers:

```
                    ┌──────────────────┐
Internet ────────>  │  Proxy with TLS  │  Not part of the stack
                    └────────┬─────────┘
                             │ 127.0.0.1:44380
                    ┌────────▼─────────┐
                    │  Nginx (Port 80) │
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │  Backend (8000)  │
                    │  Gunicorn        │
                    │  4 workers       │
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │  PostgreSQL      │
                    │  (internal only) │
                    └──────────────────┘
```

**Components:**

**Proxy with TLS** - nginx with certbot on the host, or a Cloudflare Tunnel:
- Holds the certificate and is the only thing the internet reaches
- The stack publishes a single port, and only on 127.0.0.1, so nobody gets around it
- [04-CHALLENGES.md](./04-CHALLENGES.md) shows how to set it up

**Nginx container** - Built from `conf/docker/prod/vite.dockerfile`:
- Multi-stage build: compile React, then serve with nginx
- Serves static files from `/usr/share/nginx/html`
- Proxies `/api` to backend
- Gzip compression, caching headers

**Backend container** - Built from `conf/docker/prod/fastapi.dockerfile`:
- Runs gunicorn with 4 uvicorn workers
- Non-root user for security
- No volume mounts (code baked into image)

**Database container** - Postgres 18 Alpine:
- Not exposed to host in production
- Data persists in Docker volume

**Infrastructure:**
Minimal production setup:
- Single VPS (DigitalOcean Droplet, AWS EC2)
- Docker Compose orchestration
- The proxy in front of it

Scaling beyond single server:
- Backend: Multiple instances behind load balancer
- Database: Read replicas, connection pooling
- Static files: CDN (CloudFront, Cloudflare)

## Error Handling Strategy

### Error Types

1. **Validation errors** (422) - Pydantic catches bad input:
```python
# schemas/user_schemas.py
@field_validator("password")
@classmethod
def validate_password_strength(cls, v: str) -> str:
    if len(v.encode("utf-8")) > BCRYPT_MAX_PASSWORD_BYTES:
        raise ValueError(f"Password must not be longer than {BCRYPT_MAX_PASSWORD_BYTES} bytes")
    if not re.search(r"[A-Z]", v):
        raise ValueError("Password must contain at least one uppercase letter")
    # Pydantic collects the error, FastAPI answers with HTTP 422
```

The answer of FastAPI repeats the value that it refuses. That can be a password, or a value that no JSON can hold, and then the refusal itself ends in a 500. `refuse_request` in `factory.py` says what is wrong and leaves the value out.

2. **Authentication errors** (401) - JWT invalid or expired:
```python
# core/dependencies.py, after decode_token() has raised a ValueError
except ValueError:
    raise HTTPException(
        status_code=401,
        detail="Invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    ) from None
```

3. **Authorization errors** (403) - The password is right, but the account is turned off:
```python
# services/auth_service.py
if not user.is_active:
    raise HTTPException(status_code=403, detail="Account is inactive")
```

4. **Not found errors** (404) - Resource doesn't exist, or belongs to somebody else:
```python
# services/scan_service.py
if not scan:
    raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
```

5. **Overload** - Too many scans at once, of one client (429) or of all together (503):
```python
# services/scan_service.py, occupy_slot
with running_scans_lock:
    if running_scans[client] >= settings.SCANNER_MAX_CONCURRENT_SCANS_PER_CLIENT:
        raise HTTPException(status_code=429, detail="Scans from your address ...", ...)

    if running_scans.total() >= settings.SCANNER_MAX_CONCURRENT_SCANS:
        raise HTTPException(status_code=503, detail="Too many scans are running, ...", ...)

    running_scans[client] += 1
```
Both answers carry a `Retry-After` header. SlowAPI has a 429 of its own for a client that sends too many requests. Its reason is in `error` instead of `detail`, and the frontend reads both (`describeApiError` in `frontend/src/lib/errors.ts`).

6. **Outage** (503) - The database is stopped, says nothing, or has no free connection:
```python
# core/outage.py
async def explain_outage(request: Request, error: Exception) -> JSONResponse:
    reason = " ".join(str(getattr(error, "orig", error)).split())
    logger.error("%s %s: %s", request.method, request.url.path, reason)
    return JSONResponse({"detail": DATABASE_IS_AWAY}, status.HTTP_503_SERVICE_UNAVAILABLE)
```

SQLAlchemy raises an `OperationalError` when the connection is the problem, and a `ProgrammingError` when the query is. Only the first is an outage. A mistake in the program stays a 500 with a traceback, because somebody has to read it.

7. **Scanner errors** - Caught and returned as `status="error"`:
```python
# services/scan_service.py, _run_test
try:
    scanner = scanner_mapping[test_type](...)

    with scanner.session:
        return scanner.scan()

except Exception as e:
    return TestResultCreate(
        test_name=test_type,
        status=ScanStatus.ERROR,
        severity=Severity.INFO,
        details=f"No verdict: {str(e)}",
        ...
    )
```

This is the only place that catches everything. A scanner lets a failure through unless it knows what the failure means for its test, and here it becomes a result that says "not tested" instead of "safe". The other tests of the scan still run.

### Recovery Mechanisms

**Database connection loss:**
- Detection: `pool_pre_ping=True` tests connections before use
- Response: SQLAlchemy automatically reconnects
- Recovery: Failed transaction rolls back, next request gets new connection

**Database that says nothing:**
- Detection: `ImpatientConnection` waits `DATABASE_PATIENCE_SECONDS` for each answer, and as long for a new connection. psycopg itself would wait for as long as it takes. A `statement_timeout` does not help here, because the server that would have to keep it is the one that hangs
- Response: The connection is closed, and the request ends with a 503. Without a limit every request would keep its thread, and after 40 of them the worker would answer nobody, not even `/health`
- Recovery: The page shows the reason and a button that loads again

**Scanner timeout:**
- Detection: `requests.Timeout` exception after `SCANNER_CONNECTION_TIMEOUT` seconds in which nothing arrived
- Response: Retry with exponential backoff (up to 3 times)
- Recovery: If all retries fail, return error result (scan continues with other tests)

**Rate limit exceeded (429 from target):**
- Detection: HTTP 429 status code in scanner response
- Response: Read `Retry-After` header, wait specified duration if the test has that much time left
- Recovery: Retry request after waiting, or return error result if the wait is too long or unknown

**Test takes too long or sends too much:**
- Detection: `_claim_request` checks both limits before every request, each step of a redirect included. While a request runs, `TargetConnection` in `egress.py` asks for the time that is left before every single wait, and gives up when there is none
- Response: `ScanInconclusiveError`, no request is sent beyond the limit
- Recovery: Return error result that names the limit

Code of `make_request` in `base_scanner.py`:
```python
def make_request(self, method: str, endpoint: str, *, retry: bool = True, **kwargs: Any) -> requests.Response:
    retries = settings.DEFAULT_RETRY_COUNT if retry else 0
    failures = 0

    while True:
        self._wait_before_request()

        try:
            response = self.send_once(method, endpoint, **kwargs)
        except (requests.Timeout, requests.ConnectionError):
            if failures == retries:
                raise  # Give up after retries exhausted
        else:
            if response.status_code == 429:
                self._wait_for_rate_limit(response)
                continue  # Try again
            if response.status_code < 500 or failures == retries:
                return response

        self._pause(settings.DEFAULT_RETRY_BACKOFF**failures)  # 1s, 2s, 4s
        failures += 1
```

Requests that carry a payload pass `retry=False`. A 500 that follows a single quote is what the SQL injection test is looking for, and repeating it three times only costs seven seconds.

## Extensibility

### Where to Add Features

A new security test, for example for XSS, takes a change in six places:

1. **Scanner** - A subclass of `BaseScanner` in `backend/scanners/`. It implements `scan()` and returns a `TestResultCreate`
2. **Enum** - A member of `TestType` in `backend/core/enums.py`
3. **Database** - Postgres has its own list of test types, the enum type `testtype`. A new database is created with the new member, one that exists has to be told with `ALTER TYPE`
4. **Service** - An entry in `scanner_mapping` in `backend/services/scan_service.py`
5. **Time limit** - nginx and the frontend wait 180 seconds for a scan, and five tests of 40 seconds take longer. Storing the results adds up to 10 seconds, twice `DATABASE_PATIENCE_SECONDS`, and the sum has to stay below 180. Lower `SCANNER_MAX_SECONDS_PER_TEST` in `backend/config.py` to 33. `tests/test_deployment.py` fails until you do
6. **Frontend** - An entry in `SCAN_TEST_TYPES` and one in `TEST_TYPE_LABELS` in `frontend/src/config/constants.ts`. The form and its validation read them from there

Routes, schemas, and repositories stay as they are, because they accept whatever `TestType` lists. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) has the code for every step.

## Limitations

Current architectural limitations:

1. **No scan queueing** - Scans run synchronously in request handler, each in a thread of its own. Once a worker runs 10 of them, or 3 of the same client, it refuses the next one instead of putting it in line. A scan whose worker is stopped is lost, because nothing is stored until it ends. Fix requires async task queue (Celery with Redis, or RQ).

2. **No real-time scan progress** - Frontend submits scan and waits for complete response. Long scans (up to 160 seconds) show no progress. Fix requires WebSocket connection or polling for progress updates.

3. **Single target per scan** - Can't scan multiple URLs in one operation. Fix requires loop in service layer and UI for multiple target inputs.

4. **No historical comparison** - Can't compare scan results over time ("Was this vulnerable last week?"). Fix requires additional queries and UI for trend visualization.

5. **Limited concurrency in scanners** - Tests run sequentially within a scan. Could run all 4 tests simultaneously, but chose not to for timing accuracy. Trade-off between speed and precision.

These are not bugs - they're conscious trade-offs. Fixing them would require significant architectural changes.

## Comparison to Similar Systems

### Burp Suite

How we're different:
- Burp is a proxy, we're a standalone scanner
- Burp has GUI desktop app, we're web-based
- Burp is comprehensive (hundreds of tests), we focus on 4 core vulnerabilities

Why we made different choices:
Educational focus. Burp is for professional pentesters. This project teaches how scanners work by implementing the core logic yourself.

### OWASP ZAP

How we're different:
- ZAP is passive + active scanning, we're active only
- ZAP auto-discovers endpoints, we test provided URLs
- ZAP integrates with CI/CD, we're standalone

Why we made different choices:
Simplicity. ZAP is powerful but complex. This project shows the fundamentals without overwhelming features.

## Evolution

### Version 1.0 Design (Current)

Initial design focused on:
- Four core vulnerability types
- Synchronous scanners for accuracy
- Repository pattern for clean separation
- Docker-first development

### Future Improvements

Planned architectural changes:

1. **Async task queue** - Move scanning to background workers
   - Why: Non-blocking API, better scalability
   - What it enables: Real-time progress, scheduled scans

2. **Plugin system** - Load scanners dynamically
   - Why: Extensibility without modifying core
   - What it enables: Community contributions, custom tests

3. **Report generation** - PDF/HTML export of results
   - Why: Sharing findings with teams
   - What it enables: Professional documentation

4. **Webhook notifications** - Alert when scans complete
   - Why: Integration with other tools
   - What it enables: Slack/email notifications, CI/CD integration

## Key Files Reference

Quick map of where to find things:

- `backend/factory.py` - Application factory, middleware setup, route registration
- `backend/config.py` - Every setting with its default, read from the environment
- `backend/core/database.py` - Database engine and session management
- `backend/core/security.py` - JWT creation, password hashing, token validation
- `backend/core/dependencies.py` - FastAPI dependency that loads the logged in user
- `backend/core/rate_limit.py` - The limiter of all routes, and who counts as a client
- `backend/models/` - SQLAlchemy models (User, Scan, TestResult)
- `backend/repositories/` - Database query functions
- `backend/services/` - Business logic orchestration
- `backend/routes/` - API endpoints
- `backend/scanners/base_scanner.py` - Common scanner functionality
- `backend/scanners/egress.py` - Connections that only lead to public addresses, and end in time
- `backend/scanners/*_scanner.py` - Individual vulnerability tests
- `frontend/src/hooks/` - React Query hooks for API calls
- `frontend/src/services/` - API client functions
- `frontend/src/store/` - Zustand state management
- `conf/nginx/` - Nginx reverse proxy configuration
- `compose.yml` - Production Docker Compose
- `dev.compose.yml` - Development with volume mounts

## Next Steps

Now that you understand the architecture:

1. Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for code walkthrough - see how each scanner detects vulnerabilities, how authentication flows work, and how data moves through the layers
2. Try modifying scanners - change SQLi payloads, adjust timing thresholds, add new detection logic to understand the implementation details
