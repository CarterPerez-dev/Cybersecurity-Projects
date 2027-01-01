# Design Patterns Explained

This document explains the design patterns in the Bug Bounty Platform, with the places in the code where you find them. Some samples leave out docstrings and type details to stay short.

---

## Table of Contents

1. [Dependency Injection](#dependency-injection)
2. [Repository Pattern](#repository-pattern)
3. [Layered Architecture](#layered-architecture)
4. [Factory Pattern](#factory-pattern)
5. [Strategy Pattern](#strategy-pattern)
6. [Singleton Pattern](#singleton-pattern)
7. [Mixin Pattern](#mixin-pattern)
8. [Observer Pattern](#observer-pattern)
9. [Combining Patterns](#combining-patterns)

---

## Dependency Injection

**What it is:** A class does not create the things it needs. It receives them from outside.

**Without dependency injection:**

```python
class UserService:
    def __init__(self) -> None:
        self.engine = create_async_engine(settings.DATABASE_URL)  # Fixed choice

    async def get_user(self, user_id: UUID) -> User | None:
        async with AsyncSession(self.engine) as session:
            return await session.get(User, user_id)
```

Problems:
- A test cannot run it without the real database
- Every service has connections of its own
- Two services cannot work in one transaction, so half of a change can fail while the other half stays

**With dependency injection:**

```python
class UserService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session  # Whoever creates the service decides

    async def get_user(self, user_id: UUID) -> User | None:
        return await UserRepository.get_by_id(self.session, user_id)

# Usage
async with sessionmanager.session() as session:
    user = await UserService(session).get_user(user_id)
```

Changing a password shows why this matters. `UserService` stores the new hash and ends all sessions, then `AuthService` opens a new one. Both work with the same session, so either all of it happens or none of it.

### Dependency Injection in FastAPI

FastAPI creates what a route needs and hands it over. `Depends()` says how:

```python
# backend/app/core/database.py
async def get_db_session() -> AsyncIterator[AsyncSession]:
    async with explain_outage(), sessionmanager.session() as session:
        yield session  # Commits after the route, or rolls back

# backend/app/core/dependencies.py
DBSession = Annotated[AsyncSession, Depends(get_db_session, scope = "function")]

# backend/app/user/dependencies.py
def get_user_service(db: DBSession) -> UserService:
    return UserService(db)

UserServiceDep = Annotated[UserService, Depends(get_user_service)]

# backend/app/user/routes.py
@router.get("/{user_id}")
async def get_user(
    user_service: UserServiceDep,
    user_id: UUID,
    current_user: CurrentUser,
) -> UserResponse:
    return await user_service.get_visible_user(current_user, user_id)
```

**How it works:**
1. FastAPI sees that the route needs a `UserServiceDep`
2. `get_user_service` needs a `DBSession`, so FastAPI calls `get_db_session` first
3. `CurrentUser` needs a session as well and gets the same one
4. The route runs with everything it asked for
5. FastAPI runs the code after `yield` when the route has returned, which commits the transaction. If the database is lost at any point, `explain_outage` turns that into a [503](./ARCHITECTURE.md#errors)

**Why `scope = "function"`?** By default FastAPI runs the code after `yield` once the response has been sent. The client would get its 201 before the `COMMIT`. Its next request might not find the new row yet, and if the `COMMIT` failed, the data would be lost although the client was told otherwise. With the function scope the transaction ends first, and a failure becomes an error response.

**Always use the alias.** FastAPI keeps one result of a dependency for each scope. A route that says `Depends(get_db_session)` next to `CurrentUser` would work with two sessions, and only one of them commits in time.

**A dependency can also be a check:**

```python
# backend/app/core/dependencies.py
async def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: DBSession,
) -> User:
    try:
        payload = decode_access_token(token)
    except jwt.InvalidTokenError as e:
        raise TokenError(message = str(e)) from e
    ...
    user = await UserRepository.get_by_id(db, UUID(payload["sub"]))
    if user is None:
        raise TokenError()
    if payload.get("token_version") != user.token_version:
        raise TokenRevokedError()
    return user

# get_current_active_user also refuses deactivated accounts
CurrentUser = Annotated[User, Depends(get_current_active_user)]
```

A route that takes a `CurrentUser` is closed to everybody who is not signed in, and there is no code in the route that somebody could forget.

The token of a deleted account gets the same 401 as any other invalid token. The frontend answers a 401 with a refresh, and with the login page if that fails too. After a 404 it would stay on a page that cannot load.

---

## Repository Pattern

**What it is:** All queries for one kind of object are in one class. The rest of the code asks that class and does not write SQL.

**The problem:**

```python
@router.post("/users")
async def create_user(data: UserCreate, session: DBSession) -> User:
    result = await session.execute(select(User).where(User.email == data.email))
    if result.scalars().first():
        raise EmailAlreadyExists(data.email)
    ...
```

Login needs the same query, and so does the admin panel when an admin changes an address. After the third copy, a change to the query has three places to be forgotten in.

**The solution:**

```python
# backend/app/user/repository.py
class UserRepository(BaseRepository[User]):
    model = User

    @classmethod
    async def get_by_email(cls, session: AsyncSession, email: str) -> User | None:
        result = await session.execute(select(User).where(User.email == email))
        return result.scalars().first()
```

Benefits:
- A query has one place and a name that says what it is for
- The services read like the rules they implement
- Locks, joins and eager loading stay out of the business logic

The methods take the session as a parameter and the class keeps no state. There is nothing to create, and every call shows which transaction it belongs to.

### Generic Base Repository

Loading, creating, changing and deleting work the same for every model. `BaseRepository` in `backend/app/core/base_repository.py` has them once:

```python
ModelT = TypeVar("ModelT", bound = Base)

class BaseRepository(Generic[ModelT]):
    model: type[ModelT]

    @classmethod
    async def get_by_id(cls, session: AsyncSession, id: UUID) -> ModelT | None:
        return await session.get(cls.model, id)

    @classmethod
    async def create(cls, session: AsyncSession, **kwargs: Any) -> ModelT:
        instance = cls.model(**kwargs)
        session.add(instance)
        await session.flush()
        await session.refresh(instance)
        return instance
```

A repository names its model and has all of it:

```python
class ReportRepository(BaseRepository[Report]):
    model = Report

report = await ReportRepository.get_by_id(session, report_id)
```

**Why generics?** `BaseRepository[Report]` tells the type checker that `get_by_id` returns a `Report` or `None`. Without it the result would be some model, and a typo in an attribute would show up in production instead of in the editor.

**Why `flush` and not `commit`?** `flush` sends the `INSERT`, so constraints are checked and the ID is there. The transaction stays open until the request is done, and a later error undoes this step as well.

---

## Layered Architecture

**What it is:** The code is split into layers, and each layer talks to the one below it only.

```
┌─────────────────────────────────────┐
│  Routes                             │  HTTP: paths, status codes, schemas
└───────────────┬─────────────────────┘
                │
┌───────────────▼─────────────────────┐
│  Services                           │  Rules: who may do what, and when
└───────────────┬─────────────────────┘
                │
┌───────────────▼─────────────────────┐
│  Repositories                       │  Queries
└───────────────┬─────────────────────┘
                │
┌───────────────▼─────────────────────┐
│  Models                             │  Tables, and rules of a single object
└─────────────────────────────────────┘
```

**Example: submitting a report**

```python
# 1. Route: backend/app/report/routes.py
@router.post("", response_model = ReportResponse, status_code = status.HTTP_201_CREATED)
async def submit_report(
    report_service: ReportServiceDep,
    current_user: CurrentUser,
    report_data: ReportCreate,
) -> ReportResponse:
    return await report_service.submit_report(current_user, report_data)
```

The route says what goes in, what comes out, and who may call it. It decides nothing.

```python
# 2. Service: backend/app/report/service.py
class ReportService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def submit_report(self, user: User, report_data: ReportCreate) -> ReportResponse:
        program = require_visible(
            await ProgramRepository.get_by_id(self.session, report_data.program_id),
            user,
            str(report_data.program_id),
        )
        if not program.is_active:
            raise ProgramNotActive()

        if program.company_id == user.id:
            raise CannotSubmitToOwnProgram()

        report = await ReportRepository.create(
            self.session,
            program_id = report_data.program_id,
            researcher_id = user.id,
            title = report_data.title,
            ...
        )
        return ReportResponse.model_validate(report)
```

The service holds the rules: the program must be visible, must be active, and must belong to somebody else. `require_visible` raises the error of the first rule itself, because every route that takes a program needs it. The service uses two repositories and knows nothing about HTTP. `ProgramNotActive` is a Python exception. The exception handler in `backend/app/factory.py` turns it into a response.

```python
# 3. Repository: backend/app/report/repository.py
class ReportRepository(BaseRepository[Report]):
    model = Report

# 4. Model: backend/app/program/Program.py
class Program(Base, UUIDMixin, TimestampMixin):
    @property
    def is_active(self) -> bool:
        return self.status == ProgramStatus.ACTIVE
```

`create` comes from the base class. `is_active` needs nothing but the program itself, so it is a property of the model, and whoever has a program can ask it.

**No layer commits.** `get_db_session` does it once at the end of the request. The one exception is a refresh token that is used twice: `AuthService.refresh_tokens` commits the revoked sessions before it raises, because the error would undo them.

**Benefits:**
- A rule is easy to find, and there is one place to change it
- Rules can be tested without HTTP, and queries without rules
- A second way in, such as a command line tool, can use the same services

**Price:** A simple route like "get my profile" passes through all layers and adds nothing in most of them. That is the cost of knowing where to look.

---

## Factory Pattern

**What it is:** A function that builds an object, so that nobody else has to know the steps.

**The app** is built by `create_app` in `backend/app/factory.py`:

```python
def create_app() -> FastAPI:
    app = FastAPI(
        title = settings.APP_NAME,
        dependencies = [Depends(limiter.apply_default)],
        lifespan = lifespan,
        ...
    )

    app.add_middleware(CorrelationIdMiddleware)
    app.add_middleware(CORSMiddleware, allow_origins = settings.CORS_ORIGINS, ...)

    @app.exception_handler(BaseAppException)
    async def app_exception_handler(request: Request, exc: BaseAppException) -> JSONResponse:
        return error_response(exc.status_code, exc.message, exc.__class__.__name__)
    ...
    app.include_router(auth_router, prefix = API_PREFIX)
    app.include_router(user_router, prefix = API_PREFIX)
    ...
    return app
```

`backend/app/__main__.py` calls it once for the server. The tests call it for every test and get an app that no other test has touched.

Nothing in the app knows about the `/api` in front of its addresses. nginx takes it off the path before it passes a request on, so the routes start with `/v1`. The Dockerfiles start uvicorn with `--root-path /api`, which tells the documentation what the browser sees.

**Database sessions** come from a factory as well. `async_sessionmaker` is configured once in `DatabaseSessionManager.init`, and every request calls it for a session of its own:

```python
self._async_sessionmaker = async_sessionmaker(
    bind = self._async_engine,
    autoflush = False,
    expire_on_commit = False,
)
...
session = self._async_sessionmaker()
```

**Test data** too. `UserFactory.create(session)` in `backend/conftest.py` returns a user with a unique address and sensible values for everything else, so a test only names what it is about:

```python
suspended = await UserFactory.create(db_session, is_active = False)
```

---

## Strategy Pattern

**What it is:** One step of a procedure can be exchanged, and the caller chooses which version to use.

In Python the simplest form is a function that is passed as a parameter. The rate limiter has to know whose requests count together, and there are two answers:

```python
# backend/app/core/rate_limit.py: by account if there is one, otherwise by address
limiter = AppLimiter(key_func = get_identifier, ...)

# backend/app/auth/routes.py: always by address
@limiter.limit(settings.RATE_LIMIT_AUTH, key_func = get_remote_address)
async def login(...):
```

Counting, storing and answering stay the same. Only the question "who is this?" changes, and the login route has [a good reason](./SECURITY.md#per-user-rate-limiting) for its own answer.

**Strategies as objects:** `PasswordHash` from pwdlib takes a list of algorithms. The first one hashes new passwords, and every one of them can check the hashes it recognizes:

```python
# What the project uses: Argon2id alone
password_hasher = PasswordHash.recommended()

# What a platform would use that has bcrypt hashes from earlier days
password_hasher = PasswordHash((Argon2Hasher(), BcryptHasher()))
```

The code that calls `verify_and_update` does not change. With the second version, an old bcrypt hash is accepted and comes back as an Argon2id hash, and login stores it. The platform moves to a new algorithm one login at a time.

---

## Singleton Pattern

**What it is:** There is one instance of something, and everybody uses that one.

Python needs no special class for it. A module is loaded once, so an object that is created in a module exists once:

```python
# backend/app/core/database.py
sessionmanager = DatabaseSessionManager()

# Everywhere else
from core.database import sessionmanager
```

The connection pool behind it is the reason. Two managers would mean two pools, and PostgreSQL only accepts a limited number of connections.

**Settings** are created on the first call and remembered:

```python
# backend/app/config.py
@lru_cache
def get_settings() -> Settings:
    return Settings()

settings = get_settings()
```

**One per process:** Production runs four workers, and each has its own copy. Whatever all of them have to agree on, such as the counters of the rate limiter, needs a place outside, which is why there is Redis.

**When not to use it:** A singleton is a global variable. A test that changes it changes it for the tests after it. `backend/conftest.py` has to exchange the session factory and reset the limiter before each test for exactly this reason. Pass objects as parameters where you can.

---

## Mixin Pattern

**What it is:** A class that is no use alone and adds one ability to others.

**From `backend/app/core/Base.py`:**

```python
class UUIDMixin:
    id: Mapped[UUID] = mapped_column(primary_key = True, default = uuid6.uuid7)

class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone = True),
        default = lambda: datetime.now(UTC),
        server_default = func.now(),
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone = True),
        default = None,
        onupdate = lambda: datetime.now(UTC),
        server_onupdate = func.now(),
    )

# Usage
class Comment(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "comments"
```

`Comment` has an ID and both times now, exactly like the seven other models.

There is also a `SoftDeleteMixin`, which marks rows as deleted instead of removing them. No model uses it at the moment. Whoever adds it to one has to exclude the marked rows from every query of that model.

**Mixin or base class?** Everything in `Base` is in every model, without a choice. A mixin is for what some models need.

---

## Observer Pattern

**What it is:** Something changes and tells everybody who has asked to be told. It does not know who that is.

**The stores of the frontend work like this.** A component that calls `useAuthStore` subscribes to the part it names, and React draws it again when that part changes:

```tsx
// Draws the name again when the user changes, and ignores a new access token
const user = useAuthStore((state) => state.user)
```

`ProtectedRoute` in `frontend/src/core/app/protected-route.tsx` subscribes as well. When a session ends, the API client marks the user as signed out in the store and reloads the page. It says nothing about a login page, because `ProtectedRoute` sees the change and knows what to do:

```tsx
if (!isAuthenticated) {
  return (
    <Navigate
      to={redirectTo}
      state={{ from: location.pathname + location.search }}
      replace
    />
  )
}
```

The store does not know that there are pages, and the client does not know which of them need a login. Otherwise both would have to change with every new page.

**TanStack Query does the same for data from the API.** Several components can use the query `['programs', 'mine', ...]`. After every change, this function in `frontend/src/core/api/query.config.ts` says that all data is out of date, and each component on the page gets the new one for the queries it uses:

```typescript
const loadAgain = (): void => {
  if (useAuthStore.getState().isAuthenticated) queryClient.invalidateQueries()
}
```

The hook that has sent the change does not know which components these are.

**The backend has no events.** Submitting a report has one consequence, a new row, and the service creates it directly. The pattern would pay off as soon as there are more: an email to the company, a message in a chat, a line in an audit log.

---

## Combining Patterns

One request to `POST /api/v1/reports` uses most of them:

| Step | Pattern |
|------|---------|
| The app that receives it was built by `create_app` | Factory |
| The limiter counts it for the account behind the token | Strategy |
| A session comes from the one connection pool of the worker | Singleton, Factory |
| The route receives the user and a `ReportService` | Dependency injection |
| `ReportService` applies the rules | Layered architecture |
| `ProgramRepository` and `ReportRepository` load and store | Repository |
| The new report gets its ID and creation time | Mixin |
| The list of reports in the browser updates itself | Observer |

---

## Conclusion

A pattern is a name for a solution that many people have found on their own. The names help when you read code. They are not a goal: each of the ones above is here because leaving it out made something worse.

1. **Dependency injection** - Receive what you need, so that others can choose
2. **Repository** - One place for the queries of a model
3. **Layered architecture** - HTTP, rules and queries apart
4. **Factory** - One place that knows how to build something
5. **Strategy** - Exchange one step, keep the rest
6. **Singleton** - One instance where a second one would hurt
7. **Mixin** - One ability for many classes
8. **Observer** - Announce a change without knowing who listens

For more information:
- System architecture: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Database design: [DATABASE.md](./DATABASE.md)
- Security implementation: [SECURITY.md](./SECURITY.md)
- Hands-on tutorial: [GETTING-STARTED.md](./GETTING-STARTED.md)
