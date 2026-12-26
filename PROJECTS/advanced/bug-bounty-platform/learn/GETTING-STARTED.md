# Getting Started: Build Your Own Bug Bounty Platform

This guide builds the first slice of a platform like this one: sign-up, login, and a page that greets the signed-in user, from the database to the browser. Each step says why the code looks the way it does. [Next Steps](#next-steps) lists what the full project adds.

Every file is printed in full. `backend/tests/unit/test_documentation.py` copies the backend files from this page into an empty folder and runs their tests there, so they work as they stand.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Project Setup](#project-setup)
3. [Backend Development](#backend-development)
4. [Authentication](#authentication)
5. [Testing](#testing)
6. [Frontend Development](#frontend-development)
7. [Deployment](#deployment)
8. [Next Steps](#next-steps)
9. [Common Pitfalls](#common-pitfalls)
10. [Resources](#resources)

---

## Prerequisites

You should be comfortable with:

- **Python:** `async` and `await`, type hints, context managers, decorators
- **TypeScript:** promises, types and interfaces, React hooks
- **SQL:** tables, foreign keys, indexes, transactions
- **Tools:** Git, the command line, Docker

Install [uv](https://docs.astral.sh/uv/), Node.js with [pnpm](https://pnpm.io/), and Docker.

---

## Project Setup

```bash
mkdir my-bug-bounty
cd my-bug-bounty

mkdir -p backend/app/core backend/app/user backend/app/auth backend/tests
pnpm create vite@latest frontend --template react-ts --no-interactive
```

**backend/pyproject.toml:**

```toml
[project]
name = "bug-bounty-backend"
version = "1.0.0"
requires-python = ">=3.12"
dependencies = [
    "asyncpg>=0.31.0",
    "fastapi[standard]>=0.123.0",
    "pwdlib[argon2]>=0.3.0",
    "pydantic-settings>=2.12.0",
    "pyjwt>=2.13.0",
    "sqlalchemy[asyncio]>=2.0.44",
    "uuid6>=2025.0.1",
]

[dependency-groups]
dev = [
    "aiosqlite>=0.21.0",
    "pytest>=9.0.2",
]

[tool.pytest.ini_options]
pythonpath = ["."]
```

**What are they for?**
- `fastapi[standard]` - Web framework. `standard` adds the server, form parsing, email validation, and what the test client needs
- `sqlalchemy[asyncio]` and `asyncpg` - Database models and queries, and the PostgreSQL driver
- `pydantic-settings` - Settings from environment variables
- `pwdlib[argon2]` - Password hashing
- `pyjwt` - Access tokens
- `uuid6` - UUID v7 for primary keys
- `aiosqlite` - SQLite driver, so the tests need no database server

---

## Backend Development

### Step 1: Settings

**backend/app/config.py:**

```python
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str
    SECRET_KEY: SecretStr = Field(min_length=32)

    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15


settings = Settings()
```

- A missing database address or a short key stops the app when it starts, not in the middle of a request
- `SecretStr` prints as asterisks, so the key does not end up in a log by accident

### Step 2: Database Sessions

**backend/app/core/database.py:**

```python
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import settings

engine = create_async_engine(settings.DATABASE_URL)
new_session = async_sessionmaker(engine)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with new_session.begin() as session:
        yield session


DBSession = Annotated[AsyncSession, Depends(get_session, scope="function")]
```

- Every request gets a session of its own. The engine keeps the connections open and hands them out again
- `begin()` commits when the route has returned and rolls back when it has raised. SQLAlchemy never commits by itself: a session that is only closed loses every write, although the route has answered 201
- `scope="function"` puts the commit before the response. By default FastAPI sends the response first, and a client could hear about a success that the database refuses a moment later

### Step 3: Models

**backend/app/core/Base.py:**

```python
from datetime import datetime
from uuid import UUID

import uuid6
from sqlalchemy import DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class UUIDMixin:
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid6.uuid7)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
```

**backend/app/user/User.py:**

```python
from enum import StrEnum

from sqlalchemy import Enum, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.Base import Base, TimestampMixin, UUIDMixin


class UserRole(StrEnum):
    USER = "user"
    ADMIN = "admin"


class User(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True)
    hashed_password: Mapped[str] = mapped_column(String(1024))
    full_name: Mapped[str] = mapped_column(String(255))
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, values_callable=lambda roles: [role.value for role in roles]),
        default=UserRole.USER,
    )
    token_version: Mapped[int] = mapped_column(default=0)
```

- `Mapped[...]` tells SQLAlchemy the column type and tells the type checker the attribute type
- The mixins give every model an ID and a creation time without repeating them
- `unique=True` makes the database refuse a second account with the same address, whatever the app does
- `values_callable` stores `user` and not `USER`, so a member can be renamed in Python without touching the data
- `token_version` is what makes old access tokens invalid, see [Step 7](#step-7-current-user)

### Step 4: Repository

**backend/app/user/repository.py:**

```python
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.user.User import User


class UserRepository:
    @staticmethod
    async def get_by_id(session: AsyncSession, user_id: UUID) -> User | None:
        return await session.get(User, user_id)

    @staticmethod
    async def get_by_email(session: AsyncSession, email: str) -> User | None:
        return await session.scalar(select(User).where(User.email == email))

    @staticmethod
    async def create(session: AsyncSession, user: User) -> User:
        session.add(user)
        await session.flush()
        return user
```

All queries for users are in one place, and the routes stay free of SQL. `flush` sends the `INSERT` right away, so a duplicate address is noticed here and not in the commit at the end.

### Step 5: Schemas

**backend/app/user/schemas.py:**

```python
from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, EmailStr, Field

from app.user.User import UserRole


class UserCreate(BaseModel):
    email: Annotated[EmailStr, AfterValidator(str.lower)]
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    full_name: str
    role: UserRole
    created_at: datetime
```

Never use the database model for input or output. These two schemas are the reason why nobody can sign up as an admin by adding `"role": "admin"` to the request, and why no response contains a password hash.

Addresses are stored in lowercase. Otherwise `Bob@example.com` and `bob@example.com` would be two accounts for one mailbox.

---

## Authentication

### Step 6: Passwords and Tokens

**backend/app/core/security.py:**

```python
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import jwt
from fastapi.concurrency import run_in_threadpool
from pwdlib import PasswordHash

from app.config import settings

password_hasher = PasswordHash.recommended()
DUMMY_HASH = password_hasher.hash("stands in for the hash of an unknown account")


async def hash_password(password: str) -> str:
    return await run_in_threadpool(password_hasher.hash, password)


async def verify_password(password: str, hashed_password: str | None) -> bool:
    is_correct = await run_in_threadpool(
        password_hasher.verify,
        password,
        hashed_password or DUMMY_HASH,
    )
    return is_correct and hashed_password is not None


def create_access_token(user_id: UUID, token_version: int) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "token_version": token_version,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(
        payload,
        settings.SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        settings.SECRET_KEY.get_secret_value(),
        algorithms=[settings.JWT_ALGORITHM],
        options={"require": ["sub", "token_version", "exp"]},
    )
```

- Argon2 is slow and needs a lot of memory on purpose, because whoever steals the hashes has to pay the same price for every guess
- Hashing takes tens of milliseconds. In a thread it does not hold up the other requests
- `verify_password` also takes `None`, for an address without an account, and checks the password against `DUMMY_HASH`. A login that returns early instead answers an unknown address many times faster than a known one, and the difference tells everybody who has an account
- `algorithms` is a fixed list. The token names an algorithm too, but the token comes from the client

### Step 7: Current User

**backend/app/core/dependencies.py:**

```python
from typing import Annotated
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

from app.core.database import DBSession
from app.core.security import decode_access_token
from app.user.repository import UserRepository
from app.user.User import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


async def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    session: DBSession,
) -> User:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_access_token(token)
    except jwt.InvalidTokenError as error:
        raise unauthorized from error

    user = await UserRepository.get_by_id(session, UUID(payload["sub"]))
    if user is None or user.token_version != payload["token_version"]:
        raise unauthorized
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
```

A route that takes a `CurrentUser` is closed to everybody without a valid token. `OAuth2PasswordBearer` reads the `Authorization: Bearer <token>` header and answers 401 if there is none.

The signature alone would prove that the token is genuine. The query behind it costs a lookup by primary key, and in return a deleted account is locked out at once. The same goes for a stolen token: add 1 to `token_version`, for example when the password changes, and every access token from before is refused.

### Step 8: Routes

**backend/app/user/routes.py:**

```python
from fastapi import APIRouter, HTTPException, status
from sqlalchemy.exc import IntegrityError

from app.core.database import DBSession
from app.core.dependencies import CurrentUser
from app.core.security import hash_password
from app.user.repository import UserRepository
from app.user.schemas import UserCreate, UserResponse
from app.user.User import User

router = APIRouter(prefix="/users", tags=["users"])


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def sign_up(data: UserCreate, session: DBSession) -> User:
    user = User(
        email=data.email,
        hashed_password=await hash_password(data.password),
        full_name=data.full_name,
    )
    try:
        return await UserRepository.create(session, user)
    except IntegrityError as error:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This email address already has an account",
        ) from error


@router.get("/me", response_model=UserResponse)
async def get_me(user: CurrentUser) -> User:
    return user
```

**backend/app/auth/routes.py:**

```python
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel

from app.core.database import DBSession
from app.core.security import create_access_token, verify_password
from app.user.repository import UserRepository

router = APIRouter(prefix="/auth", tags=["auth"])


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


@router.post("/login")
async def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    session: DBSession,
) -> TokenResponse:
    user = await UserRepository.get_by_email(session, form.username.lower())
    hashed_password = user.hashed_password if user else None

    is_correct = await verify_password(form.password, hashed_password)
    if user is None or not is_correct:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid email or password",
        )
    return TokenResponse(access_token=create_access_token(user.id, user.token_version))
```

- Sign-up tries the `INSERT` and lets the unique constraint decide. Looking for the address first leaves a gap in which two requests both find it free
- Login takes a form with the fields `username` and `password`, not JSON. OAuth2 defines it that way, and the interactive documentation can log in because of it
- Both reasons for a failed login get the same answer

### Step 9: The App

**backend/app/factory.py:**

```python
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.auth.routes import router as auth_router
from app.core.Base import Base
from app.core.database import engine
from app.user.routes import router as user_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(
        title="Bug Bounty Platform",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.include_router(auth_router, prefix="/api")
    app.include_router(user_router, prefix="/api")
    return app
```

`create_all` creates the tables that are missing. It never changes a table that is already there, so switch to [migrations](./DATABASE.md#migrations) before you have data to lose.

---

## Testing

**backend/tests/conftest.py:**

```python
import os
import secrets

os.environ["DATABASE_URL"] = "sqlite+aiosqlite://"
os.environ["SECRET_KEY"] = secrets.token_hex(32)
```

**backend/tests/test_auth.py:**

```python
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.factory import create_app

ACCOUNT = {
    "email": "test@example.com",
    "password": "correct horse battery",
    "full_name": "Test User",
}


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app()) as client:
        yield client


def log_in(client: TestClient, email: str, password: str) -> str | None:
    form = {"username": email, "password": password}
    return client.post("/api/auth/login", data=form).json().get("access_token")


def test_account_is_there_for_the_next_request(client: TestClient) -> None:
    created = client.post("/api/users", json=ACCOUNT)
    token = log_in(client, ACCOUNT["email"], ACCOUNT["password"])
    me = client.get("/api/users/me", headers={"Authorization": f"Bearer {token}"})

    assert created.status_code == 201
    assert me.json() == created.json()
    assert me.json()["email"] == ACCOUNT["email"]


def test_email_address_can_be_used_once(client: TestClient) -> None:
    client.post("/api/users", json=ACCOUNT)
    again = {**ACCOUNT, "email": "TEST@example.com"}

    assert client.post("/api/users", json=again).status_code == 409


def test_login_needs_the_right_password(client: TestClient) -> None:
    client.post("/api/users", json=ACCOUNT)

    assert log_in(client, ACCOUNT["email"], "wrong password") is None
    assert log_in(client, "nobody@example.com", ACCOUNT["password"]) is None


def test_profile_needs_a_token(client: TestClient) -> None:
    assert client.get("/api/users/me").status_code == 401
```

```bash
cd backend
uv run pytest
```

- `conftest.py` is imported before the tests, so the settings find their values
- The `with` around `TestClient` runs `lifespan`, which creates the tables. The database is in memory and disappears with the last connection, so each test starts with an empty one
- The first test sends three requests. It fails if a session does not commit, which a test with a single request cannot notice

SQLite has no enum types and no row locks. The project therefore runs a second set of tests on PostgreSQL, see [Testing Migrations](./DATABASE.md#testing-migrations).

---

## Frontend Development

```bash
cd ../frontend
pnpm add @tanstack/react-query axios zustand
pnpm add -D vitest jsdom @testing-library/react @testing-library/dom
```

- `@tanstack/react-query` - Loads data from the API and keeps track of loading and errors
- `zustand` - Holds state that belongs to the browser, here the access token
- `axios` - HTTP client with a hook for every request
- The rest is for the test

### Step 1: Token and API Client

**frontend/src/auth.store.ts:**

```typescript
import { create } from 'zustand'

interface AuthState {
  accessToken: string | null
}

export const useAuthStore = create<AuthState>(() => ({ accessToken: null }))
```

**frontend/src/api.ts:**

```typescript
import axios from 'axios'
import { useAuthStore } from './auth.store'

export const api = axios.create({ baseURL: '/api' })

api.interceptors.request.use((config) => {
  const { accessToken } = useAuthStore.getState()
  if (accessToken !== null) {
    config.headers.Authorization = `Bearer ${accessToken}`
  }
  return config
})
```

The token is only in memory, so a reload logs the user out. Do not solve that with `localStorage`, where any script that gets onto the page can read the token and take it along. The project uses a second token in a cookie that scripts cannot read, see [Two-Token System](./SECURITY.md#two-token-system).

### Step 2: Hooks

**frontend/src/useAuth.ts:**

```typescript
import { useMutation, useQuery } from '@tanstack/react-query'
import { api } from './api'
import { useAuthStore } from './auth.store'

interface Credentials {
  email: string
  password: string
}

interface User {
  full_name: string
}

const logIn = async ({ email, password }: Credentials): Promise<string> => {
  const form = new URLSearchParams({ username: email, password })
  const response = await api.post<{ access_token: string }>('/auth/login', form)
  return response.data.access_token
}

export const useLogin = () =>
  useMutation({
    mutationFn: logIn,
    onSuccess: (accessToken) => useAuthStore.setState({ accessToken }),
  })

const fetchCurrentUser = async (): Promise<User> => {
  const response = await api.get<User>('/users/me')
  return response.data
}

export const useCurrentUser = () =>
  useQuery({ queryKey: ['me'], queryFn: fetchCurrentUser })
```

axios sends `URLSearchParams` as a form, which is what the login route expects.

### Step 3: Components

**frontend/src/App.tsx** (replace what is there):

```tsx
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { SubmitEvent } from 'react'
import { useAuthStore } from './auth.store'
import { useCurrentUser, useLogin } from './useAuth'

const queryClient = new QueryClient()

function LoginForm() {
  const login = useLogin()

  const handleSubmit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    login.mutate({
      email: String(form.get('email')),
      password: String(form.get('password')),
    })
  }

  return (
    <form onSubmit={handleSubmit}>
      <label>
        Email <input name="email" type="email" required />
      </label>
      <label>
        Password <input name="password" type="password" required />
      </label>
      <button type="submit" disabled={login.isPending}>
        Log in
      </button>
      {login.isError && <p role="alert">Login failed</p>}
    </form>
  )
}

function Profile() {
  const { data: user } = useCurrentUser()

  return <p>{user ? `Logged in as ${user.full_name}` : 'Loading...'}</p>
}

function Home() {
  const isLoggedIn = useAuthStore((state) => state.accessToken !== null)

  return isLoggedIn ? <Profile /> : <LoginForm />
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <Home />
    </QueryClientProvider>
  )
}
```

`Home` depends on the store. As soon as `useLogin` puts a token into it, React replaces the form with the profile.

### Step 4: Test

**frontend/src/App.test.tsx:**

```tsx
// @vitest-environment jsdom

import { fireEvent, render, screen } from '@testing-library/react'
import type { InternalAxiosRequestConfig } from 'axios'
import { expect, test } from 'vitest'
import App from './App'
import { api } from './api'

const ANSWERS: Record<string, unknown> = {
  '/auth/login': { access_token: 'token-1' },
  '/users/me': { full_name: 'Test User' },
}

test('logs in with a form and loads the profile with the token', async () => {
  const requests: InternalAxiosRequestConfig[] = []
  api.defaults.adapter = async (config) => {
    requests.push(config)
    const data = ANSWERS[config.url ?? '']
    return { data, config, status: 200, statusText: 'OK', headers: {} }
  }

  render(<App />)
  fireEvent.change(screen.getByLabelText('Email'), {
    target: { value: 'test@example.com' },
  })
  fireEvent.change(screen.getByLabelText('Password'), {
    target: { value: 'secret' },
  })
  fireEvent.click(screen.getByRole('button', { name: 'Log in' }))

  await screen.findByText('Logged in as Test User')
  const [login, profile] = requests
  expect(login.data).toBe('username=test%40example.com&password=secret')
  expect(profile.headers.Authorization).toBe('Bearer token-1')
})
```

```bash
pnpm vitest run
pnpm build
```

Only the network is replaced. The form, the hooks, the store and the interceptor are the real ones.

---

## Deployment

### Step 1: Images

**backend/Dockerfile:**

```dockerfile
FROM python:3.14-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev
COPY app ./app
USER nobody
CMD [".venv/bin/uvicorn", "app.factory:create_app", "--factory", "--host", "0.0.0.0"]
```

**frontend/Dockerfile:**

```dockerfile
FROM node:26-slim AS build
RUN npm install -g pnpm@12
WORKDIR /app
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM nginx:1.31-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
```

**frontend/.dockerignore:**

```
dist
node_modules
```

**frontend/nginx.conf:**

```nginx
server {
    listen 80;
    root /usr/share/nginx/html;

    location /api/ {
        proxy_pass http://backend:8000;
    }

    location / {
        try_files $uri /index.html;
    }
}
```

- The list of packages is copied before the code. Docker repeats the slow installation only when that list has changed
- The app runs as `nobody`, so somebody who breaks into it is not root in the container
- nginx serves the pages and passes `/api` on. The browser sees one origin, and CORS never comes up

### Step 2: Compose

**compose.yml:**

```yaml
name: my-bug-bounty

services:
  web:
    build: ./frontend
    ports:
      - "127.0.0.1:${WEB_HOST_PORT:-38420}:80"
    depends_on:
      - backend

  backend:
    build: ./backend
    environment:
      - SECRET_KEY=${SECRET_KEY:?set it in .env}
      - DATABASE_URL=postgresql+asyncpg://postgres:${POSTGRES_PASSWORD}@db:5432/app
    depends_on:
      db:
        condition: service_healthy

  db:
    image: postgres:18-alpine
    environment:
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?set it in .env}
      - POSTGRES_DB=app
    volumes:
      - postgres_data:/var/lib/postgresql
    healthcheck:
      test: ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "app"]
      interval: 5s
      retries: 10

volumes:
  postgres_data:
```

- Only nginx publishes a port. The backend reaches the database over the Compose network, so the database needs none
- `127.0.0.1` keeps the port on this machine. Without it Docker publishes the port on every network interface, even if a host firewall such as ufw blocks it
- `:?` stops Compose with the message after it when a value is missing or blank, so the stack never starts with an empty password
- The health check asks over TCP. While the image sets up a new database, it runs a temporary server that answers on its socket only, and a backend that starts during that time loses its connection

### Step 3: Start

```bash
cat > .env <<EOF
SECRET_KEY=$(openssl rand -hex 32)
POSTGRES_PASSWORD=$(openssl rand -hex 32)
EOF

docker compose up -d --build
```

Open `http://localhost:38420/api/docs`, create an account with `POST /api/users`, and log in at `http://localhost:38420`. Add `.env` to `.gitignore` before the first commit.

---

## Next Steps

The full project starts from the same structure. This is what it adds, and where to read about it:

| This guide | The project | Read |
|------------|-------------|------|
| A reload logs the user out | Refresh tokens in a cookie, replaced on every use | [Token Refresh Flow](./SECURITY.md#token-refresh-flow) |
| Nothing depends on the role | Roles, ownership checks, and an admin panel | [Authorization](./SECURITY.md#authorization) |
| Anybody can guess passwords all day | Limits for each route and client | [Rate Limiting](./SECURITY.md#rate-limiting) |
| Routes use the repository | Services between the two hold the business rules | [Layered Architecture](./PATTERNS.md#layered-architecture) |
| `create_all` | Alembic migrations | [Migrations](./DATABASE.md#migrations) |
| One table | Programs, reports, comments, and rewards | [Table Schemas](./DATABASE.md#table-schemas) |

A good next step is a `Program` model with a repository, schemas and routes, and a rule that only its owner can change it.

---

## Common Pitfalls

**1. Forgetting `await`:**

```python
async def bad():
    user = UserRepository.get_by_id(session, user_id)
    return user.email  # AttributeError: a coroutine has no email

async def good():
    user = await UserRepository.get_by_id(session, user_id)
    return user.email
```

**2. Forgetting that there may be no row:**

```python
async def bad():
    user = await UserRepository.get_by_id(session, user_id)
    return user.email  # AttributeError, which the client sees as a 500

async def good():
    user = await UserRepository.get_by_id(session, user_id)
    if user is None:
        raise HTTPException(404, "User not found")
    return user.email
```

**3. Slow work on the event loop:**

```python
async def bad():
    return password_hasher.hash(password)  # Every other request waits

async def good():
    return await run_in_threadpool(password_hasher.hash, password)
```

**4. Filtering in Python:**

```python
async def bad():
    users = (await session.scalars(select(User))).all()  # Loads the whole table
    return [user for user in users if user.role == UserRole.ADMIN]

async def good():
    return (await session.scalars(select(User).where(User.role == UserRole.ADMIN))).all()
```

---

## Resources

**Official documentation:**
- [FastAPI](https://fastapi.tiangolo.com/)
- [SQLAlchemy](https://docs.sqlalchemy.org/)
- [React](https://react.dev/)
- [TanStack Query](https://tanstack.com/query/latest)

**Books:**
- "Clean Architecture" by Robert C. Martin
- "Domain-Driven Design" by Eric Evans
- "Designing Data-Intensive Applications" by Martin Kleppmann

**This project:**
- [ARCHITECTURE.md](./ARCHITECTURE.md) - How the parts fit together
- [PATTERNS.md](./PATTERNS.md) - Patterns the code uses
- [DATABASE.md](./DATABASE.md) - Tables, workflow and migrations
- [SECURITY.md](./SECURITY.md) - Tokens, permissions and limits
