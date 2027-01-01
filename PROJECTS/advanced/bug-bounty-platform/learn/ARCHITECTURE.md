# Architecture Deep Dive

This document shows how the Bug Bounty Platform is put together, what each part is responsible for, and why it was built this way.

---

## Table of Contents

1. [Overview](#overview)
2. [Backend Architecture](#backend-architecture)
3. [Frontend Architecture](#frontend-architecture)
4. [Infrastructure](#infrastructure)
5. [Performance Considerations](#performance-considerations)
6. [Design Decisions](#design-decisions)

---

## Overview

```
┌─────────────────────────────────────────────────────────────┐
│  Browser                                                    │
│  - React single-page app                                    │
└────────────────────────┬────────────────────────────────────┘
                         │ HTTPS
┌────────────────────────▼────────────────────────────────────┐
│  Cloudflare Tunnel or another TLS proxy                     │
└────────────────────────┬────────────────────────────────────┘
                         │ HTTP
┌────────────────────────▼────────────────────────────────────┐
│  nginx                                                      │
│  - Serves the built frontend                                │
│  - Passes /api on to the backend                            │
│  - Security headers, compression, first rate limit          │
└────────────────────────┬────────────────────────────────────┘
                         │
┌────────────────────────▼────────────────────────────────────┐
│  FastAPI, 4 worker processes                                │
│  - REST API                                                 │
│  - Permissions and business rules                           │
└───────────┬─────────────────────────────────┬───────────────┘
            │                                 │
┌───────────▼───────────┐         ┌───────────▼───────────┐
│  PostgreSQL 18        │         │  Redis 7              │
│  - All data           │         │  - Rate limit counts  │
└───────────────────────┘         └───────────────────────┘
```

**One backend, one database.** The parts for users, programs, reports and administration are separate folders in one application, not separate services. A change that touches several of them is one database transaction, and there is one thing to deploy and one log to read. The folders keep the option open to split one off later.

**Why nginx in front?**
- The pages and the API have the same address. The browser needs no CORS, and the refresh cookie can be limited to this site
- Static files never reach Python
- It turns away clients that send more than 10 requests per second for longer than a moment, and bodies over 1 MB, before they cost anything

**Why Redis?** Four worker processes have to count the requests of a client together. That is all it does here: sessions are rows in PostgreSQL, and no data is cached. Without Redis the site keeps working, and each worker counts for itself.

---

## Backend Architecture

### Layers

```
┌──────────────────────────────────────────────────────────┐
│  Routes                                                  │
│  - Paths, status codes, request and response schemas     │
│  - Who may call this at all                              │
└────────────────────────┬─────────────────────────────────┘
                         │ calls
┌────────────────────────▼─────────────────────────────────┐
│  Services                                                │
│  - Business rules, ownership                             │
│  - Combine several repositories                          │
└────────────────────────┬─────────────────────────────────┘
                         │ calls
┌────────────────────────▼─────────────────────────────────┐
│  Repositories                                            │
│  - Queries and locks                                     │
└────────────────────────┬─────────────────────────────────┘
                         │ returns
┌────────────────────────▼─────────────────────────────────┐
│  Models                                                  │
│  - Tables, relationships, rules of a single object       │
└──────────────────────────────────────────────────────────┘
```

Each layer knows the one below it and not the one above. A service does not know that it was called by an HTTP request, so a test or a script can call it too. [PATTERNS.md](./PATTERNS.md#layered-architecture) shows the code of all four for one request.

### A Request, Step by Step

What happens at `POST /api/v1/auth/login`:

1. **nginx** (`infra/nginx/prod.nginx`) checks its limit, removes `/api` from the path, sets `X-Forwarded-For` to the visitor's address and passes the request on
2. **`CorrelationIdMiddleware`** (`backend/app/middleware/correlation.py`) gives the request an ID. It is in every log line of this request and in the `X-Correlation-ID` header of the response, so an error report can be matched with the log
3. **FastAPI** reads the form and prepares what the route asks for, here a service with a database session. **The rate limiter** (`backend/app/core/rate_limit.py`) then counts the request for the visitor's address
4. **The route** `login` (`backend/app/auth/routes.py`) calls the service:

   ```python
   @router.post("/login", response_model = TokenWithUserResponse, responses = {**AUTH_401})
   @limiter.limit(settings.RATE_LIMIT_AUTH, key_func = get_remote_address)
   async def login(
       request: Request,
       response: Response,
       auth_service: AuthServiceDep,
       ip: ClientIP,
       form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
   ) -> TokenWithUserResponse:
       result, refresh_token = await auth_service.login(
           email=form_data.username,
           password=form_data.password,
           ip_address=ip,
       )
       set_refresh_cookie(response, refresh_token)
       return result
   ```

5. **The service** (`AuthService.authenticate` in `backend/app/auth/service.py`) checks the password, signs an access token and stores the hash of a new refresh token. [SECURITY.md](./SECURITY.md#login-flow) explains its order of steps
6. **The repositories** (`UserRepository`, `RefreshTokenRepository`) send the queries
7. **`get_db_session`** (`backend/app/core/database.py`) commits once the route has returned. If anything has raised, it rolls back everything
8. FastAPI turns the result into JSON and sends it

### Errors

A service that cannot do what was asked raises an exception from `backend/app/core/exceptions.py`. `create_app` in `backend/app/factory.py` registers a handler that turns it into a response:

```json
{"detail": "You are not the owner of this program", "type": "NotProgramOwner"}
```

Errors that no service raises have the same shape, such as a missing token, an address that does not exist, or a rate limit of the app. There is a handler for each kind. Only nginx answers with a page of its own when it turns a request away or gets no answer from the backend.

| Status | Meaning |
|--------|---------|
| 401 | Not signed in, or the token is no longer valid |
| 403 | Signed in, but not allowed |
| 404 | Not there, or not for you to know |
| 409 | In conflict with something that exists: a taken address or slug, the last admin, a report that is closed, another request that was faster |
| 422 | The input breaks a rule. For a malformed field, `detail` is a list that names each field |
| 429 | Too many requests |
| 500 | Something broke in the app. The log has the reason under the ID in `X-Correlation-ID`, the response only has the ID |
| 503 | The database is gone, hangs or takes no connection. The app is not at fault, and trying again later helps. The log has one line for the request, `database_unavailable` with the reason |

### Modules

Everything about one subject is in one folder:

```
backend/app/user/
├── User.py            # Model
├── repository.py      # Queries
├── service.py         # Rules
├── schemas.py         # What goes in and out
├── dependencies.py    # Creates the service for a route
└── routes.py          # Endpoints
```

`auth`, `program`, `report` and `admin` are built the same way. `backend/app/core` holds what they share:

```
backend/app/core/
├── Base.py               # Base class and mixins of the models
├── base_repository.py    # Loading, creating, changing, deleting, locking
├── base_schema.py        # Rules for every request and response
├── common_schemas.py     # Answers of the root and health routes
├── constants.py          # Lengths, limits and other fixed values
├── database.py           # Connections, sessions, conflicts
├── dependencies.py       # Current user, roles, page numbers
├── enums.py              # Fixed sets of values and how they are stored
├── error_schemas.py      # Shape of an error in the API documentation
├── exceptions.py         # Errors with their status codes
├── field_types.py        # Types with rules: email, password, slug, amount
├── health_routes.py      # Health checks
├── logging.py            # Log format
├── rate_limit.py         # Request limits
├── responses.py          # Error answers for the API documentation
└── security.py           # Hashing, tokens, cookies
```

Settings come from environment variables and are checked at startup by `Settings` in `backend/app/config.py`. A wrong value stops the backend before it accepts a request.

The interactive API documentation is at `/api/docs`.

### Database

[DATABASE.md](./DATABASE.md) describes the tables, the report workflow and the migrations. Three things are worth knowing before you read the models:

- Primary keys are [UUIDs that start with the time](./DATABASE.md#uuid-v7-primary-keys)
- Relationships are never loaded implicitly, [the query says what it needs](./DATABASE.md#lazy-loading-disabled)
- Deleted means deleted. The rows that depend on it go too, and there is no trash

### Security

[SECURITY.md](./SECURITY.md) covers login, tokens, permissions and limits. Where to find each part:

| Question | Code |
|----------|------|
| Who is asking? | `get_current_user` in `backend/app/core/dependencies.py` |
| Is it an admin? | `RequireRole` in `backend/app/core/dependencies.py` |
| Is it their program or report? | The services, before they change anything |
| Who may see this program? | `Program.is_visible_to` in `backend/app/program/Program.py` |
| Is the input acceptable? | `schemas.py` of each module |
| Is it too often? | `backend/app/core/rate_limit.py` |

---

## Frontend Architecture

### Folders

```
frontend/src/
├── main.tsx             # Entry point
├── App.tsx              # Providers around the router
├── config.ts            # Addresses, query keys, limits
├── api/
│   ├── hooks/           # A hook for each request to the API
│   └── types/           # zod schemas of the data, and their types
├── core/
│   ├── api/             # HTTP client, errors, query settings
│   ├── app/             # Router, page frame, parts that pages share
│   └── lib/             # State of the browser
├── routes/              # A folder for each page
├── styles/              # Colors, sizes and mixins for SCSS
└── testing/             # Renders the app with a fake API
```

A page uses hooks, a hook uses the client, and no page sends a request by itself.

### State

There are two kinds of state, and they have different owners.

**The server owns programs, reports and users.** The browser only has a copy that may be out of date. TanStack Query keeps these copies, from `frontend/src/api/hooks/usePrograms.ts`:

```typescript
const fetchPrograms = async (
  page: number,
  size: number
): Promise<ProgramList> => {
  const response = await apiClient.get<unknown>(API_ENDPOINTS.PROGRAMS.LIST, {
    params: { page, size },
  })

  if (!isValidProgramList(response.data)) {
    throw new Error('Invalid program list response')
  }

  return response.data
}

export const usePrograms = (
  page: number = 1,
  size: number = 20
): UseQueryResult<ProgramList, Error> => {
  return useQuery({
    queryKey: programQueries.list(page, size),
    queryFn: () => fetchPrograms(page, size),
  })
}
```

- The page gets `data`, `error` and `refetch` and needs no state of its own
- Two components that ask for the same key share one request and one copy
- The copy is shown at once. It is loaded again when the page opens, when its tab comes into view again, when the browser is back online, and after every change made in the same tab. In between, nothing tells the page what others have saved
- After every change all copies count as out of date, whatever they are about. A deleted program takes its reports along, the admin panel changes what everybody sees, and a new, moved or deleted entry changes what is on the other pages of a list. What is on the screen is loaded again at once, the rest when a page needs it
- The `mutationCache` in `frontend/src/core/api/query.config.ts` does that for every hook that sends a change, so a new hook cannot forget it. It does the same after a failure. The answer can get lost after the server has stored the change, and a refusal often means that the page is out of date
- First it stops the requests that are still under way, also those of a page that was left. The server can have answered them before the change, and on a slow line their old values would arrive after the new ones and take their place
- The hook puts what was changed into the copy, so the page shows it without waiting. It leaves out the rest of the answer, because that can be older than the copy
- A deletion throws away all copies that are not on the screen. A page shows such a copy until the new one is there, and for a report to a deleted program there is no new one
- TypeScript types are gone when the code runs. `isValidProgramList` compares the answer with a zod schema, so a change in the API fails here with a clear message and not somewhere in a page

**When loading fails,** the page depends on whether it has a copy:

| | A copy is there | Nothing is there |
|---|---|---|
| Shown | The copy. A toast says that it could not be loaded again, one for all copies that fail for the same reason | `LoadError` from `frontend/src/core/app/load-error.tsx`: what is missing, why, and a button to try again |
| Forms | Stay open with what was typed | |

A 404 is called "not found", and so is a 422, which the API gives for an address that it does not take. Some addresses are not even asked for. Behind `/v1/reports/inbox` the API has a list and no report, so `useReport` only asks for an ID, and `useProgram` only for a slug that a program can have. The page says "not found" to all others.

`frontend/src/core/api/query.config.ts` decides what is worth another attempt: no answer at all, or one from a broken server, is asked for up to three more times. Everything else would be the same a second later. The 503 of the backend is shown at once, with its sentence that trying again later helps. The backend has already waited for the database by then, and with three more attempts the page would say "Loading..." for half a minute.

**The browser owns the rest,** and Zustand stores in `frontend/src/core/lib` hold it:

| Store | Holds | Survives a reload |
|-------|-------|-------------------|
| `auth.store.ts` | Who is signed in | The user, but not the access token |
| `program.form.store.ts` | Draft of a new program. For each existing one, the texts that were changed and the form for a new asset | Yes, until it is sent, the user logs out, or somebody else logs in |
| `report.form.store.ts` | Drafts of new reports, one for each program, what was changed in sent ones, and drafts of comments, one for each page | The same |
| `auth.form.store.ts` | Email typed into login and sign-up | Yes |
| `shell.ui.store.ts` | Whether the sidebar is collapsed, or open on a phone | Only collapsed |

The access token stays in memory on purpose. What is in `localStorage` can be read by every script on the page, and it stays there after the tab is closed.

A draft is in `localStorage` for the opposite reason. A long report is an hour of work, and it should outlive a session that ends in the meantime. That is why a logout has to clear it. Each tab has its own copy of a store and writes all of it, so `share.between.tabs.ts` makes a tab read what the others have written. Otherwise the last one to write would drop their drafts.

A comment belongs to a page and not only to a report. The company can open a report on two pages, and only `/company/reports/:id` has the checkbox for internal notes. With one draft for both, a note could be sent as a comment from the page that does not show the difference.

The user in `auth.store.ts` comes from the server, so that is a copy as well. The login brings it along, and the store keeps it, because the first page after a reload has to know the role before anything is loaded. Later an admin can change the name or the role, or the same user changes the name in another browser. So `Shell` in `frontend/src/core/app/shell.tsx`, the frame of every page behind the login, loads the user with `useCurrentUser` at the same moments as all other copies, and writes what has arrived into the store. Every page has the new name then, and somebody who has become an admin sees the admin panel in the menu.

After a reload, `Shell` waits until the page has an access token again. A page with public data alone, such as the list of programs, never needs one, and it is better not to refresh the session for nothing. Each refresh token works only once. So the client sends the refresh with `keepalive`, and the browser finishes it even if the page is loaded again before the answer is there. Otherwise the old token would be used up, and the browser would never get the new one. What remains is a page that loads faster than that answer arrives: it still sends the old token, and the user has to log in again. The settings do not wait, because their form starts with the name.

**Forms that stay open hold only what somebody has changed.** The details of a program, its rewards, the triage of a report, the edit of a report and the name in the settings work like this. The page shows the copy from the server for all other fields. Such a form can be open for days, and somebody else can save the same field in the meantime, or the same user in another browser. So `frontend/src/core/lib/edits.ts` keeps each edit together with its base: the value that the copy had when the edit was made, and when that copy was loaded:

- An edit counts as long as newer copies still have that value. Once a newer copy has another one, the form shows it, leaves it alone and says which field it is. Say that an owner picks "Active" without saving, and an admin closes the program. When the owner comes back to the tab, the page says "Closed", and saving another field does not reopen the program
- It stays like that on the open page if somebody goes back to the old value. Otherwise the edit would count again without a word, and the next save would send it. What is typed after that is a new edit, with the value on the page as its base
- Until the page has a newer copy, the last one to save wins. An owner who keeps the tab in view and saves "Active" after that does reopen the program. The API cannot know that this owner has never seen "Closed"
- A text that was overtaken is not lost. It stays below its field, which is read-only until the author uses or discards it
- Saving sends the changes alone, so all other fields stay as others have saved them. Only the rewards go as a whole list, because the API replaces all tiers of a program at once. What somebody else has saved there since the page was loaded last is gone then
- With the answer, the form forgets what it has sent. What was typed after that is newer, and it stays. The one exception is a status that cannot follow the one that was just saved. The form shows the status in force then, and says so
- The server can have the new value before its answer arrives, and also if the answer never does. So an edit remembers what was sent for it, or the form would take its own save for one of somebody else. Once a copy has that value, or the answer is there, it is the base of the edit, and somebody who goes back to the value from before has made a change like any other
- A value that the server has refused is not expected any more. If the answer was lost, the next copy that is loaded decides. A value that it does not have counts as not stored, and if it is there later, it counts as saved by somebody else
- It is the same for what somebody types on a change by others while a save is under way. The answer does not say which of the two the server has stored last, so the next copy decides
- A copy that is older than the base says nothing about an edit. Another tab can have such a copy. The page itself has one for a moment after a slow answer, when the hook puts a value into the copy that others have replaced already
- From the press of Save on, a field shows what the server stores: a name without the spaces around it, 99.50 for 99.5, and 0 for a minimum that was left blank

The changed texts and the form for a new asset are in a store. The edit page of a program names what is not saved yet, so that nobody overlooks a text from an earlier visit. The status, the visibility, the response time, the rewards, the triage and the name in the settings are a few short fields. They are only in the page, because after a reload it should show what is in force.

What was overtaken is not in the store either. All tabs share the edits there, but each of them loads its own copies, and an edit still counts in a tab that has not loaded the other value yet. So every page remembers it for itself. After a reload, a text that was overtaken is an unsaved change like any other if the old value is back by then.

The copy and the form have to change in one step. TanStack Query would tell the page about the new copy a moment later than the form forgets its text, and the old text would flash up in between. That is why `query.config.ts` lets it use `queueMicrotask`, as React does for a store.

**A dialog belongs to one row.** The admin panel edits and deletes in dialogs, with `frontend/src/core/app/modal.tsx` as their frame. Each dialog is a component with a mutation of its own, and the ID of its row is its `key`. React makes a new component for another key, so nothing that was typed for one account ends up in the next one. TanStack Query does not call the `onSuccess` of a `mutate` call whose component is gone, so a late answer closes no other dialog.

A dialog starts with the values of its row, and a save sends the fields that differ from them. If the answer is lost, nobody knows what is stored in the fields that were sent. So `useKnownFields` in `frontend/src/core/lib/changed.fields.ts` takes them out of the comparison, and the next save sends them again, whatever is in them. Say that an admin raises a bounty from 500 to 750, gets no answer although it is stored, and goes back to 500. Compared with the row, nothing has changed. Nothing would be sent, the page would say that the report was updated, and 750 would stay.

**A report, a comment or an asset can be there twice.** If a change is sent twice, the result is the same. If one of these is sent twice, there are two of them, and a report cannot be deleted. So when the answer is lost, the form keeps the text, and a sentence above the button says where to look before it is sent again. Comments and assets are on the same page, which loads them again after the failure. The page for a new report looks into the latest reports of the user, and links to one with the same title to the same program. A second program is no danger, because the API refuses a slug that is taken.

### API Client

`frontend/src/core/api/api.config.ts` does two things for every request:

1. It adds the access token from the store
2. When the answer is a 401, it asks `/auth/refresh` for a new token and repeats the request once. The user notices nothing

If the refresh gets a 401 as well, the session is over. The client marks the user as signed out and reloads the page, `ProtectedRoute` sends the visitor to the login page, and login leads back to where they were.

A session that expires is not a logout. The store still knows who was signed in, so that `login` can compare: the same user finds every draft again, and anybody else gets empty forms.

Several requests can fail at the same moment. They wait for one refresh together, because each refresh token works only once. Tabs take turns for the same reason.

### Routing

`frontend/src/core/app/routers.tsx` lists all pages:

```tsx
{
  path: '/programs/:slug',
  lazy: () => import('@/routes/programs/[slug]'),
},
```

The folders in `routes/` are named after the addresses to make them easy to find. The router does not look at them, so a new page needs an entry in this list.

`lazy` makes the build put each page into a file of its own. A visitor of the landing page does not download the admin panel.

Between the frame with the menu and its pages is a route without a path. If a page crashes, `PageError`, the `errorElement` of that route, takes its place and the menu keeps working. The router forgets the error as soon as another page is opened.

Pages for signed-in users are children of `ProtectedRoute`, and the admin pages ask it for the admin role. That is for convenience and not for security: whoever changes the code in their browser can open every page. The data comes from the API, and the API checks each request itself.

---

## Infrastructure

### Containers

`compose.yml` describes production. The part that matters most:

```yaml
services:
  nginx:
    build:
      context: .
      dockerfile: infra/docker/frontend-builder.prod.dockerfile
    ports:
      - "127.0.0.1:${NGINX_HOST_PORT:-8420}:80"
    depends_on:
      backend:
        condition: service_healthy

  backend:
    build:
      context: ./backend
      dockerfile: ../infra/docker/fastapi.prod.dockerfile
    env_file:
      - .env
    environment:
      - FORWARDED_ALLOW_IPS=*
      - SECRET_KEY=${SECRET_KEY:?run just setup first}
      - DATABASE_URL=postgresql+asyncpg://${POSTGRES_USER:-postgres}:${POSTGRES_PASSWORD}@db:5432/${POSTGRES_DB:-app_db}
      - REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_healthy

  db:
    image: postgres:18-alpine
    volumes:
      - postgres_data:/var/lib/postgresql
    environment:
      - POSTGRES_USER=${POSTGRES_USER:-postgres}
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?run just setup first}
      - POSTGRES_DB=${POSTGRES_DB:-app_db}

  redis:
    image: redis:7-alpine
    volumes:
      - redis_data:/data
    command: ["redis-server", "--appendonly", "yes", "--requirepass", "${REDIS_PASSWORD:?run just setup first}"]
```

- **Order:** The backend starts when PostgreSQL and Redis answer, and nginx when the backend does. The backend runs the migrations first
- **Volumes for data persistence:** Database and Redis data survives container restarts
- **Only nginx publishes a port, on 127.0.0.1:** A tunnel or a TLS proxy on the same machine brings visitors to it. The database, Redis and the backend are only used from inside the Compose network
- **Required secrets:** Compose refuses to start while `SECRET_KEY` or one of the passwords is blank. `just setup` generates all three
- **Each password is written once:** `DATABASE_URL` and `REDIS_URL` are built from the values in `.env`

`dev.compose.yml` is a separate project with containers and volumes of its own. It mounts the source code and reloads both sides when a file changes. All its ports are on 127.0.0.1, those of the database and Redis for your tools. The site is on port 8420 behind nginx, as in production, and on port 3420 directly from Vite, which passes `/api` on to the backend by itself.

### Reaching It from Outside

`cloudflared.compose.yml` adds a Cloudflare Tunnel to production. Put the token of the tunnel into `CLOUDFLARE_TUNNEL_TOKEN` in `.env` and start both together:

```bash
just tunnel-start
```

This is short for `docker compose -f compose.yml -f cloudflared.compose.yml up -d`. The tunnel connects from inside to Cloudflare, so the machine needs no open port. `just start` starts the platform without it. The two are separate because the tunnel cannot run without a token, and most installations have none.

Any other TLS proxy works as well. It has to forward to the port of nginx and add the visitor's address to `X-Forwarded-For`, otherwise [all visitors share one rate limit](./SECURITY.md#the-address-behind-a-proxy).

### Images

Both production images are built in two stages. The first one has the tools, the second one only gets the result.

**Backend** (`infra/docker/fastapi.prod.dockerfile`, shortened):

```dockerfile
FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/
COPY pyproject.toml uv.lock* ./
RUN uv sync --locked --no-install-project --no-dev
COPY . .
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim AS production
COPY --from=builder --chown=appuser:appgroup /app/.venv /app/.venv
COPY --from=builder --chown=appuser:appgroup /app/app /app/app
USER appuser
```

**Frontend** (`infra/docker/frontend-builder.prod.dockerfile`, shortened):

```dockerfile
FROM node:26-slim AS builder
COPY frontend/package.json frontend/pnpm-lock.yaml* ./
RUN pnpm install --frozen-lockfile
COPY frontend/ .
RUN pnpm build

FROM nginx:1.31-alpine AS production
COPY --from=builder /app/dist /usr/share/nginx/html
USER nginx
```

- Packages are installed before the code is copied. A change in the code does not install them again
- `--locked` and `--frozen-lockfile` install exactly what the lockfile says, or fail
- The frontend image contains no Node.js, and neither image runs as root

### Health Checks

| Address | Says |
|---------|------|
| `/health` | nginx is running |
| `/api/health` | The backend is running |
| `/api/health/detailed` | The backend reaches PostgreSQL and Redis |

```json
{
  "status": "degraded",
  "environment": "production",
  "version": "1.0.0",
  "database": "healthy",
  "redis": "unhealthy"
}
```

`status` is `degraded` as soon as one of the two fails or needs more than 5 seconds, otherwise it is `healthy`. Both are asked at the same time. The answer is a 200 in both cases, so a monitor has to read it. It does not say what went wrong, because everybody can ask. The log does, as `health_check_failed` with the component and the reason. The health checks of the containers use `/health`, because each of them should say whether this container works, and not the ones behind it.

---

## Performance Considerations

### Async and Its Limits

The API is asynchronous: while one request waits for the database, the worker handles others. This works as long as nothing blocks. Hashing a password is a calculation and not waiting, so it runs in [a thread of its own](./SECURITY.md#argon2id-hashing).

### Connection Pooling

Opening a database connection is slow, so every worker keeps a pool of open ones:

```bash
DB_POOL_SIZE=15          # Connections that stay open
DB_MAX_OVERFLOW=5        # More of them for a short time
DB_POOL_RECYCLE=1800     # Seconds after which one is replaced
```

Every worker process has its own pool. Production runs 4 workers, so they open at most 4 x (15 + 5) = 80 connections. PostgreSQL accepts 100 by default and refuses the next one, which turns the request behind it into a 503 error. Keep workers x (pool size + overflow) below that limit. A request that finds the pool empty then waits for its turn.

**No request waits forever.** A database that refuses connections fails at once. One that hangs is worse, because every request then waits for it, until no connection is left for anybody. That is why each step has a deadline in `backend/app/core/constants.py`:

| Step | Seconds |
|------|---------|
| Opening a connection | 5 |
| Waiting for a free one in the pool | 10 |
| One statement | 10 |

They are constants and not settings, because they belong together with a number in another place: nginx gives up after 30 seconds. The app has to be faster, so that the visitor reads that the database does not answer, and the log has the reason.

### Queries

- Programs, reports and users are loaded page by page, with 100 entries at most. Comments come 20 at a time
- A list leaves out the [long texts](./SECURITY.md#length-limits) of its entries. They are loaded with the page that shows them
- Related objects are loaded with the query and not one by one. `lazy = "raise"` makes the other way an error
- Columns that are searched have an [index](./DATABASE.md#indexes-and-performance)

There is no cache for data. PostgreSQL keeps what is used often in memory anyway, and a cache adds the hardest question there is: when is it wrong? Add one when a measurement shows which query needs it.

---

## Design Decisions

### Why FastAPI?

Type hints describe a request once, and FastAPI derives the validation and the documentation from them. It is asynchronous from the ground up, which suits an API that mostly waits for a database.

**What it costs:** Django brings accounts, permissions and an admin panel. All three had to be written here. For a product with little time that is a good reason to choose Django. For a project that is meant to show how these parts work, it is the point.

### Why PostgreSQL?

The data is full of relations: reports belong to programs, comments to reports, and a report can point to another report. The database enforces them, together with unique values, check constraints and enum types. Row locks solve the cases where two requests get in each other's way.

**What it costs:** Every change to the schema needs a migration. SQLite in the tests is fast but does not behave the same everywhere, so some tests need a real server.

### Why React and TypeScript?

React has a library for almost everything, and many developers know it. TypeScript finds a renamed field in every page that uses it.

**What it costs:** The browser downloads the app before it shows anything, and whoever runs no JavaScript, such as some search engines, sees an empty page. That is fine behind a login. A public blog would need rendering on the server.

### Why TanStack Query?

Loading data with `useEffect` and `useState` looks simple until two answers arrive in the wrong order, a page shows old data, or three components load the same thing. TanStack Query solves these once.

### Why Zustand?

It is small, and a store is a hook. It can also be used outside of components, which the API client needs: `useAuthStore.getState().accessToken` works in a function that React knows nothing about.

React's own context would draw every component that uses it again after each change. A Zustand store lets a component name the part it is interested in.

---

For more details on specific topics:
- Design patterns: [PATTERNS.md](./PATTERNS.md)
- Database schema: [DATABASE.md](./DATABASE.md)
- Security implementation: [SECURITY.md](./SECURITY.md)
- Step-by-step tutorial: [GETTING-STARTED.md](./GETTING-STARTED.md)
