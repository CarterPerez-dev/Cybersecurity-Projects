# Encrypted P2P Chat - Frontend

SolidJS frontend with Vite, TypeScript, and Tailwind CSS v4. All of the message cryptography lives here, in `src/crypto/`.

## Requirements

- **Docker and just** to run it
- **Node.js 26 and pnpm** to run the tests and linters on your own machine

## Tech Stack

- **SolidJS 1.9** - Fine-grained reactivity
- **TypeScript 5.9** - Type safety
- **Vite 7** - Build tool
- **Tailwind CSS v4.3** - Utility-first CSS
- **@solidjs/router** - Client-side routing
- **nanostores 1.5** - State management. `useStore` in `src/lib/use-store.ts` shows a store on the screen
- **WebCrypto and IndexedDB** - Built into the browser, used directly for keys, encryption, and storage
- **Vitest 5** - Tests

`@tanstack/solid-query` is installed and its provider is mounted in `src/index.tsx`, but no component uses it yet. REST calls go through `src/lib/api-client.ts`.

## Development

The app only runs in Docker, together with the backend and its databases. From the project root:

```bash
just dev-up
```

Open http://localhost:38181. The Vite dev server in the container mounts this directory, so a saved file shows up in the browser right away. A package you add on the host is installed the next time the container starts.

Use that address and not the Vite port. Passkeys and the WebSocket are tied to the exact origin in `RP_ORIGIN`.

## Checks

```bash
pnpm install
pnpm test
pnpm lint
pnpm lint:eslint
pnpm typecheck
```

The tests cover X3DH, the Double Ratchet, whole conversations between several people and tabs, what happens to a message from sending to history, what the client does when the server lies about messages, about people, or about who is signed in, that every chat on the screen keeps its own person, what a display name can be, and how the client waits when it asks too fast. They run on an in-memory IndexedDB. `just test-frontend` runs them from the project root.

## Build

```bash
pnpm build
```

Output in `dist/` directory. The production image runs the same build and serves the result with nginx.

## SolidJS Routing

The routes are in `src/App.tsx`: `/`, `/register`, `/login`, `/chat`, and a 404 page. If you know React Router, `@solidjs/router` will look familiar:

- `<A>` component for navigation (not `<Link>`)
- `useNavigate()` for programmatic navigation
- `useLocation()` for the current path and query string
- `useParams()` and `useSearchParams()` exist too, for route and query parameters

## Environment Variables

None are needed. The page talks to the origin that served it: `/api` for REST calls and `/ws` for the WebSocket.

- `VITE_API_URL` - Optional, read at build time in `src/config.ts`. Replaces `/api` as the base of every REST call
