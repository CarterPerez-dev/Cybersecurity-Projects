# System Architecture

This document describes the full architecture of the encrypted P2P chat application. It implements Signal's X3DH and Double Ratchet for end-to-end encryption, with WebAuthn passkeys for passwordless authentication. The server is a relay that stores ciphertext blobs and never sees plaintext message content.

Everything that follows is grounded in the actual source code. File references name the file and, where it helps, the function in it.

---

## High-Level Architecture

```
┌────────────────────────────────────────────────────────────────────┐
│ Client Browser (SolidJS 1.9 + TypeScript 7.1)                      │
│                                                                    │
│ ┌────────────────┐ ┌────────────────┐ ┌────────────────┐           │
│ │ WebCrypto      │ │ IndexedDB      │ │ nanostores     │           │
│ │                │ │                │ │                │           │
│ │ X25519         │ │ Private keys   │ │ Rooms          │           │
│ │ Ed25519        │ │ Ratchet        │ │ Messages       │           │
│ │ AES-256-GCM    │ │ sessions       │ │ Presence       │           │
│ │ HKDF, HMAC     │ │ Message text   │ │ Typing         │           │
│ │ SHA-256, 512   │ │                │ │                │           │
│ └────────────────┘ └────────────────┘ └────────────────┘           │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  │  HTTPS + WSS (plain HTTP on localhost)
                                  │
┌────────────────────────────────────────────────────────────────────┐
│ nginx (one origin for everything)                                  │
│                                                                    │
│ /api/*  -->  HTTP       -->  FastAPI :8000, with /api removed      │
│ /ws     -->  WebSocket  -->  FastAPI :8000                         │
│ /*      -->  static files (the SolidJS build)                      │
└────────────────────────────────────────────────────────────────────┘
                                  │
                                  │
                                  │
┌────────────────────────────────────────────────────────────────────┐
│ FastAPI backend (Python 3.15, async, one process)                  │
│                                                                    │
│ Routers:   auth, rooms, encryption, websocket                      │
│ Services:  auth, prekey, message, presence, websocket              │
│ Core:      passkey, sessions, sockets, surreal, redis              │
└────────────────────────────────────────────────────────────────────┘
           │                       │                       │
   asyncpg │             WebSocket │         redis.asyncio │
           │                       │                       │
┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐
│ PostgreSQL 18      │  │ SurrealDB 4        │  │ Redis 8            │
│                    │  │                    │  │                    │
│ Users              │  │ Ciphertext         │  │ Sign-in challenges │
│ Passkeys           │  │ Rooms              │  │ Sessions           │
│ (public half)      │  │ Presence           │  │                    │
│ Chat keys          │  │ Live query feeds   │  │ Keys expire        │
│ (public half)      │  │ new messages       │  │ on their own       │
└────────────────────┘  └────────────────────┘  └────────────────────┘
```

A few things worth noting about this diagram:

1. All three databases serve distinct purposes. PostgreSQL handles relational data that requires ACID transactions (users, credentials, public keys). SurrealDB handles chat data that benefits from live query push notifications (messages, rooms, presence). Redis handles short-lived data that needs automatic expiry (WebAuthn challenges, sessions).

2. The WebSocket connection between client and FastAPI is the primary channel for real-time messaging. HTTP is used for sign-in, public keys, the list of conversations, and message history.

3. The client does all encryption and decryption. The server receives ciphertext and stores it as-is. This is the central design constraint that everything else follows from.

4. There is a fourth place where data lives, and it holds the most valuable part. Private keys, ratchet sessions, and the readable history exist only in the browser's IndexedDB.

---

## Component Breakdown

### FastAPI Backend

**Purpose:** API server that handles authentication, public keys, message relay, and WebSocket connections.

**Key File:** `backend/app/factory.py`

The application uses the factory pattern. `create_app` builds the FastAPI instance:

```
create_app (factory.py)
  ├── FastAPI(
  │     title       = settings.APP_NAME,
  │     lifespan    = lifespan,
  │     openapi_url = "/openapi.json" in development, otherwise None,
  │   )
  ├── app.state.limiter (slowapi)
  ├── CORSMiddleware
  ├── GZipMiddleware, minimum_size = 1000
  ├── register_exception_handlers
  ├── Root endpoint "/"
  ├── Health endpoint "/health"
  └── Routers:
      ├── auth_router        /auth/*         with give_up_in_time
      ├── rooms_router       /rooms/*        with give_up_in_time
      ├── encryption_router  /encryption/*   with give_up_in_time
      └── websocket_router   /ws
```

`give_up_in_time` ends a request that a database does not answer. "When a Database Is Away" below has the details.

FastAPI writes a description of every route and serves it at `openapi_url`, and `/docs` and `/redoc` are pages that read it. Without that address, none of the three exists. The site itself never asks for the description, so production does not hand it out.

The lifespan manager connects to the stores on startup and disconnects on shutdown:

```
lifespan(app) (factory.py)
  Startup:
    1. redis_manager.connect()         Redis pool, checked with a ping
    2. surreal_db.connect()            WebSocket to SurrealDB, tables, indexes
    3. surreal_db.clear_presence()     Nobody is online before they connect
    4. message_service.deliver_forever() as a background task
  Shutdown:
    1. Cancel the background task
    2. redis_manager.disconnect()
    3. surreal_db.disconnect()
    4. engine.dispose()                Close the PostgreSQL pool
```

If Redis or SurrealDB cannot be reached, the application does not start. PostgreSQL is not opened here. SQLAlchemy connects when the first query runs, and by then the tables exist, because the container runs `alembic upgrade head` before it starts uvicorn.

`/health` asks each of the three databases for an answer right now and returns 503 if any of them is unreachable. It asks all of them at the same time, and one that has not answered after 2.5 seconds (`HEALTH_TIMEOUT_SECONDS`) counts as unreachable. So a database that hangs does not make the check hang, and the answer names it. In production, Docker uses it to decide whether the backend is ready.

**Interfaces:**

| Route Prefix | Purpose | Key Endpoints |
|---|---|---|
| `/auth` | WebAuthn registration + login + session | `POST register/begin`, `POST register/complete`, `POST authenticate/begin`, `POST authenticate/complete`, `GET me`, `POST logout`, `POST users/search` |
| `/encryption` | Your own public keys, and prekey bundles of others | `GET keys`, `POST keys`, `GET prekey-bundle/{user_id}` |
| `/rooms` | Conversations (members only) | `POST` open one, `GET` list, `GET {room_id}`, `GET {room_id}/messages`, `DELETE {room_id}` (owner only) |
| `/ws` | WebSocket endpoint (session-cookie authenticated) | Real-time messaging, typing, presence, receipts |

From the browser, the first three are reached under `/api`, for example `/api/rooms`. nginx removes the prefix.

Two of these deserve a comment. `GET keys` and `POST keys` take no user id. They act on the user the session belongs to, because whoever can publish keys for an account can read everything sent to it. And `prekey-bundle/{user_id}` needs a session and is rate limited, because each call uses up one of the target's one-time prekeys.

---

### WebSocket Layer

**Purpose:** Real-time bidirectional communication for messaging, typing indicators, presence updates, and read receipts.

**Key Files:** `core/websocket_manager.py`, `api/websocket.py`, `services/websocket_service.py`, `services/message_service.py`

The `ConnectionManager` class (`websocket_manager.py`) is the center of the real-time system. It holds one dictionary, from user ids to their open sockets:

```python
        self.connections: dict[UUID, list[Connection]] = {}
```

A `Connection` keeps the socket together with the user, the session token that opened it, whether its tab is visible, a queue of messages that are waiting to go out (`outbox`), and a `throttle` for the ones that come in. Each user can have up to 5 simultaneous connections (`WS_MAX_CONNECTIONS_PER_USER`). This supports several open tabs without letting one account exhaust server resources. A sixth connection is answered with a `max_connections` error and closed. The tab says so once and tries again every 30 seconds, or at once when its user writes a message.

It must not give up, because five connections are not always five tabs. When a network drops without a goodbye, the server only notices after up to 40 seconds, when a ping stays unanswered. Until then it counts connections that are long gone, and somebody with three tabs can reach the limit. Something similar would happen when somebody leaves the chat for another page. The browser may keep the old page for a while, in case they go back, and its connection stays open with it. So `chat.service.ts` closes the connection when the page is left (`pagehide`) and makes a new one if the browser brings the page back (`pageshow`).

**Connection lifecycle:**

```
websocket_endpoint(websocket) (api/websocket.py)
  1. Origin not in settings.allowed_origins?   Refuse (4403), never accept
  2. Accept
  3. The session cannot be looked up?          Close with 1013
     No valid session for the cookie?          Close with 4401
  4. connection_manager.connect
       Already 5 sockets?                      Error max_connections, close
  5. _serve starts two tasks for this socket:
       transmit                                Sends what is in the outbox
       keep_alive                              Heartbeat and session check
     and introduces the user:
       announce                                Tells contacts they are here
       send_contacts_to                        Tells them who else is here
     then _listen reads a message, hands it to
     websocket_service.route_message, waits if pace says so, and
     starts over, until the client is gone or transmit has given
     it up
  6. Always, at the end:
       connection_manager.disconnect           Forget the socket
       announce                                Tell contacts what is left:
                                               another tab, or nobody
```

The Origin check comes first for a reason. Browsers attach cookies to a WebSocket opened by any page, and CORS does not apply to WebSockets. Without the check, a malicious website could open a socket with the visitor's session and receive their messages. The session check comes after accepting, because a browser only learns the close code of a connection that was accepted. 4401 is what tells the client to show the login page instead of reconnecting forever. If PostgreSQL or Redis is away, nobody can say whether the session is valid, so the client gets 1013 and tries again later.

**Heartbeat:** The `keep_alive` method (`websocket_manager.py`) runs once per connection and wakes up every `WS_HEARTBEAT_INTERVAL` seconds (30 by default). It looks the session up again. If the session has expired, was signed out, or belongs to a deactivated account, the socket is closed with 4401. Otherwise a `heartbeat` message goes out, which also keeps proxies from dropping an idle connection. After that, the presence service makes up for what it could not do before (`catch_up`, see "When a Database Is Away").

**Delivery:** One background task per process, `deliver_forever` in `message_service.py`, delivers every message to its recipient. It reads from `new_messages` in `surreal_manager.py`, which runs a single SurrealDB live query for all messages:

```python
NEW_MESSAGES = "LIVE SELECT * FROM messages WHERE $event = 'CREATE'"
```

The condition matters, because marking a message as read updates its record, and without it every read receipt would deliver the message a second time. For each new record, `_deliver` queues an `encrypted_message` for every socket the recipient has open. If they have none, nothing is sent, and they load the message from the history later.

If the connection to SurrealDB drops, the task waits two seconds, reconnects, and asks for what was stored in the meantime. It starts five seconds before the date of the last message it delivered (`SURREAL_REPLAY_OVERLAP`). The overlap is needed because a message gets its date before it is stored. Of two messages sent at almost the same moment, the one with the later date can show up first, and without the overlap the other one would be skipped. The task remembers the ids of the last 1,000 messages it delivered, so the overlap does not deliver anything twice.

**One queue per socket:** Writing to a socket can block. When a client stops reading, because its laptop went to sleep or because it wants to cause trouble, the buffers on the way fill up, and the next write waits until there is room again. That may be never. The delivery task serves everybody, so it must not be the one that waits. That is why `Connection.send` only puts the message into the `outbox`, which never takes time, and the `transmit` task of that connection does the writing. Each socket can hold up nobody but itself.

Every message in the outbox has a deadline, 30 seconds after it was queued (`WS_SEND_TIMEOUT_SECONDS`). If it is waiting for room in the buffer when the time is up, the connection is given up: its endpoint ends, and its place among the user's five is free again. The clock starts when the message is queued and not when its turn comes, and that makes a difference. A client that reads slowly, but never slowly enough to block a single write for 30 seconds, could otherwise fall behind without end. This way the outbox holds about 30 seconds of messages at most.

In a measurement with one stalled client, the slowest delivery to another user took 1 ms.

**Who ends a stalled connection:** Three parties could, and they are not equally quick.

- **nginx in production** cuts off a client that has accepted nothing for 10 seconds (`send_timeout` in `conf/nginx/prod.nginx`). In a measurement with a client that never reads, that released the backend after 10.3 seconds.
- **The backend** gives up after 30 seconds. In development this comes first, because `dev.nginx` leaves nginx at its default of 60 seconds.
- **uvicorn** does not do it, although one might expect it to. It pings every client and closes the connection when no answer comes. But closing waits for the buffer to drain first, and it is the same buffer that does not move. For the same reason the TCP connection outlives the backend's decision, until nginx or the client closes it.

**One pace per socket:** The other direction needs a limit as well. Almost every message a client sends makes the server query a database, so a client that never stops talking could keep it busy. `Throttle` in `core/throttle.py` lets each connection send 100 messages at once (`WS_BURST`) and 20 per second after that (`WS_MESSAGES_PER_SECOND`). Nothing is refused. The server reads the next message a little later, and what the client sends in the meantime waits on the client's side. That matters for read receipts, which come in bursts when somebody opens a chat with many unread messages, and none of which may get lost. The limit of 60 encrypted messages per minute is separate, and that one does refuse.

**Message routing:** The WebSocket endpoint is thin. It sits in a loop reading JSON messages, and `route_message` in `websocket_service.py` acts on them based on the `type` field. Each type has a Pydantic schema that is checked before the handler runs:

```
route_message(connection, message) (services/websocket_service.py)
  ├── "encrypted_message"  SendMessageWS   _send_message
  ├── "typing"             SetTypingWS     _set_typing
  ├── "presence"           SetPresenceWS   _set_presence
  ├── "receipt"            MarkReadWS      _mark_read
  ├── "heartbeat"          ignored
  └── anything else        error unknown_type
```

A refused message is always answered, and the answer names the client's `temp_id`. A sender who is never told would believe the message was delivered.

The first thing `_send_message` does is look for that `temp_id` among the messages of the sender. If it is there, this is a repeat, and the server only confirms the stored message once more (`confirm_again` in `message_service.py`). Checking it again would be wrong. It was accepted before, and by now the sender may be over the limit, or the recipient may have new keys.

**Dead connection cleanup:** Nobody who sends has to deal with a socket that is already gone. `transmit` ends when the socket is closed, gone, or stalled. `_listen` ends when the client hangs up, or when `transmit` has ended. Either way the endpoint reaches its `finally` block, which does the cleanup. There is one place where a connection ends, and it always runs.

**Presence:** Each tab reports whether it is visible, and the server keeps that per connection. `presence_of` in `websocket_manager.py` turns it into one answer per user: online if any of their tabs is in front of them, away if all of them are hidden, offline if there are none. `announce` in `presence_service.py` stores that answer and sends it to their contacts. Somebody who closes a browser closes all tabs in it at once, and each of them is announced. So the announcements about one user take turns. If they overtook each other in SurrealDB, the last word might be that a tab is still open.

**What lives in memory:** Open sockets do, and with them everything that is passed along without being stored: typing, presence changes, and read receipts travel straight from one socket to another inside the process. That is why production runs exactly one backend process. A second one would deliver messages just fine, because it would run its own live query, but a typing event that arrives in one process could never reach a socket in the other.

---

### Encryption Engine

**Purpose:** Implements the Signal Protocol for end-to-end encryption, entirely in the browser.

**Key Files:** `frontend/src/crypto/x3dh.ts`, `frontend/src/crypto/double-ratchet.ts`, `frontend/src/crypto/identity.ts`, `frontend/src/crypto/primitives.ts`, `frontend/src/crypto/crypto-service.ts`

The encryption system has three layers:

1. **X3DH (Extended Triple Diffie-Hellman):** Establishes a shared secret between two users who have never communicated before, even if one of them is offline.

2. **Double Ratchet:** Uses the X3DH shared secret to derive per-message encryption keys with forward secrecy. Every message gets a unique key, and compromising one key does not reveal past or future messages.

3. **Crypto service:** Decides which session to use with which contact, keeps the keys on the server up to date, saves every change, and makes sure two tabs never do any of this at the same time.

**X3DH** (`x3dh.ts`) handles:
- Key generation for identity keys (`generateIdentityKeyPair`: X25519 for DH, Ed25519 for signing)
- Signed prekey generation with Ed25519 signatures (`generateSignedPreKey`)
- One-time prekey generation (`generateOneTimePreKeys`)
- Signed prekey verification (`verifySignedPreKey`)
- Sender-side X3DH exchange (`initiateX3DH`)
- Receiver-side X3DH exchange (`receiveX3DH`)

The exchange on the sender side works like this:

```
Alice wants to message Bob (who might be offline):

1. Alice fetches Bob's prekey bundle from server:
   - Bob's identity key (IK_B) and his Ed25519 signing key
   - Bob's signed prekey (SPK_B) + signature
   - Bob's one-time prekey (OPK_B), if available

2. Alice verifies the SPK_B signature with Bob's Ed25519 key

3. Alice generates ephemeral keypair (EK_A)

4. Three or four DH operations:
   DH1 = X25519(IK_A_private, SPK_B)     # Alice identity x Bob signed prekey
   DH2 = X25519(EK_A_private, IK_B)      # Alice ephemeral x Bob identity
   DH3 = X25519(EK_A_private, SPK_B)     # Alice ephemeral x Bob signed prekey
   DH4 = X25519(EK_A_private, OPK_B)     # Alice ephemeral x Bob one-time prekey
                                         # (only if OPK available)

5. Concatenate: key_material = DH1 || DH2 || DH3 [|| DH4]

6. Derive shared key via HKDF-SHA256:
   shared_key = HKDF(
     salt   = 0x00 * 32,
     ikm    = 0xFF * 32 || key_material,
     info   = "X3DH",
     length = 32
   )

7. Return: shared_key, associated_data, handshake
   handshake       = Alice's X25519 and Ed25519 public keys,
                     EK_A public key, SPK_B, and OPK_B if there was one
   associated_data = Alice's X25519 and Ed25519 public keys
                     || Bob's X25519 and Ed25519 public keys
                     || both usernames and the handshake, as text
```

The `0xFF * 32` prefix before the key material is the F value of the X3DH specification. No properly encoded key looks like that, so this input can never be confused with one that belongs to Signal's signature scheme.

The associated data is not used here. It is handed to the ratchet, which authenticates it with every message. It contains both keys of both people, because in this project a person's identity is two keys. `identity.ts` is the one place that knows this: `identityBytes` puts the two keys together for the associated data and for the safety number, and `isSameIdentity` compares two identities by both.

The handshake follows exactly as it was written. Several public keys can lead to the same shared secret, and each of them can be spelled in more than one way. With the text in the associated data, a handshake that was changed in any of these ways opens nothing.

The usernames are there because it is the server that says which keys go with which name. Each side adds the name it sees for the other one and the name of its own account. If the server hands out Bob's keys as Mallory's, what Alice writes to Mallory opens neither in Bob's browser nor in Mallory's.

**Double Ratchet** (`double-ratchet.ts`) handles:
- Sender initialization from the X3DH shared secret (`initializeRatchetSender`)
- Receiver initialization (`initializeRatchetReceiver`)
- Message encryption with chain key advancement (`encryptMessage`)
- Message decryption with out-of-order support (`decryptMessage`)
- DH ratchet steps (`performDHRatchet`)
- Keys for skipped messages (`skipMessageKeys`, `takeMessageKey`)
- Turning the state into something IndexedDB can store, and back (`serializeRatchetState`, `deserializeRatchetState`)

The ratchet uses two key derivation functions:

```
Root chain:
  deriveRootAndChain(keyPair, peerPublicKey, rootKey) -> [new root, new chain]
  HKDF-SHA256, root key as salt, DH output as input, info "DoubleRatchet"

Sending and receiving chains:
  deriveMessageKey(chainKey) -> { messageKey, nextChainKey }
  HMAC-SHA256, 0x01 for the message key, 0x02 for the next chain key
```

Each message is encrypted with AES-256-GCM using a 12-byte random nonce. The message key is derived from the sending chain and used exactly once. The tag covers the ciphertext, the message header, and the associated data from X3DH.

On the receiving side, `decryptMessage` works on a copy of the state. Which key to use is decided by the header, and the header is only proven genuine when the tag verifies. Until then nothing real has changed, so a forged or damaged message cannot disturb the conversation.

**Limits** (`frontend/src/types/encryption.ts`):
- `MAX_SKIP_MESSAGE_KEYS = 1000`: Maximum gap a single message may skip in a chain. Anything further ahead is refused with a `TooFarAheadError` until earlier messages have been opened
- `MAX_CACHED_MESSAGE_KEYS = 2000`: Maximum stored skipped keys, after which the oldest are dropped
- `MAX_SESSIONS_PER_PEER = 5`: Sessions remembered per contact
- `AES_GCM_NONCE_SIZE = 12`: 96-bit nonces for AES-GCM
- `HKDF_OUTPUT_SIZE = 32`: 256-bit derived keys

**Primitives** (`primitives.ts`) wrap the WebCrypto API:
- `generateX25519KeyPair`, `x25519DeriveSharedSecret`
- `generateEd25519KeyPair`, `ed25519Sign`, `ed25519Verify`
- `hkdfDerive`
- `aesGcmEncrypt`, `aesGcmDecrypt`
- `hmacSha256`, `sha512`
- Importing and exporting keys, always as SPKI (public) or PKCS#8 (private)

**The crypto service** (`crypto-service.ts`) is what the rest of the app talks to. `sealFor` and `open` are the two everyday operations. `open` reads what a contact has sent. `sealFor` returns a function that encrypts for the keys the contact has right now, and for no others. A contact's record holds a list of sessions, and each session has its own ratchet, the identity it belongs to, and, until the other side has answered, the handshake data that goes out with every message. Why a list and not a single session? Because two people can write to each other for the first time at the same moment and create two sessions, and because a contact can get new keys while messages from the old ones are still on their way. The session a contact used last is the one used to answer. A late message from an identity they have since replaced is the exception. It can be read, but it does not change where the answer goes. Every message that was sent with other keys than the contact was using when it was opened carries a mark.

**The server is opaque by design.** `MessageService` (`backend/app/services/message_service.py`) receives `ciphertext`, `nonce`, and `header` as strings and stores them. The server has no decryption helper and no ratchet state. It cannot read messages because it never has the keys.

---

### Authentication System

**Purpose:** Passwordless authentication using WebAuthn/FIDO2 passkeys.

**Key Files:** `core/passkey/passkey_manager.py`, `api/auth.py`, `services/auth_service.py`, `core/redis_manager.py`, `core/dependencies.py`

The `PasskeyManager` (`passkey_manager.py`) wraps the `webauthn` library (py_webauthn). It is configured with the Relying Party (RP) settings from `config.py`:

```python
        self.rp_id = settings.RP_ID
        self.rp_name = settings.RP_NAME
        self.rp_origin = settings.RP_ORIGIN
```

`RP_ID` is the domain the passkeys belong to (`localhost` or `chat.example.com`), and `RP_ORIGIN` is the exact address of the site (`https://chat.example.com`).

**Registration flow:**

```
 Browser                             Server                             Redis
    │                                   │                                 │
    │ POST /auth/register/begin         │                                 │
    │ { username, display_name }        │                                 │
    │──────────────────────────────────>│                                 │
    │                                   │                                 │
    │     generate_registration_options │                                 │
    │        32-byte challenge, 64-byte │                                 │
    │                       user handle │                                 │
    │                                   │                                 │
    │                                   │ SETEX webauthn:reg_ctx:         │
    │                                   │ {challenge}, 600 s              │
    │                                   │────────────────────────────────>│
    │                                   │                                 │
    │ creation options                  │                                 │
    │<──────────────────────────────────│                                 │
    │                                   │                                 │
    │ navigator.credentials.create()    │                                 │
    │ User gives a fingerprint,         │                                 │
    │ face, or PIN                      │                                 │
    │                                   │                                 │
    │ POST /auth/register/complete      │                                 │
    │ { username, credential }          │                                 │
    │──────────────────────────────────>│                                 │
    │                                   │                                 │
    │                                   │ GETDEL webauthn:reg_ctx:        │
    │                                   │ {challenge}                     │
    │                                   │────────────────────────────────>│
    │                                   │ what it was issued for          │
    │                                   │<────────────────────────────────│
    │                                   │                                 │
    │               verify_registration │                                 │
    │          Save User and Credential │                                 │
    │                in one transaction │                                 │
    │                                   │                                 │
    │                                   │ SETEX session:{token},          │
    │                                   │ 24 hours                        │
    │                                   │────────────────────────────────>│
    │                                   │                                 │
    │ 201, the user, and the            │                                 │
    │ chat_session cookie               │                                 │
    │<──────────────────────────────────│                                 │
    │                                   │                                 │
```

The pending registration is stored under its challenge and not under the username. Somebody else who starts registering the same name cannot disturb yours. Whoever completes first gets the name, and the unique constraint in PostgreSQL decides ties. The user and their passkey are saved in one transaction, because an account without a passkey could never be signed in to.

No chat keys are involved so far. They are created in the browser once the chat page opens (see below).

**Authentication flow:**

The authentication flow is similar but uses `generate_authentication_options` and `verify_authentication`. The username is optional: without one, the authenticator offers the passkeys it has for this site. With one, the options name the account's passkey and the transports the browser reported at registration, such as `usb`, `internal` (built into the device), or `hybrid` (a phone), so that the browser asks for the right thing (`to_descriptor` in `Credential.py`). A critical detail is the signature counter. The library compares the new counter with the stored one and refuses a sign-in when it did not increase, unless both are 0. This is the WebAuthn clone detection mechanism.

**Challenge storage:** Challenges are 32 random bytes (`WEBAUTHN_CHALLENGE_BYTES`) and live in Redis for 600 seconds (`WEBAUTHN_CHALLENGE_TTL_SECONDS`). `take_registration_context` reads and deletes in one Redis command (GETDEL), and `take_authentication_challenge` deletes and checks whether there was something to delete. Both are atomic, so each challenge is used at most once.

**Sessions:** After either flow, `issue_session` (`dependencies.py`) creates a random token, stores `session:{token}` in Redis for 24 hours, and sets it as the `chat_session` cookie. The cookie is HttpOnly, SameSite=Lax, and Secure in production. `current_user` turns the cookie back into a user for every private endpoint, or answers 401. Signing out deletes the token and closes every socket that session had opened (`end_session` in `websocket_manager.py`).

**Auth endpoints** (`auth.py`):

| Endpoint | Method | Status | Description |
|---|---|---|---|
| `/auth/register/begin` | POST | 200 | Generate WebAuthn registration options |
| `/auth/register/complete` | POST | 201 | Verify credential, create user, start session |
| `/auth/authenticate/begin` | POST | 200 | Generate WebAuthn authentication options |
| `/auth/authenticate/complete` | POST | 200 | Verify credential, update counter, start session |
| `/auth/me` | GET | 200 | The signed-in user |
| `/auth/logout` | POST | 204 | End the session and close its sockets |
| `/auth/users/search` | POST | 200 | Search users by username/display name |

---

### Database Layer

**Purpose:** Persistent storage split across three purpose-built databases.

**PostgreSQL via SQLModel/SQLAlchemy async:** Handles all relational data with ACID guarantees.

The engine is made by `open_pool` in `models/Base.py`:

```python
    return create_async_engine(
        url,
        echo = settings.DEBUG,
        pool_size = settings.DB_POOL_SIZE,
        max_overflow = settings.DB_MAX_OVERFLOW,
        pool_pre_ping = True,
        pool_timeout = DATABASE_STEP_TIMEOUT_SECONDS,
        connect_args = {
            "timeout": DATABASE_STEP_TIMEOUT_SECONDS,
            "command_timeout": DATABASE_STEP_TIMEOUT_SECONDS,
        },
    )
```

`echo` logs every SQL statement in development. `pool_pre_ping` tests a pooled connection before using it, so a restarted database does not cause failed requests. The three timeouts end the wait for a free connection, for a new one, and for a query, each after 5 seconds. By default, the first two would take 30 and 60 seconds, and the third would never end. The session factory in the same file creates `AsyncSession` instances with `expire_on_commit = False` so that objects remain usable after commit without requiring a refresh.

The schema is managed by Alembic (`backend/alembic/versions/`). A test compares the migrations with the models and fails if they disagree.

**SurrealDB via AsyncSurreal:** Handles real-time messaging data. `SurrealDBManager` (`surreal_manager.py`) owns the connection and every query the application runs: messages, rooms, participants, presence, unread counts, and the live query. The live query feature is the primary reason SurrealDB was chosen: it pushes new records to subscribers in real-time, eliminating the need for polling. Three details of the SDK shape this file. It returns a failed statement as if it were data, so `_run` checks the status of every statement and raises. It keeps a dead socket around, so `is_connected` looks at the task that reads from it, and `connect` replaces a connection that was lost. And it waits for an answer without end, so `_query` gives up after 5 seconds.

**Redis via redis.asyncio:** Handles short-lived data. The `RedisManager` (`redis_manager.py`) uses a connection pool of 50 connections (`REDIS_MAX_CONNECTIONS`), gives up a command after 5 seconds, and stores everything with an expiry time.

---

## Data Flow

### Primary Flow: Sending an Encrypted Message

This is the most important flow in the system. Here is what happens step by step when Alice sends a message to Bob, assuming they already have an established session:

```
      Alice's Browser                       Server                        Bob's Browser
             │                                 │                                │
┌────────────┴───────────┐                     │                                │
│ 1. ChatInput.tsx       │                     │                                │
│    Alice presses Enter │                     │                                │
└────────────┬───────────┘                     │                                │
             │                                 │                                │
┌────────────┴───────────┐                     │                                │
│ 2. message.service.ts  │                     │                                │
│    sendMessage         │                     │                                │
│    Saves the text as   │                     │                                │
│    'sending' and shows │                     │                                │
│    it right away       │                     │                                │
└────────────┬───────────┘                     │                                │
             │                                 │                                │
┌────────────┴─────────────┐                   │                                │
│ 3. crypto-service.ts     │                   │                                │
│    sealFor, under a lock │                   │                                │
│    a. Still the keys Bob │                   │                                │
│       had in step 1?     │                   │                                │
│    b. HMAC the chain key │                   │                                │
│       into a message key │                   │                                │
│    c. AES-256-GCM with   │                   │                                │
│       a random nonce     │                   │                                │
│    d. Save the advanced  │                   │                                │
│       ratchet            │                   │                                │
└────────────┬─────────────┘                   │                                │
             │                                 │                                │
             │ 4. WebSocket frame              │                                │
             │ encrypted_message with          │                                │
             │ recipient_id, room_id, temp_id, │                                │
             │ ciphertext, nonce, header,      │                                │
             │ sender_identity,                │                                │
             │ recipient_identity              │                                │
             │────────────────────────────────>│                                │
             │                                 │                                │
             │                ┌────────────────┴───────────────┐                │
             │                │ 5. websocket_service.py        │                │
             │                │    _send_message               │                │
             │                │    A repeat? Only confirm it.  │                │
             │                │    Rate limit. Both people in  │                │
             │                │    the room? Both identities   │                │
             │                │    still the published ones?   │                │
             │                └────────────────┬───────────────┘                │
             │                                 │                                │
             │                ┌────────────────┴───────────────┐                │
             │                │ 6. message_service.py          │                │
             │                │    send                        │                │
             │                │    create_message writes the   │                │
             │                │    ciphertext to SurrealDB     │                │
             │                │    exactly as it arrived       │                │
             │                └────────────────┬───────────────┘                │
             │                                 │                                │
             │ 7. message_sent with temp_id    │                                │
             │ and message_id                  │                                │
             │<────────────────────────────────│                                │
             │                                 │                                │
             │                ┌────────────────┴───────────────┐                │
             │                │ 8. SurrealDB live query        │                │
             │                │    One feed per process sees   │                │
             │                │    every new message           │                │
             │                └────────────────┬───────────────┘                │
             │                                 │                                │
             │                ┌────────────────┴───────────────┐                │
             │                │ 9. message_service.py          │                │
             │                │    deliver_forever, _deliver   │                │
             │                │    Queues it for every socket  │                │
             │                │    Bob has open                │                │
             │                └────────────────┬───────────────┘                │
             │                                 │                                │
             │                                 │ 10. encrypted_message          │
             │                                 │───────────────────────────────>│
             │                                 │                                │
             │                                 │                  ┌─────────────┴─────────────┐
             │                                 │                  │ 11. crypto-service.ts     │
             │                                 │                  │     open, under a lock    │
             │                                 │                  │     a. Copy the ratchet   │
             │                                 │                  │     b. Find the key       │
             │                                 │                  │     c. AES-256-GCM checks │
             │                                 │                  │        the tag            │
             │                                 │                  │     d. Save text and      │
             │                                 │                  │        ratchet together   │
             │                                 │                  └─────────────┬─────────────┘
             │                                 │                                │
             │                                 │                  ┌─────────────┴─────────────┐
             │                                 │                  │ 12. MessageList.tsx       │
             │                                 │                  │     shows the text        │
             │                                 │                  └─────────────┬─────────────┘
             │                                 │                                │
             │                                 │ 13. receipt, once Bob          │
             │                                 │ looks at the room              │
             │                                 │<───────────────────────────────│
             │ 14. receipt                     │                                │
             │<────────────────────────────────│                                │
             │                                 │                                │
```

The server never sees the plaintext. It acts purely as a relay that stores and forwards ciphertext blobs. The confirmation (7) and the delivery (8 to 10) are independent of each other: the first says the message is stored, and the second happens whenever Bob has a socket open.

The confirmation includes the `temp_id`, so the client can match it to the message it is already showing and swap the temporary id for the real one. The same id makes sending repeatable, and that is why no message is lost together with a connection. `websocket-manager.ts` keeps each one until the server has confirmed or refused it, and sends it again, exactly as it was, whenever a new connection is made. If only the confirmation got lost, the server recognizes the repeat. If two attempts arrive at the same moment, a unique index lets SurrealDB store one of them, and `create_message` answers both with it. When a message will not be sent any more, because Alice leaves the chat or her account has too many connections, it is marked as not sent, and TRY AGAIN appears next to it.

Both ids reach the client from the server, so it does not take them at face value. `confirm` in `message.service.ts` only accepts them for a message of Alice's own that is still waiting in this room, and only if the new id does not belong to a stored message already. Checking and writing happen in one transaction, so two answers at the same moment cannot both succeed. A message is confirmed once, keeps its id and its date from then on, and never replaces another one. In the same way, `open` returns a stored message only for the room and the sender it was stored with.

If Alice has the chat open in several tabs, each of them gets the confirmation, and later the receipt. They share one database, so the first tab to handle an answer writes it down for all. The others find the message under its new id already and only bring their own screen up to date. While a tab is sending a message, it holds a lock for it, which the browser frees when the tab closes or crashes. That is how the other tabs know whether a message that says `sending` is still on its way or was left behind. "Several Answers About One Message" in `03-IMPLEMENTATION.md` has the code.

The server does not tell every tab everything. Bob hears of a chat that Alice starts, but her other tabs do not. A receipt goes to the person who wrote the message, not to the other tabs of the one who read it. And a message that a sixth tab could not send never got to the server at all. That is why the tabs of an account also talk to each other, over a `BroadcastChannel` in `tabs.ts`. The news only says which chat it is about, and until when somebody has read it. The messages are in the database that all tabs share, and a tab that does not know the chat yet asks the server for it.

If Bob is offline, nothing happens at step 10. The message waits in SurrealDB. When he connects, the list of conversations comes with unread counts, and opening one loads its newest page through `GET /rooms/{room_id}/messages`. Until the answer is there, he sees the newest page that his browser has stored, or everything it has stored if the server cannot be reached. Older pages are requested with `before`, the time of the oldest message he has loaded, which keeps pages stable while new messages arrive. If he missed more than a page, the messages his browser saved from before stay hidden until he scrolls back to them, so the chat does not show a gap as if it were complete. There is one exception. What he was already reading without the server stays on the screen when the first answer continues it. If something was missing further up, for example because he wrote it in another browser, it appears when he scrolls back. What he wrote himself and could not send is always shown, right behind the newest message that was there when he wrote it. His browser notes the date of that one (`written_after`), which comes from the server, because the clock of his computer may be wrong. What he wrote just before may not have arrived by then, and has no such date yet. So his browser notes its id (`written_behind`), and as soon as it arrives, its date counts as well. That way, messages that he wrote in a row stay in that order, even if only the first of them arrives. His message may be far back, so a line above the message field says how many were not sent, and its button sends all of them again, the oldest first. Each waits until the one before has arrived, and the first that does not arrive ends it. In the message itself, he can send it again or discard it.

His browser does not wait for him to open a conversation. With every connection, `loadEverything` in `chat.service.ts` asks for what is unread in each of them (`?unread=true`), first in the one that is open. `openUnreadMessages` in `message.service.ts` opens it from the oldest message to the newest and saves the text, without showing it or telling Alice that he read it. Two things depend on this. Old prekeys can be deleted afterwards, because no message is left that needs one. And a lost receipt gets repeated. If a message comes back as unread although Bob has read it here, the receipt never arrived, and he sends it again.

The number next to a chat has two sources, and they must not count the same message twice. The list says how many messages were unread, and up to which date (`updated_at`). What comes later is counted in the browser (`room-list.store.ts`), among the messages that it has. So it does not matter whether a message or the list that counts it arrives first. `openUnreadMessages` corrects the number at the end, because the receipts of a chat may be on their way while the server counts, or another tab may have repeated them already.

Opening a chat marks what is on the screen as read, and that is one page of 50 messages. So if Bob has missed 120, the number goes from 120 to 70, in every tab, and gets lower as he scrolls back. The server counts the same, and nothing jumps when his connection comes back. A tab only does this when the newest page is really there. If the list arrives and the messages do not, the badge stays. The number also stays the one from the list until everything is loaded that the list has counted in this chat, because only then the browser can count what is left.

Messages can stay unread for a long time, because Bob only acknowledges what he has seen, and he may never scroll back through everything he missed. Loading all of them again with every connection would be a waste. The list of conversations says how many messages are unread in each. `loadUnread` compares that number with the messages that are stored here and not read yet. If the two are equal, nothing is missing, and it asks for nothing. Otherwise it loads page by page, from the newest message back, until the numbers agree on what is left. A number cannot say which messages it stands for, so `loadUnread` also says that there are older ones it has not looked at (`has_more`). If a message turns out to need one of them, `catchUp` goes back and finds it, and does not give the message up.

If he missed more than 1,000 messages in a row and opens the conversation before his browser has got that far, his ratchet refuses to jump ahead (`MAX_SKIP_MESSAGE_KEYS`), and the newest page cannot be decrypted yet. `catchUp` in `message.service.ts` then goes back page by page. After each page it tries everything that is still waiting again, from the oldest message to the newest, until nothing is waiting anymore. What it opens on the way is stored, and only then does the newest page appear. The rest appears as he scrolls back. While this is going on, the chat says LOADING WHAT YOU MISSED.

If a message is still too far ahead when there are no earlier pages left, nobody could have reached its number, and it is stored as unreadable. That also shows later searches how far this one got. Everything before such a message has been tried, so they can stop at its page.

A message that arrives live in the meantime is too far ahead as well. `receiveMessage` then has the open room loaded again. `loadLatestMessages` runs only once per room at a time, and everything that asks for it during a run shares a single run afterwards. Bob may also scroll back while his browser is still catching up. If the loaded history begins somewhere else by the time his older page arrives, `loadOlderMessages` asks again from there.

All of this can take more requests than nginx allows in production. It answers 429 when they come too fast, and `withPatience` in `frontend/src/lib/api-client.ts` takes that for what it is, a request to slow down. It waits a second and asks again, and gives up after 10 tries. That goes for every request that only reads (`GET`). A request that changes something is not repeated and fails at once.

---

### Secondary Flow: New User Registration + Key Setup

```
Step 1: POST /auth/register/begin
        begin_registration (backend/app/services/auth_service.py)
        -> 409 if the username is taken
        -> PasskeyManager generates challenge and options
        -> Name and user handle stored in Redis under the challenge, 600s
        -> Registration options returned to client

Step 2: Browser WebAuthn API (navigator.credentials.create)
        -> User interacts with authenticator (Touch ID, YubiKey, etc.)
        -> Browser creates credential bound to the site

Step 3: POST /auth/register/complete
        complete_registration (backend/app/services/auth_service.py)
        -> Pending registration taken out of Redis (atomic, works once)
        -> PasskeyManager verifies credential against challenge
        -> User and Credential saved in one PostgreSQL transaction
        -> issue_session sets the session cookie

Step 4: The chat page opens
        startChat (frontend/src/services/chat.service.ts)
        -> Connects the WebSocket
        -> Calls cryptoService.initialize with the user id and the
           username of the account that is signed in

Step 5: Keys are created in the browser
        loadAccount (frontend/src/crypto/crypto-service.ts)
        -> Opens the IndexedDB database of this account
        -> X25519 and Ed25519 identity keypairs
        -> Signed prekey with signature
        -> 100 one-time prekeys
        -> Private halves stay in IndexedDB

Step 6: GET /encryption/keys, then POST /encryption/keys
        publishKeys (frontend/src/crypto/crypto-service.ts)
        upload_client_keys (backend/app/api/encryption.py)
        -> Client asks what the server has, and uploads what is missing
        -> Only PUBLIC keys are sent, for the user the session belongs to
        -> store_client_keys (backend/app/services/prekey_service.py)
           refuses a prekey that the signing key in the same upload
           did not sign
```

Steps 4 to 6 run every time the app loads, and not only after registration. On later visits the keys already exist, so step 5 only replaces a signed prekey that has expired, and step 6 only uploads what the server does not have: a new signed prekey, or more one-time prekeys when fewer than 50 are left. An upload that got lost is repaired the same way, because the client compares and does not assume. The answer names both identity keys, the signed prekey, and its signature, and all four have to match.

If the identity in this browser is not the one the server has, the client publishes its own. The server then stops handing out the one-time prekeys of the old identity. This is how a second browser takes over an account. From that moment on, messages from the first one are refused (see "The Same Person in Two Browsers" below).

A tab can stay open for weeks, so step 6 also runs once an hour (`maintainKeys` in `crypto-service.ts`, `KEY_UPKEEP_INTERVAL` in `frontend/src/config.ts`), with one difference. If the server has a different identity by now, a newer sign-in has replaced this browser, and it leaves the published keys alone. Otherwise two open browsers would take the account away from each other every hour.

---

### Secondary Flow: Establishing a New Session (X3DH)

When Alice sends Bob the first message:

```
Step 1: Alice's client requests Bob's prekey bundle
        meetPeer (frontend/src/crypto/crypto-service.ts)
        GET /encryption/prekey-bundle/{bob_id}

Step 2: get_prekey_bundle (backend/app/services/prekey_service.py)
        -> Fetch Bob's identity keys
        -> Fetch Bob's active signed prekey and its signature
        -> Take one unused one-time prekey (OPK), if there is one
        -> Mark it as used, so nobody else gets it
        -> Return PreKeyBundle, dated by the server (issued_at)

Step 3: Alice performs X3DH locally (initiateX3DH)
        a. Verify SPK signature with Bob's Ed25519 key
        b. Generate ephemeral keypair (EK)
        c. Compute DH1..DH4
        d. Derive shared_key via HKDF, build associated_data
           with both usernames in it

Step 4: Initialize Double Ratchet (initializeRatchetSender)
        with the shared key, Bob's SPK as his first ratchet key,
        and the associated data

Step 5: Every message carries the handshake until Bob answers
        Alice's two public identity keys, her ephemeral key, and
        which of Bob's prekeys she used. If the first message is lost
        or late, any later one can start the session just as well

Step 6: Bob opens the first message that reaches him
        answerHandshake (frontend/src/crypto/crypto-service.ts)
        -> Load the private halves of the prekeys the handshake names
        -> receiveX3DH computes the same shared key
        -> initializeRatchetReceiver
        -> The message authenticates, and only then is the session saved,
           together with the text. The same transaction deletes the
           one-time prekey and records the handshake as answered

Step 7: Bob answers
        His message authenticates against Alice's session, which
        proves he has it, and she stops sending the handshake
```

The OPK single-use guarantee is enforced at the database level. `_spend_one_time_prekey` selects one unused row with `FOR UPDATE SKIP LOCKED`, marks it used, and commits. If someone else asks at the same moment, they skip the locked row and get a different one, or none. A key that was handed out stays used even if its owner uploads it again.

When there is none left, Alice's first message comes without one. The record from step 6 is then what keeps the server from delivering it a second time. It is an object store of its own (`answered_handshakes`), and adding the same ephemeral key again fails, which undoes the whole transaction. A copy in which the key is written differently does not even get that far, because the handshake is part of the associated data and the tag no longer matches.

A session that Bob never answers is not used forever. Step 5 goes on naming the same signed prekey, and 30 days after the server got a newer one, Bob's browser deletes the private half (see `signed_prekeys` below). So if there is no answer 30 days after step 2, `reachablePeer` in `crypto-service.ts` starts from step 1 again before Alice's next message. Should the new bundle name another identity, it changes nothing by itself. That case needs a warning first, and the next section is about it.

---

### Secondary Flow: A Contact Has New Keys

Bob signed out and in again, or opened his account in another browser. Alice does not know yet and writes to him:

```
Step 1: Alice's client encrypts for the identity it knows
        and names it in the message (recipient_identity)

Step 2: _send_message (backend/app/services/websocket_service.py)
        -> Bob's published identity key is a different one
        -> Error stale_identity with her temp_id, nothing is stored

Step 3: rejectMessage (frontend/src/services/message.service.ts)
        -> The message is marked as not sent and stays with Alice
        -> renewSession fetches Bob's new bundle and runs X3DH again,
           once, however many messages were refused
        -> The old sessions are kept, to read what they already sent

Step 4: The app warns Alice that Bob's safety number changed,
        in every tab she has open

Step 5: Alice presses TRY AGAIN
        -> retryMessage encrypts the text for the new identity
           and sends it
```

Without step 2, Alice's message would be stored, delivered, and unreadable, and neither of them would know why. Step 5 waits for Alice because the new keys were named by the server. If the client sent the text again by itself, a malicious server could name keys of its own and receive it before Alice has seen the warning.

Other messages of hers may be waiting for their turn while this happens, for example because she has just pressed the button that sends everything again. They must not go to the new keys either, because she pressed it before she could know about them. So `sealFor` in `crypto-service.ts` notes Bob's identity at the moment of the press, and compares it under the lock under which it encrypts. If there is another one by then, the message is marked as not sent and never leaves the browser. It makes no difference whether the new keys came with a refusal or with a message from Bob. Only a first message to somebody whose keys Alice does not have yet takes those that the server names.

The warning stays until Alice dismisses it. If Bob's keys change once more before that, it goes and comes in again (`announceIdentityChange` in `chat.service.ts`). She may have compared the safety number after the first change, and nothing else on her screen would tell her that it is a different one by now.

A late message from the old identity does not undo any of this. Alice's client can read it, but keeps answering the new one. It compares the date of the message with the time it last saw the new identity in use (`identity_seen_at` in the contact's record). Both dates, and the one on the prekey bundle, come from the server.

The late message carries a mark: SENT WITH OTHER KEYS THAN THIS CONTACT WAS USING. ASK THEM IN PERSON IF THEY WROTE THIS (`from_other_keys`, set by `open`). Bob did write it. But a message that the server made up and dated back would look the same, and the client cannot tell them apart. When Bob writes first from his new browser, before Alice's client has fetched his new keys, that first message is marked too, together with the warning.

---

### Secondary Flow: The Same Person in Two Browsers

Bob has the chat open at his desk. Then he signs in on his laptop and chats from there for a while. Later he comes back to his desk and writes:

```
Step 1: The laptop loads the app
        -> loadAccount creates a new identity and publishes it
        -> The identity at the desk is no longer the published one

Step 2: Bob writes at his desk
        -> The message names the key it was sent with (sender_identity)
        -> _send_message sees that Bob publishes a different one
        -> Error replaced_identity, nothing is stored

Step 3: The desk browser says so
        -> YOU SIGNED IN ON ANOTHER BROWSER.
           RELOAD TO CHAT FROM THIS ONE
        -> The message is marked as not sent

Step 4: Bob reloads the page
        -> loadAccount publishes the identity of the desk again
        -> TRY AGAIN sends the message
        -> From here on it is the laptop that is refused

Step 5: Alice reads it
        -> Her client knows this identity from before. The message is
           newer than anything from the laptop, so it becomes the
           current one again. She is warned about the change, and the
           message is marked, because she had last heard from other keys
```

The check in step 2 protects Bob from a conversation that only works in one direction. Without it his message would arrive, and Alice's answer would be encrypted for the laptop. It also gives everybody else something to rely on. The server never takes messages from two identities of one person at the same time, so the latest message settles which of them is the current one.

---

### Secondary Flow: Somebody Else in a Known Chat

Who the other person in a room is, is something the client hears from the server. It remembers the first answer:

```
Step 1: Alice's client learns about a room
        -> loadRooms, findRoom, openRoomWith, or the room_created
           event

Step 2: isTrusted (frontend/src/services/room.service.ts)
        isUsername (frontend/src/lib/people.ts)
        -> The username has to be one that an account can have:
           lower case letters, digits, _ and -
        findReplaced (frontend/src/crypto/people-store.ts)
        -> Looks up room:<room id>, username:<username>, and
           account:<user id> in the people store
        -> Each one that is known has to lead to the person the
           server names now, with the same user id and username
        -> If all of them do, the new ones are remembered

Step 3: If one of these checks fails
        -> The room is not listed, and if it was open, it is left
        -> CHAT CLOSED, a warning that stays until it is dismissed.
           It names the person who was there before, or says that no
           account can have this name
        -> Nothing is remembered from this answer
        -> Nothing can be sent there, and what arrives is ignored

Step 4: If the server names the right person again
        -> The room is listed as before, with its history
```

A new user id has no record with keys in this browser, so without step 2 it would count as a first contact, and there would be no warning about new keys. The same goes for a "Bob" with a capital letter, who would simply be somebody new next to the "bob" Alice knows. Accounts are never renamed or deleted here, and usernames are always stored in lower case. That is why the client does not ask Alice what to do. An honest server has no way to get into step 3.

---

### Secondary Flow: Who Is Signed In

Everything in the browser is stored per account, and which account is signed in comes from the server as well. The client remembers that, too:

```
Step 1: Alice signs in with a passkey, or registers one
        beginSession (frontend/src/services/session.service.ts)
        -> If she typed a username, the server has to answer with it
        -> If this browser has seen the passkey before, the server has
           to name the same user id and username as the first time
        -> A different answer is refused with LOGIN FAILED or
           REGISTRATION FAILED, and nobody is signed in
        -> If the passkey is new here, the answer is remembered with
           it. If this browser knows another account with the same
           username, a warning says NEW ACCOUNT

Step 2: The app starts again, on the next visit or after a reload
        resumeSession (same file)
        -> GET /auth/me
        -> A 401 ends the session quietly, it has run out
        -> No connection changes nothing, and startChat asks again
           once it is there
        -> A different user id or username ends the session, and
           SIGNED OUT stays on the screen until it is dismissed

Step 3: A session ends, for whatever reason, in this tab or another
        A listener on $userId (same file)
        -> Rooms, messages, presence, typing, and keys leave the
           memory of the tab
        -> History that was still loading is not kept when it arrives
```

Without step 1, the server could turn Alice into a new account at any time. Her browser would open an empty database for it, and nothing in there would know any of her contacts. A new passkey for a username the browser knows leads to the same place, and still it is let in. A server can lose its database, and then everybody has to register again. That is why there is a warning and not a refusal. It appears once and stays until it is dismissed. The top bar shows Alice her own username next to her name (`Header.tsx`), so she can see who she is signed in as. Small screens have no room for it.

Step 3 is for people who share a computer. If a session runs out, the keys and messages stay in IndexedDB for the next sign-in, but whoever signs in next does not find them on the screen.

---

## Design Patterns

### Application Factory Pattern

**Where:** `backend/app/factory.py`

**Why:** The `create_app` function builds and returns a fully configured FastAPI instance. This separates app creation from app execution: the containers run `uvicorn app.factory:create_app --factory`, and `main.py` does the same from Python. The practical benefit is testability. The test suite calls `create_app` for every test that needs the application and gives it databases that need no server (`backend/tests/conftest.py`): an SQLite file, the engine inside the SurrealDB SDK, and a dictionary instead of Redis.

### Service Layer Pattern

**Where:** `backend/app/services/` (auth_service.py, prekey_service.py, message_service.py, presence_service.py, websocket_service.py)

**Why:** Business logic lives in service classes, not in API endpoint functions. The API layer (`api/`) is thin: it handles request validation and response formatting, then delegates to services. Each service is a single instance created at module level:

```python
message_service = MessageService()       # services/message_service.py
prekey_service = PrekeyService()         # services/prekey_service.py
auth_service = AuthService()             # services/auth_service.py
presence_service = PresenceService()     # services/presence_service.py
websocket_service = WebSocketService()   # services/websocket_service.py
```

This means any endpoint can import and call any service without worrying about instantiation or dependency injection. Database sessions are passed in as parameters. The tradeoff is that services cannot be easily swapped at runtime, but for this application that is not needed.

### Connection Pool Pattern

**Where:** `backend/app/core/websocket_manager.py`

**Why:** The `ConnectionManager` maps user IDs to lists of open connections. This supports several tabs per user (up to 5). When something needs to reach a user, `send_to_user` puts it into the outbox of each of their connections. It never waits for any of them, and a socket that is already gone is cleaned up by the endpoint that owns it.

### Observer Pattern (Live Queries)

**Where:** `new_messages` in `backend/app/core/surreal_manager.py`, `deliver_forever` in `backend/app/services/message_service.py`

**Why:** SurrealDB live queries implement a push-based notification system. When a new message is created, SurrealDB pushes that record to the server, which forwards it to the recipient's sockets. This eliminates polling entirely. The alternative would be the server polling SurrealDB for new messages, which would add latency proportional to the polling interval and waste resources when no messages are pending.

There is one subscription for all users, not one per user. The server already knows which sockets belong to whom, so one feed plus a dictionary lookup does the job, and no subscription has to be opened or closed when somebody connects or leaves.

Storing a message is also the only thing that delivers it. There is no second path that sends directly to the recipient, so what Bob sees and what is stored can never differ.

### Singleton Pattern

**Where:** Module-level instances at the bottom of each manager file:

```python
passkey_manager = PasskeyManager()        # core/passkey/passkey_manager.py
connection_manager = ConnectionManager()  # core/websocket_manager.py
surreal_db = SurrealDBManager()           # core/surreal_manager.py
redis_manager = RedisManager()            # core/redis_manager.py
```

**Why:** These managers either hold no per-request state (`PasskeyManager` holds only the RP configuration) or manage shared connections (`surreal_db`, `redis_manager`, `connection_manager`). A single instance per process is the correct model. The frontend follows the same idea with `cryptoService` and `wsManager`.

---

## Layer Separation

```
┌────────────────────────────────────────────────────────────────────┐
│ API Layer (api/)                                                   │
│ ┌─────────┐ ┌───────────────┐ ┌──────────┐ ┌──────────────┐        │
│ │ auth.py │ │ encryption.py │ │ rooms.py │ │ websocket.py │        │
│ └─────────┘ └───────────────┘ └──────────┘ └──────────────┘        │
│ HTTP and WebSocket endpoints. Validation and response shapes.      │
│ Thin wrappers that hand the work to services.                      │
├────────────────────────────────────────────────────────────────────┤
│ Service Layer (services/)                                          │
│ ┌──────────────┐ ┌────────────────┐ ┌─────────────────┐            │
│ │ auth_service │ │ prekey_service │ │ message_service │            │
│ └──────────────┘ └────────────────┘ └─────────────────┘            │
│ ┌──────────────────┐ ┌───────────────────┐                         │
│ │ presence_service │ │ websocket_service │                         │
│ └──────────────────┘ └───────────────────┘                         │
│ The rules: who may do what, and in which order.                    │
│ One shared instance of each. Uses Core, Models and Schemas.        │
├────────────────────────────────────────────────────────────────────┤
│ Core Layer (core/)                                                 │
│ ┌─────────────────┐ ┌──────────────┐ ┌────────────┐                │
│ │ passkey_manager │ │ dependencies │ │ rate_limit │                │
│ └─────────────────┘ └──────────────┘ └────────────┘                │
│ ┌───────────────────┐ ┌─────────────────┐ ┌───────────────┐        │
│ │ websocket_manager │ │ surreal_manager │ │ redis_manager │        │
│ └───────────────────┘ └─────────────────┘ └───────────────┘        │
│ ┌────────────┐ ┌────────────────────┐ ┌───────┐ ┌──────────┐       │
│ │ exceptions │ │ exception_handlers │ │ enums │ │ throttle │       │
│ └────────────┘ └────────────────────┘ └───────┘ └──────────┘       │
│ Database clients, open sockets, sign-in ceremony, sessions.        │
│ No message cryptography lives here. That is the browser's job.     │
├────────────────────────────────────────────────────────────────────┤
│ Model Layer (models/)                                              │
│ ┌──────┐ ┌────────────┐ ┌─────────────┐ ┌──────────────┐           │
│ │ User │ │ Credential │ │ IdentityKey │ │ SignedPrekey │           │
│ └──────┘ └────────────┘ └─────────────┘ └──────────────┘           │
│ ┌───────────────┐                                                  │
│ │ OneTimePrekey │                                                  │
│ └───────────────┘                                                  │
│ SQLModel classes for PostgreSQL. Public keys only.                 │
│ Import nothing but config and Base.                                │
├────────────────────────────────────────────────────────────────────┤
│ Schema Layer (schemas/)                                            │
│ ┌─────────┐ ┌───────────┐ ┌──────────┐ ┌────────────┐              │
│ │ auth.py │ │ common.py │ │ rooms.py │ │ surreal.py │              │
│ └─────────┘ └───────────┘ └──────────┘ └────────────┘              │
│ ┌──────────────┐                                                   │
│ │ websocket.py │                                                   │
│ └──────────────┘                                                   │
│ Pydantic models for everything that crosses a boundary.            │
│ No business logic.                                                 │
└────────────────────────────────────────────────────────────────────┘
```

**Import rules:** API imports Services, Core, Models, and Schemas. Services import Core, Models, and Schemas. Core imports Models and Schemas. Models import nothing except config and the Base class. Schemas import nothing except config and the shared enums.

There is one exception. `core/dependencies.py` imports `auth_service`, because turning a session into a user needs a user lookup, and `websocket_manager.py` uses that same function to recheck sessions. It is the only place where a lower layer reaches up.

`websocket_service.py` also stands out, because it calls three other services (`message_service`, `prekey_service`, `presence_service`). That is its job: it is the switchboard for everything that arrives over the socket.

---

## Data Models

### PostgreSQL Schema (Accounts + Public Keys)

All PostgreSQL models inherit from `BaseDBModel` (`models/Base.py`), which provides `created_at` and `updated_at` timestamp fields with timezone awareness.

**users** (`models/User.py`)

```
┌────────────────────────────────────────────────────────────────┐
│ users                                                          │
├────────────────────────┬──────────────────┬────────────────────┤
│ Column                 │ Type             │ Constraints        │
├────────────────────────┼──────────────────┼────────────────────┤
│ id                     │ UUID             │ PK, default uuid4  │
│ username               │ VARCHAR(50)      │ UNIQUE, INDEX      │
│ display_name           │ VARCHAR(100)     │ NOT NULL           │
│ is_active              │ BOOLEAN          │ default True       │
│ webauthn_user_handle   │ BYTEA            │ NOT NULL           │
│ created_at             │ TIMESTAMP(tz)    │ NOT NULL           │
│ updated_at             │ TIMESTAMP(tz)    │ NOT NULL           │
├────────────────────────┴──────────────────┴────────────────────┤
│ Relationships: credentials (1:many -> Credential)              │
└────────────────────────────────────────────────────────────────┘
```

Usernames are stored in lower case, so "Alice" and "alice" are the same name. Display names may contain letters and numbers from any language, combining marks, spaces, and `'`, `.`, `_`, or `-` (`DISPLAY_NAME_PATTERN` in `config.py`). So nobody can register as "Bob (@bob)".

**credentials** (`models/Credential.py`)

```
┌────────────────────────────────────────────────────────────────┐
│ credentials                                                    │
├────────────────────────┬──────────────────┬────────────────────┤
│ Column                 │ Type             │ Constraints        │
├────────────────────────┼──────────────────┼────────────────────┤
│ id                     │ INTEGER          │ PK, autoincrement  │
│ user_id                │ UUID             │ FK users.id, INDEX │
│ credential_id          │ VARCHAR(512)     │ UNIQUE, INDEX      │
│ public_key             │ VARCHAR(1024)    │ NOT NULL           │
│ sign_count             │ INTEGER          │ default 0          │
│ aaguid                 │ VARCHAR(64)      │ nullable           │
│ backup_eligible        │ BOOLEAN          │ default False      │
│ backup_state           │ BOOLEAN          │ default False      │
│ attestation_type       │ VARCHAR(50)      │ nullable           │
│ transports             │ VARCHAR(200)     │ nullable           │
│ last_used_at           │ TIMESTAMP(tz)    │ nullable           │
│ created_at             │ TIMESTAMP(tz)    │ NOT NULL           │
│ updated_at             │ TIMESTAMP(tz)    │ NOT NULL           │
├────────────────────────┴──────────────────┴────────────────────┤
│ Relationships: user (many:1 -> User)                           │
└────────────────────────────────────────────────────────────────┘
```

`backup_eligible` and `backup_state` say whether the passkey can be synced to other devices, and whether it is right now. `transports` holds the ways to reach the authenticator that the browser reported at registration, as text like `hybrid,internal`.

**identity_keys** (`models/IdentityKey.py`)

```
┌────────────────────────────────────────────────────────────────┐
│ identity_keys                                                  │
├────────────────────────┬──────────────────┬────────────────────┤
│ Column                 │ Type             │ Constraints        │
├────────────────────────┼──────────────────┼────────────────────┤
│ id                     │ INTEGER          │ PK, autoincrement  │
│ user_id                │ UUID             │ FK users.id        │
│                        │                  │ UNIQUE, INDEX      │
│ public_key             │ VARCHAR(64)      │ NOT NULL (X25519)  │
│ public_key_ed25519     │ VARCHAR(64)      │ NOT NULL (Ed25519) │
│ created_at             │ TIMESTAMP(tz)    │ NOT NULL           │
│ updated_at             │ TIMESTAMP(tz)    │ NOT NULL           │
└────────────────────────┴──────────────────┴────────────────────┘
```

Public keys only. The server never stores identity private keys. Those live exclusively in the client's IndexedDB. The unique constraint on `user_id` means one identity per account. Together with `_send_message`, which only takes messages from the browser that holds this identity, that is what limits an account to one browser at a time.

**signed_prekeys** (`models/SignedPrekey.py`)

```
┌────────────────────────────────────────────────────────────────┐
│ signed_prekeys                                                 │
├────────────────────────┬──────────────────┬────────────────────┤
│ Column                 │ Type             │ Constraints        │
├────────────────────────┼──────────────────┼────────────────────┤
│ id                     │ INTEGER          │ PK, autoincrement  │
│ user_id                │ UUID             │ FK users.id, INDEX │
│ key_id                 │ INTEGER          │ INDEX              │
│ public_key             │ VARCHAR(64)      │ NOT NULL (X25519)  │
│ signature              │ VARCHAR(128)     │ NOT NULL (Ed25519) │
│ is_active              │ BOOLEAN          │ default True       │
│ created_at             │ TIMESTAMP(tz)    │ NOT NULL           │
│ updated_at             │ TIMESTAMP(tz)    │ NOT NULL           │
└────────────────────────┴──────────────────┴────────────────────┘
```

Rotation: the client looks at the current signed prekey when it loads and every hour after that. When the key is older than 48 hours (`SIGNED_PREKEY_ROTATION_HOURS`), it generates a new one and publishes the new public key and signature. `store_client_keys` marks the previous one `is_active = False`, so the bundle endpoint always serves the latest. If the owner has not opened the app for a while, the server keeps handing out the last one it has. An expired prekey is better than nobody being able to write to them.

For that to work, the browser must not delete a private half because of its age. It keeps the one that the server hands out, however old it is, and every earlier one for 30 days after the server got the next (`SIGNED_PREKEY_RETENTION_DAYS`). Even then it first opens everything unread. So a message that somebody writes to an owner who was away for months can still be opened, and the private half of a key that nobody can be using anymore does not lie around.

Before anything is stored, `store_client_keys` checks that the Ed25519 key in the upload made the signature in it. If it did not, the upload is refused with 400 and changes nothing, because every sender would reject a bundle made of these keys. If the prekey is the one that is stored already, its row gets the signature from the upload, so that it always fits the signing key next to it.

**one_time_prekeys** (`models/OneTimePrekey.py`)

```
┌────────────────────────────────────────────────────────────────┐
│ one_time_prekeys                                               │
├────────────────────────┬──────────────────┬────────────────────┤
│ Column                 │ Type             │ Constraints        │
├────────────────────────┼──────────────────┼────────────────────┤
│ id                     │ INTEGER          │ PK, autoincrement  │
│ user_id                │ UUID             │ FK users.id, INDEX │
│ key_id                 │ INTEGER          │ INDEX              │
│ public_key             │ VARCHAR(64)      │ NOT NULL (X25519)  │
│ is_used                │ BOOLEAN          │ default False      │
│                        │                  │ INDEX              │
│ created_at             │ TIMESTAMP(tz)    │ NOT NULL           │
│ updated_at             │ TIMESTAMP(tz)    │ NOT NULL           │
└────────────────────────┴──────────────────┴────────────────────┘
```

The client keeps 100 of these on the server (`DEFAULT_ONE_TIME_PREKEY_COUNT` in `frontend/src/types/encryption.ts`) and fills the supply up again when fewer than 50 are left. When `get_prekey_bundle` hands one out, it sets `is_used = True` so the same OPK is never offered to two senders. Used rows stay in the table, because they are how the server recognizes a spent key that is uploaded again.

> Note: there is no table for ratchet states or skipped message keys. The Double Ratchet, including its skipped-key cache, runs entirely in the browser and is saved in IndexedDB. Putting that state on the server would mean the server held the message keys, defeating E2EE.

### SurrealDB Schema (Messages + Presence)

The tables are schemaless, and these are the documents the application creates. `SCHEMA` at the top of `surreal_manager.py` defines the tables and their indexes, and runs on every connect. Three of the indexes are rules and not just speed: two people share at most one room, a user has at most one seat per room, and a sender stores at most one message per `temp_id`. Timestamps are ISO 8601 strings in UTC, set by the server.

**messages** (`create_message`)

```
{
  id:               "messages:m3f9c...",       // "m" and a random UUID
  temp_id:          "temp-5b1e...",            // chosen by the sender's client
  room_id:          "rooms:r81ad...",
  sender_id:        "uuid_string",
  sender_username:  "alice",
  recipient_id:     "uuid_string",
  ciphertext:       "base64url",
  nonce:            "base64url",
  header:           "{\"ratchet\":{...},\"x3dh\":{...}}",
  created_at:       "2026-01-15T10:30:00.123456+00:00",
  read_at:          "2026-01-15T10:31:12.654321+00:00"   // once it was read
}
```

`header` is stored as the text it arrived in. `x3dh` is only in there until the recipient has answered. The two identities that a message names are checked when it arrives and are not stored with it.

**presence** (`set_presence`)

```
{
  id:          presence:`user_uuid`,      // one record per user
  user_id:     "uuid_string",
  status:      "online" | "away" | "offline",
  last_seen:   "2026-01-15T10:30:00.123456Z"
}
```

**rooms** (`create_room`)

```
{
  id:          "rooms:r81ad...",
  room_type:   "direct",
  pair:        "uuid_string:uuid_string",   // both members, sorted
  created_by:  "uuid_string",
  created_at:  "2026-01-15T10:30:00.123456+00:00",
  updated_at:  "2026-01-15T10:30:00.123456+00:00"   // time of the last message
}
```

A room has no name of its own. Each person sees the other one's display name and username.

**room_participants** (`create_room`)

```
{
  room_id:     "rooms:r81ad...",
  user_id:     "uuid_string",
  role:        "owner" | "member",
  joined_at:   "2026-01-15T10:30:00.123456+00:00"
}
```

The room and both seats are created in one transaction, or not at all. Whoever opened the conversation is its owner, and only the owner may delete it.

Two people can open a conversation with each other at the same moment. `open_direct_room` lets such requests take turns: the second one finds the room the first one made and returns it. The lock behind that lives in one process. The unique index on `pair` holds even without it, but would answer the slower request with an error.

Messages take turns as well, one room at a time. `create_message` stores the message and moves the `updated_at` of its room in one transaction. If both people write at the same moment, two transactions change the same room, and SurrealDB accepts only one of them. It repeats a single statement by itself after such a conflict, but not a whole transaction.

### Redis Keys

```
webauthn:reg_ctx:{challenge}         {username, display_name, user_handle}   600 s
webauthn:auth_challenge:{challenge}  1                                       600 s
session:{token}                      user id                                 24 h
```

The first two exist between the "begin" and "complete" half of a passkey ceremony and are removed the moment they are used. The TTL ensures stale entries are cleaned up even if the client never completes the flow. Rate limits are not in Redis. They are counted in the memory of the backend process.

### IndexedDB Schema (In the Browser)

`frontend/src/crypto/database.ts` creates one database per account, named `encrypted-chat:<user id>`, with seven object stores:

```
identity            both identity keypairs, public and private
signed_prekeys      the current keypair and earlier ones, by public key, with
                    the time at which the server got the next one
one_time_prekeys    keypairs nobody has used yet, by public key
answered_handshakes the ephemeral key of every handshake this browser has
                    answered, so that none is answered twice
peers               one record per contact: up to 5 sessions, each with its
                    ratchet state, the contact's public identity, and the
                    handshake to repeat until they answer, plus the time
                    the current identity was last seen in use
people              the person behind every room, every username, and
                    every account, as user id and username, the way the
                    server named them the first time
messages            readable text, by message id, with the mark for other
                    keys, and an index on room + time
```

The records in `answered_handshakes` are never removed. They are a few dozen bytes each, and the messages they belong to stay as well.

`transact` in the same file runs a piece of work as one transaction: everything in it is saved together or not at all. `storeReceivedMessage` in `message-store.ts` depends on that. Reading a message destroys the key that opened it, so the text, the new ratchet state, the deletion of a used one-time prekey, and the record of an answered handshake go into a single transaction. If the tab closes in the middle, either all of it happened, or none of it did and the message can be opened again. `updateStoredMessage`, also in `message-store.ts`, uses a transaction for another reason. Several answers about one message can arrive side by side, and each of them has to see what the one before it did.

This database holds the only copy of the keys and of the readable history, and a browser that runs out of space may delete what a site has stored. So `openAccount` asks it for persistent storage (`askToKeepStorage`). Nothing waits for the answer. Some browsers ask the user first, others decide by themselves, and the app works the same if the answer is no.

A tab holds a lock while it opens the database (`connectUnderLock`). When somebody leaves a page, the browser may keep it frozen in memory, so that it is back at once if they return. A page that is frozen while it creates a database never finishes, and every other page that opens the same one waits for it, without an error. Browsers do not freeze a page that holds a lock.

A few things have to be known before an account is open, so they are in localStorage: the user id of the session (`chat:user_id`), and for each passkey the account it opened first (`chat:passkey:<credential id>`). The settings are there as well (`settings.store.ts`).

Signing out deletes the whole database of that account and forgets its passkeys. Keys, readable history, and the remembered people are gone from this browser. The ciphertext is still on the server, and nothing can open it anymore. The databases listed as `UNUSED_DATABASES` are deleted along with it. Nothing opens them, but if they exist, they hold keys and readable messages that are not separated by account.

---

## Security Architecture

### Threat Model

**What the system protects against:**

| Threat | Protection | How |
|---|---|---|
| Compromised server reads messages | E2E encryption | Server stores ciphertext, never has keys |
| Compromised server swaps identity keys | Safety numbers | The numbers on the two screens stop matching, whether the X25519 or the Ed25519 key was swapped. Detection only works if people compare them. |
| Compromised server writes in a contact's name | Mark and warning | It needs keys of its own for that. The first message sent with them is marked, whatever date the server gives it. If the date makes them the contact's current keys, there is a warning as well. "Limitations" says where the mark ends. |
| Compromised server asks for a message again, for keys it names | Held-back messages | A refused message is never encrypted for new keys by itself, and neither is one that was waiting behind it. The sender sees the warning and decides. |
| Compromised server hands out one contact's keys as another's | Usernames in the associated data | Each side adds the names it sees. What was written to one person does not open for another. |
| Compromised server puts somebody else behind a chat | Remembered people | The browser knows which person belongs to each room, each username, and each account. If the server names another one, or a username that no account can have, the chat is closed with a warning. |
| Compromised server turns you into somebody else | Remembered passkeys | The browser knows which account a passkey opened first. A different answer is refused at sign-in, and so is another username than the one you typed. During a session, a different answer signs you out with a warning. A new account under a username the browser knows is let in, but with a warning as well. |
| Compromised backend sends a page that reads the keys | Sandbox | Every page of the site can read what the browser has stored for it. In production, nginx adds `Content-Security-Policy: sandbox` to everything the backend sends, under `/api/` and at `/ws`. A page from there runs no scripts and has no access to the storage. |
| Compromised backend makes the browser forget | Removed header | `Clear-Site-Data` would tell the browser to delete the keys, the history, and everyone it knows. nginx removes it from the backend's answers. |
| Compromised server reuses message ids | Origin checks | A stored message only counts for the room and the sender it was stored with, so nothing from another chat shows up. A confirmation only counts for a message that is still waiting, only once, and not for an id that is taken. |
| Network eavesdropper | TLS + E2E | Even without TLS, messages are AES-256-GCM encrypted |
| Stolen database dump | Key separation | The dump holds public keys, ciphertext, and metadata. Private keys live in browser IndexedDB. |
| Someone publishes keys for your account | Session-bound endpoints | `/encryption/keys` acts on the session's user and accepts no user id |
| Phishing / credential theft | WebAuthn | Credentials are bound to the site. Cannot be used on a different domain. |
| Stolen, unlocked security key | User verification | The server refuses a passkey used without PIN or biometric |
| Another website uses your session | Origin check, SameSite cookie | `websocket_endpoint` only accepts the site's own origin |
| Replay attacks | Single-use keys, recorded handshakes | A message key opens one message, and a one-time prekey starts one session. A handshake is answered once, even if it came without a one-time prekey, and a copy with any key in it written differently does not open. A WebAuthn challenge works once. |
| Authenticator cloning | Signature counter | The counter must increase. If it does not, authentication fails. |
| Message tampering | AEAD | AES-256-GCM covers the text, the ratchet header, the identity and username of both people, and the handshake that started the session. A changed message fails the tag check and changes nothing. |
| Key compromise (single key) | Forward secrecy | Compromising one chain key reveals only the following messages in that chain, not past messages, and the next DH ratchet step ends it. |
| One client blocks the server for others | A queue and a pace per socket | Nobody who sends waits for a socket. One that falls 30 seconds behind is given up, and one that never stops talking is read more slowly. |

**What is out of scope:**

| Threat | Why |
|---|---|
| Compromised client device | If the attacker has access to the browser, they have access to IndexedDB (private keys and readable history). There is no defense against a fully compromised endpoint. |
| A server that sends you different JavaScript | The code that encrypts comes from the same server. Whoever controls the files of the site or nginx controls everything: whom a message is encrypted for, what the screen shows, and what the browser remembers. The content security policy keeps other scripts out, but it cannot protect you from the site itself. This is a limit of every web application. |
| A server that withholds or reorders messages | The server decides which messages it delivers and which date each one gets the first time, and the client sorts by that date. The encryption covers neither, and the app does not show when something is missing. A message that was opened once keeps its date. |
| A server that fakes signals | Check marks, read receipts, typing notices, and who is online are neither encrypted nor authenticated. The server can show any of them. |
| Side-channel attacks on crypto | All primitives come from the WebCrypto API, whose implementations are generally constant-time, but the specification does not guarantee it. |
| Metadata analysis | The server knows who messages whom, when, how often, and message sizes. Only content is protected, not metadata. Protecting metadata would require something like mixnets or onion routing, which is not implemented. |
| Quantum computing | X25519 and Ed25519 are not post-quantum. A sufficiently powerful quantum computer could break them. Post-quantum key exchange (e.g., ML-KEM) is not implemented. |
| Compromised authenticator supply chain | If the authenticator hardware itself is backdoored, WebAuthn cannot detect this. The AAGUID field can identify the authenticator model but not verify its integrity. |

### Defense in Depth

```
Layer 1: Transport Security (TLS)
   │
   │  Protects: Data in transit between client and server
   │  Where: An https proxy or tunnel in front of nginx. nginx itself
   │         listens on plain HTTP, on localhost only
   │  Enforced: Outside localhost, production refuses to start unless
   │            RP_ORIGIN is https
   │
   v
Layer 2: Authentication (WebAuthn/Passkeys)
   │
   │  Protects: Identity verification, prevents impersonation
   │  Mechanism: Public-key signatures, PIN or biometric required
   │  Key files: backend/app/core/passkey/passkey_manager.py
   │             backend/app/services/auth_service.py
   │  Redis: Challenges with 600s TTL, each used once
   │
   v
Layer 3: Key Exchange (X3DH Protocol)
   │
   │  Protects: Initial shared secret establishment
   │  Mechanism: 3-4 Diffie-Hellman operations + HKDF
   │  Key files: frontend/src/crypto/x3dh.ts
   │             backend/app/services/prekey_service.py
   │  Properties: Asynchronous (works even if recipient offline)
   │              Deniable (either party could have forged the exchange)
   │
   v
Layer 4: Message Encryption (Double Ratchet + AES-256-GCM)
   │
   │  Protects: Message confidentiality and integrity
   │  Mechanism: Symmetric ratchet (HMAC chains) + DH ratchet
   │  Key files: frontend/src/crypto/double-ratchet.ts
   │             frontend/src/crypto/primitives.ts
   │  Properties: Forward secrecy per message
   │              Future secrecy (self-healing after compromise)
   │              A message that fails to authenticate changes nothing
   │
   v
Layer 5: Key Lifecycle Management
   │
   │  Protects: Limits blast radius of any single key compromise
   │  Mechanism: SPK rotation every 48h, OPK single-use, old keys deleted
   │  Key files: frontend/src/crypto/crypto-service.ts
   │             (currentSignedPreKey, publishKeys, maintainKeys,
   │             forgetOldPreKeys)
   │  Constants: SIGNED_PREKEY_ROTATION_HOURS  = 48
   │             SIGNED_PREKEY_RETENTION_DAYS  = 30
   │             DEFAULT_ONE_TIME_PREKEY_COUNT = 100
   │             (frontend/src/types/encryption.ts)
   │
   v
Layer 6: Rate Limiting and Abuse Prevention
      │
      Protects: Against flooding and draining one-time prekeys
      Mechanism: Limits per user for messages, per address for the rest
      Constants: RATE_LIMIT_MESSAGES_PER_MINUTE = 60
                 RATE_LIMIT_AUTH_BEGIN          = "10/minute"
                 RATE_LIMIT_PREKEY_BUNDLE       = "30/minute"
                 WS_MAX_CONNECTIONS_PER_USER    = 5
                 (backend/app/config.py)
                 and request limits in conf/nginx/prod.nginx
```

---

## Configuration

All backend configuration lives in `backend/app/config.py`. The `Settings` class inherits from `pydantic_settings.BaseSettings` and loads values from environment variables. In Docker those come from the `environment` section of the compose file, which fills them in from `.env` (production) or `.env.development` (development).

### Values You Set

These are the variables in `.env.example`:

| Variable | Default | Description |
|---|---|---|
| `POSTGRES_DB`, `POSTGRES_USER` | `chat_auth`, `chat_user` | Database name and user |
| `POSTGRES_PASSWORD` | (required) | `just start` generates one |
| `SURREAL_PASSWORD` | (required) | `just start` generates one |
| `NGINX_HTTP_PORT` | `38180` | The port the site is published on, on 127.0.0.1 |
| `RP_ID` | `localhost` | Domain the passkeys belong to |
| `RP_ORIGIN` | `http://localhost:38180` | Exact address of the site |
| `RP_NAME` | `Encrypted P2P Chat` | Name shown in the passkey dialog |

`.env.development.example` has the same ones with port 38181, plus the host ports of the individual services. The two files are never mixed: each `just` recipe passes exactly one of them to Docker Compose.

Any other setting below keeps its default unless you add it to the `environment` of the backend in the compose file.

### Application Settings

| Variable | Default | Description |
|---|---|---|
| `ENV` | `"development"` | `development`, `production`, or `testing` |
| `DEBUG` | `False` | Logs every SQL statement. The dev stack turns it on. |
| `APP_NAME` | `"encrypted-p2p-chat"` | Application name in metadata |

In production, `refuse_unsafe_production` stops the application from starting when either password is shorter than 16 characters or still contains `change-this`, when `DEBUG` is on, when `RP_ORIGIN` is not https outside localhost, or when `RP_ID` does not belong to `RP_ORIGIN`.

### PostgreSQL Settings

| Variable | Default | Description |
|---|---|---|
| `POSTGRES_HOST` | `"localhost"` | Database host |
| `POSTGRES_PORT` | `5432` | Database port |
| `POSTGRES_DB` | `"chat_auth"` | Database name |
| `POSTGRES_USER` | `"chat_user"` | Database user |
| `POSTGRES_PASSWORD` | `""` | Database password |
| `DATABASE_URL` | (auto-built) | Full connection string, assembled by `field_validator` |
| `DB_POOL_SIZE` | `20` | SQLAlchemy connection pool size |
| `DB_MAX_OVERFLOW` | `40` | Pool overflow connections |

The `assemble_db_connection` validator builds the URL from components if `DATABASE_URL` is not explicitly set. The compose files do set it. The URL uses the `postgresql+asyncpg://` scheme for async connections.

### SurrealDB Settings

| Variable | Default | Description |
|---|---|---|
| `SURREAL_HOST` | `"localhost"` | SurrealDB host |
| `SURREAL_PORT` | `8000` | SurrealDB port |
| `SURREAL_USER` | `"root"` | SurrealDB user |
| `SURREAL_PASSWORD` | (required) | SurrealDB password |
| `SURREAL_NAMESPACE` | `"chat"` | SurrealDB namespace |
| `SURREAL_DATABASE` | `"production"` | SurrealDB database |
| `SURREAL_URL` | (auto-built) | Must start with `ws://` or `wss://`, because live queries need it |

### Redis Settings

| Variable | Default | Description |
|---|---|---|
| `REDIS_HOST` | `"localhost"` | Redis host |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_PASSWORD` | `""` | Redis password (optional) |
| `REDIS_URL` | (auto-built) | Connection URL, assembled |

### WebAuthn Settings

| Variable | Default | Description |
|---|---|---|
| `RP_ID` | `"localhost"` | Relying Party ID (domain) |
| `RP_NAME` | `"Encrypted P2P Chat"` | Relying Party display name |
| `RP_ORIGIN` | `"http://localhost:38180"` | Expected origin for passkeys and for WebSocket connections |

The `RP_ID` must match the domain the browser sees. For a real deployment this would be `"chat.example.com"`. If it does not match, WebAuthn verification fails. Changing it later makes every existing passkey unusable, because passkeys belong to the domain they were created for.

### WebSocket and Security Settings

| Variable | Default | Description |
|---|---|---|
| `WS_HEARTBEAT_INTERVAL` | `30` | Seconds between heartbeats and session checks |
| `WS_MAX_CONNECTIONS_PER_USER` | `5` | Max simultaneous WebSocket connections |
| `RATE_LIMIT_MESSAGES_PER_MINUTE` | `60` | Per-user message rate limit |
| `CORS_ORIGINS` | `[]` | Additional origins that may call the API and open sockets |

`CORS_ORIGINS` is empty because the site and the API share one origin. The limits on sign-in, search, and prekey bundles are constants in `config.py`, not settings: 5 registrations started per minute, 10 sign-ins, 30 searches, and 30 prekey bundles, each counted per client address. So are the limits of a single socket: how far it may fall behind (`WS_SEND_TIMEOUT_SECONDS`, 30 seconds), and how fast it may talk (`WS_BURST`, 100 messages, then `WS_MESSAGES_PER_SECOND`, 20). The limits for a database that does not answer are constants, too, and listed under "When a Database Is Away".

---

## Performance Considerations

### Database Connection Pooling

PostgreSQL pool: 20 base connections + 40 overflow = 60 max simultaneous connections. The engine uses `pool_pre_ping = True` (`models/Base.py`) to detect and replace stale connections before queries fail.

SQLAlchemy async sessions are created per-request via the `get_session` dependency (`models/Base.py`). The WebSocket endpoint does not hold one open. It takes a session when it needs one and returns it right away, because a socket can stay open for hours.

Redis pool: 50 connections. Connection pooling is handled by `redis.asyncio.ConnectionPool`.

SurrealDB: Single persistent WebSocket connection per application instance (`surreal_manager.py`). `connect` returns the live connection, or replaces one that was lost, before every query.

### Message Throughput

60 messages per minute per user (`_take_send_slot` in `websocket_service.py`). This is a sliding window: the server remembers when each of the last messages was sent and refuses the next one while 60 of them are less than a minute old. The refusal is reported to the sender, and the message shows a button to try again.

This limit is about what reaches other people. How fast a socket may talk to the server at all, including typing events and receipts, is up to its `Throttle`, which slows down and never refuses.

The heartbeat every 30 seconds is frequent enough to end an expired session quickly but not so frequent as to waste bandwidth on idle connections.

SurrealDB live queries are push-based. When a new message is created, SurrealDB pushes it to the subscriber immediately. There is no polling interval, so latency is limited to network round-trip plus SurrealDB processing time.

### Encryption Overhead

Approximate costs, measured with this project's own functions in Node.js on a desktop machine:

```
X25519 DH exchange:              ~0.05 ms
HMAC-SHA256 chain step:          ~0.02 ms
HKDF derivation:                 ~0.03 ms
AES-256-GCM encrypt, 1 KB:       ~0.02 ms

encryptMessage, 1 KB:            ~0.1 ms
decryptMessage, 1 KB:            ~0.1 ms, or ~0.5 ms with a DH ratchet step
initiateX3DH, once per session:  ~0.6 ms
Safety number, on request:       ~70 ms (10,400 rounds of SHA-512)
```

This is negligible compared to network latency (typically 10-100ms). Encryption overhead is not a bottleneck for this application.

### Connection Limits

5 WebSocket connections per user. This leaves room for a handful of tabs without allowing a single user to exhaust server WebSocket capacity.

In production, nginx adds two limits per client address: 20 connections at a time, sockets and API requests counted together, and 10 API requests per second with a burst of 20 on top (`limit_conn` and `limit_req` in `conf/nginx/prod.nginx`). It answers both with 429. When 60 requests were sent to it at once, 22 got through and 38 were told to slow down.

The server sends each message to all of a user's connections, so the cost scales linearly with the number of open tabs. In the browser it does not: the first tab to get the lock decrypts the message, and the others read the saved text.

A connection that is slow costs memory and not time. Its messages wait in its own outbox while everybody else is served as before. Since the connection is given up when a message has waited for 30 seconds, no more can pile up there than arrives in that time.

---

## Design Decisions

### Why Three Databases?

This is the most obvious question about the architecture, so it deserves a direct answer.

**PostgreSQL** stores relational data that requires ACID transactions: users with unique usernames, credentials with foreign keys to users, identity keys with unique constraints per user, one-time prekeys that must be handed out exactly once even when many people ask at the same time. This data benefits from SQL's referential integrity and row locks.

**SurrealDB** stores messages, rooms, and presence data. The key feature is live queries: when a message is created, SurrealDB pushes it to subscribers in real-time without polling. This is the core of the chat experience. You could do this with PostgreSQL LISTEN/NOTIFY, but SurrealDB's live queries are more natural for this pattern: the notification is the whole record, and there is no trigger to write.

**Redis** stores short-lived data that should auto-expire: WebAuthn challenges (600s TTL) and sessions (24h TTL). You would not want to poll PostgreSQL to clean up expired challenges. Redis handles this natively with key TTL.

The tradeoff is operational complexity. Running three databases means three things that can fail, three things to back up, three things to monitor. The justification is that each database is doing what it does best, and trying to make one database do all three jobs would create worse tradeoffs (e.g., polling for real-time updates, manual expiry jobs for challenges).

### Why WebAuthn Instead of JWT + Password?

WebAuthn passkeys are phishing-resistant by design. The credential is bound to the site, so it cannot be used on a fake domain. There are no passwords to steal from a database breach. The website never sees the private key.

After sign-in, a random token in an HttpOnly cookie identifies the session, and Redis knows which user it belongs to. A JWT would work without that lookup, but it could not be taken back. Here, signing out ends the session at once, and deactivating an account takes effect on its next request, or within 30 seconds on an open socket.

The tradeoff is browser and device support. WebAuthn requires a modern browser and an authenticator (Touch ID, Windows Hello, YubiKey, etc.). Account recovery is harder: an account has one passkey here, and if you lose it, you lose access. Synced passkeys soften that.

### Why SolidJS Instead of React?

SolidJS uses fine-grained reactivity. When a message arrives, only the specific DOM elements that depend on that message are updated. React would diff the virtual DOM tree for the message list. For a real-time chat application where messages arrive frequently, this difference matters.

SolidJS also has a smaller bundle size than React, which helps with initial load time. The nanostores library provides a framework-agnostic reactive store. `useStore` in `frontend/src/lib/use-store.ts` connects it to SolidJS's signals in a few lines, and hands every value on as it is.

The tradeoff is ecosystem size. React has far more libraries, tutorials, and Stack Overflow answers. SolidJS is smaller and you occasionally need to build something that React would have a library for.

### Why Is There No Cryptography on the Server?

It would be convenient to have some. The server could offer an endpoint that encrypts on behalf of a client without keys, or keep a copy of the ratchet state so that a second browser could pick it up.

The problem is that any such feature needs the private keys, or the ratchet state, in a place the server can read. From that moment on the server has the technical capability to read messages, and whether it does is only a matter of promises. The one honest way to claim end-to-end encryption is to make it impossible for the server to take part. So the tables have no column for a private key, the backend has no code that encrypts or decrypts a message, and the message service passes `ciphertext`, `nonce`, and `header` through to SurrealDB.

Checking a signature is something else, because it only takes public keys. The server does that for passkeys, and for every signed prekey that is uploaded (`_is_signed` in `prekey_service.py`). The second check protects nobody from the server, and the sender's browser still does its own. It keeps a broken client from publishing keys that no contact would accept.

The price is real, and you can see it in the limitations below: no history on a new device, one browser at a time, and no way to recover anything once the browser's data is gone.

---

## Deployment Architecture

### Development

`just dev-up` starts it in the foreground, `just dev-start` in the background.

```
┌────────────────────────────────────────────────────────────────────────┐
│ Compose project encrypted-p2p-chat-dev (dev.compose.yml)               │
│                                                                        │
│ ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐ │
│ │ postgres           │  │ surrealdb          │  │ redis              │ │
│ │                    │  │                    │  │                    │ │
│ │ 18-alpine          │  │ v4.0.2             │  │ 8-alpine           │ │
│ │ host 54332         │  │ host 47781         │  │ host 43434         │ │
│ │ volume: data       │  │ volume: data       │  │ volume: data       │ │
│ └────────────────────┘  └────────────────────┘  └────────────────────┘ │
│                                                                        │
│ ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐ │
│ │ backend            │  │ frontend           │  │ nginx              │ │
│ │                    │  │                    │  │                    │ │
│ │ uvicorn            │  │ Vite dev server    │  │ 1.30-alpine        │ │
│ │ --reload           │  │ hot reload         │  │ reverse proxy      │ │
│ │ host 30200         │  │ host 34343         │  │ host 38181         │ │
│ │ mounts ./backend   │  │ mounts ./frontend  │  │ the one to open    │ │
│ └────────────────────┘  └────────────────────┘  └────────────────────┘ │
│                                                                        │
│ Every host port is bound to 127.0.0.1                                  │
└────────────────────────────────────────────────────────────────────────┘
```

In development, all services publish a port on localhost for direct access and debugging. The backend volume-mounts the `./backend` directory and runs with uvicorn `--reload` for live reloading. The frontend volume-mounts `./frontend` and runs Vite's dev server with HMR (Hot Module Replacement). Both install their dependencies when they start, so adding a package on the host only takes a restart. nginx sits in front as a reverse proxy matching the production topology, and http://localhost:38181 is the address to open.

### Production

`just up` starts it in the foreground, `just start` in the background.

```
┌────────────────────────────────────────────────────────────────────────┐
│ Compose project encrypted-p2p-chat (compose.yml)                       │
│                                                                        │
│ host 127.0.0.1:38180  -->  port 80                                     │
│                                                                        │
│ ┌────────────────────────────────────────────────────────────────────┐ │
│ │ frontend container: nginx with the built site inside               │ │
│ │                                                                    │ │
│ │ /api/*    -->  backend:8000 (HTTP), with /api removed, sandboxed   │ │
│ │ /ws       -->  backend:8000 (WebSocket), sandboxed                 │ │
│ │ /healthz  -->  answered by nginx itself                            │ │
│ │ /*        -->  static files and the security headers               │ │
│ └────────────────────────────────────────────────────────────────────┘ │
│                                   │                                    │
│                                   │                                    │
│                                   │                                    │
│ ┌────────────────────────────────────────────────────────────────────┐ │
│ │ backend: one uvicorn process, no host port                         │ │
│ │ Runs alembic upgrade head, then starts                             │ │
│ └────────────────────────────────────────────────────────────────────┘ │
│             │                     │                      │             │
│ ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐ │
│ │ postgres           │  │ surrealdb          │  │ redis              │ │
│ │                    │  │                    │  │                    │ │
│ │ 18-alpine          │  │ v4.0.2             │  │ 8-alpine           │ │
│ │ volume: data       │  │ volume: data       │  │ append-only file   │ │
│ │ healthcheck        │  │ healthcheck        │  │ healthcheck        │ │
│ └────────────────────┘  └────────────────────┘  └────────────────────┘ │
└────────────────────────────────────────────────────────────────────────┘
```

In production, only nginx is reachable from the host. The backend and the databases are only accessible on the internal Docker network. Databases use named volumes for persistence, and everything has `restart: always` for automatic recovery. The frontend container serves the pre-built SolidJS static files through nginx, with a strict content security policy: scripts may only be loaded from the site itself, inline scripts do not run, and the page cannot connect to any other host.

For the browser, "the site itself" includes the backend, because everything has one origin. A page under `/api/` could read the keys in IndexedDB just like the app does. The backend only has to send data, never pages, so nginx adds a second policy to its answers, `sandbox` (`conf/nginx/prod.nginx`). If somebody follows a link to a page there, it runs no scripts and has no access to what the site has stored. nginx also takes `Clear-Site-Data` out of the backend's answers (`conf/nginx/proxy.conf`), a header that makes a browser delete all of a site's data. The development nginx removes the header as well, but sends neither of the two policies.

nginx speaks plain HTTP and only listens on localhost. To put the site on the internet, run an https reverse proxy or a tunnel in front of it, and set `RP_ID` and `RP_ORIGIN` to the public address. Rate limits should apply to people and not to that proxy, so nginx reads the visitor's address from the `X-Forwarded-For` header. It only believes the header when the request reaches it over its own Docker network, which is how a proxy or tunnel arrives (`conf/nginx/trust-own-network.sh`). Anyone else could write whatever they like into it.

The compose file uses `depends_on` with `condition: service_healthy` to ensure databases are ready before the backend starts, and the site only starts once the backend is healthy. Each database has a healthcheck command (PostgreSQL: `pg_isready`, SurrealDB: `/surreal isready`, Redis: `redis-cli ping`), and the backend's asks `/health`.

---

## Error Handling Strategy

### Custom Exception Hierarchy

Defined in `backend/app/core/exceptions.py`:

```
AppException (base)
  ├── UserExistsError              409 Conflict
  ├── UserNotFoundError            404 Not Found
  ├── UserInactiveError            403 Forbidden
  ├── CredentialNotFoundError      404 Not Found
  ├── CredentialVerificationError  401 Unauthorized
  ├── ChallengeExpiredError        400 Bad Request
  ├── DatabaseError                500 Internal Server Error
  │     └── DatabaseUnavailableError  503 Service Unavailable
  └── InvalidDataError             400 Bad Request
```

`slowapi.errors.RateLimitExceeded` is also handled here and maps to 429 Too Many Requests. nginx uses the same status for its own limits, so "too fast" looks the same to the client wherever it comes from.

### Exception Handlers

Registered in `backend/app/core/exception_handlers.py` via `register_exception_handlers(app)`, called from `factory.py`. Each exception type maps to a handler function that returns a `JSONResponse` with the appropriate HTTP status code.

For security-sensitive errors (`DatabaseError`), the response body contains a generic message ("Internal server error") rather than the actual error detail. The detail is logged server-side but not exposed to the client.

A room that does not exist and a room you are not a member of give the same 404 (`_room_for_member` in `rooms.py`). A different answer would tell an outsider which room ids are real.

### When a Database Is Away

A database can be gone, and it can take a question and never answer. The second is worse, because nothing fails. Whoever asked just waits, until nginx gives up after 30 seconds and shows a page of its own. So everything that somebody waits for has a limit, and the smaller ones come first:

| Limit | Seconds | What it ends |
|---|---|---|
| `HEALTH_TIMEOUT_SECONDS` | 2.5 | The questions behind `/health` |
| `DATABASE_STEP_TIMEOUT_SECONDS` | 5 | A single step: a connection, a query, a command |
| `DATABASE_REQUEST_TIMEOUT_SECONDS` | 10 | Everything that one request, or one message on a socket, asks of the three databases |

The last one is `answered_in_time` in `core/outage.py`. It also tells an outage from a mistake. What the drivers raise when a database is away becomes a `DatabaseUnavailableError`, and every other error stays what it is. The client gets a 503 with one sentence, "The server cannot reach one of its databases right now". It does not say which one, because that is nobody's business outside. The log does, in a single line without a traceback, since there is no mistake in the code to look for.

The page puts that sentence in front of what follows from it (`withReason` in `types/api.ts`): the chats will be loaded again until it works, or somebody has to try again themselves. All requests go past the cache of the browser (`cache: 'no-store'` in `lib/api-client.ts`). In there, two questions with the same address take turns, and the second would start its own wait only after the first has been given up.

SurrealDB needs a little more, because all requests share one connection. If it is lost, everybody who needs it waits for the same attempt to connect, instead of making one each.

An open socket stays open during an outage, and `keep_alive` looks the session up again the next time. A new socket is closed with 1013, and the browser comes back after a pause that grows. What happens to the things that are on their way depends on what they are:

- **A message** is refused with `processing_error` and the same sentence, so it says NOT SENT. TRY AGAIN. Sometimes the database has stored it and only the answer is missing. That does no harm, because the next attempt has the same `temp_id` and is recognized. If you discard such a message instead, it comes back with the history as one that cannot be read, because only your browser had the text.
- **The messages behind it** would each wait for 5 seconds of their own, because those of one socket are handled one after the other. So after a failure, nothing at all is asked for a chat message for half a second (`DATABASE_PAUSE_SECONDS`), whichever database was away. Whatever has piled up by then is refused at once, and does not count for the limit of 60 messages a minute. This is the `Pause` from `core/outage.py`, and `route_message` in `websocket_service.py` puts it in front of the first question. In front of PostgreSQL alone, it would be of no use when SurrealDB is slow. A message asks SurrealDB first, and by the time it got to PostgreSQL, the half second would be over. If PostgreSQL is frozen, six messages that were written together are all refused after about 7 seconds, 5 for the question that gets no answer and 2 for closing its connection.
- **The first messages to a new contact** already wait for each other in the browser. Each of them needs the prekey bundle, and only one at a time can ask for it, because that happens under the lock of this contact. If each of them asked again, all these waits would add up. So `meetingWith` in `crypto-service.ts` remembers the last failure for a contact, and a message that was written before it fails with it. However many there are, the server is asked once, and they all say NOT SENT at the same moment. A pause on the server would not do here. The next request only comes when the answer to the one before has crossed the network, and on a slow connection the half second is over by then. Other HTTP requests do not wait for each other.
- **A receipt or a typing notice** has no message that could say NOT SENT. The `processing_error` for it has no `temp_id`, so the browser only knows that something was lost. It treats that like a request that failed. After a pause of one second, or longer if it happens again and again, it loads everything once more, which repeats the receipts that the server does not have. It also announces again whether somebody is looking (`makeUpForLoss` in `chat.service.ts`). However long that goes on, the page says it only once. Every query to SurrealDB has the half second of pause as well, so here, too, whatever waits behind a failure is refused at once. One gap remains. If SurrealDB has stored a receipt and only the answer is missing, the server has it, so nobody repeats it, but nobody has told the sender either. That can happen to every receipt that SurrealDB is asked to store while it hangs. For each reader, that is about one every 5 seconds, so there can be several in a longer outage. The senders see that these messages were read when their page loads the chat again, at the latest with the next connection.
- **Presence** may be about somebody who has left. If Bob closes his last tab while SurrealDB hangs, he cannot say so a second time. So the server remembers what it could not announce, and does it after the next heartbeat of any open socket (`catch_up` in `presence_service.py`). Alice sees Bob as offline about 30 seconds after SurrealDB is back at the latest. The same goes for a tab that was opened during the outage and does not know yet who else is there.

### WebSocket Error Format

WebSocket errors are sent as JSON to the client:

```json
{
  "type": "error",
  "timestamp": "2026-01-15T10:30:00.123456Z",
  "error_code": "stale_identity",
  "error_message": "The recipient has new encryption keys",
  "details": { "temp_id": "temp-5b1e..." }
}
```

`details` is `null` when what was refused had no `temp_id`, as with receipts and typing notices. The error codes are:

| Code | Meaning |
|---|---|
| `invalid_message` | A field is missing or malformed. The message names the fields. |
| `unknown_type` | No such message type, or not a JSON object at all |
| `not_a_member` | The sender or the recipient is not in that room |
| `rate_limited` | More than 60 messages in a minute |
| `replaced_identity` | The sender has opened the account in another browser since. This one has to be reloaded before it can send again. |
| `stale_identity` | The recipient has published a new identity key. The client fetches it and warns, but does not send the text again by itself. |
| `processing_error` | Something failed on the server. If one of its databases is away, the message says so. |
| `max_connections` | This account already has 5 sockets open |

Two close codes from the range reserved for applications complete the picture: 4401 when there is no valid session, and 4403 when the page's origin is not allowed. The second is decided before the connection is accepted, so the browser only sees its request answered with HTTP 403. The third, 1013, is a standard one and means "try again later". It is used when a database is away and the session cannot be looked up.

---

## Extensibility

Where to add new features:

| What | Where | Steps |
|---|---|---|
| New API endpoint | `backend/app/api/` | 1. Create router in `api/new_feature.py`, with `current_user` as a dependency 2. Create service in `services/new_feature_service.py` 3. Register router in `factory.py` 4. Add the call to `frontend/src/lib/api-client.ts` |
| New database model | `backend/app/models/` | 1. Create model class inheriting `BaseDBModel` 2. Import it in `models/__init__.py`, which is where Alembic looks 3. `just migration "add my table"`, read the generated file, then `just migrate` |
| New kind of key or cipher | `frontend/src/crypto/` | 1. Wrap the primitive in `primitives.ts` 2. Put constants in `types/encryption.ts` 3. Use it from `x3dh.ts`, `double-ratchet.ts`, or `crypto-service.ts` |
| New data in the browser | `frontend/src/crypto/database.ts` | 1. Add the object store to `STORES` 2. Raise `DB_VERSION` and create the store in `onupgradeneeded` for existing databases too 3. Read and write through `transact` |
| New WebSocket message type | `backend/app/services/websocket_service.py` | 1. Add constant in `config.py` (WS_MESSAGE_TYPE_*) 2. Add a schema in `schemas/websocket.py` 3. Add a handler method and list it in `_handlers` 4. In the frontend, add the type to `types/websocket.ts`, its shape to `types/guards.ts`, and a case to `message-handlers.ts` |
| New SurrealDB table | `backend/app/core/surreal_manager.py` | 1. Add the table and its indexes to `SCHEMA` 2. Add query methods in `SurrealDBManager` 3. Add a response schema in `schemas/surreal.py` |

---

## Limitations

These are known architectural limitations, not bugs:

1. **One browser per account.** Each account has a single identity. A second browser creates its own and replaces the published one. New messages are then encrypted for it, and the server refuses anything the first browser tries to send. When the first one loads the app again, it takes over in turn, but whatever was sent in between stays unreadable there. Contacts see a changed safety number each time. Real multi-device support needs an identity per device and a copy of every message for each of them.

2. **No group chat.** The Double Ratchet is a two-party protocol. Group chat encryption would require either Sender Keys (what Signal and WhatsApp use for groups, where each member hands the others a key for their own messages) or the MLS (Messaging Layer Security) protocol. Neither is implemented.

3. **No post-quantum key exchange.** X25519 is vulnerable to Shor's algorithm on a sufficiently powerful quantum computer. Migrating to a hybrid scheme (X25519 + ML-KEM) would future-proof the key exchange, at the cost of larger keys and more complexity.

4. **Metadata not protected.** The server knows who sends messages to whom, when, how frequently, and the approximate size of each message. Only the content is encrypted. Metadata protection would require techniques like onion routing, padding, or dummy traffic, all of which add significant complexity and performance cost.

5. **Messages do not expire.** Once a message is stored in SurrealDB, it stays there. There is no TTL and no "delete for everyone" feature. The owner of a conversation can delete it as a whole with `DELETE /rooms/{room_id}`, which removes its ciphertext from the server, but there is no button for it yet, and the copies in both browsers stay.

6. **Trust on first use.** The first identity the server hands out for a contact is accepted. So is the first person it names for a room, a username, or an account, and the first account it names for a passkey. If the keys change later, there is a warning, and a message that was on its way is held back, but nobody has to compare numbers before going on. If the person changes later, the chat is closed. If the account of the user changes, the session ends. But nothing checks the first time. There is one for every new contact and every new passkey, and for everybody again after signing out, in another browser, and in a browser that cleared the site's data. The app asks for persistent storage, but the browser decides. One that says no may clear it when the disk is nearly full, and Safari also when a site was not used for seven days of browsing. The history is gone then, too, but there is no warning. Comparing safety numbers is the only way to rule out that the first answer was already wrong.

7. **Honest messages can carry the mark, too.** Every message sent with other keys than the contact was using when it was opened is marked, because the client cannot tell a late one from a forged one. What was missed is normally opened in the order in which it was written, and then only the first message after a change is marked. Those that follow with the same keys are not, and whether these keys are right is for the warning and the safety number to settle. People will notice the mark in one case. They missed more than one page of messages (50), the contact changed browsers in that time, and they open the chat before their own browser has caught up with it. Then the newest page is opened first, and everything from before the change that is not on it is marked.

8. **Names are not proof.** Everybody can choose any display name, so the client shows the username next to it. A stranger can open a new chat as "Bob", but the username beside it is theirs. The client refuses usernames that no account can have, such as "Bob" with a capital letter or one with a letter from another alphabet. Look-alikes made of allowed characters are up to the reader. "b0b" and "bobb" are proper usernames, and anybody can register them. The safety number is the check. It is made of user ids and keys, and no name goes into it.

9. **Signals are the server's word.** The check marks for stored and read, typing notices, and who is online come from the server, and nothing proves them. A dishonest server can claim that Bob has read a message he never got.

10. **Unreadable messages stay unread.** A message that cannot be opened is never acknowledged, because a read receipt would tell the sender something that is not true. It keeps counting on the server, so the unread badge is back with every new connection until the chat is opened. Every start also loads such messages once more, in case they open this time. That takes a request for every 50 of them.

11. **One process, one machine.** Open sockets live in the memory of a single backend process, and the Docker Compose setup assumes all services run on one host. Scaling out means passing typing, presence, and receipts between processes first, for example through Redis.

---

## Key Files Reference

| What | Where |
|---|---|
| App factory | `backend/app/factory.py` |
| Lifespan (connections, delivery task) | `backend/app/factory.py` (`lifespan`) |
| Settings + server constants | `backend/app/config.py` |
| Auth dependency | `backend/app/core/dependencies.py` (`current_user`) |
| Session helpers | `backend/app/core/dependencies.py` (`issue_session`, `revoke_session`, `user_for_session`) |
| WebAuthn manager | `backend/app/core/passkey/passkey_manager.py` |
| Clone detection, user verification | `backend/app/core/passkey/passkey_manager.py` (`verify_authentication`) |
| Open sockets, outbox, heartbeat, presence per user | `backend/app/core/websocket_manager.py` |
| SurrealDB client | `backend/app/core/surreal_manager.py` |
| Redis client (sessions, challenges) | `backend/app/core/redis_manager.py` |
| Rate limiter (HTTP) | `backend/app/core/rate_limit.py` |
| Pace of a single socket | `backend/app/core/throttle.py` |
| Exception types | `backend/app/core/exceptions.py` |
| Exception handlers | `backend/app/core/exception_handlers.py` |
| Limits for a database that does not answer | `backend/app/core/outage.py` |
| Storing and delivering messages | `backend/app/services/message_service.py` (`send`, `deliver_forever`) |
| Public prekey storage + bundle lookup | `backend/app/services/prekey_service.py` |
| Auth service | `backend/app/services/auth_service.py` |
| Presence | `backend/app/services/presence_service.py` |
| WS message router | `backend/app/services/websocket_service.py` |
| Auth endpoints (incl. `/auth/me`, `/auth/logout`) | `backend/app/api/auth.py` |
| Encryption endpoints (own keys, bundles) | `backend/app/api/encryption.py` |
| Rooms and history | `backend/app/api/rooms.py` |
| WebSocket endpoint | `backend/app/api/websocket.py` |
| User model (with `webauthn_user_handle`) | `backend/app/models/User.py` |
| Credential model | `backend/app/models/Credential.py` |
| Identity public keys | `backend/app/models/IdentityKey.py` |
| Signed prekey publics | `backend/app/models/SignedPrekey.py` |
| One-time prekey publics | `backend/app/models/OneTimePrekey.py` |
| DB engine + sessions | `backend/app/models/Base.py` |
| Migrations | `backend/alembic/versions/` |
| Client crypto primitives | `frontend/src/crypto/primitives.ts` |
| What counts as one identity | `frontend/src/crypto/identity.ts` |
| Client X3DH | `frontend/src/crypto/x3dh.ts` |
| Client Double Ratchet | `frontend/src/crypto/double-ratchet.ts` |
| Client crypto orchestration | `frontend/src/crypto/crypto-service.ts` |
| Safety numbers | `frontend/src/crypto/safety-number.ts` |
| Client database | `frontend/src/crypto/database.ts` |
| Client key and session storage | `frontend/src/crypto/key-store.ts` |
| Client message storage | `frontend/src/crypto/message-store.ts` |
| Who belongs to a room, a username, and an account | `frontend/src/crypto/people-store.ts` |
| Who is signed in, and what leaves the memory with them | `frontend/src/services/session.service.ts` |
| Stores on the screen | `frontend/src/lib/use-store.ts` |
| Protocol constants | `frontend/src/types/encryption.ts` |
| What happens with every connection, and in which order | `frontend/src/services/chat.service.ts` (`loadEverything`) |
| Sending, receiving, history | `frontend/src/services/message.service.ts` |
| What is unread in which chat | `frontend/src/stores/room-list.store.ts` |
| What the tabs of an account tell each other | `frontend/src/services/tabs.ts` |
| Client WebSocket | `frontend/src/websocket/websocket-manager.ts` |
| nginx | `conf/nginx/` |
| Production compose | `compose.yml` |
| Development compose | `dev.compose.yml` |
