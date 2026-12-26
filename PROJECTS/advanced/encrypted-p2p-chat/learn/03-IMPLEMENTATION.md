# Implementation Guide

This document walks through every significant piece of the encrypted P2P chat, file by file, explaining not just what the code does but why each decision was made. If you want to build something like Signal from scratch, this is the map.

---

## File Structure Walkthrough

```
backend/
  app/
    api/
      auth.py                    # WebAuthn registration/login, session, user search
      encryption.py              # Your own public keys, prekey bundles of others
      rooms.py                   # Conversations and their encrypted history
      websocket.py               # WebSocket endpoint: origin, session, receive loop
    core/
      passkey/
        passkey_manager.py       # WebAuthn: options and verification
      dependencies.py            # current_user, issue_session, revoke_session
      websocket_manager.py       # Open sockets per user, heartbeat, session recheck
      surreal_manager.py         # SurrealDB: connection, all queries, the live feed
      redis_manager.py           # Redis: sessions, challenges
      rate_limit.py              # The slowapi limiter
      throttle.py                # Slows down a socket that talks too much
      exceptions.py              # Custom exception hierarchy
      exception_handlers.py      # FastAPI exception-to-HTTP mappings
      enums.py                   # Presence, room types, roles
    models/
      Base.py                    # SQLModel engine, async session maker
      User.py                    # User table (id, username, webauthn_user_handle, ...)
      Credential.py              # Passkey public key, sign_count, backup flags
      IdentityKey.py             # X25519 + Ed25519 identity public keys
      SignedPrekey.py            # Signed prekey publics + signature
      OneTimePrekey.py           # Single-use prekey publics (is_used flag)
    schemas/
      auth.py                    # Registration, login, user search
      websocket.py               # Everything that travels over the socket
      surreal.py                 # SurrealDB documents
      rooms.py                   # Room operations
      common.py                  # Root and health responses
    services/
      auth_service.py            # Registration, sign-in, search
      prekey_service.py          # Publishing keys, handing out bundles
      message_service.py         # Stores ciphertext, delivers it, read receipts
      websocket_service.py       # Validates and routes client messages, rate cap
      presence_service.py        # Tells contacts who is online
    config.py                    # All constants + Settings (env vars)
    factory.py                   # FastAPI app factory with lifespan
    main.py                      # Uvicorn entry point

frontend/
  src/
    crypto/
      primitives.ts              # Low-level WebCrypto: X25519, Ed25519, AES-GCM, HKDF, HMAC
      identity.ts                # A person's two public keys, treated as one identity
      x3dh.ts                    # X3DH: generate keys, initiate, receive
      double-ratchet.ts          # Double Ratchet: init, encrypt, decrypt, serialize
      crypto-service.ts          # Orchestrator: accounts, sessions, key upkeep, locking
      safety-number.ts           # The number two people compare
      database.ts                # One IndexedDB database per account, transactions
      key-store.ts               # Identity, prekeys, contacts with their sessions
      message-store.ts           # Message text, saved with the ratchet that opened it
      people-store.ts            # Who belongs to a room, a username, and an account
    websocket/
      websocket-manager.ts       # WS connection, reconnect, heartbeat, send queue
      message-handlers.ts        # Dispatch incoming WS messages
    services/
      auth.service.ts            # WebAuthn browser API calls, sign-out
      chat.service.ts            # Starts and stops everything a chat needs
      message.service.ts         # Send, receive, confirm, retry, history
      room.service.ts            # Load rooms, open a conversation, check who is in it
      session.service.ts         # Who is signed in, clears the memory when that ends
    stores/
      auth.store.ts              # Current user, and which passkey opened which account
      messages.store.ts          # Message list per room, sorted by time
      rooms.store.ts             # Room list, active room, unread counts
      presence.store.ts          # Online status per user
      typing.store.ts            # Typing indicator state
      ui.store.ts                # UI state (sidebar open, modals, toasts)
      settings.store.ts          # User preferences
    components/
      Auth/                      # AuthCard, AuthForm, PasskeyButton
      Chat/                      # MessageList, ChatInput, SafetyNumber, etc.
      Layout/                    # AppShell, Sidebar, Header, ConfirmLogout, ProtectedRoute
      UI/                        # Button, Modal, Input, Tooltip, etc.
    pages/
      Chat.tsx                   # Main chat page
      Login.tsx                  # Login page
      Register.tsx               # Registration page
      Home.tsx                   # Landing page
      NotFound.tsx               # 404
    types/
      encryption.ts              # Crypto structures and the protocol constants
      chat.ts                    # Message and room types
      websocket.ts               # WS message types
      auth.ts                    # Auth types
      guards.ts                  # Runtime checks for WS messages
      api.ts                     # API error type
      components.ts              # Component prop types
      index.ts                   # Re-exports
    lib/
      api-client.ts              # HTTP client for REST endpoints
      base64.ts                  # Base64url helpers
      people.ts                  # Comparing people, possible usernames, names for the screen
      use-store.ts               # Shows a store on the screen
      validators.ts              # Input validation
      date.ts                    # Date formatting
    config.ts                    # Frontend constants (URLs, limits, timeouts)
```

---

## Building the X3DH Key Exchange

X3DH (Extended Triple Diffie-Hellman) solves a specific problem: Alice wants to send Bob an encrypted message, but Bob is offline. They have never communicated before. There is no way to do a live handshake. X3DH lets Alice compute a shared secret using Bob's pre-published keys, so that when Bob comes back online, he can derive the same secret and decrypt everything Alice sent while he was away.

### Step 1: Key Generation

The foundation of X3DH is generating two types of identity keypairs per user. Here is `generateIdentityKeyPair` from `frontend/src/crypto/x3dh.ts`:

```typescript
export async function generateIdentityKeyPair(): Promise<IdentityKeyPair> {
  const x25519 = await generateX25519KeyPair()
  const ed25519 = await generateEd25519KeyPair()

  return {
    x25519_public: bytesToBase64(await exportPublicKey(x25519.publicKey)),
    x25519_private: bytesToBase64(await exportPrivateKey(x25519.privateKey)),
    ed25519_public: bytesToBase64(await exportPublicKey(ed25519.publicKey)),
    ed25519_private: bytesToBase64(await exportPrivateKey(ed25519.privateKey)),
  }
}
```

It runs once, when an account opens the chat for the first time in this browser. The result is saved in IndexedDB, and only the two public halves are ever uploaded.

**Why SPKI and PKCS#8 encoding?** An X25519 or Ed25519 key is 32 bytes, and WebCrypto can export public keys in that raw form. It refuses to do that for private keys. Their standard binary format is PKCS#8, a wrapper that adds 16 bytes saying which algorithm the key belongs to. This project uses the matching wrapper, SPKI, for public keys too, which adds 12 bytes. That is a small price for a useful property: a key that names its own algorithm cannot be imported as the wrong kind. An Ed25519 key handed to `importX25519PublicKey` fails right away instead of producing nonsense later.

**Why base64url?** The keys need to travel through JSON (over HTTP and WebSocket) and get stored in PostgreSQL text columns. Hex encoding doubles the size (44 bytes becomes 88 characters). Base64 needs 59, and base64url uses `-` and `_` instead of `+` and `/`, which are safe in URLs, JSON, and query parameters without escaping. `bytesToBase64` and `base64ToBytes` in `primitives.ts` use the helpers in `lib/base64.ts` that WebAuthn needs anyway.

**Why two key types (X25519 and Ed25519)?** X25519 is a Diffie-Hellman function. It takes two keys and produces a shared secret. That is what you need for the actual key agreement. But X25519 cannot produce signatures. Ed25519 is a signature algorithm on the same underlying curve, so key generation is equally fast. The Ed25519 key signs the signed prekey, so that a prekey swapped on its own is noticed. Signal does both jobs with a single key and a scheme called XEdDSA, which converts between the two forms. WebCrypto has no XEdDSA, and writing it by hand would mean implementing curve arithmetic in JavaScript. Two standard keys are simpler. The cost is that nothing ties the two together by itself, so the code has to.

**One identity, two keys.** `frontend/src/crypto/identity.ts` is where that happens. Whatever has to stand for a person uses both public keys, and gets them from here:

```typescript
export function identityBytes(identity: PublicIdentity): Uint8Array {
  return concatBytes(
    base64ToBytes(identity.identity_key),
    base64ToBytes(identity.identity_key_ed25519)
  )
}
```

The associated data of every message and the safety number are both built from `identityBytes`. If either of them used only the X25519 key, a malicious server could swap the signing key, sign a prekey of its own with it, and nobody would notice. `isSameIdentity` in the same file compares two identities by both keys, and decides whether a contact has changed. It compares the same bytes that go into the safety number, and not the text the server sent. So a warning about new keys appears exactly when the number changes.

**Why are the keys extractable?** `generateX25519KeyPair` in `primitives.ts` asks WebCrypto for extractable keys, because this project writes keys to IndexedDB as text. IndexedDB can also store the key objects themselves, and then a private key can be marked non-extractable: scripts can use it but never copy it out. That is a real improvement against some attacks, and it is not made here. A malicious script could still use such a key for as long as the page is open, which is why the content security policy matters more.

### Step 2: Signed Prekey Creation

The Signed Prekey (SPK) is a semi-static X25519 key that gets rotated every 48 hours. Here is `generateSignedPreKey` from `frontend/src/crypto/x3dh.ts`:

```typescript
export async function generateSignedPreKey(
  identityPrivateKey: string
): Promise<SignedPreKey> {
  const keyPair = await generateX25519KeyPair()
  const publicKey = await exportPublicKey(keyPair.publicKey)
  const signingKey = await importEd25519PrivateKey(
    base64ToBytes(identityPrivateKey)
  )
  const now = Date.now()

  return {
    public_key: bytesToBase64(publicKey),
    private_key: bytesToBase64(await exportPrivateKey(keyPair.privateKey)),
    signature: bytesToBase64(await ed25519Sign(signingKey, publicKey)),
    created_at: new Date(now).toISOString(),
    expires_at: new Date(
      now + SIGNED_PREKEY_ROTATION_HOURS * MS_PER_HOUR
    ).toISOString(),
  }
}
```

**What does the signature prove?** It proves exactly one thing: "The entity controlling this Ed25519 private key chose to sign this specific SPK public key." When Alice fetches Bob's prekey bundle, she verifies this signature before performing the DH operations. A prekey that was replaced on its own fails the check.

**What does it not prove?** That the Ed25519 key is Bob's. It came from the same server in the same bundle. The X25519 key that authenticates Bob, through DH2, came from there too. The way to check both is the safety number.

**Who decides when to rotate?** The client. `currentSignedPreKey` in `crypto-service.ts` runs when the app loads and once an hour while it stays open. It deletes private keys that expired more than 30 days ago, returns the newest signed prekey if it is still valid, and makes a new one otherwise:

```typescript
    const preKeys = await getSignedPreKeys()
    const retiredBefore = new Date(
      Date.now() - SIGNED_PREKEY_RETENTION_DAYS * MS_PER_DAY
    ).toISOString()
    await deleteSignedPreKeys(
      preKeys.filter(({ expires_at }) => expires_at < retiredBefore)
    )

    if (preKeys.length > 0 && preKeys[0].expires_at > new Date().toISOString()) {
      return preKeys[0]
    }
    const fresh = await generateSignedPreKey(identity.ed25519_private)
    await saveSignedPreKey(fresh)
    return fresh
```

The 30 days are for messages in flight. Alice may have used the old prekey minutes before it was replaced, and Bob may only come online next week. The test "still reads a first message sent before the signed prekey rotated" covers that case.

### Step 3: Prekey Bundle Assembly

When Alice wants to message Bob, the server assembles Bob's prekey bundle. This happens in `get_prekey_bundle` in `backend/app/services/prekey_service.py`:

```python
        identity = await self._identity(session, user_id)
        if identity is None:
            raise InvalidDataError("User has not uploaded keys yet")

        signed = await self._active_signed_prekey(session, user_id)
        if signed is None:
            raise InvalidDataError("User has no active signed prekey")

        one_time = await self._spend_one_time_prekey(session, user_id)
        ...
        return PreKeyBundle(
            identity_key = identity.public_key,
            identity_key_ed25519 = identity.public_key_ed25519,
            signed_prekey = signed.public_key,
            signed_prekey_signature = signed.signature,
            one_time_prekey = one_time,
            issued_at = datetime.now(UTC),
        )
```

**What is `issued_at` for?** It says when this identity was the current one, by the same clock that dates the messages. Alice's client needs that to recognize a late message from an identity Bob has since replaced (see "Several Sessions per Contact").

**Why does the server never create keys itself?** If Bob's signed prekey is old, the server could be tempted to make a fresh one. It cannot, because a prekey has to be signed with Bob's private key, and it should not, because it would then know the private half. So it hands out the last one Bob published, even past its 48 hours, until Bob's own client replaces it.

**How is a one-time prekey used only once?** `_spend_one_time_prekey` takes it with a row lock:

```python
        result = await session.exec(
            select(OneTimePrekey).where(
                col(OneTimePrekey.user_id) == user_id,
                col(OneTimePrekey.is_used).is_(False),
            ).order_by(col(OneTimePrekey.key_id)
                       ).limit(1).with_for_update(skip_locked = True)
        )
        prekey = result.one_or_none()
        if prekey is None:
            return None

        prekey.is_used = True
        await session.commit()
        return prekey.public_key
```

Without the lock, two people who contact Bob at the same moment could both read the same row before either of them marks it. With `skip_locked`, the second request does not even wait. It skips the row that is being taken and gets the next one. The test "simultaneous senders never share a one time prekey" sends 20 requests at once to a real PostgreSQL.

**Why does a used key stay in the table?** Because a client that did not see the response to its upload sends the same keys again. `_add_one_time_prekeys` ignores every key it has seen before, used or not. If it only looked at unused keys, a spent one would become available again, and two senders would share it.

**What happens if no OPK is available?** The protocol still works. The bundle has `one_time_prekey = None`, and the X3DH sender side computes three DH results instead of four. This gives slightly weaker forward secrecy for the first messages (it relies on the signed prekey not being compromised), but the Double Ratchet provides forward secrecy for all subsequent messages regardless. Bob's client makes this rare. When it loads, and every hour after that, it asks how many of its one-time prekeys are left, and `publishKeys` fills the supply back up to 100 (`DEFAULT_ONE_TIME_PREKEY_COUNT`) when fewer than 50 remain.

**What does the hourly check do differently?** It looks before it uploads. `maintainKeys` in `crypto-service.ts` runs on a timer set by `startChat` (`KEY_UPKEEP_INTERVAL`):

```typescript
    await this.exclusively(account, 'account', async () => {
      const published = await api.encryption.getPublishedKeys()
      if (published.identity_key === account.identity.x25519_public) {
        await this.publishKeys(account.identity, published)
      }
    })
```

Loading the app means "I am using this browser now", so it may take the account over. A timer in a forgotten tab means nothing of the kind. If the user has signed in somewhere else since, the published identity is a different one, and this browser leaves it alone. It says so when the user next tries to write from it (see "When a Contact Has New Keys").

**Who may ask, and for whom?** `GET /encryption/prekey-bundle/{user_id}` needs a session and is limited to 30 calls per minute per client address, because anyone who can call it freely can drain a user's one-time prekeys. `POST /encryption/keys` has no user id at all. Its docstring says why: "The owner is the session's user and never a parameter. Whoever can publish keys for an account can read everything sent to it".

### Step 4: X3DH Sender Side

This is the core of the initial key agreement. Here are the DH operations from `initiateX3DH` in `frontend/src/crypto/x3dh.ts`:

```typescript
  const signatureValid = await verifySignedPreKey(
    bundle.identity_key_ed25519,
    bundle.signed_prekey,
    bundle.signed_prekey_signature
  )
  if (!signatureValid) {
    throw new Error('Invalid signed prekey signature')
  }

  const ephemeral = await generateX25519KeyPair()
  ...
  const dhResults = [
    await x25519DeriveSharedSecret(identityPrivate, peerSignedPreKey),
    await x25519DeriveSharedSecret(ephemeral.privateKey, peerIdentity),
    await x25519DeriveSharedSecret(ephemeral.privateKey, peerSignedPreKey),
  ]
  if (bundle.one_time_prekey !== null) {
    dhResults.push(
      await x25519DeriveSharedSecret(
        ephemeral.privateKey,
        await importX25519PublicKey(base64ToBytes(bundle.one_time_prekey))
      )
    )
  }
```

The signature check comes first. If verification fails, an error is thrown and the exchange aborts before any secret has been computed.

**Each DH operation explained:**

- **DH1 = IK_A with SPK_B.** Alice's long-term identity key with Bob's signed prekey. This authenticates Alice: besides Bob himself, only the real Alice can compute this value.
- **DH2 = EK_A with IK_B.** Alice's ephemeral key with Bob's identity key. This authenticates Bob: without his identity private key, nobody can finish the calculation on the other side.
- **DH3 = EK_A with SPK_B.** Alice's ephemeral key with Bob's signed prekey. This provides forward secrecy. Both halves are temporary, so once they are deleted, not even both identity keys together can recreate this value.
- **DH4 = EK_A with OPK_B** (optional). Alice's ephemeral key with Bob's one-time prekey. This strengthens forward secrecy, because the OPK's private half is deleted as soon as it was used, and it stops a recorded first message from being replayed.

Both sides end in the same function, `deriveSecret`:

```typescript
async function deriveSecret(
  dhResults: Uint8Array[],
  handshake: X3DHHeader,
  responder: PublicIdentity,
  names: X3DHNames
): Promise<X3DHSecret> {
  const written = [
    names.initiator,
    names.responder,
    handshake.identity_key,
    handshake.identity_key_ed25519,
    handshake.ephemeral_key,
    handshake.signed_prekey,
    handshake.one_time_prekey,
  ]
  return {
    shared_key: await hkdfDerive(
      concatBytes(X3DH_F_PREFIX, ...dhResults),
      EMPTY_SALT,
      X3DH_INFO,
      HKDF_OUTPUT_SIZE
    ),
    associated_data: concatBytes(
      identityBytes(handshake),
      identityBytes(responder),
      new TextEncoder().encode(JSON.stringify(written))
    ),
  }
}
```

**Why the 0xFF prefix?** `X3DH_F_PREFIX` is 32 bytes of `0xFF` in front of the DH results. The X3DH specification calls it F and uses it for domain separation from XEdDSA. No properly encoded key consists of thirty-two `0xFF` bytes, so this input can never be mistaken for one that Signal's signature scheme hashes with the same identity key. Here the signing key is separate, so nothing depends on it, but following the specification to the byte makes the result comparable with other implementations.

**Why salt of zeros?** The specification defines the salt as a string of zeros as long as the hash output. HKDF treats a missing salt the same way. The salt is fixed rather than random because both sides need to derive the same key without communicating the salt. If you used a random salt, you would need to transmit it, which adds complexity and message size for no security benefit here (the DH outputs already provide the randomness).

**Why info="X3DH"?** The `info` parameter in HKDF is a domain separation string. It ensures that the derived key is bound to this specific purpose. The Double Ratchet uses HKDF too, with the info string `DoubleRatchet`. Even if the same key material ever ended up in both, the results would be unrelated.

**Associated data: who Alice is, then who Bob is.** The two public keys of each, initiator first. The X3DH specification puts the identity keys here and allows other identifying information next to them, which is where the signing keys come in. This is not used during the handshake. The ratchet stores it and passes it to AES-GCM with every message (see "Message Encryption"). It binds each message to the two identities that performed the handshake. A message for one pair of identities never opens for another pair. And if the server changes one of Alice's keys in the handshake it passes on to Bob, his side computes different associated data, and the message does not open.

**Why are the usernames in there?** Because keys do not say whose they are. The server does. It could hand out Bob's keys as Mallory's. Alice would write to Mallory, and without the names, Bob would receive a perfectly valid message that was never meant for him. So both sides add both names. `meetPeer` takes the name of Alice's own account and the name the other person has in the chat. `answerHandshake` takes the name the sender has in the chat and the name of the account it runs in. If the two sides do not mean the same two people, the tag does not match. The test "ties the session to the names, not to another %s" tries another sender, another recipient, and both the wrong way around. "Associated Data" in `01-CONCEPTS.md` describes the attack behind this.

**Why is the handshake in there as well, and as text?** Because the calculation above is more forgiving than it looks. `atob` decodes several spellings of a key to the same bytes. X25519 ignores the top bit of a public key. And every public key has a few others that lead to the same secrets, for example the one that has 1/u where the original has u. A server could swap Alice's ephemeral key for any of these, and `shared_key` would come out the same. Bob would take it for a new handshake, although it is an old one in disguise. The text settles that. If anything in it is written differently, the associated data is different, and the tag does not match. RFC 7748 warns about this property of the curve in section 7. The test "ties the session to the handshake as it was written" changes each of the five keys in turn.

### Step 5: X3DH Receiver Side

The receiver-side logic is `receiveX3DH` in the same file. The operations are mirrored:

```typescript
  const dhResults = [
    await x25519DeriveSharedSecret(signedPreKeyPrivate, senderIdentity),
    await x25519DeriveSharedSecret(identityPrivate, senderEphemeral),
    await x25519DeriveSharedSecret(signedPreKeyPrivate, senderEphemeral),
  ]
  if (oneTimePreKey !== null) {
    dhResults.push(
      await x25519DeriveSharedSecret(
        await importX25519PrivateKey(base64ToBytes(oneTimePreKey.private_key)),
        senderEphemeral
      )
    )
  }

  return await deriveSecret(
    dhResults,
    handshake,
    publicIdentityOf(identity),
    names
  )
```

This works because of how Diffie-Hellman is defined: combining A's private key with B's public key gives the same result as combining B's private key with A's public key. Both sides compute the same 32-byte DH outputs, concatenate them in the same order, and derive the same shared key through the same HKDF parameters.

Look at the last call. `handshake` is what Alice sent, so her identity comes first and Bob's own second, the same order she used. Order matters. If Bob put his own key first, the associated data would not match and decryption would fail.

On Alice's side, `initiateX3DH` puts the handshake together once, passes it to `deriveSecret`, and returns the same object for sending. What is sent and what is authenticated can therefore never drift apart.

### Common Mistakes

**BAD: Using random salt in HKDF**

```typescript
// WRONG: sender and receiver derive different keys
const salt = crypto.getRandomValues(new Uint8Array(32))
const sharedKey = await hkdfDerive(keyMaterial, salt, X3DH_INFO)
```

If you use a random salt, the sender and receiver will derive different shared keys. The sender would need to transmit the salt alongside the ephemeral key, and at that point you have added complexity for no security gain since the DH outputs already provide the randomness.

**BAD: Forgetting to verify signed prekey signature**

```typescript
// WRONG: accepts whatever prekey the server sends
const ephemeral = await generateX25519KeyPair()
const dh1 = await x25519DeriveSharedSecret(identityPrivate, peerSignedPreKey)
```

Without signature verification, a malicious server can hand out a signed prekey of its own. It cannot read the messages, because DH2 still needs Bob's identity key. But it now knows every other ingredient. If Bob's identity key leaks one day, the server can go back and decrypt what it recorded. The X3DH specification calls this a weak forward secrecy attack, and the signature is there to prevent it.

**BAD: Handing out a one-time prekey without a lock**

```python
# WRONG: two requests can read the same row before either one marks it
prekey = (await session.exec(select(OneTimePrekey).where(...))).first()
prekey.is_used = True
await session.commit()
```

If two conversations use the same OPK, Bob deletes its private half when he opens the first one, and the second one can never be opened. Tests that run one request at a time will not find this. It takes two people at the same moment.

**BAD: Letting one key stand for a person who has two**

```typescript
// WRONG: says nothing about the key that signed the prekey
const associatedData = concatBytes(
  base64ToBytes(alice.identity_key),
  base64ToBytes(bob.identity_key)
)
```

This looks right, because the X25519 key is the one X3DH authenticates with. But a server that replaces the signing key together with the signed prekey passes the signature check, and then nothing else complains: not the associated data, and not a safety number that is computed the same way. It cannot read messages with that, but it can do the attack described above. That is why both use `identityBytes`. The tests "differs when the server swaps only the signing key" and "is never built on a signing key the server wrote into a header" play the attacker.

### The HKDF Helper

`hkdfDerive` from `frontend/src/crypto/primitives.ts` is used by X3DH and by the ratchet:

```typescript
export async function hkdfDerive(
  inputKeyMaterial: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  outputLength: number = HKDF_OUTPUT_SIZE
): Promise<Uint8Array> {
  const baseKey = await subtle.importKey(
    'raw',
    source(inputKeyMaterial),
    'HKDF',
    false,
    ['deriveBits']
  )
  const derived = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: source(salt), info: source(info) },
    baseKey,
    outputLength * BITS_PER_BYTE
  )
  return new Uint8Array(derived)
}
```

The WebCrypto API's `subtle.deriveBits` with the `HKDF` algorithm handles the extract-then-expand steps internally. You provide the input key material, a salt, an info string, and the desired output length in bits (not bytes, which is why `outputLength * BITS_PER_BYTE` appears). The `importKey` call with `'HKDF'` wraps the raw bytes in a key object that is good for derivation and nothing else.

**What is `source`?** A one-line helper that every function in this file uses to hand bytes to WebCrypto:

```typescript
function source(bytes: Uint8Array): BufferSource {
  return bytes as Uint8Array<ArrayBuffer>
}
```

It returns the array unchanged. Only the type is different, because WebCrypto does not accept memory that is shared between threads and TypeScript wants to hear that this is not such memory. The tempting alternative is to pass `bytes.buffer`, which has the right type already. It is also wrong. A `Uint8Array` can be a window into a larger buffer, and `.buffer` is the whole buffer, so a function that is given 100 bytes of a file would quietly encrypt all of it.

---

## Building the Double Ratchet

The Double Ratchet provides ongoing forward secrecy and break-in recovery after the initial X3DH handshake. "Forward secrecy" means compromising the current key does not reveal past messages. "Break-in recovery" means that even if an attacker steals the current keys, future messages become unreadable once new DH ratchet steps occur.

### Initialization

The sender initializes via `initializeRatchetSender` in `frontend/src/crypto/double-ratchet.ts`:

```typescript
export async function initializeRatchetSender(
  sharedKey: Uint8Array,
  peerPublicKey: Uint8Array,
  associatedData: Uint8Array
): Promise<DoubleRatchetState> {
  const keyPair = await generateX25519KeyPair()
  const [rootKey, sendingChainKey] = await deriveRootAndChain(
    keyPair,
    peerPublicKey,
    sharedKey
  )

  return {
    associated_data: associatedData,
    root_key: rootKey,
    sending_chain_key: sendingChainKey,
    receiving_chain_key: null,
    dh_key_pair: keyPair,
    dh_public_key: await exportPublicKey(keyPair.publicKey),
    dh_peer_public_key: peerPublicKey,
    ...
  }
}
```

The receiver initializes via `initializeRatchetReceiver`:

```typescript
export async function initializeRatchetReceiver(
  sharedKey: Uint8Array,
  signedPreKeyPair: CryptoKeyPair,
  associatedData: Uint8Array
): Promise<DoubleRatchetState> {
  return {
    associated_data: associatedData,
    root_key: sharedKey,
    sending_chain_key: new Uint8Array(0),
    receiving_chain_key: null,
    dh_key_pair: signedPreKeyPair,
    dh_public_key: await exportPublicKey(signedPreKeyPair.publicKey),
    dh_peer_public_key: null,
    ...
  }
}
```

**Why does the sender do an extra DH step?** The sender generates a fresh DH keypair and immediately performs a DH exchange with Bob's SPK public key, which doubles as his first ratchet key. The output is mixed with the X3DH shared key to derive the first root key and sending chain key. This means the first message already has a DH ratchet contribution beyond the X3DH output. The receiver, by contrast, does not perform this step during initialization. It simply stores the X3DH shared key as the root key and waits for the first message, which will carry the sender's new DH public key and trigger the receiver's first ratchet step.

**Why does the state hold the associated data?** So that nobody can forget it. Encryption and decryption take it from the state themselves. A caller cannot leave it out or pass the wrong one.

### KDF Chain Operations

The root key chain derivation is `deriveRootAndChain` in the same file:

```typescript
  const derived = await hkdfDerive(
    sharedSecret,
    rootKey,
    RATCHET_INFO,
    KEY_LENGTH * 2
  )
  return [derived.slice(0, KEY_LENGTH), derived.slice(KEY_LENGTH)]
```

This is the root chain KDF, called KDF_RK in the specification. It runs twice for every DH ratchet step. The root key is used as the HKDF salt, and the fresh DH output is the input key material. HKDF produces 64 bytes, which are split in half: the first 32 bytes become the new root key, and the second 32 bytes become the new chain key. The root key never directly encrypts anything. It acts as a "master key" that seeds each new chain. Because the root key is updated with fresh DH output every ratchet step, even if an attacker compromises the current root key, a later ratchet step will incorporate a new DH output that the attacker does not know, and the root key will be "healed." This is the break-in recovery property.

`RATCHET_INFO` is the string `DoubleRatchet`. The specification asks for an application-specific value that is different from every other use of HKDF in the application.

The chain key derivation is `deriveMessageKey`:

```typescript
async function deriveMessageKey(chainKey: Uint8Array): Promise<{
  messageKey: Uint8Array
  nextChainKey: Uint8Array
}> {
  return {
    messageKey: await hmacSha256(chainKey, MESSAGE_KEY_BYTE),
    nextChainKey: await hmacSha256(chainKey, CHAIN_KEY_BYTE),
  }
}
```

**Why HMAC with 0x01 and 0x02?** The chain key needs to produce two outputs: the message key and the next chain key. Using HMAC with different single-byte constants is the simplest way to derive two independent values from one input. `MESSAGE_KEY_BYTE` is `0x01` and `CHAIN_KEY_BYTE` is `0x02`. The values are arbitrary (the specification gives exactly these as its example), but both sides must use the same ones, and they must differ, so the two HMAC outputs are cryptographically independent.

**What is the one-way property?** Given `nextChainKey = HMAC(chainKey, 0x02)`, you cannot compute `chainKey` from `nextChainKey`. HMAC is a one-way function. So an attacker who steals the current chain key cannot step backwards to earlier ones, and cannot derive message keys for messages that were already sent. This is forward secrecy within a single chain.

### The DH Ratchet Step

When a header brings a DH public key that is new, the conversation has changed direction. `performDHRatchet` advances the root chain twice:

```typescript
  const [receivingRoot, receivingChain] = await deriveRootAndChain(
    state.dh_key_pair,
    peerPublicKey,
    state.root_key
  )
  const nextKeyPair = await generateX25519KeyPair()
  const [sendingRoot, sendingChain] = await deriveRootAndChain(
    nextKeyPair,
    peerPublicKey,
    receivingRoot
  )

  state.root_key = sendingRoot
  state.receiving_chain_key = receivingChain
  state.sending_chain_key = sendingChain
  state.dh_key_pair = nextKeyPair
  state.dh_public_key = await exportPublicKey(nextKeyPair.publicKey)
  state.dh_peer_public_key = peerPublicKey
  state.previous_sending_chain_length = state.sending_message_number
  state.sending_message_number = 0
  state.receiving_message_number = 0
```

The first half uses the key pair the peer already knows about, and gives the chain to read their messages with. The second half uses a brand new pair and gives the chain for the next reply. The old private key is overwritten, and with it goes the ability to recompute the old chains.

### Message Encryption

Here is `encryptMessage` from `frontend/src/crypto/double-ratchet.ts`:

```typescript
export async function encryptMessage(
  state: DoubleRatchetState,
  plaintext: Uint8Array
): Promise<EncryptedMessage> {
  const { messageKey, nextChainKey } = await deriveMessageKey(
    state.sending_chain_key
  )
  const header: MessageHeader = {
    dh_public_key: bytesToBase64(state.dh_public_key),
    message_number: state.sending_message_number,
    previous_chain_length: state.previous_sending_chain_length,
  }
  const { ciphertext, nonce } = await aesGcmEncrypt(
    messageKey,
    plaintext,
    authenticatedData(state, header)
  )

  state.sending_chain_key = nextChainKey
  state.sending_message_number++
  return { ciphertext, nonce, header }
}
```

And `authenticatedData`, which decides what the tag covers besides the ciphertext:

```typescript
function authenticatedData(
  state: DoubleRatchetState,
  header: MessageHeader
): Uint8Array {
  const fields = [
    header.dh_public_key,
    header.message_number,
    header.previous_chain_length,
  ]
  return concatBytes(
    state.associated_data,
    new TextEncoder().encode(JSON.stringify(fields))
  )
}
```

**Why include dh_public_key in the header?** The recipient needs the sender's current DH public key to determine whether to perform a DH ratchet step. If the DH public key in the message header differs from the last known peer DH key, the recipient knows the sender has ratcheted, and the recipient must also ratchet to derive the correct receiving chain key. Without this header field, the recipient would have no way to know which chain to use.

**Why track message_number?** A single WebSocket delivers in order, but messages still get out of order: two tabs send at the same time, a message arrives live while the history is still loading, or the history shows the newest page first. Some numbers never arrive at all, because a message the server refused is encrypted again under a new one. If the recipient opens message 5 before message 3, it needs to know that messages 3 and 4 were skipped. The `message_number` tells the recipient exactly which position in the chain produced this message's key. The `previous_chain_length` tells the recipient how many messages were sent on the previous chain before the sender ratcheted, which is needed to save the keys of messages that are still missing from the old chain.

**Why authenticate the header?** The header travels in the clear, and the recipient acts on it. With the header in the associated data, changing a single digit makes the tag check fail. And because it is an array and not an object, both sides always produce the same bytes from the same values.

**Why is the state changed only at the end?** If `aesGcmEncrypt` threw, a state that had already moved would have lost a message number for nothing. The next section shows the same idea on the receiving side, where it matters much more.

### Message Decryption

`decryptMessage` never touches the real state until it knows the message is genuine:

```typescript
export async function decryptMessage(
  state: DoubleRatchetState,
  message: EncryptedMessage
): Promise<Uint8Array> {
  const next: DoubleRatchetState = {
    ...state,
    skipped_message_keys: new Map(state.skipped_message_keys),
  }
  const messageKey = await takeMessageKey(next, message.header)
  const plaintext = await aesGcmDecrypt(
    messageKey,
    message.ciphertext,
    message.nonce,
    authenticatedData(state, message.header)
  )

  Object.assign(state, next)
  return plaintext
}
```

The header decides which key to look for, and the header might be a lie. So the search happens on `next`, a copy. The byte arrays inside are shared with the original, which is safe because the ratchet never modifies an array in place and only ever replaces it. The map of skipped keys is modified in place, so it gets its own copy. If the tag does not verify, `aesGcmDecrypt` throws, `next` is garbage collected, and the conversation is exactly where it was.

`takeMessageKey` finds the key. It handles three distinct cases:

```typescript
  const skippedId = skippedKeyId(header.dh_public_key, header.message_number)
  const skippedKey = state.skipped_message_keys.get(skippedId)
  if (skippedKey !== undefined) {
    state.skipped_message_keys.delete(skippedId)
    return skippedKey
  }

  const peerKey = base64ToBytes(header.dh_public_key)
  const isNewPeerKey =
    state.dh_peer_public_key === null ||
    bytesToBase64(state.dh_peer_public_key) !== header.dh_public_key
  if (isNewPeerKey) {
    await skipMessageKeys(state, header.previous_chain_length)
    await performDHRatchet(state, peerKey)
  }
  await skipMessageKeys(state, header.message_number)
```

**Case 1: Skipped key hit.** The message key was already computed and stored during a previous skip operation. Take it out of the map and use it. This handles previously skipped messages arriving late.

**Case 2: New ratchet step.** The DH public key in the message header does not match the last known peer public key. This means the sender performed a DH ratchet step. The receiver must first store keys for any remaining messages on the old chain (up to `previous_chain_length`), then perform its own DH ratchet step to derive the new receiving chain key.

**Case 3: Same chain, skipped messages.** The message number is ahead of the current position. The receiver must advance the chain key, storing each intermediate message key, until it reaches the correct position.

After that, the function checks that the chain has really arrived at the right number. A message number from the past, a negative one, or one like 1.5 ends here with "No key is left for this message". This is also what refuses a message that is delivered a second time: its key was used and is gone.

### Out-of-Order Handling

The skip mechanism is `skipMessageKeys`:

```typescript
  if (until - state.receiving_message_number > MAX_SKIP_MESSAGE_KEYS) {
    throw new TooFarAheadError('Too many skipped messages')
  }

  const peerKey = bytesToBase64(state.dh_peer_public_key)
  while (state.receiving_message_number < until) {
    const { messageKey, nextChainKey } = await deriveMessageKey(
      state.receiving_chain_key
    )
    state.skipped_message_keys.set(
      skippedKeyId(peerKey, state.receiving_message_number),
      messageKey
    )
    state.receiving_chain_key = nextChainKey
    state.receiving_message_number++
  }

  for (const oldest of state.skipped_message_keys.keys()) {
    if (state.skipped_message_keys.size <= MAX_CACHED_MESSAGE_KEYS) break
    state.skipped_message_keys.delete(oldest)
  }
```

**MAX_SKIP_MESSAGE_KEYS = 1000** (`types/encryption.ts`). If an attacker sends a message claiming `message_number: 999999999`, the receiver would need to compute 999999999 HMAC operations to derive all the intermediate keys. That is a denial-of-service attack. The limit of 1000 means the receiver will reject any message that would require skipping more than 1000 positions.

Large gaps have an ordinary cause here, too. The history loads the newest 50 messages first, so somebody who comes back to 300 unread messages skips 250 keys at once and uses them up while scrolling back. That is what the limit has to leave room for.

**And after a longer absence?** Then the limit refuses genuine messages. It cannot tell a friend who wrote a lot from an attacker who made up a number, and it should not try. But unlike every other failure, this one has a remedy, which is why it has an error type of its own, `TooFarAheadError`. When a tag does not verify, opening other messages first does not help. When a message is too far ahead, it does. `catchUp` in `message.service.ts` does that before a page of history is shown:

```typescript
  let page = newest
  let waiting = await openInOrder(roomId, page.messages)

  while (waiting.length > 0 && !(await wasSearched(page))) {
    setCatchingUp(roomId, true)
    page = await api.rooms.getMessages(roomId, {
      limit: MESSAGE_PAGE_SIZE,
      before: page.messages.at(-1)?.created_at,
    })
    waiting = await openInOrder(roomId, [...waiting, ...page.messages])
  }

  while (waiting.length > 0) {
    const unreachable = waiting[waiting.length - 1]
    await storeUnlessKnown(asUnreadable(withoutText(unreachable)))
    waiting = await openInOrder(roomId, waiting)
  }
```

`openInOrder` opens messages from the oldest to the newest. At the first one that is too far ahead it stops, and returns that one with everything after it. These are the messages that are `waiting`. A message that is broken for some other reason holds nothing up and is skipped.

As long as something is waiting, the first loop fetches the page before and tries again from its oldest message on. On most pages, the very first attempt says that the gap began even earlier, so going back is cheap. Once the search has gone far enough, everything opens in one go, in the order it was written. The reader sees the newest page. What was opened on the way waits in IndexedDB until they scroll there. Until it is done, `setCatchingUp` has the chat say "LOADING WHAT YOU MISSED".

**Why not just ask the oldest message on each page?** Because a contact can have used more than one browser in the meantime, and each has a session of its own. If a page begins with messages from their phone, those may open right away, while the ones from their desk further down are still too far ahead. One message cannot speak for the others. The test "opens what was sent before and after %i messages from another browser" covers this.

**What if something is still waiting when the history ends?** Then nobody could have reached its number. The second loop stores the oldest of these messages as unreadable and tries the ones after it again, since they may be perfectly fine. `storeUnlessKnown` looks first whether the message is already there. Another tab may have read it a moment ago, and its text must not be lost.

A stored unreadable message has a second use. It proves that a search has already tried everything before it. `wasSearched` looks for one on the page, and if it finds one, the search ends there. Without that, a contact who sends nonsense could send your browser through the whole history with every message. As it is, the first one costs one search, and each one after it only the way back to the last. The test "searches the history once for messages whose numbers are made up" counts the pages.

**What about a message that arrives while this is going on?** It is too far ahead as well, and it is not on the page that is being loaded. `receiveMessage` shows it as unreadable for the moment and calls `loadLatestMessages` to load the open room again. If ten of them arrive, that must not turn into ten runs at once, so there is only one per room at a time:

```typescript
  const current = loading.get(roomId)
  if (current === undefined) {
    await startLoading(roomId)
    return
  }

  let next = queued.get(roomId)
  if (next === undefined) {
    const start = async (): Promise<void> => {
      if (queued.delete(roomId)) await startLoading(roomId)
    }
    next = current.then(start, start)
    queued.set(roomId, next)
  }
  await next
```

Whoever asks during a run gets one more run after it, and everyone who asks in the meantime shares that one. The test "opens what arrives while it is still catching up" has three messages arrive at once, and they cost one extra request between them.

**And if the server says that is too fast?** A long absence means many requests in a row, more than nginx allows in production. It answers those that come too fast with 429. That is not a failure, only a request to slow down. So `request` in `frontend/src/lib/api-client.ts` sends everything that only reads (`GET`) through `withPatience`:

```typescript
  for (let tries = 1; ; tries++) {
    const response = await ask()
    if (response.status !== TOO_MANY_REQUESTS || tries === RATE_LIMIT_TRIES) {
      return response
    }
    await new Promise((resolve) => setTimeout(resolve, RATE_LIMIT_DELAY))
  }
```

It waits a second and asks again, and gives up after 10 tries. Any other answer is returned right away, because waiting would not change it.

**MAX_CACHED_MESSAGE_KEYS = 2000** (`types/encryption.ts`). Even with the skip limit, many small gaps would slowly pile up. The cache limit prevents unbounded growth. When the cache is over the limit, the oldest entries are removed (a JavaScript `Map` remembers the order in which entries were added). Oldest entries are the ones most likely to be genuinely lost: if a message has not arrived after 2000 other skipped keys were stored, it is probably never coming.

### Saving the Ratchet

`serializeRatchetState` turns the state into plain strings and numbers, and `deserializeRatchetState` brings it back, including the `CryptoKey` objects. The ratchet is loaded from IndexedDB before every operation and written back after it. There is deliberately no copy kept in memory between operations. Another tab may have moved the ratchet in the meantime, and a stale copy would reuse message keys.

### Common Mistakes

**Changing the state before the message has authenticated.** The most natural way to write decryption is: find the key, advance the chain, decrypt. It passes every test that sends genuine messages. Then a single damaged or forged message arrives, the chain moves, the decryption fails, and every later message in the conversation fails with it. Work on a copy, or do not commit until the tag has verified.

**Not checking max skip (DoS via huge message number gaps).** Without the check against `MAX_SKIP_MESSAGE_KEYS`, an attacker can force the receiver to compute millions of HMAC operations by sending a single message with a large message number. The CPU cost is linear in the gap size.

**Not evicting old skipped keys (memory exhaustion).** Without eviction, `skipped_message_keys` grows without bound, and because it is part of the saved state, so does every write to IndexedDB.

**Reusing nonces (catastrophic for AES-GCM).** AES-GCM uses a 12-byte nonce. If the same nonce is used twice with the same key, an attacker can XOR the two ciphertexts to eliminate the keystream, which reveals the XOR of the two plaintexts, and can forge messages. `aesGcmEncrypt` asks `getRandomValues` for a fresh random nonce every time. Since each message key is used exactly once (each chain key advances after derivation), and each message gets a random nonce, two things would have to go wrong at once. But if someone modified the code to reuse message keys, the random nonce would be the only defense, and with 12 random bytes, collisions become likely after about 2^48 messages under the same key.

---

## Building WebAuthn Authentication

### Registration Flow

Registration options come from `generate_registration_options` in `backend/app/core/passkey/passkey_manager.py`:

```python
        challenge = secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES)

        options = generate_registration_options(
            rp_id = self.rp_id,
            rp_name = self.rp_name,
            user_id = user_id,
            user_name = username,
            user_display_name = display_name,
            challenge = challenge,
            attestation = AttestationConveyancePreference.NONE,
            authenticator_selection = AuthenticatorSelectionCriteria(
                resident_key = ResidentKeyRequirement.REQUIRED,
                user_verification = UserVerificationRequirement.REQUIRED,
            ),
        )
```

**ResidentKeyRequirement.REQUIRED** means the authenticator must store the credential so that it can find it by itself (a "discoverable credential" or "passkey"). This allows usernameless login: the user just taps their security key or uses biometrics, and the authenticator presents the credential without the user typing a username. Without REQUIRED, the server might need to provide a credential ID hint during authentication, which means the user must provide their username first.

**UserVerificationRequirement.REQUIRED** asks for a PIN or biometric. The passkey is the only factor here, so somebody who finds a security key on a desk must not be able to sign in with it.

**Challenge generation** uses `secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES)`, 32 bytes from the operating system's secure generator. The challenge must be unpredictable to prevent replay attacks. It is stored in Redis for 600 seconds (`WEBAUTHN_CHALLENGE_TTL_SECONDS`), together with the username, the display name, and the user handle it was issued for. The key in Redis is the challenge itself. If it were the username, anyone could cancel your registration by starting one with the same name.

**Verification** in `verify_registration` calls `verify_registration_response` from py_webauthn:

```python
        parsed = parse_registration_credential_json(credential)
        verified = verify_registration_response(
            credential = parsed,
            expected_challenge = expected_challenge,
            expected_rp_id = self.rp_id,
            expected_origin = self.rp_origin,
            require_user_verification = True,
        )
```

This checks that the challenge, the site, and the origin match, and that the authenticator says it verified its user. The last one is easy to miss. The option in `generate_registration_options` is only a wish that a modified client can ignore, and the library does not insist on it unless you pass `require_user_verification = True`. The `expected_origin` check ensures the registration happened from the legitimate frontend, not a phishing page on a different domain. There is no attestation signature to check, because the server asked for none (`AttestationConveyancePreference.NONE`): it does not care which make of authenticator you use.

**Why parse the response separately?** For one more field, `transports`. The browser knows how it reached the authenticator (over USB, on a phone, built into the device) and says so, but the library does not pass it on. It is stored with the credential, and `to_descriptor` in `models/Credential.py` puts it into the options when somebody signs in by name:

```python
        return PublicKeyCredentialDescriptor(
            id = base64url_to_bytes(self.credential_id),
            transports = [
                AuthenticatorTransport(name) for name in self.transports.split(",")
            ] if self.transports else None,
        )
```

With that, the browser can ask for the security key right away instead of offering every method there is. It is a hint and nothing more. The authenticator does not sign it, so nothing about security depends on it.

`complete_registration` in `auth_service.py` then saves the user and the credential in one transaction. If the credential cannot be saved, there is no user either. An account without a passkey could never be signed in to, and its name would be taken forever.

### Authentication Flow

Authentication follows the same challenge-response pattern: `begin_authentication` issues a challenge, the client's authenticator signs it with its private key, and `complete_authentication` verifies the result.

**Why challenge-response?** Without a fresh challenge, an attacker who intercepts one authentication response could replay it forever. The challenge ensures each authentication is unique. The authenticator signs the challenge (along with other data like the site and the origin) with its private key. The server verifies the signature using the stored public key. Even if the signed response is intercepted, it cannot be reused, because `take_authentication_challenge` deletes the challenge from Redis before the signature is even looked at, and the second attempt finds nothing.

**How does the server know which challenge to look up?** It reads it from the response, in `_challenge_in`. That looks backwards: the server takes the client's word for the challenge. It is fine, because the value is only used to find a pending request. If it was never issued, or was already used, Redis does not have it and the request ends. Whether it was really signed is checked afterwards by the library.

**Why check origin?** The origin check (`expected_origin = self.rp_origin`) prevents credential phishing. The browser writes the page's real origin into the data that gets signed, and a page cannot change that. If an attacker sets up a fake site at `evil-chat.com`, the browser will not offer the passkey there in the first place, and any signature made there would name `evil-chat.com`. The real server only accepts its own origin, `http://localhost:38180` by default, so such a response is worthless.

After verification, `record_sign_in` saves the new counter, and `issue_session` in `core/dependencies.py` sets the session cookie:

```python
    token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    await redis_manager.create_session(
        token = token,
        user_id = str(user.id),
        ttl = SESSION_TTL_SECONDS,
    )
    response.set_cookie(
        key = SESSION_COOKIE_NAME,
        value = token,
        max_age = SESSION_TTL_SECONDS,
        httponly = True,
        secure = settings.is_production,
        samesite = "lax",
        path = "/",
    )
```

`httponly` keeps scripts from reading the token, `secure` keeps it off unencrypted connections in production, and `samesite` keeps other websites from using it in their requests.

### Clone Detection

`verify_authentication` passes the counter from the last sign-in to the library as `credential_current_sign_count`. py_webauthn refuses the response when either counter is above zero and the new one is not greater than the stored one. The test "a counter that does not move forward is refused" checks that the project relies on something that is really there.

**What cloning means.** If someone physically copies a hardware security key (or extracts the private key from a software authenticator), both the original and the clone have the same credential. Each has its own signature counter starting from the same value. When the original authenticates, its counter increments to N+1. When the clone authenticates, its counter also increments, but from N, producing N+1 again. If the server sees a counter that is less than or equal to the last recorded counter, it knows two devices are using the same credential.

**Why the counter must increase.** Each authentication increments the counter by at least 1. If the server stored counter=5 and the next authentication reports counter=4, something is wrong. Either the counter rolled back (impossible in a correct implementation) or a different device with an older counter value is being used.

**Edge case with counters at 0.** Many authenticators, particularly those that sync passkeys between devices, always report counter=0. When both the stored and the new value are 0, the check passes. This means clone detection is not available for those authenticators, but rejecting them would lock out a large portion of users.

---

## Building the WebSocket Layer

### Connection Management

The endpoint is `websocket_endpoint` in `backend/app/api/websocket.py`:

```python
    if websocket.headers.get("origin") not in settings.allowed_origins:
        await websocket.close(code = WS_CLOSE_FORBIDDEN_ORIGIN)
        return

    await websocket.accept()
    token = websocket.cookies.get(SESSION_COOKIE_NAME, "")
    async with async_session_maker() as session:
        user = await user_for_session(session, token)
    if user is None:
        await websocket.close(
            code = WS_CLOSE_UNAUTHENTICATED,
            reason = "Not authenticated",
        )
        return
```

**Why check the Origin?** A browser sends cookies along with a WebSocket request from any page, and CORS does not apply. Without this check, a page on another site could connect with your session and receive your messages and act in your name. The name for this attack is cross-site WebSocket hijacking. A browser always sends the true origin, so comparing it is enough.

**Why accept before checking the session?** So that the client learns the reason. The close code of a connection that was never accepted does not reach JavaScript. `websocket-manager.ts` needs to tell 4401 ("sign in again") apart from a network problem ("try again in a second").

Accepted sockets are registered by `connect` in `backend/app/core/websocket_manager.py`, which says no when the user has too many:

```python
        user_id = connection.user_id
        if len(self.connections.get(user_id, [])) >= WS_MAX_CONNECTIONS_PER_USER:
            logger.warning("User %s is at the connection limit", user_id)
            return False

        self.connections.setdefault(user_id, []).append(connection)
        logger.info("User %s connected", user_id)
        return True
```

**Why per-user connection lists?** A user might have the chat open in several tabs. Each tab creates its own WebSocket connection. The `connections` dict maps a user id to a list, so when a message arrives for a user, it gets sent to all of their open connections.

**Why max 5?** `WS_MAX_CONNECTIONS_PER_USER = 5` (from `config.py`). Without a limit, a malicious client could open thousands of WebSocket connections and exhaust server memory. The specific number is configurable via environment variable. A client that hits the limit stops trying, because it knows from the error code that reconnecting will not help.

**Why heartbeat?** Two reasons. A connection with no traffic gets cut by proxies, so something has to be sent now and then. And a socket outlives the moment it was authorized. `keep_alive` looks the session up again every 30 seconds and closes the socket when it has expired or the account was deactivated. Signing out does not wait for that. `logout` closes the sockets of that session at once.

**How is a user's presence decided?** Every tab reports whether it is visible, and that is kept on its `Connection`. `presence_of` looks at all of them:

```python
        statuses = {
            connection.status
            for connection in self.connections.get(user_id, [])
        }
        return next(
            (status for status in PresenceStatus if status in statuses),
            PresenceStatus.OFFLINE,
        )
```

`PresenceStatus` lists online before away before offline, so the most present tab wins. A user with one tab in front of them and four hidden ones is online. The same function answers when a tab closes, which is why nothing has to remember who was the last one.

### One Slow Client

Sending a message to a socket looks harmless, but it can take forever. The operating system accepts data only as fast as the other side reads it. When a client stops reading, the buffers in between fill up, and the next write waits for room. If a loop that serves everybody does that write, everybody waits with it.

So `Connection.send` does not write. It only queues, which cannot block, and gives the message a deadline:

```python
    def _queue(self, message: BaseModel | CloseRequest) -> None:
        now = asyncio.get_running_loop().time()
        self.outbox.put_nowait((now + WS_SEND_TIMEOUT_SECONDS, message))
```

The writing is done by `transmit`, one task per connection:

```python
            while True:
                deadline, message = await self.outbox.get()
                async with asyncio.timeout_at(deadline):
                    if isinstance(message, CloseRequest):
                        await self.websocket.close(message.code, message.reason)
                        return
                    await self.websocket.send_json(message.model_dump(mode = "json"))
```

**Why a deadline?** Because nothing else in this process ends the wait. uvicorn pings each client and closes the connection if no answer comes, so it is tempting to leave the job to it. But closing first tries to deliver what is still in the buffer, and that is exactly what is stuck. With a ping timeout of one second and a client that does not read, `send` is still waiting many seconds later. In production, nginx is quicker and cuts such a client off after 10 seconds (`send_timeout`). The backend cannot know what stands in front of it, though. In development it is an nginx that waits for 60 seconds.

**Why does the clock start in the queue?** Imagine that every write got 30 seconds of its own, and a client that takes 20 seconds to accept one message while a new one arrives every second. No single write would ever be too slow, and the queue would grow by almost 60 messages a minute until the memory is full. Since the clock starts when a message is queued, this client is dropped as soon as one message has waited 30 seconds altogether. The deadline does more than detect dead connections. It is what keeps the queue from growing without end.

**Why is closing a message in the queue?** So that it stays in order. When a sixth tab is turned away, it should receive the `max_connections` error first and the close after it.

**Who notices that `transmit` has ended?** `_listen` in `api/websocket.py`. A client that stopped reading usually does not hang up either, so a loop that only waits for its next message would wait forever and keep its place among the user's five connections:

```python
        receiving = asyncio.create_task(connection.websocket.receive_text())
        await asyncio.wait(
            {receiving,
             transmitting},
            return_when = asyncio.FIRST_COMPLETED,
        )
        if not receiving.done():
            receiving.cancel()
            return
```

The test "a client that stops reading delays nobody and is dropped" has one of Bob's two tabs stop reading, and checks that the other one gets its message right away. "A client that reads slower than it is written to is dropped" covers the one that never stops completely.

### One Client That Never Stops Talking

The other direction needs a limit too. Nearly every message from a client makes the server query a database, and a single socket could keep it busy with nothing but typing events. So after every message, the loop in `_listen` may have to take a break before it reads the next one:

```python
        await websocket_service.route_message(connection, message)
        await connection.pace()
```

`pace` sleeps for as long as the connection's `Throttle` tells it to. This is all of its arithmetic, from `backend/app/core/throttle.py`:

```python
        self._paid_until = max(self._paid_until, now) + self._interval
        return max(0.0, self._paid_until - now - self._headroom)
```

Every message uses up a twentieth of a second (`_interval`, from `WS_MESSAGES_PER_SECOND`), and `_paid_until` adds these pieces up. A client that sends 40 messages at once has used up the next two seconds. It may run ahead of the clock by up to 100 messages (`WS_BURST`), which is 5 seconds and called `_headroom` in the code. After that, it has to wait for the clock to catch up. The `max` in the first line lets a client that was quiet start over from the present. It has the whole burst again, but it cannot save up for a bigger one.

**Why wait and not refuse?** Because a burst is often honest. Somebody who opens a chat full of unread messages sends a read receipt for each one on the page, 50 of them within a moment, and every one counts. A refusal would lose some, or force the client to keep track and repeat them. Waiting loses nothing. While the server is not reading, whatever the client sends waits on its own side.

**Is that the limit of 60 messages per minute?** No, that one is separate. `_take_send_slot` in `websocket_service.py` protects other people from being flooded, counts encrypted messages per user, and refuses. `Throttle` protects the server, counts everything on one socket, and only slows down.

The test "a client that keeps talking is slowed down and still heard" sends nine typing events at once, and checks that all nine arrive, only later.

### The Message Feed

New messages reach their recipients through one background task per process, `deliver_forever` in `backend/app/services/message_service.py`:

```python
        delivered_until = datetime.now(UTC)
        delivered: deque[str] = deque(maxlen = SURREAL_REPLAY_MEMORY)
        while True:
            try:
                async for message in surreal_db.new_messages(since = delivered_until -
                                                             SURREAL_REPLAY_OVERLAP):
                    if message.id in delivered:
                        continue
                    self._deliver(message)
                    delivered.append(message.id)
                    delivered_until = max(delivered_until, message.created_at)
            except DatabaseError as exc:
                logger.warning("Message feed interrupted, retrying: %s", exc)
            except Exception:
                logger.exception("Message feed failed, retrying")
            await asyncio.sleep(SURREAL_RECONNECT_SECONDS)
```

**SurrealDB pushes new messages to the server, server forwards to client. No polling needed.** `new_messages` in `surreal_manager.py` registers a live query and yields every message as it is stored. The server does not need to poll the database on a timer. When `create_message` writes a record, the live query fires, and `_deliver` wraps it in a WebSocket message and queues it for all of the recipient's open connections.

**Why one query for everybody?** The alternative is a live query per connected user, started and stopped as people come and go. This process has to look at every message for its own users anyway, and it finds their sockets with a dictionary lookup. One subscription is easier to reason about, and there is only one thing to restart when the database connection drops.

**What about messages stored while the connection was down?** `new_messages` starts the live query first and then asks for everything newer than `since`. In that order, a message can show up in both. In the other order, one could fall into the crack between them. Duplicates are easy to handle, a lost message is not. The loop above remembers the ids it has delivered, and the client knows every message by its id as well.

**Why does the replay start five seconds early?** `since` is a date, and a message is dated by `create_message` before it is stored. Suppose Alice's message is dated 12:00:00.100 and Carol's 12:00:00.200, but Carol's is stored first and delivered. If the connection drops in that moment, asking for everything after 12:00:00.200 would miss Alice's. Going back a little further (`SURREAL_REPLAY_OVERLAP`) covers the gap between dating and storing, and the remembered ids sort out the rest.

**Why wait on two things at once?** The SDK's live query simply goes quiet when the connection dies. So the loop in `new_messages` waits for the next message *or* for the task that reads from the connection to end, whichever comes first:

```python
                await asyncio.wait(
                    {upcoming,
                     reader},
                    return_when = asyncio.FIRST_COMPLETED,
                )
                if not upcoming.done():
                    raise DatabaseError("SurrealDB connection lost")
```

### Dead Connection Cleanup

Whoever sends a message never learns that a socket is dead. Queuing always works, and `transmit` ends quietly when it can no longer write:

```python
        except TimeoutError:
            logger.warning("Dropping a socket of %s that fell behind", self.user_id)
        except Exception as exc:
            logger.info("Could not reach a socket of %s: %s", self.user_id, exc)
```

Every socket has exactly one owner, the `websocket_endpoint` call that is reading from it. When the client hangs up, or when `transmit` has ended, `_listen` ends too, and the `finally` block cleans up:

```python
    finally:
        connection_manager.disconnect(connection)
        await presence_service.announce(user.id)
```

If senders cleaned up as well, two pieces of code would race to remove the same connection.

`announce` asks `presence_of` what is left. The user only goes offline when the last connection is removed. If they still have another tab open, it keeps working, and they are shown as online or away depending on that tab.

### Refusing Out Loud

`route_message` in `backend/app/services/websocket_service.py` answers every message it does not accept:

```python
        try:
            await self._dispatch(connection, kind, message)
        except RejectedMessageError as refusal:
            logger.warning("Refused a message from %s: %s", connection.user_id, refusal)
            connection.send_error(refusal.code, refusal.reason, temp_id)
        except Exception:
            logger.exception("Failed on a message from %s", connection.user_id)
            connection.send_error(
                "processing_error",
                "The server could not process that message",
                temp_id,
            )
```

The `temp_id` tells the client which message this is about. In a chat, silence is the worst possible error message: the sender sees their text on the screen and believes it was delivered.

---

## Building the Message Pipeline

### Server-Side Storage (Passthrough)

From `create_message` in `backend/app/core/surreal_manager.py`:

```python
        now = datetime.now(UTC).isoformat()
        record = _new_record("messages")
        content = {
            **message.model_dump(
                mode = "json",
                exclude = {"sender_identity",
                           "recipient_identity"},
            ),
            "sender_id":
            sender_id,
            "sender_username":
            sender_username,
            "created_at":
            now,
        }
```

The server stores encrypted data without any decryption capability. The `ciphertext`, `nonce`, and `header` fields arrive as text from the client and get stored as-is. What the server adds is what it knows for certain: who sent the message (from the session, not from the message) and when. The message and the new time of its room are written in one transaction.

Two fields are left out on purpose. `sender_identity` and `recipient_identity` are there for a check that happens before this function is called (see "When a Contact Has New Keys"). Once the message has passed it, nobody needs them again, so they are not kept.

The function first looks for a message with the same sender and `temp_id`, and returns that one if it exists. A client whose connection broke before the confirmation arrived can repeat the message without creating a second copy.

This is the correct E2E approach. Many "encrypted" chat systems encrypt on the server side, which means the server has the keys and could decrypt everything. Here, the encryption happens in `crypto-service.ts` in the browser, and the server is a dumb relay.

### Conversation Initialization

`encrypt` in `frontend/src/crypto/crypto-service.ts` looks for a record of the contact. If there is none, it calls `meetPeer`:

```typescript
    const bundle = await api.encryption.getPrekeyBundle(peer.user_id)
    const { handshake, ...secret } = await initiateX3DH(identity, bundle, {
      initiator: username,
      responder: peer.username,
    })
    const ratchet = await initializeRatchetSender(
      secret.shared_key,
      base64ToBytes(bundle.signed_prekey),
      secret.associated_data
    )

    const session: PeerSession = {
      id: handshake.ephemeral_key,
      identity_key: bundle.identity_key,
      identity_key_ed25519: bundle.identity_key_ed25519,
      ratchet: await serializeRatchetState(ratchet),
      handshake,
    }
```

This is the bridge between key exchange and ongoing encryption: fetch the bundle, perform X3DH, initialize the Double Ratchet with the result, and keep the handshake so that it can be sent along.

**Why does every message carry the handshake?** Bob needs it to create his side of the session, and the first message might be lost or arrive late. So Alice attaches it to every message until she can read one from Bob. At that point he evidently has the session, and `openWithSession` sets `handshake` to `null`. The Double Ratchet specification recommends this pattern.

On Bob's side, `answerHandshake` loads the private keys the handshake names, runs `receiveX3DH` with the name the sender has in this chat, then `initializeRatchetReceiver`, and returns a session. It refuses when the signed prekey is not in this browser ("This device does not have the key it was sent to") and when the one-time prekey is gone ("One-time prekey was already used"). A handshake that never had a one-time prekey passes both checks a second time. Another place stops that one, see "Opening a Message Exactly Once".

**Why is the session id the ephemeral key?** Alice's handshake repeats, so Bob has to recognize it. The ephemeral key is unique to one X3DH run. If Bob already has a session with that id, he uses it. He also ignores everything else in the repeated handshake. A server that writes a different identity into a later message changes nothing, because the session keeps the identity it was created with. And it cannot write one into the first message either, because the associated data would no longer match. The same goes for the ephemeral key. On its own, a public key would be a poor id, since a few others can take its place without anybody noticing. Here a different spelling or a stand-in would open nothing (see "Associated data" in Step 4).

### Several Sessions per Contact

A contact's record (`PeerRecord` in `types/encryption.ts`) holds a list of up to 5 sessions. The first in the list is the one used for sending. `open` tries to find the session a message belongs to: by its id when the message has a handshake, and otherwise by trying each one until the tag verifies. Trying is safe because a failed attempt changes nothing.

`withOpenedSession` decides the new order. The session the contact just used moves to the front, because it is the one they can certainly read. If Alice and Bob write to each other for the first time at the same moment, each creates a session, and both keep the two. As soon as one of them answers the other, they use the same one.

There is one exception. A message from an identity the contact has since replaced is opened, but its session does not move to the front. Otherwise the next reply would be encrypted for a browser the contact has left behind. The question is how to recognize such a message, because it may well be the first one that ever arrives from that identity:

```typescript
    const [current] = peer.sessions
    const others = peer.sessions.filter(({ id }) => id !== opened.id)
    const isReplaced =
      current !== undefined &&
      !isSameIdentity(current, opened) &&
      sentAt < peer.identity_seen_at
```

It comes from a different identity than the current one, and it was sent before the current one was last seen in use. `identity_seen_at` moves forward with every message from the current identity, and starts at `issued_at` when the client fetched a bundle. All of these times are the server's, so nobody's wrong clock can confuse the order.

**Is a date enough to decide this?** With an honest server it is. The server takes messages only from the browser whose identity it is publishing, and "When a Contact Has New Keys" below shows the check. Two browsers of one person can therefore never write at the same time, and the latest message always comes from the one that is in use.

**And if the server lies about the date?** Then it can pass off a message of its own as a late one from Bob. It would open without moving to the front, so there would be no warning, and the safety number would still match. The date is the server's word. The keys are not. So `open` compares the identity of every message with the one the contact was using until then:

```typescript
        from_other_keys:
          peer !== null && !isSameIdentity(peer.sessions[0], opened.session),
```

`peer` is the record from before this message. That makes a difference for the first message from a new browser. Its identity becomes the current one with this very message, and it is marked all the same. The next one is not. `MessageBubble.tsx` shows the mark as "SENT WITH OTHER KEYS THAN THIS CONTACT WAS USING. ASK THEM IN PERSON IF THEY WROTE THIS". "When a Contact Gets New Keys" in `01-CONCEPTS.md` explains why such a message is shown at all, which honest messages get the mark, and where it ends.

**What if a contact really goes back to an earlier browser?** Then their next message is later than anything from the browser they used in between. It opens with the old session, which is still in the list, that session moves to the front, and your reply goes to where they are. You get the warning again, because the current identity has changed, even though it is one you have seen before. The safety number shows it. As long as your own keys are still the same, it is the number from back then.

The test "follows them back to a browser they used before" plays this through: Bob writes from his desk, then from his phone, then from his desk again.

### One Tab at a Time

Every operation that moves a ratchet runs inside `exclusively`:

```typescript
    return await navigator.locks.request(`chat:${userId}:${resource}`, task)
```

A ratchet step is a read, a computation, and a write, with several `await`s in between. If two of them overlap, both read the same chain key and encrypt two messages with one message key. That is the one thing AES-GCM must never see, and it can happen with a fast double click or with two open tabs. The Web Locks API gives all tabs of a browser on the same origin one shared queue per name. The name contains the contact, so writing to Bob does not block reading from Carol.

### Opening a Message Exactly Once

A message can reach the same browser several times: every open tab gets it, and the history loads it again. Its key works once. `open` deals with that inside the lock:

```typescript
      const known = await getStoredMessage(sealed.id)
      if (known !== null) {
        const { sender_id, room_id } = known
        if (sender_id === peerId && room_id === sealed.room_id) return known
        throw new Error('This id belongs to another message')
      }

      const peer = await getPeer(peerId)
      const opened = await this.openWithAnySession(
        account,
        sealed.sender_username,
        peer?.sessions ?? [],
        wire
      )
      const updated = this.withOpenedSession(
        peer ?? { peer_id: peerId, sessions: [], identity_seen_at: 0 },
        opened.session,
        Date.parse(sealed.created_at)
      )
      const message: Message = {
        ...sealed,
        content: opened.text,
        from_other_keys:
          peer !== null && !isSameIdentity(peer.sessions[0], opened.session),
      }

      await storeReceivedMessage(message, updated, opened.answered)
      this.reportIdentityChange(peer, updated)
      return message
```

The first tab to get the lock decrypts and saves the text. The others find it already saved.

**Why look at the sender and the room of a message that is already there?** Because the server chooses the ids. It could deliver a message in Bob's chat under the id of one that Carol sent. If the id alone decided, Carol's words would show up in the chat with Bob, without a single key being touched. `message.service.ts` is just as careful with everything else the server says about a message. `receiveMessage` ignores a sender who is not the other person in the room (`isFromPeer`), and a confirmation or a read receipt only counts for your own messages in that room (`isMine`). The server also repeats the sender's name with every message, and nobody looks at that. `sender_username` is filled in from the room (`usernameIn`). The group "what the server says about a message" in `message.service.test.ts` goes through the tricks one by one.

`storeReceivedMessage` in `message-store.ts` does all of the saving in a single IndexedDB transaction:

```typescript
      if (answered !== null) {
        const { ephemeral_key, one_time_prekey } = answered
        tx.objectStore(STORES.ANSWERED_HANDSHAKES).add({ ephemeral_key })
        if (one_time_prekey !== null) {
          tx.objectStore(STORES.ONE_TIME_PREKEYS).delete(one_time_prekey)
        }
      }
      tx.objectStore(STORES.PEERS).put(peer)
      return tx.objectStore(STORES.MESSAGES).add(message)
```

If these were separate writes, a tab closed at the wrong moment could leave you with a ratchet that has moved on and a message that nothing can open anymore. The mark for other keys is saved with the text, so it is still there after a reload.

**Why `add` for the handshake and the message, and `put` for the contact?** `put` overwrites, and `add` fails if the key is already there. A failed request undoes the whole transaction, and that is the point. A contact's record moves on with every message, so it has to be overwritten. A message must not be. If its id belongs to another one, nothing is saved, and the ratchet stays where it was.

The handshake is what stops a replay. `answered` is the handshake that started a new session with this message, or `null` if there was none. Say the server delivers such a first message a second time. As long as its session is on the list, the message key is spent, and the copy fails early. Once the session has dropped off the list, `open` gets as far as the text again, but the text cannot be saved. Either way the error reaches `openOrMark`, and the chat shows the copy as unreadable. No one-time prekey is needed for that, and it does not matter which account the server names as the sender. Under another username, the copy fails at the tag. The hardest case is two copies at the same moment from two accounts that the server gives the same username. Each account has a lock of its own, so both copies get as far as the text, and the transaction lets only one of them through. The test "opens only one of two copies that arrive at once from two accounts" plays that through.

**What about a copy that is not exact?** The record only knows the ephemeral key the way it was written. A server could write the same key differently and hope to pass for a new handshake. That copy fails even earlier. The handshake is part of the associated data, so the tag does not match, and there is no text to save. The tests "refuses a replayed handshake with its key %s" try another spelling, the unused top bit, and an equivalent key. So the two belong together: the associated data stops every changed copy, and the record stops the exact one.

### Several Answers About One Message

A message Alice sends gets answers: it was stored, it was refused, it was read. They come over one socket, but the client works on them side by side, because each of them has to wait for IndexedDB. If reading the message, deciding, and writing were separate steps, two answers could slip in between. Two confirmations could both find the message waiting, and it would be stored twice.

So every change to a stored message goes through `updateStoredMessage` in `message-store.ts`. It gets a function that looks at the message and returns the changed one, or `null` to leave it alone. Reading, deciding, and writing are one transaction, and IndexedDB lets such transactions take turns. This is how `confirm` in `message.service.ts` uses it:

```typescript
  const confirmed = await updateStoredMessage(tempId, (pending) =>
    isMine(roomId, pending) && UNCONFIRMED.has(pending.status)
      ? { ...pending, ...onServer, status: 'sent' }
      : null
  )
```

The first confirmation gives the message its real id. The second one finds nothing under the temporary id anymore, and nothing happens. If the new id already belongs to another message, `updateStoredMessage` leaves both alone. `setStatus` works the same way: a status only changes if it still is the one the caller saw. That is why a message goes out once, however often somebody presses TRY AGAIN.

### When a Contact Has New Keys

`encrypt` returns two identity keys along with every ciphertext: the one it was encrypted with (`sender_identity`) and the one it was encrypted for (`recipient_identity`). `_send_message` in `backend/app/services/websocket_service.py` compares both with what the two people are publishing right now:

```python
        if published.get(connection.user_id) != message.sender_identity:
            raise RejectedMessageError(
                "replaced_identity",
                "You signed in on another browser. Reload to chat from this one",
            )
        if published.get(message.recipient_id) != message.recipient_identity:
            raise RejectedMessageError(
                "stale_identity",
                "The recipient has new encryption keys",
            )
```

The second error is the one about the contact. `rejectMessage` in `frontend/src/services/message.service.ts` handles it:

```typescript
  await setStatus(message, 'failed')

  const recipient = peerIn(message.room_id)
  if (code === 'stale_identity' && recipient !== null) {
    await cryptoService.renewSession(recipient, refusedIdentity)
  }
```

`renewSession` fetches the new bundle and puts a fresh session in front of the old ones. The change of identity is reported through `onIdentityChange`, and the app shows the "SAFETY NUMBER CHANGED" warning. The message now says NOT SENT. TRY AGAIN, and a click on that sends it to the new keys.

**Why not send it again right away?** Everything needed is there: the text, the session, the connection. What is missing is a reason to trust the new keys. They came from the server, and so did the claim that the old ones are gone. A server that wants to read a message could refuse it, answer with keys of its own, and wait for the client to be helpful. So this function stops one step short, and leaves that step to the person who can judge it. "When a Contact Gets New Keys" in `01-CONCEPTS.md` has the real-world debate about this.

**Why does it pass the refused identity?** Several messages can be on their way when a contact's keys change, and each of them is refused. `renewSession` compares the identity that was refused with the current one, and does nothing if a session with a newer identity is already there. So there is one new session and one warning, however many messages come back.

**How does the warning reach every tab?** A message is opened by whichever tab gets the lock first, so that is the only tab that sees the identity change. You may be looking at another one. That is why the tabs of an account share a `BroadcastChannel`, opened by `listenToOtherTabs`:

```typescript
    this.otherTabs = new BroadcastChannel(`chat:${userId}`)
    this.otherTabs.onmessage = ({ data }: MessageEvent<string>) =>
      this.identityChanged(data)
```

`reportIdentityChange` calls the listener in its own tab and posts the contact's id on the channel for the others. A channel does not deliver a message back to the tab that sent it, so nobody is warned twice.

**And what is the first error for?** It is about you and not about your contact. Suppose Bob opened his account on a laptop and then writes from the browser at his desk, whose keys the server no longer publishes. Alice could read that message. But the server accepts her answer only if it is encrypted for the laptop, so the browser Bob is sitting at could never read it. The server stops this conversation before it starts. The app tells Bob that he signed in on another browser, and his message is marked as not sent. `rejectMessage` leaves the session alone in this case, because there is nothing wrong with it. When Bob reloads the page, `loadAccount` publishes the keys of this browser again, and TRY AGAIN works.

### Who Is on the Other End

Every key in this project belongs to a user id, and which user id belongs to a room is something the client hears from the server. If the server put a different one into Bob's room, the client would find no record for it, run X3DH with the new keys, and send. A first contact brings no warning, so nobody would notice.

That is why every room has to pass `isTrusted` in `frontend/src/services/room.service.ts` before the app gets to see it, whether it comes with the list (`loadRooms`), from starting a conversation (`openRoomWith`), or as a `room_created` event:

```typescript
  if (!isUsername(peer.username)) {
    warnAboutChat('IT IS WITH A NAME THAT NO ACCOUNT CAN HAVE. DO NOT TRUST IT')
    return false
  }

  const replaced = await findReplaced(room.id, peer)
  if (replaced === null) return true
```

**Why look at the name first?** Because the second check only finds what it has seen before. To `findReplaced`, a "Bob" with a capital letter is simply somebody new. To Alice, it looks like the Bob she knows. Every account has a username of lower case letters, digits, `_`, and `-`, so `isUsername` in `frontend/src/lib/people.ts` turns away everything else. The test "does not open with somebody called %j, who could be taken for bob" tries a capital letter, a letter from another alphabet, and an invisible character.

`findReplaced` in `frontend/src/crypto/people-store.ts` knows a person, a user id together with a username, under three subjects:

```typescript
  const subjects = [
    `room:${roomId}`,
    `username:${username}`,
    `account:${user_id}`,
  ]
```

It looks up all three and compares what it finds with the person the server names now. If nobody else turns up, it remembers whatever was new:

```typescript
    last.onsuccess = () => {
      const known = lookups.flatMap(({ result }) => result ?? [])
      replaced = known.find((person) => !isSamePerson(person, named)) ?? null
      if (replaced !== null) return
      for (const subject of subjects) people.put(named, subject)
    }
```

**Why three subjects?** Each of them stops a different trick. The room stops the server from putting somebody else into Bob's chat. The username stops it from leaving that chat out and opening a new one with another "bob". The account stops it from showing a contact Alice already has under another username.

**Why is nothing remembered from a refused room?** Because one lie would then spoil the next truth. If the server put a "carol" into Bob's room, and the browser wrote that down, the real Carol could never get in. The test "opens with someone who was only named in a refused one" covers this.

**Why look and remember in one transaction?** Because two tabs can see a new room at the same moment. IndexedDB lets them take turns, so the second one finds what the first one stored, and they cannot remember two different people.

**What happens to a room that does not pass?** It is not listed, and if it was open, `loadRooms` leaves it. The warning names the person who was there before, or says that no account can have this name. A message that arrives for the room is ignored, because `receiveMessage` knows of nobody in it. The stored messages stay where they are. If the server names Bob again, the chat is back with its history.

**What does this not cover?** The first time, and usernames that only resemble each other. The username stands next to the display name in `Sidebar.tsx`, `ChatHeader.tsx`, `SafetyNumber.tsx`, and in the warnings (`fullName` in `lib/people.ts`), because everybody can choose any display name. But "b0b" and "bobb" are proper usernames, and no code can tell whether one of them is the Bob that Alice means. "Who Is Behind a Name?" in `01-CONCEPTS.md` explains what is left and why the safety number helps.

### Who Is Signed In

The same question comes up for the user. The database with all keys and people belongs to a user id, and that id comes from the server, too. With another one, the browser would open an empty database and have nothing left to compare with. So `beginSession` in `frontend/src/services/session.service.ts` ties every passkey to the account it opened first:

```typescript
  if (typedName !== undefined && typedName !== user.username) {
    throw new Error(`The server calls you ${user.username}, not ${typedName}`)
  }

  const known = accountOf(passkeyId)
  if (known !== null && !isSamePerson(known, personOf(user))) {
    throw new Error('The server says this passkey belongs to someone else')
  }
  if (known === null && hasNamesake(personOf(user))) {
    showToast(
      'warning',
      'NEW ACCOUNT',
      ...
    )
  }
  rememberAccount(passkeyId, personOf(user))
  setCurrentUser(user)
```

The passkey is a good anchor, because the server cannot replace it. The browser and the authenticator say which one was used. When the app starts again, `resumeSession` asks the server who is signed in and compares the answer with the account it knows. A different one ends the session, and "SIGNED OUT" stays on the screen.

**And a passkey this browser has not seen before?** Then there are only two things to go by. One is the username the user typed (`typedName`). Registration always has one, and at sign-in it is optional. The server has to answer with the same. The other is the list of accounts this browser knows. If one of them has the same username, the new account starts from nothing, and the old chats and contacts stay behind. That can be honest, since a server can lose its database. It can also be a way to get rid of everything the browser remembers. So it is allowed, and the browser says so. "NEW ACCOUNT" appears once and stays until it is dismissed. In any other case, the first answer counts. To let the user check it, `Header.tsx` shows their own username next to their name, except on small screens.

**What if there is no connection?** Then nobody can say who is signed in, and nothing is decided. The user stays signed in, and `refresh` in `chat.service.ts` asks again as soon as the socket is connected.

**What happens to the memory of the tab?** Keys, rooms, and messages belong to the account, so they have to leave together with it. A listener on `$userId` takes care of that, so it does not matter how a session ends: by signing out, because it ran out, or because another tab ended it. Some history may still be loading at that moment. It has nowhere to go, because `setMessages` in `messages.store.ts` keeps nothing for a room that is not on the list. The next person at this computer finds an empty screen.

### What the Screen Must Not Change

The objects in the stores are not only there to be shown. When Alice sends a message, `transmit` looks up the recipient in the same room object that the header displays. Whoever changes that object changes who the message is encrypted for.

Code for the screen changes objects more easily than one might expect. A popular way to update a screen is to merge the new value into the old one, so that only the parts that differ are drawn again. In SolidJS, `reconcile` does that. Now let the old value be Bob's room and the new one Carol's. The merge writes Carol's name and user id into the object that is still Bob's room for everybody else. As long as Carol's chat is open, nothing looks wrong. Back in Bob's chat, the header says Carol, and the next message is encrypted for her. An honest server refuses it, because Carol is not in this room. A dishonest one hands it to her. `isTrusted` is no help here. It checks what the server says, and the server has not said anything wrong.

So the hook that brings the stores to the screen, `useStore` in `frontend/src/lib/use-store.ts`, hands on every value the way it is:

```typescript
export function useStore<T>(store: ReadableAtom<T>): Accessor<T> {
  return from<T>(
    (set) => store.subscribe((value) => set(() => value)),
    store.get()
  )
}
```

The rule behind it is simple. The stores own their objects, and nobody changes one in place. An update makes a new object, as `updateRoom` in `rooms.store.ts` does, and the screen only reads. The test "keeps every chat with its own person, whichever is on the screen" switches between two chats and checks afterwards that each room still has its own person.

### Signing Out

`logout` in `frontend/src/services/auth.service.ts` closes the socket, ends the session on the server, and then deletes the account's whole IndexedDB database with `cryptoService.erase`. The local copy goes even when the server cannot be reached, because that is what somebody leaving a shared computer is asking for. The dialog says so before it happens. The remembered people go as well, and so does the note about which passkeys open this account (`forgetAccount`). The passkeys themselves stay where they are. After signing in again, the browser has to believe the first answer once more, about the user and about every contact. When the session merely expires, nothing is deleted from the disk, and signing in again brings everything back.

**Can the browser delete it on its own?** It can. A browser that runs out of space may remove what a site has stored, and here that would be the only copy of the keys and the history. So `openAccount` in `database.ts` asks it to keep the data (`askToKeepStorage`):

```typescript
  if (!('storage' in navigator)) return
  navigator.storage.persist().catch((error: unknown) => {
    console.warn('The browser may delete the keys when space runs out', error)
  })
```

There is no `await`. Some browsers ask the user first, and the chat should not wait for that. Others decide by themselves. If the answer is no, the app works as before, only without the promise.

`eraseAccount` in `database.ts` also deletes the two databases listed as `UNUSED_DATABASES`. The app never opens them. But where they exist, they contain private keys and readable messages, and somebody who signs out expects those to be gone as well.

---

## Security Implementation Details

### Comparing Secrets

You will not find a function in `frontend/src/crypto/primitives.ts` that compares two secret values, because nothing in the project has to. The interfaces it uses do the comparing themselves. `subtle.decrypt` checks the tag of a message, `subtle.verify` checks the signature of a prekey, and Redis finds a session by its token.

**What would be wrong with a simple loop?** A naive comparison like `a[0] === b[0] && a[1] === b[1] && ...` short-circuits on the first mismatch. If bytes 0 through 5 match but byte 6 does not, the comparison returns `false` after checking 7 bytes. An attacker measuring the response time can determine that the first 6 bytes are correct and only byte 6 is wrong. By trying all 256 values for byte 6 and measuring which one takes slightly longer (because the comparison proceeds to byte 7), they can guess the correct value. Repeat for each byte and the entire secret is recovered.

**How is it done properly?** XOR every byte pair, OR the results into an accumulator, and look at the accumulator once, after the last byte. If any byte differs, at least one bit is set. The amount of work depends only on the length, not on the content.

**Should you write that yourself?** Only if there is no other way. A JavaScript engine is free to optimize your loop, and it never promised to keep the timing you had in mind. Somebody else did: the WebCrypto specification demands that `subtle.verify` compares an HMAC in constant time, and Python has `hmac.compare_digest` for exactly this purpose.

### Random Number Generation

On the browser frontend, the crypto code asks for random bytes in one place, for the nonce in `aesGcmEncrypt` in `frontend/src/crypto/primitives.ts`:

```typescript
  const nonce = globalThis.crypto.getRandomValues(
    new Uint8Array(AES_GCM_NONCE_SIZE)
  )
```

This calls the WebCrypto API's cryptographically secure random number generator (CSPRNG), which every browser seeds from the operating system. Keys come from `subtle.generateKey` and temporary message ids from `crypto.randomUUID`, which use the same source.

On the Python backend, `secrets.token_bytes` and `secrets.token_urlsafe` create WebAuthn challenges, user handles, and session tokens. The `secrets` module is Python's interface to the operating system's CSPRNG.

**Why CSPRNG?** Session tokens, challenges, and keys must be unpredictable. If an attacker can predict the next ephemeral key, they can compute the DH shared secret. If they can predict the next session token, they can sign in as the user. Nonces are different: they are sent in the clear and only have to be unique, and random bytes are the easiest way to get that.

**Why not Math.random?** `Math.random` uses a PRNG (pseudorandom number generator) that is built to be fast, not secure. V8, the engine in Chrome and Node.js, uses xorshift128+, and its own developers point out that it is not cryptographically secure. The internal state is 128 bits, and it can be reconstructed from a handful of consecutive outputs. An attacker who knows the internal state can predict every future output. `Math.random` is fine for shuffling a deck of cards in a UI animation. It is catastrophic for cryptography.

### Key Serialization

All keys are stored and sent as base64url text. The two export functions in `frontend/src/crypto/primitives.ts` decide the format:

```typescript
export async function exportPublicKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await subtle.exportKey('spki', key))
}

export async function exportPrivateKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await subtle.exportKey('pkcs8', key))
}
```

The import functions next to them accept these two formats and no other.

**Why base64url instead of hex?** Hex encoding represents each byte as two characters, so a 44-byte public key becomes 88 characters. Base64url represents every 3 bytes as 4 characters, so it becomes 59. The backend's key columns have room for 64.

**Why not PEM?** PEM is the same SPKI or PKCS#8 structure with a `-----BEGIN PRIVATE KEY-----` line around it and line breaks inside. That is useful for files that people open in an editor. Inside JSON, it is just noise.

**Does the encoding matter for security?** It does, in two ways. The associated data is built from the encoded public keys, so both sides must encode them the same way. Two implementations that agree on every key but not on the encoding would fail to decrypt each other's messages. And a text is not a unique name for a key. `base64UrlDecode` uses `atob`, which accepts a trailing `=`, a space, or a different last character and still returns the same bytes. Code that recognizes a key by its text has to make sure that nobody can change the text. For the handshake, the associated data does that.

---

## Data Flow: Complete Message Trace

Here is what happens when Alice types "Hello Bob" and it reaches Bob's screen. Every step, every file, every transformation.

**1. Alice types "Hello Bob".** The `ChatInput` component reports that she is typing, and when she presses Enter, it passes the text up to `Chat.tsx`, which calls `sendMessage` in `message.service.ts`.

**2. The message appears immediately.** `sendMessage` creates a message with a temporary id (`temp-` and a random UUID) and the status `sending`, saves it to IndexedDB, and adds it to the store. Alice sees her text with a clock next to it. Saving first means that her own words are safe even if everything after this fails. She could not get them back otherwise, because she cannot decrypt what she encrypts for Bob.

**3. crypto-service.ts `encrypt`.** `transmit` finds out who the other person in the room is and calls `cryptoService.encrypt`. It takes the lock for Bob, so no other tab can move this ratchet now.

**4. Load the session from IndexedDB.** `getPeer` loads Bob's record and `deserializeRatchetState` rebuilds the ratchet of the first session, including its `CryptoKey` objects. If there is no record at all, `meetPeer` runs the full X3DH flow: fetch Bob's prekey bundle, perform X3DH, and initialize the sending ratchet.

**5. double-ratchet.ts `encryptMessage`: advance chain key via HMAC.** `deriveMessageKey` computes two values:
   - `messageKey = HMAC-SHA-256(chainKey, 0x01)`, the key that will encrypt this specific message
   - `nextChainKey = HMAC-SHA-256(chainKey, 0x02)`, the chain key for the next message

**6. primitives.ts `aesGcmEncrypt` with message key.** The 32-byte `messageKey` is imported as an AES-GCM key. "Hello Bob" is 9 bytes of UTF-8. A 12-byte random nonce is generated. The associated data is 176 bytes of public identity keys, two of Alice's and two of Bob's, then the handshake of this session as a JSON array, and then the header fields as another one. AES-GCM produces 9 bytes of encrypted data + 16 bytes of authentication tag = 25 bytes.

**7. Save, then return.** The state now holds `nextChainKey`, the message key is forgotten, and `savePeer` writes the advanced ratchet to IndexedDB. Only then does `encrypt` return `ciphertext` (34 characters), `nonce` (16 characters), the `header` as a JSON string, and the two public keys the message was encrypted with and for, `sender_identity` and `recipient_identity`. Nobody can read the message with any of this. That takes the message key.

**8. WebSocket sends JSON payload.** `transmit` hands it to `wsManager.send`:

```json
{
  "type": "encrypted_message",
  "recipient_id": "bob-uuid",
  "room_id": "rooms:r81ad...",
  "temp_id": "temp-5b1e...",
  "ciphertext": "base64url...",
  "nonce": "base64url...",
  "header": "{\"ratchet\":{\"dh_public_key\":\"...\",\"message_number\":0,...}}",
  "sender_identity": "base64url...",
  "recipient_identity": "base64url..."
}
```

If the WebSocket is not connected, the message waits in the manager's `unsent` list and is sent when the connection is restored.

**9. websocket.py receives.** The loop in `_listen` reads the text, parses the JSON, and passes the result to `websocket_service.route_message`. At this point the server has the encrypted blob. It cannot decrypt it. It does not have the message key, the chain key, or any ratchet state.

**10. websocket_service.py validates.** The type `encrypted_message` selects the `SendMessageWS` schema, which checks every field and its length, and then `_send_message`. It counts the message against Alice's 60 per minute, checks that both she and Bob are in the room, and compares `sender_identity` and `recipient_identity` with the identity keys the two of them have published.

**11. message_service.py stores.** `send` calls `surreal_db.create_message`, which writes the ciphertext, the sender, and the time to SurrealDB. The server stores the encrypted blob verbatim. No decryption. No key access.

**12. Alice gets her confirmation.** A `message_sent` message with the `temp_id` and the real message id goes to all of Alice's sockets. `confirmMessage` checks that this is a message of her own that is still waiting, and gives it the real id, first in IndexedDB and then on the screen. The clock turns into a check mark.

**13. SurrealDB live query fires.** As soon as the record is created, SurrealDB pushes it to the live query. This is a push, not a pull. There is no polling interval.

**14. message_service.py picks it up.** The loop in `deliver_forever` receives the record from `new_messages`, and `_deliver` wraps it in an `EncryptedMessageWS`.

**15. ConnectionManager hands it to Bob's WebSocket(s).** `send_to_user` puts the message into the outbox of each connection Bob has open. The `transmit` task of each connection writes it to the socket.

**16. Bob's websocket-manager.ts receives.** `handleMessage` parses the JSON and checks its shape with `isWSMessage`. The message goes through `handleWSMessage` in `message-handlers.ts` to `receiveMessage` in `message.service.ts`, which first makes sure that the sender is the other person in this room.

**17. crypto-service.ts `open`.** It takes the lock for Alice and checks whether this message was already saved. It was not, so it parses the header. If there is handshake data and no session with that ephemeral key yet, `answerHandshake` creates one from Bob's private prekeys. Otherwise it uses the sessions it has.

**18. Find the key and check the tag.** `decryptMessage` copies the ratchet, and `takeMessageKey` runs through its cases on the copy: a saved key for a skipped message, a DH ratchet step for a new public key, a gap in the numbers. It derives `messageKey = HMAC-SHA-256(chainKey, 0x01)`, the same value Alice computed. `aesGcmDecrypt` rebuilds the associated data and verifies the 16-byte tag before it returns the 9 plaintext bytes. If the tag does not match (tampered message, wrong key, wrong nonce, wrong header, wrong identities), WebCrypto throws an `OperationError`, and the copy is discarded.

**19. Save everything at once.** `TextDecoder` turns the bytes into "Hello Bob". `storeReceivedMessage` writes the text and the advanced ratchet in one transaction. If this message started the session, the same transaction deletes the one-time prekey and records that the handshake has been answered. From here on, the text comes from IndexedDB, and the key that opened it no longer exists anywhere.

**20. Bob sees "Hello Bob".** `mergeMessages` adds it to the store, and the SolidJS component renders it. If Bob is looking at the room, `markRoomRead` sends a `receipt`. The server records the time, tells Alice, and her check mark turns into a green double check. How long did the journey take?
   - Well under 1ms for each encryption or decryption
   - A few small writes to disk: IndexedDB in both browsers, and SurrealDB on the server
   - Two trips over the network, from Alice to the server and from the server to Bob, which usually take longer than everything else together

The plaintext "Hello Bob" existed on Alice's device and on Bob's device, in memory and in each browser's IndexedDB. At no other point in the pipeline, not on the WebSocket server, not in SurrealDB, not in PostgreSQL, not in Redis, did the plaintext exist. That is what end-to-end encryption means in practice.

---

## Error Handling Patterns

### Encryption Failures

When encryption fails (no keys published yet, no connection to fetch a bundle, unreadable storage), `transmit` in `message.service.ts` catches the error, marks the message as `failed`, and shows a toast. The message stays on the screen with a "NOT SENT. TRY AGAIN" button, and `retryMessage` starts over. Nothing was sent, so the server never knew. A message that the server refused ends up in the same state through `rejectMessage`, whatever the reason was.

When decryption fails, `openOrMark` gives the message the status `unreadable` and the text "THIS MESSAGE CANNOT BE READ ON THIS DEVICE". It is not saved. The next time the history is loaded, the client tries again, and a message that was only damaged on its way will open. One that was merely too far ahead does not have to wait for that: `openOrMark` says so (`isTooFarAhead`), and `receiveMessage` loads the open room again right away. If it is still too far ahead once everything before it has been tried, `catchUp` does save it as unreadable, because nothing that could help is left. `mergeMessages` never lets an unreadable copy replace a readable one.

An unreadable message is never acknowledged either. A read receipt turns into a green double check on the other side, and that would claim that somebody has read what nobody could. The price is that the message keeps counting as unread on the server, so the badge is back after every start.

### Database Transaction Failures

`IntegrityError` is caught where a constraint can fail. For example, in `create_user` in `backend/app/services/auth_service.py`:

```python
        try:
            await session.flush()
        except IntegrityError as e:
            await session.rollback()
            logger.warning("Attempted to create duplicate user: %s", username)
            raise UserExistsError(f"Username {username} already exists") from e
```

The pattern is consistent: catch the SQLAlchemy integrity error, roll back the session to a clean state, then raise a custom exception. The `from e` chain preserves the original exception for logging. Notice that the code does not check first whether the name is free and rely on the answer. Two people could ask at the same time and both be told yes. The unique constraint is the only one who can decide.

The same question comes up when two people open a chat with each other at the same moment. Here the slower one should not get an error, but the room the faster one just made. So `open_direct_room` in `surreal_manager.py` lets the requests take turns:

```python
        async with self._opening_room:
            existing = await self.find_direct_room(owner_id, member_id)
            if existing is not None:
                return existing, False
            return await self.create_room(owner_id, member_id), True
```

A lock in memory only works inside one process. That is why the unique index `one_room_per_pair` stands behind it.

SurrealDB needs more care. Its SDK returns a failed statement as an ordinary result, so a query that failed would look like a query that found nothing. `_run` in `surreal_manager.py` checks the status of every statement and raises `DatabaseError`.

### WebSocket Disconnection

When a WebSocket disconnects (user closes the tab, network drops), `WebSocketDisconnect` ends the loop in `_listen`. The `finally` blocks of `_serve` and `websocket_endpoint` always run. Together they:
- Stop the `transmit` and `keep_alive` tasks of this connection
- Remove the connection from the user's list
- Record what is left of the user's presence and tell their contacts: online or away if another tab is open, offline if not

On the client, `handleClose` in `websocket-manager.ts` reconnects after 1 second, then 2, 4, and so on up to 30. After every successful connection, `refresh` in `chat.service.ts` loads the rooms and the open conversation again, so whatever was missed is caught up.

---

## Testing Strategy

`just test` runs both suites: 171 tests in 10 files for the client, and 124 in 11 files for the backend. Neither needs a running database. Two of the backend tests need a PostgreSQL server and are skipped without one. `just test-databases` runs those as well.

### Unit Tests

**X3DH key agreement** (`frontend/src/crypto/x3dh.test.ts`). Generate keys for Alice and Bob, run `initiateX3DH` as Alice and `receiveX3DH` as Bob, and compare. Both sides must get the same shared key, with and without a one-time prekey, and the same associated data, which begins with all four public keys, the initiator's first. The negative cases matter just as much: a different sender identity must lead to a different secret, a bundle whose prekey or signature was swapped must be refused, and a handshake with any key in it spelled differently, or with another name on either side, must lead to the same secret but to different associated data.

**Double Ratchet** (`frontend/src/crypto/double-ratchet.test.ts`). A conversation in both directions, messages opened in a different order, and a late message from before the last key change. Then everything the ratchet has to refuse: a message opened twice, a message that belongs to other identities, and headers with impossible numbers (negative, fractional, `NaN`, too far ahead).

**A message that fails to authenticate** (same file). The most important group. It sends a tampered message and then checks that the real one still opens. It sends a forged header with a made-up DH key and compares the complete serialized state before and after. A happy-path test would never notice if this broke.

**A hostile network** (same file). A seeded random generator plays 120 steps of a conversation with delays, reordering, and tampering, six times with different seeds. Whatever is delivered must open.

**Passkeys** (`backend/tests/test_passkeys.py`). `tests/authenticator.py` is a passkey in memory. It creates a real key pair and signs exactly what a browser would send, so the real WebAuthn library verifies it and nothing is mocked. With it, the tests can do what a browser would not: skip the user verification, send a counter that stands still, or sign for another origin.

**Configuration** (`backend/tests/test_config.py`). Production must refuse the values in `.env.example`, a debug build, and an origin without https, and the error message must not print the secret.

**The pace of a socket** (`backend/tests/test_throttle.py`). `Throttle` never looks at a clock. The caller tells it what time it is, so the tests can hand it any time they like, and an hour's pause takes no time at all. A burst is free, then the rate is steady, and a pause earns the burst back but never more than that.

**Waiting for the server** (`frontend/src/lib/api-client.test.ts`). Everything the client only reads, whether history, rooms, or keys, waits and asks again when it was too fast, and gives up after a while. A refused change and any other failure are reported at once. Fake timers make the waiting instant here, too.

**Stored messages** (`frontend/src/crypto/message-store.test.ts`). What has to hold in IndexedDB, whoever asks. A received message is not written over another one, and nothing else is saved in that case either. A message only moves to a new id if that id is free. Five changes at the same moment all count, because each of them sees what the one before it did.

**Stores on the screen** (`frontend/src/lib/use-store.test.ts`). Two chats are opened in turn, and each of them keeps its own person. A component that is gone has let go of its store.

**Display names** (`frontend/src/lib/validators.test.ts`, and `backend/tests/test_api.py` for the server). The form and the server go through the same list, so that they agree on what a name is. Names from many languages are fine. "Bob (@bob)", a line break, and a character that turns the writing direction around are not.

### Integration Tests

**Whole conversations** (`frontend/src/crypto/crypto-service.test.ts`). Several people with several tabs, each with its own instance of the crypto service on an in-memory IndexedDB, talking through a small stand-in for the key server. This is where the awkward situations are covered: both people write first at the same moment, twelve messages are encrypted at once, two tabs take turns, the same message reaches several tabs, a contact comes back with new keys, a late message from the old keys arrives after the new ones, a contact returns to a browser they used before, and the warning about new keys reaches a tab that did not read the message. The server plays the attacker here as well. It swaps only the signing key, writes a key of its own into a handshake, delivers a first message twice, with its key unchanged or in disguise, hands out the keys of the wrong person, or passes off what a stranger wrote as the contact's, and the test checks that somebody notices. One more test makes sure that the browser is asked to keep the database, and that a refusal does no harm.

**Sending and receiving** (`frontend/src/services/message.service.test.ts`). What happens to a message around the encryption: it shows up at once, survives a reload that missed the confirmation, is marked as failed when it could not be sent, and does not go to new keys of a contact until you try again. The history never has a hole in it, and the newest page opens even after more messages than the ratchet may skip, along with whatever arrives while it is loading. Neither broken messages, nor a page you wrote yourself, nor messages from another browser of the contact hide what was missed before them, and made-up numbers send the search through the history only once. A group of its own covers a server that lies about ids, senders, names, and rooms, also with several answers at the same moment.

**Who a chat belongs to** (`frontend/src/services/room.service.test.ts`). The same person is no reason for a warning, visit after visit. A room or a username that is given to somebody else closes the chat, and so does a contact who suddenly has another username. A chat with a username that no account can have does not open at all. The other chats stay open, and nothing is remembered from a refused answer.

**Who is signed in** (`frontend/src/services/session.service.test.ts`). The same passkey leads to the same account every time, and two people can share a browser. Another user id or username is refused at sign-in, and so is a username that is not the one that was typed. After a reload, a different answer ends the session with a warning. A new account under a known username is let in, and the warning about it comes once. A session that ran out ends quietly, and a missing connection ends nothing. Once a session is over, in this tab or in another one, no rooms, messages, or keys are left in memory, and history that arrives late is not kept.

**The API** (`backend/tests/test_api.py`). The whole application on in-memory databases. Every private route is called with a forged session and must answer 401. One user tries to publish keys for another and fails. An outsider cannot tell a real room from a made-up one.

**The WebSocket** (`backend/tests/test_websocket.py`). The real endpoint with a scripted socket: wrong origin, missing session, every reason for a refusal, garbage input, presence across several tabs, typing, receipts, the connection limit, and a session that ends while the socket is open. Three clients misbehave on purpose: one stops reading, one reads too slowly, and one never stops talking. A scripted message feed checks that a replay neither skips a message nor delivers one twice.

**Rooms and history** (`backend/tests/test_surreal_manager.py`). Runs on the SurrealDB engine that is built into the SDK: pages without gaps, one copy per attempt, one room for two people who open it at the same moment, and nothing stored about a message beyond what it takes to deliver it.

**Concurrency** (`backend/tests/test_prekey_locking.py`). Row locks cannot be tested on SQLite. `just test-databases` runs the suite against the PostgreSQL and SurrealDB of the running dev stack, and there twenty simultaneous requests must get twenty different one-time prekeys.

**Migrations** (`backend/tests/test_migrations.py`). Runs the migrations on an empty database and compares the result with the models. Forgetting a migration fails the test.

---

## Common Implementation Pitfalls

### Pitfall 1: Nonce Reuse in AES-GCM

**Symptom:** None at all, which is what makes it dangerous. Everything encrypts and decrypts correctly.

**Cause:** Reusing the same nonce with the same key completely breaks GCM's security. AES-GCM uses the nonce to generate a unique keystream via CTR mode. If two messages share the same nonce and key, XORing the two ciphertexts cancels out the keystream and produces the XOR of the two plaintexts. An attacker can then use known or guessed plaintext to recover both messages. Additionally, the authentication tag becomes forgeable.

**Fix:** Always use a fresh random nonce, as `aesGcmEncrypt` does, and never use a message key twice. The second part is the harder one in a browser. It takes the lock in `exclusively` and saving the ratchet before sending.

### Pitfall 2: Not Verifying Signed Prekey

**Symptom:** X3DH succeeds, and everything works.

**Cause:** Skipping signature verification lets a malicious server hand out a prekey whose private half it knows. The session is then protected by the identity key alone, and loses its forward secrecy.

**Fix:** Always verify before exchange, as the first lines of `initiateX3DH` do:

```typescript
  if (!signatureValid) {
    throw new Error('Invalid signed prekey signature')
  }
```

And remember that a signature is only as good as the key that verifies it. Comparing safety numbers is what establishes that both of Bob's keys, the one that agrees and the one that signs, are Bob's.

### Pitfall 3: Storing Private Keys on Server

**Symptom:** Server compromise exposes all conversations.

**Cause:** If private key material is accessible to the server, anyone who compromises the server (SQL injection, SSH access, backup leak) can decrypt messages.

**Fix:** Client-side key generation and IndexedDB storage. The server only stores public keys. Look at `store_client_keys` in `backend/app/services/prekey_service.py`: it receives only public keys and a signature, and the models have no column where a private key could go. A field that is "always empty" invites someone to fill it one day.

### Pitfall 4: Non-Constant-Time Comparison

**Symptom:** Timing side channel leaks a secret byte by byte.

**Cause:** Comparing secret values with a loop that returns at the first difference (or with `===` on strings) takes longer the more leading bytes are correct. An attacker who can make many attempts and measure precisely can guess the value one byte at a time.

**Fix:** Let the library compare. WebCrypto checks GCM tags internally, and `subtle.verify` compares MACs and signatures. When you have to compare a secret on the server, use `hmac.compare_digest`. This project does neither by hand, and that is the best version of the fix.

### Pitfall 5: Trusting a Header Too Early

**Symptom:** A conversation works for weeks and then every message fails, forever.

**Cause:** The ratchet state was changed according to a header, and then the message turned out to be damaged or forged. The chain is now in the wrong place.

**Fix:** Compute on a copy and replace the state only after the tag has verified, as `decryptMessage` does.

### Pitfall 6: Saving in Two Steps

**Symptom:** Very rarely, a message is lost that had arrived.

**Cause:** The new ratchet state is saved, then the tab closes or crashes before the text is saved. The key is gone, and the text with it.

**Fix:** One transaction for both, as `storeReceivedMessage` does. The same thought applies to sending, where the order is the other way around: save the advanced ratchet first, then send. A crash in between costs one unused message number. In the opposite order it would cost a key used twice.

### Pitfall 7: Resending on the Server's Word

**Symptom:** None. The message arrives, and a moment later the sender reads that the contact has new keys.

**Cause:** The client treats "the recipient has new keys" as a technical detail and encrypts the text again for whatever keys the server names. A malicious server can use that to have any message handed to it.

**Fix:** Mark the message as not sent, show the warning, and let the sender decide, as `rejectMessage` does. Convenience is a good argument everywhere except where the other side is the one you are protecting yourself from.

### Pitfall 8: Writing to Sockets From a Shared Loop

**Symptom:** Now and then, messages stop arriving for everybody at once. The server is healthy, the database is healthy, and a restart helps.

**Cause:** One client has stopped reading, and a loop that serves everybody is waiting to write to it.

**Fix:** A queue and a task per socket (`Connection` in `backend/app/core/websocket_manager.py`). Whoever sends only queues. Give every message in the queue a deadline that starts when it is queued. With a time limit for each single write, a client that is merely slow could fill your memory instead.

---

## Code Organization Principles

The codebase follows a strict layering that separates concerns and minimizes the blast radius of bugs.

- **Protocol logic in `frontend/src/crypto/x3dh.ts` and `double-ratchet.ts`** (never in the UI or the services). These two files have zero knowledge of HTTP, WebSocket, or databases. They take bytes in and return bytes out. This makes them independently testable: you can call `generateIdentityKeyPair` in a test file and verify the output without setting up a browser database or a server. It also makes them reusable: if you wanted to use the same X3DH implementation in a CLI tool, you could import them without pulling in any web dependencies.

- **One file that knows how it all fits together.** `crypto-service.ts` is the only place that combines the protocol with storage and the key server. The rest of the app knows `initialize`, `encrypt`, `open`, `renewSession`, `maintainKeys`, `getSafetyNumber`, `onIdentityChange`, `close`, and `erase`, and never touches a private key.

- **Business logic in `backend/app/services/`** (never in the routes). The services receive an `AsyncSession` as a parameter where they need one, and decide who may do what. All SurrealDB queries are in one file, `surreal_manager.py`, so a change to the data layout has one place to go.

- **Schemas for ALL boundaries.** Every message a client can send over the socket has a schema in `schemas/websocket.py` (`SendMessageWS`, `SetTypingWS`, `SetPresenceWS`, `MarkReadWS`), and so does everything the server sends. HTTP request bodies have one too, in `schemas/auth.py`, `schemas/rooms.py`, or next to their route (`ClientKeysUpload` in `api/encryption.py`). This provides runtime validation: if a client sends a malformed payload (missing fields, wrong types, oversized strings), Pydantic rejects it before the data reaches service logic. For example, `ENCRYPTED_CONTENT_MAX_LENGTH = 50000` in `config.py` caps the ciphertext field length. The frontend checks in the other direction with `isWSMessage` in `types/guards.ts`, because TypeScript types say nothing about what a server really sends.

- **Module-level singletons for shared managers.** At the bottom of `backend/app/core/websocket_manager.py`: `connection_manager = ConnectionManager()`. The same goes for `redis_manager`, `surreal_db`, and the services. They are safe to share across the process because everything runs in a single event loop, and `connections` is only changed between two `await`s.

- **Async all the way through (no blocking I/O).** Every database query uses `await session.exec(...)`. Every Redis and SurrealDB call is async. So is every write to a WebSocket, and because such a write can wait for a long time, each connection has a task of its own for it. The heaviest computation left in between is the verification of a passkey signature, which takes far less than a millisecond. If an operation ever became slow (e.g., Argon2 password hashing taking 500ms), it would need to be offloaded to a thread via `asyncio.to_thread` to avoid blocking the event loop.

- **Custom exception hierarchy in `exceptions.py`.** Every error type has its own exception class (`UserExistsError`, `ChallengeExpiredError`, `CredentialVerificationError`, `DatabaseError`, etc.), all inheriting from `AppException`. This allows `exception_handlers.py` to map each exception type to an appropriate HTTP status code and error response. A `UserNotFoundError` returns 404. A `ChallengeExpiredError` returns 400. Without the hierarchy, every error would be a generic 500, and the client would have no idea what went wrong.

- **Tests that say what should happen.** Read the test names in order and you have a description of the system: "does not lose the real message after a damaged copy arrives", "a user can only publish their own keys", "a dead connection is replaced before the next query". When you change something, start by writing the sentence.

---

## Dependencies and Why

### Backend

- **webauthn (py_webauthn):** Implements the WebAuthn/FIDO2 server-side protocol. Handles the CBOR decoding of authenticator data, signature verification across multiple algorithm families (ES256, RS256, EdDSA), and the many checks the specification asks for. The WebAuthn specification is long and full of details. Writing a compliant implementation from scratch would take months and invite subtle bugs in the CBOR parsing alone. It also provides the `bytes_to_base64url` and `base64url_to_bytes` helpers used for credential ids and challenges.

- **sqlmodel:** Combines SQLAlchemy's query builder with Pydantic's validation. You define a model once (like `User` or `IdentityKey`) and get both a database table and typed objects. The `AsyncSession` support via `sqlmodel.ext.asyncio.session` integrates cleanly with FastAPI's async request handlers.

- **alembic:** Database migrations. It compares the models with the database and writes the difference as a script you can read, change, and undo. `just migration` and `just migrate` run it in the dev stack, and every start of the backend container applies what is missing.

- **surrealdb:** The Python client for SurrealDB's WebSocket protocol. The key feature is live query support: a query that keeps running and pushes each new matching record. This eliminates the need for a separate pub/sub system (like Redis Pub/Sub or RabbitMQ) for message delivery. SurrealDB serves as both the message store and the real-time event bus.

- **redis:** The async Redis client, for sessions and challenges. `GETDEL` and key expiry do in one command what would take a transaction and a cleanup job elsewhere.

- **slowapi:** Rate limiting as a decorator on a route. It counts in memory, which fits a single process.

There is no library for message encryption in this list, because the backend does not encrypt. The `cryptography` package is installed, since py_webauthn verifies passkey signatures with it, and the software passkey in the tests uses it too.

### Frontend

- **WebCrypto API (built-in):** Browser-native cryptographic primitives. No npm dependencies for crypto means no supply chain risk from third-party packages in the most security-critical code of the application. A malicious update to an npm crypto package could steal private keys or weaken encryption. With WebCrypto, the crypto implementation is part of the browser itself, updated through the browser's own security process. `subtle.generateKey`, `subtle.deriveBits`, `subtle.encrypt`, `subtle.decrypt`, `subtle.sign`, `subtle.verify`, and `subtle.digest` cover every operation needed for X25519, Ed25519, AES-GCM, HKDF, HMAC, and SHA-512. The implementations run in native code, which is both faster and more resistant to timing attacks than JavaScript implementations. WebCrypto also enforces key usage restrictions at the API level (a key imported for "encrypt" cannot be used for "decrypt"), providing defense in depth.

- **IndexedDB, Web Locks, and BroadcastChannel (built-in):** Storage with transactions, a lock that all tabs share, and a way for one tab to tell the others something. The first two are what makes the ratchet safe in a browser. The third carries the warning about new keys. All of them are used directly, through about a hundred lines in `database.ts` and a handful in `crypto-service.ts`.

- **nanostores:** A minimal state management library. For a chat application, the state management needs are straightforward: "who is online," "what messages are in this room," "is the user typing," "which room is selected." Nanostores provides reactive `atom` (single value), `map` (keyed values), and `computed` (derived value) stores, and `useStore` in `lib/use-store.ts` brings them to the screen. `$connectionStatus` in `websocket-manager.ts` and `$activeRoomMessages` in `messages.store.ts` demonstrate the pattern. Unlike Redux (which requires actions, reducers, and middleware for async operations), nanostores is just get/set/subscribe. The simplicity is the point: fewer abstractions means fewer places for bugs to hide.

- **@tanstack/solid-query:** Manages server state (data fetched from REST APIs): caching, background refetching, and error/loading states. Its provider is mounted in `index.tsx`, but nothing uses it yet. Rooms and messages arrive over two channels, REST and WebSocket, and end up in the same nanostores. It would be a good fit for the user search, which manages its own loading and error state by hand in `UserSearch.tsx`.

- **@fontsource packages:** The three fonts, served from the site itself. Loading them from a font service would tell that service about every visitor, and the content security policy would block it.
