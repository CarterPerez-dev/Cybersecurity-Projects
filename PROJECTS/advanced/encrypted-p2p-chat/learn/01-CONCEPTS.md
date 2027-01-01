# Security Concepts

This document covers the cryptographic and authentication foundations of
the encrypted P2P chat application. Every concept here maps directly to
code in the repository. If you can read and understand this document, you
will know exactly what happens to a message from the moment a user types
it to the moment it appears on the recipient's screen, and why every
step exists.


## End-to-End Encryption

### What It Is

End-to-end encryption (E2EE) is a communication model where only the
two endpoints of a conversation can read the messages exchanged between
them. The defining property is that the server acts as a blind relay: it
stores and forwards encrypted blobs, but it has no key material that
would allow it to decrypt those blobs. The encryption happens on the
sender's device, the decryption happens on the recipient's device, and
at no point between those two devices does the plaintext exist.

This is different from transport encryption (TLS/HTTPS), which encrypts
the link between your device and the server, and between the server and
the other device, but allows the server itself to read everything. With
transport encryption, the server is a trusted intermediary. With E2EE,
the server is an untrusted courier.

The distinction matters because trust is a vulnerability. If the server
can read your messages, then anyone who compromises the server can also
read your messages. That includes attackers who breach the server, rogue
employees, and government agencies with legal authority to compel the
server operator to produce data.

### Why It Matters

The history of messaging security is a history of servers being
compromised, coerced, or caught lying about their access to user data.

**2013: Edward Snowden and the NSA PRISM program.** Snowden leaked
classified NSA documents about PRISM, a surveillance program that
collected user communications from major technology companies including
Google, Microsoft, Yahoo, Facebook, and Apple. The leaked slides spoke of
collection "directly from the servers" of these companies. The companies
denied giving direct access, and the US Privacy and Civil Liberties
Oversight Board later described it this way: the government sends a
selector, such as an email address, and the provider is compelled to hand
over the communications sent to or from it. For the user the result is
the same. These services could read what was on their servers, so they
could be made to comply. The server had access, so the government got
access. The disclosures became one of the strongest pushes for end-to-end
encryption in consumer products.

**2018: The Jeff Bezos phone hack.** A forensic analysis by FTI
Consulting, made public in January 2020, concluded with "medium to high
confidence" that the iPhone of Amazon CEO Jeff Bezos had been compromised
on May 1, 2018 by a video file sent through WhatsApp from Saudi Crown
Prince Mohammed bin Salman's account. The analysts named NSO Group's
Pegasus as a likely tool but found no malware on the phone, and both NSO
and Saudi Arabia denied involvement. Nobody claimed that WhatsApp's
Signal Protocol encryption had been broken. This case is instructive
because it shows both the strength and the boundary of E2E encryption: it
protects messages between devices, but if the device itself is
compromised, the attacker reads the plaintext after decryption. E2E
encryption defends against network and server compromise, not endpoint
compromise.

**2020: Zoom E2E encryption scandal.** Zoom Video Communications
marketed their product as providing "end-to-end encryption" for video
calls. The Intercept (March 2020) reported that it was transport
encryption, and the Citizen Lab at the University of Toronto (April 2020)
found that Zoom's own servers appeared to generate the meeting keys.
Calls were encrypted with AES-128 in ECB mode (a weak cipher mode that
leaks patterns), and Zoom's infrastructure had what it needed to decrypt
call content. The FTC settlement in November 2020 required Zoom to run a
real security program and prohibited them from misrepresenting their
security practices. This case demonstrates that the word "encrypted"
without the qualifier "end-to-end" says little about privacy, and that
the qualifier itself has to be checked.

**2021: ProtonMail logging controversy.** ProtonMail, a Swiss encrypted
email provider that markets itself on privacy, received a legally binding
order from the Swiss authorities, who were acting on a French request
that came through Europol. It had to log and hand over the IP address and
browser information of a French climate activist. ProtonMail's
encryption meant it could not hand over the content of the mailbox, but
it could be made to collect metadata. The server could not read messages,
but it could identify who was sending them. This case shows that E2E
encryption solves the content problem but does not automatically solve
the metadata problem.

The pattern is consistent: any server that CAN read your messages WILL
eventually be made to, whether by government subpoena, by attackers who
breach the infrastructure, or by insiders who abuse their access. The
only reliable defense is a design in which the server never has what it
would need to read the data in the first place.

### How It Works (in this project)

```
Alice's Device                    Server                     Bob's Device
+----------------+          +----------------+          +----------------+
|  Plaintext     |          |                |          |                |
|  "Hello Bob"   |          |  Encrypted     |          |  Plaintext     |
|       |        |   --->   |  blob only     |   --->   |  "Hello Bob"   |
|       v        |          |  No keys       |          |       ^        |
|  AES-256-GCM   |          |  No access     |          |  AES-256-GCM   |
|  encrypt       |          |  No decrypt    |          |  decrypt       |
+----------------+          +----------------+          +----------------+

Keys derived from           Server stores               Keys derived from
Double Ratchet on           ciphertext, nonce,          Double Ratchet on
Alice's device              and header verbatim         Bob's device
```

On the server side, `MessageService` in
`backend/app/services/message_service.py` handles messages. Its docstring
says it in one line: "The server never holds a key, so nothing here can
read a message". The `send` method receives `ciphertext`, `nonce`, and
`header` as strings from the client and passes them to `create_message`
in `backend/app/core/surreal_manager.py`, which writes them to SurrealDB
exactly as they came. The server is a passthrough. It writes what it
receives and reads what it wrote. There is no decryption function
anywhere in the backend that it could call.

On the client side, `sealFor` in `frontend/src/crypto/crypto-service.ts`
returns a function that encrypts for one contact. It calls
`encryptMessage` from `double-ratchet.ts`, receives ciphertext and nonce,
and returns them as base64url-encoded strings for the server. The
plaintext never leaves the device. The only readable copy besides the
recipient's is the one in your own browser's IndexedDB, which is where
your history comes from. The actual symmetric encryption happens in
`aesGcmEncrypt` in `frontend/src/crypto/primitives.ts` using the WebCrypto
API, which runs native code inside the browser rather than JavaScript.
That spares this project from shipping its own AES. It does not hide the
plaintext from the page: the text exists in JavaScript before and after
the call, so a malicious script running on this origin could read it.
That is why the production nginx sends a strict Content-Security-Policy
with every page (`conf/nginx/security.conf`). Whatever comes from the
backend is put into a sandbox on top of that, where a page can neither run
scripts nor read what the site has stored (`conf/nginx/prod.nginx`). No
policy helps against somebody who controls nginx or the files of the site,
though. They decide which code your browser runs.


## The Signal Protocol

### What It Is

The Signal Protocol is a cryptographic ratcheting protocol originally
developed by Trevor Perrin and Moxie Marlinspike at Open Whisper Systems
(now the Signal Foundation). It was designed to provide end-to-end
encryption for instant messaging with strong forward secrecy and
post-compromise security properties.

The protocol was first deployed in the TextSecure application (the
predecessor to Signal) and is described in a series of technical
specifications published at signal.org/docs. It was independently
analyzed in academic papers, including "A Formal Security Analysis of the
Signal Messaging Protocol" by Cohn-Gordon et al. at IEEE EuroS&P 2017,
which proved the security of the protocol's key exchange core under
stated cryptographic assumptions and reported no major flaws in the
design.

The Signal Protocol is now deployed at massive scale. WhatsApp completed
its rollout of Signal Protocol encryption to all users in April 2016,
covering over 1 billion users at the time (now over 3 billion). Google
Messages adopted the Signal Protocol for RCS messaging between its own
users. Facebook Messenger offered it as an optional "Secret
Conversations" mode from 2016 and made it the default in December 2023.
Skype implemented it as "Private Conversations." The protocol's design
has been influential enough that it is effectively the industry standard
for secure messaging.

### The Two Core Components

The Signal Protocol combines two distinct cryptographic mechanisms, each
solving a different problem:

```
Signal Protocol = X3DH (initial handshake) + Double Ratchet (ongoing encryption)

X3DH: "How do Alice and Bob agree on a shared secret
       when Bob might be offline?"

       Solves the ASYNCHRONOUS key agreement problem.
       Bob uploads prekey bundles to the server ahead of time.
       Alice can start a conversation using Bob's prekeys
       without Bob being online.

Double Ratchet: "Once they share a secret, how do they
                 encrypt each message with a UNIQUE key
                 that can never be recovered?"

                 Solves the FORWARD SECRECY and POST-COMPROMISE
                 SECURITY problem. Every message gets its own
                 ephemeral encryption key. Compromising one key
                 does not reveal past or future messages.
```

X3DH runs once at the start of a session. The Double Ratchet runs
continuously for every message after that. The output of X3DH (a shared
secret) is the input to the Double Ratchet (the initial root key). If one
of the two people gets new identity keys, X3DH runs again and a new
session begins.


## X3DH (Extended Triple Diffie-Hellman)

### What It Is

Standard Diffie-Hellman key exchange requires both parties to be online
at the same time. Alice generates a value, sends it to Bob, Bob
generates a value, sends it back to Alice, and they both compute the
shared secret. This works fine for a phone call or a live connection,
but it does not work for asynchronous messaging. If Alice wants to send
Bob a message at 3 AM while Bob's phone is off, standard DH cannot
proceed because Bob is not there to generate and send his half.

X3DH solves this by having Bob pre-generate a set of key material and
upload the public half to the server before going offline. This
pre-generated material is called a "prekey bundle." When Alice wants to
start a conversation, she downloads Bob's prekey bundle from the server
and uses it to compute a shared secret without Bob's participation. When
Bob comes back online, he can compute the same shared secret from the
information Alice sends him, because the mathematics of Diffie-Hellman
allow both parties to independently arrive at the same result.

The "Extended Triple" in X3DH refers to the fact that the protocol
performs three or four separate Diffie-Hellman operations (not just one)
to achieve stronger security properties than a single DH exchange would
provide.

### Key Types

X3DH uses four types of keys. Each has a different lifetime and purpose.
Understanding why four types exist (instead of just one) is essential to
understanding the security model.

**Identity Key (IK): long-term, generated once per account and browser**

The identity key represents the user's cryptographic identity. It is
generated the first time an account opens the chat in a browser, and kept
for as long as that browser keeps its data. This project generates two
identity keypairs, both in `generateIdentityKeyPair` in
`frontend/src/crypto/x3dh.ts`:

- An X25519 keypair for Diffie-Hellman operations
- An Ed25519 keypair for digital signatures

The X25519 keypair participates directly in the DH calculations. The
Ed25519 keypair signs the signed prekey. These are separate keys because
X25519 is a Diffie-Hellman function (it computes shared secrets) and
Ed25519 is a signature scheme (it signs and verifies data). The private
keys are stored in IndexedDB in the browser and nowhere else. They change
only when that copy is gone: when you sign out, clear the site's data, or
open the account in a different browser.

**Signed Prekey (SPK): medium-term, rotated every 48 hours**

The signed prekey is an X25519 keypair that rotates periodically. Its
lifetime here is 48 hours (`SIGNED_PREKEY_ROTATION_HOURS` in
`frontend/src/types/encryption.ts`). The client looks at its newest signed
prekey when the app loads and once an hour while it stays open. If that
key has expired, the client makes a new one and publishes it.

When a new SPK is generated (`generateSignedPreKey` in
`frontend/src/crypto/x3dh.ts`), its public key is signed with the Ed25519
identity key:

```typescript
    signature: bytesToBase64(await ed25519Sign(signingKey, publicKey)),
```

This signature proves that the SPK was created by the holder of that
signing key. When Alice downloads Bob's prekey bundle, she verifies the
signature before using the SPK.

The rotation period is a tradeoff. Shorter rotation provides better
forward secrecy, because old SPKs are deleted sooner, and any DH secrets
computed with them become unrecoverable. Longer rotation means fewer key
management operations. The X3DH specification suggests once a week or
once a month. Signal's own Android app uses two days, and so does this
project.

The private half of an SPK has to live longer than that. Only Bob's client
can make the next one, so while he is away the server goes on handing out
the last one, however old it is. An old prekey is better than nobody being
able to write to him. When Bob returns after two months, he may find a
first message that was written an hour ago and needs that key. So the
client never deletes the private half of an SPK that the server still
hands out.

When the server has the next one, the client writes down that the old one
was replaced (`datePreKeysReplacedBy` in `crypto-service.ts`). From then on
it is kept for another 30 days (`SIGNED_PREKEY_RETENTION_DAYS`), because
Alice may have fetched it just before. Then `forgetOldPreKeys` deletes it,
and only after everything unread has been opened. The server marks the
public half as inactive. So if Bob opens the app every day, an SPK lives
for about 32 days. If he does not, it lives for as long as he is away, and
30 days more.

Alice keeps to the same 30 days. Until Bob answers, every one of her
messages needs the SPK that their session started with, unless he has
opened an earlier one. If he has not answered for 30 days, her client
fetches a new bundle and starts a new session before it encrypts the next
message (`reachablePeer` in `crypto-service.ts`).

**One-Time Prekey (OPK): single use, consumed and deleted**

One-time prekeys are X25519 keypairs that are used exactly once and then
discarded. They are generated in batches by `generateOneTimePreKeys` in
`frontend/src/crypto/x3dh.ts`, and their public halves are uploaded to the
server.

When Alice initiates a conversation with Bob, the server gives Alice one
of Bob's unused OPKs and marks it as consumed (`_spend_one_time_prekey` in
`backend/app/services/prekey_service.py`). The row lock it takes makes
sure that two people asking at the same moment never get the same key.
This OPK participates in the fourth DH operation (DH4) of the X3DH
handshake. When Bob opens Alice's first message, his browser deletes the
private half in the same database transaction that saves the message.
Because the OPK is used only once and then deleted, it provides an
additional layer of forward secrecy specifically for the initial messages
of a conversation.

If Bob has no unused OPKs remaining (they have all been consumed by
other users initiating conversations), X3DH falls back to three DH
operations instead of four. The protocol still works, but the initial
message has slightly weaker forward secrecy because the fourth DH
operation is skipped. The client keeps 100 of them on the server
(`DEFAULT_ONE_TIME_PREKEY_COUNT`) and tops the supply up when fewer than
50 are left (`MIN_ONE_TIME_PREKEY_COUNT`). It checks the supply together
with the signed prekey (`publishKeys` in `crypto-service.ts`).

**Ephemeral Key (EK): generated per session, private half never stored**

The ephemeral key is a fresh X25519 keypair generated by Alice (the
sender) at the moment she initiates a session. It is used in DH2, DH3,
and DH4 of the X3DH handshake. Its private half is never stored; it
exists only in memory for the duration of the key exchange computation.

In `initiateX3DH` in `frontend/src/crypto/x3dh.ts` it is created right
after the signature check, and only the public half leaves the function,
as part of the handshake that goes to Bob:

```typescript
  const ephemeral = await generateX25519KeyPair()
  ...
    ephemeral_key: bytesToBase64(await exportPublicKey(ephemeral.publicKey)),
```

After the shared secret is computed, Alice sends the ephemeral public
key to Bob (so Bob can perform the same DH operations on his side), and
the ephemeral private key goes out of scope. Because the private
component is never persisted, even if Alice's device is later
compromised, the attacker cannot recover it from storage and therefore
cannot recompute the initial shared secret from Alice's side.

### The Math

X3DH performs up to four Diffie-Hellman operations between different
combinations of keys. Each operation produces a 32-byte shared secret.
The secrets are concatenated and fed into HKDF to produce the final
shared key.

```
Alice (sender) has:                  Bob (receiver) has published:
  IK_A  (identity private key)        IK_B  (identity public key)
  EK_A  (ephemeral, just generated)   SPK_B (signed prekey public)
                                      OPK_B (one-time prekey public)

DH Operations (each produces 32 bytes):

  DH1 = X25519(IK_A_private,  SPK_B_public)
         Alice's identity  x  Bob's signed prekey

  DH2 = X25519(EK_A_private,  IK_B_public)
         Alice's ephemeral x  Bob's identity

  DH3 = X25519(EK_A_private,  SPK_B_public)
         Alice's ephemeral x  Bob's signed prekey

  DH4 = X25519(EK_A_private,  OPK_B_public)    [optional]
         Alice's ephemeral x  Bob's one-time prekey

Key Material Derivation:

  F         = 0xFF * 32
  input     = F || DH1 || DH2 || DH3 [|| DH4]
  salt      = 0x00 * 32
  info      = "X3DH"
  SK        = HKDF-SHA256(salt, input, info, length=32)

Associated data for every message that follows (public keys only):

  AD        = IK_A || SIG_A || IK_B || SIG_B

  IK  is the X25519 identity key, SIG the Ed25519 signing key
```

In the codebase, the sender side is `initiateX3DH` in
`frontend/src/crypto/x3dh.ts`. The array holds DH1, DH2, and DH3 in that
order, and DH4 is added when the bundle came with a one-time prekey:

```typescript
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

The receiver side, `receiveX3DH` in the same file, performs the same
operations with the roles reversed. DH1 becomes Bob's SPK private key with
Alice's IK public key, because those are the halves Bob has. The property
of Diffie-Hellman guarantees that `X25519(a_priv, B_pub)` produces the
same result as `X25519(b_priv, A_pub)`, so both sides compute identical
shared secrets.

Both sides then call `deriveSecret`, which turns the DH results into the
shared key and builds the associated data:

```typescript
const X3DH_INFO = new TextEncoder().encode('X3DH')
const EMPTY_SALT = new Uint8Array(HKDF_OUTPUT_SIZE)
const X3DH_F_PREFIX = new Uint8Array(32).fill(0xff)
...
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
```

The 32 bytes of `0xFF` in front of the DH results are the value the X3DH
standard calls F. Its job is domain separation from XEdDSA, the signature
scheme that lets Signal use a single identity key for both DH and
signatures. No properly encoded key on this curve is a run of 32 `0xFF`
bytes, so the input to this HKDF can never be confused with an input that
XEdDSA hashes. This project signs with a separate Ed25519 key and would be
safe without F, but keeping it means the derivation matches the standard.

### Associated Data: Who This Session Belongs To

The second output of X3DH is easy to overlook. `associated_data` begins
with the public identity of both people, one after the other, with the
person who started the session first. A public identity is two keys: the
X25519 identity key and the Ed25519 signing key (`identityBytes` in
`frontend/src/crypto/identity.ts`). After that come both usernames and the
handshake, as text. Nothing in it is secret. It is stored in the ratchet
state and mixed into the authentication tag of every message in the
session, together with that message's header.

That gives a simple guarantee: if Alice and Bob do not hold exactly the
same four keys in exactly the same order, nothing decrypts. A message from
Bob's session with Mallory cannot be passed off as one from Alice, even by
a server that controls every byte on the wire. The tests "rejects a
message from someone other than its named sender"
(`crypto-service.test.ts`) and "will not read a message that belongs to
other identities" (`double-ratchet.test.ts`) check this.

Why the handshake as text, when the keys are what counts? Because two keys
can look different and do the same. A base64 decoder accepts more than one
spelling of the same bytes. X25519 ignores the top bit of a public key.
And for every public key on this curve there are a few others that lead to
the same shared secrets. RFC 7748, which defines X25519, points this out
in section 7 and warns about using a public key as an identifier. So a
server could change the ephemeral key in Alice's handshake, and Bob would
still compute the right secret. He would only believe that he is looking
at a different handshake. With the text in the associated data, one
changed character is enough, and nothing decrypts. The X3DH specification
allows adding information like this to the associated data.

And why the usernames? Because keys do not say whom Alice had in mind.
Suppose she writes to Mallory for the first time, and the server hands her
Bob's keys as Mallory's. If only keys counted, her words for Mallory would
be a perfectly valid message for Bob. He would find them in his own chat
with her, and nothing would look wrong on either side. The X3DH
specification calls this identity misbinding, or an unknown key share
attack (section 4.8), and suggests putting more about both people into the
associated data, such as their usernames. That is what happens here.
Alice's browser writes down the name she sees, "mallory". Bob's browser
uses the name of the account it is signed in to, "bob". The two do not
match, and the message stays closed. The tests "opens for nobody but the
person it was written to" and "opens under no other name than the one of
its sender" (`crypto-service.test.ts`) check both directions.

The names do not prove who somebody is. They only make sure that both
sides mean the same two. If the server hands out keys of its own for
Mallory and keeps Alice's words for itself, the names are right and the
message opens. Against that, there is only the safety number.

### Why Four DH Operations?

Each DH operation provides a specific security property. If any single
operation were removed, a specific class of attack would become possible.

**DH1: IK_A x SPK_B authenticates Alice to Bob**

This operation uses Alice's long-term identity key. Only the holder of
IK_A_private could have produced this DH output with SPK_B_public, apart
from Bob himself, who has the other private half. When Bob computes the
same value using SPK_B_private and IK_A_public and the message decrypts,
he knows that Alice sent it. He cannot prove it to anyone else, because he
could have computed the same value alone. That is the deniability X3DH is
known for. Without DH1, anyone who knows Bob's public SPK could
impersonate any sender.

**DH2: EK_A x IK_B authenticates Bob to Alice**

This operation uses Bob's long-term identity key. Only Bob (the holder
of IK_B_private) can reproduce this DH output. This ensures that nobody
without Bob's identity key can read what Alice sends, not even somebody
who swapped Bob's prekeys on the server. Without DH2, a malicious server
could hand out prekeys of its own and perform a man-in-the-middle attack.

**DH3: EK_A x SPK_B provides forward secrecy**

This operation uses Alice's ephemeral key (generated fresh, never stored)
and Bob's signed prekey (rotated every 48 hours, deleted 30 days after the
next one took its place). Because EK_A_private is discarded immediately and
SPK_B_private is eventually deleted, this DH output becomes unrecoverable
after both keys are gone. Even if both Alice and Bob's identity keys are later
compromised, past session keys derived partly from DH3 cannot be
recomputed. This is the core forward secrecy guarantee.

**DH4: EK_A x OPK_B adds forward secrecy for the first messages**

This operation uses Bob's one-time prekey, whose private half is deleted
as soon as Bob has opened the message that used it. Without DH4, an
attacker who recorded Alice's first messages and later stole Bob's
identity key and an SPK that had not been deleted yet could go back and
decrypt them. That window is about a month long, and longer if Bob was
away. DH4 ensures that even both of those keys are not enough, because
OPK_private was deleted the moment it was used.

DH4 also prevents replay attacks on the initial handshake. An attacker
who records Alice's first message cannot make Bob accept it a second time
as a new session: Bob's side no longer has the OPK private key, and
`answerHandshake` in `crypto-service.ts` refuses with "One-time prekey was
already used".

When the server had no OPK to give, this first line of defense is missing.
The X3DH specification says so openly in its section on protocol replay,
and names a list of observed messages as one way to deal with it. That is
the second line of defense here. When Bob's browser answers a handshake,
it records the ephemeral key in the same transaction that saves the
message (`storeReceivedMessage` in `message-store.ts`). A handshake is
answered only once. A second attempt fails at this record, and the
transaction takes everything else back with it. That holds without an OPK,
after the session has long been forgotten, and when the server delivers
the copy in somebody else's name.

The record only knows the ephemeral key the way it was written. On its own
that would not be enough, because a server could write the same key in
another way. But such a copy never gets this far. It fails at the tag,
since the handshake is part of the associated data. Each of the two covers
what the other one misses: the associated data stops every changed copy,
and the record stops the exact one.

### Prekey Bundle Verification

Before performing any DH operations, Alice verifies that Bob's signed
prekey was signed by the signing key in his bundle. The check is the
first thing `initiateX3DH` does:

```typescript
  const signatureValid = await verifySignedPreKey(
    bundle.identity_key_ed25519,
    bundle.signed_prekey,
    bundle.signed_prekey_signature
  )
  if (!signatureValid) {
    throw new Error('Invalid signed prekey signature')
  }
```

`verifySignedPreKey` decodes the Ed25519 public key, the signature, and
the SPK public key, and asks WebCrypto to verify the signature. Anything
that fails to parse counts as invalid. If verification fails, the entire
X3DH handshake is aborted.

It is worth being precise about what this catches. The DH operations
already authenticate both sides, so why sign the prekey at all? The X3DH
specification gives the reason. Without a signature, a malicious server
could hand Alice a prekey of its own. It still could not read her
messages, because DH2 needs Bob's identity key. But if Bob's identity key
leaked later, the server could then go back and compute everything,
because it already knows the private half of the other prekey. The
signature closes that door by making a swapped prekey visible right away.

And here is what the signature alone does not catch. The signing key
arrives in the same bundle, from the same server, as the prekey it
vouches for. A malicious server could replace the Ed25519 key and the
signed prekey together, and the signature would verify. In Signal, one
identity key does both jobs, so checking that key covers the signature
too. This project uses two keys, and therefore has to treat them as one
wherever an identity is checked:

- The safety number described below is computed from both. If the server
  swapped only the signing key, the numbers still stop matching.
- The associated data contains both. A signing key that the server writes
  into the handshake of Alice's first message makes that message fail on
  Bob's side, so a wrong key never gets into his records.

This is a general lesson about splitting one key into two. The
cryptography stays the same, but every place that said "the key" now has
to say "both keys", and the one that is forgotten is the hole.

### Safety Numbers: Is This Really Bob's Key?

Everything above assumes that Alice has Bob's authentic identity key. She
got it from the server. If the server hands her a key of its own instead,
every calculation works perfectly, with the wrong person. X3DH cannot
solve this, and its specification says so: without a comparison through
some other channel, the parties "receive no cryptographic guarantee as to
who they are communicating with."

The answer is a safety number. Both people compute a number from the
identity keys of both and compare it in person or over a call. The button
in the chat header opens it (`SafetyNumber.tsx`), and
`frontend/src/crypto/safety-number.ts` computes it. For each person it
hashes the user id and both public keys, repeats that 5,200 times, and
turns the result into six groups of five digits:

```typescript
  const keys = identityBytes(identity)
  let digest = concatBytes(new TextEncoder().encode(userId), keys)
  for (let i = 0; i < ITERATIONS; i++) {
    digest = await sha512(concatBytes(digest, keys))
  }
```

The two halves are sorted before they are joined, so Alice and Bob see
the same 60 digits. The repetition makes it expensive to search for
different keys that produce a similar-looking number. If the server had
swapped any of the four keys, Alice's browser and Bob's browser would be
computing from different ones, and the numbers would not match.

A safety number is a check you have to perform. The app cannot do it for
you, and it does not know whether you did.

### When a Contact Gets New Keys

Bob signs out, or opens his account in another browser, and gets a new
identity. Two things can happen next:

- **Bob writes first.** His message carries a new handshake. Alice's
  client answers it, starts a new session, and shows a warning that Bob's
  safety number changed.
- **Alice writes first.** She encrypts to the key she knows, and tells the
  server which key that was (`recipient_identity`). The server sees that
  Bob has published a different one and refuses the message with the error
  code `stale_identity`. Alice's client fetches Bob's new bundle, runs
  X3DH again, and shows the same warning. Her message stays on her screen,
  marked as not sent. It leaves when she presses TRY AGAIN.

The last sentence is the one to think about. The client has the text, and
it has the new keys. It could encrypt the message again and send it, and
Alice would hardly notice. But look at who said that Bob has new keys: the
server. A new browser and an attack look exactly the same at this point.
If the client sent the text again on its own, a malicious server could
refuse any message it wants to read, name a key of its own, and be handed
the text. The warning would appear after the damage was done. So the
server may say that the keys have changed, but only Alice decides that her
text goes to them (`rejectMessage` in
`frontend/src/services/message.service.ts`).

The same has to hold for what is still waiting. Suppose twelve messages
could not be sent during an outage, and Alice presses the button that
sends all of them again. The first one comes back with `stale_identity`.
When she pressed it, she could not know about the new keys, so the other
eleven must not go to them either. That is why a press only counts for the
keys that Bob had at that moment (`sealFor` in
`frontend/src/crypto/crypto-service.ts`). Whatever is still waiting when
he gets other ones is held back until she presses again.

**2017: Should WhatsApp have waited?** This is not a made-up question. On
January 13, 2017, the Guardian reported that WhatsApp answers it the other
way. When a contact has new keys, messages that have not been delivered
yet are encrypted again and sent automatically, and the sender is told
afterwards, if they have turned that notification on. The article first
called this a "backdoor". Security experts objected, the word was
withdrawn the same day, and in June 2017 the paper's own review concluded
that the story had overstated its case. Signal's developers pointed out
that an attack would still be visible to everyone who checks, and that the
one reasonable question was whether the notification should be "blocking"
or "non-blocking". For an app with more than a billion users they
considered non-blocking the right choice, not least because blocking only
for people who turned a setting on would tell the server whom it cannot
attack unnoticed.

This project blocks, and it does so for everyone, without a setting. The
price is one extra click when a friend has a new browser. What it does not
do is insist. TRY AGAIN works whether or not the numbers were compared,
and when Bob writes first, Alice's next reply goes to his new keys without
another question. If you need the stricter behavior, `04-CHALLENGES.md`
has a challenge for it.

Messages can also arrive late. One that Bob sent from his old browser may
reach Alice after she has heard from the new one. She can still read it,
but it must not bring the old identity back, or her next reply would be
encrypted for a browser Bob has left. So her client remembers when it last
saw Bob's current identity in use, and a message from another identity
takes its place only if it was sent later than that (`withOpenedSession`
in `crypto-service.ts`).

Why can a date decide this? Because the server takes messages only from
the browser whose keys it is publishing. Every message names the key it
was sent with (`sender_identity`), and a browser that has been replaced by
a newer sign-in is refused and told to reload. Two identities of one
person are therefore never in use at the same time, and the one that wrote
last is the one to answer. If Bob goes back to his old browser, its next
message is the latest. It brings the old keys back, along with another
warning.

The dates come from the server, since Alice's and Bob's own clocks may
disagree. So a dishonest server can lie about them, and it is worth
thinking through what that gets it. Suppose it makes up an identity of its
own and delivers a message from it as Bob's:

- **With a later date** than Bob's last message, the made-up identity
  becomes the current one. Alice is warned, as she is whenever the current
  identity changes, for whatever reason.
- **With an earlier date**, it passes for a late message from an old
  browser. The current identity stays the same, so there is no warning,
  and the safety number still matches the real Bob. His number is right,
  and yet the words are not his.

So the date may decide whom Alice answers, but not whom she believes. Only
the keys can say something about that. Her client compares them for every
message it opens. If they are not the ones Bob was using until then, the
message gets a mark that stays with it (`from_other_keys`): "SENT WITH
OTHER KEYS THAN THIS CONTACT WAS USING. ASK THEM IN PERSON IF THEY WROTE
THIS".

Why a mark and not a refusal? Because honest messages can look exactly the
same:

- The first message from Bob's new laptop gets the mark, together with the
  warning. The next one does not, because by then the new keys are the
  ones he is using.
- A message from his old browser gets it when it arrives after Alice has
  heard from the new one.
- The case she will notice most: she was away, and in that time Bob wrote
  more than one page of messages (50) and changed browsers. Her client
  opens the newest page first. When she scrolls up, everything from before
  the change comes late, and every single message there is marked.

All of these are genuine, and nothing about them proves it. The client
cannot tell them from forged ones, so it does not pretend to. Refusing
would lose real messages, and saying nothing would vouch for false ones.

The mark has limits of its own. The very first message from a contact has
none, since there are no other keys to compare it with. And after a
change, only the first message is marked. Those that follow with the same
keys are not, because from then on it is up to the warning and the safety
number. If the keys change back before Alice has compared anything, the
messages from in between stay on her screen without a mark, wherever their
dates put them. So when she finds a mark, she should not only ask Bob
about that one message. She should ask whether he used another browser at
all. For contacts she has verified, challenge 2 in `04-CHALLENGES.md` goes
further.

And no mark helps against a server that holds messages back or shows them
in a different order. The encryption protects what a message says, not
when it was sent. Only the first date is up to the server, though. A
message that Alice's browser has opened keeps the date it had then, and
nothing the server says later can move it.

### Who Is Behind a Name?

So far, this was all about keys. But Alice does not write to a key. She
writes to a chat that says "Bob" at the top, and it is the server that
says who that is. Abusing this takes no cryptography. The server could
leave every key alone and simply name somebody else as the other person in
Bob's chat. That person's keys would be new to Alice's browser, so there
would be nothing to compare them with, and no warning.

That is why the browser remembers people as well as keys. When it sees a
chat for the first time, it stores the person, a user id together with a
username, for the room, for the username, and for the account
(`findReplaced` in `frontend/src/crypto/people-store.ts`). From then on,
each of the three has to lead to the same person. If one of them does not,
the chat is closed, and a warning stays on the screen: "CHAT CLOSED". When
the server names the right person again, the chat is back with its history.

The name itself has to be possible, too. Every username is made of lower
case letters, digits, `_`, and `-`. A "@Bob" with a capital letter, or a
"@bob" with one letter from another alphabet, belongs to no account. It
can only be there to be taken for the real one, so a chat with a name like
that stays closed from the start (`isUsername` in
`frontend/src/lib/people.ts`).

Alice herself is part of this. The server also says who is signed in, and
everything the browser knows is stored for that account. If it could turn
Alice into somebody else, her browser would open an empty database, and
everybody would be a stranger again, without a warning. So the browser
remembers which account a passkey opened first (`beginSession` in
`frontend/src/services/session.service.ts`). If the server gives another
answer when she signs in, or another username than the one she typed, the
browser refuses it. If the answer changes later, the session ends with a
warning that says "SIGNED OUT".

There is one exception. A server can lose its database, and then everybody
has to register again. Alice gets a new passkey and a new account, with
the username she had before. Her old chats stay behind, and all her
contacts are strangers to the new account. A dishonest server could cause
the same thing on purpose. So it is allowed, but not quietly. A warning,
"NEW ACCOUNT", stays on the screen and tells her to compare safety numbers
again.

Why close the chat, when new keys only bring a warning? Because new keys
are part of everyday life, and turning into somebody else is not. Accounts
in this project are never renamed or deleted, so an honest server has no
reason to change its answer. There is nothing here for Alice to weigh up.

This is trust on first use, for people as it is for keys, and it has the
same limits:

- **The first answer counts.** For somebody Alice has never met in this
  browser, the server can hand out keys of its own, and the browser
  remembers the lie. The same goes for her own account the first time she
  signs in there. What she can check is her username in the top bar, if
  the screen is wide enough to show it.
- **It needs a memory.** Signing out erases it, and another browser never
  had it. The app asks the browser to keep what it has stored
  (`askToKeepStorage` in `frontend/src/crypto/database.ts`), but the
  browser decides. One that says no may delete everything when the disk is
  nearly full, and Safari also when a site was not used for seven days of
  browsing. Then Alice's history is gone, and everybody she knows is a
  first contact. No warning appears, because nothing is left to compare
  with. A response header called `Clear-Site-Data` would have the same
  effect, which is why nginx removes it from the backend's answers
  (`conf/nginx/proxy.conf`).
- **It is about usernames, and not about display names.** Everybody can
  choose any display name. That is why the username stands next to it, in
  the sidebar, at the top of a chat, with the safety number, and in the
  warnings. A stranger can open a new chat as "Bob", but not as "@bob".
  They can do it as "@b0b" or "@bobb", though. Those are proper usernames,
  and only Alice can tell that they are not the Bob she means.

The safety number helps in all of these cases. It is made of user ids and
keys, and no name goes into it. If the number in this chat matches the one
Bob reads out, then the other end of this chat is Bob, whatever it says at
the top.


## Double Ratchet Algorithm

### What It Is

The Double Ratchet is an algorithm for managing encryption keys in an
ongoing conversation. It was developed by Trevor Perrin and Moxie
Marlinspike as part of the Signal Protocol, building on earlier work
from the Off-the-Record (OTR) messaging protocol.

The Double Ratchet provides two critical security properties that go
beyond what a static shared key could provide:

1. **Forward secrecy.** Compromising a current key does not expose past
   messages. Even if an attacker steals the current encryption key, they
   cannot derive previous keys and therefore cannot decrypt earlier
   messages.

2. **Post-compromise security (break-in recovery).** After a key
   compromise, future messages become secure again once new DH ratchet
   steps have occurred. If an attacker temporarily gains access to key
   material and then only listens, they lose access to the conversation
   as soon as it moves on to key pairs they never saw.

The name "Double Ratchet" refers to the fact that it combines two
ratcheting mechanisms: a **DH ratchet** (Diffie-Hellman ratchet) that
advances when the conversation's turn changes, and a **symmetric
ratchet** (hash ratchet) that advances with every single message.

### The Three Chains

The Double Ratchet maintains three linked KDF chains: the root chain,
the sending chain, and the receiving chain.

```
Root Chain (KDF_RK)
  |
  |-- [DH ratchet step] --> new root key + new chain key
  |
  +-- Sending Chain (KDF_CK)
  |     |-- advance --> Message Key 1 --> Encrypt msg 1
  |     |-- advance --> Message Key 2 --> Encrypt msg 2
  |     +-- advance --> Message Key 3 --> Encrypt msg 3
  |
  +-- Receiving Chain (KDF_CK)
        |-- advance --> Message Key 1 --> Decrypt msg 1
        |-- advance --> Message Key 2 --> Decrypt msg 2
        +-- advance --> Message Key 3 --> Decrypt msg 3
```

Each chain is a sequence of key derivation operations. The root chain
produces new sending and receiving chain keys through the DH ratchet.
The sending and receiving chains produce individual message keys through
the symmetric ratchet. Every message key is used exactly once and then
discarded.

### KDF Chain Operations

**KDF_RK: Root Key Derivation**

The root chain advances during a DH ratchet step. It takes the current
root key and a fresh DH output (from a new DH key exchange) and
produces a new root key and a new chain key.

Reference: `deriveRootAndChain` in `frontend/src/crypto/double-ratchet.ts`

```typescript
const RATCHET_INFO = new TextEncoder().encode('DoubleRatchet')
...
const KEY_LENGTH = 32
...
async function deriveRootAndChain(
  keyPair: CryptoKeyPair,
  peerPublicKey: Uint8Array,
  rootKey: Uint8Array
): Promise<[Uint8Array, Uint8Array]> {
  const sharedSecret = await x25519DeriveSharedSecret(
    keyPair.privateKey,
    await importX25519PublicKey(peerPublicKey)
  )
  const derived = await hkdfDerive(
    sharedSecret,
    rootKey,
    RATCHET_INFO,
    KEY_LENGTH * 2
  )
  return [derived.slice(0, KEY_LENGTH), derived.slice(KEY_LENGTH)]
}
```

HKDF-SHA256 is used with the current root key as the salt and the DH
output as the input key material. The info string `DoubleRatchet` keeps
this use of HKDF apart from the one in X3DH, which uses `X3DH`. The output
is 64 bytes, split in half: the first 32 bytes become the new root key,
the last 32 bytes become the new chain key. This split ensures that
knowing the chain key does not reveal the root key, maintaining the
separation between the root chain and the message chains.

**KDF_CK: Chain Key Derivation**

The symmetric chains advance with every message. Each step takes the
current chain key and produces the next chain key and a message key.

Reference: `deriveMessageKey` in `frontend/src/crypto/double-ratchet.ts`

```typescript
const MESSAGE_KEY_BYTE = new Uint8Array([0x01])
const CHAIN_KEY_BYTE = new Uint8Array([0x02])
...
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

Two separate HMAC-SHA256 computations are performed using the same chain
key but with different constants, the ones the Signal specification gives
as its example:

```
chain_key --+-- HMAC(chain_key, 0x01) --> message_key    (used once, discarded)
            |
            +-- HMAC(chain_key, 0x02) --> next_chain_key (kept for future)
```

The use of different constants (0x01 and 0x02) is essential. If the same
constant were used, the chain key and message key would be identical,
which would mean that anyone who learned a single message key would hold
the chain key and could derive all future keys. By using different HMAC
inputs, the message key and the next chain key are cryptographically
independent: knowing one does not reveal the other.

The message key is used exactly once to encrypt or decrypt a single
message, then discarded. The next chain key replaces the current chain
key and is used to derive the next message key. This one-way chain is
what provides forward secrecy within a single DH ratchet epoch.

### The DH Ratchet Step

The symmetric ratchet handles the simple case: sequential messages from
the same sender. But it cannot, on its own, provide post-compromise
security. If an attacker compromises a chain key, they can derive all
future message keys from that chain. The DH ratchet solves this.

Every message header carries the sender's current DH public key. A DH
ratchet step occurs when a message arrives with a key the recipient has
not seen before, which happens whenever the conversation's direction
changes. The recipient then advances the root chain twice. The first
advance uses their existing key pair and gives the chain for receiving
this message. The second uses a brand new key pair and gives the chain
for their own next messages.

```
Message flow and DH ratchet steps:

Alice starts. She makes a new pair A1 and uses Bob's signed prekey S as
his first ratchet key:
  RK1, chain_a = KDF_RK(SK, DH(A1, S))
  A1 --> msg1(mk1), msg2(mk2), msg3(mk3)
  [symmetric ratchet advances 3 times, same DH key]

Bob sees A1 for the first time and takes one DH ratchet step:
  receiving:  RK1, chain_a = KDF_RK(SK,  DH(S,  A1))   what Alice has
  sending:    RK2, chain_b = KDF_RK(RK1, DH(B1, A1))   B1 is brand new
  B1 --> msg4(mk1'), msg5(mk2')

Alice sees B1 for the first time and does the same:
  receiving:  RK2, chain_b = KDF_RK(RK1, DH(A1, B1))   what Bob has
  sending:    RK3, chain_c = KDF_RK(RK2, DH(A2, B1))   A2 is brand new
  A2 --> msg6(mk1''), msg7(mk2'')
```

Each DH ratchet step introduces fresh random entropy (from the newly
generated DH keypair) into the key derivation chain. Suppose an attacker
copied Alice's entire state just before msg4 arrived. They hold A1, so
they can follow the receiving half and read msg4 and msg5. But A2 is
generated after the copy was made. The attacker cannot compute
DH(A2, B1), so RK3 and everything after it is out of reach.

The implementation is `performDHRatchet` in
`frontend/src/crypto/double-ratchet.ts`, with the two halves one after the
other:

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
```

The rest of the function stores the results, remembers how many messages
were sent in the chain that just ended
(`previous_sending_chain_length`), and sets both message counters back to
zero.

The start of a conversation uses the same functions.
`initializeRatchetSender` runs the sending half once, so Alice can write
immediately. `initializeRatchetReceiver` only stores the shared secret as
the root key and the signed prekey pair as the first ratchet key pair, and
waits. Bob's first ratchet step happens when he reads Alice's first
message.

### Out-of-Order Message Handling

Messages can be opened out of order. If Alice sends messages 1, 2, 3 and
Bob opens 1, then 3 (message 2 is delayed), Bob needs to:

1. Process message 1 normally (derive mk1, decrypt)
2. When processing message 3, recognize that message 2 was skipped
3. Derive and cache mk2 (so it can be used later when message 2 arrives)
4. Derive mk3 and decrypt message 3

The skipped message key mechanism handles this. `skipMessageKeys` in
`frontend/src/crypto/double-ratchet.ts` is called with the message number
from the header. It walks through the gap, deriving and caching each
skipped message key:

```typescript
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
```

The skipped keys are stored in a map whose keys combine the sender's DH
public key and the message number (`skippedKeyId`). Both parts are
necessary because message numbers reset with each DH ratchet step:
message 0 under DH key A1 is different from message 0 under DH key A2.

`takeMessageKey` looks into this map first. If the header matches a
cached key, that key is used and removed. Otherwise, if the header brings
a new DH key, it first skips to the end of the old chain (the header says
how long it was) and then takes a ratchet step. Finally it skips to the
right number in the current chain and derives the key.

Security limits prevent abuse. An attacker who sends messages with
enormous message numbers could force the ratchet to derive and store
millions of keys, exhausting memory. Two limits are enforced, both in
`frontend/src/types/encryption.ts`:

- `MAX_SKIP_MESSAGE_KEYS = 1000`: No more than 1000 message keys can be
  skipped in a single gap. If a message arrives claiming to be message
  number 5000 when we expect message 0, it is refused. After a very long
  absence a genuine message can be that far ahead, too. The client then
  opens earlier messages first, which closes the gap (`catchUp` in
  `frontend/src/services/message.service.ts`).

- `MAX_CACHED_MESSAGE_KEYS = 2000`: The total number of cached skipped
  keys across all ratchet epochs. When the cache is over the limit, the
  oldest keys are dropped, and the messages they belong to can no longer
  be opened.

### A Header Is Only a Claim

Think about the order of events when a message arrives. The header says
which key to use, so the ratchet has to act on the header to find the key.
But the header is only proven genuine when the ciphertext authenticates,
and that happens last. If the ratchet had already moved by then, a single
forged header would be enough to push it off course, and every real
message after that would fail. An attacker would not need to break any
cryptography to destroy a conversation.

So `decryptMessage` in `frontend/src/crypto/double-ratchet.ts` does all of
its work on a copy. The real state changes only after the tag has been
verified:

```typescript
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
```

If `aesGcmDecrypt` throws, the copy is thrown away and it is as if the
message had never arrived. No key was used up, no chain moved, no ratchet
step happened. The Signal specification requires exactly this: when
decryption fails, changes to the state are discarded. The test "leaves the
ratchet exactly as it was, even with a forged key" compares the state
before and after.

### Forward Secrecy Proof

Here is a step-by-step walkthrough of why compromising key material at
time T does not expose messages before T.

Assume an attacker steals chain_key_N, the chain key that is about to
produce the key for message N.

```
What the attacker CAN compute (forward direction):
  message_key_N   = HMAC(chain_key_N, 0x01)
  chain_key_N+1   = HMAC(chain_key_N, 0x02)
  message_key_N+1 = HMAC(chain_key_N+1, 0x01)
  ... and so on for the rest of this chain

What the attacker CANNOT compute (backward direction):
  chain_key_N  -/->  chain_key_N-1

  Why? Because HMAC is a one-way function.

  chain_key_N = HMAC(chain_key_N-1, 0x02)

  Given chain_key_N, you cannot solve for chain_key_N-1.
  This would require inverting HMAC-SHA256, which is
  computationally infeasible (preimage resistance).

Therefore:
  message_key_N-1 = HMAC(chain_key_N-1, 0x01)  <-- UNREACHABLE
  message_key_N-2 = HMAC(chain_key_N-2, 0x01)  <-- UNREACHABLE
  message_key_1   = HMAC(chain_key_1, 0x01)    <-- UNREACHABLE
```

The attacker can decrypt messages N, N+1, N+2, and so on (until the
next DH ratchet step introduces new entropy). But they cannot decrypt
any message before N. All past message keys are derived from chain keys
that are computationally inaccessible given only chain_key_N.

Now consider what happens at the next DH ratchet step. Bob sends a
message with a new DH public key B2. Alice generates a new keypair A3
and performs DH(A3_priv, B2_pub). This produces a fresh DH output that
the attacker cannot predict (because they do not know A3_priv, which
was just generated from secure random data). The new root key and chain
key are derived from this fresh DH output through KDF_RK. The
attacker's knowledge of the old chain key becomes useless. This is
post-compromise security: the system self-heals.

Be clear about what the proof covers. It is about keys. Two things on a
real device fall outside it. Cached keys for skipped messages are still
there, because their messages have not arrived yet. And the readable text
of your history sits in IndexedDB, because you want to scroll back.
Somebody who copies the whole browser profile does not need any key to
read that.


## AES-256-GCM Encryption

### What It Is

AES-256-GCM is the symmetric cipher used to encrypt each individual
message. It is an AEAD (Authenticated Encryption with Associated Data)
cipher, meaning it provides both confidentiality (nobody can read the
message without the key) and integrity (nobody can modify the message
without detection) in a single operation.

AES-256-GCM combines the AES block cipher in Counter mode (CTR) for
encryption with GHASH for authentication. The "256" refers to the key
size (256 bits / 32 bytes). The "GCM" stands for Galois/Counter Mode.

Each message key derived from the Double Ratchet's symmetric chain is
used as the AES-256-GCM key. A fresh random nonce (also called IV, for
initialization vector) is generated for every message. The ciphertext
includes a 128-bit authentication tag that detects any tampering.

### How It's Used

The encryption flow is:

1. The Double Ratchet derives a message key (32 bytes) via KDF_CK
2. A random 12-byte nonce is generated using `crypto.getRandomValues`
3. AES-256-GCM encrypts the plaintext using the message key and nonce
4. Associated data (the public identities of both people, the handshake,
   and the message header) is authenticated but not encrypted
5. The output is ciphertext + a 16-byte authentication tag (WebCrypto
   appends the tag to the ciphertext)

The associated data is put together by `authenticatedData` in
`frontend/src/crypto/double-ratchet.ts`:

```typescript
  const fields = [
    header.dh_public_key,
    header.message_number,
    header.previous_chain_length,
  ]
  return concatBytes(
    state.associated_data,
    new TextEncoder().encode(JSON.stringify(fields))
  )
```

`state.associated_data` comes from X3DH. It is the four public identity
keys, 44 bytes each and 176 bytes together, followed by the handshake as
text. The header fields go into an array because two clients could write
the same JSON object with its keys in a different order, and both sides
must produce exactly the same bytes. The handshake is written as an array
for the same reason.

The encryption itself is `aesGcmEncrypt` in
`frontend/src/crypto/primitives.ts`, on top of the WebCrypto API:

```typescript
  const nonce = globalThis.crypto.getRandomValues(
    new Uint8Array(AES_GCM_NONCE_SIZE)
  )
  const ciphertext = await subtle.encrypt(
    { name: AES_GCM, iv: nonce, additionalData: source(associatedData) },
    await subtle.importKey('raw', source(key), AES_GCM, false, ['encrypt']),
    source(plaintext)
  )
  return { ciphertext: new Uint8Array(ciphertext), nonce }
```

`aesGcmDecrypt` in the same file mirrors this with `subtle.decrypt`.
WebCrypto throws an `OperationError` if authentication fails, which means
that the ciphertext was tampered with, the wrong key was used, or the
associated data does not match. It does not say which, and it never
returns partial plaintext.

### Why Not Just AES-CBC?

AES-CBC (Cipher Block Chaining) is the other commonly seen AES mode. It
provides confidentiality but not integrity. A CBC-encrypted message can
be modified by an attacker (bit-flipping attacks) without the recipient
detecting the modification. To add integrity, you need a separate HMAC
over the ciphertext, which adds complexity and opportunities for
implementation errors.

GCM handles both in a single operation. It also has practical
performance advantages: the CTR-mode encryption in GCM is parallelizable
and benefits from AES-NI hardware instructions, while CBC encryption is
inherently sequential (each block depends on the previous ciphertext
block).

AES-GCM is standardized by NIST (SP 800-38D), and TLS 1.3 requires every
implementation to support AES-128-GCM.

Signal itself made a different choice, for a reason worth knowing. The
Double Ratchet specification recommends AES-256 in CBC mode combined with
HMAC, or an SIV mode, because these forgive a message key that is
accidentally used twice. GCM does not forgive it: a repeated key and nonce
lets an attacker cancel out the encryption and forge messages. This
project uses GCM, the authenticated mode that every browser's WebCrypto
offers, and takes care that a key is never used twice (see below).

### Parameters

As defined in `frontend/src/types/encryption.ts`:

```
X25519_KEY_SIZE     = 32   (256 bits)
AES_GCM_NONCE_SIZE  = 12   (96 bits)
HKDF_OUTPUT_SIZE    = 32   (256 bits)
```

There is no constant for the AES key size, because the key decides it. A
message key is the output of HMAC-SHA256, which is 32 bytes long, and
WebCrypto does AES-256 when it is given a key of that length.

The 12-byte (96-bit) nonce is the recommended size for GCM. Longer
nonces are allowed by the specification but require additional internal
processing. The authentication tag is 128 bits (16 bytes), which is the
full-length tag and the default in WebCrypto.

A 256-bit key leaves room for the future. Grover's algorithm on a large
quantum computer would cut the effective strength of a symmetric key in
half: AES-256 would drop to about 128 bits, which is still out of reach,
while AES-128 would drop to 64.

The nonce must be unique per key. Because each message key from the
Double Ratchet is used exactly once, the nonce uniqueness requirement is
automatically satisfied even if the random number generator produced a
collision: the same nonce with a different key is not a problem. This is
a subtle but important point. The Double Ratchet's key-per-message
design means that nonce reuse (which would be catastrophic with a static
key) is not a realistic concern here.

That argument only holds if a message key really is used once, and in a
browser this takes some care. Two tabs that encrypt at the same moment
could both read the same chain key from storage. So every ratchet
operation runs under a lock that all tabs of the browser share
(`exclusively` in `crypto-service.ts`, built on the Web Locks API). And
the advanced ratchet is saved before the ciphertext is handed out
(`sealFor` in the same file), so a crash at the wrong moment wastes a
message number instead of using a key twice.


## WebAuthn / Passkeys

### What It Is

WebAuthn (Web Authentication) is a W3C standard (first published in
March 2019, Level 2 in April 2021, Level 3 in August 2026) for
passwordless authentication using public key cryptography. Instead of
passwords, users authenticate using asymmetric key pairs managed by an
authenticator: a hardware security key (YubiKey, SoloKey), a platform
authenticator (Touch ID, Face ID, Windows Hello, Android biometrics), a
password manager, or a phone used from another device.

The term "passkey" refers to a discoverable credential (also called a
"resident key"): one the authenticator can find by itself, without being
told which account to look for. Many passkeys are synced across devices
through a credential manager (iCloud Keychain, Google Password Manager,
1Password, etc.). Others stay on the one device that made them, such as
those on a hardware security key.

The key insight is that with WebAuthn, the website never sees the private
key. The server stores only the public key and a credential ID.
Authentication is a challenge-response protocol: the server sends a
random challenge, the authenticator signs it with the private key, and
the server verifies the signature with the stored public key. No secret
is transmitted, no secret is stored on the server, and there is nothing
for an attacker to steal from the server that would allow them to sign in
as the user elsewhere.

### Why Not Passwords?

Passwords are the primary attack vector for authentication compromise.
Here is why, specifically in the context of an encrypted messaging
application:

**Phishing.** An attacker creates a convincing replica of the login page
and tricks the user into entering their password. With WebAuthn, the
credential is bound to the domain of the website it was created for. If
the user visits `evil-chat.com` instead of `real-chat.com`, the browser
will not offer the credential for `real-chat.com` because the domain does
not match. The user cannot be tricked into authenticating to the wrong
site, because there is nothing they could be tricked into doing. This is
automatic and requires no user awareness of the attack.

**Credential stuffing.** Users reuse passwords across services. When one
service is breached (and breaches of password databases happen
constantly; the Collection #1 compilation of January 2019 alone held 773
million email addresses and 21 million different passwords), attackers
try those passwords against other services. WebAuthn credentials are
unique per relying party (website). There is no password to reuse.

**Keyloggers.** Malware that captures keystrokes can record passwords as
users type them. WebAuthn authentication uses biometric verification
(fingerprint, face) or a PIN that unlocks the authenticator. Even if a
keylogger captured the PIN, the PIN alone is useless without the
authenticator itself.

**Server compromise.** If a server stores password hashes and the
database is stolen, attackers can attempt offline cracking. In the 2022
LastPass breach, the encrypted password vaults of more than 25 million
users were stolen, and vaults with weak master passwords can be attacked
offline for as long as the thieves like. With WebAuthn, the server stores
only public keys. Stealing public keys gives the attacker nothing: you
cannot derive a private key from a public key, and you cannot forge a
signature without the private key.

### Registration Flow

```
Step 1: Client requests registration options
  Client ----> POST /auth/register/begin ----> Server

  Server:
    - Refuses a username that is taken
    - Generates a 32-byte random challenge and a 64-byte user handle
    - Stores name and handle in Redis under the challenge, for 10 minutes
    - Returns WebAuthn PublicKeyCredentialCreationOptions

Step 2: Browser creates credential
  Browser ----> navigator.credentials.create(options) ----> Authenticator

  Authenticator:
    - Prompts user for biometric/PIN verification
    - Generates a new keypair for this site
    - Keeps the private key (the website never sees it)
    - Returns the new public key and a credential ID

Step 3: Client sends the result for verification
  Client ----> POST /auth/register/complete ----> Server

  Server:
    - Takes the pending registration out of Redis (it works only once)
    - Verifies challenge, origin, and site (RP ID)
    - Verifies that the user gave a biometric or PIN
    - Saves user and PUBLIC KEY + credential ID together in PostgreSQL,
      with the ways to reach the authenticator (USB, phone, built in)
    - Starts a session and sets the session cookie
```

Implementation reference: `generate_registration_options` in
`backend/app/core/passkey/passkey_manager.py`. A 32-byte challenge is
generated with `secrets.token_bytes(WEBAUTHN_CHALLENGE_BYTES)`, and the
WebAuthn options are constructed with RP configuration, user information,
and authenticator requirements:

```python
            attestation = AttestationConveyancePreference.NONE,
            authenticator_selection = AuthenticatorSelectionCriteria(
                resident_key = ResidentKeyRequirement.REQUIRED,
                user_verification = UserVerificationRequirement.REQUIRED,
            ),
```

`ResidentKeyRequirement.REQUIRED` asks for a discoverable credential
(passkey). `UserVerificationRequirement.REQUIRED` asks for a biometric or
PIN. `AttestationConveyancePreference.NONE` means the server does not ask
the authenticator to prove its make and model, so there is no certificate
to check, and the server takes the public key as given. For a chat app
that is the right call: it does not matter which brand of authenticator
you own.

`verify_registration` in the same file calls the library's
`verify_registration_response` with `require_user_verification = True`.
That part matters. The options sent to the browser are only a request,
and a modified client could ignore them. The authenticator reports in its
signed data whether it verified its user, and checking that flag is what
enforces the rule.

### Authentication Flow

```
Step 1: Client requests authentication options
  Client ----> POST /auth/authenticate/begin ----> Server

  Server:
    - Generates new 32-byte challenge
    - Remembers it in Redis for 10 minutes
    - Returns WebAuthn PublicKeyCredentialRequestOptions

Step 2: Browser signs challenge
  Browser ----> navigator.credentials.get(options) ----> Authenticator

  Authenticator:
    - Prompts user for biometric/PIN
    - Signs challenge, origin, and site with the private key
    - Increments its signature counter, if it keeps one
    - Returns assertion (signature + counter)

Step 3: Client sends assertion for verification
  Client ----> POST /auth/authenticate/complete ----> Server

  Server:
    - Deletes the challenge from Redis, refusing one it did not issue
    - Looks up the stored public key by credential ID
    - Verifies signature using stored public key
    - Verifies challenge, origin, site, and user verification
    - Checks signature counter INCREASED (clone detection!)
    - Updates stored counter value
    - Starts a session and sets the session cookie
```

Implementation reference: `begin_authentication` and
`complete_authentication` in `backend/app/services/auth_service.py`, with
`generate_authentication_options` and `verify_authentication` in
`passkey_manager.py` doing the WebAuthn part. The username is optional.
Without one, the authenticator offers the passkeys it has for this site
and the server learns who is signing in from the credential ID. With one,
the options name that account's passkey and how it can be reached
(`to_descriptor` in `backend/app/models/Credential.py`), so the browser
knows whether to ask for a USB key, a phone, or its own fingerprint
reader.

The challenge is deleted from Redis before the signature is checked. A
captured response therefore cannot be used a second time, even within the
10 minutes.

### Clone Detection

Hardware authenticators (YubiKeys, Titan keys, etc.) maintain an
internal signature counter that increments every time the authenticator
is used. This counter is included in the signed assertion data. The
server stores the latest counter value and checks that each new
authentication presents a higher counter.

If the server receives an assertion with a counter value that has not
increased (or has decreased), the WebAuthn specification
calls that a signal, but not proof, of a clone. It names three possible
reasons:

1. There are two or more copies of the private key, and they are in use
   at the same time
2. The authenticator is malfunctioning
3. Two responses were processed in a different order than the
   authenticator made them

The specification leaves the reaction to each site. This project refuses
the sign-in.

`verify_authentication` in `backend/app/core/passkey/passkey_manager.py`
passes the stored counter to the library:

```python
        verified = verify_authentication_response(
            credential = credential,
            expected_challenge = expected_challenge,
            expected_rp_id = self.rp_id,
            expected_origin = self.rp_origin,
            credential_public_key = credential_public_key,
            credential_current_sign_count = credential_current_sign_count,
            require_user_verification = True,
        )
```

The library raises an error when the new counter is not greater than the
stored one, unless both are 0. Many authenticators, particularly those
that sync passkeys between devices, always report 0, because there is no
single device that could keep count. For them, clone detection is simply
not available. This follows the WebAuthn specification's guidance.

If the check passes, `record_sign_in` in `auth_service.py` saves the new
counter before the user is given a session.


## Comparing Secrets in Constant Time

There is a classic mistake that this project avoids by never comparing a
secret value by hand. It is worth knowing anyway, because the first
feature you add might have to.

The obvious way to compare two byte strings stops at the first byte that
differs. That leaks information through timing: the longer the comparison
takes, the more leading bytes were right. An attacker who can make many
attempts and measure the response time can work out the correct value one
byte at a time, instead of having to guess all of it at once.

```
Naive:          check byte 0, byte 1, ... and stop at a difference
                time grows with the number of correct leading bytes

Constant time:  go through every byte and collect the differences,
                then ask once at the end whether there were any
                same time for every input of the same length
```

Timing side-channel attacks are not theoretical. In 2009, Nate Lawson
showed that Google's Keyczar library gave away HMACs through exactly this
kind of early return: an attacker could guess the correct value one byte
at a time. In 2010 he and Taylor Nelson found the same mistake in every
OpenID library they reviewed.

This is how the project gets by without a comparison of its own:

- **The tag of every message** is checked by WebCrypto, inside native
  code (`aesGcmDecrypt` in `frontend/src/crypto/primitives.ts`).
- **Signatures** are verified by WebCrypto in the browser, and for
  passkeys by the WebAuthn library on the server. A signature is public,
  so there is nothing to leak.
- **Session tokens** are looked up, not compared. The token is part of a
  Redis key, and a lookup by hash does not reveal how much of a wrong
  guess was right.

If you add a feature that has to compare a MAC or a token, do not write
the loop yourself. In the browser, `subtle.verify` compares an HMAC, and
the WebCrypto specification requires that comparison to be constant time.
In Python, use `hmac.compare_digest`.


## How These Concepts Relate

The following diagram shows how the major concepts connect to form
the full security architecture of the application:

```
+----------------------------------------------------------+
|                   AUTHENTICATION LAYER                   |
|                                                          |
| WebAuthn / Passkeys                                      |
|   |                                                      |
|   +--> The server knows which account is asking          |
|   +--> No password to steal, phish, or brute force       |
|   +--> Clone detection via signature counter             |
|        |                                                 |
|        v                                                 |
| +------------------------------------------------------+ |
| |                 KEY AGREEMENT LAYER                  | |
| |                                                      | |
| | X3DH                                                 | |
| |   +--> Works when the other person is offline        | |
| |   +--> 3 or 4 DH operations, tied to both identities | |
| |   +--> Produces a 32-byte shared secret              | |
| |        and the associated data                       | |
| |        |                                             | |
| |        v                                             | |
| | Double Ratchet initialization                        | |
| |   +--> Shared secret becomes the first root key      | |
| |   +--> Sender gets a sending chain, receiver waits   | |
| +------------------------------------------------------+ |
|        |                                                 |
|        v                                                 |
| +------------------------------------------------------+ |
| |               MESSAGE ENCRYPTION LAYER               | |
| |                                                      | |
| | Double Ratchet (ongoing)                             | |
| |   +--> KDF_CK derives a key for every message        | |
| |   +--> DH ratchet locks an eavesdropper out again    | |
| |   +--> Skipped key cache handles late messages       | |
| |        |                                             | |
| |        v                                             | |
| | AES-256-GCM                                          | |
| |   +--> Encrypts the text with the message key        | |
| |   +--> Random 12-byte nonce per message              | |
| |   +--> Tag covers text, header, and both identities  | |
| +------------------------------------------------------+ |
|        |                                                 |
|        v                                                 |
| +------------------------------------------------------+ |
| |                   TRANSPORT LAYER                    | |
| |                                                      | |
| | WebSocket (real-time delivery)                       | |
| |   +--> Carries ciphertext between browser and server | |
| |   +--> Server sees ciphertext, header, and metadata  | |
| |                                                      | |
| | SurrealDB (persistence)                              | |
| |   +--> Stores ciphertext                             | |
| |   +--> No key anywhere on the server to open it      | |
| +------------------------------------------------------+ |
+----------------------------------------------------------+
```

The layers interact in a strict top-down sequence for new conversations:

1. The user authenticates with WebAuthn (proving their identity without
   a password)
2. X3DH establishes a shared secret with the peer (even if the peer is
   offline)
3. The shared secret initializes the Double Ratchet
   (`initializeRatchetSender` in `double-ratchet.ts`)
4. Each message is encrypted with a unique AES-256-GCM key derived from
   the ratchet (`encryptMessage` in the same file)
5. The encrypted message is transmitted via WebSocket and stored in
   SurrealDB (`send` in `backend/app/services/message_service.py`)

For ongoing conversations, only steps 4 and 5 repeat. The Double Ratchet
derives fresh keys for every message without any further server
interaction for key management.

One link in the chain is loose until you tighten it. The passkey proves to
the *server* who you are. It proves nothing to your contacts, who take the
server's word for which identity key belongs to you. Comparing safety
numbers is what connects the two.


## Industry Standards

This section maps the project's security measures to specific industry
frameworks. These mappings are useful for compliance discussions,
security reviews, and threat modeling.

### OWASP Top 10 (2021)

**A02: Cryptographic Failures.** Formerly "Sensitive Data Exposure,"
this category covers failures in cryptographic implementation. This
project addresses it through:
- AES-256-GCM with HKDF-SHA256 key derivation (no weak algorithms)
- 256-bit symmetric keys
- Per-message unique keys (no key reuse)
- Nonces and keys from cryptographically secure generators
  (`crypto.getRandomValues` and `crypto.subtle` in the browser)
- No storage of plaintext on the server

**A04: Insecure Design.** Covers architecture-level security
weaknesses. A server without keys prevents entire classes of
server-side attacks:
- Server compromise does not reveal message content
- No server-side decryption keys to steal
- Prekey bundles contain only public key material
- The key endpoints act on the session's user and never on a user id
  from the request, so nobody can publish keys for someone else

**A07: Identification and Authentication Failures.** Covers broken
authentication. WebAuthn eliminates the most common authentication
attacks:
- No passwords means nothing to guess, reuse, or stuff (CWE-521,
  CWE-1391)
- Credentials bound to one site defeat phishing pages
- Signature counters detect cloned authenticators
- Challenges that work once prevent replay attacks (CWE-294)

### MITRE ATT&CK

**T1557: Adversary-in-the-Middle.** An attacker intercepts
communications between two parties. An attacker who controls the network
path sees only AES-256-GCM ciphertext, and the X3DH mutual authentication
keeps them from joining the session. The one who could try is the server,
because it hands out the identity keys. Safety numbers exist to expose
that.

**T1528: Steal Application Access Token.** An attacker steals an
authentication token to impersonate a user. The passkey itself cannot be
stolen from the server or from network traffic. The session cookie is the
token worth stealing here. It is HttpOnly, so scripts cannot read it,
marked Secure in production, limited to 24 hours, and dead as soon as the
user signs out. A thief who gets it anyway can act as the user toward the
server, and could even publish new keys for the account. That does not go
unnoticed. Every contact sees a changed safety number, and the next
message from the user's own browser is refused, because another one has
taken over. The thief cannot read past messages, because the keys for
those are in the user's browser.

**T1110: Brute Force.** An attacker attempts to guess credentials
through exhaustive trial. With WebAuthn, there are no passwords to brute
force. Authentication requires the authenticator and a biometric (or
PIN), so guessing from a distance leads nowhere. The challenge changes
with every authentication attempt, preventing replay of captured
assertions.

### CWE References

**CWE-327: Use of a Broken or Risky Cryptographic Algorithm.** This
project uses widely-vetted algorithms: X25519 (RFC 7748), Ed25519
(RFC 8032), AES-256-GCM, HMAC-SHA256, HKDF-SHA256, and SHA-512. No custom
cryptographic primitives are implemented. All of them come from the
browser's WebCrypto API. What this project does implement by hand is the
protocol on top, which is exactly the part to read critically.

**CWE-326: Inadequate Encryption Strength.** 256-bit symmetric keys
(AES-256) and 256-bit elliptic curve keys (X25519, Ed25519). The curves
provide about 128 bits of security, above the 112-bit minimum in NIST
SP 800-57 Part 1.

**CWE-330: Use of Insufficiently Random Values.** Randomness comes from
two sources: `crypto.getRandomValues` and `crypto.subtle.generateKey` in
the browser for nonces and keys, and Python's `secrets` module on the
backend for WebAuthn challenges, user handles, and session tokens. Both
draw from the operating system's cryptographically secure generator.

**CWE-311: Missing Encryption of Sensitive Data.** All message content
is encrypted at rest on the server (SurrealDB gets it as ciphertext) and
in transit (the WebSocket carries AES-256-GCM ciphertext, with TLS around
it when the site is served over https). Who wrote to whom and when is not
content, and SurrealDB stores that in the clear. In the browser, message
text and keys are stored in IndexedDB as they are. They are protected by
the device's own login and disk encryption, and by nothing in this
project.

**CWE-1385: Missing Origin Validation in WebSockets.** Browsers attach
cookies to a WebSocket opened by any page. `websocket_endpoint` in
`backend/app/api/websocket.py` checks the Origin header before it accepts
a connection, so another website cannot open a socket with your session.


## Real-World Case Studies

### Case Study 1: The 2020 Zoom E2E Encryption Controversy

**Timeline.** In March 2020, The Intercept published an investigation
revealing that Zoom's claims of "end-to-end encryption" were false. The
Citizen Lab at the University of Toronto published a follow-up report in
April 2020, identifying that Zoom used AES-128 in ECB mode and that
encryption keys appeared to be generated by Zoom's servers and were
delivered to participants through Zoom's infrastructure. In November
2020, the FTC issued a complaint, and Zoom agreed to a settlement
requiring them to implement a comprehensive security program and cease
misrepresenting their security.

**What failed architecturally.** Zoom's design placed the encryption
keys on the server. The media streams were encrypted with AES-128, but
the server created the key and handed it out, so Zoom's servers had
everything needed to decrypt a call. The use of ECB mode (Electronic
Codebook) was an additional failure: ECB encrypts each block
independently, meaning identical plaintext blocks produce identical
ciphertext blocks, which leaks structural patterns in the data. ECB has
been considered insecure for decades and is explicitly warned against in
every modern cryptography textbook.

**How this project prevents the same failure.** In this project, the
server never generates or holds encryption keys for message content. All
key generation happens in one place: `frontend/src/crypto/`, which
generates X25519 and Ed25519 keypairs with the WebCrypto API
(`subtle.generateKey`). The private halves are written to the browser's
IndexedDB and never sent anywhere. What the client uploads
(`publishKeys` in `crypto-service.ts`) is a list of public keys and one
signature.

The server's `send` method (`backend/app/services/message_service.py`)
receives ciphertext that was encrypted in the client and stores it. The
server's role is explicitly that of a blind relay. Even if the entire
server infrastructure were compromised, an attacker would find only
encrypted blobs with no corresponding decryption keys.

That said, there is one thing a web application can never give you. The
same server delivers the JavaScript that does the encrypting. A server
under an attacker's control could send you a modified page. Native apps
reduce this risk because an update goes out through an app store, to
everyone, and leaves traces.

### Case Study 2: Signal Protocol Adoption by WhatsApp (2016)

**Background.** In November 2014, Open Whisper Systems announced a
partnership with WhatsApp to integrate their encryption protocol into the
WhatsApp messaging client. The rollout happened incrementally: it was
first deployed for one-to-one text messages on Android, then extended to
group messages, media, and voice calls on all platforms. During that time
the protocol, known as TextSecure or Axolotl, was renamed to the Signal
Protocol. Full deployment was announced in April 2016, covering over 1
billion users.

**Technical details.** WhatsApp implemented the same combination used in
this project: an X3DH-style handshake followed by the Double Ratchet.
Each message gets a unique key through the ratchet mechanism, providing
forward secrecy across billions of daily messages. WhatsApp stores prekey
bundles on their servers (just as this project does via
`backend/app/services/prekey_service.py`), allowing asynchronous session
establishment. The handshake is performed when a user initiates a new
conversation, and the Double Ratchet runs continuously thereafter.
WhatsApp also shows a 60-digit security code, 12 groups of 5 digits, the
same format as the safety number here.

**Impact.** In 2016, Brazilian judges demanded message content from
WhatsApp for criminal investigations. When it said it could not provide
any, the courts ordered WhatsApp blocked across the country, more than
once, and a Facebook executive was detained for a day. Higher courts
lifted each block quickly. WhatsApp's answer was not a policy or a
promise. It did not have the keys, so there was nothing to hand over.

**Connection to this project.** The X3DH implementation in
`frontend/src/crypto/x3dh.ts` and the Double Ratchet in
`frontend/src/crypto/double-ratchet.ts` follow the published Signal
specifications: the same four DH operations, the same HKDF derivation
with its prefix, the same KDF chains, the same skipped message keys, and
the same rule that a failed message changes nothing. The deliberate
differences are the separate Ed25519 signing key and AES-GCM as the
message cipher. Neither changes the shape of the protocol. Both are
discussed above.

### Case Study 3: The 2022 LastPass Breach

**Timeline.** In August 2022, an attacker compromised the corporate
laptop of a LastPass software engineer. From there they reached a
cloud-based development environment and stole source code, technical
information, and some internal secrets. In a second incident, the
attacker used information from the first to target one of the four DevOps
engineers with access to the decryption keys. They exploited a
vulnerable third-party software package on that engineer's home computer
and installed a keylogger, which captured the master password of the
engineer's LastPass corporate vault. With this access, the attacker
copied encrypted customer password vaults and backup data from LastPass's
cloud storage. LastPass disclosed the theft of the vaults in December
2022 and the details of the second incident in early 2023.

**What was exposed.** The vaults of more than 25 million users were
stolen. While the sensitive fields were encrypted with AES-256 using a key
derived from each user's master password, the security of the vaults
depended entirely on the strength of that master password. Short, common,
or reused master passwords can be guessed offline, with no server to slow
the attacker down, and researchers and US investigators have since tied
large cryptocurrency thefts to data from stolen vaults. The breach also
exposed unencrypted metadata including website URLs, which revealed which
services each user had accounts with.

**Connection to this project.** The LastPass breach demonstrates
precisely why passkeys are superior to password-based authentication, and
why a key derived from something a human chose is only as strong as that
choice.

In this project's WebAuthn implementation
(`backend/app/core/passkey/passkey_manager.py`), there is no password. The
user authenticates with a biometric or PIN on their authenticator, which
holds the private key. If the server database is fully compromised, the
attacker obtains only credential public keys and credential IDs. Public
keys cannot be reversed to obtain private keys (this would require
solving the elliptic curve discrete logarithm problem, which is
computationally infeasible). There is no master password to brute force,
no password hash to crack, and no password-equivalent secret stored on
the server.

Be careful not to read too much into it, though. The passkey protects the
*account*. It does not encrypt the chat keys in your browser. Those are
random 256-bit keys that nobody can guess, but they are stored in
IndexedDB, and someone who gets into the unlocked computer can use them.


## Testing Your Understanding

Before moving on to the architecture document, you should be able to
answer these questions. If you cannot answer one confidently, re-read the
relevant section.

1. **Why does X3DH need four separate DH operations instead of just
   one?** What specific security property does each operation provide?
   What attack becomes possible if any single operation is removed?

2. **If an attacker steals the Double Ratchet chain key that is about to
   produce message N, which messages can they decrypt?** Which messages
   remain protected? When does the attacker lose access? Trace through
   the KDF_CK function to prove your answer.

3. **Why is WebAuthn resistant to phishing attacks, while traditional
   passwords are not?** What property of the WebAuthn protocol prevents
   a fake login page from capturing usable credentials? Hint: think
   about what decides which credentials are offered on a page.

4. **What happens if Alice sends Bob messages 1, 2, 3, 4, 5 and Bob
   opens them in the order 1, 3, 5, 2, 4?** Walk through the skipped
   message key mechanism for each received message. How many keys are
   cached after processing message 3? After processing message 5?

5. **Why does the Double Ratchet use two different HMAC constants (0x01
   and 0x02) in KDF_CK?** What would go wrong if both the chain key and
   the message key were derived with the same constant?

6. **An attacker can inject messages but has no keys.** They send Bob a
   message with a made-up DH public key in the header. What exactly has
   changed in Bob's ratchet afterwards, and why?

7. **The server replaces Bob's identity key with its own before Alice
   writes to him for the first time.** Which of the checks in this
   document notice? What would Alice have to do to find out?

8. **The server refuses Alice's message because Bob has new keys. Her
   client has fetched them. Why does it not simply encrypt the text again
   and send it?** Who gains what if it did, and at what moment would Alice
   learn about it?


## Further Reading

### Essential Specifications

- The Signal Protocol specifications: https://signal.org/docs/
- X3DH specification: https://signal.org/docs/specifications/x3dh/
- Double Ratchet specification: https://signal.org/docs/specifications/doubleratchet/
- WebAuthn Level 3 specification: https://www.w3.org/TR/webauthn-3/

### Academic Analysis

- "A Formal Security Analysis of the Signal Messaging Protocol" by
  Cohn-Gordon, Cremers, Dowling, Garratt, and Stebila. IEEE EuroS&P 2017.
  Proves the security of Signal's key exchange core (X3DH and the Double
  Ratchet), including forward secrecy and post-compromise security, under
  the Gap-DH assumption with the KDFs modeled as random oracles. The
  extended version is https://eprint.iacr.org/2016/1013

- "Automated Verification for Secure Messaging Protocols and Their
  Implementations: A Symbolic and Computational Approach" by Kobeissi,
  Bhargavan, and Blanchet. IEEE EuroS&P 2017. Checks a variant of the
  Signal Protocol written in JavaScript with the tools ProVerif and
  CryptoVerif.

- "On Ends-to-Ends Encryption: Asynchronous Group Messaging with Strong
  Security Guarantees" by Cohn-Gordon, Cremers, Garratt, Millican, and
  Milner. ACM CCS 2018. Shows how groups can get post-compromise security
  too, an idea that led to the MLS standard.

### FIDO and WebAuthn

- FIDO2 technical overview: https://fidoalliance.org/fido2/
- FIDO Alliance on passkeys: https://fidoalliance.org/passkeys/
- NIST SP 800-63B Digital Identity Guidelines (authenticator types and
  assurance levels)

### Cryptographic Primitives

- Daniel J. Bernstein, "Curve25519: new Diffie-Hellman speed records"
  (2006). The paper introducing the X25519 function used for DH in this
  project.

- Daniel J. Bernstein, Niels Duif, Tanja Lange, Peter Schwabe, Bo-Yin
  Yang, "High-speed high-security signatures" (2012). The paper
  introducing Ed25519, used for signing prekeys.

- NIST SP 800-38D, "Recommendation for Block Cipher Modes of Operation:
  Galois/Counter Mode (GCM) and GMAC". The specification for the AES-GCM
  mode used for message encryption.

- Hugo Krawczyk, "Cryptographic Extraction and Key Derivation: The HKDF
  Scheme" (2010). The paper behind HKDF, the key derivation function used
  in X3DH and in the root chain of the Double Ratchet.

### Historical Context

- Nikita Borisov, Ian Goldberg, Eric Brewer, "Off-the-Record
  Communication, or, Why Not To Use PGP" (2004). The OTR protocol
  that introduced the concept of deniable, forward-secret messaging and
  directly inspired the Signal Protocol's design.

- Whitfield Diffie and Martin Hellman, "New Directions in Cryptography"
  (1976). The original paper introducing public key cryptography and
  the Diffie-Hellman key exchange that underlies X3DH.

- The WhatsApp debate of 2017, from both sides. Signal's answer, "There is
  no WhatsApp 'backdoor'":
  https://signal.org/blog/there-is-no-whatsapp-backdoor/
  The Guardian's review of its own story, "Flawed reporting about
  WhatsApp":
  https://www.theguardian.com/technology/commentisfree/2017/jun/28/flawed-reporting-about-whatsapp

- Phil Zimmermann and PGP: The "Crypto Wars" of the 1990s, where the
  US government attempted to restrict the export of strong cryptography.
  Zimmermann published PGP's source code as a printed book, because a
  book could be exported when software could not. The export rules were
  loosened at the end of that decade, which is why cryptographic software
  can be published freely today.
