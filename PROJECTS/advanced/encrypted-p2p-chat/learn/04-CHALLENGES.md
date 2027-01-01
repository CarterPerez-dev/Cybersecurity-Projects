# Extension Challenges

These challenges extend the encrypted P2P chat with real features used in production messaging systems. They are ordered by difficulty and build on each other where noted.

Each challenge references actual files in this project and names the functions you need to understand before you start. Read those first.

Two practical notes. To test with two people, use two different browsers, or one browser and a private window. Two tabs of one browser share the session cookie, so they are always the same person. And run `just test` before you start and after every step. The tests describe the behavior you must not break.

---

## Easy Challenges

---

### Challenge 1: Receipt and Typing Privacy

**What to build:** Let people turn off read receipts and typing indicators. Someone who turns receipts off no longer tells others when they read a message, and in return no longer sees when others read theirs.

**Why it matters:** Knowing WHEN someone read a message is metadata worth protecting. An adversary who can observe receipt timing can infer conversation patterns, responsiveness, and even sleep schedules. Signal and WhatsApp both let you turn receipts off, and both make it mutual. Here they are always on.

**What you will learn:**
- WebSocket bidirectional messaging patterns
- Persistent user settings with nanostores
- How one stored value can quietly serve two purposes

**Where to start reading:**

The settings exist, but nothing reads them. The features exist, but nothing can switch them off:

- `frontend/src/stores/settings.store.ts` has `showReadReceipts` and `showTypingIndicators`, with setters, saved in localStorage
- `ChatHeader.tsx` has an `onSettingsClick` prop that nobody passes, so the button is waiting for you. `ModalType` in `frontend/src/stores/ui.store.ts` lists the dialogs the app knows, `Chat.tsx` mounts them, and `SafetyNumber.tsx` is a good model for a new one
- `reportTyping` in `frontend/src/components/Chat/ChatInput.tsx` sends typing events
- `markRoomRead` in `frontend/src/services/message.service.ts` sends receipts, `repeatLostReceipts` sends those again that never reached the server, and `acknowledgeRead` handles incoming ones
- `mark_read` in `backend/app/services/message_service.py` records the time and tells the sender

**Implementation approach:**

1. Build the settings dialog with two switches.

2. Typing is the easy half. When the setting is off, `reportTyping` sends nothing, and `TypingIndicator.tsx` shows nothing.

3. Receipts have a trap. Try the obvious solution first: when the setting is off, `markRoomRead` does not send the receipt. Then reload the page. The sender sees that you have read the message after all, because `repeatLostReceipts` takes a message that is read here and unread on the server for one whose receipt got lost. Silence that one as well, and the server counts every message you have read as unread forever, because `get_unread_counts` in `surreal_manager.py` counts messages without a `read_at`. With every connection the badge is back, and it only goes away once your browser has loaded all of these messages again to find out that it knows them. The receipt does two jobs. It clears *your* badge, and it informs *the sender*.

4. Separate the two. Add a flag to `MarkReadWS` in `backend/app/schemas/websocket.py` that says whether the sender may know, and respect it in `mark_read`.

5. You are not done. The sender's client also loads the history, and `GET /rooms/{room_id}/messages` returns `read_at` to both people. `settle` in `message.service.ts` turns it into a green check mark. Find a way to store that the message was read without telling the sender through this back door.

**Design decisions you need to make:**
- Is the setting per person or per conversation?
- What does the other side see: a plain "sent" check mark forever, or a note that receipts are off?
- Should turning receipts on again reveal the read times of the past? (No. How does your design make sure of that?)

**How to test:**
- Turn receipts off for Bob, send him a message, open it. Alice's check mark must not turn green, not even after she reloads
- Reload Bob's page and verify that his unread count stays at zero, and that his browser does not ask for what he has read already (Network tab, `unread=true`)
- Watch the frames in the browser DevTools (Network tab, WS) and confirm that nothing about reading is sent that says more than it should
- Turn receipts back on and check that only new messages report being read

---

### Challenge 2: Verified Contacts

**What to build:** A button in the safety number dialog that says "these match", a mark next to verified contacts, and a much louder reaction when a verified contact's keys change.

**Why it matters:** Comparing safety numbers is the only defense against a server that hands out the wrong keys. The app can show the number, but it does not remember whether you compared it. So a contact you verified in person looks exactly like one you never checked, and when keys change, both get the same warning and the same TRY AGAIN button.

**What you will learn:**
- Trust on first use, and how to go beyond it
- Storing a decision so that it cannot go stale
- Where a data structure is rebuilt from scratch, and what gets lost there

**Where to start reading:**

- `computeSafetyNumber` in `frontend/src/crypto/safety-number.ts` and the dialog in `frontend/src/components/Chat/SafetyNumber.tsx`
- `getSafetyNumber`, `withOpenedSession`, `reportIdentityChange`, and `listenToOtherTabs` in `frontend/src/crypto/crypto-service.ts`
- `isSameIdentity` in `frontend/src/crypto/identity.ts`, because an identity is two keys and not one
- `announceIdentityChange` in `frontend/src/services/chat.service.ts`, which shows the warning
- `PeerRecord` in `frontend/src/types/encryption.ts`, the record that is stored for each contact

**Implementation approach:**

1. Do not store `verified: true`. Store the identity that was compared, both keys of it, for example as `verified_identity` in `PeerRecord`. A contact is verified when `isSameIdentity` says that it equals the identity of their current session. When the keys change, the answer changes by itself, and no code can forget to reset a flag.

2. Make the field survive. `sealFor` and `open` copy the existing record, but `meetPeer` builds a new one, and `renewSession` saves that. So your field disappears in the moment the contact gets new keys, which is exactly when you need to know that they had been verified. It also disappears when a contact has not answered for 30 days, because `reachablePeer` starts over with the same function. Write the failing tests first.

3. Add the button to the dialog and a mark to `ChatHeader.tsx`. The lock from `EncryptionBadge.tsx` is always there, so do not reuse it for this. It has to be something that can be absent.

4. For the stretch goal, make sure your text never goes to keys you did not verify. When the server answers `stale_identity`, the message is held back, but one click on TRY AGAIN sends it, compared or not. And when the contact writes first with new keys, a warning appears, but your next reply goes to those keys without a question. Everything you send passes through `sealIn` in `frontend/src/services/message.service.ts`, a new message as well as one or all of those that failed. That is where it is settled, at the moment of the click, for which keys a text is meant. For a verified contact, show the new safety number there and ask first.

5. Look at the messages, too, and not only at the contact. The app marks a message that was sent with other keys than the contact was using (`from_other_keys`). It does not know which keys you verified, so it is wrong in both directions. After a change, only the first message is marked. Those that follow with the same keys are not, and they stay in the chat even if the keys change back. And honest messages from before a change are marked when they are opened late, although you may have verified exactly those keys. "When a Contact Gets New Keys" in `01-CONCEPTS.md` goes through the cases. For a verified contact you can do better. `open` knows which identity a message was opened with. Store it with the message, and let `MessageBubble.tsx` compare it with the one you verified.

**Design decisions you need to make:**
- What happens to a verified contact's mark when they open their account in another browser and later return to the old one?
- What do you write next to a message that came from other keys than the ones you verified? It may really be from Bob, on another browser. Alice cannot tell, and neither can your code
- Do you warn differently for contacts who were never verified? If every warning is loud, people learn to click it away.

**How to test:**
- Verify Bob, exchange a few messages, reload. The mark must still be there
- Sign Bob out and in again (that gives him new keys) and let him write. The mark must disappear and the warning must be hard to miss
- Do both with two of Alice's tabs open. The warning about new keys already reaches every tab. Your mark does not, unless you make it: the second tab has to show it when you press the button in the first one, and lose it when Bob's keys change
- With the stretch goal, let Alice write first after Bob's keys changed and press TRY AGAIN. The text must not leave her browser before she has seen the new number and agreed. Check the WebSocket frames, not just the screen
- Extend `crypto-service.test.ts`. The group "when a contact gets new keys" shows how to give someone a new identity in a test
- In the same file, play the dishonest server. The test "marks what a stranger wrote and the server passes off as theirs" shows how. Deliver two messages from Mallory as Bob's, both with later dates than his last one, and let the real Bob write again, so that the safety numbers match. Without step 5 the second message looks like any other. With it, it must stand out
- Then the honest side: "reads and marks a late message from the old keys, and stays with the new" in the same file. If Alice had verified those old keys, the mark on that message has to go

---

### Challenge 3: Timestamps for Everyone

**What to build:** Times and dates that follow the reader's language and habits, day separators that say "Today" and "Yesterday", and messages that show the right time even if your clock is wrong.

**Why it matters:** The Double Ratchet handles cryptographic out-of-order delivery (see `skipMessageKeys` in `frontend/src/crypto/double-ratchet.ts`), but the UI also needs to handle display ordering correctly, and time is a surprisingly deep source of bugs. The app sorts messages by time and shows separators between days already. It does so for a reader in the United States with a correct clock.

**What you will learn:**
- Date formatting and localization using the `Intl` APIs
- Handling clock skew between a client and a server
- Testing code that depends on the current time

**Where to start reading:**

- `frontend/src/lib/date.ts`: `formatMessageTime` writes "2:34 PM" for everyone. `formatMessageDate` knows today and yesterday, in English, and only `formatRelativeTime` and `formatLastSeen` use it
- `dayLabel` in `frontend/src/components/Chat/MessageList.tsx` makes labels like "Tue, Jan 15", with the year added for other years, in English for everyone. `groupByDay` below it puts the messages of a day together, under the midnight with which the day began
- `inOrder` in `frontend/src/stores/messages.store.ts` sorts messages by `created_at`, and puts those that are being sent below all others. One that failed stands behind the message that was the newest when it was written (`written_after`, or `written_behind` if that one had not arrived yet itself). So a wrong clock cannot move a message to another place. All it changes is the time that you read in the bubble
- `sendMessage` in `frontend/src/services/message.service.ts` sets `created_at` from the local clock, and `confirmMessage` replaces it with the server's time. A message that failed keeps the local one
- `dateFor` in `MessageList.tsx` keeps the day of such a message between those of its neighbors

**Implementation approach:**

1. Replace the fixed formats with `Intl.DateTimeFormat(undefined, ...)`, which uses the reader's own language and 12 or 24 hour clock. `Intl.RelativeTimeFormat` with `numeric: 'auto'` knows the words for today and yesterday in every language.

2. Keep grouping by the actual day, and only make other labels for it. A label works as a key as long as it means the same day forever. "Tue, Jan 15" nearly does. "Today" does not, and that is what the midnight in `groupByDay` is good for.

3. Handle clock skew. A message that Alice is sending shows the time of her own clock, and that of the server as soon as it is confirmed. If her clock is 5 minutes ahead, the time in the bubble jumps back by 5 minutes, and shortly before midnight the message even stands under tomorrow for a moment. The server sends its own time every 30 seconds in the `timestamp` of the heartbeat, which the client ignores. Use it to estimate the difference and correct the local time.

4. Keep the labels honest. A chat that stays open over midnight must not keep calling yesterday "Today".

**How to test:**
- `date.test.ts` covers `formatMessageDate` and shows how to stop the clock with `vi.useFakeTimers`. Write tests for the other three functions, and let the ones that are there expect the labels of a fixed language
- Change your browser's language and check both the time format and the separators
- Give one browser a clock that is 10 minutes ahead, send a message, and verify that the time in the bubble stays the same when the clock icon turns into a check mark. Changing your computer's clock will not do, because the containers share it. Replace `Date` in the DevTools console of that one tab instead

---

### Challenge 4: Last Seen and Sidebar Presence

**What to build:** Show presence next to every conversation in the sidebar, show when an offline contact was last active, and make "away" cover people who have left their desk without closing the tab.

**Why it matters:** The server already tells every client who is online, away, or offline, and when each contact was last seen. The interface uses a small part of it: the status of the person whose chat is open. And "online" only means that a tab is in front. A window that nobody has touched for an hour is still online.

**What you will learn:**
- Reactive state from WebSocket events, and how to lose reactivity by accident
- Detecting that nobody is there
- UI indicators that age while nothing happens

**Where to start reading:**

- `frontend/src/stores/presence.store.ts` keeps status and `last_seen` per user in `$presenceByUser`
- `frontend/src/components/Chat/ChatHeader.tsx` shows how to read it, and `OnlineStatus.tsx` draws the dot
- `frontend/src/components/Layout/Sidebar.tsx` is the list without presence
- `formatLastSeen` in `frontend/src/lib/date.ts` is waiting to be used
- `announcePresence` in `frontend/src/services/chat.service.ts` reports `online` or `away`, depending on whether the tab is visible
- `presence_of` in `backend/app/core/websocket_manager.py` turns the reports of all of a user's tabs into one answer: the most present one wins

**Implementation approach:**

1. Add the dot to `Sidebar.tsx`. Subscribe with `useStore($presenceByUser)` from `lib/use-store.ts`, as the header does. `getUserStatus` looks more convenient, but it reads the store once, and the dot would never change.

2. Show "Active 5m ago" in the header when the contact is offline. The text has to change as time passes, even though no message arrives.

3. Notice when nobody is there. Listen for mouse, keyboard, and touch events, restart a timer with each of them, and report `away` when it runs out and `online` with the next event. The server needs no change for this. Each tab only has to be honest about itself, and `presence_of` does the rest. Send a frame when the answer changes, not with every movement of the mouse.

**Design decisions you need to make:**
- "Last seen" is metadata about people's lives. Should it be exact, rounded, or optional? If you built Challenge 1, add it to the settings, where `showOnlineStatus` is waiting. A client can report `offline` while it is connected, but the server announces `online` by itself when a socket opens.

**How to test:**
- Open Alice's chat with several conversations, close and open Bob's browser, and watch Bob's dot in the sidebar change within a second
- Leave Bob's window in front and do not touch it. When the time is up (make it short for the test), Alice sees him as away. Move the mouse, and he is back
- Open Bob in two windows next to each other, use only one of them, and verify he stays online. `test_someone_is_only_away_when_all_their_tabs_are_hidden` in `backend/tests/test_websocket.py` shows what the server makes of it

---

## Intermediate Challenges

---

### Challenge 5: Message Search (Encrypted)

**What to build:** Let users search their own message history by keyword. Since messages are E2E encrypted, the server cannot search. All searching must happen client-side after decryption.

**Why it matters:** This is a real engineering problem for every encrypted messenger. Server-side search is impossible with E2E encryption, which is the entire point of E2E encryption. Client-side search requires careful design to balance security, performance, and UX. Signal's Android app, for example, keeps a full-text index in its local database.

**What you will learn:**
- Client-side full-text search in encrypted applications
- IndexedDB indexes and schema upgrades
- What a browser can only find if it has seen it

**Where to start reading:**

- `frontend/src/crypto/message-store.ts` stores readable messages: `storeMessage` for your own, `storeReceivedMessage` for others
- `connect` in `frontend/src/crypto/database.ts` creates the object stores and the index on room and time, and `transact` is how everything reads and writes
- `getStoredMessages` shows how messages are queried by room
- `eraseAccount` deletes the whole database on sign-out

**Implementation approach:**

1. The readable text is already in IndexedDB, so you do not need another copy of it. You need a way to find things in it.

2. Add a `searchMessages` function to `message-store.ts`. IndexedDB does not support full-text search natively. You have two options:

   Option A (simple): Walk through all messages with a cursor and test each with `includes`. This works for small message histories (under 10,000 messages).

   Option B (performant): Store the list of words of each message next to its text, and create an index on it with `multiEntry: true`. IndexedDB then has one index entry per word, and a prefix search is a key range. This scales to hundreds of thousands of messages.

3. For option B, raise `DB_VERSION`. The current `onupgradeneeded` creates everything from scratch and would fail on a database that already exists. Look at `event.oldVersion` and only add what is missing. Existing messages need their words too.

4. Build a search UI. Add a search input to the sidebar. Results should show message previews with the matching text highlighted. Clicking a result should open the conversation and scroll to the message, which may not be on a page that is loaded yet (`loadOlderMessages` in `message.service.ts`).

**Security considerations:**

The index contains every word you ever wrote or received. It belongs in the account's own database, where sign-out already deletes it. If you put it anywhere else, you have to delete it yourself.

Think about what the search can promise. A message is decrypted when it arrives or when its page of history is loaded, so older messages that you never scrolled to are usually not in the database. Searching them means downloading and decrypting them first. Tell the user what was searched.

**How to test:**
- Send several messages containing known keywords between two users
- Search for a keyword that appears in multiple rooms and verify results are grouped by room
- Open a database that was created before your change and verify that old messages can be found
- Sign out and verify the database is gone (DevTools, Application tab, IndexedDB)
- Search with no results and verify an appropriate empty state renders

---

### Challenge 6: File Sharing (Encrypted)

**What to build:** Allow users to send encrypted files (images, documents, audio) through the chat. Files must be encrypted client-side with the same E2E encryption guarantees as text messages.

**Why it matters:** File sharing is a core feature of any messaging app. The challenge is encrypting large binary data efficiently while maintaining the same security properties as text messages. A 50MB video cannot be sent the same way as a 200-byte text message. You need chunked encryption, progress indicators, and a separate upload path.

**What you will learn:**
- Encrypting large binary data with AES-256-GCM
- Chunked encryption for memory efficiency
- File upload APIs with binary data handling
- Thumbnail generation for image previews
- MIME type handling and content-type security

**Where to start reading:**

- `aesGcmEncrypt` and `aesGcmDecrypt` in `frontend/src/crypto/primitives.ts` take a key, data, and associated data as `Uint8Array`, which means binary data works directly with no conversion needed
- `sendMessage` and `transmit` in `frontend/src/services/message.service.ts`: the content of a message is a plain string today
- `_room_for_member` in `backend/app/api/rooms.py` is the check every new endpoint needs
- `ENCRYPTED_CONTENT_MAX_LENGTH = 50000` in `backend/app/config.py` limits a message, and `client_max_body_size 1m` in `conf/nginx/prod.nginx` limits an upload
- `conf/nginx/security.conf`: the content security policy allows images from the site itself and from `data:` URLs, and nothing else

**Implementation approach:**

1. **Client: Encrypt the file with a key of its own**
   - Generate a random 32-byte file key with `crypto.getRandomValues`. Do not try to use the ratchet's message key. `encryptMessage` does not give it out, for good reason: it is used once and forgotten
   - Split the file into chunks and encrypt each one with `aesGcmEncrypt`
   - Use the associated data to say which chunk this is and how many there are

2. **Client: Upload encrypted chunks**
   - Create a new backend endpoint, `POST /files`, which the browser reaches as `/api/files`
   - `request` in `api-client.ts` always sends JSON, so binary data needs a function of its own
   - Keep chunks below the upload limit of nginx, or raise it for this one location

3. **Backend: Store encrypted file**
   - Store the encrypted blob on disk (a Docker volume) or in object storage, not in SurrealDB, which is not designed for large binary data
   - Store only what the server needs to know: `file_id`, owner, room, size, number of chunks. The file name and type are part of the content and do not belong here
   - Only members of the room may download

4. **Client: Send file message**
   - Send a regular encrypted message through the WebSocket, but the plaintext content is JSON:
     ```json
     {
       "type": "file",
       "file_id": "abc123",
       "key": "<base64url file key>",
       "chunks": 11,
       "filename": "document.pdf",
       "mime_type": "application/pdf",
       "size": 10485760,
       "thumbnail": "<small base64 image>"
     }
     ```
   - The recipient decrypts this, then downloads the chunks by `file_id`, then decrypts them with the key
   - Existing messages are plain text, not JSON. Decide how a client tells them apart

5. **For images: generate thumbnails**
   - Before uploading, use `<canvas>` to resize the image to a thumbnail (200x200)
   - Include it inline in the message. It is encrypted with everything else, and it has to fit into the 50,000 characters together with the rest
   - Render the thumbnail immediately, load the full image on click

**Security considerations:**
- Validate size limits on the backend to prevent DoS (suggest 100MB max), and limit how much one account can store
- The server cannot check what is inside. The client must treat a decrypted file as hostile: show known image types, offer everything else as a download, and never open HTML or SVG on the site's own origin
- Strip EXIF data from images before encryption (EXIF contains GPS coordinates, camera model, timestamps). Drawing to a canvas and exporting it again does that
- The key travels in the ratchet message, so it inherits its forward secrecy. The blob on the server does not disappear by itself. Delete it when the room is deleted (`delete_room` in `surreal_manager.py`), and think about files whose message was never sent

**Chunked encryption detail:**

1. Split the file into chunks of a fixed size, for example 1,000,000 bytes. With the nonce and the tag that still fits under the limit of nginx, which is 1,048,576
2. Encrypt chunk `i` with the file key and a fresh nonce, with `file_id`, `i`, and the total number of chunks as associated data
3. The associated data binding prevents an attacker from reordering, duplicating, or truncating chunks. The total number also stands in the message, so the recipient knows when something is missing
4. Upload chunks sequentially or in parallel, each with its nonce in front

Read the file in chunks as well. `file.slice(start, end).arrayBuffer()` loads one piece, while `file.arrayBuffer()` puts all of it into memory at once and makes the chunks pointless.

On the receiving end, download, decrypt, and append one chunk at a time. Never show a file before the last chunk has verified.

**Progress tracking:**
- Track bytes uploaded/downloaded vs. total file size
- Show a progress bar in the `MessageBubble` component
- Allow cancellation mid-transfer (clean up partial uploads on the server)

**How to test:**
- Send a small text file (.txt, under 1KB) between two users, verify the recipient can download and decrypt it
- Send an image (.png, under 5MB), verify a thumbnail appears immediately and the full image loads on click. Test with the production stack too, because only there the content security policy applies
- Send a large file (over 10MB), verify chunked encryption works and a progress bar appears
- Verify the server only holds encrypted blobs (open a stored file in a hex editor, confirm it looks like random data) and that no file name appears in its logs or databases
- Send a file to an offline user, verify they can download and decrypt it when they come online
- Swap two chunks on the server, then flip one byte in another, and verify that both are detected

---

### Challenge 7: Multi-Device Sync

**What to build:** Allow a user to be logged in on multiple devices simultaneously, with messages reaching all devices while maintaining E2E encryption.

**Why it matters:** This is one of the hardest problems in E2E encrypted messaging, and it is the most visible limit of this project: a second browser takes the account over from the first, which can then neither read nor write until it is loaded again. Real messengers solve it in different ways. Signal copies the account's identity key to a linked device and gives each device its own prekeys and sessions. WhatsApp and iMessage give each device keys of its own and encrypt each message once per device.

This challenge gives each device its own identity key. No private key ever has to leave the browser that made it, and it fits the way the code is built.

**What you will learn:**
- Multi-device identity key management
- Session multiplication (N devices means N separate ratchet sessions per contact)
- Device linking and verification
- What changes when a single assumption, "one identity per account", is removed

**Where to start reading:**

Follow the assumption through the code. It is in more places than you expect:

- `backend/app/models/IdentityKey.py`: `user_id` is unique, so there is one identity per account
- `store_client_keys` in `backend/app/services/prekey_service.py`: a new identity replaces the old one and retires its one-time prekeys
- `SendMessageWS` in `backend/app/schemas/websocket.py`: one ciphertext, one `sender_identity`, and one `recipient_identity`
- `_send_message` in `backend/app/services/websocket_service.py`: refuses a message from or for any identity but the published one
- The index `one_message_per_attempt` in `backend/app/core/surreal_manager.py`: one stored message per `temp_id`
- `_deliver` in `backend/app/services/message_service.py`: sends the same ciphertext to every socket a user has open
- `PeerRecord` and `sealFor` in `frontend/src/crypto/crypto-service.ts`: a list of sessions per contact, of which one is used for sending
- `withOpenedSession` and `maintainKeys` in the same file: a second identity can only mean that the first one was replaced, and the date of the last message says which of the two is in use

Signal's specification of the Sesame algorithm (https://signal.org/docs/specifications/sesame/) describes how to manage sessions with many devices. The way this project keeps several sessions per contact and prefers the last one used is a small piece of it.

**Architecture change:**

Currently, the relationship is:
```
Alice ----[one active session]----> Bob
```

With multi-device, it becomes:
```
Alice-Phone  ----[session A1-B1]----> Bob-Phone
Alice-Phone  ----[session A1-B2]----> Bob-Laptop
Alice-Phone  ----[session A1-A2]----> Alice-Laptop

Alice-Laptop ----[session A2-B1]----> Bob-Phone
Alice-Laptop ----[session A2-B2]----> Bob-Laptop
Alice-Laptop ----[session A2-A1]----> Alice-Phone
```

If Alice has 2 devices and Bob has 3 devices, there are 2 x 3 = 6 sessions between them, plus the ones between each person's own devices. The last part is easy to forget. Without it, a message Alice writes on her phone never shows up on her laptop.

**Implementation phases:**

**Phase 1: Database schema changes**
- Add a `devices` table: id, user, name, created, last active
- Add a `device_id` column to the `IdentityKey`, `SignedPrekey`, and `OneTimePrekey` models. Change the unique constraint on `IdentityKey` from `(user_id)` to `(user_id, device_id)`
- Write the migration with `just migration "add devices"`, and think about what it does with the keys that exist
- Client-side, sessions in `PeerRecord` need to know which device they belong to

**Phase 2: Device registration**
- When an account opens the chat in a browser without keys, it registers a device and uploads its own keys
- `GET /encryption/prekey-bundle/{user_id}` returns one bundle per device
- A `Connection` in `websocket_manager.py` must know which device is on the other end

**Phase 3: Message fan-out**
- Alice's client encrypts once per device of Bob's and once per other device of her own, all under the lock for that contact, all saved in one transaction
- The message to the server carries one entry per device: device id, identity, ciphertext, nonce, header
- The check of `sender_identity` asks a different question from now on. It is no longer whether this is *the* identity of the account, but whether it is one of its devices
- The server compares the list with the devices it knows. If one is missing or gone, it refuses with the current list. This is `stale_identity`, grown up, and it needs the same caution: the list comes from the server. A device that was linked by one Alice already knows (see phase 4) can be added without a question. For any other, hold the message back and ask her, as `rejectMessage` does
- Each device only gets its own entry, live and from the history

**Phase 4: Device linking**
- A new device should NOT just register independently. It should be "linked" by an existing device
- Linking flow: the new device shows a QR code with its identity key. An existing device scans it and signs the key with its own. Contacts and the user's other devices check that signature
- Without linking, the server could register a rogue device and receive a copy of every message

**Device verification:**

How does Alice know she is encrypting to Bob's real devices and not a rogue device injected by the server? This is the same trust problem as the single-device case, but magnified. The safety number has to cover all of a person's devices, and it changes whenever one is added or removed. Consider showing a device list:
```
Bob's Devices:
  Phone   (linked Jan 15)
  Laptop  (linked Jan 20, by Phone)
  Tablet  (linked Feb 1, by Phone)
```

**How to test:**
- Register two devices for the same user (two different browsers)
- Send a message from a third user to the multi-device user
- Verify BOTH devices receive and can decrypt the message independently
- Send from one device and verify the message appears on the sender's other device
- Verify each device has independent ratchet state (advancing the ratchet on device A does not affect device B)
- Disconnect one device, send messages, reconnect, and verify the reconnected device catches up
- Remove a device and verify it can no longer decrypt new messages

---

## Advanced Challenges

---

### Challenge 8: Group Encryption with Sender Keys

**What to build:** Implement group chat encryption using Sender Keys, the approach Signal and WhatsApp use for groups. In a group chat, each member has a "sender key" that they distribute to all other members. When sending a group message, you encrypt once with your sender key, and all members can decrypt.

**Why it matters:** In 1:1 encryption, you encrypt each message once. In a group of N members, the naive approach encrypts each message N-1 times (once per other member). Sender Keys reduce this to one encryption per message, which matters at scale. A group of 1000 members would require 999 encryptions per message without Sender Keys.

The tradeoff is weaker security compared to the Double Ratchet, because the sender key chain only ratchets forward (no DH ratchet). A stolen sender key stays useful until it is replaced.

**What you will learn:**
- Sender Keys design and implementation
- Group key distribution and rotation
- Member addition/removal key management
- The security tradeoffs between O(1) group encryption and O(N) pairwise encryption

**Why this is hard:**
- Adding a new member requires every member to give them their sender key (via 1:1 encrypted channels)
- Removing a member requires rotating ALL sender keys (the removed member knows the old keys and could derive all future chain keys from them)
- Members who miss a key rotation cannot decrypt new messages until they receive the new sender key
- Break-in recovery is missing. Compromising a sender key exposes ALL future messages from that sender until the next rotation

**Where to start reading:**

- `RoomType` in `backend/app/core/enums.py` has a single value, `DIRECT`. Search for everything that relies on it
- `create_room` in `backend/app/api/rooms.py` and in `surreal_manager.py` take exactly two people, and the index `one_room_per_pair` allows them only one room
- `SendMessageWS` has one recipient, and `mark_read` stores one `read_at` per message
- `getOtherParticipant` in `frontend/src/stores/rooms.store.ts` assumes there is only one other person. `findReplaced` in `people-store.ts` remembers that one, and `isFromPeer` in `message.service.ts` ignores everybody else. With a group, somebody has to decide who may add a member, and the clients have to be able to check it
- `deriveMessageKey` in `frontend/src/crypto/double-ratchet.ts` is the same single-direction chain that Sender Keys use
- `cryptoService.sealFor` gives you a secure channel to each member. You will use it to hand out sender keys

**Implementation phases:**

**Phase 1: Research**

Signal's list of specifications does not include Sender Keys. Read "WhatsUpp with Sender Keys? Analysis, Improvements and Security Proofs" by Balbás, Collins, and Gajland (https://eprint.iacr.org/2023/1385), which describes the protocol precisely and lists its weaknesses. Then skim MLS (RFC 9420), the standard that solves the same problem with a tree of keys, so that you know what you are trading away.

A sender key consists of a chain key and a signing key pair. The chain key advances like a single-direction ratchet (HMAC-based). The signing key authenticates the sender. It is needed because every member holds the same chain key. Without a signature, any member could write messages in the name of any other.

**Phase 2: Where things are stored**

The server needs to know the group and its members, and nothing else:

```
rooms              room_type: "group", and a name if you accept that
                   the server can read it
room_participants  one seat per member, as today
```

Sender keys go into a new object store in each member's IndexedDB:

```
sender_keys {
  room_id, sender_id     which chain this is
  chain_key              current position of the chain
  chain_iteration        its number
  signing_public_key     to check the sender's signature
}
```

Never store a chain key on the server. Whoever has it can read every following message of that sender. A design that puts this table into SurrealDB is a group chat with TLS and extra steps.

**Phase 3: Implementation**

1. **Group creation:** When Alice creates a group with Bob and Carol:
   - Alice generates a chain key and a signing key pair
   - Alice sends the chain key and the public signing key to Bob via their existing 1:1 encrypted channel (Double Ratchet), and to Carol the same way
   - Bob and Carol do the same (each distributes their sender key to all other members)
   - Result: each member has N-1 sender keys (one per other member), plus their own

2. **Sending a message:** Alice encrypts the group message:
   - Derive message key: `message_key = HMAC-SHA256(chain_key, 0x01)`
   - Advance chain: `chain_key = HMAC-SHA256(chain_key, 0x02)`
   - Encrypt: `ciphertext = AES-GCM(message_key, plaintext, ad)`, where `ad` names the room, the sender, and the iteration
   - Sign: `signature = Ed25519.sign(signing_key, ad || ciphertext)`
   - Send ciphertext, signature, and iteration once. The server forwards them to all members

3. **Receiving a message:** Bob decrypts:
   - Look up Alice's sender key by `(room_id, sender_id)`
   - Verify the signature first
   - If the iteration is ahead of his copy: advance the chain to catch up, keeping the skipped keys, with the same kind of limits as `skipMessageKeys`
   - Derive the message key and decrypt. As in `decryptMessage`, nothing is saved before that has worked

4. **Member removal:** When Carol is removed:
   - Alice and Bob each generate a NEW sender key
   - They distribute the new keys to each other (but NOT Carol)
   - Carol still has the old sender keys but they are no longer used

5. **Member addition:** When Dave joins:
   - All existing members send their current sender keys to Dave via 1:1 channels
   - Dave generates and distributes his sender key to all members

**Key rotation strategy:**

Sender keys should rotate periodically, not just on member removal. Consider rotating after every 100 messages or every 24 hours, whichever comes first. This limits the blast radius of a compromised sender key: an attacker who obtains Alice's sender key can only decrypt messages from Alice's current chain, not past or future chains.

**Error handling for missed key distributions:**

If Bob misses a key distribution, he cannot decrypt Alice's new messages. Handle this gracefully:
1. Bob receives a message from Alice for a chain he does not know
2. Bob's client keeps the ciphertext and asks Alice for the sender key via the 1:1 channel
3. Alice sends her current sender key to Bob, after checking that he is still a member
4. Bob can now decrypt the messages he kept

This recovery mechanism is critical. Without it, a single missed key distribution permanently breaks the group for that member.

**How to test:**
- Create a group with 3 users
- Send a message from each user, verify all members can decrypt
- Let one member try to forge a message from another, verify the signature check catches it
- Remove one member, send a new message, verify the removed member cannot decrypt it even if they get hold of the ciphertext
- Add a new member, verify they can decrypt new messages but not ones sent before they joined
- Take one member offline, rotate a sender key, bring them back online, verify they can recover via the key re-request mechanism
- Send 101 messages from one user and verify automatic key rotation triggers
- Dump the server's databases and verify that no sender key is in there

---

### Challenge 9: Post-Quantum Key Exchange (Hybrid X25519 + ML-KEM)

**What to build:** Add a hybrid key exchange that combines classical X25519 with ML-KEM (standardized from CRYSTALS-Kyber), making the initial key agreement resistant to quantum computer attacks while maintaining security against classical computers.

**Why it matters:** Quantum computers running Shor's algorithm could break all current public-key cryptography based on the discrete logarithm problem, including X25519 and Ed25519. Nobody knows when a large enough machine will exist, but the industry is not waiting. Signal added post-quantum protection to its key agreement (PQXDH) in September 2023 and to its ratchet in October 2025. NIST finalized the ML-KEM standard (FIPS 203) in August 2024.

The threat model that motivates this is "harvest now, decrypt later." An adversary records encrypted traffic today, stores it, and decrypts it years later when they have a quantum computer. Hybrid PQ protection prevents this.

**What you will learn:**
- Post-quantum cryptography fundamentals (lattice-based key encapsulation)
- Hybrid key exchange design (classical + PQ combined)
- The difference between a key encapsulation mechanism and Diffie-Hellman
- Updating a cryptographic protocol without opening a way to downgrade it

**Where to start reading:**

- `initiateX3DH`, `receiveX3DH`, and `deriveSecret` in `frontend/src/crypto/x3dh.ts`. These are the functions you will modify. `deriveSecret` is where the DH results are combined:
  ```typescript
      shared_key: await hkdfDerive(
        concatBytes(X3DH_F_PREFIX, ...dhResults),
        EMPTY_SALT,
        X3DH_INFO,
        HKDF_OUTPUT_SIZE
      ),
  ```
- `X3DHHeader` in `frontend/src/types/encryption.ts`, the handshake data that goes out with every message until the other side answers
- `publishKeys` in `frontend/src/crypto/crypto-service.ts` and `store_client_keys` in `backend/app/services/prekey_service.py`, for the new kind of prekey
- `HEADER_MAX_LENGTH` in `backend/app/config.py`

**The hybrid approach:**

The key insight is that you combine BOTH classical and post-quantum shared secrets. If either one is secure, the combined result is secure. This means:
- If ML-KEM is broken but X25519 is not, you are still safe (classical security)
- If X25519 is broken (quantum computer) but ML-KEM is not, you are still safe (PQ security)
- Both must be broken to compromise the session

PQXDH does it by appending the new secret to the DH results before the same HKDF:

```
SS, CT = ML-KEM.Encapsulate(Bob's KEM prekey)
SK     = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)
```

**Implementation phases:**

**Phase 1: Research**

Read these specifications:
- Signal's PQXDH specification: https://signal.org/docs/specifications/pqxdh/
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final

Understand the difference between a KEM (Key Encapsulation Mechanism) and a DH exchange:
- Bob generates an ML-KEM keypair and publishes the public key
- Alice calls encapsulate with Bob's public key, which returns a shared secret and a ciphertext
- Alice sends the ciphertext to Bob
- Bob calls decapsulate with the ciphertext and his private key, which returns the same shared secret

**Phase 2: Get ML-KEM into the browser**

Key generation, encapsulation, and decapsulation all happen in the browser, like everything else that touches a secret. WebCrypto is gaining ML-KEM, but not every browser has it yet. Until then, a library such as `@noble/post-quantum` does the job. That breaks this project's rule of having no third-party cryptography, so write down why you accept it. Pin the exact version, and wrap it in `primitives.ts` so that only one file changes when browsers catch up.

**Phase 3: Prekey bundle extension**

1. Bob publishes ML-KEM prekeys, signed with his Ed25519 key like the signed prekey. PQXDH uses one-time KEM prekeys plus a "last-resort" one that is reused when they run out
2. Add columns or a table for them. A public key is 1,184 bytes, which does not fit into the existing `VARCHAR(64)`. Write a migration with `just migration`
3. Extend `ClientKeysUpload`, `PreKeyBundle`, and the types in `encryption.ts`

**Phase 4: X3DH extension**

In `initiateX3DH`:
1. Verify the signature on the KEM prekey too
2. Encapsulate, and append the shared secret to `dhResults` in `deriveSecret`
3. Change the HKDF info. PQXDH uses a string that names all four parameters, such as `MyProtocol_CURVE25519_SHA-512_CRYSTALS-KYBER-1024`. Sessions with different ingredients must never derive the same key
4. Put the KEM ciphertext, and which KEM prekey was used, into the handshake. The handshake names the other prekeys by their public key. Here that would be another 1,579 characters, so use a short id or a hash
5. Add both to the `written` list in `deriveSecret`, so that the associated data covers them like the rest of the handshake. Section 4.12 of the PQXDH specification describes an attack that this prevents for some KEMs

In `receiveX3DH`: load the private KEM key, decapsulate, and append the secret in the same position.

**Phase 5: Compatibility without a downgrade**

If a contact has no KEM prekey (they have not updated), you could fall back to classical X3DH. Think about who decides that. The bundle comes from the server, and a malicious server can simply leave the KEM prekey out. A silent fallback is a switch that turns your new protection off. Show it in the interface, refuse it for contacts who had one before, or give it an end date.

**Key sizes to be aware of:**
- X25519 public key: 32 bytes
- ML-KEM-768 public key: 1184 bytes (1,579 characters in base64url)
- ML-KEM-768 ciphertext: 1088 bytes (1,451 characters in base64url)
- ML-KEM-768 shared secret: 32 bytes

The ciphertext is repeated in every message until the other side answers. A header with a handshake is about 540 characters today, and the server's limit is 2,048. Do the sum before you find out the hard way.

**What this does not give you:** Identity keys stay classical, so a quantum attacker who is active during the handshake could still impersonate someone. And the Double Ratchet heals with X25519 only, so a session broken by a quantum computer stays broken. Signal's answer to the second part is the Triple Ratchet, described in the current Double Ratchet specification.

**How to test:**
- Two PQ-capable clients establish a session. Verify the shared key differs from a classical-only session with the same key material
- Extend the tests in `x3dh.test.ts`: a swapped KEM prekey and a swapped signature must be refused
- Change one byte of the KEM ciphertext. ML-KEM does not report an error, it returns a different secret. Verify that the first message fails to decrypt and nothing is saved
- Let your test server leave out the KEM prekey, and verify that the user finds out
- Benchmark: measure the time for `initiateX3DH` with and without ML-KEM. It should add a few milliseconds at most

---

### Challenge 10: Disappearing Messages with Cryptographic Enforcement

**What to build:** Messages that automatically become unreadable after a configurable time, on both devices, even though their ciphertext may stay on the server.

**Why it matters:** Signal's disappearing messages feature is one of its most popular. But naive implementations just delete the UI element while the data remains in storage. If a forensic examiner recovers the database, the "deleted" messages are still there in plaintext or with intact keys.

In this project, half of the work is already done, and it is worth understanding why. The Double Ratchet destroys each message key right after it was used. Once Bob has opened a message, nothing that either of them still has can decrypt the ciphertext in SurrealDB. What keeps a message alive are the two readable copies: one in Alice's IndexedDB and one in Bob's. Deleting those is the deletion.

**What you will learn:**
- Cryptographic deletion (destroying keys instead of data)
- Timers that keep running while the app is closed
- What deleting means in a browser, and what it does not
- Agreement between two people who do not trust the server to pass it on

**Where to start reading:**

- `frontend/src/crypto/message-store.ts`: every place where readable text is written
- `takeMessageKey` in `frontend/src/crypto/double-ratchet.ts`: where a key is used up
- `skipMessageKeys` in the same file: keys that are saved because their message has not arrived yet
- `settle` in `frontend/src/services/message.service.ts`: what happens when the history contains a message that is not in the local store
- `markRoomRead` in the same file: the moment a message counts as read

**Implementation approach:**

1. **The timer belongs inside the encryption.** Add the lifetime in seconds to each message's encrypted content. If it were a setting in SurrealDB, the server could change it, and would know who uses it. This needs a message format that is more than plain text. Challenge 6 needs one too.

2. **Timer starts on read, not on arrival.** The recipient's timer starts when they first see the message. If the recipient is offline for a week, they still get the full duration after reading. The sender's copy starts counting when it is sent.

3. **Expire even when nobody is looking.** Store the time of expiry with the message and check it whenever messages are loaded. `setTimeout` alone does nothing while the tab is closed.

4. **Leave a tombstone.** Delete the text, but keep the message id with a status like `expired`. If you delete the whole record, the next load of the history finds the ciphertext on the server, does not find a local copy, tries to decrypt, fails because the key is gone, and shows "THIS MESSAGE CANNOT BE READ ON THIS DEVICE" where there should be nothing.

5. **UI changes:**
   - Show a countdown on disappearing messages
   - After expiration, remove the bubble or replace its content with "Message expired"

**The hard parts:**

- What happens if the recipient never reads the message? If they stay offline, its key still exists, in the chain or among the skipped keys, and the ciphertext on the server is still readable to them. If they come online and only never open the chat, the text is in their IndexedDB already, because `openUnreadMessages` in `message.service.ts` opens what was missed without showing it. Decide on a maximum lifetime, and drop the key and the text when it is over.
- What about screenshots? You cannot prevent them, nor a modified client that ignores the timer. Disappearing messages are an agreement between people who trust each other, not a protection against the recipient.
- JavaScript gives no control over memory. Strings cannot be overwritten, and a `Uint8Array` you clear may have been copied before. True secure deletion in JavaScript is not possible. Document this limitation.
- Deleting from IndexedDB does not wipe the disk. The browser's storage engine keeps old data until it cleans up. Encrypting the stored text with a key that is deleted later only moves the problem to that key.

**How to test:**
- Enable disappearing messages (30 second timer) in a conversation
- Send a message, verify it appears normally
- Wait 30 seconds after reading, verify the content disappears on both sides
- Close the recipient's tab before the timer ends, open it after, and verify the text is never shown
- Check IndexedDB to verify the text is gone on both sides
- Reload both pages and verify the expired message does not come back as unreadable
- Write a test that takes the ciphertext from the server and the recipient's current ratchet state and confirms that decryption fails

---

## Expert Challenges

---

### Challenge 11: Deniability, Demonstrated and Broken

**Estimated time:** 2-3 weeks

**What to build:** A program with which Bob forges a complete conversation "from Alice" that passes every cryptographic check, using only his own keys. Then break this property on purpose, and show that the forgery stops working.

**Prerequisites:** Solid understanding of `initiateX3DH` and `receiveX3DH` in `frontend/src/crypto/x3dh.ts`

**Why it matters:** When Bob opens a message from Alice, he can be sure that she wrote it. But he cannot prove it to anyone else, because he could have made the message himself. This is called deniability. It is a design goal of the Signal Protocol, and it matters for journalists, activists, whistleblowers, and anyone whose words might be used against them. Many people believe that authenticated messages must be provable. This challenge shows you, with running code, that they are different things.

**The core idea:**

X3DH authenticates with Diffie-Hellman and not with signatures. DH1 combines Alice's identity key with Bob's signed prekey. Alice can compute it with her private key, and Bob can compute it with his. So when a message arrives that depends on DH1, Bob reasons: "Only Alice or I could have made this. I did not. So it was Alice." A judge cannot follow the last step.

**Where to start reading:**

- `receiveX3DH` needs Bob's private keys, both usernames, and a handshake, and a handshake holds nothing but *public* keys: Alice's identity, an ephemeral key, and the prekeys of Bob's that were used. Who says that Alice generated the ephemeral key?
- `authenticatedData` in `frontend/src/crypto/double-ratchet.ts` binds both identities, both usernames, and the handshake to every message. Everything in it is public, so it proves nothing to outsiders
- `generateSignedPreKey` contains the only signature in the protocol. What exactly does it say, and about whom?

**Implementation approach:**

1. **Forge.** Write a test that is given Bob's keys and only the public half of Alice's identity. Make up an ephemeral key pair, put its public half into a handshake with Alice's identity, let `receiveX3DH` compute the shared secret, and use the result to initialize a sending ratchet for "Alice". Produce a conversation of several messages in both directions and verify that it decrypts.

2. **Be the judge.** Write a function that receives everything Bob could show to a court: the ciphertexts, the headers, and all of his private keys. Let it check whatever it wants. Give it a real conversation and a forged one, and convince yourself that no check can tell them apart.

3. **Break it.** Let clients sign every message with their Ed25519 key. It looks like a security improvement. Run your judge again, this time with Alice's public signing key: real conversations now carry a proof that Bob cannot forge. Describe what you gained (very little, since Bob already knew) and what Alice lost.

4. **Look beyond the cryptography.** The server stores who sent which ciphertext and when, under an account with a passkey. If somebody trusts the server's records, how much deniability is left? Compare with Sealed Sender below.

**Read:** "On the Cryptographic Deniability of the Signal Protocol" by Vatandas, Gennaro, Ithurburn, and Krawczyk (https://eprint.iacr.org/2021/642). It shows that the intuitive argument above needs stronger assumptions than most people think. The X3DH specification has its own section on deniability, including what happens when one side cooperates with the judge *during* the conversation.

**Success criteria:**
- The forged conversation passes everything that the real client checks
- Your judge cannot do better than guessing
- With signatures added, the forgery fails and the real conversation becomes provable
- You can explain to someone else, without formulas, why "Bob is sure" and "Bob can prove it" are different

---

### Challenge 12: Secure Backup and Recovery

**Estimated time:** 3-4 weeks

**What to build:** Allow users to create encrypted backups of their identity and message history, stored server-side but encrypted with a key that only the user has. This enables account recovery in a new browser without losing the history or changing the safety number.

**Prerequisites:** Read Challenge 7 (Multi-Device Sync). You need to understand what happens when one account's keys exist in two places before adding key backup.

**Why it matters:** The biggest UX problem with E2E encryption is that losing your device means losing your message history forever. In this project, signing out is enough, and so is a browser that clears the site's data by itself. This is inevitable if key material only exists in one place.

WhatsApp's encrypted backups use a random key, which the user keeps as a 64-digit hexadecimal number or protects with a password or, since late 2025, a passkey. With a password, the key sits in a hardware security module that allows only a limited number of guesses. Signal's backups use a 64-character recovery key that is shown to the user and that Signal never sees. Both approaches have tradeoffs.

**Planning questions you must answer before writing code:**

1. What needs to be backed up?
   - Identity keys (X25519 + Ed25519 private keys). With them, contacts keep the same safety number
   - Message history (large)
   - The remembered people (`people-store.ts`), and the user id and username of the account itself. Without them, the restored browser believes whatever the server says first
   - Ratchet sessions? Look closely before you say yes. A session restored from yesterday's backup uses message keys that were already used, and is out of step with the other side
   - Prekeys? The server has handed some of them out since the backup was made

2. How is the backup encrypted?
   - Option A: Random recovery key shown to the user, for example as 24 words. Strong and simple, but people lose it
   - Option B: Passphrase, stretched with a slow key derivation function. Convenient, and exactly as strong as the passphrase. WebCrypto offers PBKDF2 everywhere. Argon2id is the better function, but needs a library in most browsers
   - Option C: Passphrase plus a server that limits guesses in hardware

3. Where is the backup stored?
   - Server-side (an encrypted blob, not in a table with everything else)
   - User-exported file

4. How do you handle backup key loss?
   - Unrecoverable by design (most secure)
   - Social recovery (N-of-M trusted contacts must approve, like Shamir's Secret Sharing)
   - Server-side recovery with identity verification (weakest, requires trusting the server)

**Where to start reading:**

- `STORES` in `frontend/src/crypto/database.ts`: everything an account owns
- `getIdentityKey` and `saveIdentityKey` in `frontend/src/crypto/key-store.ts`
- `getStoredMessages` in `frontend/src/crypto/message-store.ts`
- `loadAccount` in `frontend/src/crypto/crypto-service.ts`: the moment a browser without keys creates new ones. A restore has to happen before that
- `logout` in `frontend/src/services/auth.service.ts` and the dialog in `ConfirmLogout.tsx`, which promise that everything is gone. With a backup, that sentence has to change

**Implementation phases:**

**Phase 1: Backup format design**

Define a schema with a version number, because you will change it:
```json
{
  "version": 1,
  "created_at": "2026-01-15T14:30:00Z",
  "identity": {
    "x25519_private": "<base64url>",
    "x25519_public": "<base64url>",
    "ed25519_private": "<base64url>",
    "ed25519_public": "<base64url>"
  },
  "messages": []
}
```

**Phase 2: Backup encryption**

1. Generate the recovery key, or derive it: `backup_key = Argon2id(passphrase, salt, time_cost=3, memory_cost=65536, parallelism=4)`
2. Encrypt with AES-256-GCM. Use the version and the user id as associated data, so that one user's backup cannot be passed off as another's
3. Split large histories into chunks, as in Challenge 6

**Phase 3: Backup upload/download endpoints**

- `PUT /backup` to upload the encrypted blob
- `GET /backup` to download it
- `DELETE /backup` to delete it

All three depend on `current_user` and take no user id. The server NEVER has the backup key. It stores only encrypted bytes. Note the upload limit in `conf/nginx/prod.nginx`.

**Phase 4: Restore flow**

1. User logs in on a new device with their passkey
2. The client sees that this browser has no identity and that a backup exists, and asks *before* `loadAccount` creates a new identity
3. User enters the recovery key or passphrase
4. Client decrypts the backup and writes identity and messages to IndexedDB in one transaction
5. Client creates new prekeys and publishes them under the old identity
6. The server stops handing out the old one-time prekeys. Today it only does that when the identity changes (`store_client_keys`), and here it does not change. Without this step, somebody who writes for the first time gets a prekey whose private half was lost with the old browser, and the message cannot be opened

**Phase 5: Reconnecting with contacts**

This is the step most designs forget. The contacts still have sessions with the lost browser. Their next message uses one of those, and the restored browser cannot open it. The server will not complain either, because the identity key is the same, so there is no `stale_identity`. The restored client has to reach out first: a new session with every contact, started by a message that the interface does not show. Look at `withOpenedSession` to see why that is enough to make contacts switch over.

And if the old browser was not lost at all? Then two browsers share an identity but not their prekeys and sessions. Two places recognize a replaced browser by its identity, `maintainKeys` in the client and `_send_message` on the server, and here both of them would notice nothing. Both browsers could send, but each answer could be read in only one of them, and they would replace each other's signed prekey every hour. Decide what happens, and tell the user.

**Success criteria:**
- User can create encrypted backup from the UI
- Backup can be restored in a different browser, and the safety number stays the same
- Contacts can write to the restored account without doing anything
- Backup blob is useless without the key (verify by attempting decryption with a wrong one)
- Server admin cannot read backup contents (verify by checking what is stored)

---

## Mix and Match Projects

These combine multiple challenges into a single coherent application.

### Secure Team Messenger

**Combine:** Group Encryption (8) + File Sharing (6) + Verified Contacts (2) + Multi-Device (7)

Build a team messaging app similar to Signal's group chat with file attachments across multiple devices. This covers the feature set of a basic Slack competitor with E2E encryption.

### Whistleblower Platform

**Combine:** Disappearing Messages (10) + Deniability (11) + File Sharing (6)

Build a platform where sources can securely share documents with journalists. Messages disappear after reading, prove nothing to third parties, and files are encrypted in transit and at rest. Think SecureDrop but with real-time chat. Then write down everything the server still knows about the source, and start working on that list.

### Enterprise Secure Chat

**Combine:** All Easy Challenges + Group Encryption (8) + Backup/Recovery (12) + Multi-Device (7)

Build a corporate messaging system with compliance features (backup and recovery for legal holds) while maintaining E2E encryption for message content. The tension between compliance (the company needs to audit messages) and privacy (E2E encryption prevents this) is a real product design challenge. Research how Wickr Enterprise and Element (Matrix) handle this.

---

## Performance Challenges

---

### Slim Down What Every Message Writes

Every message you send or receive writes the contact's complete record to IndexedDB: up to 5 sessions, each with its whole ratchet state, including every saved key for a skipped message. Look at `sealFor` and `open` in `frontend/src/crypto/crypto-service.ts` and `serializeRatchetState` in `double-ratchet.ts`.

Normally that is nothing. A session without skipped keys is about 1 KB. But the cache holds up to 2,000 keys, and then a single session is about 230 KB. A contact with several such sessions costs a megabyte per message, read and written, to change a few hundred bytes.

**Your task:** Measure first, then store skipped keys separately so that the cost of a message no longer depends on how many old keys are lying around.

**Approach:**
1. Write a benchmark that fills the cache (send 1,000 messages, deliver only the last one, twice) and measures `open` for the next message. `performance.now()` around the call is enough
2. Move skipped keys into an object store of their own, keyed by session, DH public key, and message number
3. Load only the one key a message needs. `takeMessageKey` expects a `Map` in the state, so either give it something that looks like one, or let it ask for a key
4. Keep the limit of 2,000 keys, dropping the oldest. A `Map` remembers insertion order. An object store does not, unless you give it an index that does

**What must stay true:**
- The text, the ratchet, the removal of a used key, and the record of an answered handshake are saved in one transaction (`storeReceivedMessage` in `message-store.ts`). Splitting this up is faster and wrong
- A message that fails to authenticate changes nothing, including in your new store
- Existing accounts have their skipped keys in the old place. Raise `DB_VERSION` and move them

**Measurement:** Milliseconds per `open` with 0, 500, and 2,000 cached keys, before and after. The tests run on an in-memory IndexedDB, so measure in a real browser too.

---

### WebSocket Load Testing

Use `k6` or `locust` to load test the WebSocket layer. Determine how many concurrent WebSocket connections a single server instance can handle.

**What to measure:**
1. Maximum concurrent WebSocket connections before memory exhaustion
2. Message throughput: messages per second at 100, 500, 1000, 5000 concurrent connections
3. Latency: p50, p95, p99 time from sending to delivery at various connection counts
4. Identify the bottleneck. The server does no encryption, so it is not that. Is it validating JSON? The queries each message needs (count them, starting at `_send_message`)? Or the single feed in `deliver_forever`, which hands out all messages one after another?

**The slow client.** This one deserves its own experiment. Let one client connect and stop reading from its socket, then send it enough messages to fill the buffers on the way. Watch the delivery times of everybody else. They should not move, because each `Connection` has its own `outbox` and its own `transmit` task. As a reference, the slowest delivery to another user took 1 ms in a measurement with one stalled client. To see what this protects from, make `send` write to the socket directly and run it again.

Then find out what difficult clients still cost:
- The `outbox` is limited by time and not by size. A message can wait there for 30 seconds before the server gives the client up. How much memory is that at most, if the people writing to this client use every limit they have? Count encrypted messages (60 per minute and sender, up to 50,000 characters each) and typing events separately. Does it matter how many tabs the slow client has open?
- Count the open network connections of the process before and after a client was given up. The server forgets the socket, but uvicorn keeps the TCP connection until the client goes away. In production, nginx cuts such a client off after 10 seconds. On port 30200 there is no nginx in between. How many of these connections can one account collect there, and would you rely on nginx to prevent it?
- Let clients send as fast as they can. After the first 100 messages, `pace` reads only 20 per second from each socket. How many clients like this does it take until everybody else notices?

Decide whether you want to limit the size of the `outbox` as well, and what should happen to the messages that do not fit. Which ones may be dropped, because they are in the history anyway? Which ones may not?

**Target:** Document the breaking point and propose a horizontal scaling strategy.

**Setting up:** The development stack is the right target, and port 30200 reaches the backend without nginx in between. In production, nginx allows 20 connections per address, and you would be testing that limit. You need accounts, and accounts need passkeys. `SoftAuthenticator` in `backend/tests/authenticator.py` is a passkey in software, and `backend/tests/conftest.py` shows how to register with it. Publish keys for each account with `POST /encryption/keys` and create a room for every pair. The server only checks that the Ed25519 key in an upload has signed the prekey in it. `KEYS` in `conftest.py` passes that check and will do for every account. Then write one entry per account to `people.json`: `session`, `identity`, `room_id`, `peer_id`, and `peer_identity`. The two identities are the `identity_key` that this account and its peer have published. The server allows 5 new registrations per minute per address, 5 sockets per user, and 60 messages per user per minute. Raise the limits in a copy for testing, not in the code you ship.

**Load test script outline (k6):**
```javascript
import { WebSocket } from 'k6/websockets'

const people = JSON.parse(open('./people.json'))

export default function () {
  const me = people[(__VU - 1) % people.length]
  const socket = new WebSocket('ws://localhost:30200/ws', null, {
    headers: {
      Cookie: `chat_session=${me.session}`,
      Origin: 'http://localhost:38181',
    },
  })

  socket.addEventListener('open', () => {
    let count = 0
    const sending = setInterval(() => {
      socket.send(
        JSON.stringify({
          type: 'encrypted_message',
          sender_identity: me.identity,
          recipient_id: me.peer_id,
          recipient_identity: me.peer_identity,
          room_id: me.room_id,
          ciphertext: 'AAAA',
          nonce: 'AAAA',
          header: '{}',
          temp_id: `load-${__VU}-${__ITER}-${count++}`,
        })
      )
    }, 2000)

    setTimeout(() => {
      clearInterval(sending)
      socket.close()
    }, 30000)
  })

  socket.addEventListener('message', (event) => {
    const message = JSON.parse(event.data)
    if (message.type === 'error') console.warn(message.error_code)
  })
}
```

Run with: `k6 run --vus 100 --duration 60s load_test.js`

**Scaling considerations:**

`ConnectionManager` in `backend/app/core/websocket_manager.py` holds all connections in the memory of one process. That is why production runs exactly one. If you start a second, some things keep working and others break without an error message. Make the list before you write code:

- **Works:** delivering messages. Each process runs its own live query and sends what concerns its own sockets
- **Breaks:** typing, read receipts, `message_sent` for the sender's other tabs, `room_created`, closing sockets on sign-out, and presence, because `presence_of` only sees the tabs of its own process. A process that starts also marks everybody offline (`clear_presence`), including the people connected to the other one
- **Gets weaker:** the send limit in `websocket_service.py` and the limits from `slowapi`, which are counted per process, and the locks in `open_direct_room` and `create_message`. Without the first, the unique index still prevents a second room, but one of two simultaneous requests gets an error. Without the second, the same happens to one of two people who write in the same room at the same moment

To scale to multiple server instances:
1. Use Redis Pub/Sub for cross-instance events. When Server A needs to reach a user, it publishes to a channel, and every server forwards to the sockets it has
2. Move the counters to Redis. `slowapi` supports it with a setting
3. Store in Redis which users are connected anywhere, with an expiry time, in case a server dies without saying goodbye

---

## Security Challenges

---

### Implement Key Transparency for Identity Keys

Build a system where identity key changes are logged to a verifiable append-only log, similar to Certificate Transparency for TLS certificates. This prevents the server from silently swapping identity keys to perform a man-in-the-middle attack.

Currently, `get_prekey_bundle` in `backend/app/services/prekey_service.py` serves prekey bundles. A compromised server could serve a fake identity key (its own) to Alice, another one to Bob, and sit in between, reading each message before it encrypts it again for the other side. Comparing safety numbers exposes that, but only for the few people who do it.

A key transparency log makes it detectable for everyone: every identity key is logged, and clients check automatically that their own key in the log is the one they published.

**Implementation sketch:**

1. Create a Merkle tree where each leaf is `(user_id, identity_key_hash, timestamp)`.
2. When a user publishes a new identity key (`store_client_keys`), append a new leaf to the tree.
3. Publish the Merkle root periodically (every hour) to a place the server cannot rewrite.
4. When Alice fetches Bob's bundle, it comes with a proof that this key is in the tree (Merkle inclusion proof). Her client refuses a bundle without one.
5. Each client checks regularly which keys the log has for its own user. If there is one it did not publish, it raises the alarm.

**The hard part:** Consistency. The server must prove that the tree is append-only (no entries have been removed or modified), and that it shows the same tree to everybody. This requires signed tree heads, consistency proofs between consecutive tree states, and somebody independent who compares them.

A second problem is specific to this project: a second browser replaces the account's key, which is indistinguishable from an attack in the log. How should the client react to a key that the same person published from another machine?

**Research:** CONIKS ("Bringing Key Transparency to End Users", USENIX Security 2015), WhatsApp's Auditable Key Directory (April 2023), and Signal's automatic key verification (August 2026).

---

### Audit the Crypto Implementation

Perform a manual security audit of the X3DH and Double Ratchet implementations. This is not writing code. This is reading code critically.

**Audit checklist:**

1. **HKDF parameter usage** (`deriveSecret` in `x3dh.ts`, `deriveRootAndChain` in `double-ratchet.ts`): Compare every parameter with the specification. Is the salt correct? Are the info strings distinct between different uses? Are the output lengths appropriate?

2. **Key and nonce reuse** (`aesGcmEncrypt` in `primitives.ts`, `exclusively` and `sealFor` in `crypto-service.ts`): Is the nonce fresh for every encryption? Can you construct a sequence of events, with crashes, two tabs, or a restored browser profile, in which one message key encrypts two messages?

3. **What is authenticated** (`authenticatedData` in `double-ratchet.ts`): List everything the server sends along with a message: id, room, sender, time, header. Which of these are covered by the tag? For each one that is not, describe what a malicious server could do by changing it.

4. **What the safety number covers** (`computeSafetyNumber` in `safety-number.ts`): Which keys take part in the protocol, and which of them are in the number? What could a server swap without changing it, and what would that buy?

5. **WebCrypto API usage** (`primitives.ts`): Are key usages properly restricted? What follows from keys being extractable? What does `source` protect from, and does every call go through it?

6. **Timing side channels:** Find every place where a secret is checked: message tags, signatures, session tokens. Who does the comparing, and what does the documentation of that function promise? `isSameIdentity` stops at the first byte that differs. Why is that fine, or is it not?

7. **Random number generation:** Verify that all randomness comes from `crypto.getRandomValues`, `crypto.randomUUID`, `crypto.subtle`, or Python's `secrets` and `uuid4`. Search for any use of `Math.random` or Python's `random`.

8. **Key material in logs:** Search for `console.warn` in the frontend and `logger` calls in the backend. Could any of them print a key, a message, or a session token, for example inside an error object?

9. **Input from a hostile peer:** `open` parses a JSON header written by somebody else. Try to find a header that makes it hang, use a lot of memory, or save something it should not.

10. **The server's word** (`withOpenedSession` and `renewSession` in `crypto-service.ts`): List everything the client believes because the server says so: `created_at` on a message, `issued_at` on a bundle, the claim that an identity is stale. What can a malicious server achieve by lying about each of them, and does the user notice? "When a Contact Gets New Keys" in `01-CONCEPTS.md` does this for the date of a message. Check whether it is right, then do the same for the others. `findReplaced` in `people-store.ts`, `beginSession` in `session.service.ts`, and `confirm` in `message.service.ts` are places where the client already doubts what it hears. All of them depend on what the browser remembers. So ask the other question as well: what can make the browser forget, who could cause that, and what would the user see? `proxy.conf` and `prod.nginx` in `conf/nginx` each close one way for a compromised backend. Explain what would happen without them, and look for others.

11. **Who a message is for** (`deriveSecret` in `x3dh.ts`): Section 4.8 of the X3DH specification describes how Alice can write to one person and reach another. Both usernames are in the associated data because of that. Take them out, see which tests fail, and describe what a server could do then. Put them back and look for what they do not settle. Who tells each side which name belongs to which account, and when is that compared with anything?

Write a report documenting your findings. For each one, say what an attacker needs, what they gain, and how sure you are. If you found something real, open an issue.

---

### Implement Sealed Sender

Build a system where the server does not know who sent a message, only who it is for. Signal implemented this as "Sealed Sender."

Currently, `websocket_endpoint` receives messages from authenticated users. The server knows the sender (from the session) and the recipient (from the message payload). `create_message` stores both in SurrealDB, together with the time.

With Sealed Sender, the sender identity is encrypted inside an envelope that only the recipient can open. The server only sees the recipient (needed for routing).

**How Signal does it:**
1. The message is encrypted with the Double Ratchet as usual
2. The sender adds a short-lived *sender certificate* signed by the server, which says "this identity key belongs to this account". Recipients check it, so nobody can claim to be someone else
3. Certificate and ciphertext go into an envelope, encrypted to the recipient's identity key with an ephemeral X25519 key
4. The envelope is handed to the server *without signing in*, together with a delivery token that only the recipient's contacts know. The token replaces the sender's identity as protection against spam

The fourth step is the one that matters most. An envelope sent over a WebSocket that belongs to Alice's session tells the server that it came from Alice, no matter how well it is encrypted.

**What breaks in this project:**

Before writing code, list everything that relies on the server knowing the sender:
- Membership check, rate limit, and the check of `sender_identity` in `_send_message`. The one of `recipient_identity` can stay, because it says nothing about who is writing
- The index that stops a repeated attempt from being stored twice
- `message_sent`, which goes to all of the sender's tabs
- Read receipts, which the server addresses to the sender
- The history: your own messages in it, and which side a bubble appears on
- `receiveMessage` in `message.service.ts`, which ignores a message unless its sender is the other person in the room
- `open` in `crypto-service.ts`, which picks the sessions to try by sender, and needs the sender's username to answer a handshake

Each of these needs a different answer. Receipts, for example, can become ordinary encrypted messages from Bob to Alice.

**Implementation steps:**

1. Write `sealEnvelope` and `openEnvelope` next to the other crypto code, with tests, before touching the server. `primitives.ts` has all the building blocks: a fresh X25519 key pair, a DH with the recipient's identity key, HKDF, and AES-GCM
2. Add an endpoint that issues sender certificates to signed-in users
3. Add an endpoint that accepts envelopes without a session, checks the delivery token, and stores them for the recipient
4. Let the recipient open the envelope first, check the certificate, and then continue with the sender it names

**Limitation:** The server still knows the recipient (it needs to for routing). And it sees the sender's IP address. True sender anonymity requires additional measures like Tor or mix networks. Sealed Sender hides sender identity from the server's records, not from network-level observation.

**How to test:**
- Send a message between two users with Sealed Sender enabled
- Check the server's SurrealDB records and its logs, and verify the sender appears in neither
- Verify the recipient can still correctly identify the sender after decryption
- Forge an envelope with somebody else's name and verify the recipient rejects it
- Send without a valid delivery token and verify the server refuses

---

## Contribution Challenges

---

### Write Property-Based Tests

Use `fast-check` to write property-based tests for the cryptographic implementations. Instead of choosing examples, you state what must always be true, and the library looks for a counterexample and shrinks it to the smallest one it can find.

`double-ratchet.test.ts` has a first step in this direction. The group "a hostile network" plays random conversations from six fixed seeds. Go further.

**Properties to verify:**

1. **X3DH symmetry:** For any two identities, any two usernames, and any prekey bundle, `initiateX3DH` and `receiveX3DH` produce the same `shared_key` and the same `associated_data`.

2. **Double Ratchet round-trip:** For any sequence of messages in any direction and any delivery order, every delivered message decrypts to the original plaintext, as long as the limits on skipped keys are respected.

3. **AES-GCM round-trip:** For any plaintext (including an empty one) and any associated data, `aesGcmEncrypt` followed by `aesGcmDecrypt` returns the original plaintext.

4. **Failure changes nothing:** For any change to a ciphertext, a nonce, or one of the three header fields, `decryptMessage` throws and `serializeRatchetState` returns exactly what it returned before.

5. **A message opens once:** After any sequence of deliveries, delivering an old message again throws.

6. **Storage is faithful:** At any point in any conversation, serializing and deserializing the state makes no difference to what follows.

**Example:**

```typescript
import * as fc from 'fast-check'
import { expect, it } from 'vitest'

it('opens every message, whatever order they arrive in', async () => {
  const texts = Array.from({ length: 30 }, (_, index) => `message ${index}`)

  await fc.assert(
    fc.property(
      fc.shuffledSubarray([...texts.keys()], { minLength: 1 }),
      async (delivered) => {
        const { alice, bob } = await startConversation()
        const sent = []
        for (const text of texts) sent.push(await send(alice, text))

        for (const index of delivered) {
          expect(await read(bob, sent[index])).toBe(texts[index])
        }
      }
    ),
    { numRuns: 50 }
  )
})
```

`startConversation`, `send`, and `read` are helpers in `double-ratchet.test.ts`. Move them to a file of their own so that both can use them.

**Where to put the tests:** Next to the existing ones, for example `frontend/src/crypto/properties.test.ts`. Install the library with `pnpm add -D fast-check` in `frontend/`. When you find a counterexample, add it as an ordinary test as well, so that it is tried every time.

---

### Add Formal Verification

Use a symbolic model checker (ProVerif or Tamarin Prover) to formally verify a model of this project's X3DH + Double Ratchet:

1. **Secrecy:** An attacker who controls the network cannot learn message plaintext
2. **Authentication:** A message that decrypts successfully was sent by the claimed sender
3. **Forward secrecy:** Compromising long-term keys does not reveal past session keys
4. **Post-compromise security:** After an attacker loses access to session keys, future messages are secure again (this is the DH ratchet property)

This is a research-level challenge. Start by modeling X3DH alone before adding the Double Ratchet.

**Getting started with ProVerif:**

ProVerif uses a process calculus to model cryptographic protocols. You describe the protocol as a set of processes (Alice, Bob, a server) and the cryptographic primitives they use. The attacker is built in and controls the network. ProVerif then looks for attacks over all possible interleavings.

A minimal X3DH model in ProVerif would:
1. Define types for private keys, public keys, and symmetric keys
2. Model DH as `fun pk(skey): pkey.` and `fun dh(skey, pkey): key.`, with the equation `forall a: skey, b: skey; dh(a, pk(b)) = dh(b, pk(a)).`
3. Model HKDF as a one-way function: `fun kdf(key, key, key): key.`
4. Define Alice's process: check the signature, generate ephemeral key, compute DH1/DH2/DH3, derive shared key, encrypt message
5. Define Bob's process: receive ephemeral key, compute DH1/DH2/DH3, derive shared key, decrypt message
6. Query: `query attacker(message).` Can the attacker learn the plaintext?

Then use the model to test a decision that is specific to this project. A person's identity here is two keys, and the safety number covers both. Is that necessary? Give the attacker control over the server, let Alice and Bob verify only each other's X25519 key, and ask whether forward secrecy still holds for the first message. You should get an attack. Then let them verify both keys and see whether it is gone.

**Resources:**
- ProVerif: https://proverif.inria.fr/
- Tamarin Prover: https://tamarin-prover.com/
- "Automated Verification for Secure Messaging Protocols and Their Implementations: A Symbolic and Computational Approach" by Kobeissi, Bhargavan, and Blanchet (2017). Does what this challenge asks for with ProVerif and CryptoVerif, for an implementation in JavaScript
- "A Formal Security Analysis of the Signal Messaging Protocol" by Cohn-Gordon et al. (2017). Proves the security of Signal's key exchange by hand, and is the best explanation of what exactly there is to prove

---

## Challenge Completion Tracker

Use this to track your progress. Check off each challenge as you complete it.

- [ ] Easy 1: Receipt and Typing Privacy
- [ ] Easy 2: Verified Contacts
- [ ] Easy 3: Timestamps for Everyone
- [ ] Easy 4: Last Seen and Sidebar Presence
- [ ] Intermediate 5: Message Search (Encrypted)
- [ ] Intermediate 6: File Sharing (Encrypted)
- [ ] Intermediate 7: Multi-Device Sync
- [ ] Advanced 8: Group Encryption (Sender Keys)
- [ ] Advanced 9: Post-Quantum Key Exchange
- [ ] Advanced 10: Disappearing Messages
- [ ] Expert 11: Deniability, Demonstrated and Broken
- [ ] Expert 12: Secure Backup and Recovery
