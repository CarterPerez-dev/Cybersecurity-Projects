// ===================
// © AngelaMos | 2026
// crypto-service.ts
//
// Encrypts and opens messages, and looks after the keys of an account
//
// The rest of the app asks this service and never touches a private key. There can
// be several sessions with one contact, and answers go out with the one that the
// contact is using. An opened message is saved together with its session. When a
// contact gets new keys, every open tab is told.
//
// Nothing is encrypted for keys that somebody could not know about when they pressed
// send. So sealFor() is called at that moment, and returns a function that encrypts
// for the keys of then and for no others. Only one message at a time asks the server
// for missing keys. If that fails, everything that was waiting by then fails with it.
//
// A signed prekey is kept for 30 days after the server got the next one, and a
// session that the contact has not answered for 30 days is replaced.
//
// Key exports:
//   cryptoService - The instance that the app shares
//
// Connects to:
//   x3dh.ts, double-ratchet.ts - start sessions and encrypt in them
//   key-store.ts, message-store.ts, database.ts - keep keys, sessions and text
//   api-client.ts - publishes the keys of the user and fetches those of others
//   identity.ts, safety-number.ts - compare keys and compute the safety number
//   message.service.ts, chat.service.ts and three more - use it
// ===================

import { api } from '../lib/api-client'
import type {
  FullMessageHeader,
  IdentityKeyPair,
  Message,
  PeerRecord,
  PeerSession,
  Person,
  PublicIdentity,
  PublishedKeys,
  Seal,
  SignedPreKey,
  WireMessage,
  X3DHHeader,
} from '../types'
import {
  DEFAULT_ONE_TIME_PREKEY_COUNT,
  MAX_SESSIONS_PER_PEER,
  MIN_ONE_TIME_PREKEY_COUNT,
  SIGNED_PREKEY_RETENTION_DAYS,
} from '../types'
import { closeAccount, eraseAccount, openAccount } from './database'
import {
  decryptMessage,
  deserializeRatchetState,
  encryptMessage,
  initializeRatchetReceiver,
  initializeRatchetSender,
  serializeRatchetState,
  TooFarAheadError,
} from './double-ratchet'
import { isSameIdentity, publicIdentityOf } from './identity'
import {
  deleteSignedPreKeys,
  getIdentityKey,
  getOneTimePreKey,
  getPeer,
  getSignedPreKey,
  getSignedPreKeys,
  saveIdentityKey,
  saveOneTimePreKeys,
  savePeer,
  saveSignedPreKey,
} from './key-store'
import { getStoredMessage, storeReceivedMessage } from './message-store'
import {
  base64ToBytes,
  bytesToBase64,
  importX25519PrivateKey,
  importX25519PublicKey,
} from './primitives'
import { computeSafetyNumber } from './safety-number'
import {
  generateIdentityKeyPair,
  generateOneTimePreKeys,
  generateSignedPreKey,
  initiateX3DH,
  receiveX3DH,
} from './x3dh'

const MS_PER_DAY = 24 * 60 * 60 * 1000

interface Account {
  userId: string
  username: string
  identity: IdentityKeyPair
}

interface OpenedMessage {
  text: string
  session: PeerSession
  answered: X3DHHeader | null
}

interface Failure {
  reason: unknown
}

type Meeting = (
  account: Account,
  olderSessions?: PeerSession[]
) => Promise<PeerRecord>

type IdentityChangeListener = (peerId: string) => void

function mostRecent(sessions: PeerSession[]): PeerSession[] {
  return sessions.slice(0, MAX_SESSIONS_PER_PEER)
}

function endOfRetention(): number {
  return Date.now() - SIGNED_PREKEY_RETENTION_DAYS * MS_PER_DAY
}

class CryptoService {
  private userId: string | null = null
  private account: Promise<Account> | null = null
  private otherTabs: BroadcastChannel | null = null
  private identityChanged: IdentityChangeListener = () => undefined
  private readonly failures = new Map<string, Failure>()

  onIdentityChange(listener: IdentityChangeListener): void {
    this.identityChanged = listener
  }

  async initialize(user: Person): Promise<void> {
    const userId = user.user_id
    if (this.account === null || this.userId !== userId) {
      this.userId = userId
      this.listenToOtherTabs(userId)
      this.account = this.loadAccount(user)
      this.account.catch(() => {
        if (this.userId === userId) this.account = null
      })
    }
    await this.account
  }

  private listenToOtherTabs(userId: string): void {
    this.otherTabs?.close()
    this.otherTabs = new BroadcastChannel(`chat:${userId}`)
    this.otherTabs.onmessage = ({ data }: MessageEvent<string>) =>
      this.identityChanged(data)
  }

  async close(): Promise<void> {
    this.userId = null
    this.account = null
    this.otherTabs?.close()
    this.otherTabs = null
    await closeAccount()
  }

  async erase(userId: string): Promise<void> {
    await this.close()
    await eraseAccount(userId)
  }

  sealFor(to: Person): Seal {
    const meet = this.meetingWith(to)
    const record = getPeer(to.user_id)
    record.catch(() => undefined)
    let keys: PublicIdentity | undefined

    return async (text) => {
      const account = await this.requireAccount()
      keys ??= (await record)?.sessions[0]

      return await this.exclusively(account, to.user_id, async () => {
        const peer = await this.reachablePeer(account, to.user_id, meet)
        const [session, ...older] = peer.sessions
        keys ??= session
        if (!isSameIdentity(keys, session)) return null

        const ratchet = await deserializeRatchetState(session.ratchet)
        const { ciphertext, nonce, header } = await encryptMessage(
          ratchet,
          new TextEncoder().encode(text)
        )

        await savePeer({
          ...peer,
          sessions: [
            { ...session, ratchet: await serializeRatchetState(ratchet) },
            ...older,
          ],
        })

        const fullHeader: FullMessageHeader = {
          ratchet: header,
          x3dh: session.handshake ?? undefined,
        }
        return {
          ciphertext: bytesToBase64(ciphertext),
          nonce: bytesToBase64(nonce),
          header: JSON.stringify(fullHeader),
          sender_identity: account.identity.x25519_public,
          recipient_id: to.user_id,
          recipient_identity: session.identity_key,
        }
      })
    }
  }

  async open(sealed: Message, wire: WireMessage): Promise<Message> {
    const account = await this.requireAccount()
    const peerId = sealed.sender_id

    return await this.exclusively(account, peerId, async () => {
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

      this.reportIdentityChange(peer, updated)
      await storeReceivedMessage(message, updated, opened.answered)
      return message
    })
  }

  private withOpenedSession(
    peer: PeerRecord,
    opened: PeerSession,
    sentAt: number
  ): PeerRecord {
    const [current] = peer.sessions
    const others = peer.sessions.filter(({ id }) => id !== opened.id)
    const isReplaced =
      current !== undefined &&
      !isSameIdentity(current, opened) &&
      sentAt < peer.identity_seen_at

    if (isReplaced) {
      const older = others.filter(({ id }) => id !== current.id)
      return { ...peer, sessions: mostRecent([current, opened, ...older]) }
    }
    return {
      ...peer,
      sessions: mostRecent([opened, ...others]),
      identity_seen_at: Math.max(peer.identity_seen_at, sentAt),
    }
  }

  private reportIdentityChange(
    before: PeerRecord | null,
    after: PeerRecord
  ): void {
    if (
      before !== null &&
      !isSameIdentity(before.sessions[0], after.sessions[0])
    ) {
      this.identityChanged(after.peer_id)
      this.otherTabs?.postMessage(after.peer_id)
    }
  }

  async renewSession(peer: Person, refusedIdentity: string): Promise<void> {
    const meet = this.meetingWith(peer)
    const account = await this.requireAccount()

    await this.exclusively(account, peer.user_id, async () => {
      const previous = await getPeer(peer.user_id)
      if (previous?.sessions[0].identity_key !== refusedIdentity) return

      const renewed = await meet(account, previous.sessions)
      this.reportIdentityChange(previous, renewed)
      await savePeer(renewed)
    })
  }

  async getSafetyNumber(peerId: string): Promise<string | null> {
    const { userId, identity } = await this.requireAccount()
    const peer = await getPeer(peerId)
    if (peer === null) return null

    return await computeSafetyNumber(
      { userId, identity: publicIdentityOf(identity) },
      { userId: peerId, identity: peer.sessions[0] }
    )
  }

  async maintainKeys(): Promise<void> {
    const account = await this.requireAccount()

    await this.exclusively(account, 'account', async () => {
      const published = await api.encryption.getPublishedKeys()
      if (published.identity_key === account.identity.x25519_public) {
        await this.publishKeys(account.identity, published)
      }
    })
  }

  async forgetOldPreKeys(): Promise<void> {
    const account = await this.requireAccount()

    await this.exclusively(account, 'account', async () => {
      const longAgo = new Date(endOfRetention()).toISOString()
      const preKeys = await getSignedPreKeys()
      await deleteSignedPreKeys(
        preKeys.filter(
          ({ replaced_at }) => replaced_at !== undefined && replaced_at < longAgo
        )
      )
    })
  }

  private async requireAccount(): Promise<Account> {
    if (this.account === null) throw new Error('Encryption keys are not loaded')
    return await this.account
  }

  private async exclusively<T>(
    { userId }: { userId: string },
    resource: string,
    task: () => Promise<T>
  ): Promise<T> {
    return await navigator.locks.request(`chat:${userId}:${resource}`, task)
  }

  private async loadAccount({
    user_id: userId,
    username,
  }: Person): Promise<Account> {
    await openAccount(userId)

    return await this.exclusively({ userId }, 'account', async () => {
      let identity = await getIdentityKey()
      if (identity === null) {
        identity = await generateIdentityKeyPair()
        await saveIdentityKey(identity)
      }
      await this.publishKeys(identity, await api.encryption.getPublishedKeys())
      return { userId, username, identity }
    })
  }

  private async currentSignedPreKey(
    identity: IdentityKeyPair
  ): Promise<SignedPreKey> {
    const [newest] = await getSignedPreKeys()
    if (newest !== undefined && newest.expires_at > new Date().toISOString()) {
      return newest
    }
    const fresh = await generateSignedPreKey(identity.ed25519_private)
    await saveSignedPreKey(fresh)
    return fresh
  }

  private async datePreKeysReplacedBy(published: SignedPreKey): Promise<void> {
    const replaced_at = new Date().toISOString()
    for (const preKey of await getSignedPreKeys()) {
      const isHandedOut = preKey.public_key === published.public_key
      if (!isHandedOut && preKey.replaced_at === undefined) {
        await saveSignedPreKey({ ...preKey, replaced_at })
      }
    }
  }

  private async publishKeys(
    identity: IdentityKeyPair,
    published: PublishedKeys
  ): Promise<void> {
    const signedPreKey = await this.currentSignedPreKey(identity)
    const upload = {
      ...publicIdentityOf(identity),
      signed_prekey: signedPreKey.public_key,
      signed_prekey_signature: signedPreKey.signature,
    }

    let current = published
    if (
      current.identity_key !== upload.identity_key ||
      current.identity_key_ed25519 !== upload.identity_key_ed25519 ||
      current.signed_prekey !== upload.signed_prekey ||
      current.signed_prekey_signature !== upload.signed_prekey_signature
    ) {
      current = await api.encryption.uploadKeys({
        ...upload,
        one_time_prekeys: [],
      })
    }
    await this.datePreKeysReplacedBy(signedPreKey)

    if (current.one_time_prekeys_left < MIN_ONE_TIME_PREKEY_COUNT) {
      const fresh = await generateOneTimePreKeys(
        DEFAULT_ONE_TIME_PREKEY_COUNT - current.one_time_prekeys_left
      )
      await saveOneTimePreKeys(fresh)
      await api.encryption.uploadKeys({
        ...upload,
        one_time_prekeys: fresh.map(({ public_key }) => public_key),
      })
    }
  }

  private async reachablePeer(
    account: Account,
    peerId: string,
    meet: Meeting
  ): Promise<PeerRecord> {
    const known = await getPeer(peerId)
    if (known === null) return await meet(account)

    const isUnanswered = known.sessions[0].handshake !== null
    if (!isUnanswered || known.identity_seen_at > endOfRetention()) return known

    const renewed = await meet(account, known.sessions)
    return isSameIdentity(renewed.sessions[0], known.sessions[0])
      ? renewed
      : known
  }

  private meetingWith(peer: Person): Meeting {
    const knownFailure = this.failures.get(peer.user_id)

    return async (account, olderSessions) => {
      const failure = this.failures.get(peer.user_id)
      if (failure !== undefined && failure !== knownFailure) throw failure.reason
      try {
        return await this.meetPeer(account, peer, olderSessions)
      } catch (reason) {
        this.failures.set(peer.user_id, { reason })
        throw reason
      }
    }
  }

  private async meetPeer(
    { identity, username }: Account,
    peer: Person,
    olderSessions: PeerSession[] = []
  ): Promise<PeerRecord> {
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
    return {
      peer_id: peer.user_id,
      sessions: mostRecent([session, ...olderSessions]),
      identity_seen_at: Date.parse(bundle.issued_at),
    }
  }

  private async openWithAnySession(
    account: Account,
    sender: string,
    sessions: PeerSession[],
    wire: WireMessage
  ): Promise<OpenedMessage> {
    const header = JSON.parse(wire.header) as FullMessageHeader

    if (header.x3dh !== undefined) {
      const { ephemeral_key: id } = header.x3dh
      const started = sessions.find((session) => session.id === id)
      const session =
        started ?? (await this.answerHandshake(account, sender, header.x3dh))
      return {
        ...(await this.openWithSession(session, wire, header)),
        answered: started === undefined ? header.x3dh : null,
      }
    }

    let failure = new Error('No session can read this message')
    for (const session of sessions) {
      try {
        return {
          ...(await this.openWithSession(session, wire, header)),
          answered: null,
        }
      } catch (error) {
        if (error instanceof TooFarAheadError) failure = error
      }
    }
    throw failure
  }

  private async openWithSession(
    session: PeerSession,
    wire: WireMessage,
    header: FullMessageHeader
  ): Promise<{ text: string; session: PeerSession }> {
    const ratchet = await deserializeRatchetState(session.ratchet)
    const plaintext = await decryptMessage(ratchet, {
      ciphertext: base64ToBytes(wire.ciphertext),
      nonce: base64ToBytes(wire.nonce),
      header: header.ratchet,
    })

    return {
      text: new TextDecoder().decode(plaintext),
      session: {
        ...session,
        ratchet: await serializeRatchetState(ratchet),
        handshake: null,
      },
    }
  }

  private async answerHandshake(
    { identity, username }: Account,
    sender: string,
    handshake: X3DHHeader
  ): Promise<PeerSession> {
    const signedPreKey = await getSignedPreKey(handshake.signed_prekey)
    if (signedPreKey === null) {
      throw new Error('This device does not have the key it was sent to')
    }

    const oneTimePreKey =
      handshake.one_time_prekey === null
        ? null
        : await getOneTimePreKey(handshake.one_time_prekey)
    if (handshake.one_time_prekey !== null && oneTimePreKey === null) {
      throw new Error('One-time prekey was already used')
    }

    const secret = await receiveX3DH(
      identity,
      signedPreKey,
      oneTimePreKey,
      handshake,
      { initiator: sender, responder: username }
    )
    const ratchet = await initializeRatchetReceiver(
      secret.shared_key,
      {
        privateKey: await importX25519PrivateKey(
          base64ToBytes(signedPreKey.private_key)
        ),
        publicKey: await importX25519PublicKey(
          base64ToBytes(signedPreKey.public_key)
        ),
      },
      secret.associated_data
    )

    return {
      id: handshake.ephemeral_key,
      identity_key: handshake.identity_key,
      identity_key_ed25519: handshake.identity_key_ed25519,
      ratchet: await serializeRatchetState(ratchet),
      handshake: null,
    }
  }
}

export const cryptoService = new CryptoService()
