// ===================
// © AngelaMos | 2026
// crypto-service.ts
// ===================

import { api } from '../lib/api-client'
import type {
  FullMessageHeader,
  IdentityKeyPair,
  Message,
  OutgoingCiphertext,
  PeerRecord,
  PeerSession,
  PublicIdentity,
  PublishedKeys,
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
  identity: IdentityKeyPair
}

interface OpenedMessage {
  text: string
  session: PeerSession
  spentOneTimePreKey: string | null
}

type IdentityChangeListener = (peerId: string) => void

function mostRecent(sessions: PeerSession[]): PeerSession[] {
  return sessions.slice(0, MAX_SESSIONS_PER_PEER)
}

function wasOnceCurrent(
  { sessions }: PeerRecord,
  identity: PublicIdentity
): boolean {
  return sessions.some(
    (session) => session.was_current && isSameIdentity(session, identity)
  )
}

class CryptoService {
  private userId: string | null = null
  private account: Promise<Account> | null = null
  private otherTabs: BroadcastChannel | null = null
  private identityChanged: IdentityChangeListener = () => undefined

  onIdentityChange(listener: IdentityChangeListener): void {
    this.identityChanged = listener
  }

  async initialize(userId: string): Promise<void> {
    if (this.account === null || this.userId !== userId) {
      this.userId = userId
      this.listenToOtherTabs(userId)
      this.account = this.loadAccount(userId)
      this.account.catch(() => {
        if (this.userId === userId) this.account = null
      })
    }
    await this.account
  }

  /**
   * Only the tab that opens a message first notices new keys in it, and it
   * may be a hidden one. The warning has to show wherever the user is
   */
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

  async encrypt(peerId: string, text: string): Promise<OutgoingCiphertext> {
    const account = await this.requireAccount()

    return await this.exclusively(account, peerId, async () => {
      const peer =
        (await getPeer(peerId)) ?? (await this.meetPeer(account, peerId))
      const [session, ...older] = peer.sessions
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
        recipient_identity: session.identity_key,
      }
    })
  }

  /**
   * Opens a received message once and returns the saved copy ever after.
   * The same message can reach every open tab and the history loader at
   * once, but its key only works for the first of them.
   *
   * The server says who a message is from and when it was sent. Keys that
   * never were the peer's current ones came with no warning and are in no
   * safety number, so text sent with them could be anybody's and is marked
   */
  async open(sealed: Message, wire: WireMessage): Promise<Message> {
    const account = await this.requireAccount()
    const peerId = sealed.sender_id

    return await this.exclusively(account, peerId, async () => {
      const known = await getStoredMessage(sealed.id)
      if (known !== null) return known

      const peer = await getPeer(peerId)
      const opened = await this.openWithAnySession(
        account,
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
        from_unknown_keys: !wasOnceCurrent(updated, opened.session),
      }

      await storeReceivedMessage(message, updated, opened.spentOneTimePreKey)
      this.reportIdentityChange(peer, updated)
      return message
    })
  }

  /**
   * The session a peer last used goes first and is the one we answer with.
   * Messages also arrive late or out of order, so one from before the peer
   * was seen with other keys is readable but does not bring its keys back.
   * A later one does, because the server only takes messages from the
   * browser whose keys it is publishing
   */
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
      const late = { ...opened, was_current: wasOnceCurrent(peer, opened) }
      const older = others.filter(({ id }) => id !== current.id)
      return { ...peer, sessions: mostRecent([current, late, ...older]) }
    }
    return {
      ...peer,
      sessions: mostRecent([{ ...opened, was_current: true }, ...others]),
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

  /**
   * Starts over with a peer who no longer publishes the identity a message
   * was encrypted for. Several messages can be refused for one change, and
   * only the first of them starts a session. Older sessions are kept to
   * read what the peer already sent
   */
  async renewSession(peerId: string, refusedIdentity: string): Promise<void> {
    const account = await this.requireAccount()

    await this.exclusively(account, peerId, async () => {
      const previous = await getPeer(peerId)
      if (previous?.sessions[0].identity_key !== refusedIdentity) return

      const renewed = await this.meetPeer(account, peerId, previous.sessions)
      await savePeer(renewed)
      this.reportIdentityChange(previous, renewed)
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

  /**
   * Rotates the signed prekey and refills the one-time prekeys while a tab
   * stays open. A browser whose identity was replaced by a newer sign-in
   * must leave the published keys alone
   */
  async maintainKeys(): Promise<void> {
    const account = await this.requireAccount()

    await this.exclusively(account, 'account', async () => {
      const published = await api.encryption.getPublishedKeys()
      if (published.identity_key === account.identity.x25519_public) {
        await this.publishKeys(account.identity, published)
      }
    })
  }

  private async requireAccount(): Promise<Account> {
    if (this.account === null) throw new Error('Encryption keys are not loaded')
    return await this.account
  }

  /**
   * A ratchet step is a read, a computation and a write. Two of them at once
   * for the same peer, even in two tabs, would use one message key twice
   */
  private async exclusively<T>(
    { userId }: { userId: string },
    resource: string,
    task: () => Promise<T>
  ): Promise<T> {
    return await navigator.locks.request(`chat:${userId}:${resource}`, task)
  }

  private async loadAccount(userId: string): Promise<Account> {
    await openAccount(userId)

    return await this.exclusively({ userId }, 'account', async () => {
      let identity = await getIdentityKey()
      if (identity === null) {
        identity = await generateIdentityKeyPair()
        await saveIdentityKey(identity)
      }
      await this.publishKeys(identity, await api.encryption.getPublishedKeys())
      return { userId, identity }
    })
  }

  private async currentSignedPreKey(
    identity: IdentityKeyPair
  ): Promise<SignedPreKey> {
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
      current.signed_prekey !== upload.signed_prekey
    ) {
      current = await api.encryption.uploadKeys({
        ...upload,
        one_time_prekeys: [],
      })
    }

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

  private async meetPeer(
    { identity }: Account,
    peerId: string,
    olderSessions: PeerSession[] = []
  ): Promise<PeerRecord> {
    const bundle = await api.encryption.getPrekeyBundle(peerId)
    const secret = await initiateX3DH(identity, bundle)
    const ratchet = await initializeRatchetSender(
      secret.shared_key,
      base64ToBytes(bundle.signed_prekey),
      secret.associated_data
    )

    const session: PeerSession = {
      id: secret.ephemeral_public_key,
      identity_key: bundle.identity_key,
      identity_key_ed25519: bundle.identity_key_ed25519,
      ratchet: await serializeRatchetState(ratchet),
      handshake: {
        ...publicIdentityOf(identity),
        ephemeral_key: secret.ephemeral_public_key,
        signed_prekey: bundle.signed_prekey,
        one_time_prekey: bundle.one_time_prekey,
      },
      was_current: true,
    }
    return {
      peer_id: peerId,
      sessions: mostRecent([session, ...olderSessions]),
      identity_seen_at: Date.parse(bundle.issued_at),
    }
  }

  private async openWithAnySession(
    account: Account,
    sessions: PeerSession[],
    wire: WireMessage
  ): Promise<OpenedMessage> {
    const header = JSON.parse(wire.header) as FullMessageHeader

    if (header.x3dh !== undefined) {
      const { ephemeral_key: id } = header.x3dh
      const started = sessions.find((session) => session.id === id)
      const session =
        started ?? (await this.answerHandshake(account, header.x3dh))
      return {
        ...(await this.openWithSession(session, wire, header)),
        spentOneTimePreKey:
          started === undefined ? header.x3dh.one_time_prekey : null,
      }
    }

    let failure = new Error('No session can read this message')
    for (const session of sessions) {
      try {
        return {
          ...(await this.openWithSession(session, wire, header)),
          spentOneTimePreKey: null,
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
    { identity }: Account,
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
      handshake.ephemeral_key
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
      was_current: false,
    }
  }
}

export const cryptoService = new CryptoService()
