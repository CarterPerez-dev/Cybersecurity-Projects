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
} from './double-ratchet'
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

class CryptoService {
  private userId: string | null = null
  private account: Promise<Account> | null = null
  private identityChanged: IdentityChangeListener = () => undefined

  onIdentityChange(listener: IdentityChangeListener): void {
    this.identityChanged = listener
  }

  async initialize(userId: string): Promise<void> {
    if (this.account === null || this.userId !== userId) {
      this.userId = userId
      this.account = this.loadAccount(userId)
      this.account.catch(() => {
        if (this.userId === userId) this.account = null
      })
    }
    await this.account
  }

  async close(): Promise<void> {
    this.userId = null
    this.account = null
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
        recipient_identity: session.identity_key,
      }
    })
  }

  /**
   * Opens a received message once and returns the saved copy ever after.
   * The same message can reach every open tab and the history loader at
   * once, but its key only works for the first of them
   */
  async open(sealed: Message, wire: WireMessage): Promise<Message> {
    const account = await this.requireAccount()
    const peerId = sealed.sender_id

    return await this.exclusively(account, peerId, async () => {
      const known = await getStoredMessage(sealed.id)
      if (known !== null) return known

      const sessions = (await getPeer(peerId))?.sessions ?? []
      const opened = await this.openWithAnySession(account, sessions, wire)
      const message = { ...sealed, content: opened.text }
      const updated = this.withOpenedSession(sessions, opened.session)

      await storeReceivedMessage(
        message,
        { peer_id: peerId, sessions: updated },
        opened.spentOneTimePreKey
      )
      this.reportIdentityChange(peerId, sessions, updated)
      return message
    })
  }

  /**
   * The session a peer last used goes first and is the one we answer with.
   * A late message from an identity they have since replaced is readable,
   * but must not make us answer that old identity
   */
  private withOpenedSession(
    sessions: PeerSession[],
    opened: PeerSession
  ): PeerSession[] {
    const isKnown = sessions.some(({ id }) => id === opened.id)
    if (isKnown && opened.identity_key !== sessions[0].identity_key) {
      return sessions.map((session) =>
        session.id === opened.id ? opened : session
      )
    }
    return [opened, ...sessions.filter(({ id }) => id !== opened.id)].slice(
      0,
      MAX_SESSIONS_PER_PEER
    )
  }

  private reportIdentityChange(
    peerId: string,
    before: PeerSession[],
    after: PeerSession[]
  ): void {
    if (before.length > 0 && before[0].identity_key !== after[0].identity_key) {
      this.identityChanged(peerId)
    }
  }

  /**
   * Starts over with a peer whose published identity is no longer the one
   * we have. Older sessions are kept to read what they already sent
   */
  async renewSession(peerId: string): Promise<void> {
    const account = await this.requireAccount()

    await this.exclusively(account, peerId, async () => {
      const previous = (await getPeer(peerId))?.sessions ?? []
      const renewed = await this.meetPeer(account, peerId, previous)
      await savePeer(renewed)
      this.reportIdentityChange(peerId, previous, renewed.sessions)
    })
  }

  async getSafetyNumber(peerId: string): Promise<string | null> {
    const { userId, identity } = await this.requireAccount()
    const peer = await getPeer(peerId)
    if (peer === null) return null

    return await computeSafetyNumber(
      { userId, identityKey: identity.x25519_public },
      { userId: peerId, identityKey: peer.sessions[0].identity_key }
    )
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
      await this.publishKeys(identity, await this.currentSignedPreKey(identity))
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
    signedPreKey: SignedPreKey
  ): Promise<void> {
    const upload = {
      identity_key: identity.x25519_public,
      identity_key_ed25519: identity.ed25519_public,
      signed_prekey: signedPreKey.public_key,
      signed_prekey_signature: signedPreKey.signature,
    }

    let published = await api.encryption.getPublishedKeys()
    if (
      published.identity_key !== upload.identity_key ||
      published.signed_prekey !== upload.signed_prekey
    ) {
      published = await api.encryption.uploadKeys({
        ...upload,
        one_time_prekeys: [],
      })
    }

    if (published.one_time_prekeys_left < MIN_ONE_TIME_PREKEY_COUNT) {
      const fresh = await generateOneTimePreKeys(
        DEFAULT_ONE_TIME_PREKEY_COUNT - published.one_time_prekeys_left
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
      ratchet: await serializeRatchetState(ratchet),
      handshake: {
        identity_key: identity.x25519_public,
        ephemeral_key: secret.ephemeral_public_key,
        signed_prekey: bundle.signed_prekey,
        one_time_prekey: bundle.one_time_prekey,
      },
    }
    return {
      peer_id: peerId,
      sessions: [session, ...olderSessions].slice(0, MAX_SESSIONS_PER_PEER),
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

    for (const session of sessions) {
      const opened = await this.openWithSession(session, wire, header).catch(
        () => null
      )
      if (opened !== null) return { ...opened, spentOneTimePreKey: null }
    }
    throw new Error('No session can read this message')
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
      handshake.identity_key,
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
      ratchet: await serializeRatchetState(ratchet),
      handshake: null,
    }
  }
}

export const cryptoService = new CryptoService()
