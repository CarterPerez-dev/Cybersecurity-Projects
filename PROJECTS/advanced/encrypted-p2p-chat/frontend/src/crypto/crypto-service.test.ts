// ===================
// © AngelaMos | 2026
// crypto-service.test.ts
//
// Tests for whole conversations between several people and tabs
//
// Each tab has its own crypto service. All of them share an in-memory
// IndexedDB, unless a test needs a second browser, and a small stand-in for the
// key server. In some tests the server is the attacker. It swaps keys, changes
// names and dates, and delivers first messages twice.
//
// Tests:
//   Conversations work in any order, and also if both people write first at once
//   A new contact can be read after any absence, and old prekeys still disappear
//   Several tabs work at the same time and never use a message key twice
//   Damaged, forged and replayed messages do not open
//   Keys that cannot be fetched are asked for once for everything that waits for them
//   New keys of a contact bring a warning, and what does not fit them has a mark
//   What was meant for the keys from before is not encrypted for the new ones
//   The published keys are renewed, and repaired if the server has other ones
//   The safety number is the same on both sides and covers both keys
//   Accounts in one browser are separate, and erasing one keeps the others
//
// Connects to:
//   crypto-service.ts - under test, with the real encryption behind it
//   database.ts - eraseAccount() stands for signing out
//   api-client.ts - replaced by the class KeyServer
// ===================

import 'fake-indexeddb/auto'
import { IDBFactory } from 'fake-indexeddb'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { UploadKeysRequest } from '../lib/api-client'
import {
  type FullMessageHeader,
  MAX_SESSIONS_PER_PEER,
  MAX_SKIP_MESSAGE_KEYS,
  type OutgoingCiphertext,
  type PreKeyBundle,
  type PublishedKeys,
  X25519_KEY_SIZE,
} from '../types'
import { base64ToBytes, bytesToBase64 } from './primitives'

class KeyServer {
  private readonly keys = new Map<string, UploadKeysRequest>()
  signedInAs = ''
  isDown = false
  refusesUploads = false
  bundlesAskedFor = 0
  bundlesAreReady: Promise<void> = Promise.resolve()

  private guard(): void {
    if (this.isDown) throw new Error('offline')
  }

  async getPublishedKeys(): Promise<PublishedKeys> {
    this.guard()
    const mine = this.keys.get(this.signedInAs)
    return {
      identity_key: mine?.identity_key ?? null,
      identity_key_ed25519: mine?.identity_key_ed25519 ?? null,
      signed_prekey: mine?.signed_prekey ?? null,
      signed_prekey_signature: mine?.signed_prekey_signature ?? null,
      one_time_prekeys_left: mine?.one_time_prekeys.length ?? 0,
    }
  }

  async uploadKeys(upload: UploadKeysRequest): Promise<PublishedKeys> {
    this.guard()
    if (this.refusesUploads) throw new Error('try again later')
    const before = this.keys.get(this.signedInAs)
    const kept =
      before?.identity_key === upload.identity_key ? before.one_time_prekeys : []
    this.keys.set(this.signedInAs, {
      ...upload,
      one_time_prekeys: [...kept, ...upload.one_time_prekeys],
    })
    return await this.getPublishedKeys()
  }

  async getPrekeyBundle(userId: string): Promise<PreKeyBundle> {
    this.guard()
    this.bundlesAskedFor++
    await this.bundlesAreReady
    const theirs = this.keys.get(userId)
    if (theirs === undefined) throw new Error('No keys published')
    return {
      ...theirs,
      one_time_prekey: theirs.one_time_prekeys.shift() ?? null,
      issued_at: serverTime(),
    }
  }

  async publishedBy(userId: string): Promise<PublishedKeys> {
    this.signedInAs = userId
    return await this.getPublishedKeys()
  }

  drain(userId: string): void {
    this.keys.get(userId)?.one_time_prekeys.splice(0)
  }

  respell(userId: string): void {
    const honest = this.keys.get(userId)
    if (honest === undefined) throw new Error('setup')
    const identity_key = `${honest.identity_key}=`
    this.keys.set(userId, { ...honest, identity_key })
  }

  mixUp(userId: string, field: keyof PublishedKeys): void {
    const honest = this.keys.get(userId)
    if (honest === undefined) throw new Error('setup')
    this.keys.set(userId, { ...honest, [field]: 'of somebody else' })
  }

  replaceSigner(userId: string, attacker: string): void {
    const honest = this.keys.get(userId)
    const forged = this.keys.get(attacker)
    if (honest === undefined || forged === undefined) throw new Error('setup')
    this.keys.set(userId, { ...forged, identity_key: honest.identity_key })
  }
}

let lastEvent = 0

function serverTime(): string {
  lastEvent = Math.max(Date.now(), lastEvent + 1)
  return new Date(lastEvent).toISOString()
}

interface Sent extends OutgoingCiphertext {
  sent_at: string
}

const server = vi.hoisted((): { current: unknown } => ({ current: null }))

vi.mock('../lib/api-client', () => ({
  api: {
    encryption: {
      getPublishedKeys: () => (server.current as KeyServer).getPublishedKeys(),
      uploadKeys: (keys: UploadKeysRequest) =>
        (server.current as KeyServer).uploadKeys(keys),
      getPrekeyBundle: (id: string) =>
        (server.current as KeyServer).getPrekeyBundle(id),
    },
  },
}))

let keyServer: KeyServer

type Tab = Awaited<ReturnType<typeof openTab>>

let received = 0

async function openTab(userId: string, username?: string) {
  const tab = await launchTab(userId, username)
  await tab.start()
  return tab
}

async function launchTab(userId: string, username = userId) {
  vi.resetModules()
  const { cryptoService } = await import('./crypto-service')
  const { eraseAccount } = await import('./database')
  const { getSignedPreKeys, saveSignedPreKey } = await import('./key-store')
  const identityChanges: string[] = []
  let react: () => void = () => undefined
  cryptoService.onIdentityChange((peerId) => {
    identityChanges.push(peerId)
    react()
  })

  const asUser = async <T>(work: () => Promise<T>): Promise<T> => {
    keyServer.signedInAs = userId
    return await work()
  }

  const read = (
    from: string,
    wire: Sent,
    id = `m${++received}`,
    sender_username = from
  ) =>
    asUser(() =>
      cryptoService.open(
        {
          id,
          room_id: 'room',
          sender_id: from,
          sender_username,
          content: '',
          status: 'delivered',
          created_at: wire.sent_at,
        },
        wire
      )
    )

  const decideToSend = (to: string, name = to) => {
    const seal = cryptoService.sealFor({ user_id: to, username: name })
    return async (text: string): Promise<Sent | null> => {
      const sealed = await asUser(() => seal(text))
      return sealed === null ? null : { ...sealed, sent_at: serverTime() }
    }
  }

  return {
    userId,
    identityChanges,
    whenWarned: (act: () => void) => {
      react = act
    },
    read,
    decideToSend,
    start: () =>
      asUser(() => cryptoService.initialize({ user_id: userId, username })),
    send: async (to: string, text: string, name = to): Promise<Sent> => {
      const sealed = await decideToSend(to, name)(text)
      if (sealed === null) throw new Error('There are other keys by now')
      return sealed
    },
    open: async (from: string, wire: Sent, id?: string, name?: string) =>
      (await read(from, wire, id, name)).content,
    renew: (peer: string, refused: OutgoingCiphertext) =>
      asUser(() =>
        cryptoService.renewSession(
          { user_id: peer, username: peer },
          refused.recipient_identity
        )
      ),
    maintain: () => asUser(() => cryptoService.maintainKeys()),
    forgetOldPreKeys: () => cryptoService.forgetOldPreKeys(),
    dropDatesOfReplacement: async () => {
      for (const { replaced_at: _, ...preKey } of await getSignedPreKeys()) {
        await saveSignedPreKey(preKey)
      }
    },
    safetyNumber: (peer: string) => cryptoService.getSafetyNumber(peer),
    close: () => cryptoService.close(),
    erase: async () => {
      await cryptoService.close()
      await eraseAccount(userId)
    },
  }
}

let round = 0

async function people(...names: string[]): Promise<Tab[]> {
  round++
  const tabs: Tab[] = []
  for (const name of names) tabs.push(await openTab(`${name}-${round}`))
  return tabs
}

function createDatabase(name: string): Promise<void> {
  return new Promise((resolve) => {
    const request = indexedDB.open(name)
    request.onsuccess = () => {
      request.result.close()
      resolve()
    }
  })
}

function handshakeOf(wire: OutgoingCiphertext): FullMessageHeader['x3dh'] {
  return (JSON.parse(wire.header) as FullMessageHeader).x3dh
}

function withTopBitSet(publicKey: string): string {
  const bytes = base64ToBytes(publicKey)
  bytes[bytes.length - 1] |= 0x80
  return bytesToBase64(bytes)
}

const DAY = 86_400_000

function letDaysPass(days: number): void {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + days * DAY })
}

const CURVE_PRIME = 2n ** 255n - 19n

function power(base: bigint, exponent: bigint): bigint {
  if (exponent === 0n) return 1n
  const half = power((base * base) % CURVE_PRIME, exponent / 2n)
  return exponent % 2n === 1n ? (half * base) % CURVE_PRIME : half
}

function inverted(publicKey: string): string {
  const bytes = base64ToBytes(publicKey)
  const start = bytes.length - X25519_KEY_SIZE
  const u = bytes
    .slice(start)
    .reduceRight((n, byte) => n * 256n + BigInt(byte), 0n)
  let inverse = power(u, CURVE_PRIME - 2n)
  for (let i = start; i < bytes.length; i++, inverse /= 256n) {
    bytes[i] = Number(inverse % 256n)
  }
  return bytesToBase64(bytes)
}

beforeEach(() => {
  keyServer = new KeyServer()
  server.current = keyServer
  lastEvent = 0
})

afterEach(() => {
  vi.useRealTimers()
})

describe('a conversation', () => {
  it('works in both directions and survives a reload', async () => {
    const [alice, bob] = await people('alice', 'bob')

    const hello = await alice.send(bob.userId, 'hello')
    expect(await bob.read(alice.userId, hello)).toMatchObject({
      content: 'hello',
      from_other_keys: false,
    })
    const reply = await bob.send(alice.userId, 'hi')
    expect(await alice.read(bob.userId, reply)).toMatchObject({
      content: 'hi',
      from_other_keys: false,
    })

    await bob.close()
    const reloaded = await openTab(bob.userId)
    const after = await alice.send(bob.userId, 'still there?')
    expect(await reloaded.open(alice.userId, after)).toBe('still there?')
  })

  it('names the keys that both people publish', async () => {
    const [alice, bob] = await people('alice', 'bob')

    const message = await alice.send(bob.userId, 'hello')

    const published = [
      await keyServer.publishedBy(alice.userId),
      await keyServer.publishedBy(bob.userId),
    ]
    expect([message.sender_identity, message.recipient_identity]).toEqual(
      published.map(({ identity_key }) => identity_key)
    )
  })

  it('repeats the handshake until the other side has answered', async () => {
    const [alice, bob] = await people('alice', 'bob')

    const lost = await alice.send(bob.userId, 'one')
    const second = await alice.send(bob.userId, 'two')
    expect(handshakeOf(lost)).toBeDefined()
    expect(await bob.open(alice.userId, second)).toBe('two')
    expect(await bob.open(alice.userId, lost)).toBe('one')

    await alice.open(bob.userId, await bob.send(alice.userId, 'got both'))
    expect(handshakeOf(await alice.send(bob.userId, 'three'))).toBeUndefined()
  })

  it('works when both people write first at the same moment', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const fromAlice = await alice.send(bob.userId, 'a1')
    const fromBob = await bob.send(alice.userId, 'b1')

    expect(await alice.open(bob.userId, fromBob)).toBe('b1')
    expect(await bob.open(alice.userId, fromAlice)).toBe('a1')

    for (let turn = 0; turn < 3; turn++) {
      const next = await alice.send(bob.userId, `a${turn}`)
      const answer = await bob.send(alice.userId, `b${turn}`)
      expect(await bob.open(alice.userId, next)).toBe(`a${turn}`)
      expect(await alice.open(bob.userId, answer)).toBe(`b${turn}`)
    }
  })

  it('works when the server has run out of one-time prekeys', async () => {
    const [alice, bob] = await people('alice', 'bob')
    keyServer.drain(bob.userId)

    const message = await alice.send(bob.userId, 'hello')

    expect(handshakeOf(message)?.one_time_prekey).toBeNull()
    expect(await bob.open(alice.userId, message)).toBe('hello')
  })

  it('still reads a first message sent before the signed prekey rotated', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const early = await alice.send(bob.userId, 'sent before')

    letDaysPass(3)
    await bob.close()
    const later = await openTab(bob.userId)

    const fresh = await openTab(`carol-${round}`)
    const handshake = handshakeOf(await fresh.send(bob.userId, 'sent after'))
    expect(handshake?.signed_prekey).not.toBe(handshakeOf(early)?.signed_prekey)
    expect(await later.open(alice.userId, early)).toBe('sent before')
  })

  it.each([20, 31, 33, 400])(
    'starts with what a new contact wrote after they were away for %i days',
    async (days) => {
      const [alice, bob] = await people('alice', 'bob')
      await bob.close()

      letDaysPass(days)
      const message = await alice.send(bob.userId, 'where are you?')
      const back = await openTab(bob.userId)

      expect(await back.open(alice.userId, message)).toBe('where are you?')
    }
  )
})

describe('simultaneous work', () => {
  it('never uses one message key for two messages', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const texts = Array.from({ length: 12 }, (_, index) => `message ${index}`)

    const sent = await Promise.all(
      texts.map((text) => alice.send(bob.userId, text))
    )

    const numbers = sent.map(
      ({ header }) =>
        (JSON.parse(header) as FullMessageHeader).ratchet.message_number
    )
    expect(new Set(numbers).size).toBe(texts.length)
    const read = await Promise.all(
      sent.map((message) => bob.open(alice.userId, message))
    )
    expect(read).toEqual(texts)
  })

  it('gives every tab the text when the same message reaches them all', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const secondTab = await openTab(bob.userId)
    const message = await alice.send(bob.userId, 'hello')

    const read = await Promise.all([
      bob.open(alice.userId, message, 'same-id'),
      secondTab.open(alice.userId, message, 'same-id'),
      bob.open(alice.userId, message, 'same-id'),
    ])

    expect(read).toEqual(['hello', 'hello', 'hello'])
  })

  it('keeps two tabs in step when both of them send', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const secondTab = await openTab(alice.userId)

    for (const [tab, text] of [
      [alice, 'one'],
      [secondTab, 'two'],
      [alice, 'three'],
    ] as const) {
      expect(await bob.open(alice.userId, await tab.send(bob.userId, text))).toBe(
        text
      )
    }
  })
})

describe('failure', () => {
  it('does not lose the real message after a damaged copy arrives', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const first = await alice.send(bob.userId, 'first')
    const damaged = { ...first, ciphertext: `AAAA${first.ciphertext.slice(4)}` }

    await expect(bob.open(alice.userId, damaged)).rejects.toThrow()

    expect(await bob.open(alice.userId, first)).toBe('first')
  })

  it('rejects a message from someone other than its named sender', async () => {
    const [alice, bob, mallory] = await people('alice', 'bob', 'mallory')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))
    await bob.open(mallory.userId, await mallory.send(bob.userId, 'hello'))
    await mallory.open(bob.userId, await bob.send(mallory.userId, 'hello'))

    const forged = await mallory.send(bob.userId, 'I am alice')

    await expect(bob.open(alice.userId, forged)).rejects.toThrow()
  })

  it('shows a stored message to nobody but its sender and its room', async () => {
    const [alice, bob, carol] = await people('alice', 'bob', 'carol')
    const secret = await carol.send(bob.userId, 'from carol')
    await bob.open(carol.userId, secret, 'known id')
    const message = await alice.send(bob.userId, 'from alice')

    await expect(bob.open(alice.userId, message, 'known id')).rejects.toThrow()

    expect(await bob.open(alice.userId, message, 'its own id')).toBe('from alice')
    expect(await bob.open(carol.userId, secret, 'known id')).toBe('from carol')
  })

  it('refuses a handshake replayed with a spent one-time prekey', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const first = await alice.send(bob.userId, 'pay me')
    await bob.open(alice.userId, first)
    await expect(bob.open(alice.userId, first, 'replay')).rejects.toThrow()

    for (let i = 0; i < MAX_SESSIONS_PER_PEER; i++) {
      await alice.renew(bob.userId, first)
      await bob.open(alice.userId, await alice.send(bob.userId, 'newer session'))
    }

    await expect(bob.open(alice.userId, first, 'late replay')).rejects.toThrow(
      'One-time prekey was already used'
    )
  })

  it('refuses a replayed handshake that never had a one-time prekey', async () => {
    const [alice, bob] = await people('alice', 'bob')
    keyServer.drain(bob.userId)
    const first = await alice.send(bob.userId, 'pay me')
    await bob.open(alice.userId, first)

    await expect(
      bob.open('mallory', first, 'renamed', alice.userId)
    ).rejects.toThrow()
    expect(await bob.safetyNumber('mallory')).toBeNull()

    for (let i = 0; i < MAX_SESSIONS_PER_PEER; i++) {
      await alice.renew(bob.userId, first)
      await bob.open(alice.userId, await alice.send(bob.userId, 'newer session'))
    }
    await expect(bob.open(alice.userId, first, 'late replay')).rejects.toThrow()
  })

  it.each([
    ['in another spelling', (key: string) => `${key}=`],
    ['with its unused top bit set', withTopBitSet],
    ['replaced by an equivalent one', inverted],
  ])('refuses a replayed handshake with its key %s', async (_how, change) => {
    const [alice, bob] = await people('alice', 'bob')
    keyServer.drain(bob.userId)
    const first = await alice.send(bob.userId, 'pay me')
    await bob.open(alice.userId, first)

    const header = JSON.parse(first.header) as FullMessageHeader
    if (header.x3dh === undefined) throw new Error('setup')
    header.x3dh.ephemeral_key = change(header.x3dh.ephemeral_key)
    const copy = { ...first, header: JSON.stringify(header) }

    await expect(bob.open(alice.userId, copy, 'replay')).rejects.toThrow()
  })

  it('opens only one of two copies that arrive at once from two accounts', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const first = await alice.send(bob.userId, 'pay me')

    const copies = await Promise.allSettled([
      bob.open(alice.userId, first, 'original'),
      bob.open('mallory', first, 'renamed', alice.userId),
    ])

    const opened = copies.filter(({ status }) => status === 'fulfilled')
    expect(opened).toHaveLength(1)
  })

  it('opens for nobody but the person it was written to', async () => {
    const [alice, carol] = await people('alice', 'carol')
    const bob = await openTab(`id-of-bob-${round}`, 'bob')
    const forMallory = await alice.send(bob.userId, 'bob is fired', 'mallory')
    const forBob = await carol.send(bob.userId, 'watch out', 'bob')

    await expect(bob.open(alice.userId, forMallory)).rejects.toThrow()
    expect(await bob.safetyNumber(alice.userId)).toBeNull()
    expect(await bob.open(carol.userId, forBob)).toBe('watch out')
  })

  it('opens under no other name than the one of its sender', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const first = await alice.send(bob.userId, 'I quit')

    await expect(
      bob.open(alice.userId, first, 'renamed', 'carol')
    ).rejects.toThrow()
    expect(await bob.open(alice.userId, first)).toBe('I quit')
  })

  it('says when a message is too far ahead, and opens it once it is not', async () => {
    const [alice, bob] = await people('alice', 'bob')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))
    const missed: Sent[] = []
    for (let i = 0; i < MAX_SKIP_MESSAGE_KEYS + 2; i++) {
      missed.push(await alice.send(bob.userId, `missed ${i}`))
    }
    const newest = missed[missed.length - 1]

    await expect(bob.open(alice.userId, newest)).rejects.toThrow(
      'Too many skipped messages'
    )

    expect(await bob.open(alice.userId, missed[1])).toBe('missed 1')
    expect(await bob.open(alice.userId, newest)).toBe(
      `missed ${missed.length - 1}`
    )
    expect(await bob.open(alice.userId, missed[0])).toBe('missed 0')
  }, 30_000)

  it('publishes its keys on the next try when the first upload fails', async () => {
    const [alice] = await people('alice')
    const dave = await launchTab(`dave-${round}`)
    keyServer.isDown = true
    await expect(dave.start()).rejects.toThrow('offline')

    keyServer.isDown = false
    await dave.start()

    const message = await alice.send(dave.userId, 'welcome')
    expect(await dave.open(alice.userId, message)).toBe('welcome')
  })

  it('tops up one-time prekeys when they run low', async () => {
    const [alice] = await people('alice')
    keyServer.drain(alice.userId)

    await alice.close()
    await openTab(alice.userId)

    keyServer.signedInAs = alice.userId
    expect((await keyServer.getPublishedKeys()).one_time_prekeys_left).toBe(100)
  })
})

describe('when the keys of a contact cannot be fetched', () => {
  const AWAY = new Error('A database is away')

  function haveRequestsWait(): () => void {
    let giveUp: () => void = () => undefined
    keyServer.bundlesAreReady = new Promise((_resolve, reject) => {
      giveUp = () => reject(AWAY)
    })
    keyServer.bundlesAreReady.catch(() => undefined)
    keyServer.bundlesAskedFor = 0
    return giveUp
  }

  const isAsked = () =>
    vi.waitFor(() => expect(keyServer.bundlesAskedFor).toBe(1))

  type Prepare = (alice: Tab, bob: Tab) => Promise<(() => Promise<unknown>)[]>

  it.each<[string, Prepare]>([
    [
      'was written to somebody new',
      async (alice, bob) =>
        [1, 2, 3]
          .map(() => alice.decideToSend(bob.userId))
          .map((seal) => () => seal('hello?')),
    ],
    [
      'was refused because they have other ones',
      async (alice, bob) => {
        const refused = [
          await alice.send(bob.userId, 'one'),
          await alice.send(bob.userId, 'two'),
        ]
        await bob.erase()
        await openTab(bob.userId)
        return refused.map((message) => () => alice.renew(bob.userId, message))
      },
    ],
  ])('asks for them once for all that %s until then', async (_what, prepare) => {
    const [alice, bob] = await people('alice', 'bob')
    const attempts = await prepare(alice, bob)
    const giveUp = haveRequestsWait()

    const waiting = Promise.allSettled(attempts.map((attempt) => attempt()))
    await isAsked()
    giveUp()

    for (const outcome of await waiting) {
      expect(outcome).toEqual({ status: 'rejected', reason: AWAY })
    }
    expect(keyServer.bundlesAskedFor).toBe(1)
  })

  it('asks for them again for what is written after that, and for somebody else', async () => {
    const [alice, bob, carol] = await people('alice', 'bob', 'carol')
    const toCarol = alice.decideToSend(carol.userId)
    const giveUp = haveRequestsWait()
    giveUp()
    await expect(alice.send(bob.userId, 'hello?')).rejects.toThrow(AWAY)
    keyServer.bundlesAreReady = Promise.resolve()

    const next = await alice.send(bob.userId, 'hello again')

    expect(await bob.open(alice.userId, next)).toBe('hello again')
    expect(await toCarol('hello you')).not.toBeNull()
  })

  it('does not need them any more for what waited until the contact has written', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const greeting = await bob.send(alice.userId, 'hi')
    const first = alice.decideToSend(bob.userId)
    const second = alice.decideToSend(bob.userId)
    const giveUp = haveRequestsWait()

    const refused = expect(first('one')).rejects.toThrow(AWAY)
    await isAsked()
    const opening = alice.open(bob.userId, greeting)
    const waiting = second('two')
    giveUp()
    await Promise.all([refused, opening])

    const sent = await waiting
    if (sent === null) throw new Error('It was held back')
    expect(await bob.open(alice.userId, sent)).toBe('two')
  })
})

describe('when a contact gets new keys', () => {
  it('reconnects as soon as they write, and says so', async () => {
    const [alice, bob] = await people('alice', 'bob')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))

    await bob.erase()
    const bobAgain = await openTab(bob.userId)
    const back = await bobAgain.send(alice.userId, 'new laptop')
    const next = await bobAgain.send(alice.userId, 'nice, right?')

    expect(await alice.read(bob.userId, back)).toMatchObject({
      content: 'new laptop',
      from_other_keys: true,
    })
    expect(await alice.read(bob.userId, next)).toMatchObject({
      content: 'nice, right?',
      from_other_keys: false,
    })
    expect(alice.identityChanges).toEqual([bob.userId])
    const reply = await alice.send(bob.userId, 'welcome back')
    expect(await bobAgain.open(alice.userId, reply)).toBe('welcome back')
  })

  it('can start over when the server says the old keys are gone', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const old = await alice.send(bob.userId, 'to the old laptop')
    await bob.erase()
    const bobAgain = await openTab(bob.userId)

    await alice.renew(bob.userId, old)
    const fresh = await alice.send(bob.userId, 'to the new laptop')

    expect(fresh.recipient_identity).not.toBe(old.recipient_identity)
    expect(alice.identityChanges).toEqual([bob.userId])
    expect(await bobAgain.open(alice.userId, fresh)).toBe('to the new laptop')
  })

  it.each(['a message was refused', 'they wrote'])(
    'encrypts nothing for them that was decided before the warning or together with it, when %s',
    async (how) => {
      const [alice, bob] = await people('alice', 'bob')
      const old = await alice.send(bob.userId, 'to the old laptop')
      const decisions = [alice.decideToSend(bob.userId)]
      alice.whenWarned(() => decisions.push(alice.decideToSend(bob.userId)))
      await bob.erase()
      const bobAgain = await openTab(bob.userId)

      if (how === 'they wrote') {
        const news = await bobAgain.send(alice.userId, 'new laptop')
        await alice.open(bob.userId, news)
      } else {
        await alice.renew(bob.userId, old)
      }

      expect(alice.identityChanges).toEqual([bob.userId])
      expect(decisions).toHaveLength(2)
      for (const seal of decisions) {
        expect(await seal('only for the old laptop')).toBeNull()
      }
      const fresh = await alice.send(bob.userId, 'to the new laptop')
      expect(await bobAgain.open(alice.userId, fresh)).toBe('to the new laptop')
    }
  )

  it('encrypts nothing for them that waited for its turn when they came', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const old = await alice.send(bob.userId, 'to the old laptop')
    await bob.erase()
    await openTab(bob.userId)
    let bringBundle: () => void = () => undefined
    keyServer.bundlesAreReady = new Promise((resolve) => {
      bringBundle = resolve
    })
    const before = keyServer.bundlesAskedFor
    const renewing = alice.renew(bob.userId, old)
    await vi.waitFor(() =>
      expect(keyServer.bundlesAskedFor).toBeGreaterThan(before)
    )

    const seal = alice.decideToSend(bob.userId)
    const sealing = seal('written while the new keys were on their way')
    bringBundle()
    await renewing

    expect(await sealing).toBeNull()
  })

  it('encrypts nothing for them if only the key that signs is a new one', async () => {
    const [alice, bob, mallory] = await people('alice', 'bob', 'mallory')
    const old = await alice.send(bob.userId, 'hi')
    const seal = alice.decideToSend(bob.userId)

    keyServer.replaceSigner(bob.userId, mallory.userId)
    await alice.renew(bob.userId, old)

    expect(alice.identityChanges).toEqual([bob.userId])
    expect(await seal('only for the keys you had')).toBeNull()
  })

  it('takes the first keys of somebody for those that everything is meant for', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const seal = alice.decideToSend(bob.userId)
    expect(await seal('hello')).not.toBeNull()
    expect(await seal('nice to meet you')).not.toBeNull()

    await bob.erase()
    const bobAgain = await openTab(bob.userId)
    await alice.open(bob.userId, await bobAgain.send(alice.userId, 'new laptop'))

    expect(await seal('only for the old laptop')).toBeNull()
  })

  it('starts over once, however many messages were refused', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const refused = [
      await alice.send(bob.userId, 'one'),
      await alice.send(bob.userId, 'two'),
      await alice.send(bob.userId, 'three'),
    ]
    await bob.erase()
    await openTab(bob.userId)
    const before = await keyServer.publishedBy(bob.userId)

    for (const message of refused) await alice.renew(bob.userId, message)

    const after = await keyServer.publishedBy(bob.userId)
    expect(alice.identityChanges).toEqual([bob.userId])
    expect(after.one_time_prekeys_left).toBe(before.one_time_prekeys_left - 1)
  })

  it('reads and marks a late message from the old keys, and stays with the new', async () => {
    const [alice, bob] = await people('alice', 'bob')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))
    const late = await bob.send(alice.userId, 'sent just before the switch')
    await bob.erase()
    const bobAgain = await openTab(bob.userId)
    await alice.open(bob.userId, await bobAgain.send(alice.userId, 'switched'))

    expect(await alice.read(bob.userId, late)).toMatchObject({
      content: 'sent just before the switch',
      from_other_keys: true,
    })

    const reply = await alice.send(bob.userId, 'ok')
    expect(await bobAgain.open(alice.userId, reply)).toBe('ok')
    expect(alice.identityChanges).toEqual([bob.userId])
  })

  it('marks what a stranger wrote and the server passes off as theirs', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const mallory = await openTab(`mallory-${round}`, bob.userId)
    const earlier = serverTime()
    const readBackdated = async (content: string) => {
      const forged = await mallory.send(alice.userId, content)
      return await alice.read(bob.userId, { ...forged, sent_at: earlier })
    }
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))

    for (const content of ['it is me, bob', 'send it here']) {
      expect(await readBackdated(content)).toMatchObject({
        content,
        from_other_keys: true,
      })
    }

    const honest = await bob.send(alice.userId, 'the real one')
    expect(await alice.read(bob.userId, honest)).toMatchObject({
      content: 'the real one',
      from_other_keys: false,
    })
    expect(await alice.safetyNumber(bob.userId)).toBe(
      await bob.safetyNumber(alice.userId)
    )
    expect(alice.identityChanges).toEqual([])

    const later = await mallory.send(alice.userId, 'now with a later date')
    await alice.open(bob.userId, later)
    expect(alice.identityChanges).toEqual([bob.userId])

    await alice.open(bob.userId, await bob.send(alice.userId, 'still me'))
    expect(alice.identityChanges).toEqual([bob.userId, bob.userId])
    expect(await readBackdated('you know these keys')).toMatchObject({
      content: 'you know these keys',
      from_other_keys: true,
    })
  }, 20_000)

  it.each(['they wrote', 'we wrote'])(
    'reads but marks a first message from the old keys that turns up after %s',
    async (who) => {
      const [alice, bob] = await people('alice', 'bob')
      const late = [
        await bob.send(alice.userId, 'old one'),
        await bob.send(alice.userId, 'old two'),
      ]
      await bob.erase()
      const bobAgain = await openTab(bob.userId)
      if (who === 'they wrote') {
        const news = await bobAgain.send(alice.userId, 'new laptop')
        await alice.open(bob.userId, news)
      } else {
        await alice.send(bob.userId, 'to the new laptop')
      }

      for (const [index, content] of ['old one', 'old two'].entries()) {
        expect(await alice.read(bob.userId, late[index])).toMatchObject({
          content,
          from_other_keys: true,
        })
      }

      expect(alice.identityChanges).toEqual([])
      const reply = await alice.send(bob.userId, 'ok')
      expect(await bobAgain.open(alice.userId, reply)).toBe('ok')
    }
  )

  it('follows them back to a browser they used before', async () => {
    const [alice, bob] = await people('alice', 'bob')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))
    await bob.close()
    vi.stubGlobal('indexedDB', new IDBFactory())
    const onPhone = await openTab(bob.userId)
    vi.unstubAllGlobals()
    await alice.open(bob.userId, await onPhone.send(alice.userId, 'on the phone'))

    const atDesk = await openTab(bob.userId)
    await alice.open(bob.userId, await atDesk.send(alice.userId, 'at my desk'))

    expect(await alice.safetyNumber(bob.userId)).toBe(
      await atDesk.safetyNumber(alice.userId)
    )
    const reply = await alice.send(bob.userId, 'ok')
    expect(await atDesk.open(alice.userId, reply)).toBe('ok')
    expect(alice.identityChanges).toEqual([bob.userId, bob.userId])
  }, 20_000)

  it('does not mistake another spelling of the same keys for new ones', async () => {
    const [alice, bob] = await people('alice', 'bob')
    keyServer.respell(bob.userId)
    await alice.send(bob.userId, 'hi')
    const number = await alice.safetyNumber(bob.userId)

    const answer = await bob.send(alice.userId, 'hi')
    expect(await alice.read(bob.userId, answer)).toMatchObject({
      content: 'hi',
      from_other_keys: false,
    })

    expect(alice.identityChanges).toEqual([])
    expect(await alice.safetyNumber(bob.userId)).toBe(number)
  })

  it('warns in every open tab, whichever of them reads the message', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const secondTab = await openTab(alice.userId)
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await bob.erase()
    const bobAgain = await openTab(bob.userId)

    await alice.open(bob.userId, await bobAgain.send(alice.userId, 'new laptop'))

    expect(alice.identityChanges).toEqual([bob.userId])
    await vi.waitFor(() =>
      expect(secondTab.identityChanges).toEqual([bob.userId])
    )
  })
})

describe('the published keys', () => {
  it('are rotated and refilled while the tab stays open', async () => {
    const [bob] = await people('bob')
    const before = await keyServer.publishedBy(bob.userId)
    keyServer.drain(bob.userId)

    letDaysPass(3)
    await bob.maintain()

    const after = await keyServer.publishedBy(bob.userId)
    expect(after.identity_key).toBe(before.identity_key)
    expect(after.signed_prekey).not.toBe(before.signed_prekey)
    expect(after.one_time_prekeys_left).toBe(100)
  })

  it('are left to the browser that signed in last', async () => {
    const [bob] = await people('bob')
    vi.stubGlobal('indexedDB', new IDBFactory())
    await openTab(bob.userId)
    vi.unstubAllGlobals()
    keyServer.drain(bob.userId)
    const newest = await keyServer.publishedBy(bob.userId)

    await bob.maintain()

    expect(await keyServer.publishedBy(bob.userId)).toEqual(newest)
  })

  it.each([
    'identity_key_ed25519',
    'signed_prekey',
    'signed_prekey_signature',
  ] as const)('are repaired when the server has another %s', async (field) => {
    const [bob] = await people('bob')
    const before = await keyServer.publishedBy(bob.userId)
    keyServer.mixUp(bob.userId, field)

    await bob.maintain()

    expect(await keyServer.publishedBy(bob.userId)).toEqual(before)
  })
})

describe('the private half of a signed prekey', () => {
  const FIRST_WORDS = 'my first words to you'
  const GONE = 'This device does not have the key it was sent to'

  it('is kept for 30 days after the server got the next one', async () => {
    const [alice, bob, carol] = await people('alice', 'bob', 'carol')
    const early = await alice.send(bob.userId, FIRST_WORDS)
    const late = await carol.send(bob.userId, FIRST_WORDS)
    letDaysPass(3)
    await bob.maintain()

    letDaysPass(29)
    await bob.forgetOldPreKeys()
    expect(await bob.open(alice.userId, early)).toBe(FIRST_WORDS)

    letDaysPass(2)
    await bob.maintain()
    await bob.forgetOldPreKeys()
    await expect(bob.open(carol.userId, late)).rejects.toThrow(GONE)
  })

  it('is kept for as long as the next one does not reach the server', async () => {
    const [alice, bob] = await people('alice', 'bob')
    letDaysPass(3)
    keyServer.refusesUploads = true
    await expect(bob.maintain()).rejects.toThrow()

    letDaysPass(60)
    await bob.forgetOldPreKeys()
    const message = await alice.send(bob.userId, FIRST_WORDS)
    keyServer.refusesUploads = false
    await bob.maintain()
    await bob.forgetOldPreKeys()

    expect(await bob.open(alice.userId, message)).toBe(FIRST_WORDS)
  })

  it('gets the full 30 days if nobody wrote down when it was replaced', async () => {
    const [alice, bob, carol] = await people('alice', 'bob', 'carol')
    const early = await alice.send(bob.userId, FIRST_WORDS)
    const late = await carol.send(bob.userId, FIRST_WORDS)
    letDaysPass(3)
    await bob.maintain()
    await bob.dropDatesOfReplacement()
    letDaysPass(60)

    await bob.maintain()
    await bob.forgetOldPreKeys()
    expect(await bob.open(alice.userId, early)).toBe(FIRST_WORDS)

    letDaysPass(31)
    await bob.forgetOldPreKeys()
    await expect(bob.open(carol.userId, late)).rejects.toThrow(GONE)
  })
})

describe('a first message that nobody answered', () => {
  it('does not tie later ones to prekeys that are deleted by then', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const lost = await alice.send(bob.userId, 'never arrives')
    letDaysPass(3)
    await bob.maintain()
    letDaysPass(31)
    await bob.forgetOldPreKeys()

    const next = await alice.send(bob.userId, 'are you there?')

    expect(next.recipient_identity).toBe(lost.recipient_identity)
    expect(await bob.open(alice.userId, next)).toBe('are you there?')
    expect(alice.identityChanges).toEqual([])
  })

  it('does not lead later ones to new keys of the contact unnoticed', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const lost = await alice.send(bob.userId, 'never arrives')
    await bob.erase()
    await openTab(bob.userId)
    letDaysPass(31)

    const next = await alice.send(bob.userId, 'are you there?')

    expect(next.recipient_identity).toBe(lost.recipient_identity)
  })

  it('does not cost an answer that was only on its way', async () => {
    const [alice, bob] = await people('alice', 'bob')
    const early = await alice.send(bob.userId, 'are you there?')
    await bob.open(alice.userId, early)
    const answer = await bob.send(alice.userId, 'yes')
    letDaysPass(31)

    const late = await alice.send(bob.userId, 'hello?')

    expect(handshakeOf(late)).not.toEqual(handshakeOf(early))
    expect(await alice.open(bob.userId, answer)).toBe('yes')
    expect(await bob.open(alice.userId, late)).toBe('hello?')
  })

  it('changes nothing once there was an answer', async () => {
    const [alice, bob] = await people('alice', 'bob')
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))
    await alice.open(bob.userId, await bob.send(alice.userId, 'hi'))
    const before = await keyServer.publishedBy(bob.userId)
    letDaysPass(31)

    const next = await alice.send(bob.userId, 'long time no see')

    expect(handshakeOf(next)).toBeUndefined()
    expect(await bob.open(alice.userId, next)).toBe('long time no see')
    expect(await keyServer.publishedBy(bob.userId)).toEqual(before)
  })
})

describe('the safety number', () => {
  it('is the same for both people and changes with either key', async () => {
    const [alice, bob] = await people('alice', 'bob')
    expect(await alice.safetyNumber(bob.userId)).toBeNull()
    await bob.open(alice.userId, await alice.send(bob.userId, 'hi'))

    const before = await alice.safetyNumber(bob.userId)
    expect(before).toMatch(/^(\d{5} ){11}\d{5}$/)
    expect(await bob.safetyNumber(alice.userId)).toBe(before)

    await bob.erase()
    const bobAgain = await openTab(bob.userId)
    await alice.open(bob.userId, await bobAgain.send(alice.userId, 'hi'))
    expect(await alice.safetyNumber(bob.userId)).not.toBe(before)
  }, 20_000)

  it('differs when the server swaps only the signing key', async () => {
    const [alice, bob, mallory] = await people('alice', 'bob', 'mallory')
    await bob.send(alice.userId, 'hi')
    keyServer.replaceSigner(bob.userId, mallory.userId)
    await alice.send(bob.userId, 'hi')

    expect(await alice.safetyNumber(bob.userId)).not.toBe(
      await bob.safetyNumber(alice.userId)
    )
  }, 20_000)

  it('is never built on a signing key the server wrote into a header', async () => {
    const [alice, bob, mallory] = await people('alice', 'bob', 'mallory')
    const first = await alice.send(bob.userId, 'hi')
    const header = JSON.parse(first.header) as FullMessageHeader
    const evil = handshakeOf(await mallory.send(bob.userId, 'x'))
    if (header.x3dh === undefined || evil === undefined) throw new Error('setup')
    header.x3dh.identity_key_ed25519 = evil.identity_key_ed25519
    const forged = { ...first, header: JSON.stringify(header) }

    await expect(bob.open(alice.userId, forged)).rejects.toThrow()

    expect(await bob.safetyNumber(alice.userId)).toBeNull()
    expect(await bob.open(alice.userId, first)).toBe('hi')
  }, 20_000)

  it('ignores an identity the server writes into a later header', async () => {
    const [alice, bob, mallory] = await people('alice', 'bob', 'mallory')
    await bob.open(alice.userId, await alice.send(bob.userId, 'one'))
    const honest = await bob.safetyNumber(alice.userId)
    const second = await alice.send(bob.userId, 'two')
    const header = JSON.parse(second.header) as FullMessageHeader
    const evil = handshakeOf(await mallory.send(bob.userId, 'x'))
    if (header.x3dh === undefined || evil === undefined) throw new Error('setup')
    header.x3dh.identity_key = evil.identity_key

    await bob.open(alice.userId, { ...second, header: JSON.stringify(header) })

    expect(await bob.safetyNumber(alice.userId)).toBe(honest)
    expect(bob.identityChanges).toEqual([])
  }, 20_000)
})

describe('two accounts in one browser', () => {
  it('never see each other, and erasing one keeps the other', async () => {
    const [alice, bob, carol] = await people('alice', 'bob', 'carol')
    const message = await alice.send(bob.userId, 'for bob')
    await bob.open(alice.userId, message, 'shared-id')

    await expect(carol.open(alice.userId, message, 'shared-id')).rejects.toThrow()

    await carol.erase()
    const next = await alice.send(bob.userId, 'still works')
    expect(await bob.open(alice.userId, next)).toBe('still works')
  })
})

describe('the only copy of the keys', () => {
  it('is something the browser is asked to keep, whatever it answers', async () => {
    let timesAsked = 0
    const persist = async () => {
      timesAsked++
      throw new Error('not now')
    }
    const askable = Object.defineProperty({}, 'locks', { value: navigator.locks })
    vi.stubGlobal('navigator', Object.assign(askable, { storage: { persist } }))

    const [alice] = await people('alice')
    vi.unstubAllGlobals()

    expect(timesAsked).toBe(1)
    expect(await alice.safetyNumber('bob')).toBeNull()
  })

  it('is behind a lock while it is opened, so no frozen page can block it', async () => {
    const lockNames = async () =>
      (await navigator.locks.query()).held?.map(({ name }) => name)
    let whileItOpened: ReturnType<typeof lockNames> | undefined
    const open = indexedDB.open.bind(indexedDB)
    vi.spyOn(indexedDB, 'open').mockImplementationOnce((...database) => {
      whileItOpened = lockNames()
      return open(...database)
    })

    const [alice] = await people('alice')

    const lock = `encrypted-chat:${alice.userId}`
    expect(await whileItOpened).toContain(lock)
    expect(await lockNames()).not.toContain(lock)
  })
})

describe('erasing an account', () => {
  it('removes the plaintext an older version kept for everyone', async () => {
    const leftovers = ['encrypted-chat-keys', 'encrypted-chat-messages']
    for (const name of leftovers) await createDatabase(name)
    const [alice, bob] = await people('alice', 'bob')

    await alice.erase()

    await vi.waitFor(async () => {
      const names = (await indexedDB.databases()).map(({ name }) => name)
      expect(names).not.toEqual(expect.arrayContaining([leftovers[0]]))
      expect(names).not.toEqual(expect.arrayContaining([leftovers[1]]))
      expect(names).toContain(`encrypted-chat:${bob.userId}`)
    })
  })
})
