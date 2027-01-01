// ===================
// © AngelaMos | 2026
// session.service.test.ts
//
// Tests for who is signed in, until the session ends
//
// The server is one function that says who is signed in. localStorage is an
// object here, and a test can change it the way another tab would.
//
// Tests:
//   A passkey always opens the same account, under the username that was typed
//   A new account with a known username brings a warning, but only once
//   Another answer after a reload ends the session, a lost connection does not
//   At the end of a session, no rooms, messages or keys are left in the tab
//
// Connects to:
//   session.service.ts - under test
//   auth.store.ts, crypto-service.ts - real, and so are the other stores
//   api-client.ts - replaced
// ===================

import 'fake-indexeddb/auto'
import {
  type PersistentListener,
  setPersistentEngine,
} from '@nanostores/persistent'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { personOf } from '../lib/people'
import {
  MIN_ONE_TIME_PREKEY_COUNT,
  type PublishedKeys,
  type User,
} from '../types'

const PASSKEY = 'passkey-of-alice'

function user(id: string, username: string): User {
  return {
    id,
    username,
    display_name: username,
    is_active: true,
    created_at: '2026-01-01T00:00:00Z',
  }
}

const ALICE = user('alice-id', 'alice')
const CAROL = user('carol-id', 'carol')
const LIES: [what: string, answer: User][] = [
  ['has another id', { ...ALICE, id: 'new-id' }],
  ['has another name', { ...ALICE, username: 'mallory' }],
]

const server = vi.hoisted((): { me: () => Promise<User> } => ({
  me: async () => {
    throw new Error('setup')
  },
}))

const PUBLISHED: PublishedKeys = {
  identity_key: null,
  identity_key_ed25519: null,
  signed_prekey: null,
  signed_prekey_signature: null,
  one_time_prekeys_left: MIN_ONE_TIME_PREKEY_COUNT,
}

vi.mock('../lib/api-client', () => ({
  api: {
    auth: { me: () => server.me() },
    encryption: {
      getPublishedKeys: async () => PUBLISHED,
      uploadKeys: async () => PUBLISHED,
    },
  },
}))

const otherTabs = new Set<PersistentListener>()

function anotherTabStores(key: string, newValue: string): void {
  for (const listener of otherTabs) listener({ key, newValue })
}

async function openTab() {
  vi.resetModules()
  const session = await import('./session.service')
  const stores = await import('../stores')
  const { ApiError } = await import('../types')
  return {
    ...session,
    ...stores,
    refusal: new ApiError(401, null, 'Not signed in'),
    warnings: () => stores.$toasts.get().map(({ title }) => title),
  }
}

beforeEach(() => {
  otherTabs.clear()
  setPersistentEngine(
    {},
    {
      addEventListener: (_key, listener) => otherTabs.add(listener),
      removeEventListener: (_key, listener) => otherTabs.delete(listener),
    }
  )
  server.me = async () => ALICE
})

describe('signing in', () => {
  it('works again and again with the same account', async () => {
    for (const tab of [await openTab(), await openTab()]) {
      tab.beginSession(PASSKEY, ALICE)
      expect(tab.$currentUser.get()).toEqual(ALICE)
      expect(tab.$userId.get()).toBe(ALICE.id)
      tab.logout()
    }
  })

  it('works for each person at a shared browser', async () => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    tab.logout()

    tab.beginSession('passkey-of-carol', CAROL)

    expect(tab.$currentUser.get()).toEqual(CAROL)
  })

  it.each(LIES)('stops when the account %s', async (_what, answer) => {
    const before = await openTab()
    before.beginSession(PASSKEY, ALICE)
    before.logout()

    const tab = await openTab()
    expect(() => tab.beginSession(PASSKEY, answer)).toThrow('someone else')
    expect(tab.$isAuthenticated.get()).toBe(false)

    tab.beginSession(PASSKEY, ALICE)
    expect(tab.$currentUser.get()).toEqual(ALICE)
  })

  it('stops when the server uses another name than you did', async () => {
    const tab = await openTab()

    expect(() => tab.beginSession(PASSKEY, ALICE, 'alicia')).toThrow(
      'calls you alice, not alicia'
    )
    expect(tab.$isAuthenticated.get()).toBe(false)

    tab.beginSession(PASSKEY, ALICE, 'alice')
    expect(tab.$currentUser.get()).toEqual(ALICE)
  })

  it('says once that a new account with a known name starts over', async () => {
    const again = user('alice-id-2', 'alice')
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    expect(tab.warnings()).toEqual([])

    tab.beginSession('new-passkey', again)
    expect(tab.$currentUser.get()).toEqual(again)
    expect(tab.warnings()).toEqual(['NEW ACCOUNT'])

    const later = await openTab()
    later.beginSession('new-passkey', again)
    expect(later.warnings()).toEqual([])
  })

  it('starts afresh once the account was erased from the browser', async () => {
    const tab = await openTab()
    tab.beginSession('passkey-of-carol', CAROL)
    tab.beginSession(PASSKEY, ALICE)

    tab.forgetAccount(ALICE.id)

    tab.beginSession(PASSKEY, user('alice-id-2', 'alice'))
    expect(tab.warnings()).toEqual([])
    expect(() => tab.beginSession('passkey-of-carol', ALICE)).toThrow()
  })
})

describe('coming back', () => {
  it('goes on with the account this browser knows', async () => {
    ;(await openTab()).beginSession(PASSKEY, ALICE)

    const tab = await openTab()
    expect(await tab.resumeSession()).toEqual(ALICE)
    expect(tab.$currentUser.get()).toEqual(ALICE)
    expect(tab.warnings()).toEqual([])
  })

  it.each(LIES)('ends with a warning when the account %s', async (_, answer) => {
    ;(await openTab()).beginSession(PASSKEY, ALICE)
    server.me = async () => answer

    const tab = await openTab()
    expect(await tab.resumeSession()).toBeNull()

    expect(tab.$isAuthenticated.get()).toBe(false)
    expect(tab.$currentUser.get()).toBeNull()
    expect(tab.warnings()).toEqual(['SIGNED OUT'])
  })

  it('ends quietly when the session ran out', async () => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    server.me = async () => {
      throw tab.refusal
    }

    expect(await tab.resumeSession()).toBeNull()

    expect(tab.$isAuthenticated.get()).toBe(false)
    expect(tab.warnings()).toEqual([])
  })

  it('stays signed in when the server cannot be reached', async () => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    server.me = async () => {
      throw new TypeError('Failed to fetch')
    }

    await expect(tab.resumeSession()).rejects.toThrow('Failed to fetch')

    expect(tab.$userId.get()).toBe(ALICE.id)
  })

  it('asks again when another tab signed in somebody else meanwhile', async () => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    server.me = async () => {
      server.me = async () => CAROL
      tab.beginSession('passkey-of-carol', CAROL)
      return ALICE
    }

    expect(await tab.resumeSession()).toEqual(CAROL)
    expect(tab.warnings()).toEqual([])
  })

  it('asks nobody when nobody was signed in', async () => {
    server.me = async () => {
      throw new Error('was asked')
    }

    expect(await (await openTab()).resumeSession()).toBeNull()
  })
})

describe('the end of a session', () => {
  it.each([
    ['it runs out', undefined],
    ['somebody else signs in', CAROL],
  ])('leaves nothing readable in the tab when %s', async (_how, next) => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    tab.addRoom({ id: 'room', participants: [], updated_at: '' } as never)
    tab.setActiveRoom('room')
    tab.mergeMessages('room', [
      { id: 'secret', content: 'for alice', created_at: '' } as never,
    ])
    tab.setUserTyping('room', 'bob', 'bob', true)
    tab.setUserPresence('bob', 'online', '')

    if (next === undefined) tab.logout()
    else tab.beginSession('passkey-of-carol', next)

    tab.mergeMessages('room', [
      { id: 'late', content: 'was still loading', created_at: '' } as never,
    ])

    expect(tab.$rooms.get()).toEqual({})
    expect(tab.$activeRoomId.get()).toBeNull()
    expect(tab.$messagesByRoom.get()).toEqual({})
    expect(tab.$typingByRoom.get()).toEqual({})
    expect(tab.$presenceByUser.get()).toEqual({})
  })

  it('takes the keys out of the memory', async () => {
    const tab = await openTab()
    const { cryptoService } = await import('../crypto')
    tab.beginSession(PASSKEY, ALICE)
    await cryptoService.initialize(personOf(ALICE))
    expect(await cryptoService.getSafetyNumber('bob')).toBeNull()

    tab.logout()

    await expect(cryptoService.getSafetyNumber('bob')).rejects.toThrow(
      'keys are not loaded'
    )
  })

  it.each([
    ['ends', ''],
    ['begins', CAROL.id],
  ])('also counts when another tab %s one', async (_what, userId) => {
    const tab = await openTab()
    tab.beginSession(PASSKEY, ALICE)
    tab.addRoom({ id: 'room', participants: [], updated_at: '' } as never)

    anotherTabStores('chat:user_id', userId)

    expect(tab.$currentUser.get()).toBeNull()
    expect(tab.$rooms.get()).toEqual({})
  })
})
