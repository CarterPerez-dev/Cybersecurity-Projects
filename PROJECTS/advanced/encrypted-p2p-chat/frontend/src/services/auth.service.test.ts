// ===================
// © AngelaMos | 2026
// auth.service.test.ts
//
// Tests for registering, signing in, and what signing out leaves behind
//
// The server and the passkey of the browser are stand-ins. The keys and messages
// of an account are really stored, in an in-memory IndexedDB, so a test can see
// whether they are gone.
//
// Tests:
//   Signing out erases the account from the browser, also without the server
//   Another account in the same browser keeps everything
//   If erasing fails, nobody is signed out, and it can be tried again
//   Passkeys get bytes from the browser, and the server gets text
//
// Connects to:
//   auth.service.ts - under test
//   crypto-service.ts, message-store.ts, auth.store.ts - real
//   api-client.ts, chat.service.ts - replaced
// ===================

import 'fake-indexeddb/auto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cryptoService, getStoredMessage, storeMessage } from '../crypto'
import { base64UrlEncode } from '../lib/base64'
import { $userId, accountOf, logout as forgetSession } from '../stores'
import type { Message, User } from '../types'
import { authService } from './auth.service'
import { stopChat } from './chat.service'
import { beginSession } from './session.service'

const server = vi.hoisted(() => ({
  logout: vi.fn(),
  beginRegistration: vi.fn(),
  completeRegistration: vi.fn(),
  beginAuthentication: vi.fn(),
  completeAuthentication: vi.fn(),
}))

vi.mock('../lib/api-client', () => ({
  api: {
    auth: server,
    encryption: {
      getPublishedKeys: async () => ({ one_time_prekeys_left: 100 }),
      uploadKeys: async () => ({ one_time_prekeys_left: 100 }),
    },
  },
}))

vi.mock('./chat.service', () => ({ stopChat: vi.fn() }))

const ALICE = user('alice')
const CAROL = user('carol')

function user(username: string): User {
  return {
    id: `id-of-${username}`,
    username,
    display_name: username,
    is_active: true,
    created_at: '2026-01-01T00:00:00Z',
  }
}

const SECRET = { id: 'secret', content: 'for alice' } as Message

async function signIn(who: User): Promise<void> {
  beginSession(`passkey of ${who.username}`, who)
  await cryptoService.initialize({ user_id: who.id, username: who.username })
}

async function databases(): Promise<(string | undefined)[]> {
  return (await indexedDB.databases()).map(({ name }) => name)
}

beforeEach(() => {
  vi.resetAllMocks()
  server.logout.mockResolvedValue(undefined)
})

afterEach(async () => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  forgetSession()
  for (const { id } of [ALICE, CAROL]) await cryptoService.erase(id)
})

describe('signing out', () => {
  it.each([
    ['the server answers', true, async () => undefined],
    [
      'the server is away',
      false,
      async () => {
        throw new TypeError('Failed to fetch')
      },
    ],
  ])('erases keys and messages when %s', async (_how, endedOnServer, answer) => {
    server.logout.mockImplementation(answer)
    await signIn(ALICE)
    await storeMessage(SECRET)

    expect(await authService.logout()).toEqual({ endedOnServer })

    expect(await databases()).not.toContain(`encrypted-chat:${ALICE.id}`)
    expect(accountOf('passkey of alice')).toBeNull()
    expect($userId.get()).toBeNull()
    await signIn(ALICE)
    expect(await getStoredMessage(SECRET.id)).toBeNull()
  })

  it('stops the chat before the session ends, and erases last', async () => {
    const order: string[] = []
    const erase = cryptoService.erase.bind(cryptoService)
    vi.mocked(stopChat).mockImplementation(() => order.push('stop'))
    server.logout.mockImplementation(async () => order.push('end session'))
    vi.spyOn(cryptoService, 'erase').mockImplementation(async (userId) => {
      order.push('erase')
      await erase(userId)
    })
    await signIn(ALICE)

    await authService.logout()

    expect(order).toEqual(['stop', 'end session', 'erase'])
  })

  it('leaves everybody else in this browser alone', async () => {
    await signIn(CAROL)
    await storeMessage(SECRET)
    forgetSession()
    await signIn(ALICE)

    await authService.logout()

    await signIn(CAROL)
    expect(await getStoredMessage(SECRET.id)).toEqual(SECRET)
    expect(accountOf('passkey of carol')).not.toBeNull()
  })

  it('can be tried again when erasing failed', async () => {
    await signIn(ALICE)
    vi.spyOn(cryptoService, 'erase').mockRejectedValueOnce(new Error('blocked'))

    await expect(authService.logout()).rejects.toThrow('blocked')
    expect($userId.get()).toBe(ALICE.id)
    expect(accountOf('passkey of alice')).not.toBeNull()

    await authService.logout()
    expect($userId.get()).toBeNull()
  })
})

describe('a passkey', () => {
  const bytes = (...values: number[]) => new Uint8Array(values)
  const text = (...values: number[]) => base64UrlEncode(bytes(...values))

  class Attestation {
    readonly clientDataJSON = bytes(1).buffer
    readonly attestationObject = bytes(2).buffer
    getTransports = () => ['internal']
  }

  class Assertion {
    readonly clientDataJSON = bytes(1).buffer
    readonly authenticatorData = bytes(2).buffer
    readonly signature = bytes(3).buffer
    readonly userHandle: ArrayBuffer | null = bytes(4).buffer
  }

  function credential(response: Attestation | Assertion) {
    return {
      type: 'public-key',
      id: 'passkey-id',
      rawId: bytes(9).buffer,
      response,
      getClientExtensionResults: () => ({}),
    }
  }

  function giveBrowser(passkeys: {
    create?: (options: unknown) => Promise<unknown>
    get?: (options: unknown) => Promise<unknown>
  }): void {
    vi.stubGlobal('navigator', { locks: navigator.locks, credentials: passkeys })
    vi.stubGlobal('AuthenticatorAttestationResponse', Attestation)
    vi.stubGlobal('AuthenticatorAssertionResponse', Assertion)
  }

  it('is created with bytes, and the server gets the answer as text', async () => {
    const create = vi.fn(async () => credential(new Attestation()))
    giveBrowser({ create })
    server.beginRegistration.mockResolvedValue({
      challenge: text(7, 7),
      user: { id: text(8, 8), name: 'alice', displayName: 'Alice' },
    })
    server.completeRegistration.mockResolvedValue(ALICE)

    await authService.register(' Alice ', 'Alice')

    expect(server.beginRegistration).toHaveBeenCalledWith({
      username: 'alice',
      display_name: 'Alice',
    })
    expect(create).toHaveBeenCalledWith({
      publicKey: {
        challenge: bytes(7, 7).buffer,
        user: { id: bytes(8, 8).buffer, name: 'alice', displayName: 'Alice' },
      },
    })
    expect(server.completeRegistration).toHaveBeenCalledWith({
      username: 'alice',
      credential: {
        id: 'passkey-id',
        rawId: text(9),
        type: 'public-key',
        response: {
          clientDataJSON: text(1),
          attestationObject: text(2),
          transports: ['internal'],
        },
        clientExtensionResults: {},
      },
    })
    expect($userId.get()).toBe(ALICE.id)
  })

  it('signs in with those that the server allows', async () => {
    const get = vi.fn(async () => credential(new Assertion()))
    giveBrowser({ get })
    server.beginAuthentication.mockResolvedValue({
      challenge: text(7, 7),
      allowCredentials: [{ type: 'public-key', id: text(9) }],
    })
    server.completeAuthentication.mockResolvedValue(ALICE)

    await authService.login('ALICE')

    expect(server.beginAuthentication).toHaveBeenCalledWith({
      username: 'alice',
    })
    expect(get).toHaveBeenCalledWith({
      publicKey: {
        challenge: bytes(7, 7).buffer,
        allowCredentials: [{ type: 'public-key', id: bytes(9).buffer }],
      },
    })
    expect(server.completeAuthentication).toHaveBeenCalledWith({
      credential: {
        id: 'passkey-id',
        rawId: text(9),
        type: 'public-key',
        response: {
          clientDataJSON: text(1),
          authenticatorData: text(2),
          signature: text(3),
          userHandle: text(4),
        },
        clientExtensionResults: {},
      },
    })
    expect($userId.get()).toBe(ALICE.id)
  })

  it('signs nobody in when the browser returns something else', async () => {
    giveBrowser({ get: async () => null })
    server.beginAuthentication.mockResolvedValue({ challenge: text(7, 7) })

    await expect(authService.login()).rejects.toThrow('Failed to get credential')

    expect(server.completeAuthentication).not.toHaveBeenCalled()
    expect($userId.get()).toBeNull()
  })
})
