// ===================
// © AngelaMos | 2026
// api-client.ts
//
// HTTP client for the REST API of the backend
//
// Every function of api makes one request, with JSON in both directions and the
// session cookie. A response that is not ok is thrown as an ApiError. If it is not
// from the backend, it is named after its status, and the phrase for the status is
// only there with HTTP/1.1. A GET that gets a 429, because requests came too fast,
// waits a second and is sent again, with ten attempts at most. Other requests are
// never repeated.
//
// Nothing goes through the cache of the browser. In there, a question would wait
// for the answer to an earlier one with the same address, for up to 20 seconds,
// even if the page that asked it has been left.
//
// Key exports:
//   api - All requests, grouped into users, auth, encryption and rooms
//   UploadKeysRequest - The public keys that a browser publishes
//
// Connects to:
//   config.ts - API_URL, RATE_LIMIT_DELAY and RATE_LIMIT_TRIES
//   api.ts - ApiError
//   crypto-service.ts, auth.service.ts, session.service.ts - keys and accounts
//   room.service.ts, message.service.ts, UserSearch.tsx - rooms, history, people
//   auth.py, encryption.py, rooms.py (api) - the routes on the server
// ===================

import { API_URL, RATE_LIMIT_DELAY, RATE_LIMIT_TRIES } from '../config'
import type {
  AuthenticationBeginRequest,
  AuthenticationCompleteRequest,
  MessagePage,
  PreKeyBundle,
  PublishedKeys,
  RegistrationBeginRequest,
  RegistrationCompleteRequest,
  Room,
  User,
} from '../types'
import { ApiError } from '../types'
import { isObject } from '../types/guards'

const NO_CONTENT = 204
const TOO_MANY_REQUESTS = 429

export interface WebAuthnOptionsResponse
  extends PublicKeyCredentialCreationOptions,
    PublicKeyCredentialRequestOptions {}

export interface UploadKeysRequest {
  identity_key: string
  identity_key_ed25519: string
  signed_prekey: string
  signed_prekey_signature: string
  one_time_prekeys: string[]
}

async function withPatience(ask: () => Promise<Response>): Promise<Response> {
  for (let tries = 1; ; tries++) {
    const response = await ask()
    if (response.status !== TOO_MANY_REQUESTS || tries === RATE_LIMIT_TRIES) {
      return response
    }
    await new Promise((resolve) => setTimeout(resolve, RATE_LIMIT_DELAY))
  }
}

function nameOf({ status, statusText }: Response): string {
  return statusText === '' ? `HTTP ${status}` : `HTTP ${status}: ${statusText}`
}

async function request<T>(
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  body?: unknown
): Promise<T> {
  const ask = (): Promise<Response> =>
    fetch(`${API_URL}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      credentials: 'include',
      cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  const response = await (method === 'GET' ? withPatience(ask) : ask())

  if (!response.ok) {
    const data: unknown = await response.json().catch(() => null)
    const detail =
      isObject(data) && typeof data.detail === 'string'
        ? data.detail
        : nameOf(response)
    throw new ApiError(response.status, data, detail)
  }

  return response.status === NO_CONTENT
    ? (undefined as T)
    : ((await response.json()) as T)
}

function roomPath(roomId: string): string {
  return `/rooms/${encodeURIComponent(roomId)}`
}

export const api = {
  users: {
    search: (data: { query: string; limit?: number }) =>
      request<{ users: User[] }>('POST', '/auth/users/search', data),
  },

  auth: {
    beginRegistration: (data: RegistrationBeginRequest) =>
      request<WebAuthnOptionsResponse>('POST', '/auth/register/begin', data),

    completeRegistration: (data: RegistrationCompleteRequest) =>
      request<User>('POST', '/auth/register/complete', data),

    beginAuthentication: (data: AuthenticationBeginRequest) =>
      request<WebAuthnOptionsResponse>('POST', '/auth/authenticate/begin', data),

    completeAuthentication: (data: AuthenticationCompleteRequest) =>
      request<User>('POST', '/auth/authenticate/complete', data),

    me: () => request<User>('GET', '/auth/me'),

    logout: () => request<undefined>('POST', '/auth/logout'),
  },

  encryption: {
    getPrekeyBundle: (userId: string) =>
      request<PreKeyBundle>('GET', `/encryption/prekey-bundle/${userId}`),

    getPublishedKeys: () => request<PublishedKeys>('GET', '/encryption/keys'),

    uploadKeys: (keys: UploadKeysRequest) =>
      request<PublishedKeys>('POST', '/encryption/keys', keys),
  },

  rooms: {
    list: () => request<{ rooms: Room[] }>('GET', '/rooms'),

    create: (participantId: string) =>
      request<Room>('POST', '/rooms', { participant_id: participantId }),

    getMessages: (
      roomId: string,
      page: { limit: number; before?: string; unread?: true }
    ) => {
      const query = new URLSearchParams({ limit: String(page.limit) })
      if (page.before !== undefined) query.set('before', page.before)
      if (page.unread !== undefined) query.set('unread', 'true')
      return request<MessagePage>('GET', `${roomPath(roomId)}/messages?${query}`)
    },
  },
}
