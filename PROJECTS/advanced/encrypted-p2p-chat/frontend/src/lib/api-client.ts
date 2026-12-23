// ===================
// © AngelaMos | 2026
// api-client.ts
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

async function request<T>(
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  body?: unknown
): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    credentials: 'include',
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  if (!response.ok) {
    const data: unknown = await response.json().catch(() => null)
    const detail =
      isObject(data) && typeof data.detail === 'string'
        ? data.detail
        : `HTTP ${response.status}: ${response.statusText}`
    throw new ApiError(response.status, data, detail)
  }

  return response.status === NO_CONTENT
    ? (undefined as T)
    : ((await response.json()) as T)
}

/**
 * After a long absence there are more pages to fetch than one address may
 * ask for at once. Being told to slow down is not a failure, so this waits
 * for the next allowance and asks again
 */
async function withPatience<T>(attempt: () => Promise<T>): Promise<T> {
  for (let tries = 1; ; tries++) {
    try {
      return await attempt()
    } catch (error) {
      const isTooFast =
        error instanceof ApiError && error.status === TOO_MANY_REQUESTS
      if (!isTooFast || tries === RATE_LIMIT_TRIES) throw error
      await new Promise((resolve) => setTimeout(resolve, RATE_LIMIT_DELAY))
    }
  }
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

    getMessages: (roomId: string, page: { limit: number; before?: string }) => {
      const query = new URLSearchParams({ limit: String(page.limit) })
      if (page.before !== undefined) query.set('before', page.before)
      const path = `${roomPath(roomId)}/messages?${query}`
      return withPatience(() => request<MessagePage>('GET', path))
    },
  },
}
