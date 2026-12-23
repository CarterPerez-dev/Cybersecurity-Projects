// ===================
// © AngelaMos | 2026
// auth.service.ts
// ===================

import { cryptoService } from '../crypto'
import { api } from '../lib/api-client'
import { base64UrlDecode, base64UrlEncode } from '../lib/base64'
import {
  $userId,
  clearAllPresences,
  clearAllTyping,
  clearMessages,
  clearRooms,
  setCurrentUser,
  logout as storeLogout,
} from '../stores'
import { ApiError, type PublicKeyCredentialJSON, type User } from '../types'
import { isPublicKeyCredential } from '../types/guards'
import { stopChat } from './chat.service'
import { forgetLoadedMessages } from './message.service'

const UNAUTHORIZED = 401

type Encoded<T> = Omit<T, 'challenge' | 'user' | 'allowCredentials'> & {
  challenge: string
}

interface EncodedCreationOptions
  extends Encoded<PublicKeyCredentialCreationOptions> {
  user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string }
}

interface EncodedRequestOptions
  extends Encoded<PublicKeyCredentialRequestOptions> {
  allowCredentials?: (Omit<PublicKeyCredentialDescriptor, 'id'> & {
    id: string
  })[]
}

function toBuffer(encoded: string): ArrayBuffer {
  return base64UrlDecode(encoded).buffer as ArrayBuffer
}

function toJSON(credential: PublicKeyCredential): PublicKeyCredentialJSON {
  const { response } = credential
  const json: PublicKeyCredentialJSON = {
    id: credential.id,
    rawId: base64UrlEncode(credential.rawId),
    type: 'public-key',
    response: { clientDataJSON: base64UrlEncode(response.clientDataJSON) },
    clientExtensionResults: { ...credential.getClientExtensionResults() },
  }

  if (response instanceof AuthenticatorAttestationResponse) {
    json.response.attestationObject = base64UrlEncode(response.attestationObject)
    json.response.transports = response.getTransports()
  }
  if (response instanceof AuthenticatorAssertionResponse) {
    json.response.authenticatorData = base64UrlEncode(response.authenticatorData)
    json.response.signature = base64UrlEncode(response.signature)
    if (response.userHandle !== null) {
      json.response.userHandle = base64UrlEncode(response.userHandle)
    }
  }
  return json
}

async function register(username: string, displayName: string): Promise<void> {
  const options = (await api.auth.beginRegistration({
    username,
    display_name: displayName,
  })) as unknown as EncodedCreationOptions

  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: toBuffer(options.challenge),
      user: { ...options.user, id: toBuffer(options.user.id) },
    },
  })
  if (!isPublicKeyCredential(credential)) {
    throw new Error('Failed to create credential')
  }

  setCurrentUser(
    await api.auth.completeRegistration({
      username,
      credential: toJSON(credential),
    })
  )
}

async function login(username?: string): Promise<void> {
  const options = (await api.auth.beginAuthentication({
    username,
  })) as unknown as EncodedRequestOptions

  const credential = await navigator.credentials.get({
    publicKey: {
      ...options,
      challenge: toBuffer(options.challenge),
      allowCredentials: options.allowCredentials?.map((allowed) => ({
        ...allowed,
        id: toBuffer(allowed.id),
      })),
    },
  })
  if (!isPublicKeyCredential(credential)) {
    throw new Error('Failed to get credential')
  }

  setCurrentUser(
    await api.auth.completeAuthentication({ credential: toJSON(credential) })
  )
}

async function rehydrateSession(): Promise<User | null> {
  try {
    const user = await api.auth.me()
    setCurrentUser(user)
    return user
  } catch (error) {
    if (error instanceof ApiError && error.status === UNAUTHORIZED) storeLogout()
    return null
  }
}

/**
 * Signs out and removes this account's keys and messages from the browser.
 * The local copy goes even when the server cannot be reached, because that
 * is what someone leaving a shared computer is asking for
 */
async function logout(): Promise<{ endedOnServer: boolean }> {
  const userId = $userId.get()
  stopChat()
  const endedOnServer = await api.auth.logout().then(
    () => true,
    () => false
  )

  if (userId !== null) await cryptoService.erase(userId)
  forgetLoadedMessages()
  clearMessages()
  clearRooms()
  clearAllPresences()
  clearAllTyping()
  storeLogout()
  return { endedOnServer }
}

export function isWebAuthnSupported(): boolean {
  return 'PublicKeyCredential' in window && 'credentials' in navigator
}

export async function isPlatformAuthenticatorAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false
  return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
}

export const authService = { register, login, logout, rehydrateSession }
