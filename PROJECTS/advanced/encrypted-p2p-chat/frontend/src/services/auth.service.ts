// ===================
// © AngelaMos | 2026
// auth.service.ts
//
// Registers, signs in and signs out
//
// To register or to sign in, it gets options from the server, lets the browser
// create or use a passkey with them, and sends the answer back. The server has
// binary data as base64url text, so both directions are converted. Signing out
// erases the keys and messages of the account from this browser, even if the
// server cannot be reached.
//
// Key exports:
//   authService - register(), login() and logout()
//   isWebAuthnSupported, isPlatformAuthenticatorAvailable - What is supported
//
// Connects to:
//   AuthForm.tsx, PasskeyButton.tsx, ConfirmLogout.tsx - use it
//   api-client.ts, base64.ts - the requests, and the conversion
//   session.service.ts - beginSession() accepts the account or refuses it
//   chat.service.ts - stopChat() before signing out
//   crypto-service.ts, auth.store.ts - erase() and forgetAccount() on sign-out
// ===================

import { cryptoService } from '../crypto'
import { api } from '../lib/api-client'
import { base64UrlDecode, base64UrlEncode } from '../lib/base64'
import { normalizeUsername } from '../lib/people'
import { $userId, forgetAccount, logout as forgetSession } from '../stores'
import type { PublicKeyCredentialJSON } from '../types'
import { isPublicKeyCredential } from '../types/guards'
import { stopChat } from './chat.service'
import { beginSession } from './session.service'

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

async function register(typedName: string, displayName: string): Promise<void> {
  const username = normalizeUsername(typedName)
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

  const user = await api.auth.completeRegistration({
    username,
    credential: toJSON(credential),
  })
  beginSession(credential.id, user, username)
}

async function login(typedName?: string): Promise<void> {
  const username =
    typedName === undefined ? undefined : normalizeUsername(typedName)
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

  const user = await api.auth.completeAuthentication({
    credential: toJSON(credential),
  })
  beginSession(credential.id, user, username)
}

async function logout(): Promise<{ endedOnServer: boolean }> {
  const userId = $userId.get()
  stopChat()
  const endedOnServer = await api.auth.logout().then(
    () => true,
    () => false
  )

  if (userId !== null) {
    await cryptoService.erase(userId)
    forgetAccount(userId)
  }
  forgetSession()
  return { endedOnServer }
}

export function isWebAuthnSupported(): boolean {
  return 'PublicKeyCredential' in window && 'credentials' in navigator
}

export async function isPlatformAuthenticatorAvailable(): Promise<boolean> {
  if (!isWebAuthnSupported()) return false
  return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
}

export const authService = { register, login, logout }
