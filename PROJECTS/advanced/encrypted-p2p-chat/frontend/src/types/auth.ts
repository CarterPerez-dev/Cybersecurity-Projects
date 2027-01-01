// ===================
// © AngelaMos | 2025
// auth.ts
//
// Types for accounts and for the requests that register and sign in
//
// User is an account as the server describes it. PublicKeyCredentialJSON is the
// answer of a passkey with its binary parts as base64url text. The length limits
// at the end are not used, since validators.ts takes its own from config.ts.
//
// Key exports:
//   User - The signed-in account or one that the search found
//   RegistrationBeginRequest, RegistrationCompleteRequest - Bodies to register
//   AuthenticationBeginRequest, AuthenticationCompleteRequest - Bodies to sign in
//
// Connects to:
//   api-client.ts - sends the bodies and returns a User
//   auth.service.ts - turns the answer of the browser into the JSON
//   auth.py (schemas) - the same models on the server
// ===================
export interface User {
  id: string
  username: string
  display_name: string
  is_active: boolean
  is_verified: boolean
  created_at: string
}

export interface Credential {
  id: string
  credential_id: string
  device_name: string | null
  last_used_at: string | null
  created_at: string
  backup_eligible: boolean
  backup_state: boolean
}

export interface RegistrationBeginRequest {
  username: string
  display_name: string
}

export interface RegistrationCompleteRequest {
  username: string
  credential: PublicKeyCredentialJSON
  device_name?: string
}

export interface AuthenticationBeginRequest {
  username?: string
}

export interface AuthenticationCompleteRequest {
  credential: PublicKeyCredentialJSON
}

export interface WebAuthnOptions {
  publicKey:
    | PublicKeyCredentialCreationOptions
    | PublicKeyCredentialRequestOptions
}

export interface PublicKeyCredentialJSON {
  id: string
  rawId: string
  type: 'public-key'
  response: {
    clientDataJSON: string
    attestationObject?: string
    transports?: string[]
    authenticatorData?: string
    signature?: string
    userHandle?: string
  }
  authenticatorAttachment?: 'platform' | 'cross-platform'
  clientExtensionResults: Record<string, unknown>
}

export const USERNAME_MIN_LENGTH = 3
export const USERNAME_MAX_LENGTH = 50
export const DISPLAY_NAME_MIN_LENGTH = 1
export const DISPLAY_NAME_MAX_LENGTH = 100
export const DEVICE_NAME_MAX_LENGTH = 100
