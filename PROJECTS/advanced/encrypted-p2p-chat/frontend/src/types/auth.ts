// ===================
// © AngelaMos | 2025
// auth.ts
//
// Types for accounts and for the requests that register and sign in
//
// User is an account as the server describes it. PublicKeyCredentialJSON is the
// answer of a passkey with its binary parts as base64url text.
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
  created_at: string
}

export interface RegistrationBeginRequest {
  username: string
  display_name: string
}

export interface RegistrationCompleteRequest {
  username: string
  credential: PublicKeyCredentialJSON
}

export interface AuthenticationBeginRequest {
  username?: string
}

export interface AuthenticationCompleteRequest {
  credential: PublicKeyCredentialJSON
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
