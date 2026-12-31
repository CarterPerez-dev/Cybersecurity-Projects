// ===========================
// ©AngelaMos | 2025
// auth.types.ts
//
// Types for sign-up and login, as the API takes and sends them
//
// They are written by hand after the schemas of the backend. If the two differ,
// only guards.ts can notice, and only in an answer while the app runs.
//
// Key exports:
//   RegisterRequest, LoginRequest - what the forms send
//   RegisterResponse, LoginResponse - what comes back
//   AuthUser - the user in the store
//
// Connects to:
//   user_schemas.py - has the schemas
//   guards.ts - checks the answers
//   authService.ts, useAuth.ts, authStore.ts - use the types
// ===========================

export interface RegisterRequest {
  email: string
  password: string
}

export interface RegisterResponse {
  id: number
  email: string
  is_active: boolean
  created_at: string
}

export interface LoginRequest {
  email: string
  password: string
}

export interface LoginResponse {
  access_token: string
  token_type: string
}

export interface AuthUser {
  id: number
  email: string
  is_active: boolean
  created_at: string
}
