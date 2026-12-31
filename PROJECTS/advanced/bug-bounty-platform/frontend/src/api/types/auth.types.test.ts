// ===================
// © AngelaMos | 2026
// auth.types.test.ts
//
// Test for the check of a login response
//
// The backend sends the role unknown if the database holds one that it does not
// know. Such an account has to be able to log in like any other.
//
// Tests:
//   isValidTokenWithUserResponse - takes the four roles of the server, no other
//
// Connects to:
//   auth.types.ts - under test
// ===================

import { describe, expect, it } from 'vitest'
import { isValidTokenWithUserResponse } from './auth.types'

const loginResponse = (role: string): unknown => ({
  access_token: 'token',
  token_type: 'bearer',
  user: {
    id: '019b0000-0000-7000-8000-000000000001',
    created_at: '2026-01-06T01:01:22.847036Z',
    updated_at: null,
    email: 'someone@example.com',
    full_name: null,
    is_active: true,
    is_verified: false,
    role,
  },
})

describe('login response', () => {
  it.each(['unknown', 'user', 'company', 'admin'])(
    'accepts a %s account',
    (role) => {
      expect(isValidTokenWithUserResponse(loginResponse(role))).toBe(true)
    }
  )

  it('rejects a role the server does not have', () => {
    expect(isValidTokenWithUserResponse(loginResponse('superuser'))).toBe(false)
  })
})
