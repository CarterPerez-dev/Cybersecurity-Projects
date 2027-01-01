// ===================
// ©AngelaMos | 2026
// auth.store.test.ts
//
// Tests for what the auth store remembers
//
// Tests:
//   localStorage gets the user, but never the access token
//   An account that arrives after the logout does not log anybody in
//
// Connects to:
//   auth.store.ts - useAuthStore is under test
//   harness.tsx - USER is the account
// ===================

import { beforeEach, expect, it } from 'vitest'
import { STORAGE_KEYS } from '@/config'
import { USER } from '@/test/harness'
import { useAuthStore } from './auth.store'

const stored = (): string => localStorage.getItem(STORAGE_KEYS.AUTH) ?? ''

beforeEach(() => {
  useAuthStore.getState().login(USER, 'secret-token')
})

it('stores the user for the next visit, but not the access token', () => {
  expect(JSON.parse(stored()).state).toEqual({
    user: USER,
    isAuthenticated: true,
  })

  useAuthStore.getState().setAccessToken('next-secret-token')
  expect(stored()).not.toContain('secret-token')
})

it('ignores an account that arrives after the logout', () => {
  useAuthStore.getState().logout()
  useAuthStore.getState().setUser(USER)
  expect(useAuthStore.getState()).toMatchObject({
    user: null,
    isAuthenticated: false,
  })
})
