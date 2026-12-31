// ===================
// ©AngelaMos | 2026
// account.test.ts
//
// Tests for the hooks that log a user in and create an account
//
// Tests:
//   A login works although the answer does not contain the refresh token
//   After a registration, a message says that the account can log in now
//
// Connects to:
//   useAuth.ts - useLogin() is under test
//   useUsers.ts - useRegister() is under test
//   auth.store.ts - has the user and the access token after a login
//   harness.tsx - fakeBackend() answers the requests, submit() runs a hook
// ===================

import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { useAuthStore } from '@/core/lib'
import { fakeBackend, submit } from '@/test/harness'
import { useLogin } from './useAuth'
import { useRegister } from './useUsers'

const NOW = '2026-05-01T12:00:00Z'
const PASSWORD = 'correct horse'
const USER = {
  id: '5f2b1c9e-8f0a-4c7e-9a52-0d3b8a6f1e47',
  email: 'user@example.com',
  name: 'User',
  role: 'user',
  tier: 'free',
  created_at: NOW,
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(toast, 'success')
  useAuthStore.getState().logout()
})

it('signs in with an answer that keeps the refresh token to the cookie', async () => {
  fakeBackend(() => ({
    data: {
      user: USER,
      tokens: {
        access_token: 'access',
        token_type: 'Bearer',
        expires_in: 900,
        expires_at: NOW,
      },
    },
  }))

  await submit(useLogin, { email: USER.email, password: PASSWORD })

  expect(useAuthStore.getState()).toMatchObject({
    accessToken: 'access',
    isAuthenticated: true,
    user: USER,
  })
})

it('sends a new user to the login page instead of the inbox', async () => {
  fakeBackend(() => ({ status: 201 }))

  await submit(useRegister, {
    email: USER.email,
    name: USER.name,
    password: PASSWORD,
  })

  expect(toast.success).toHaveBeenLastCalledWith(
    'Account created. You can log in now.'
  )
})
