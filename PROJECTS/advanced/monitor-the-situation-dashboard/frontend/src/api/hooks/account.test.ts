// ===================
// ©AngelaMos | 2026
// account.test.ts
//
// Tests for the account that is logged in, and for the answers that change it
//
// Tests:
//   A login works although the answer does not contain the refresh token
//   A new name or address is there at once, and no older answer brings the one
//     before back
//   A late answer about the user before does not replace the one who logged in,
//     and no message speaks of it, unless nobody has logged in since
//   After a login in another tab, the account is the one that the cookie is for
//
// Connects to:
//   useAuth.ts, useUsers.ts - their hooks are under test
//   auth.store.ts - has the user and the access token
//   harness.tsx - fakeBackend() answers the requests, renderHook() runs the hooks
// ===================

import { useQueryClient } from '@tanstack/react-query'
import { act } from 'react'
import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import type { UserResponse } from '@/api/types'
import { useAuthStore } from '@/core/lib'
import {
  advance,
  answerToLogin,
  fakeBackend,
  OTHER_USER,
  renderHook,
  settle,
  submit,
  USER,
} from '@/test/harness'
import { authQueries, useCurrentUser, useLogin } from './useAuth'
import { useUpdateEmail, useUpdateProfile } from './useUsers'

const LOGIN = '/v1/auth/login'
const REFRESH = '/v1/auth/refresh'
const NAME = '/v1/users/me'
const EMAIL = '/v1/users/me/email'
const SECOND = 1_000

const ANNA: UserResponse = { ...USER, name: 'Anna', email: 'anna@example.com' }
const BOB = { ...OTHER_USER, name: 'Bob', email: 'bob@example.com' }
const RENAMED = { ...ANNA, name: 'Anna B.' }
const MOVED = { ...ANNA, email: 'anna@example.org' }
const password = 'correct horse'

const useAccount = () => ({
  cache: useQueryClient(),
  current: useCurrentUser(),
  login: useLogin(),
  name: useUpdateProfile(),
  email: useUpdateEmail(),
})

type Account = ReturnType<typeof useAccount>

const reload = ({ current }: Account): void => {
  void current.refetch()
}

const rename = ({ name }: Account): void => name.mutate({ name: RENAMED.name })

const changeEmail = ({ email }: Account): void =>
  email.mutate({ new_email: MOVED.email, current_password: password })

const expectUser = ({ cache }: Account, user: UserResponse): void => {
  expect(useAuthStore.getState().user).toEqual(user)
  expect(cache.getQueryData(authQueries.me())).toEqual(user)
}

beforeEach(() => {
  vi.useFakeTimers()
  useAuthStore.getState().login(ANNA, 'token of Anna')
})

it('signs in with an answer that keeps the refresh token to the cookie', async () => {
  useAuthStore.getState().logout()
  fakeBackend(() => answerToLogin(BOB))

  await submit(useLogin, { email: BOB.email, password })

  expect(useAuthStore.getState()).toMatchObject({
    accessToken: 'token of Bob',
    isAuthenticated: true,
    user: BOB,
  })
})

it.each([
  ['name', rename, RENAMED],
  ['address', changeEmail, MOVED],
])('keeps a new %s when an older answer arrives', async (_, change, saved) => {
  let delayMs = 0
  fakeBackend(({ method }) =>
    method === 'put' ? { data: saved } : { data: ANNA, delayMs }
  )
  const account = await renderHook(useAccount)
  delayMs = SECOND
  reload(account)
  change(account)
  await settle()
  expectUser(account, saved)

  await advance(SECOND)
  expectUser(account, saved)
})

it.each([
  ['name', NAME, RENAMED],
  ['address', EMAIL, MOVED],
])('keeps both changes when the %s is answered last', async (_, late, saved) => {
  const both = { ...RENAMED, email: MOVED.email }
  fakeBackend(({ method, url }) => {
    if (method !== 'put') return { data: ANNA }
    return url === late ? { data: saved, delayMs: SECOND } : { data: both }
  })
  const account = await renderHook(useAccount)
  rename(account)
  changeEmail(account)
  await advance(SECOND)
  expectUser(account, both)
})

it.each([
  ['the account', reload],
  ['a new name', rename],
  ['a new address', changeEmail],
])('ignores a late answer about %s of the user before', async (_, ask) => {
  vi.spyOn(toast, 'success').mockClear()
  let delayMs = 0
  fakeBackend(({ url }) =>
    url === LOGIN ? answerToLogin(BOB) : { data: ANNA, delayMs }
  )
  const account = await renderHook(useAccount)
  delayMs = SECOND
  ask(account)
  await act(async () => useAuthStore.getState().logout())
  account.login.mutate({ email: BOB.email, password })
  await settle()
  expectUser(account, BOB)

  await advance(SECOND)
  expectUser(account, BOB)
  expect(toast.success).toHaveBeenCalledExactlyOnceWith('Welcome back, Bob!')
})

it.each([
  ['name', rename, 'Profile updated successfully'],
  ['address', changeEmail, 'Email updated'],
])('confirms a new %s to a user who has left', async (_, change, message) => {
  vi.spyOn(toast, 'success').mockClear()
  fakeBackend(({ method }) => ({
    data: ANNA,
    delayMs: method === 'put' ? SECOND : 0,
  }))
  const account = await renderHook(useAccount)
  change(account)
  await act(async () => useAuthStore.getState().logout())
  await advance(SECOND)
  expect(toast.success).toHaveBeenCalledExactlyOnceWith(message)
  expect(useAuthStore.getState().user).toBeNull()
  expect(account.cache.getQueryData(authQueries.me())).toEqual(ANNA)
})

it('shows who the cookie belongs to after a login in another tab', async () => {
  fakeBackend(({ url, headers }) => {
    if (url === REFRESH) return answerToLogin(BOB)
    return headers.Authorization === 'Bearer token of Bob'
      ? { data: BOB }
      : { status: 401 }
  })
  await renderHook(useCurrentUser)
  expect(useAuthStore.getState()).toMatchObject({
    accessToken: 'token of Bob',
    user: BOB,
  })
})
