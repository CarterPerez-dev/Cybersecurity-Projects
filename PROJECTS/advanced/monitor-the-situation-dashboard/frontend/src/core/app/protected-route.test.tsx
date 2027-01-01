// ===================
// ©AngelaMos | 2026
// protected-route.test.tsx
//
// Tests for routes that need a login or the role admin
//
// The settings, the list of users and the pages to which a route redirects are
// stand-ins that only have their name as text.
//
// Tests:
//   Nothing of a page is shown before the backend has said who is logged in
//   The login page opens without a login, and when the session has ended
//   The role in the answer counts, and that of the last login if there is none
//   A page stays open while the backend fails, also when it is asked again
//
// Connects to:
//   protected-route.tsx - ProtectedRoute is under test
//   auth.store.ts - has the user of the last login
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { act } from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { advance, fakeBackend, render, USER } from '@/test/harness'
import { ProtectedRoute } from './protected-route'

const ME = '/v1/auth/me'
const SECOND = 1_000

const open = (path: string): Promise<HTMLElement> =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route element={<ProtectedRoute />}>
          <Route path={ROUTES.SETTINGS} element="settings" />
        </Route>
        <Route element={<ProtectedRoute allowedRoles={[UserRole.ADMIN]} />}>
          <Route path={ROUTES.ADMIN.USERS} element="users" />
        </Route>
        <Route path={ROUTES.LOGIN} element="login" />
        <Route path={ROUTES.UNAUTHORIZED} element="unauthorized" />
      </Routes>
    </MemoryRouter>
  )

const logInAs = (role: UserRole): void =>
  useAuthStore.getState().login({ ...USER, role }, 'token')

beforeEach(() => {
  vi.useFakeTimers()
  logInAs(UserRole.USER)
})

it('opens the login page without asking the backend when nobody is logged in', async () => {
  useAuthStore.getState().logout()
  const requests = fakeBackend(() => ({ data: USER }))
  const page = await open(ROUTES.SETTINGS)
  expect(page.textContent).toBe('login')
  expect(requests).toEqual([])
})

it.each([
  ['the page once the login is confirmed', { data: USER }, 'settings'],
  ['the login page once the session has ended', { status: 401 }, 'login'],
])('waits for the backend and then shows %s', async (_, answer, shown) => {
  fakeBackend(({ url }) => ({ ...answer, delayMs: url === ME ? SECOND : 0 }))
  const page = await open(ROUTES.SETTINGS)
  expect(page.querySelector('[class*=loading]')?.textContent).toBe('Loading…')

  await advance(SECOND)
  expect(page.textContent).toBe(shown)
})

it.each([
  ['lets somebody in who has become an admin', UserRole.USER, 'users'],
  ['refuses somebody who is no admin any more', UserRole.ADMIN, 'unauthorized'],
])('%s', async (_, roleAtLogin, shown) => {
  logInAs(roleAtLogin)
  const role = roleAtLogin === UserRole.ADMIN ? UserRole.USER : UserRole.ADMIN
  fakeBackend(() => ({ data: { ...USER, role } }))
  expect((await open(ROUTES.ADMIN.USERS)).textContent).toBe(shown)
})

it.each([
  [UserRole.ADMIN, 'users'],
  [UserRole.USER, 'unauthorized'],
])('trusts the last login while the backend fails: %s', async (role, shown) => {
  logInAs(role)
  fakeBackend(() => ({ status: 500 }))
  expect((await open(ROUTES.ADMIN.USERS)).textContent).toBe(shown)
})

it('keeps the page open while it asks a failing backend again', async () => {
  let delayMs = 0
  const requests = fakeBackend(() => ({ status: 500, delayMs }))
  const page = await open(ROUTES.SETTINGS)
  expect(page.textContent).toBe('settings')

  delayMs = SECOND
  const before = requests.length
  await act(async () => window.dispatchEvent(new Event('visibilitychange')))
  expect(requests.length).toBeGreaterThan(before)
  expect(page.textContent).toBe('settings')
})
