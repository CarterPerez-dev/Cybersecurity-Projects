// ===================
// ©AngelaMos | 2026
// admin.test.tsx
//
// Tests for the page with the user accounts
//
// Tests:
//   Admins who take the role from themselves have to leave the page
//   The page tells a list without accounts from one that could not be loaded
//   An address with unusual signs does not hide the list
//
// Connects to:
//   index.tsx - the admin page, under test
//   protected-route.tsx - only lets admins in
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { act } from 'react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { type UserResponse, UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { ProtectedRoute } from '@/core/app/protected-route'
import { useAuthStore } from '@/core/lib'
import { fakeBackend, press, render, USER } from '@/test/harness'
import { Component as Admin } from '.'

const ME = '/v1/auth/me'
const ADMIN: UserResponse = { ...USER, role: UserRole.ADMIN }

const listOf = (...items: UserResponse[]): object => ({
  items,
  page: 1,
  page_size: 20,
  total: items.length,
  total_pages: 1,
})

const openUsers = (): Promise<HTMLElement> =>
  render(
    <MemoryRouter initialEntries={[ROUTES.ADMIN.USERS]}>
      <Routes>
        <Route element={<ProtectedRoute allowedRoles={[UserRole.ADMIN]} />}>
          <Route path={ROUTES.ADMIN.USERS} element={<Admin />} />
        </Route>
        <Route path={ROUTES.UNAUTHORIZED} element="unauthorized" />
      </Routes>
    </MemoryRouter>
  )

beforeEach(() => {
  vi.useFakeTimers()
  useAuthStore.getState().login(ADMIN, 'token')
})

it('sends admins away who take the role from themselves', async () => {
  let account = ADMIN
  fakeBackend(({ method, url, data }) => {
    if (method === 'put') account = { ...account, ...JSON.parse(data) }
    if (method === 'put' || url === ME) return { data: account }
    return account.role === UserRole.ADMIN
      ? { data: listOf(account) }
      : { status: 403 }
  })
  const page = await openUsers()
  await act(async () =>
    page.querySelector<HTMLElement>('[aria-label="Edit user"]')?.click()
  )
  const role = page.querySelector<HTMLSelectElement>('#editRole')
  if (role) role.value = UserRole.USER
  await press(page, 'Save')
  expect(account.role).toBe(UserRole.USER)
  expect(page.textContent).toBe('unauthorized')
})

it('lists every address that the backend has accepted', async () => {
  const unusual = { ...USER, email: 'r&d@example.com' }
  const reply = { data: listOf(ADMIN, unusual) }
  fakeBackend(({ url }) => (url === ME ? { data: ADMIN } : reply))
  const page = await openUsers()
  expect(page.textContent).toContain(ADMIN.email)
  expect(page.textContent).toContain(unusual.email)
})

it.each([
  ['there are none', { data: listOf() }, 'No users found'],
  ['they could not be loaded', { status: 500 }, 'Failed to load users'],
])('says so when %s', async (_, reply, text) => {
  fakeBackend(({ url }) => (url === ME ? { data: ADMIN } : reply))
  const page = await openUsers()
  expect(page.querySelector('[class*=empty_]')?.textContent).toBe(text)
})
