// ===================
// ©AngelaMos | 2026
// protected-route.test.tsx
//
// Tests for a route that needs a login, with a stand-in for the settings page
//
// Tests:
//   The page stays open while the backend fails
//   The login page opens when the session has ended
//
// Connects to:
//   protected-route.tsx - ProtectedRoute is under test
//   auth.store.ts - has the user who is logged in
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { UserRole } from '@/api/types'
import { ROUTES } from '@/config'
import { useAuthStore } from '@/core/lib'
import { fakeBackend, render } from '@/test/harness'
import { ProtectedRoute } from './protected-route'

const settings = (
  <MemoryRouter initialEntries={[ROUTES.SETTINGS]}>
    <Routes>
      <Route element={<ProtectedRoute />}>
        <Route path={ROUTES.SETTINGS} element="settings" />
      </Route>
      <Route path={ROUTES.LOGIN} element="login" />
    </Routes>
  </MemoryRouter>
)

beforeEach(() => {
  vi.useFakeTimers()
  useAuthStore.getState().login(
    {
      id: 'u1',
      email: 'user@example.com',
      name: 'User',
      role: UserRole.USER,
      tier: 'free',
      created_at: '',
    },
    'token'
  )
})

it('stays on the page while the backend is failing', async () => {
  fakeBackend(() => ({ status: 500 }))
  const page = await render(settings)
  expect(page.textContent).toBe('settings')
})

it('goes to the login page once the session has ended', async () => {
  fakeBackend(() => ({ status: 401 }))
  const page = await render(settings)
  expect(page.textContent).toBe('login')
})
