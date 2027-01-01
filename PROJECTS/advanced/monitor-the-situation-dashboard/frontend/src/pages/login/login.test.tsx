// ===================
// ©AngelaMos | 2026
// login.test.tsx
//
// Tests for what follows after the form of the login page was sent
//
// Tests:
//   The page that needed a login opens after it, also if a session had ended
//   The dashboard opens if no page of this app has asked for the login
//   What was loaded for the user before is gone
//   The form takes the addresses that a browser takes
//   A refused login is shown with the reason
//
// Connects to:
//   index.tsx - the login page, under test
//   protected-route.tsx - leads to the login page
//   harness.tsx - fakeBackend() answers the requests, render() shows the page
// ===================

import { useQueryClient } from '@tanstack/react-query'
import {
  type InitialEntry,
  MemoryRouter,
  Route,
  Routes,
  useLocation,
} from 'react-router-dom'
import { toast } from 'sonner'
import { beforeEach, expect, it, vi } from 'vitest'
import { ROUTES } from '@/config'
import { ProtectedRoute } from '@/core/app/protected-route'
import { useAuthStore } from '@/core/lib'
import {
  answerToLogin,
  fakeBackend,
  fill,
  press,
  render,
  USER,
} from '@/test/harness'
import { Component as Login } from '.'

const ANSWER_TO_LOGIN = answerToLogin(USER)

function Address(): React.ReactElement {
  const { pathname, search } = useLocation()
  return <output>{pathname + search}</output>
}

function Channels(): React.ReactElement {
  const queryClient = useQueryClient()
  const leave = (): void => {
    queryClient.setQueryData(['channels'], 'channels of somebody else')
    useAuthStore.getState().logout()
  }
  return (
    <>
      <output>
        {queryClient.getQueryData<string>(['channels']) ?? 'nothing'}
      </output>
      <button type="button" onClick={leave}>
        leave
      </button>
    </>
  )
}

const open = (
  entry: InitialEntry,
  otherPages: React.ReactElement = <Address />
): Promise<HTMLElement> =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route path={ROUTES.LOGIN} element={<Login />} />
        <Route element={<ProtectedRoute />}>
          <Route path={ROUTES.SETTINGS} element={otherPages} />
        </Route>
        <Route path="*" element={otherPages} />
      </Routes>
    </MemoryRouter>
  )

async function logIn(page: HTMLElement, email = USER.email): Promise<void> {
  await fill(page, 'email', email)
  await fill(page, 'password', 'correct horse')
  await press(page, 'Login')
}

const shown = (page: HTMLElement): string | undefined =>
  page.querySelector('output')?.textContent

beforeEach(() => {
  vi.useFakeTimers()
  useAuthStore.getState().logout()
})

it.each([
  ['was opened without a login', false],
  ['was open when the session ended', true],
])('goes back to the page that %s', async (_, hadSession) => {
  if (hadSession) useAuthStore.getState().login(USER, 'expired')
  fakeBackend(({ url }) =>
    url?.endsWith('/login') ? ANSWER_TO_LOGIN : { status: 401 }
  )
  const page = await open(`${ROUTES.SETTINGS}?tab=1`)
  expect(shown(page)).toBeUndefined()

  await logIn(page)
  expect(shown(page)).toBe('/settings?tab=1')
})

it.each([
  ['nothing', null],
  ['another site', { from: 'https://evil.example/settings' }],
  ['another site without its protocol', { from: '//evil.example/settings' }],
  ['another site with a backslash', { from: '/\\evil.example/settings' }],
  ['something else', { from: { pathname: '/settings' } }],
])('opens the dashboard when %s has asked for the login', async (_, state) => {
  fakeBackend(() => ANSWER_TO_LOGIN)
  const page = await open({ pathname: ROUTES.LOGIN, state })
  await logIn(page)
  expect(shown(page)).toBe('/dashboard')
})

it('forgets what was loaded for the user before', async () => {
  useAuthStore.getState().login(USER, 'access')
  fakeBackend(({ url }) =>
    url?.endsWith('/login') ? ANSWER_TO_LOGIN : { data: USER }
  )
  const page = await open(ROUTES.SETTINGS, <Channels />)
  await press(page, 'leave')
  await logIn(page)
  expect(shown(page)).toBe('nothing')
})

it.each([
  ['with unusual signs', 'r&d@example.com', '/dashboard'],
  ['without a host', 'nobody@', undefined],
])('checks an address like the browser does: %s', async (_, email, page) => {
  fakeBackend(() => ANSWER_TO_LOGIN)
  const login = await open(ROUTES.LOGIN)
  await logIn(login, email)
  expect(shown(login)).toBe(page)
})

it('says why a login was refused', async () => {
  vi.spyOn(toast, 'error')
  fakeBackend(() => ({
    status: 401,
    data: { message: 'invalid email or password' },
  }))
  const page = await open(ROUTES.LOGIN)
  await logIn(page)
  expect(toast.error).toHaveBeenLastCalledWith(
    'Login failed: invalid email or password'
  )
  expect(shown(page)).toBeUndefined()
})
