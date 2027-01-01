// ===================
// © AngelaMos | 2026
// ProtectedRoute.test.tsx
//
// Tests for where somebody ends up who signs in, or who is not signed in
//
// The routes are rendered into a page in memory, with the real router on a
// history that a test can read.
//
// Tests:
//   Whoever is not signed in gets to the login page, and back after signing in
//   A redirect to another site, or that the router fails on, leads to the chat
//
// Connects to:
//   ProtectedRoute.tsx - ProtectedRoute and GuestRoute, both under test
//   auth.store.ts - signs somebody in
// ===================
// @vitest-environment happy-dom

import { createMemoryHistory, MemoryRouter, Route } from '@solidjs/router'
import { render } from 'solid-js/web'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { logout, setCurrentUser } from '../../stores'
import { GuestRoute, ProtectedRoute } from './ProtectedRoute'

let leave: () => void = () => undefined

function visit(address: string) {
  const history = createMemoryHistory()
  history.set({ value: address })
  leave = render(
    () => (
      <MemoryRouter history={history}>
        <Route path="/login" component={() => <GuestRoute>FORM</GuestRoute>} />
        <Route
          path="/chat"
          component={() => <ProtectedRoute>CHAT</ProtectedRoute>}
        />
        <Route path="*" component={() => 'NOT FOUND'} />
      </MemoryRouter>
    ),
    document.body.appendChild(document.createElement('div'))
  )
  return history
}

function signIn(): void {
  setCurrentUser({ id: 'alice', username: 'alice' } as never)
}

beforeEach(() => {
  logout()
})

afterEach(() => {
  leave()
  document.body.replaceChildren()
})

describe('somebody who is not signed in', () => {
  it('has to sign in first, and then gets to the page they wanted', async () => {
    const history = visit('/chat')
    await vi.waitFor(() => expect(history.get()).toBe('/login?redirect=%2Fchat'))
    expect(document.body.textContent).toBe('FORM')

    signIn()

    await vi.waitFor(() => expect(history.get()).toBe('/chat'))
    expect(document.body.textContent).toBe('CHAT')
  })
})

describe('the page after signing in', () => {
  it.each([
    ['', '/chat'],
    ['?redirect=', '/chat'],
    ['/chat', '/chat'],
    ['/chat?room=1#newest', '/chat?room=1#newest'],
    ['/no/such/page', '/no/such/page'],
    ['//evil.example', '/chat'],
    ['https://evil.example/chat', '/chat'],
    ['/\\evil.example', '/chat'],
    ['/\t/evil.example', '/chat'],
    ['javascript:alert(1)', '/chat'],
    ['http://[', '/chat'],
    ['/.//evil.example', '/evil.example'],
    ['/caf%C3%A9?q=%#%C3%A9', '/caf%C3%A9?q=%#%C3%A9'],
    ['/%', '/%'],
    ['/chat%', '/chat%'],
    ['/chat#%', '/chat'],
    ['/chat#%E0%A4%A', '/chat'],
  ])('is for the redirect %j the page %s', async (redirect, expected) => {
    signIn()

    const history = visit(
      redirect.startsWith('?') || redirect === ''
        ? `/login${redirect}`
        : `/login?redirect=${encodeURIComponent(redirect)}`
    )

    await vi.waitFor(() => expect(history.get()).toBe(expected))
  })
})
